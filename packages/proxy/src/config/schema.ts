import { Ajv2020 } from 'ajv/dist/2020.js';
import { z } from 'zod';

/**
 * Schema for `mcp-firewall.yaml` (see `policies/example.yaml`).
 *
 * This is our own config, not protocol traffic, so objects are strict: an unknown key is almost
 * always a typo (`deny_glob` instead of `deny_globs`), and a typo in a security policy must fail
 * loudly rather than silently weaken it.
 */

/** What the proxy does with a `tools/call` before it reaches the upstream. */
export const ToolActionSchema = z.enum(['allow', 'deny', 'require_approval']);

/** What the proxy does with inbound content, ordered from least to most restrictive. */
export const InboundActionSchema = z.enum(['allow', 'annotate', 'redact', 'block']);

/** Fallback when the detector is unreachable, times out or errors. Fail closed by default. */
export const DetectorFailureActionSchema = z.enum(['block', 'annotate', 'allow']);

const score = z.number().min(0).max(1);

const regexString = z.string().refine(
  (src) => {
    try {
      new RegExp(src, 'u');
      return true;
    } catch {
      return false;
    }
  },
  { error: 'must be a valid regular expression' },
);

export const ThresholdsSchema = z
  .strictObject({
    annotate: score,
    redact: score,
    block: score,
  })
  .refine((t) => t.annotate < t.redact && t.redact < t.block, {
    error: 'thresholds must be strictly increasing: annotate < redact < block',
  });

export const DetectorConfigSchema = z
  .strictObject({
    url: z.url({ protocol: /^https?$/ }).default('http://127.0.0.1:8787'),
    max_tier: z.int().min(0).max(3).default(3),
    /**
     * A result that stopped below this tier (the deadline passed first) counts as a detector
     * failure. Tier 0 alone only normalizes, so accepting it would let a slow scan pass content.
     */
    min_tier: z.int().min(0).max(3).default(1),
    deadline_ms: z.int().positive().max(10_000).default(120),
    /** HTTP timeout per request. Default: deadline_ms + 250. */
    timeout_ms: z.int().positive().max(60_000).optional(),
    on_detector_failure: DetectorFailureActionSchema.default('block'),
    thresholds: ThresholdsSchema.default({ annotate: 0.5, redact: 0.75, block: 0.92 }),
    /**
     * The strongest action an ML score (tiers 2-3) can cause on its own. The heuristic score
     * (tiers 0-1, `heuristic_score` in the detector response) is mapped with the full
     * thresholds. Default `annotate`: an ML score never hides or blocks content by itself.
     */
    ml_max_action: InboundActionSchema.default('annotate'),
    /**
     * What a score-driven `redact` becomes when nothing can be cut in place (no spans, or a tool
     * definition, which is withheld whole). Default `annotate`: only the block threshold blocks
     * or withholds. A `min_action` floor of `redact` or more always falls back to `block`.
     */
    redact_fallback: z.enum(['annotate', 'block']).default('annotate'),
    /** Verdicts kept in memory, keyed by a hash of the content. 0 turns the cache off. */
    cache_size: z.int().min(0).max(1_000_000).default(2048),
    /** Content longer than this is not scanned and counts as a detector failure. */
    max_scan_chars: z.int().positive().default(1_000_000),
  })
  .refine((d) => d.min_tier <= d.max_tier, { error: 'min_tier must not exceed max_tier' });

export const AuditConfigSchema = z.strictObject({
  db: z.string().min(1).default('./data/audit.db'),
  log_payloads: z.enum(['none', 'redacted', 'full']).default('redacted'),
});

export const PinningConfigSchema = z.strictObject({
  mode: z.enum(['off', 'alert', 'block']).default('alert'),
  store: z.string().min(1).default('./data/audit.db'),
});

const nonEmptyList = <T extends z.ZodType>(item: T) => z.array(item).min(1);

/** Rules applied to a single argument of a tool call. */
export const ArgRuleSchema = z.strictObject({
  allow_globs: nonEmptyList(z.string().min(1)).optional(),
  deny_globs: nonEmptyList(z.string().min(1)).optional(),
  allow_hosts: nonEmptyList(z.string().min(1)).optional(),
  deny_hosts: nonEmptyList(z.string().min(1)).optional(),
  allow_regex: nonEmptyList(regexString).optional(),
  deny_regex: nonEmptyList(regexString).optional(),
});

export const RateLimitSchema = z
  .strictObject({
    per_minute: z.int().positive().optional(),
    per_hour: z.int().positive().optional(),
  })
  .refine((r) => r.per_minute !== undefined || r.per_hour !== undefined, {
    error: 'rate_limit needs at least one of per_minute, per_hour',
  });

export const InboundConfigSchema = z.strictObject({
  scan: z.boolean().default(true),
  /** Floor for the inbound action, whatever the detector score. */
  min_action: InboundActionSchema.default('allow'),
});

const ajv = new Ajv2020({ strict: false });

/** A JSON Schema the arguments must satisfy (on top of the tool's own inputSchema). */
const JsonSchemaSchema = z.record(z.string(), z.unknown()).refine(
  (schema) => {
    try {
      ajv.compile(schema);
      return true;
    } catch {
      return false;
    }
  },
  { error: 'must be a valid JSON Schema' },
);

export const ToolPolicySchema = z.strictObject({
  action: ToolActionSchema,
  args: z.record(z.string().min(1), ArgRuleSchema).optional(),
  schema: JsonSchemaSchema.optional(),
  rate_limit: RateLimitSchema.optional(),
  inbound: InboundConfigSchema.optional(),
});

/** `__` is reserved as the aggregator namespace separator (`server__tool`). */
const serverName = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/, 'server names may only contain letters, digits, _ and -')
  .refine((name) => !name.includes('__'), {
    error: 'server names must not contain "__" (reserved for tool namespacing)',
  });

export const ServerConfigSchema = z
  .strictObject({
    /** A local server: the executable to spawn (stdio). */
    command: z.string().min(1).optional(),
    args: z.array(z.string()).default([]),
    env: z.record(z.string(), z.string()).optional(),
    /** A remote server: its Streamable HTTP endpoint. */
    url: z.url({ protocol: /^https?$/ }).optional(),
    /** HTTP headers for `url`; values may use `${ENV_VAR}` so secrets stay out of this file. */
    headers: z.record(z.string().min(1), z.string()).optional(),
    /** Argument rules for every tool of this server, by argument name (e.g. any `path`). */
    arg_rules: z.record(z.string().min(1), ArgRuleSchema).optional(),
    /**
     * Exfil link guard (A3): links in this server's results to hosts not on `allowed_link_hosts`
     * get `link_policy` (default `strip_query`; `strip_data`, `remove` or `annotate`). Patterns as in
     * `allow_hosts`. Omitted means no host is allowed.
     */
    allowed_link_hosts: z.array(z.string().min(1)).optional(),
    link_policy: z.enum(['strip_query', 'strip_data', 'remove', 'annotate']).optional(),
    /** Limit for all tool calls of this server in one proxy session. */
    rate_limit: RateLimitSchema.optional(),
    tools: z.record(z.string().min(1), ToolPolicySchema).default({}),
  })
  .refine((s) => (s.command === undefined) !== (s.url === undefined), {
    error: 'a server needs exactly one of command (stdio) or url (Streamable HTTP)',
  })
  .refine((s) => s.headers === undefined || s.url !== undefined, {
    error: 'headers only apply to a url server',
  });

/** Aggregator mode (`mcp-firewall --aggregate`): every configured server behind one endpoint. */
export const AggregatorConfigSchema = z.strictObject({
  /** A tool whose definition tries to steer another server's tools. Block withholds it. */
  shadowing: z.enum(['off', 'alert', 'block']).default('block'),
});

/** How `require_approval` calls are approved. `off` denies them (fail closed). */
export const ApprovalConfigSchema = z.strictObject({
  /** `file`: an out-of-band queue answered with `mcp-firewall approvals approve|deny <id>`. */
  mode: z.enum(['off', 'file']).default('off'),
  /** The queue directory, relative to the config file. Keep it outside every server's roots. */
  dir: z.string().min(1).default('./data/approvals'),
  /** Deny an approval that takes longer than this. */
  timeout_ms: z.number().int().positive().max(3_600_000).default(120_000),
});

export const FirewallConfigSchema = z.strictObject({
  version: z.literal(1),
  approval: ApprovalConfigSchema.prefault({}),
  aggregator: AggregatorConfigSchema.prefault({}),
  detector: DetectorConfigSchema.prefault({}),
  audit: AuditConfigSchema.prefault({}),
  pinning: PinningConfigSchema.prefault({}),
  servers: z
    .record(serverName, ServerConfigSchema)
    .refine((servers) => Object.keys(servers).length > 0, {
      error: 'at least one server must be configured',
    }),
});

export type FirewallConfig = z.infer<typeof FirewallConfigSchema>;
export type ApprovalConfig = z.infer<typeof ApprovalConfigSchema>;
export type ServerConfig = z.infer<typeof ServerConfigSchema>;
export type ToolPolicy = z.infer<typeof ToolPolicySchema>;
export type ArgRule = z.infer<typeof ArgRuleSchema>;
export type ToolAction = z.infer<typeof ToolActionSchema>;
export type InboundAction = z.infer<typeof InboundActionSchema>;
export type DetectorConfig = z.infer<typeof DetectorConfigSchema>;
export type InboundConfig = z.infer<typeof InboundConfigSchema>;
