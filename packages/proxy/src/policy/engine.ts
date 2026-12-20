import type { ArgRule, ToolPolicy } from '../config/schema.js';
import { checkArg, type PolicyEnv } from './args.js';

/**
 * The policy engine: a pure function from a tool call and the server's policy to a decision.
 * No I/O and no clock reads: the filesystem and schema compiler come in through `PolicyEnv`.
 */

export interface ToolCall {
  readonly server: string;
  readonly tool: string;
  readonly args: unknown;
  /** The tool's `inputSchema` as the server advertised it in `tools/list`, if seen. */
  readonly inputSchema?: unknown;
}

/** A server's policy, or `null` when no config is loaded (audit-only mode). */
export type ServerPolicy = {
  readonly tools: Readonly<Record<string, ToolPolicy>>;
  /** Rules for an argument name in every tool of the server. */
  readonly arg_rules?: Readonly<Record<string, ArgRule>>;
} | null;

export type Decision =
  | { readonly action: 'allow'; readonly rule: string }
  | { readonly action: 'deny'; readonly rule: string; readonly reason: string }
  | { readonly action: 'require_approval'; readonly rule: string; readonly reason: string };

/** Which policy entry governs a tool: its exact name first, then `"*"`. */
export function matchTool(
  tool: string,
  tools: Readonly<Record<string, ToolPolicy>>,
): { rule: string; entry: ToolPolicy } | undefined {
  const exact = Object.hasOwn(tools, tool) ? tools[tool] : undefined;
  if (exact !== undefined) return { rule: `tools.${tool}`, entry: exact };
  const wildcard = Object.hasOwn(tools, '*') ? tools['*'] : undefined;
  if (wildcard !== undefined) return { rule: 'tools.*', entry: wildcard };
  return undefined;
}

const deny = (rule: string, reason: string): Decision => ({ action: 'deny', rule, reason });

/** Argument checks: server-wide `arg_rules`, the tool's `args`, then JSON Schemas. */
function checkArguments(
  call: ToolCall,
  ruleName: string,
  entry: ToolPolicy,
  policy: NonNullable<ServerPolicy>,
  env: PolicyEnv | undefined,
): Decision | undefined {
  const rules: [string, string, ArgRule][] = [
    ...Object.entries(policy.arg_rules ?? {}).map(([arg, r]): [string, string, ArgRule] => [
      `arg_rules.${arg}`,
      arg,
      r,
    ]),
    ...Object.entries(entry.args ?? {}).map(([arg, r]): [string, string, ArgRule] => [
      `${ruleName}.args.${arg}`,
      arg,
      r,
    ]),
  ];
  const needsArgs = rules.length > 0 || entry.schema !== undefined;
  if (needsArgs && env === undefined) {
    return deny(ruleName, 'argument rules are configured but cannot be evaluated');
  }

  const args: unknown = call.args ?? {};
  if (typeof args !== 'object' || args === null || Array.isArray(args)) {
    return needsArgs ? deny(ruleName, 'tool arguments must be an object') : undefined;
  }
  const record = args as Record<string, unknown>;

  if (env !== undefined) {
    for (const [rule, arg, r] of rules) {
      if (!Object.hasOwn(record, arg)) continue;
      const violation = checkArg(record[arg], r, env);
      if (violation !== null) return deny(rule, `argument "${arg}": ${violation}`);
    }
    if (call.inputSchema !== undefined) {
      const error = env.validate(call.inputSchema, record);
      if (typeof error === 'string') {
        return deny('inputSchema', `arguments don't match the tool's inputSchema: ${error}`);
      }
    }
    if (entry.schema !== undefined) {
      const error = env.validate(entry.schema, record);
      if (error === undefined)
        return deny(`${ruleName}.schema`, 'policy schema cannot be compiled');
      if (error !== null)
        return deny(`${ruleName}.schema`, `arguments don't match the policy schema: ${error}`);
    }
  }
  return undefined;
}

export function decide(call: ToolCall, policy: ServerPolicy, env?: PolicyEnv): Decision {
  if (policy === null) return { action: 'allow', rule: 'audit-only' };

  const match = matchTool(call.tool, policy.tools);
  if (match === undefined) {
    // Fail closed: a tool the policy doesn't mention is not allowed.
    return deny(
      'default',
      `tool "${call.tool}" on server "${call.server}" is not in the policy (add it or a "*" entry)`,
    );
  }
  if (match.entry.action === 'deny') {
    return deny(match.rule, `tool "${call.tool}" is denied by ${match.rule}`);
  }

  // Argument rules apply to allowed calls and to calls that would need approval: a call that
  // breaks a rule is denied without asking anyone.
  const violation = checkArguments(call, match.rule, match.entry, policy, env);
  if (violation !== undefined) return violation;

  if (match.entry.action === 'require_approval') {
    return {
      action: 'require_approval',
      rule: match.rule,
      reason: `tool "${call.tool}" requires approval (${match.rule})`,
    };
  }
  return { action: 'allow', rule: match.rule };
}
