/**
 * Secret redactor. Every payload goes through it before the audit logger persists anything.
 *
 * It walks parsed JSON values and rewrites strings, so JSON escapes (a PEM key arrives with
 * `\n` escapes) are already decoded and the stored JSON stays valid. Every pattern needs a test
 * in test/redact.test.ts.
 */

export interface SecretPattern {
  readonly name: string;
  readonly regex: RegExp;
  /** Replacement; defaults to the whole match becoming `[REDACTED:<name>]`. */
  readonly replace?: (match: string, ...groups: string[]) => string;
}

const tag = (name: string): string => `[REDACTED:${name}]`;

export const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    name: 'private_key',
    regex:
      /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----[\s\S]*?-----END \1PRIVATE KEY\2-----/g,
  },
  // A truncated or unterminated key block is still a secret.
  { name: 'private_key', regex: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----[\s\S]*/g },
  { name: 'aws_access_key_id', regex: /\b(?:AKIA|ASIA|ABIA|ACCA|AROA|AIDA)[0-9A-Z]{16}\b/g },
  {
    name: 'aws_secret_access_key',
    regex:
      /(aws_secret_access_key|aws_secret_key|secretaccesskey)(["']?\s*[:=]\s*["']?)[A-Za-z0-9/+=]{40,}/gi,
    replace: (_m, key: string, sep: string) => `${key}${sep}${tag('aws_secret_access_key')}`,
  },
  { name: 'github_token', regex: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { name: 'github_token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  { name: 'anthropic_api_key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: 'openai_api_key', regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
  { name: 'slack_token', regex: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { name: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'stripe_key', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  {
    name: 'jwt',
    regex: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}/g,
  },
  {
    name: 'bearer_token',
    regex: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{16,}=*/g,
    replace: (_m, scheme: string) => `${scheme} ${tag('bearer_token')}`,
  },
  {
    name: 'url_credentials',
    regex: /\b([a-z][a-z0-9+.-]*:\/\/)[^\s:/@]+:[^\s/@]+@/gi,
    replace: (_m, scheme: string) => `${scheme}${tag('url_credentials')}@`,
  },
  {
    // .env style lines: KEY=value, optionally `export`ed and quoted. The key is kept.
    name: 'env_line',
    regex: /^([ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*[ \t]*=[ \t]*)(?![ \t]*$)(.+)$/gm,
    replace: (_m, lhs: string) => `${lhs}${tag('env_line')}`,
  },
];

/** Object keys whose value is a secret whatever it looks like. Exact names only. */
const SECRET_KEY =
  /^(?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|authorization|private[_-]?key|x-api-key|cookie|set-cookie)$/i;

export interface RedactionResult<T> {
  readonly value: T;
  /** Matches per pattern name. Empty when nothing was redacted. */
  readonly hits: Readonly<Record<string, number>>;
}

export function redactString(text: string, hits: Record<string, number> = {}): string {
  let out = text;
  for (const p of SECRET_PATTERNS) {
    p.regex.lastIndex = 0;
    out = out.replace(p.regex, (...args: unknown[]) => {
      hits[p.name] = (hits[p.name] ?? 0) + 1;
      if (p.replace === undefined) return tag(p.name);
      // args = [match, ...groups, offset, input, (namedGroups)]: groups end at the offset.
      const end = args.findIndex((a) => typeof a === 'number');
      const groups = args.slice(1, end).map((g) => (typeof g === 'string' ? g : ''));
      return p.replace(String(args[0]), ...groups);
    });
  }
  return out;
}

/** Redact every string in a JSON value (object keys are kept; values under secret keys go). */
export function redact<T>(value: T): RedactionResult<T> {
  const hits: Record<string, number> = {};
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return redactString(v, hits);
    if (Array.isArray(v)) return v.map(walk);
    if (typeof v === 'object' && v !== null) {
      const out: Record<string, unknown> = {};
      for (const [k, child] of Object.entries(v)) {
        if (SECRET_KEY.test(k) && (typeof child === 'string' || typeof child === 'number')) {
          hits.secret_key = (hits.secret_key ?? 0) + 1;
          out[k] = tag('secret_key');
        } else {
          out[k] = walk(child);
        }
      }
      return out;
    }
    return v;
  };
  return { value: walk(value) as T, hits };
}

/** Shorten long strings after redaction (never before: a cut could leave half a secret). */
export function truncateStrings<T>(value: T, maxChars: number): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') {
      return v.length > maxChars
        ? `${v.slice(0, maxChars)}…[TRUNCATED ${v.length - maxChars} chars]`
        : v;
    }
    if (Array.isArray(v)) return v.map(walk);
    if (typeof v === 'object' && v !== null) {
      return Object.fromEntries(Object.entries(v).map(([k, c]) => [k, walk(c)]));
    }
    return v;
  };
  return walk(value) as T;
}
