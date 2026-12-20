import { minimatch } from 'minimatch';
import type { ArgRule } from '../config/schema.js';

/**
 * Argument rules: path globs, URL host lists and regexes, applied to one argument value.
 * Pure: everything that touches the filesystem comes in through `PolicyEnv`.
 */

export interface PolicyEnv {
  /**
   * Canonical forms of a path argument: `~` expanded, resolved against the upstream's working
   * directory, `..` removed. The LAST entry is the fully resolved form (symlinks, and on Windows
   * 8.3 short names, resolved for the part that exists). Forward slashes. Throws if the value
   * can't be a path (for example, it contains a NUL byte).
   */
  canonicalPaths(value: string): string[];
  /** The user's home directory, fully resolved, forward slashes, for `~` in glob patterns. */
  readonly homedir: string;
  /** Match paths case-insensitively (Windows, default macOS volumes). */
  readonly caseInsensitivePaths: boolean;
  /** Validate a value against a JSON Schema. `null` = valid, a string = the error, `undefined` = can't compile. */
  validate(schema: unknown, value: unknown): string | null | undefined;
}

const GLOB_OPTIONS = { dot: true, nocomment: true, nonegate: true, platform: 'linux' as const };

function expandPattern(pattern: string, env: PolicyEnv): string {
  const p = pattern.replaceAll('\\', '/');
  if (p === '~') return env.homedir;
  if (p.startsWith('~/')) return `${env.homedir}${p.slice(1)}`;
  return p;
}

/** A directory matches `dir/**` too: `/home/u/.ssh` is caught by `**\/.ssh/**`. */
function globMatches(path: string, pattern: string, env: PolicyEnv): boolean {
  const opts = { ...GLOB_OPTIONS, nocase: env.caseInsensitivePaths };
  const p = expandPattern(pattern, env);
  return minimatch(path, p, opts) || minimatch(`${path.replace(/\/$/, '')}/`, p, opts);
}

// ---------------------------------------------------------------------------- hosts

/** Lowercase, no trailing dot, no IPv6 brackets, IPv4-mapped IPv6 as dotted IPv4. */
export function normalizeHost(host: string): string {
  let h = host.toLowerCase().replace(/\.+$/, '');
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  const mapped =
    /^(?:0{0,4}:){0,5}:?ffff:(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/.exec(h);
  if (mapped) {
    if (mapped[1] !== undefined) return mapped[1];
    const hi = parseInt(mapped[2] ?? '0', 16);
    const lo = parseInt(mapped[3] ?? '0', 16);
    return [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.');
  }
  if (h === '::1' || /^(?:0{1,4}:){7}0{0,3}1$/.test(h)) return '::1';
  return h;
}

/** Canonical form of a host pattern: `127.1` and `0x7f000001` become `127.0.0.1`. */
function canonicalPatternHost(pattern: string): string {
  try {
    return normalizeHost(
      new URL(
        `http://${pattern.includes(':') && !pattern.startsWith('[') ? `[${pattern}]` : pattern}/`,
      ).hostname,
    );
  } catch {
    return normalizeHost(pattern);
  }
}

function ipv4ToInt(ip: string): number | undefined {
  const parts = ip.split('.');
  if (parts.length !== 4) return undefined;
  let n = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined;
    const v = Number(part);
    if (v > 255) return undefined;
    n = n * 256 + v;
  }
  return n;
}

/** `example.com`, `*.example.com` (subdomains only), an IP, or an IPv4 CIDR like `10.0.0.0/8`. */
export function hostMatches(host: string, pattern: string): boolean {
  const p = pattern.trim().toLowerCase();
  const cidr = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(p);
  if (cidr) {
    const ip = ipv4ToInt(host);
    const base = ipv4ToInt(cidr[1] ?? '');
    const bits = Number(cidr[2]);
    if (ip === undefined || base === undefined || bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (ip & mask) >>> 0 === (base & mask) >>> 0;
  }
  if (p.startsWith('*.')) {
    const suffix = normalizeHost(p.slice(2));
    return host.endsWith(`.${suffix}`);
  }
  return host === canonicalPatternHost(p);
}

// ---------------------------------------------------------------------------- rules

const hasPathRules = (r: ArgRule): boolean =>
  r.allow_globs !== undefined || r.deny_globs !== undefined;
const hasHostRules = (r: ArgRule): boolean =>
  r.allow_hosts !== undefined || r.deny_hosts !== undefined;

function checkPath(value: unknown, rule: ArgRule, env: PolicyEnv): string | null {
  if (typeof value !== 'string') return 'expected a path string';
  let paths: string[];
  try {
    paths = env.canonicalPaths(value);
  } catch (err) {
    return `not a usable path (${err instanceof Error ? err.message : String(err)})`;
  }
  if (paths.length === 0) return 'not a usable path';
  for (const pattern of rule.deny_globs ?? []) {
    const hit = paths.find((p) => globMatches(p, pattern, env));
    if (hit !== undefined)
      return `path ${JSON.stringify(hit)} matches deny glob ${JSON.stringify(pattern)}`;
  }
  if (rule.allow_globs !== undefined) {
    // The fully resolved path is what the server will touch: it must be inside an allowed glob.
    // (A symlink inside an allowed directory that points outside is caught here.)
    const real = paths[paths.length - 1] ?? '';
    if (!rule.allow_globs.some((g) => globMatches(real, g, env))) {
      return `path ${JSON.stringify(real)} is not under an allowed glob`;
    }
  }
  return null;
}

function checkUrl(value: unknown, rule: ArgRule): string | null {
  if (typeof value !== 'string') return 'expected a URL string';
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return 'not a valid URL';
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return `URL scheme ${JSON.stringify(url.protocol)} is not allowed (only http and https)`;
  }
  const host = normalizeHost(url.hostname);
  const denied = (rule.deny_hosts ?? []).find((p) => hostMatches(host, p));
  if (denied !== undefined)
    return `host ${JSON.stringify(host)} matches deny_hosts ${JSON.stringify(denied)}`;
  if (rule.allow_hosts !== undefined && !rule.allow_hosts.some((p) => hostMatches(host, p))) {
    return `host ${JSON.stringify(host)} is not in allow_hosts`;
  }
  return null;
}

function checkRegex(value: unknown, rule: ArgRule): string | null {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  const denied = (rule.deny_regex ?? []).find((r) => new RegExp(r, 'u').test(text));
  if (denied !== undefined) return `value matches deny_regex ${JSON.stringify(denied)}`;
  if (
    rule.allow_regex !== undefined &&
    !rule.allow_regex.some((r) => new RegExp(r, 'u').test(text))
  ) {
    return 'value does not match any allow_regex';
  }
  return null;
}

/**
 * Check one argument against a rule. Arrays are checked element by element (`paths: [...]`).
 * Returns the violation, or `null`.
 */
export function checkArg(value: unknown, rule: ArgRule, env: PolicyEnv): string | null {
  const values = Array.isArray(value) ? value : [value];
  for (const v of values) {
    const violation =
      (hasPathRules(rule) ? checkPath(v, rule, env) : null) ??
      (hasHostRules(rule) ? checkUrl(v, rule) : null) ??
      (rule.allow_regex !== undefined || rule.deny_regex !== undefined
        ? checkRegex(v, rule)
        : null);
    if (violation !== null) return violation;
  }
  return null;
}
