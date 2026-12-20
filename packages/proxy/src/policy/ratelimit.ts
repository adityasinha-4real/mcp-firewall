import type { ToolPolicy } from '../config/schema.js';
import { matchTool, type Decision, type ToolCall } from './engine.js';

/**
 * Token-bucket rate limits. Stateful, so it lives outside the pure engine and runs after it:
 * only calls the engine would let through (allow or require_approval) consume tokens, and a
 * call over a limit becomes a deny.
 *
 * A limit of N per window is a bucket of capacity N that refills continuously at N per window:
 * bursts up to N, then a steady N per window. `per_minute` and `per_hour` are separate buckets
 * and a call needs a token from each.
 *
 * Scopes:
 * - per tool: the matched tool entry's `rate_limit`, one set of buckets per tool name (a `"*"`
 *   limit gives each tool its own budget);
 * - per session: the server's `rate_limit`, shared by every tool call in this proxy session.
 */

export type RateLimit = NonNullable<ToolPolicy['rate_limit']>;

export interface RateLimitPolicy {
  readonly tools: Readonly<Record<string, ToolPolicy>>;
  /** Limit for all tool calls of the server in this session. */
  readonly rate_limit?: RateLimit;
}

const WINDOWS = [
  ['per_minute', 60_000, 'minute'],
  ['per_hour', 3_600_000, 'hour'],
] as const;

class Bucket {
  private tokens: number;
  private updated: number;

  constructor(
    readonly capacity: number,
    readonly windowMs: number,
    now: number,
  ) {
    this.tokens = capacity;
    this.updated = now;
  }

  private refill(now: number): void {
    const elapsed = Math.max(0, now - this.updated);
    this.tokens = Math.min(this.capacity, this.tokens + (elapsed * this.capacity) / this.windowMs);
    this.updated = Math.max(this.updated, now);
  }

  /** Milliseconds until a token is available (0 = now). */
  waitMs(now: number): number {
    this.refill(now);
    return this.tokens >= 1 ? 0 : Math.ceil(((1 - this.tokens) * this.windowMs) / this.capacity);
  }

  take(): void {
    this.tokens -= 1;
  }
}

interface Scope {
  readonly rule: string;
  readonly what: string;
  readonly limit: RateLimit;
  readonly key: string;
}

export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(
    private readonly policy: RateLimitPolicy,
    private readonly now: () => number = Date.now,
  ) {}

  private scopes(call: ToolCall): Scope[] {
    const scopes: Scope[] = [];
    if (this.policy.rate_limit !== undefined) {
      scopes.push({
        rule: 'rate_limit',
        what: `server "${call.server}"`,
        limit: this.policy.rate_limit,
        key: 'session',
      });
    }
    const match = matchTool(call.tool, this.policy.tools);
    if (match?.entry.rate_limit !== undefined) {
      scopes.push({
        rule: `${match.rule}.rate_limit`,
        what: `tool "${call.tool}"`,
        limit: match.entry.rate_limit,
        key: `tool:${call.tool}`,
      });
    }
    return scopes;
  }

  private bucket(key: string, capacity: number, windowMs: number, now: number): Bucket {
    let b = this.buckets.get(key);
    if (b === undefined || b.capacity !== capacity) {
      b = new Bucket(capacity, windowMs, now);
      this.buckets.set(key, b);
    }
    return b;
  }

  /** Pass a decision through the limits: consume tokens, or turn it into a deny. */
  apply(call: ToolCall, decision: Decision): Decision {
    if (decision.action === 'deny') return decision;
    const now = this.now();
    const needed: Bucket[] = [];
    for (const scope of this.scopes(call)) {
      for (const [field, windowMs, unit] of WINDOWS) {
        const capacity = scope.limit[field];
        if (capacity === undefined) continue;
        const b = this.bucket(`${scope.key}:${field}`, capacity, windowMs, now);
        const wait = b.waitMs(now);
        if (wait > 0) {
          return {
            action: 'deny',
            rule: scope.rule,
            reason: `rate limit for ${scope.what} exceeded (${String(capacity)} per ${unit}); retry in ${String(Math.ceil(wait / 1000))}s`,
          };
        }
        needed.push(b);
      }
    }
    // All buckets have a token: take them together, so a refused call costs nothing.
    for (const b of needed) b.take();
    return decision;
  }
}
