import { describe, expect, it } from 'vitest';
import type { ToolPolicy } from '../src/config/schema.js';
import type { Decision, ToolCall } from '../src/policy/engine.js';
import { RateLimiter, type RateLimitPolicy } from '../src/policy/ratelimit.js';

const allow: Decision = { action: 'allow', rule: 'tools.*' };
const call = (tool: string): ToolCall => ({ server: 'fs', tool, args: {} });

function limiter(policy: RateLimitPolicy): { lim: RateLimiter; advance: (ms: number) => void } {
  let t = 1_000_000;
  return {
    lim: new RateLimiter(policy, () => t),
    advance: (ms) => {
      t += ms;
    },
  };
}

const tools = (entries: Record<string, ToolPolicy>): Record<string, ToolPolicy> => entries;

describe('RateLimiter', () => {
  it('allows a burst up to the limit, then denies with a retry hint', () => {
    const { lim } = limiter({
      tools: tools({ write: { action: 'allow', rate_limit: { per_minute: 3 } } }),
    });
    for (let i = 0; i < 3; i++) expect(lim.apply(call('write'), allow)).toBe(allow);
    const d = lim.apply(call('write'), allow);
    expect(d).toMatchObject({ action: 'deny', rule: 'tools.write.rate_limit' });
    expect(d.action === 'deny' && d.reason).toMatch(
      /tool "write" exceeded \(3 per minute\); retry in 20s/,
    );
  });

  it('refills continuously at N per window', () => {
    const { lim, advance } = limiter({
      tools: tools({ '*': { action: 'allow', rate_limit: { per_minute: 6 } } }),
    });
    for (let i = 0; i < 6; i++) lim.apply(call('a'), allow);
    expect(lim.apply(call('a'), allow).action).toBe('deny');
    advance(9_999);
    expect(lim.apply(call('a'), allow).action).toBe('deny');
    advance(1);
    expect(lim.apply(call('a'), allow).action).toBe('allow'); // one token per 10 s
    expect(lim.apply(call('a'), allow).action).toBe('deny');
    advance(3_600_000);
    for (let i = 0; i < 6; i++) expect(lim.apply(call('a'), allow).action).toBe('allow'); // capped at 6
    expect(lim.apply(call('a'), allow).action).toBe('deny');
  });

  it('gives each tool its own bucket under "*"', () => {
    const { lim } = limiter({
      tools: tools({ '*': { action: 'allow', rate_limit: { per_minute: 1 } } }),
    });
    expect(lim.apply(call('a'), allow).action).toBe('allow');
    expect(lim.apply(call('b'), allow).action).toBe('allow');
    expect(lim.apply(call('a'), allow).action).toBe('deny');
  });

  it('enforces a session limit shared by every tool', () => {
    const { lim } = limiter({
      tools: tools({ '*': { action: 'allow' } }),
      rate_limit: { per_minute: 2 },
    });
    expect(lim.apply(call('a'), allow).action).toBe('allow');
    expect(lim.apply(call('b'), allow).action).toBe('allow');
    expect(lim.apply(call('c'), allow)).toMatchObject({ action: 'deny', rule: 'rate_limit' });
  });

  it('needs a token from every bucket, and a refused call costs none', () => {
    const { lim, advance } = limiter({
      tools: tools({ w: { action: 'allow', rate_limit: { per_minute: 10, per_hour: 3 } } }),
      rate_limit: { per_minute: 100 },
    });
    for (let i = 0; i < 3; i++) expect(lim.apply(call('w'), allow).action).toBe('allow');
    const d = lim.apply(call('w'), allow);
    expect(d.action === 'deny' && d.reason).toMatch(/3 per hour/);
    // The refused calls did not drain the session bucket: 97 left.
    for (let i = 0; i < 97; i++) expect(lim.apply(call('other'), allow).action).toBe('allow');
    expect(lim.apply(call('other'), allow).action).toBe('deny');
    advance(1_200_000); // 20 min: one hourly token back for w
    expect(lim.apply(call('w'), allow).action).toBe('allow');
  });

  it('passes denials through without spending tokens, and limits approval prompts', () => {
    const { lim } = limiter({
      tools: tools({ w: { action: 'require_approval', rate_limit: { per_minute: 1 } } }),
    });
    const denied: Decision = { action: 'deny', rule: 'x', reason: 'no' };
    expect(lim.apply(call('w'), denied)).toBe(denied);
    const ask: Decision = { action: 'require_approval', rule: 'tools.w', reason: 'ask' };
    expect(lim.apply(call('w'), ask)).toBe(ask);
    expect(lim.apply(call('w'), ask).action).toBe('deny');
  });

  it('tolerates a clock that goes backwards', () => {
    let t = 10_000;
    const lim = new RateLimiter(
      { tools: tools({ a: { action: 'allow', rate_limit: { per_minute: 1 } } }) },
      () => t,
    );
    expect(lim.apply(call('a'), allow).action).toBe('allow');
    t = 0;
    expect(lim.apply(call('a'), allow).action).toBe('deny');
    t = 10_000 + 60_000;
    expect(lim.apply(call('a'), allow).action).toBe('allow');
  });

  it('leaves unlimited tools alone', () => {
    const { lim } = limiter({ tools: tools({ '*': { action: 'allow' } }) });
    for (let i = 0; i < 1000; i++) expect(lim.apply(call('a'), allow)).toBe(allow);
  });
});
