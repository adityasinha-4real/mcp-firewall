import { describe, expect, it } from 'vitest';
import type { ToolPolicy } from '../src/config/schema.js';
import { decide, type ToolCall } from '../src/policy/engine.js';

const call = (tool: string): ToolCall => ({ server: 'fs', tool, args: {} });
const p = (entries: Record<string, ToolPolicy['action']>): Record<string, ToolPolicy> =>
  Object.fromEntries(Object.entries(entries).map(([k, action]) => [k, { action }]));

describe('policy engine: per-tool actions', () => {
  it('allows, denies or asks according to the exact entry', () => {
    const policy = p({ read_file: 'allow', delete_file: 'deny', write_file: 'require_approval' });
    expect(decide(call('read_file'), policy)).toEqual({ action: 'allow', rule: 'tools.read_file' });
    expect(decide(call('delete_file'), policy)).toMatchObject({
      action: 'deny',
      rule: 'tools.delete_file',
    });
    expect(decide(call('write_file'), policy)).toMatchObject({
      action: 'require_approval',
      rule: 'tools.write_file',
    });
  });

  it('prefers the exact entry over "*"', () => {
    const policy = p({ '*': 'allow', push_files: 'require_approval' });
    expect(decide(call('push_files'), policy).action).toBe('require_approval');
    expect(decide(call('anything_else'), policy)).toEqual({ action: 'allow', rule: 'tools.*' });
  });

  it('falls back to "*" whatever it says', () => {
    expect(decide(call('x'), p({ '*': 'deny' }))).toMatchObject({
      action: 'deny',
      rule: 'tools.*',
    });
  });

  it('denies a tool the policy does not mention (fail closed)', () => {
    const d = decide(call('unlisted'), p({ read_file: 'allow' }));
    expect(d).toMatchObject({ action: 'deny', rule: 'default' });
    expect(d.action === 'deny' && d.reason).toMatch(/not in the policy/);
    expect(decide(call('x'), {}).action).toBe('deny');
  });

  it('is not fooled by prototype keys as tool names', () => {
    const policy = p({ read_file: 'allow' });
    for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      expect(decide(call(name), policy).action).toBe('deny');
    }
  });

  it('allows everything in audit-only mode (no config)', () => {
    expect(decide(call('anything'), null)).toEqual({ action: 'allow', rule: 'audit-only' });
  });

  it('matches tool names exactly (case and whitespace matter)', () => {
    const policy = p({ read_file: 'allow' });
    expect(decide(call('READ_FILE'), policy).action).toBe('deny');
    expect(decide(call('read_file '), policy).action).toBe('deny');
  });
});
