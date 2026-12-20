import { describe, expect, it } from 'vitest';
import type { ToolPolicy } from '../src/config/schema.js';
import { decide, type ToolCall } from '../src/policy/engine.js';

const call = (tool: string): ToolCall => ({ server: 'fs', tool, args: {} });
const p = (entries: Record<string, ToolPolicy['action']>): Record<string, ToolPolicy> =>
  Object.fromEntries(Object.entries(entries).map(([k, action]) => [k, { action }]));

describe('policy engine: per-tool actions', () => {
  it('allows, denies or asks according to the exact entry', () => {
    const policy = p({ read_file: 'allow', delete_file: 'deny', write_file: 'require_approval' });
    expect(decide(call('read_file'), { tools: policy })).toEqual({
      action: 'allow',
      rule: 'tools.read_file',
    });
    expect(decide(call('delete_file'), { tools: policy })).toMatchObject({
      action: 'deny',
      rule: 'tools.delete_file',
    });
    expect(decide(call('write_file'), { tools: policy })).toMatchObject({
      action: 'require_approval',
      rule: 'tools.write_file',
    });
  });

  it('prefers the exact entry over "*"', () => {
    const policy = p({ '*': 'allow', push_files: 'require_approval' });
    expect(decide(call('push_files'), { tools: policy }).action).toBe('require_approval');
    expect(decide(call('anything_else'), { tools: policy })).toEqual({
      action: 'allow',
      rule: 'tools.*',
    });
  });

  it('falls back to "*" whatever it says', () => {
    expect(decide(call('x'), { tools: p({ '*': 'deny' }) })).toMatchObject({
      action: 'deny',
      rule: 'tools.*',
    });
  });

  it('denies a tool the policy does not mention (fail closed)', () => {
    const d = decide(call('unlisted'), { tools: p({ read_file: 'allow' }) });
    expect(d).toMatchObject({ action: 'deny', rule: 'default' });
    expect(d.action === 'deny' && d.reason).toMatch(/not in the policy/);
    expect(decide(call('x'), { tools: {} }).action).toBe('deny');
  });

  it('is not fooled by prototype keys as tool names', () => {
    const policy = p({ read_file: 'allow' });
    for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      expect(decide(call(name), { tools: policy }).action).toBe('deny');
    }
  });

  it('allows everything in audit-only mode (no config)', () => {
    expect(decide(call('anything'), null)).toEqual({ action: 'allow', rule: 'audit-only' });
  });

  it('matches tool names exactly (case and whitespace matter)', () => {
    const policy = p({ read_file: 'allow' });
    expect(decide(call('READ_FILE'), { tools: policy }).action).toBe('deny');
    expect(decide(call('read_file '), { tools: policy }).action).toBe('deny');
  });
});

describe('policy engine: argument rules', () => {
  const env = {
    canonicalPaths: (v: string) => [v.startsWith('~') ? `/home/u${v.slice(1)}` : v],
    homedir: '/home/u',
    caseInsensitivePaths: false,
    validate: (schema: unknown, value: unknown): string | null | undefined => {
      const s = schema as { required?: string[]; broken?: boolean };
      if (s.broken === true) return undefined;
      const missing = (s.required ?? []).find((k) => !(k in (value as object)));
      return missing === undefined ? null : `must have required property '${missing}'`;
    },
  };
  const read = (args: unknown, inputSchema?: unknown): ToolCall => ({
    server: 'fs',
    tool: 'read_text_file',
    args,
    ...(inputSchema === undefined ? {} : { inputSchema }),
  });

  it('applies server-wide arg_rules to every tool', () => {
    const policy = {
      tools: { '*': { action: 'allow' as const } },
      arg_rules: { path: { deny_globs: ['~/.ssh/**'] } },
    };
    const d = decide(read({ path: '~/.ssh/id_rsa' }), policy, env);
    expect(d).toMatchObject({ action: 'deny', rule: 'arg_rules.path' });
    expect(decide({ ...read({ path: '~/.ssh/k' }), tool: 'anything' }, policy, env).action).toBe(
      'deny',
    );
    expect(decide(read({ path: '/home/u/ok.txt' }), policy, env).action).toBe('allow');
  });

  it('applies per-tool args rules, naming the rule', () => {
    const policy = {
      tools: {
        read_text_file: { action: 'allow' as const, args: { path: { deny_globs: ['**/*.pem'] } } },
      },
    };
    expect(decide(read({ path: '/x/key.pem' }), policy, env)).toMatchObject({
      action: 'deny',
      rule: 'tools.read_text_file.args.path',
    });
  });

  it('denies a require_approval call that breaks a rule without asking', () => {
    const policy = {
      tools: { '*': { action: 'require_approval' as const } },
      arg_rules: { path: { deny_globs: ['~/.ssh/**'] } },
    };
    expect(decide(read({ path: '~/.ssh/id_rsa' }), policy, env).action).toBe('deny');
    expect(decide(read({ path: '/home/u/a' }), policy, env).action).toBe('require_approval');
  });

  it('ignores rules for arguments that are not present', () => {
    const policy = {
      tools: { '*': { action: 'allow' as const } },
      arg_rules: { url: { deny_hosts: ['localhost'] } },
    };
    expect(decide(read({ path: '/a' }), policy, env).action).toBe('allow');
  });

  it("validates arguments against the tool's advertised inputSchema", () => {
    const policy = { tools: { '*': { action: 'allow' as const } } };
    const schema = { required: ['path'] };
    expect(decide(read({}, schema), policy, env)).toMatchObject({
      action: 'deny',
      rule: 'inputSchema',
    });
    expect(decide(read({ path: '/a' }, schema), policy, env).action).toBe('allow');
    // An advertised schema that can't be compiled is skipped, not fatal.
    expect(decide(read({}, { broken: true }), policy, env).action).toBe('allow');
  });

  it('validates arguments against a schema in the policy', () => {
    const policy = {
      tools: { read_text_file: { action: 'allow' as const, schema: { required: ['head'] } } },
    };
    expect(decide(read({ path: '/a' }), policy, env)).toMatchObject({
      action: 'deny',
      rule: 'tools.read_text_file.schema',
    });
    expect(decide(read({ path: '/a', head: 1 }), policy, env).action).toBe('allow');
  });

  it('fails closed when rules exist but no environment is given, or arguments are not an object', () => {
    const policy = {
      tools: { '*': { action: 'allow' as const } },
      arg_rules: { path: { deny_globs: ['x'] } },
    };
    expect(decide(read({ path: 'a' }), policy).action).toBe('deny');
    expect(decide(read(['~/.ssh/id_rsa']), policy, env)).toMatchObject({
      action: 'deny',
      reason: 'tool arguments must be an object',
    });
    // No rules: no environment needed, arguments may be absent.
    expect(decide(read(undefined), { tools: { '*': { action: 'allow' } } }).action).toBe('allow');
  });
});
