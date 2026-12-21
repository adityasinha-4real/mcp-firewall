import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { ConfigError, loadConfigFile, parseConfig } from '../src/config/load.js';

const EXAMPLE_PATH = fileURLToPath(new URL('../../../policies/example.yaml', import.meta.url));
const exampleText = readFileSync(EXAMPLE_PATH, 'utf8');

/** The example policy as a plain object, so each test can break one thing. */
function example(): Record<string, unknown> {
  return parseYaml(exampleText) as Record<string, unknown>;
}

const DELETE = Symbol('delete');

/** The example policy with each dotted `path` replaced (or deleted), as YAML text. */
function withChanges(changes: readonly (readonly [path: string, value: unknown])[]): string {
  const cfg = example();
  for (const [path, value] of changes) {
    const keys = path.split('.');
    const last = keys.pop();
    if (last === undefined) throw new Error('empty path');
    let node: Record<string, unknown> = cfg;
    for (const key of keys) {
      const next = node[key];
      if (typeof next !== 'object' || next === null) throw new Error(`no object at ${key}`);
      node = next as Record<string, unknown>;
    }
    if (value === DELETE) {
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
      delete node[last];
    } else {
      node[last] = value;
    }
  }
  return stringifyYaml(cfg);
}

function withChange(path: string, value: unknown): string {
  return withChanges([[path, value]]);
}

function issuesOf(text: string): { path: string; message: string }[] {
  try {
    parseConfig(text, 'test.yaml');
  } catch (err) {
    expect(err).toBeInstanceOf(ConfigError);
    return [...(err as ConfigError).issues];
  }
  throw new Error('expected config to be rejected');
}

describe('config loader: valid files', () => {
  it('accepts policies/example.yaml', async () => {
    const config = await loadConfigFile(EXAMPLE_PATH);
    expect(config.version).toBe(1);
    expect(Object.keys(config.servers)).toEqual(['filesystem', 'fetch', 'github']);
    expect(config.detector.thresholds).toEqual({ annotate: 0.5, redact: 0.75, block: 0.92 });
    expect(config.servers.filesystem?.arg_rules?.path?.deny_globs).toContain('~/.ssh/**');
    expect(config.servers.filesystem?.arg_rules?.paths).toEqual(
      config.servers.filesystem?.arg_rules?.path,
    );
    expect(config.servers.filesystem?.tools.write_file).toMatchObject({
      action: 'require_approval',
      rate_limit: { per_minute: 10 },
    });
    expect(config.servers.fetch?.tools.fetch?.inbound).toEqual({
      scan: true,
      min_action: 'annotate',
    });
  });

  it('accepts every link_policy, strip_data included', () => {
    for (const policy of ['strip_query', 'strip_data', 'remove', 'annotate']) {
      const config = parseConfig(
        `version: 1\nservers:\n  web:\n    command: npx\n    link_policy: ${policy}\n`,
        'links.yaml',
      );
      expect(config.servers.web?.link_policy).toBe(policy);
    }
  });

  it('fills defaults and fails closed when the detector section is omitted', () => {
    const config = parseConfig('version: 1\nservers:\n  fs:\n    command: npx\n', 'minimal.yaml');
    expect(config.detector).toEqual({
      url: 'http://127.0.0.1:8787',
      max_tier: 3,
      min_tier: 1,
      deadline_ms: 120,
      on_detector_failure: 'block',
      thresholds: { annotate: 0.5, redact: 0.75, block: 0.92 },
      ml_max_action: 'annotate',
      redact_fallback: 'annotate',
      cache_size: 2048,
      max_scan_chars: 1_000_000,
    });
    expect(config.audit).toEqual({ db: './data/audit.db', log_payloads: 'redacted' });
    expect(config.pinning.mode).toBe('alert');
    expect(config.servers.fs).toEqual({ command: 'npx', args: [], tools: {} });
  });

  it('rejects a min_tier above max_tier', () => {
    expect(() =>
      parseConfig(
        'version: 1\ndetector:\n  max_tier: 1\n  min_tier: 2\nservers:\n  fs: { command: npx }\n',
        'tiers.yaml',
      ),
    ).toThrow(/min_tier must not exceed max_tier/);
  });

  it('defaults on_detector_failure to block when only part of the detector section is set', () => {
    const config = parseConfig(
      'version: 1\ndetector:\n  deadline_ms: 80\nservers:\n  fs: { command: npx }\n',
    );
    expect(config.detector.on_detector_failure).toBe('block');
    expect(config.detector.deadline_ms).toBe(80);
  });
});

describe('config loader: bad thresholds', () => {
  it.each([
    ['above 1', { annotate: 0.5, redact: 0.75, block: 1.5 }, 'detector.thresholds.block'],
    ['below 0', { annotate: -0.1, redact: 0.75, block: 0.92 }, 'detector.thresholds.annotate'],
    [
      'not a number',
      { annotate: 'high', redact: 0.75, block: 0.92 },
      'detector.thresholds.annotate',
    ],
    ['out of order', { annotate: 0.8, redact: 0.75, block: 0.92 }, 'detector.thresholds'],
    ['equal', { annotate: 0.5, redact: 0.92, block: 0.92 }, 'detector.thresholds'],
    ['missing key', { annotate: 0.5, redact: 0.75 }, 'detector.thresholds.block'],
  ])('rejects thresholds that are %s', (_name, thresholds, path) => {
    const issues = issuesOf(withChange('detector.thresholds', thresholds));
    expect(issues.map((i) => i.path)).toContain(path);
  });

  it('rejects an unknown threshold key', () => {
    const issues = issuesOf(withChange('detector.thresholds.quarantine', 0.99));
    expect(issues[0]?.path).toBe('detector.thresholds');
    expect(issues[0]?.message).toMatch(/quarantine/);
  });

  it.each([
    ['max_tier', 4],
    ['max_tier', 1.5],
    ['deadline_ms', 0],
    ['deadline_ms', -5],
  ])('rejects detector.%s = %s', (key, value) => {
    const issues = issuesOf(withChange(`detector.${key}`, value));
    expect(issues.map((i) => i.path)).toContain(`detector.${key}`);
  });
});

describe('config loader: unknown actions', () => {
  it('rejects an unknown tool action', () => {
    const issues = issuesOf(withChange('servers.filesystem.tools.write_file.action', 'permit'));
    expect(issues.map((i) => i.path)).toEqual(['servers.filesystem.tools.write_file.action']);
  });

  it('rejects a tool policy without an action', () => {
    const issues = issuesOf(withChange('servers.github.tools.push_files.action', DELETE));
    expect(issues.map((i) => i.path)).toEqual(['servers.github.tools.push_files.action']);
  });

  it('rejects an unknown on_detector_failure action', () => {
    const issues = issuesOf(withChange('detector.on_detector_failure', 'ignore'));
    expect(issues.map((i) => i.path)).toEqual(['detector.on_detector_failure']);
  });

  it('rejects an unknown inbound min_action', () => {
    const issues = issuesOf(
      withChange('servers.fetch.tools.fetch.inbound.min_action', 'quarantine'),
    );
    expect(issues.map((i) => i.path)).toEqual(['servers.fetch.tools.fetch.inbound.min_action']);
  });

  it('rejects unknown pinning modes and payload logging levels', () => {
    const issues = issuesOf(
      withChanges([
        ['pinning.mode', 'warn'],
        ['audit.log_payloads', 'everything'],
      ]),
    );
    expect(issues.map((i) => i.path).sort()).toEqual(['audit.log_payloads', 'pinning.mode']);
  });
});

describe('config loader: remote (Streamable HTTP) servers', () => {
  it('accepts a url server with headers', () => {
    const cfg = parseConfig(
      withChange('servers.remote', {
        url: 'https://mcp.example.com/mcp',
        headers: { authorization: 'Bearer ${TOKEN}' },
        tools: {},
      }),
      'test.yaml',
    );
    expect(cfg.servers.remote?.url).toBe('https://mcp.example.com/mcp');
    expect(cfg.servers.remote?.command).toBeUndefined();
  });

  it('needs exactly one of command or url', () => {
    expect(issuesOf(withChange('servers.remote', { tools: {} }))[0]?.message).toMatch(
      /exactly one/u,
    );
    expect(
      issuesOf(withChange('servers.remote', { command: 'x', url: 'https://example.com/mcp' }))[0]
        ?.message,
    ).toMatch(/exactly one/u);
  });

  it('rejects headers without a url, and non-http urls', () => {
    expect(
      issuesOf(withChange('servers.remote', { command: 'x', headers: { a: 'b' } }))[0]?.message,
    ).toMatch(/headers only apply/u);
    expect(
      issuesOf(withChange('servers.remote', { url: 'file:///etc/passwd' })).length,
    ).toBeGreaterThan(0);
  });

  it('defaults aggregator shadowing to block and rejects unknown modes', () => {
    expect(parseConfig(exampleText, 'test.yaml').aggregator.shadowing).toBe('block');
    expect(issuesOf(withChange('aggregator', { shadowing: 'maybe' }))[0]?.path).toBe(
      'aggregator.shadowing',
    );
  });
});

describe('config loader: other invalid files', () => {
  it('rejects typos in rule keys instead of silently ignoring them', () => {
    const issues = issuesOf(
      withChanges([
        ['servers.fetch.tools.fetch.args.url.deny_host', ['localhost']],
        ['servers.fetch.tools.fetch.args.url.deny_hosts', DELETE],
      ]),
    );
    expect(issues[0]?.path).toBe('servers.fetch.tools.fetch.args.url');
    expect(issues[0]?.message).toMatch(/deny_host/);
  });

  it('rejects an invalid regex', () => {
    const issues = issuesOf(
      withChange('servers.fetch.tools.fetch.args.url.deny_regex', ['(unclosed']),
    );
    expect(issues.map((i) => i.path)).toEqual(['servers.fetch.tools.fetch.args.url.deny_regex.0']);
  });

  it('accepts a JSON Schema in a tool policy and rejects an invalid one', () => {
    const ok = parseConfig(
      withChange('servers.github.tools.push_files.schema', {
        type: 'object',
        properties: { branch: { enum: ['dev'] } },
      }),
    );
    expect(ok.servers.github?.tools.push_files?.schema).toMatchObject({ type: 'object' });
    const issues = issuesOf(withChange('servers.github.tools.push_files.schema', { type: 'nope' }));
    expect(issues.map((i) => i.path)).toEqual(['servers.github.tools.push_files.schema']);
  });

  it('rejects an unknown key in arg_rules', () => {
    const issues = issuesOf(withChange('servers.filesystem.arg_rules.path', { deny_glob: ['x'] }));
    expect(issues[0]?.path).toBe('servers.filesystem.arg_rules.path');
  });

  it('accepts a server-wide rate limit and rejects a bad one', () => {
    const ok = parseConfig(withChange('servers.github.rate_limit', { per_hour: 100 }));
    expect(ok.servers.github?.rate_limit).toEqual({ per_hour: 100 });
    const issues = issuesOf(withChange('servers.github.rate_limit', { per_minute: 0 }));
    expect(issues[0]?.path).toBe('servers.github.rate_limit.per_minute');
  });

  it('rejects an empty rate limit', () => {
    const issues = issuesOf(withChange('servers.filesystem.tools.write_file.rate_limit', {}));
    expect(issues.map((i) => i.path)).toEqual(['servers.filesystem.tools.write_file.rate_limit']);
  });

  it('rejects server names using the reserved "__" separator', () => {
    const issues = issuesOf('version: 1\nservers:\n  my__fs: { command: npx }\n');
    expect(issues[0]?.path).toBe('servers.my__fs');
  });

  it('rejects an unsupported version, a missing server list and a bad detector url', () => {
    const issues = issuesOf('version: 2\ndetector:\n  url: ftp://example.com\n');
    expect(issues.map((i) => i.path).sort()).toEqual(['detector.url', 'servers', 'version']);
  });

  it('rejects an empty server map', () => {
    expect(issuesOf('version: 1\nservers: {}\n').map((i) => i.path)).toEqual(['servers']);
  });

  it('reports YAML syntax errors as a ConfigError', () => {
    const issues = issuesOf('version: 1\nservers: [unclosed\n');
    expect(issues[0]?.message).toMatch(/YAML parse error/);
  });

  it('rejects duplicate keys', () => {
    const issues = issuesOf('version: 1\nversion: 1\nservers:\n  fs: { command: npx }\n');
    expect(issues[0]?.message).toMatch(/YAML parse error/);
  });

  it('names the file in the error message', () => {
    expect(() => parseConfig('version: 3', 'policies/bad.yaml')).toThrow(/policies\/bad\.yaml/);
  });
});
