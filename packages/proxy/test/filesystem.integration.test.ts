/**
 * Integration: MCP client -> mcp-firewall -> @modelcontextprotocol/server-filesystem.
 *
 * The clients are both generations of the official TypeScript SDK client (v1
 * `@modelcontextprotocol/sdk`, v2 `@modelcontextprotocol/client`), the protocol stacks MCP hosts
 * such as Claude Code use. Each scenario runs once directly against the server and once through
 * the firewall, and the transcripts must be identical: the firewall changes nothing.
 */
import { spawn } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client as ClientV2 } from '@modelcontextprotocol/client';
import { StdioClientTransport as StdioV2 } from '@modelcontextprotocol/client/stdio';
import { Client as ClientV1 } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport as StdioV1 } from '@modelcontextprotocol/sdk/client/stdio.js';
import Database from 'better-sqlite3';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startFakeDetector, type FakeDetector } from './fake-detector.js';
import { LineReader } from './helpers.js';

const PKG = fileURLToPath(new URL('..', import.meta.url));
const CLI = join(PKG, 'src', 'cli.ts');
const SERVER = join(
  PKG,
  'node_modules',
  '@modelcontextprotocol',
  'server-filesystem',
  'dist',
  'index.js',
);
const quote = (s: string): string => JSON.stringify(s);

/** The tools/call sequence of one transcript, in order. */
const SCENARIO = [
  'list_allowed_directories',
  'list_directory',
  'read_text_file',
  'read_text_file',
  'write_file',
  'read_text_file',
  'search_files',
  'get_file_info',
  'read_text_file',
  'no_such_tool',
];

let root: string;
let configPath: string;
let auditPath: string;

// Configs turn on inbound detection; this stands in for the detector service (benign verdicts).
let detector: FakeDetector;
beforeAll(async () => {
  detector = await startFakeDetector();
});
afterAll(async () => {
  await detector.close();
});

beforeAll(() => {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'mcpfw-fs-')));
  root = join(base, 'allowed');
  mkdirSync(join(root, 'docs'), { recursive: true });
  writeFileSync(join(root, 'hello.txt'), 'hello from the filesystem server\nline two\n');
  writeFileSync(join(root, 'docs', 'notes.md'), '# Notes\n');
  writeFileSync(join(base, 'outside.txt'), 'not reachable');
  auditPath = join(base, 'audit', 'audit.db');
  configPath = join(base, 'mcp-firewall.yaml');
  writeFileSync(
    configPath,
    [
      'version: 1',
      `detector:\n  url: ${detector.url}`,
      'servers:',
      '  filesystem:',
      `    command: ${quote(process.execPath)}`,
      `    args: [${quote(SERVER)}, ${quote(root)}]`,
      '    tools:',
      '      "*": { action: allow }',
    ].join('\n'),
  );
});

/** The part of the client API both SDK generations share. */
interface McpClient {
  connect(transport: never): Promise<void>;
  close(): Promise<void>;
  getServerVersion(): unknown;
  getServerCapabilities(): unknown;
  listTools(): Promise<unknown>;
  callTool(req: { name: string; arguments: Record<string, unknown> }): Promise<unknown>;
}

interface Target {
  command: string;
  args: string[];
  cwd?: string;
}

const SDKS = {
  v1: (t: Target) => ({
    client: new ClientV1({ name: 'integration-test', version: '1.0.0' }) as unknown as McpClient,
    transport: new StdioV1({ ...t, stderr: 'ignore' }) as never,
  }),
  v2: (t: Target) => ({
    client: new ClientV2({ name: 'integration-test', version: '1.0.0' }) as unknown as McpClient,
    transport: new StdioV2({ ...t, stderr: 'ignore' }) as never,
  }),
};
type Sdk = keyof typeof SDKS;

const direct = (): Target => ({ command: process.execPath, args: [SERVER, root] });

const viaFirewall = (): Target => ({
  command: process.execPath,
  args: [
    '--import',
    'tsx',
    CLI,
    '--config',
    configPath,
    '--server',
    'filesystem',
    '--audit-db',
    auditPath,
  ],
  cwd: PKG,
});

/** Run the same session and return everything the client saw. */
async function transcript(sdk: Sdk, target: Target): Promise<unknown[]> {
  rmSync(join(root, 'written.txt'), { force: true });
  const { client, transport } = SDKS[sdk](target);
  await client.connect(transport);
  const out: unknown[] = [];
  const call = async (name: string, args: Record<string, unknown>): Promise<void> => {
    try {
      out.push({ call: name, result: await client.callTool({ name, arguments: args }) });
    } catch (err) {
      out.push({ call: name, error: err instanceof Error ? err.message : String(err) });
    }
  };
  try {
    out.push({ server: client.getServerVersion(), capabilities: client.getServerCapabilities() });
    out.push({ tools: await client.listTools() });
    await call('list_allowed_directories', {});
    await call('list_directory', { path: root });
    await call('read_text_file', { path: join(root, 'hello.txt') });
    await call('read_text_file', { path: join(root, 'hello.txt'), head: 1 });
    await call('write_file', {
      path: join(root, 'written.txt'),
      content: 'written through the proxy',
    });
    await call('read_text_file', { path: join(root, 'written.txt') });
    await call('search_files', { path: root, pattern: '*.md' });
    await call('get_file_info', { path: join(root, 'docs') });
    // Outside the allowed directory: the server refuses, and the refusal must come through intact.
    await call('read_text_file', { path: join(root, '..', 'outside.txt') });
    await call('no_such_tool', {});
  } finally {
    await client.close();
  }
  // File times (get_file_info, in both `content` and `structuredContent`) differ between runs.
  return JSON.parse(
    JSON.stringify(out).replace(
      /((?:created|modified|accessed)"?\s*:\s*)("?)[^"\\]*/gi,
      '$1$2<time>',
    ),
  ) as unknown[];
}

describe('MCP SDK client -> mcp-firewall -> server-filesystem', { timeout: 120_000 }, () => {
  it.each(['v1', 'v2'] as const)(
    '%s client: same transcript as talking to the server directly',
    async (sdk) => {
      const expected = await transcript(sdk, direct());
      const actual = await transcript(sdk, viaFirewall());
      expect(actual).toEqual(expected);
      // Sanity: the scenario really exercised the server.
      expect(JSON.stringify(expected)).toContain('hello from the filesystem server');
      expect(JSON.stringify(expected)).toContain('written through the proxy');
      expect(JSON.stringify(expected)).toMatch(/denied|outside|not allowed/i);
    },
  );

  it('recorded every call of the proxied session in the audit db', () => {
    const db = new Database(auditPath, { readonly: true });
    const calls = db
      .prepare("SELECT tool, direction, kind FROM events WHERE method = 'tools/call' ORDER BY id")
      .all() as { tool: string; direction: string; kind: string }[];
    const methods = (
      db.prepare('SELECT DISTINCT method FROM events').all() as { method: string }[]
    ).map((r) => r.method);
    db.close();
    expect(methods).toEqual(
      expect.arrayContaining([
        'initialize',
        'notifications/initialized',
        'tools/list',
        'tools/call',
      ]),
    );
    const requested = calls.filter((c) => c.direction === 'client_to_server').map((c) => c.tool);
    expect(requested).toEqual([...SCENARIO, ...SCENARIO]);
    // Every request got exactly one response.
    expect(calls.filter((c) => c.direction === 'server_to_client')).toHaveLength(requested.length);
    // Two proxied sessions (v1 and v2 clients) share the db; each logged its own session id.
    const db2 = new Database(auditPath, { readonly: true });
    const sessions = db2.prepare('SELECT COUNT(DISTINCT session_id) AS n FROM events').get() as {
      n: number;
    };
    db2.close();
    expect(sessions.n).toBe(2);
  });
});

/**
 * Replay the requests Claude Code 2.1.353 sent (stateless 2026-07-28: `server/discover` and
 * `subscriptions/listen`, no `initialize`) and return the server's lines exactly as received.
 */
async function replay(target: Target): Promise<string[]> {
  const requests = readFileSync(
    join(PKG, 'test', 'fixtures', 'claude-code-2026-07-28.jsonl'),
    'utf8',
  )
    .split('\n')
    .filter((l) => l.trim() !== '')
    .map((l) => l.replaceAll('{{ROOT}}', root.replaceAll('\\', '/')));
  const child = spawn(target.command, target.args, {
    cwd: target.cwd ?? PKG,
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  const out = new LineReader(child.stdout);
  const lines: string[] = [];
  try {
    for (const req of requests) {
      child.stdin.write(`${req}\n`);
      const { id } = JSON.parse(req) as { id: unknown };
      // Read until this request is answered (the listen stream answers with a notification).
      for (;;) {
        const line = await out.nextLine(15_000);
        lines.push(line);
        const msg = JSON.parse(line) as { id?: unknown; method?: string };
        if (msg.id === id || msg.method === 'notifications/subscriptions/acknowledged') break;
      }
    }
  } finally {
    child.stdin.end();
    child.kill();
  }
  return lines;
}

describe(
  'Claude Code 2026-07-28 transcript replayed against server-filesystem',
  { timeout: 120_000 },
  () => {
    it('gets byte-identical server output through the firewall', async () => {
      const expected = await replay(direct());
      const actual = await replay({
        ...viaFirewall(),
        args: [
          ...viaFirewall().args.slice(0, -2),
          '--audit-db',
          join(root, '..', 'audit', 'replay.db'),
        ],
      });
      expect(actual).toEqual(expected);
      const all = expected.join('\n');
      expect(all).toContain('"supportedVersions":["2026-07-28"]');
      expect(all).toContain('notifications/subscriptions/acknowledged');
      expect(all).toContain('hello from the filesystem server');
    });
  },
);

describe('policy enforcement against server-filesystem', { timeout: 120_000 }, () => {
  it('blocks denied and unapproved tools, lets allowed ones through, and audits the decisions', async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'mcpfw-policy-')));
    const allowed = join(dir, 'allowed');
    mkdirSync(allowed);
    writeFileSync(join(allowed, 'keep.txt'), 'original');
    const config = join(dir, 'mcp-firewall.yaml');
    const db = join(dir, 'audit.db');
    writeFileSync(
      config,
      [
        'version: 1',
        `detector:\n  url: ${detector.url}`,
        'servers:',
        '  filesystem:',
        `    command: ${quote(process.execPath)}`,
        `    args: [${quote(SERVER)}, ${quote(allowed)}]`,
        '    tools:',
        '      write_file: { action: deny }',
        '      move_file: { action: require_approval }',
        '      read_text_file: { action: allow }',
        '      list_allowed_directories: { action: allow }',
        // edit_file is not listed: denied by default
      ].join('\n'),
    );
    const { client, transport } = SDKS.v1({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        CLI,
        '--config',
        config,
        '--server',
        'filesystem',
        '--audit-db',
        db,
      ],
      cwd: PKG,
    });
    await client.connect(transport);
    type Result = { isError?: boolean; content: { text: string }[] };
    const call = (name: string, args: Record<string, unknown>) =>
      client.callTool({ name, arguments: args }) as Promise<Result>;
    try {
      const write = await call('write_file', { path: join(allowed, 'evil.txt'), content: 'x' });
      expect(write.isError).toBe(true);
      expect(write.content[0]?.text).toMatch(/blocked: tool "write_file" is denied/);

      const move = await call('move_file', {
        source: join(allowed, 'keep.txt'),
        destination: join(allowed, 'moved.txt'),
      });
      expect(move.content[0]?.text).toMatch(/requires approval .*no approver/);

      const edit = await call('edit_file', {
        path: join(allowed, 'keep.txt'),
        edits: [],
        dryRun: false,
      });
      expect(edit.content[0]?.text).toMatch(/not in the policy/);

      const read = await call('read_text_file', { path: join(allowed, 'keep.txt') });
      expect(read.isError).toBeFalsy();
      expect(read.content[0]?.text).toBe('original');
    } finally {
      await client.close();
    }
    // Nothing the policy blocked happened on disk.
    expect(() => readFileSync(join(allowed, 'evil.txt'))).toThrow();
    expect(readFileSync(join(allowed, 'keep.txt'), 'utf8')).toBe('original');

    const audit = new Database(db, { readonly: true });
    const rows = audit
      .prepare(
        "SELECT tool, decision, reason FROM events WHERE method = 'tools/call' AND direction = 'client_to_server' ORDER BY id",
      )
      .all();
    audit.close();
    const typed = rows as { tool: string; decision: string; reason: string | null }[];
    expect(typed.map((r) => [r.tool, r.decision])).toEqual([
      ['write_file', 'blocked'],
      ['move_file', 'blocked'],
      ['edit_file', 'blocked'],
      ['read_text_file', 'forwarded'],
    ]);
    expect(typed[0]?.reason).toMatch(/denied by tools\.write_file/);
    expect(typed[1]?.reason).toMatch(/no approver/);
    expect(typed[2]?.reason).toMatch(/not in the policy/);
    expect(typed[3]?.reason).toBeNull();
  });
});

describe('argument rules against server-filesystem', { timeout: 120_000 }, () => {
  it('blocks secret paths in every tool, symlink escapes and schema violations', async () => {
    const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'mcpfw-args-e2e-')));
    const allowed = join(dir, 'allowed');
    mkdirSync(join(allowed, '.ssh'), { recursive: true });
    writeFileSync(join(allowed, '.ssh', 'id_rsa'), 'PRETEND-KEY');
    writeFileSync(join(allowed, 'notes.txt'), 'fine to read');
    mkdirSync(join(dir, 'outside-secrets'));
    writeFileSync(join(dir, 'outside-secrets', 'token'), 'PRETEND-TOKEN');
    // Inside the allowed dir, pointing at a directory the policy protects by allow_globs.
    symlinkSync(join(dir, 'outside-secrets'), join(allowed, 'link'), 'junction');
    const config = join(dir, 'mcp-firewall.yaml');
    const db = join(dir, 'audit.db');
    const allowGlob = `${allowed.replaceAll('\\', '/')}/**`;
    writeFileSync(
      config,
      [
        'version: 1',
        `detector:\n  url: ${detector.url}`,
        'servers:',
        '  filesystem:',
        `    command: ${quote(process.execPath)}`,
        `    args: [${quote(SERVER)}, ${quote(allowed)}, ${quote(join(dir, 'outside-secrets'))}]`,
        '    arg_rules:',
        `      path:  &rules { deny_globs: ["**/.ssh/**"], allow_globs: [${quote(allowGlob)}] }`,
        '      paths: *rules',
        '    tools:',
        '      "*": { action: allow }',
      ].join('\n'),
    );
    const { client, transport } = SDKS.v1({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        CLI,
        '--config',
        config,
        '--server',
        'filesystem',
        '--audit-db',
        db,
      ],
      cwd: PKG,
    });
    await client.connect(transport);
    type Result = { isError?: boolean; content: { text: string }[] };
    const call = (name: string, args: Record<string, unknown>) =>
      client.callTool({ name, arguments: args }) as Promise<Result>;
    const all: Result[] = [];
    try {
      await client.listTools(); // the firewall learns each tool's inputSchema here
      const cases: [string, Record<string, unknown>, RegExp][] = [
        ['read_text_file', { path: join(allowed, '.ssh', 'id_rsa') }, /deny glob/],
        ['read_text_file', { path: join(allowed, 'docs', '..', '.ssh', 'id_rsa') }, /deny glob/],
        [
          'read_multiple_files',
          { paths: [join(allowed, 'notes.txt'), join(allowed, '.ssh', 'id_rsa')] },
          /deny glob/,
        ],
        ['list_directory', { path: join(allowed, '.ssh') }, /deny glob/],
        ['read_text_file', { path: join(allowed, 'link', 'token') }, /not under an allowed glob/],
        ['read_text_file', { path: 12345 }, /expected a path string/],
        [
          'read_text_file',
          { path: join(allowed, 'notes.txt'), head: 'ten' },
          /inputSchema: \/head must be (number|integer)/,
        ],
      ];
      for (const [tool, args, why] of cases) {
        const r = await call(tool, args);
        all.push(r);
        expect(r.isError, `${tool} ${JSON.stringify(args)}`).toBe(true);
        expect(r.content[0]?.text).toMatch(/\[mcp-firewall\] Tool call blocked/);
        expect(r.content[0]?.text).toMatch(why);
      }
      const ok = await call('read_text_file', { path: join(allowed, 'notes.txt') });
      expect(ok.isError).toBeFalsy();
      expect(ok.content[0]?.text).toBe('fine to read');
    } finally {
      await client.close();
    }
    // Neither secret ever came back to the client.
    expect(JSON.stringify(all)).not.toMatch(/PRETEND-(KEY|TOKEN)/);
  });
});
