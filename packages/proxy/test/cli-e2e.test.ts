import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_AUDIT, EXIT_UPSTREAM } from '../src/cli.js';
import { LineReader } from './helpers.js';

const PKG = fileURLToPath(new URL('..', import.meta.url));
const CLI = join(PKG, 'src', 'cli.ts');
const FAKE = join(PKG, 'test', 'fake-upstream.ts');
const quote = (s: string): string => JSON.stringify(s);
const FAKE_CMD = `${quote(process.execPath)} --import tsx ${quote(FAKE)}`;

const children: ChildProcessWithoutNullStreams[] = [];
const tempDb = (): string => join(mkdtempSync(join(tmpdir(), 'mcpfw-e2e-db-')), 'audit.db');

function runCli(args: string[]): {
  child: ChildProcessWithoutNullStreams;
  out: LineReader;
  stderr: () => string;
  exit: Promise<number | null>;
  send: (msg: Record<string, unknown>) => void;
} {
  const child = spawn(process.execPath, ['--import', 'tsx', CLI, ...args], { cwd: PKG });
  children.push(child);
  let err = '';
  child.stderr.on('data', (d: Buffer) => (err += d.toString()));
  const exit = new Promise<number | null>((resolve) =>
    child.once('exit', (code) => {
      resolve(code);
    }),
  );
  return {
    child,
    out: new LineReader(child.stdout),
    stderr: () => err,
    exit,
    send: (msg) => child.stdin.write(`${JSON.stringify(msg)}\n`),
  };
}

afterEach(() => {
  for (const c of children.splice(0)) if (c.exitCode === null) c.kill();
});

const initialize = {
  jsonrpc: '2.0',
  id: 0,
  method: 'initialize',
  params: {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 'e2e', version: '1' },
  },
};

describe('mcp-firewall CLI (real processes over stdio)', { timeout: 30_000 }, () => {
  it('proxies an --upstream command and exits when the client closes stdin', async () => {
    const p = runCli([
      '--config',
      'does-not-exist.yaml',
      '--upstream',
      FAKE_CMD,
      '--audit-db',
      tempDb(),
    ]);
    p.send(initialize);
    expect((await p.out.next(15_000)).result).toMatchObject({
      serverInfo: { name: 'fake-upstream' },
    });
    p.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'e2e' } },
    });
    expect(await p.out.next()).toEqual({
      jsonrpc: '2.0',
      id: 1,
      result: { content: [{ type: 'text', text: 'e2e' }], isError: false },
    });
    p.child.stdin.end();
    expect(await p.exit).toBe(0);
    expect(p.stderr()).toMatch(/audit only/);
  });

  it('spawns the server from the config file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfw-e2e-'));
    const config = join(dir, 'mcp-firewall.yaml');
    writeFileSync(
      config,
      [
        'version: 1',
        'servers:',
        '  fake:',
        `    command: ${quote(process.execPath)}`,
        `    args: ["--import", "tsx", ${quote(FAKE)}]`,
      ].join('\n'),
    );
    const p = runCli(['--config', config]);
    p.send(initialize);
    expect((await p.out.next(15_000)).id).toBe(0);
    p.child.stdin.end();
    expect(await p.exit).toBe(0);
  });

  it('enforces a per-tool rate limit from the config', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfw-e2e-'));
    const config = join(dir, 'mcp-firewall.yaml');
    writeFileSync(
      config,
      [
        'version: 1',
        'servers:',
        '  fake:',
        `    command: ${quote(process.execPath)}`,
        `    args: ["--import", "tsx", ${quote(FAKE)}]`,
        '    tools:',
        '      echo: { action: allow, rate_limit: { per_minute: 2 } }',
      ].join('\n'),
    );
    const p = runCli(['--config', config, '--audit-db', tempDb()]);
    p.send(initialize);
    await p.out.next(15_000);
    const results: unknown[] = [];
    for (let id = 1; id <= 3; id++) {
      p.send({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name: 'echo', arguments: { n: id } },
      });
      results.push(await p.out.next(15_000));
    }
    expect(
      results.map((r) => (r as { result: { isError?: boolean } }).result.isError ?? false),
    ).toEqual([false, false, true]);
    expect(JSON.stringify(results[2])).toMatch(
      /rate limit for tool \\"echo\\" exceeded \(2 per minute\)/,
    );
    p.child.stdin.end();
    expect(await p.exit).toBe(0);
  });

  it("exits with the upstream's exit code when the upstream dies", async () => {
    const p = runCli([
      '--config',
      'does-not-exist.yaml',
      '--upstream',
      FAKE_CMD,
      '--audit-db',
      tempDb(),
    ]);
    p.send({ jsonrpc: '2.0', id: 1, method: 'test/exit', params: { code: 3 } });
    expect(await p.exit).toBe(3);
  });

  it('writes every message to the audit db next to the config, with secrets redacted', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfw-e2e-'));
    const config = join(dir, 'mcp-firewall.yaml');
    writeFileSync(
      config,
      [
        'version: 1',
        'audit:',
        '  db: ./data/audit.db',
        'servers:',
        '  fake:',
        `    command: ${quote(process.execPath)}`,
        `    args: ["--import", "tsx", ${quote(FAKE)}]`,
        '    tools:',
        '      "*": { action: allow }',
      ].join('\n'),
    );
    const secret = ['gh', 'p_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('');
    const p = runCli(['--config', config]);
    p.send(initialize);
    await p.out.next(15_000);
    p.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: secret } },
    });
    await p.out.next();
    p.child.stdin.end();
    expect(await p.exit).toBe(0);

    const dataDir = join(dir, 'data');
    const db = new Database(join(dataDir, 'audit.db'), { readonly: true });
    const rows = db
      .prepare('SELECT direction, kind, method, tool, server FROM events ORDER BY id')
      .all();
    db.close();
    expect(rows).toEqual([
      {
        direction: 'client_to_server',
        kind: 'request',
        method: 'initialize',
        tool: null,
        server: 'fake',
      },
      {
        direction: 'server_to_client',
        kind: 'result',
        method: 'initialize',
        tool: null,
        server: 'fake',
      },
      {
        direction: 'client_to_server',
        kind: 'request',
        method: 'tools/call',
        tool: 'echo',
        server: 'fake',
      },
      {
        direction: 'server_to_client',
        kind: 'result',
        method: 'tools/call',
        tool: 'echo',
        server: 'fake',
      },
    ]);
    for (const f of readdirSync(dataDir)) {
      expect(readFileSync(join(dataDir, f)).includes(secret)).toBe(false);
    }
  });

  it('refuses to proxy when the audit db cannot be opened', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfw-e2e-'));
    const blocker = join(dir, 'not-a-dir');
    writeFileSync(blocker, 'x');
    const p = runCli([
      '--config',
      'none.yaml',
      '--upstream',
      FAKE_CMD,
      '--audit-db',
      join(blocker, 'audit.db'),
    ]);
    expect(await p.exit).toBe(EXIT_AUDIT);
    expect(p.stderr()).toMatch(/cannot open the audit log/);
  });

  it('reports an upstream that cannot be started', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfw-e2e-'));
    const config = join(dir, 'mcp-firewall.yaml');
    writeFileSync(
      config,
      'version: 1\nservers:\n  ghost:\n    command: definitely-not-a-real-binary-xyz\n',
    );
    const p = runCli(['--config', config]);
    expect(await p.exit).toBe(EXIT_UPSTREAM);
    expect(p.stderr()).toMatch(/cannot start upstream/);
  });
});
