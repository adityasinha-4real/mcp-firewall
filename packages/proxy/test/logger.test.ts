import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AuditLogger,
  SCHEMA_VERSION,
  type EventRow,
  type LogPayloads,
} from '../src/audit/logger.js';
import { ProxySession } from '../src/proxy/session.js';
import { runFakeUpstream } from './fake-upstream.js';
import { LineReader } from './helpers.js';

const FAKE_GHP = ['gh', 'p_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('');

const cleanup: (() => void)[] = [];
afterEach(() => {
  for (const f of cleanup.splice(0)) f();
});

function setup(logPayloads: LogPayloads = 'redacted', maxStringChars?: number) {
  const dir = mkdtempSync(join(tmpdir(), 'mcpfw-audit-'));
  const path = join(dir, 'nested', 'audit.db');
  let t = 1000;
  const now = () => (t += 5);
  const audit = AuditLogger.open({
    path,
    sessionId: 'sess-1',
    server: 'fake',
    logPayloads,
    now,
    ...(maxStringChars === undefined ? {} : { maxStringChars }),
  });
  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const toUp = new PassThrough();
  const fromUp = new PassThrough();
  void runFakeUpstream(toUp, fromUp, () => fromUp.end());
  const session = new ProxySession({
    client: { input: clientIn, output: clientOut },
    upstream: { input: fromUp, output: toUp },
    onEvent: (e) => {
      audit.record(e);
    },
    now,
  });
  session.start();
  cleanup.push(() => {
    clientIn.end();
    audit.close();
  });
  const reader = new LineReader(clientOut);
  return {
    dir,
    path,
    audit,
    send: (m: unknown) => clientIn.write(`${typeof m === 'string' ? m : JSON.stringify(m)}\n`),
    reply: () => reader.next(),
    rows: (): EventRow[] => {
      audit.flush();
      return audit.database.prepare('SELECT * FROM events ORDER BY id').all() as EventRow[];
    },
  };
}

describe('AuditLogger', () => {
  it('creates the database in WAL mode with the schema version set', () => {
    const { path, audit } = setup();
    expect(audit.database.pragma('journal_mode', { simple: true })).toBe('wal');
    expect(audit.database.pragma('user_version', { simple: true })).toBe(SCHEMA_VERSION);
    const tables = (
      audit.database.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as {
        name: string;
      }[]
    ).map((r) => r.name);
    expect(tables.sort()).toEqual(['detections', 'events', 'pins']);
    expect(path).toMatch(/nested/); // parent directories are created
  });

  it('records a request and its response with method, tool, rpc id and latency', async () => {
    const s = setup();
    s.send({
      jsonrpc: '2.0',
      id: 'c1',
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'hi' } },
    });
    await s.reply();
    const [req, res] = s.rows();
    expect(req).toMatchObject({
      session_id: 'sess-1',
      server: 'fake',
      direction: 'client_to_server',
      kind: 'request',
      rpc_id: '"c1"',
      method: 'tools/call',
      tool: 'echo',
      decision: 'forwarded',
    });
    expect(res).toMatchObject({
      direction: 'server_to_client',
      kind: 'result',
      rpc_id: '"c1"',
      method: 'tools/call',
      tool: 'echo',
    });
    expect(res?.latency_ms).toBeGreaterThan(0);
    expect(JSON.parse(res?.payload ?? 'null')).toMatchObject({
      result: { content: [{ text: 'hi' }] },
    });
  });

  it('redacts secrets in both directions before storing, and records what it redacted', async () => {
    const s = setup();
    s.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: `my token is ${FAKE_GHP}` } },
    });
    await s.reply();
    const rows = s.rows();
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.payload).not.toContain(FAKE_GHP);
      expect(row.payload).toContain('[REDACTED:github_token]');
      expect(JSON.parse(row.redactions ?? '{}')).toEqual({ github_token: 1 });
    }
    s.audit.close();
    // The secret is not on disk anywhere, WAL file included.
    for (const f of readdirSync(join(s.dir, 'nested'))) {
      expect(readFileSync(join(s.dir, 'nested', f)).includes(FAKE_GHP)).toBe(false);
    }
  });

  it('links notifications to their request', async () => {
    const s = setup();
    s.send({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'x' }, _meta: { progressToken: 'p' } },
    });
    await s.reply();
    await s.reply();
    await s.reply();
    const progress = s.rows().filter((r) => r.method === 'notifications/progress');
    expect(progress).toHaveLength(2);
    expect(progress.map((r) => r.rpc_id)).toEqual(['7', '7']);
    expect(progress.map((r) => r.tool)).toEqual(['echo', 'echo']);
  });

  it('records rejected lines, redacted, with the reason', async () => {
    const s = setup();
    s.send(`{"broken": "${FAKE_GHP}"`);
    await s.reply();
    const [row] = s.rows();
    expect(row).toMatchObject({ kind: 'invalid', decision: 'rejected', reason: 'parse error' });
    expect(row?.payload).not.toContain(FAKE_GHP);
  });

  it('stores no payload when log_payloads is none', async () => {
    const s = setup('none');
    s.send({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    await s.reply();
    expect(s.rows().map((r) => [r.method, r.payload])).toEqual([
      ['tools/list', null],
      ['tools/list', null],
    ]);
  });

  it('truncates long strings unless log_payloads is full (still redacted)', async () => {
    const long = 'x'.repeat(100);
    const truncated = setup('redacted', 10);
    truncated.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: long } },
    });
    await truncated.reply();
    expect(truncated.rows()[0]?.payload).toContain('[TRUNCATED 90 chars]');

    const full = setup('full', 10);
    full.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: `${long} ${FAKE_GHP}` } },
    });
    await full.reply();
    const payload = full.rows()[0]?.payload ?? '';
    expect(payload).toContain(long);
    expect(payload).not.toContain(FAKE_GHP);
  });

  it('writes one row per message of a legacy batch', async () => {
    const s = setup();
    s.send(
      '[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":4,"method":"tools/list"}]',
    );
    await s.reply();
    expect(s.rows().map((r) => r.kind)).toEqual(['notification', 'request', 'result']);
  });

  it('refuses a database from a newer schema', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfw-audit-'));
    const path = join(dir, 'audit.db');
    const db = new Database(path);
    db.pragma(`user_version = ${SCHEMA_VERSION + 1}`);
    db.close();
    expect(() =>
      AuditLogger.open({ path, sessionId: 's', server: 'x', logPayloads: 'redacted' }),
    ).toThrow(/newer/);
  });

  it('ignores events after close instead of throwing', () => {
    const { audit } = setup();
    audit.close();
    expect(() => {
      audit.record({
        from: 'client',
        raw: '',
        messages: [],
        related: [],
        action: 'rejected',
        reason: 'x',
        at: 1,
      });
    }).not.toThrow();
  });
});
