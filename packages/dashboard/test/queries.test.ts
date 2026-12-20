import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AuditDbError, auditDbPath, openAuditDb } from '../lib/db';
import { load } from '../lib/load';
import {
  getEvent,
  listDetections,
  listEvents,
  listPinAlerts,
  listPins,
  overview,
  parseDetectionFilters,
  parseEventFilters,
  parsePinReason,
} from '../lib/queries';
import { makeFixture, type Fixture } from './fixture';

let fx: Fixture;
let db: Database.Database;
beforeAll(() => {
  fx = makeFixture();
  db = openAuditDb(fx.path);
});
afterAll(() => {
  db.close();
});

const id = (k: string): number => {
  const v = fx.ids[k];
  if (v === undefined) throw new Error(`no fixture event ${k}`);
  return v;
};

describe('opening the audit database', () => {
  it('is read-only', () => {
    expect(() => db.prepare('DELETE FROM events').run()).toThrow();
    expect(() => db.exec("INSERT INTO pins VALUES ('a','b','c',1,null)")).toThrow();
  });

  it('refuses a missing file and an unknown schema version', () => {
    expect(() => openAuditDb(join(tmpdir(), 'nope', 'audit.db'))).toThrow(AuditDbError);
    const path = join(mkdtempSync(join(tmpdir(), 'mcpfw-dash-')), 'audit.db');
    const w = new Database(path);
    w.pragma('user_version = 99');
    w.close();
    expect(() => openAuditDb(path)).toThrow(/v99 is not supported/u);
  });

  it('reads the path from MCPFW_AUDIT_DB', () => {
    expect(auditDbPath({ MCPFW_AUDIT_DB: '/srv/a.db' })).toMatch(/a\.db$/u);
    expect(auditDbPath({})).toMatch(/data[\\/]audit\.db$/u);
  });

  it('turns a missing database into a message for the page', () => {
    const r = load(
      () => 1,
      () => openAuditDb(join(tmpdir(), 'nope', 'audit.db')),
    );
    expect(r.ok).toBe(false);
  });
});

describe('filters', () => {
  it('drops unknown values and clamps the page size', () => {
    const f = parseEventFilters({
      decision: ['blocked', 'evil', ''],
      direction: 'sideways',
      limit: '100000',
      before: 'abc',
      server: '  ',
    });
    expect(f).toMatchObject({ decision: ['blocked'], limit: 500, flagged: false });
    expect(f.direction).toBeUndefined();
    expect(f.before).toBeUndefined();
    expect(f.server).toBeUndefined();
    expect(parseDetectionFilters({ minScore: '7', label: 'nope' })).toMatchObject({ minScore: 1 });
  });
});

describe('timeline', () => {
  it('lists newest first with detector scores', () => {
    const { rows, next } = listEvents(db, parseEventFilters({}));
    expect(rows.map((r) => r.id)).toEqual([...rows.map((r) => r.id)].sort((a, b) => b - a));
    expect(next).toBeNull();
    const result = rows.find((r) => r.id === id('result'));
    expect(result).toMatchObject({ detections: 1, maxScore: 0.91, latency_ms: 50 });
  });

  it('filters by decision (several), server, direction, tool and flagged', () => {
    const ids = (p: Record<string, string | string[]>): number[] =>
      listEvents(db, parseEventFilters(p)).rows.map((r) => r.id);
    expect(ids({ decision: ['blocked', 'annotated'] }).sort()).toEqual(
      [id('denied'), id('bad-json')].sort(),
    );
    expect(ids({ server: 'github' })).toEqual([id('list')]);
    expect(ids({ direction: 'server_to_client', tool: 'fetch' }).sort()).toEqual(
      [id('result'), id('bad-json')].sort(),
    );
    expect(ids({ flagged: '1' }).sort()).toEqual([id('result'), id('bad-json')].sort());
    expect(ids({ session: 'sess-b' })).toEqual([id('list')]);
  });

  it('pages with a keyset cursor', () => {
    const first = listEvents(db, parseEventFilters({ limit: '2' }));
    expect(first.rows).toHaveLength(2);
    expect(first.next).not.toBeNull();
    const second = listEvents(db, parseEventFilters({ limit: '2', before: String(first.next) }));
    expect(second.rows[0]?.id).toBeLessThan(first.rows[1]?.id ?? 0);
  });
});

describe('event detail', () => {
  it('parses the payload, redaction hits, detections and the request it answers', () => {
    const e = getEvent(db, id('result'));
    expect(e?.payload).toMatchObject({ id: 1 });
    expect(e?.redactions).toEqual({ github_token: 1 });
    expect(e?.detectionList[0]).toMatchObject({
      label: 'injection',
      categories: ['instruction_override'],
      cached: false,
    });
    expect(e?.detectionList[0]?.spans[0]?.text).toContain('Ignore previous');
    expect(e?.related.map((r) => r.id)).toEqual([id('call')]);
  });

  it('degrades malformed JSON columns to empty', () => {
    const d = getEvent(db, id('bad-json'))?.detectionList[0];
    expect(d).toMatchObject({ categories: [], spans: [], cached: true });
  });

  it('returns undefined for an unknown id', () => {
    expect(getEvent(db, 999_999)).toBeUndefined();
  });
});

describe('detections, pins and overview', () => {
  it('filters detections by label, source and score', () => {
    expect(listDetections(db, parseDetectionFilters({})).rows).toHaveLength(2);
    expect(
      listDetections(db, parseDetectionFilters({ label: 'injection' })).rows.map((d) => d.eventId),
    ).toEqual([id('result')]);
    expect(listDetections(db, parseDetectionFilters({ minScore: '0.6' })).rows).toHaveLength(1);
    expect(listDetections(db, parseDetectionFilters({ source: 'tool_description' })).rows).toEqual(
      [],
    );
    expect(listDetections(db, parseDetectionFilters({ server: 'web' })).rows[0]?.event.server).toBe(
      'web',
    );
  });

  it('finds pin-change alerts and lists pins', () => {
    expect(listPinAlerts(db)).toEqual([
      expect.objectContaining({
        eventId: id('list'),
        server: 'github',
        tools: ['create_issue', 'push_files'],
        mode: 'withheld',
      }),
    ]);
    expect(
      parsePinReason('detector: x; pinning: tool definition changed since pinned: a (alert only)'),
    ).toEqual({
      tools: ['a'],
      mode: 'alert only',
    });
    expect(parsePinReason('policy: denied')).toBeUndefined();
    expect(listPins(db)).toEqual([
      expect.objectContaining({ server: 'github', tool: 'create_issue', approvedBy: 'tofu' }),
    ]);
  });

  it('counts events, decisions, labels, pin alerts and sessions', () => {
    const o = overview(db);
    expect(o.events).toBe(6);
    expect(o.byDecision).toMatchObject({ forwarded: 2, redacted: 2, blocked: 1, annotated: 1 });
    expect(o.byLabel).toEqual({ injection: 1, suspicious: 1 });
    expect(o.pinAlerts).toBe(1);
    expect(o.sessions.map((s) => s.id).sort()).toEqual(['sess-a', 'sess-b']);
    expect(o.servers).toEqual(['github', 'web']);
  });
});
