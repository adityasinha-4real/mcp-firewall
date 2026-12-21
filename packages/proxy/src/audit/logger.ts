import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import Database from 'better-sqlite3';
import type { Detection } from '../inbound/inspect.js';
import type { ProxyEvent } from '../proxy/session.js';
import type { Message } from '../protocol/schemas.js';
import { PINS_SCHEMA } from '../pinning/store.js';
import { excerpts } from './excerpt.js';
import { redact, redactString, truncateStrings } from './redact.js';

/**
 * Audit trail in SQLite (WAL). Rows are queued and written in one transaction per tick, so
 * logging stays off the forwarding path. Every payload is redacted before it is stored, whatever
 * `log_payloads` says: `full` only turns off truncation.
 */

export type LogPayloads = 'none' | 'redacted' | 'full';

export interface AuditOptions {
  path: string;
  sessionId: string;
  server: string;
  logPayloads: LogPayloads;
  now?: () => number;
  /** Per-string cap for stored payloads (after redaction). */
  maxStringChars?: number;
  log?: (msg: string) => void;
}

export const SCHEMA_VERSION = 3;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS events (
  id          INTEGER PRIMARY KEY,
  ts          INTEGER NOT NULL,
  session_id  TEXT    NOT NULL,
  direction   TEXT    NOT NULL CHECK (direction IN ('client_to_server', 'server_to_client')),
  server      TEXT    NOT NULL,
  kind        TEXT    NOT NULL CHECK (kind IN ('request', 'notification', 'result', 'error', 'invalid')),
  rpc_id      TEXT,
  method      TEXT,
  tool        TEXT,
  payload     TEXT,
  redactions  TEXT,
  decision    TEXT    NOT NULL,
  reason      TEXT,
  latency_ms  REAL
);
CREATE INDEX IF NOT EXISTS events_session_ts ON events (session_id, ts);
CREATE INDEX IF NOT EXISTS events_method ON events (method, tool);

${detectionsTable('detections')}
CREATE INDEX IF NOT EXISTS detections_event ON detections (event_id);

${PINS_SCHEMA}`;

/** v3 adds the server-request kinds (`sampling`, `elicitation`) to `source`. */
function detectionsTable(name: string): string {
  return `CREATE TABLE IF NOT EXISTS ${name} (
  id           INTEGER PRIMARY KEY,
  event_id     INTEGER NOT NULL REFERENCES events (id),
  source       TEXT    NOT NULL CHECK (source IN ('tool_result', 'tool_description', 'resource', 'prompt', 'sampling', 'elicitation')),
  target       TEXT,
  score        REAL    NOT NULL,
  label        TEXT    NOT NULL,
  tier_reached INTEGER NOT NULL,
  action       TEXT    NOT NULL,
  categories   TEXT    NOT NULL,
  spans        TEXT    NOT NULL,
  latency_ms   REAL,
  cached       INTEGER NOT NULL
);`;
}

export interface DetectionRow {
  source: Detection['kind'];
  target: string | null;
  score: number;
  label: string;
  tier_reached: number;
  action: string;
  /** JSON array of category names. */
  categories: string;
  /** JSON array of `Excerpt`s (audit/excerpt.ts). */
  spans: string;
  latency_ms: number | null;
  cached: 0 | 1;
}

type QueuedRow = EventRow & { detections?: DetectionRow[] };

export interface EventRow {
  ts: number;
  session_id: string;
  direction: 'client_to_server' | 'server_to_client';
  server: string;
  kind: Message['kind'] | 'invalid';
  rpc_id: string | null;
  method: string | null;
  tool: string | null;
  payload: string | null;
  redactions: string | null;
  decision: string;
  reason: string | null;
  latency_ms: number | null;
}

export class AuditLogger {
  private readonly db: Database.Database;
  private readonly insert: Database.Statement;
  private readonly insertDetection: Database.Statement;
  private readonly writeBatch: (rows: QueuedRow[]) => void;
  private queue: QueuedRow[] = [];
  private scheduled = false;
  private closed = false;
  private readonly maxStringChars: number;
  private readonly log: (msg: string) => void;

  private constructor(private readonly opts: AuditOptions) {
    if (opts.path !== ':memory:') mkdirSync(dirname(opts.path), { recursive: true });
    this.db = new Database(opts.path);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('synchronous = NORMAL');
    this.db.pragma('foreign_keys = ON');
    const version = this.db.pragma('user_version', { simple: true }) as number;
    if (version > SCHEMA_VERSION) {
      throw new Error(`audit db schema v${version} is newer than this proxy (v${SCHEMA_VERSION})`);
    }
    // v1 created a detections table that nothing wrote: replace it with the v2 shape.
    if (version === 1) this.db.exec('DROP TABLE IF EXISTS detections');
    // v2's CHECK on `source` rejects the server-request kinds: rebuild the table, keeping rows.
    if (version === 2) {
      this.db.transaction(() => {
        this.db.exec(detectionsTable('detections_v3'));
        this.db.exec('INSERT INTO detections_v3 SELECT * FROM detections');
        this.db.exec('DROP TABLE detections');
        this.db.exec('ALTER TABLE detections_v3 RENAME TO detections');
      })();
    }
    this.db.exec(SCHEMA);
    this.db.pragma(`user_version = ${SCHEMA_VERSION}`);
    this.insert = this.db.prepare(`
      INSERT INTO events (ts, session_id, direction, server, kind, rpc_id, method, tool,
                          payload, redactions, decision, reason, latency_ms)
      VALUES (@ts, @session_id, @direction, @server, @kind, @rpc_id, @method, @tool,
              @payload, @redactions, @decision, @reason, @latency_ms)`);
    this.insertDetection = this.db.prepare(`
      INSERT INTO detections (event_id, source, target, score, label, tier_reached, action,
                              categories, spans, latency_ms, cached)
      VALUES (@event_id, @source, @target, @score, @label, @tier_reached, @action,
              @categories, @spans, @latency_ms, @cached)`);
    this.writeBatch = this.db.transaction((rows: QueuedRow[]) => {
      for (const { detections, ...row } of rows) {
        const { lastInsertRowid } = this.insert.run(row);
        for (const d of detections ?? [])
          this.insertDetection.run({ ...d, event_id: lastInsertRowid });
      }
    });
    this.maxStringChars = opts.maxStringChars ?? 16 * 1024;
    this.log = opts.log ?? (() => undefined);
  }

  /** Open (creating if needed) the audit database. Throws if it cannot be opened. */
  static open(opts: AuditOptions): AuditLogger {
    return new AuditLogger(opts);
  }

  get database(): Database.Database {
    return this.db;
  }

  /** Queue the rows for one proxy event. Never throws. */
  record(event: ProxyEvent): void {
    if (this.closed) return;
    try {
      const rows: QueuedRow[] = this.rowsFor(event);
      for (const d of event.detections ?? []) {
        const row = rows[d.message];
        if (row !== undefined) (row.detections ??= []).push(this.detectionRow(d));
      }
      this.queue.push(...rows);
    } catch (err) {
      this.log(`audit: could not record an event: ${String(err)}`);
      return;
    }
    if (!this.scheduled) {
      this.scheduled = true;
      setImmediate(() => {
        this.flush();
      });
    }
  }

  /** Write everything queued so far. */
  flush(): void {
    this.scheduled = false;
    if (this.queue.length === 0 || this.closed) return;
    const rows = this.queue;
    this.queue = [];
    try {
      this.writeBatch(rows);
    } catch (err) {
      this.log(`audit: failed to write ${rows.length} event(s): ${String(err)}`);
    }
  }

  close(): void {
    if (this.closed) return;
    this.flush();
    this.closed = true;
    this.db.close();
  }

  private payload(value: unknown): { payload: string | null; redactions: string | null } {
    if (this.opts.logPayloads === 'none') return { payload: null, redactions: null };
    const { value: clean, hits } = redact(value);
    const stored =
      this.opts.logPayloads === 'full' ? clean : truncateStrings(clean, this.maxStringChars);
    return {
      payload: JSON.stringify(stored),
      redactions: Object.keys(hits).length === 0 ? null : JSON.stringify(hits),
    };
  }

  private detectionRow(d: Detection): DetectionRow {
    const v = d.verdict;
    return {
      source: d.kind,
      target: d.target ?? null,
      score: v.score,
      label: v.label,
      tier_reached: v.tierReached,
      action: d.action,
      categories: JSON.stringify(v.categories),
      // Excerpts are payload content: redacted always, omitted when payloads are not logged.
      spans: JSON.stringify(excerpts(d.text, v.spans, this.opts.logPayloads !== 'none')),
      latency_ms: v.latencyMs,
      cached: v.cached ? 1 : 0,
    };
  }

  rowsFor(event: ProxyEvent): EventRow[] {
    const base = {
      ts: event.at,
      session_id: this.opts.sessionId,
      direction:
        event.from === 'client' ? ('client_to_server' as const) : ('server_to_client' as const),
      server: this.opts.server,
      decision: event.action,
      reason: event.reason ?? null,
    };

    if (event.action === 'rejected') {
      const hits: Record<string, number> = {};
      const text = this.opts.logPayloads === 'none' ? null : redactString(event.raw, hits);
      const stored =
        text === null || this.opts.logPayloads === 'full'
          ? text
          : truncateStrings(text, this.maxStringChars);
      return [
        {
          ...base,
          kind: 'invalid',
          rpc_id: null,
          method: null,
          tool: null,
          payload: stored === null ? null : JSON.stringify(stored),
          redactions: Object.keys(hits).length === 0 ? null : JSON.stringify(hits),
          latency_ms: null,
        },
      ];
    }

    return event.messages.map((m, i) => {
      const related = event.related[i];
      const own = m.kind === 'request' || m.kind === 'notification' ? m.message.method : null;
      const id =
        m.kind === 'request' || m.kind === 'result' || m.kind === 'error'
          ? m.message.id
          : related?.id;
      const tool =
        m.kind === 'request' && m.message.method === 'tools/call'
          ? toolOf(m.message.params)
          : related?.tool;
      const isResponse = m.kind === 'result' || m.kind === 'error';
      return {
        ...base,
        kind: m.kind,
        rpc_id: id === undefined || id === null ? null : JSON.stringify(id),
        method: own ?? related?.method ?? null,
        tool: tool ?? null,
        ...this.payload(m.message),
        latency_ms: isResponse && related !== undefined ? event.at - related.sentAt : null,
      };
    });
  }
}

function toolOf(params: unknown): string | undefined {
  if (typeof params !== 'object' || params === null || Array.isArray(params)) return undefined;
  const name = (params as Record<string, unknown>).name;
  return typeof name === 'string' ? name : undefined;
}
