import type Database from 'better-sqlite3';
import { z } from 'zod';

/**
 * Read-only queries over the audit database (schema: docs/ARCHITECTURE.md#storage). Every row is
 * parsed with zod at this boundary; JSON columns are parsed too, and a malformed one degrades to
 * empty rather than breaking a page.
 */

export const DECISIONS = [
  'forwarded',
  'rejected',
  'blocked',
  'handled',
  'redacted',
  'annotated',
] as const;
export type Decision = (typeof DECISIONS)[number];
export const DIRECTIONS = ['client_to_server', 'server_to_client'] as const;
export const LABELS = ['benign', 'suspicious', 'injection'] as const;
export const SOURCES = [
  'tool_result',
  'tool_description',
  'resource',
  'prompt',
  'sampling',
  'elicitation',
] as const;

const EventRow = z.object({
  id: z.number().int(),
  ts: z.number(),
  session_id: z.string(),
  direction: z.enum(DIRECTIONS),
  server: z.string(),
  kind: z.string(),
  rpc_id: z.string().nullable(),
  method: z.string().nullable(),
  tool: z.string().nullable(),
  decision: z.string(),
  reason: z.string().nullable(),
  latency_ms: z.number().nullable(),
});
export type EventSummary = z.infer<typeof EventRow> & {
  detections: number;
  maxScore: number | null;
};

export const SpanSchema = z.object({
  start: z.number(),
  end: z.number(),
  rule: z.string(),
  score: z.number(),
  before: z.string().optional(),
  text: z.string().optional(),
  after: z.string().optional(),
});
export type StoredSpan = z.infer<typeof SpanSchema>;

const DetectionRow = z.object({
  id: z.number().int(),
  event_id: z.number().int(),
  source: z.string(),
  target: z.string().nullable(),
  score: z.number(),
  label: z.string(),
  tier_reached: z.number().int(),
  action: z.string(),
  categories: z.string(),
  spans: z.string(),
  latency_ms: z.number().nullable(),
  cached: z.number().int(),
});
export interface Detection {
  id: number;
  eventId: number;
  source: string;
  target: string | null;
  score: number;
  label: string;
  tierReached: number;
  action: string;
  categories: string[];
  spans: StoredSpan[];
  latencyMs: number | null;
  cached: boolean;
}

function parseJson<T>(text: string | null, schema: z.ZodType<T>, fallback: T): T {
  if (text === null) return fallback;
  try {
    const r = schema.safeParse(JSON.parse(text));
    return r.success ? r.data : fallback;
  } catch {
    return fallback;
  }
}

function toDetection(raw: unknown): Detection {
  const r = DetectionRow.parse(raw);
  return {
    id: r.id,
    eventId: r.event_id,
    source: r.source,
    target: r.target,
    score: r.score,
    label: r.label,
    tierReached: r.tier_reached,
    action: r.action,
    categories: parseJson(r.categories, z.array(z.string()), []),
    spans: parseJson(r.spans, z.array(SpanSchema), []),
    latencyMs: r.latency_ms,
    cached: r.cached === 1,
  };
}

/** Does the database have the v2 `detections` table (with `source`)? v1 had an unused stub. */
function hasDetections(db: Database.Database): boolean {
  const cols = db.prepare('PRAGMA table_info(detections)').all() as { name: string }[];
  return cols.some((c) => c.name === 'source');
}

function hasPins(db: Database.Database): boolean {
  return (
    db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pins'").get() !==
    undefined
  );
}

// ---- filters ---------------------------------------------------------------------------------

const one = z
  .union([z.string(), z.array(z.string())])
  .optional()
  .transform((v) => (Array.isArray(v) ? v[0] : v))
  .transform((v) => (v === undefined || v.trim() === '' ? undefined : v.trim()));
const many = z
  .union([z.string(), z.array(z.string())])
  .optional()
  .transform((v) => (v === undefined ? [] : (Array.isArray(v) ? v : [v]).filter((s) => s !== '')));
const int = (min: number, max: number) =>
  one.transform((v) => {
    if (v === undefined) return undefined;
    const n = Number(v);
    return Number.isInteger(n) ? Math.min(max, Math.max(min, n)) : undefined;
  });

export const EventFiltersSchema = z.object({
  session: one,
  server: one,
  direction: one.pipe(z.enum(DIRECTIONS).optional().catch(undefined)),
  decision: many.transform((v) =>
    v.filter((d): d is Decision => (DECISIONS as readonly string[]).includes(d)),
  ),
  method: one,
  tool: one,
  /** Only events with a detection. */
  flagged: one.transform((v) => v === '1' || v === 'on' || v === 'true'),
  /** Keyset cursor: events with a smaller id. */
  before: int(1, Number.MAX_SAFE_INTEGER),
  limit: int(1, 500).transform((v) => v ?? 100),
});
export type EventFilters = z.infer<typeof EventFiltersSchema>;
export type SearchParams = Record<string, string | string[] | undefined>;

export const parseEventFilters = (params: SearchParams): EventFilters =>
  EventFiltersSchema.parse(params);

// ---- events ----------------------------------------------------------------------------------

export interface Page<T> {
  rows: T[];
  /** Pass as `before` for the next (older) page. */
  next: number | null;
}

export function listEvents(db: Database.Database, f: EventFilters): Page<EventSummary> {
  const where: string[] = [];
  const args: Record<string, string | number> = {};
  const eq = (col: string, key: string, v: string | undefined): void => {
    if (v === undefined) return;
    where.push(`e.${col} = @${key}`);
    args[key] = v;
  };
  eq('session_id', 'session', f.session);
  eq('server', 'server', f.server);
  eq('direction', 'direction', f.direction);
  eq('method', 'method', f.method);
  eq('tool', 'tool', f.tool);
  if (f.decision.length > 0) {
    where.push(`e.decision IN (${f.decision.map((_, i) => `@d${String(i)}`).join(', ')})`);
    f.decision.forEach((d, i) => (args[`d${String(i)}`] = d));
  }
  if (f.before !== undefined) {
    where.push('e.id < @before');
    args.before = f.before;
  }
  const det = hasDetections(db);
  if (f.flagged) {
    where.push(
      det
        ? 'EXISTS (SELECT 1 FROM detections d WHERE d.event_id = e.id)'
        : "e.decision IN ('blocked', 'redacted', 'annotated')",
    );
  }
  const detCols = det
    ? `(SELECT COUNT(*) FROM detections d WHERE d.event_id = e.id) AS detections,
       (SELECT MAX(score) FROM detections d WHERE d.event_id = e.id) AS max_score`
    : '0 AS detections, NULL AS max_score';
  const sql = `
    SELECT e.id, e.ts, e.session_id, e.direction, e.server, e.kind, e.rpc_id, e.method, e.tool,
           e.decision, e.reason, e.latency_ms, ${detCols}
    FROM events e
    ${where.length > 0 ? `WHERE ${where.join(' AND ')}` : ''}
    ORDER BY e.id DESC
    LIMIT @limit`;
  const raw = db.prepare(sql).all({ ...args, limit: f.limit + 1 }) as Record<string, unknown>[];
  const rows = raw.slice(0, f.limit).map((r) => ({
    ...EventRow.parse(r),
    detections: z.number().parse(r.detections),
    maxScore: z.number().nullable().parse(r.max_score),
  }));
  const last = rows.at(-1);
  return { rows, next: raw.length > f.limit && last !== undefined ? last.id : null };
}

export interface EventDetail extends EventSummary {
  payload: unknown;
  /** Redaction hits by pattern name. */
  redactions: Record<string, number>;
  detectionList: Detection[];
  /** The other half of a request/response pair, and cancels or progress for the same id. */
  related: EventSummary[];
}

export function getEvent(db: Database.Database, id: number): EventDetail | undefined {
  const raw = db.prepare('SELECT * FROM events WHERE id = ?').get(id) as
    Record<string, unknown> | undefined;
  if (raw === undefined) return undefined;
  const e = EventRow.parse(raw);
  const payloadText = z.string().nullable().parse(raw.payload);
  let payload: unknown = null;
  if (payloadText !== null) {
    try {
      payload = JSON.parse(payloadText) as unknown;
    } catch {
      payload = payloadText;
    }
  }
  const detectionList = hasDetections(db)
    ? db
        .prepare('SELECT * FROM detections WHERE event_id = ? ORDER BY score DESC, id')
        .all(id)
        .map(toDetection)
    : [];
  const related =
    e.rpc_id === null
      ? []
      : listRelated(db, e.session_id, e.server, e.rpc_id).filter((r) => r.id !== e.id);
  return {
    ...e,
    detections: detectionList.length,
    maxScore: detectionList.length === 0 ? null : Math.max(...detectionList.map((d) => d.score)),
    payload,
    redactions: parseJson(
      z.string().nullable().parse(raw.redactions),
      z.record(z.string(), z.number()),
      {},
    ),
    detectionList,
    related,
  };
}

function listRelated(
  db: Database.Database,
  session: string,
  server: string,
  rpcId: string,
): EventSummary[] {
  const rows = db
    .prepare(
      `SELECT id, ts, session_id, direction, server, kind, rpc_id, method, tool, decision, reason, latency_ms
       FROM events WHERE session_id = ? AND server = ? AND rpc_id = ? ORDER BY id LIMIT 50`,
    )
    .all(session, server, rpcId);
  return rows.map((r) => ({ ...EventRow.parse(r), detections: 0, maxScore: null }));
}

// ---- detections ------------------------------------------------------------------------------

export const DetectionFiltersSchema = z.object({
  label: one.pipe(z.enum(LABELS).optional().catch(undefined)),
  source: one.pipe(z.enum(SOURCES).optional().catch(undefined)),
  server: one,
  minScore: one.transform((v) => {
    const n = v === undefined ? NaN : Number(v);
    return Number.isFinite(n) ? Math.min(1, Math.max(0, n)) : undefined;
  }),
  before: int(1, Number.MAX_SAFE_INTEGER),
  limit: int(1, 200).transform((v) => v ?? 50),
});
export type DetectionFilters = z.infer<typeof DetectionFiltersSchema>;
export const parseDetectionFilters = (params: SearchParams): DetectionFilters =>
  DetectionFiltersSchema.parse(params);

export interface DetectionWithEvent extends Detection {
  event: Pick<EventSummary, 'ts' | 'server' | 'session_id' | 'method' | 'tool' | 'decision'>;
}

export function listDetections(
  db: Database.Database,
  f: DetectionFilters,
): Page<DetectionWithEvent> {
  if (!hasDetections(db)) return { rows: [], next: null };
  const where: string[] = [];
  const args: Record<string, string | number> = {};
  if (f.label !== undefined) {
    where.push('d.label = @label');
    args.label = f.label;
  }
  if (f.source !== undefined) {
    where.push('d.source = @source');
    args.source = f.source;
  }
  if (f.server !== undefined) {
    where.push('e.server = @server');
    args.server = f.server;
  }
  if (f.minScore !== undefined) {
    where.push('d.score >= @minScore');
    args.minScore = f.minScore;
  }
  if (f.before !== undefined) {
    where.push('d.id < @before');
    args.before = f.before;
  }
  const raw = db
    .prepare(
      `SELECT d.*, e.ts AS e_ts, e.server AS e_server, e.session_id AS e_session, e.method AS e_method,
              e.tool AS e_tool, e.decision AS e_decision
       FROM detections d JOIN events e ON e.id = d.event_id
       ${where.length > 0 ? `WHERE ${where.join(' AND ')}` : ''}
       ORDER BY d.id DESC LIMIT @limit`,
    )
    .all({ ...args, limit: f.limit + 1 }) as Record<string, unknown>[];
  const rows = raw.slice(0, f.limit).map((r) => ({
    ...toDetection(r),
    event: {
      ts: z.number().parse(r.e_ts),
      server: z.string().parse(r.e_server),
      session_id: z.string().parse(r.e_session),
      method: z.string().nullable().parse(r.e_method),
      tool: z.string().nullable().parse(r.e_tool),
      decision: z.string().parse(r.e_decision),
    },
  }));
  const last = rows.at(-1);
  return { rows, next: raw.length > f.limit && last !== undefined ? last.id : null };
}

// ---- pins ------------------------------------------------------------------------------------

export interface PinAlert {
  eventId: number;
  ts: number;
  server: string;
  session: string;
  tools: string[];
  /** `withheld` (block mode) or `alert only`. */
  mode: 'withheld' | 'alert only' | 'unknown';
}

const PIN_REASON =
  /pinning: tool definition changed since pinned: (.+?) \((withheld|alert only)\)/u;

/** Parse the pinning part of an event reason (session.ts writes it). */
export function parsePinReason(reason: string): Pick<PinAlert, 'tools' | 'mode'> | undefined {
  const m = PIN_REASON.exec(reason);
  if (m === null) return undefined;
  const tools = (m[1] ?? '').split(', ').filter((t) => t !== '');
  const mode = m[2] === 'withheld' || m[2] === 'alert only' ? m[2] : 'unknown';
  return { tools, mode };
}

export function listPinAlerts(db: Database.Database, limit = 200): PinAlert[] {
  const rows = db
    .prepare(
      `SELECT id, ts, server, session_id, reason FROM events
       WHERE reason LIKE '%pinning: tool definition changed%' ORDER BY id DESC LIMIT ?`,
    )
    .all(limit) as { id: number; ts: number; server: string; session_id: string; reason: string }[];
  return rows.flatMap((r) => {
    const p = parsePinReason(r.reason);
    return p === undefined
      ? []
      : [{ eventId: r.id, ts: r.ts, server: r.server, session: r.session_id, ...p }];
  });
}

export interface Pin {
  server: string;
  tool: string;
  sha256: string;
  firstSeen: number;
  approvedBy: string | null;
}

export function listPins(db: Database.Database): Pin[] {
  if (!hasPins(db)) return [];
  const Row = z.object({
    server: z.string(),
    tool: z.string(),
    sha256: z.string(),
    first_seen: z.number(),
    approved_by: z.string().nullable(),
  });
  return db
    .prepare('SELECT server, tool, sha256, first_seen, approved_by FROM pins ORDER BY server, tool')
    .all()
    .map((raw) => {
      const r = Row.parse(raw);
      return {
        server: r.server,
        tool: r.tool,
        sha256: r.sha256,
        firstSeen: r.first_seen,
        approvedBy: r.approved_by,
      };
    });
}

// ---- overview --------------------------------------------------------------------------------

export interface Overview {
  events: number;
  byDecision: Record<string, number>;
  detections: number;
  byLabel: Record<string, number>;
  pinAlerts: number;
  sessions: { id: string; first: number; last: number; events: number; servers: string[] }[];
  servers: string[];
  methods: string[];
}

export function overview(db: Database.Database, since = 0): Overview {
  const counts = (sql: string, ...args: unknown[]): Record<string, number> =>
    Object.fromEntries(
      (db.prepare(sql).all(...args) as { k: string; n: number }[]).map((r) => [r.k, r.n]),
    );
  const byDecision = counts(
    'SELECT decision AS k, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY decision',
    since,
  );
  const byLabel = hasDetections(db)
    ? counts(
        'SELECT d.label AS k, COUNT(*) AS n FROM detections d JOIN events e ON e.id = d.event_id WHERE e.ts >= ? GROUP BY d.label',
        since,
      )
    : {};
  const pinAlerts = (
    db
      .prepare(
        "SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND reason LIKE '%pinning: tool definition changed%'",
      )
      .get(since) as { n: number }
  ).n;
  const sessions = (
    db
      .prepare(
        `SELECT session_id AS id, MIN(ts) AS first, MAX(ts) AS last, COUNT(*) AS events,
                GROUP_CONCAT(DISTINCT server) AS servers
         FROM events GROUP BY session_id ORDER BY last DESC LIMIT 20`,
      )
      .all() as {
      id: string;
      first: number;
      last: number;
      events: number;
      servers: string | null;
    }[]
  ).map((s) => ({
    ...s,
    servers: (s.servers ?? '')
      .split(',')
      .filter((x) => x !== '')
      .sort(),
  }));
  const distinct = (col: 'server' | 'method'): string[] =>
    (
      db
        .prepare(
          `SELECT DISTINCT ${col} AS v FROM events WHERE ${col} IS NOT NULL ORDER BY ${col} LIMIT 200`,
        )
        .all() as {
        v: string;
      }[]
    ).map((r) => r.v);
  return {
    events: Object.values(byDecision).reduce((a, b) => a + b, 0),
    byDecision,
    detections: Object.values(byLabel).reduce((a, b) => a + b, 0),
    byLabel,
    pinAlerts,
    sessions,
    servers: distinct('server'),
    methods: distinct('method'),
  };
}
