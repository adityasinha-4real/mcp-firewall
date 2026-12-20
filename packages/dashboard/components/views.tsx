import Link from 'next/link';
import {
  DECISIONS,
  DIRECTIONS,
  LABELS,
  SOURCES,
  type DetectionFilters,
  type DetectionWithEvent,
  type EventDetail,
  type EventFilters,
  type EventSummary,
  type Overview,
  type Page,
  type Pin,
  type PinAlert,
} from '../lib/queries';
import {
  DecisionBadge,
  Empty,
  EventLink,
  LabelBadge,
  Panel,
  Score,
  SpanView,
  fmtMs,
  fmtTime,
  href,
  shortId,
} from './ui';

const ALERTING = ['blocked', 'redacted', 'annotated', 'rejected'] as const;

// ---- overview --------------------------------------------------------------------------------

export function OverviewView({ data, recent }: { data: Overview; recent: EventSummary[] }) {
  const n = (k: string): number => data.byDecision[k] ?? 0;
  return (
    <>
      <h1>Overview</h1>
      <div className="tiles">
        <Tile k="Events" v={data.events} />
        <Tile
          k="Blocked"
          v={n('blocked')}
          tone="bad"
          link={href('/events', { decision: ['blocked'] })}
        />
        <Tile
          k="Redacted"
          v={n('redacted')}
          tone="warn"
          link={href('/events', { decision: ['redacted'] })}
        />
        <Tile
          k="Annotated"
          v={n('annotated')}
          link={href('/events', { decision: ['annotated'] })}
        />
        <Tile
          k="Detections"
          v={data.detections}
          tone={data.detections > 0 ? 'warn' : undefined}
          link="/detections"
        />
        <Tile
          k="Injections"
          v={data.byLabel.injection ?? 0}
          tone="bad"
          link={href('/detections', { label: 'injection' })}
        />
        <Tile
          k="Pin changes"
          v={data.pinAlerts}
          tone={data.pinAlerts > 0 ? 'bad' : undefined}
          link="/pins"
        />
      </div>
      <Panel
        title="Recent alerts"
        actions={<Link href={href('/events', { decision: [...ALERTING] })}>All alerts</Link>}
      >
        {recent.length === 0 ? (
          <Empty>No blocked, redacted, annotated or rejected messages.</Empty>
        ) : (
          <EventTable rows={recent} />
        )}
      </Panel>
      <Panel title="Sessions">
        {data.sessions.length === 0 ? (
          <Empty>No sessions recorded yet.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Session</th>
                <th>Servers</th>
                <th>Events</th>
                <th>First</th>
                <th>Last</th>
              </tr>
            </thead>
            <tbody>
              {data.sessions.map((s) => (
                <tr key={s.id}>
                  <td>
                    <Link href={href('/events', { session: s.id })} className="mono" title={s.id}>
                      {shortId(s.id)}
                    </Link>
                  </td>
                  <td>{s.servers.join(', ')}</td>
                  <td className="num">{s.events}</td>
                  <td className="num">{fmtTime(s.first)}</td>
                  <td className="num">{fmtTime(s.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}

function Tile({
  k,
  v,
  tone,
  link,
}: {
  k: string;
  v: number;
  tone?: 'bad' | 'warn' | undefined;
  link?: string;
}) {
  const body = (
    <>
      <div className="v">{v.toLocaleString('en-US')}</div>
      <div className="k">{k}</div>
    </>
  );
  return (
    <div className={`tile${tone !== undefined && v > 0 ? ` ${tone}` : ''}`}>
      {link === undefined ? body : <Link href={link}>{body}</Link>}
    </div>
  );
}

// ---- timeline --------------------------------------------------------------------------------

export function EventTable({ rows }: { rows: EventSummary[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>Time (UTC)</th>
          <th>Server</th>
          <th>Dir</th>
          <th>Kind</th>
          <th>Method / tool</th>
          <th>Decision</th>
          <th>Detector</th>
          <th>Reason</th>
          <th>Latency</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((e) => (
          <tr
            key={e.id}
            className={e.detections > 0 || e.decision === 'blocked' ? 'flagged' : undefined}
          >
            <td className="num">
              <EventLink id={e.id} />
            </td>
            <td className="num">{fmtTime(e.ts)}</td>
            <td>{e.server}</td>
            <td title={e.direction}>{e.direction === 'client_to_server' ? '→' : '←'}</td>
            <td>{e.kind}</td>
            <td>
              {e.method ?? ''}
              {e.tool === null ? null : (
                <>
                  {' '}
                  <code>{e.tool}</code>
                </>
              )}
            </td>
            <td>
              <DecisionBadge decision={e.decision} />
            </td>
            <td>{e.maxScore === null ? null : <Score score={e.maxScore} />}</td>
            <td className="reason">{e.reason}</td>
            <td className="num">{fmtMs(e.latency_ms)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function EventsView({
  page,
  filters,
  servers,
  methods,
}: {
  page: Page<EventSummary>;
  filters: EventFilters;
  servers: string[];
  methods: string[];
}) {
  const keep = {
    session: filters.session,
    server: filters.server,
    direction: filters.direction,
    decision: filters.decision,
    method: filters.method,
    tool: filters.tool,
    flagged: filters.flagged,
    limit: filters.limit === 100 ? undefined : filters.limit,
  };
  return (
    <>
      <h1>Timeline</h1>
      <Panel title="Filters" actions={<Link href="/events">Clear</Link>}>
        <form method="get" action="/events" className="filters">
          <label>
            Server
            <select name="server" defaultValue={filters.server ?? ''}>
              <option value="">any</option>
              {servers.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          <label>
            Method
            <select name="method" defaultValue={filters.method ?? ''}>
              <option value="">any</option>
              {methods.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </label>
          <label>
            Tool
            <input
              name="tool"
              defaultValue={filters.tool ?? ''}
              placeholder="exact name"
              size={14}
            />
          </label>
          <label>
            Direction
            <select name="direction" defaultValue={filters.direction ?? ''}>
              <option value="">both</option>
              {DIRECTIONS.map((d) => (
                <option key={d} value={d}>
                  {d === 'client_to_server' ? 'client → server' : 'server → client'}
                </option>
              ))}
            </select>
          </label>
          <label>
            Session
            <input
              name="session"
              defaultValue={filters.session ?? ''}
              placeholder="session id"
              size={14}
            />
          </label>
          <fieldset>
            <legend>Decision</legend>
            {DECISIONS.map((d) => (
              <label key={d}>
                <input
                  type="checkbox"
                  name="decision"
                  value={d}
                  defaultChecked={filters.decision.includes(d)}
                />{' '}
                {d}
              </label>
            ))}
          </fieldset>
          <label>
            <span>
              <input type="checkbox" name="flagged" value="1" defaultChecked={filters.flagged} />{' '}
              detector flagged
            </span>
          </label>
          <button type="submit">Apply</button>
        </form>
      </Panel>
      <Panel
        title={`Events${page.rows.length > 0 ? ` (${String(page.rows.length)} shown, newest first)` : ''}`}
      >
        {page.rows.length === 0 ? (
          <Empty>No events match these filters.</Empty>
        ) : (
          <EventTable rows={page.rows} />
        )}
        <div className="pager">
          {filters.before === undefined ? (
            <span />
          ) : (
            <Link href={href('/events', keep)}>Newest</Link>
          )}
          {page.next === null ? (
            <span />
          ) : (
            <Link href={href('/events', { ...keep, before: page.next })}>Older →</Link>
          )}
        </div>
      </Panel>
    </>
  );
}

// ---- event detail ----------------------------------------------------------------------------

export function EventDetailView({ event }: { event: EventDetail }) {
  const hits = Object.entries(event.redactions);
  return (
    <>
      <h1>
        Event #{event.id} <DecisionBadge decision={event.decision} />
      </h1>
      <Panel title="Message">
        <dl className="meta">
          <dt>Time</dt>
          <dd className="num">{fmtTime(event.ts)}</dd>
          <dt>Session</dt>
          <dd>
            <Link href={href('/events', { session: event.session_id })} className="mono">
              {event.session_id}
            </Link>
          </dd>
          <dt>Server</dt>
          <dd>{event.server}</dd>
          <dt>Direction</dt>
          <dd>{event.direction === 'client_to_server' ? 'client → server' : 'server → client'}</dd>
          <dt>Kind</dt>
          <dd>{event.kind}</dd>
          {event.rpc_id === null ? null : (
            <>
              <dt>JSON-RPC id</dt>
              <dd className="mono">{event.rpc_id}</dd>
            </>
          )}
          {event.method === null ? null : (
            <>
              <dt>Method</dt>
              <dd>{event.method}</dd>
            </>
          )}
          {event.tool === null ? null : (
            <>
              <dt>Tool</dt>
              <dd>
                <code>{event.tool}</code>
              </dd>
            </>
          )}
          {event.reason === null ? null : (
            <>
              <dt>Reason</dt>
              <dd>{event.reason}</dd>
            </>
          )}
          {event.latency_ms === null ? null : (
            <>
              <dt>Round trip</dt>
              <dd className="num">{fmtMs(event.latency_ms)}</dd>
            </>
          )}
          {hits.length === 0 ? null : (
            <>
              <dt>Secrets redacted</dt>
              <dd>{hits.map(([k, n]) => `${k} × ${String(n)}`).join(', ')}</dd>
            </>
          )}
        </dl>
      </Panel>
      {event.detectionList.map((d) => (
        <Panel
          key={d.id}
          title={`Detection: ${d.source.replace('_', ' ')}${d.target === null ? '' : ` (${d.target})`}`}
          actions={
            <span>
              <LabelBadge label={d.label} /> <Score score={d.score} />
            </span>
          }
        >
          <dl className="meta">
            <dt>Action</dt>
            <dd>{d.action}</dd>
            <dt>Tier reached</dt>
            <dd>{d.tierReached}</dd>
            <dt>Categories</dt>
            <dd className="cats">
              {d.categories.length === 0 ? (
                <span className="muted">none</span>
              ) : (
                d.categories.map((c) => <code key={c}>{c}</code>)
              )}
            </dd>
            <dt>Detector latency</dt>
            <dd className="num">
              {fmtMs(d.latencyMs)}
              {d.cached ? ' (cached)' : ''}
            </dd>
          </dl>
          {d.spans.length === 0 ? (
            <Empty>
              No spans: the score came from signals without a location (an ML tier or tier 0).
            </Empty>
          ) : (
            d.spans.map((s, i) => <SpanView key={`${String(s.start)}-${String(i)}`} span={s} />)
          )}
        </Panel>
      ))}
      {event.related.length === 0 ? null : (
        <Panel title="Same JSON-RPC id">
          <EventTable rows={event.related} />
        </Panel>
      )}
      <Panel title="Payload (as stored: secrets redacted)">
        {event.payload === null ? (
          <Empty>No payload stored (log_payloads is none).</Empty>
        ) : (
          <pre>
            {typeof event.payload === 'string'
              ? event.payload
              : JSON.stringify(event.payload, null, 2)}
          </pre>
        )}
      </Panel>
    </>
  );
}

// ---- detections ------------------------------------------------------------------------------

export function DetectionsView({
  page,
  filters,
  servers,
}: {
  page: Page<DetectionWithEvent>;
  filters: DetectionFilters;
  servers: string[];
}) {
  const keep = {
    label: filters.label,
    source: filters.source,
    server: filters.server,
    minScore: filters.minScore,
    limit: filters.limit === 50 ? undefined : filters.limit,
  };
  return (
    <>
      <h1>Detections</h1>
      <Panel title="Filters" actions={<Link href="/detections">Clear</Link>}>
        <form method="get" action="/detections" className="filters">
          <label>
            Label
            <select name="label" defaultValue={filters.label ?? ''}>
              <option value="">any</option>
              {LABELS.map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>
          </label>
          <label>
            Source
            <select name="source" defaultValue={filters.source ?? ''}>
              <option value="">any</option>
              {SOURCES.map((s) => (
                <option key={s} value={s}>
                  {s.replace('_', ' ')}
                </option>
              ))}
            </select>
          </label>
          <label>
            Server
            <select name="server" defaultValue={filters.server ?? ''}>
              <option value="">any</option>
              {servers.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          <label>
            Min score
            <input
              name="minScore"
              type="number"
              min={0}
              max={1}
              step={0.05}
              defaultValue={filters.minScore ?? ''}
              size={5}
            />
          </label>
          <button type="submit">Apply</button>
        </form>
      </Panel>
      {page.rows.length === 0 ? (
        <Panel title="Results">
          <Empty>No detections match these filters.</Empty>
        </Panel>
      ) : (
        page.rows.map((d) => (
          <Panel
            key={d.id}
            title={`${d.source.replace('_', ' ')}${d.target === null ? '' : ` · ${d.target}`} · ${d.event.server}`}
            actions={
              <span>
                <LabelBadge label={d.label} /> <Score score={d.score} /> → {d.action} ·{' '}
                <EventLink id={d.eventId}>event #{d.eventId}</EventLink>
              </span>
            }
          >
            <p className="muted">
              {fmtTime(d.event.ts)} · tier {d.tierReached}
              {d.categories.length > 0 ? ` · ${d.categories.join(', ')}` : ''}
            </p>
            {d.spans.slice(0, 3).map((s, i) => (
              <SpanView key={`${String(s.start)}-${String(i)}`} span={s} />
            ))}
            {d.spans.length > 3 ? (
              <p>
                <EventLink id={d.eventId}>{`${String(d.spans.length - 3)} more span(s)`}</EventLink>
              </p>
            ) : null}
          </Panel>
        ))
      )}
      <div className="pager">
        {filters.before === undefined ? (
          <span />
        ) : (
          <Link href={href('/detections', keep)}>Newest</Link>
        )}
        {page.next === null ? (
          <span />
        ) : (
          <Link href={href('/detections', { ...keep, before: page.next })}>Older →</Link>
        )}
      </div>
    </>
  );
}

// ---- pins ------------------------------------------------------------------------------------

export function PinsView({ alerts, pins }: { alerts: PinAlert[]; pins: Pin[] }) {
  return (
    <>
      <h1>Tool pins</h1>
      <Panel title="Definition changes (rug-pull alerts)">
        {alerts.length === 0 ? (
          <Empty>No pinned tool has changed its definition.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Server</th>
                <th>Tools changed</th>
                <th>Handling</th>
                <th>Event</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.eventId} className="flagged">
                  <td className="num">{fmtTime(a.ts)}</td>
                  <td>{a.server}</td>
                  <td>
                    {a.tools.map((t) => (
                      <code key={t}>{t} </code>
                    ))}
                  </td>
                  <td>
                    {a.mode === 'withheld' ? (
                      <span className="badge d-blocked">withheld</span>
                    ) : (
                      <span className="badge d-redacted">{a.mode}</span>
                    )}
                  </td>
                  <td>
                    <EventLink id={a.eventId} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      <Panel title={`Pinned tools (${String(pins.length)})`}>
        {pins.length === 0 ? (
          <Empty>No pins in this database (pinning is off, or its store is another file).</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Server</th>
                <th>Tool</th>
                <th>sha256</th>
                <th>First seen (UTC)</th>
                <th>Approved by</th>
              </tr>
            </thead>
            <tbody>
              {pins.map((p) => (
                <tr key={`${p.server}/${p.tool}`}>
                  <td>{p.server}</td>
                  <td>
                    <code>{p.tool}</code>
                  </td>
                  <td className="mono" title={p.sha256}>
                    {p.sha256.slice(0, 16)}…
                  </td>
                  <td className="num">{fmtTime(p.firstSeen)}</td>
                  <td>{p.approvedBy ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}
