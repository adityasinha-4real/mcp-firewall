import Link from 'next/link';
import type { ReactNode } from 'react';
import type { StoredSpan } from '../lib/queries';

/** Times are shown in UTC, to the millisecond, so they line up with logs. */
export function fmtTime(ts: number): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime())
    ? String(ts)
    : d.toISOString().replace('T', ' ').replace('Z', ' UTC');
}

export function fmtMs(ms: number | null): string {
  if (ms === null) return '';
  return ms < 10 ? `${ms.toFixed(1)} ms` : `${Math.round(ms).toLocaleString('en-US')} ms`;
}

export const shortId = (id: string): string => (id.length > 8 ? id.slice(0, 8) : id);

/** A query string from filters, dropping empty values. */
export function href(
  path: string,
  params: Record<string, string | number | boolean | readonly string[] | undefined>,
): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === false || v === '') continue;
    if (Array.isArray(v)) for (const item of v as readonly string[]) q.append(k, item);
    else q.set(k, v === true ? '1' : String(v));
  }
  const s = q.toString();
  return s === '' ? path : `${path}?${s}`;
}

export function DecisionBadge({ decision }: { decision: string }) {
  return <span className={`badge d-${decision.replace(/[^a-z_]/gu, '')}`}>{decision}</span>;
}

export function LabelBadge({ label }: { label: string }) {
  return <span className={`badge l-${label.replace(/[^a-z_]/gu, '')}`}>{label}</span>;
}

export function Score({ score }: { score: number | null }) {
  if (score === null) return null;
  const pct = Math.round(Math.min(1, Math.max(0, score)) * 100);
  const level = score >= 0.75 ? 'high' : score >= 0.4 ? 'mid' : 'low';
  return (
    <span className="score" title={`score ${score.toFixed(3)}`}>
      <span className="score-bar" aria-hidden="true">
        <span className={`score-fill s-${level}`} style={{ width: `${String(pct)}%` }} />
      </span>
      <span className="num">{score.toFixed(2)}</span>
    </span>
  );
}

/** A detection span: the flagged text highlighted inside its context. */
export function SpanView({ span }: { span: StoredSpan }) {
  const where = `chars ${String(span.start)}–${String(span.end)}`;
  return (
    <figure className="span">
      <figcaption>
        <code>{span.rule}</code> <Score score={span.score} /> <span className="muted">{where}</span>
      </figcaption>
      {span.text === undefined ? (
        <p className="muted">No excerpt stored (payload logging is off): offsets only.</p>
      ) : (
        <pre className="excerpt">
          {span.before}
          <mark title={`${span.rule} (${span.score.toFixed(2)})`}>{span.text}</mark>
          {span.after}
        </pre>
      )}
    </figure>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function Panel({
  title,
  children,
  actions,
}: {
  title: string;
  children: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <section className="panel">
      <header className="panel-head">
        <h2>{title}</h2>
        {actions}
      </header>
      {children}
    </section>
  );
}

export function EventLink({ id, children }: { id: number; children?: ReactNode }) {
  return <Link href={`/events/${String(id)}`}>{children ?? `#${String(id)}`}</Link>;
}

export function DbError({ message }: { message: string }) {
  return (
    <section className="panel error">
      <h2>No audit database</h2>
      <p>{message}</p>
      <p className="muted">
        Run the proxy once to create it, or point the dashboard at one with{' '}
        <code>MCPFW_AUDIT_DB=/path/to/audit.db</code>.
      </p>
    </section>
  );
}
