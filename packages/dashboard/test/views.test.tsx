import type Database from 'better-sqlite3';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DbError, href } from '../components/ui';
import {
  DetectionsView,
  EventDetailView,
  EventsView,
  OverviewView,
  PinsView,
} from '../components/views';
import { openAuditDb } from '../lib/db';
import {
  getEvent,
  listDetections,
  listEvents,
  listPinAlerts,
  listPins,
  overview,
  parseDetectionFilters,
  parseEventFilters,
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

describe('views', () => {
  it('highlights a detection span and escapes the content', () => {
    const e = getEvent(db, fx.ids.result ?? 0);
    if (e === undefined) throw new Error('fixture event missing');
    const html = renderToStaticMarkup(<EventDetailView event={e} />);
    expect(html).toContain('Nice page. <mark');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).not.toContain('<script>');
    expect(html).toContain('github_token × 1');
    expect(html).toContain('instruction_override');
  });

  it('renders the timeline with the filters it was given', () => {
    const filters = parseEventFilters({ decision: ['blocked'], server: 'web' });
    const html = renderToStaticMarkup(
      <EventsView
        filters={filters}
        page={listEvents(db, filters)}
        servers={['github', 'web']}
        methods={[]}
      />,
    );
    expect(html).toMatch(
      /<input[^>]*value="blocked"[^>]*checked=""|<input[^>]*checked=""[^>]*value="blocked"/u,
    );
    expect(html).not.toMatch(/<input[^>]*value="redacted"[^>]*checked=""/u);
    expect(html).toContain('<option value="web" selected="">');
    expect(html).toContain('policy: tool not allowed');
    expect(html).not.toContain('Older');
  });

  it('renders the overview, detections and pins pages', () => {
    const o = renderToStaticMarkup(
      <OverviewView
        data={overview(db)}
        recent={listEvents(db, parseEventFilters({ flagged: '1' })).rows}
      />,
    );
    expect(o).toContain('Pin changes');
    expect(o).toContain('sess-a'.slice(0, 6));
    const filters = parseDetectionFilters({});
    const d = renderToStaticMarkup(
      <DetectionsView filters={filters} page={listDetections(db, filters)} servers={[]} />,
    );
    expect(d).toContain('injection');
    expect(d).toContain('<mark');
    const p = renderToStaticMarkup(<PinsView alerts={listPinAlerts(db)} pins={listPins(db)} />);
    expect(p).toContain('push_files');
    expect(p).toContain('withheld');
  });

  it('explains a missing database', () => {
    expect(renderToStaticMarkup(<DbError message="cannot open" />)).toContain('MCPFW_AUDIT_DB');
  });

  it('builds query strings without empty values', () => {
    expect(
      href('/events', {
        decision: ['blocked', 'redacted'],
        server: undefined,
        flagged: true,
        before: 5,
      }),
    ).toBe('/events?decision=blocked&decision=redacted&flagged=1&before=5');
    expect(href('/events', { server: '' })).toBe('/events');
  });
});
