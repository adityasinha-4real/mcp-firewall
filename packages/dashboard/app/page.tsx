import { DbError } from '../components/ui';
import { OverviewView } from '../components/views';
import { load } from '../lib/load';
import { listEvents, overview, parseEventFilters } from '../lib/queries';

export const dynamic = 'force-dynamic';

export default function Home() {
  const r = load((db) => ({
    data: overview(db),
    recent: listEvents(
      db,
      parseEventFilters({
        decision: ['blocked', 'redacted', 'annotated', 'rejected'],
        limit: '15',
      }),
    ).rows,
  }));
  return r.ok ? (
    <OverviewView data={r.data.data} recent={r.data.recent} />
  ) : (
    <DbError message={r.error} />
  );
}
