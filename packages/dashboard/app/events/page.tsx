import { DbError } from '../../components/ui';
import { EventsView } from '../../components/views';
import { load } from '../../lib/load';
import { listEvents, overview, parseEventFilters, type SearchParams } from '../../lib/queries';

export const dynamic = 'force-dynamic';

export default async function EventsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const filters = parseEventFilters(await searchParams);
  const r = load((db) => {
    const o = overview(db);
    return { page: listEvents(db, filters), servers: o.servers, methods: o.methods };
  });
  return r.ok ? <EventsView filters={filters} {...r.data} /> : <DbError message={r.error} />;
}
