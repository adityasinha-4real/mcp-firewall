import { DbError } from '../../components/ui';
import { DetectionsView } from '../../components/views';
import { load } from '../../lib/load';
import {
  listDetections,
  overview,
  parseDetectionFilters,
  type SearchParams,
} from '../../lib/queries';

export const dynamic = 'force-dynamic';

export default async function DetectionsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const filters = parseDetectionFilters(await searchParams);
  const r = load((db) => ({ page: listDetections(db, filters), servers: overview(db).servers }));
  return r.ok ? <DetectionsView filters={filters} {...r.data} /> : <DbError message={r.error} />;
}
