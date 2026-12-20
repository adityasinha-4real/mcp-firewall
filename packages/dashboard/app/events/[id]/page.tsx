import { notFound } from 'next/navigation';
import { DbError } from '../../../components/ui';
import { EventDetailView } from '../../../components/views';
import { load } from '../../../lib/load';
import { getEvent } from '../../../lib/queries';

export const dynamic = 'force-dynamic';

export default async function EventPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const n = Number(id);
  if (!Number.isSafeInteger(n) || n < 1) notFound();
  const r = load((db) => getEvent(db, n));
  if (!r.ok) return <DbError message={r.error} />;
  if (r.data === undefined) notFound();
  return <EventDetailView event={r.data} />;
}
