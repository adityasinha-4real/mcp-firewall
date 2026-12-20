import { DbError } from '../../components/ui';
import { PinsView } from '../../components/views';
import { load } from '../../lib/load';
import { listPinAlerts, listPins } from '../../lib/queries';

export const dynamic = 'force-dynamic';

export default function PinsPage() {
  const r = load((db) => ({ alerts: listPinAlerts(db), pins: listPins(db) }));
  return r.ok ? <PinsView {...r.data} /> : <DbError message={r.error} />;
}
