import Link from 'next/link';

export default function NotFound() {
  return (
    <section className="panel">
      <h2>Not found</h2>
      <p>
        No such event. <Link href="/events">Back to the timeline</Link>.
      </p>
    </section>
  );
}
