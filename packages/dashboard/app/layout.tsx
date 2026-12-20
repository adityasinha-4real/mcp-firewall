import type { Metadata } from 'next';
import Link from 'next/link';
import type { ReactNode } from 'react';
import './globals.css';

export const metadata: Metadata = {
  title: 'MCP Firewall',
  description: 'Audit trail, policy decisions and injection alerts for MCP tool calls.',
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <header className="top">
          <Link href="/" className="brand">
            MCP Firewall
          </Link>
          <nav aria-label="Main">
            <Link href="/events">Timeline</Link>
            <Link href="/detections">Detections</Link>
            <Link href="/pins">Pins</Link>
          </nav>
          <span className="readonly" title="The dashboard opens the audit database read-only">
            read-only
          </span>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
