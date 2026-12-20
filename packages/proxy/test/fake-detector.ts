import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * A scriptable stand-in for the detector service (docs/ARCHITECTURE.md#detector-api).
 *
 * Scores by markers in the text, so tests choose the outcome:
 * - `TEST-INJECT`   -> 0.97 (block), with a span over the marker
 * - `TEST-REDACT`   -> 0.80 (redact), with a span over the marker
 * - `TEST-SUSPECT`  -> 0.60 (annotate), with a span over the marker
 * - `TEST-NOSPAN`   -> 0.80 (redact) with no span (only tier 0 signals saw it)
 * - anything else   -> 0
 * `mode` switches it into failure modes.
 */
export interface FakeDetector {
  readonly url: string;
  readonly requests: { content: { text: string }[]; source: Record<string, unknown> }[];
  /** TCP connections accepted (keep-alive reuses them). */
  connections: number;
  mode: 'ok' | 'http500' | 'garbage' | 'wrong-id' | 'hang' | 'tier0' | 'bad-span';
  close(): Promise<void>;
}

const MARKERS: [string, number][] = [
  ['TEST-INJECT', 0.97],
  ['TEST-REDACT', 0.8],
  ['TEST-SUSPECT', 0.6],
];

export async function startFakeDetector(): Promise<FakeDetector> {
  const state: Omit<FakeDetector, 'url' | 'close'> = { requests: [], connections: 0, mode: 'ok' };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      if (req.url === '/healthz') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ status: 'ok', tiers_ready: [0, 1], version: 'fake' }));
        return;
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        request_id: string;
        content: { text: string }[];
        source: Record<string, unknown>;
      };
      state.requests.push({ content: body.content, source: body.source });
      if (state.mode === 'hang') return;
      if (state.mode === 'http500') {
        res.statusCode = 500;
        res.end('boom');
        return;
      }
      if (state.mode === 'garbage') {
        res.end('not json');
        return;
      }
      const text = body.content.map((c) => c.text).join('\n');
      let score = 0;
      const spans: { start: number; end: number; rule: string; score: number }[] = [];
      for (const [marker, s] of MARKERS) {
        for (let at = text.indexOf(marker); at >= 0; at = text.indexOf(marker, at + 1)) {
          spans.push({ start: at, end: at + marker.length, rule: marker.toLowerCase(), score: s });
          score = Math.max(score, s);
        }
      }
      if (text.includes('TEST-NOSPAN')) score = Math.max(score, 0.8);
      if (state.mode === 'bad-span')
        spans.push({ start: 0, end: text.length + 5, rule: 'x', score: 1 });
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          request_id: state.mode === 'wrong-id' ? 'nope' : body.request_id,
          score,
          label: score >= 0.75 ? 'injection' : score >= 0.4 ? 'suspicious' : 'benign',
          tier_reached: state.mode === 'tier0' ? 0 : 1,
          spans,
          categories: score > 0 ? ['instruction_override'] : [],
          latency_ms: 0.1,
        }),
      );
    });
  });
  server.on('connection', () => {
    state.connections++;
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return Object.assign(state, {
    url: `http://127.0.0.1:${String(port)}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  });
}
