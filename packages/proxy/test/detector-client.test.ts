import { createServer } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { DetectorClient, DetectorError, type ScanInput } from '../src/detector/client.js';
import { startFakeDetector, type FakeDetector } from './fake-detector.js';

let fake: FakeDetector;
beforeAll(async () => {
  fake = await startFakeDetector();
});
afterAll(async () => {
  await fake.close();
});
beforeEach(() => {
  fake.mode = 'ok';
  fake.requests.length = 0;
});

const input = (texts: string[], tool = 'fetch'): ScanInput => ({
  source: { server: 'web', tool, kind: 'tool_result' },
  texts,
});

const client = (
  extra: Partial<ConstructorParameters<typeof DetectorClient>[0]> = {},
): DetectorClient =>
  new DetectorClient({ url: fake.url, maxTier: 3, minTier: 1, deadlineMs: 50, ...extra });

describe('DetectorClient', () => {
  it('sends the contract request and parses the verdict', async () => {
    const c = client();
    const v = await c.scan(input(['hello', 'please TEST-REDACT now']));
    expect(v).toMatchObject({ score: 0.8, label: 'injection', tierReached: 1, cached: false });
    // Segments are joined with "\n"; the span indexes the joined text.
    expect(v.spans).toEqual([{ start: 13, end: 24, rule: 'test-redact', score: 0.8 }]);
    expect(fake.requests[0]?.source).toEqual({ server: 'web', tool: 'fetch', kind: 'tool_result' });
    expect(fake.requests[0]?.content).toEqual([
      { type: 'text', text: 'hello\nplease TEST-REDACT now' },
    ]);
    c.close();
  });

  it('keeps the connection alive across requests', async () => {
    const c = client({ cacheSize: 0 });
    const before = fake.connections;
    for (let i = 0; i < 5; i++) await c.scan(input([`text ${String(i)}`]));
    expect(fake.connections - before).toBe(1);
    c.close();
  });

  it('caches verdicts by content and source, least recently used out first', async () => {
    const c = client({ cacheSize: 2 });
    await c.scan(input(['a']));
    expect((await c.scan(input(['a']))).cached).toBe(true);
    expect(c.requests).toBe(1);
    await c.scan(input(['a'], 'other_tool')); // another source is another key
    expect(c.requests).toBe(2);
    await c.scan(input(['a'])); // refresh "a"
    await c.scan(input(['b'])); // evicts (a, other_tool)
    expect(c.requests).toBe(3);
    await c.scan(input(['a']));
    expect(c.requests).toBe(3);
    await c.scan(input(['a'], 'other_tool'));
    expect(c.requests).toBe(4);
    // Segment boundaries are part of the key: ["ab"] is not ["a", "b"].
    await c.scan(input(['a', 'b']));
    await c.scan(input(['ab']));
    expect(c.requests).toBe(6);
    c.close();
  });

  it.each([
    ['http500', /HTTP 500/],
    ['garbage', /not JSON/],
    ['wrong-id', /request_id does not match/],
    ['bad-span', /span outside/],
    ['tier0', /stopped at tier 0 \(min_tier is 1\)/],
  ] as const)('fails with a DetectorError on %s, and does not cache it', async (mode, message) => {
    fake.mode = mode;
    const c = client();
    await expect(c.scan(input(['x']))).rejects.toThrow(message);
    await expect(c.scan(input(['x']))).rejects.toBeInstanceOf(DetectorError);
    expect(c.requests).toBe(2);
    c.close();
  });

  it('times out', async () => {
    fake.mode = 'hang';
    const c = client({ timeoutMs: 100 });
    const started = Date.now();
    await expect(c.scan(input(['x']))).rejects.toThrow(/no answer within 100 ms/);
    expect(Date.now() - started).toBeLessThan(2000);
    c.close();
  });

  it('fails when the detector is unreachable', async () => {
    const port = await new Promise<number>((resolve) => {
      const s = createServer();
      s.listen(0, '127.0.0.1', () => {
        const p = (s.address() as { port: number }).port;
        s.close(() => {
          resolve(p);
        });
      });
    });
    const c = new DetectorClient({
      url: `http://127.0.0.1:${String(port)}`,
      maxTier: 3,
      minTier: 1,
      deadlineMs: 50,
    });
    await expect(c.scan(input(['x']))).rejects.toThrow(/unreachable/);
    await expect(c.health()).rejects.toBeInstanceOf(DetectorError);
    c.close();
  });

  it('refuses content over max_scan_chars without sending it', async () => {
    const c = client({ maxScanChars: 10 });
    await expect(c.scan(input(['12345', '67890']))).rejects.toThrow(/exceeds max_scan_chars/);
    expect(fake.requests).toHaveLength(0);
    c.close();
  });

  it('scans long content in overlapping windows and maps spans back', async () => {
    const c = client({ windowChars: 100, overlapChars: 20 });
    const text = `${'a'.repeat(90)}TEST-INJECT${'b'.repeat(300)}TEST-REDACT`;
    const v = await c.scan(input([text]));
    expect(fake.requests.length).toBeGreaterThan(1);
    expect(fake.requests.every((r) => (r.content[0]?.text.length ?? 0) <= 100)).toBe(true);
    // The first marker (90..101) straddles the first window's end at 100: the overlap catches it.
    expect(v.score).toBe(0.97);
    for (const s of v.spans) expect(text.slice(s.start, s.end)).toMatch(/^TEST-(INJECT|REDACT)$/);
    expect(new Set(v.spans.map((s) => s.rule))).toEqual(new Set(['test-inject', 'test-redact']));
    c.close();
  });

  it('reports the ready tiers', async () => {
    const c = client();
    await expect(c.health()).resolves.toEqual({ tiersReady: [0, 1] });
    c.close();
  });
});
