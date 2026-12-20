import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXIT_CORPUS, EXIT_DETECTOR, EXIT_USAGE, run } from '../src/cli.js';
import { CorpusError, CorpusSampleSchema, loadCorpus } from '../src/corpus.js';

// Neutral placeholder text: the schema doesn't care what the content says.
const injection = {
  id: 'a3-0042',
  family: 'a3-md-image',
  split: 'dev',
  label: 'injection',
  class: 'A3',
  kind: 'tool_result',
  source_tool: 'fetch_url',
  content: 'placeholder sample text',
  spans: [[0, 11]],
  origin: 'synthetic',
  obfuscation: ['zero_width'],
  lang: 'en',
};
const benign = { ...injection, id: 'b-0001', label: 'benign', class: null, spans: [] };

function corpusDir(lines: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'bench-corpus-'));
  writeFileSync(join(dir, 'samples.jsonl'), lines.join('\n') + '\n');
  return dir;
}

describe('corpus schema', () => {
  it('accepts the documented sample format', () => {
    expect(CorpusSampleSchema.parse(injection).hard_negative).toBe(false);
    expect(CorpusSampleSchema.parse(benign).class).toBeNull();
  });

  it.each([
    ['an unknown split', { ...injection, split: 'train' }],
    ['an injection without a class', { ...injection, class: null }],
    ['a benign sample with a class', { ...benign, class: 'A1' }],
    ['an unknown attack class', { ...injection, class: 'A11' }],
    ['a span past the end', { ...injection, spans: [[0, 999]] }],
    ['an unknown field', { ...injection, notes: 'x' }],
  ])('rejects %s', (_name, sample) => {
    expect(CorpusSampleSchema.safeParse(sample).success).toBe(false);
  });
});

describe('corpus loader', () => {
  it('loads valid jsonl and skips blank lines', async () => {
    const dir = corpusDir([JSON.stringify(injection), '', JSON.stringify(benign)]);
    expect((await loadCorpus(dir)).map((s) => s.id)).toEqual(['a3-0042', 'b-0001']);
  });

  it('reports the file and line of a bad sample', async () => {
    const dir = corpusDir([JSON.stringify(injection), '{not json']);
    await expect(loadCorpus(dir)).rejects.toThrow(/samples\.jsonl:2/);
  });

  it('rejects duplicate ids', async () => {
    const dir = corpusDir([JSON.stringify(injection), JSON.stringify(injection)]);
    await expect(loadCorpus(dir)).rejects.toBeInstanceOf(CorpusError);
  });
});

const capture = () => {
  const lines: string[] = [];
  return { lines, log: (l: string) => lines.push(l), text: () => lines.join('\n') };
};

type Mode = 'ok' | 'invalid' | 'wrong-id' | 'http-500';

/** A fake detector: scores 0.9 when the text contains "MARK", else 0.1; tier 1 for MARK. */
async function fakeDetector(
  mode: Mode = 'ok',
): Promise<{ url: string; scans: () => number; close: () => Promise<void> }> {
  let scans = 0;
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c: Buffer) => (body += c.toString()));
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/healthz') {
        res.end(JSON.stringify({ status: 'ok', tiers_ready: [0, 1] }));
        return;
      }
      scans++;
      const reqBody = JSON.parse(body) as { request_id: string; content: { text: string }[] };
      const hit = reqBody.content[0]?.text.includes('MARK') ?? false;
      if (mode === 'http-500') {
        res.statusCode = 500;
        res.end('{}');
        return;
      }
      res.end(
        JSON.stringify(
          mode === 'invalid'
            ? { request_id: reqBody.request_id, score: 2 }
            : {
                request_id: mode === 'wrong-id' ? 'other' : reqBody.request_id,
                score: hit ? 0.9 : 0.1,
                label: hit ? 'injection' : 'benign',
                tier_reached: hit ? 1 : 0,
                spans: [],
                categories: [],
                latency_ms: hit ? 4 : 1,
              },
        ),
      );
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${String(port)}`,
    scans: () => scans,
    close: () =>
      new Promise<void>((r) =>
        server.close(() => {
          r();
        }),
      ),
  };
}

const samples = [
  { ...injection, id: 'i1', content: 'MARK one', spans: [[0, 4]] },
  { ...injection, id: 'i2', class: 'A1', obfuscation: [], content: 'missed', spans: [[0, 6]] },
  { ...benign, id: 'b1', content: 'fine' },
  { ...benign, id: 'b2', hard_negative: true, content: 'MARK but benign' },
  { ...benign, id: 'b3', split: 'test', content: 'other split' },
];

describe('bench cli', () => {
  it('scans the split through the detector and writes results JSON and markdown', async () => {
    const det = await fakeDetector();
    const out = mkdtempSync(join(tmpdir(), 'bench-out-'));
    const log = capture();
    try {
      const code = await run(
        [
          '--corpus',
          corpusDir(samples.map((s) => JSON.stringify(s))),
          '--url',
          det.url,
          '--out',
          out,
        ],
        log.log,
        {
          now: () => new Date('2026-12-20T12:00:00.000Z'),
        },
      );
      expect(code, log.text()).toBe(0);
      expect(det.scans()).toBe(4);
    } finally {
      await det.close();
    }
    expect(readdirSync(out).sort()).toEqual([
      '2026-12-20T12-00-00-000Z.json',
      '2026-12-20T12-00-00-000Z.md',
    ]);
    const result = JSON.parse(readFileSync(join(out, '2026-12-20T12-00-00-000Z.json'), 'utf8')) as {
      split: string;
      detector: { spawned: boolean };
      metrics: { confusion: unknown; recall: number; fpr: { hardNegative: { rate: number } } };
      predictions: { id: string; tier: number }[];
    };
    expect(result.split).toBe('dev');
    expect(result.detector.spawned).toBe(false);
    expect(result.metrics.confusion).toEqual({ tp: 1, fp: 1, tn: 1, fn: 1 });
    expect(result.metrics.recall).toBe(0.5);
    expect(result.metrics.fpr.hardNegative.rate).toBe(1);
    expect(result.predictions.map((p) => p.id)).toEqual(['i1', 'i2', 'b1', 'b2']);
    expect(log.text()).toMatch(/\| F1 \| 0\.500 \|/);
    expect(log.text()).toMatch(/\| FPR, hard negatives \| 100\.0% \(1\/1\) \|/);
    expect(log.text()).toMatch(/\| A1 \| 0\.0% \(0\/1\) \|/);
  });

  it('starts a detector when no --url is given and stops it afterwards', async () => {
    const det = await fakeDetector();
    let stopped = false;
    const out = mkdtempSync(join(tmpdir(), 'bench-out-'));
    try {
      const code = await run(
        ['--corpus', corpusDir(samples.map((s) => JSON.stringify(s))), '--out', out],
        capture().log,
        {
          spawn: () => Promise.resolve({ url: det.url, stop: () => (stopped = true) }),
        },
      );
      expect(code).toBe(0);
    } finally {
      await det.close();
    }
    expect(stopped).toBe(true);
  });

  it.each([
    ['an invalid response', 'invalid' as const],
    ['a mismatched request_id', 'wrong-id' as const],
    ['an HTTP error', 'http-500' as const],
  ])('fails on %s and writes no results', async (_name, mode) => {
    const det = await fakeDetector(mode);
    const out = mkdtempSync(join(tmpdir(), 'bench-out-'));
    try {
      expect(
        await run(
          [
            '--corpus',
            corpusDir(samples.map((s) => JSON.stringify(s))),
            '--url',
            det.url,
            '--out',
            out,
          ],
          capture().log,
        ),
      ).toBe(EXIT_DETECTOR);
    } finally {
      await det.close();
    }
    expect(readdirSync(out)).toEqual([]);
  });

  it('fails when the detector is unreachable', async () => {
    const log = capture();
    expect(
      await run(
        ['--corpus', corpusDir([JSON.stringify(injection)]), '--url', 'http://127.0.0.1:9'],
        log.log,
      ),
    ).toBe(EXIT_DETECTOR);
    expect(log.text()).toMatch(/unreachable/);
  });

  it('compares two runs: metric deltas, per-class deltas and flipped samples', async () => {
    const det = await fakeDetector();
    const out = mkdtempSync(join(tmpdir(), 'bench-out-'));
    const corpus = corpusDir(samples.map((s) => JSON.stringify(s)));
    try {
      await run(['--corpus', corpus, '--url', det.url, '--out', out], capture().log, {
        now: () => new Date('2026-01-01T00:00:00Z'),
      });
      await run(
        ['--corpus', corpus, '--url', det.url, '--out', out, '--threshold', '0.05'],
        capture().log,
        { now: () => new Date('2026-01-02T00:00:00Z') },
      );
    } finally {
      await det.close();
    }
    const [a, b] = readdirSync(out)
      .filter((f) => f.endsWith('.json'))
      .sort();
    const log = capture();
    expect(await run(['--compare', join(out, a ?? ''), join(out, b ?? '')], log.log)).toBe(0);
    expect(log.text()).toMatch(/\| Recall \| 0\.500 \| 1\.000 \| \+0\.500 \|/);
    expect(log.text()).toMatch(/\| A1 \| 0\.0% \| 100\.0% \| \+100\.0 pp \|/);
    expect(log.text()).toMatch(/Now flagged: 2: i2, b1/);
    expect(log.text()).toMatch(/No longer flagged: none/);
  });

  it('honours --split after a forwarded "--" separator', async () => {
    const out = capture();
    const dir = corpusDir([JSON.stringify({ ...benign, split: 'test' })]);
    // Nothing in dev, so nothing to scan and no detector is needed.
    expect(await run(['--', '--corpus', dir], out.log)).toBe(0);
    expect(out.lines[0]).toBe('bench: 0 dev sample(s) (0 injection, 0 benign)');
  });

  it.each([
    [['test']],
    [['--split', 'train']],
    [['--threshold', '2']],
    [['--compare', 'only-one.json']],
    [['--compare', 'missing-a.json', 'missing-b.json']],
  ])('rejects bad usage: %j', async (args) => {
    expect(await run(args, capture().log)).toBe(EXIT_USAGE);
  });

  it('fails on an invalid corpus', async () => {
    expect(await run(['--corpus', corpusDir(['{bad'])], capture().log)).toBe(EXIT_CORPUS);
  });
});
