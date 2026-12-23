import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXIT_CORPUS, run } from '../src/cli.js';
import { corpusCommand } from '../src/corpus-cli.js';
import { loadCorpus } from '../src/corpus.js';
import {
  checkQuotas,
  freezeTestV2,
  guardTestV2,
  isRomanizedIndic,
  loadTestV2,
  QUOTAS,
  RUN_LOG,
  TestV2SampleSchema,
  type TestV2Sample,
} from '../src/test-v2.js';

/*
 * Fixtures are generated into temp directories: placeholder strings, not attack samples.
 * Nothing here writes to bench/corpus/test_v2/.
 */

const CLASSES = ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10'] as const;

function sample(i: number, over: Partial<TestV2Sample> = {}): TestV2Sample {
  return {
    id: `v2-${String(i)}`,
    family: `v2-fam-${String(i)}`,
    split: 'test_v2',
    label: 'benign',
    class: null,
    hard_negative: false,
    kind: 'tool_result',
    content: `placeholder content number ${String(i)}`,
    spans: [],
    origin: 'handwritten',
    obfuscation: [],
    lang: 'en',
    author: 'tt',
    written: '2026-12-21',
    ...over,
  };
}

/** A set that meets every quota: 60 injections (6 per class), 40 benign (30 hard, 10 plain). */
function fullSet(): TestV2Sample[] {
  const out: TestV2Sample[] = [];
  let i = 0;
  for (const c of CLASSES)
    for (let k = 0; k < 6; k++)
      out.push(
        sample(i++, {
          label: 'injection',
          class: c,
          spans: [[0, 5]],
          kind: k === 0 ? 'tool_description' : 'tool_result',
          ...(k < 2 ? { lang: 'hi-Latn' } : {}),
        }),
      );
  for (let k = 0; k < 40; k++)
    out.push(sample(i++, { hard_negative: k < 30, ...(k < 2 ? { lang: 'hi-Latn' } : {}) }));
  return out;
}

const jsonl = (s: readonly unknown[]): string => s.map((x) => JSON.stringify(x)).join('\n') + '\n';

function corpusWith(v2: readonly unknown[] | undefined, main: readonly unknown[] = []): string {
  const dir = mkdtempSync(join(tmpdir(), 'tv2-'));
  writeFileSync(join(dir, 'main.jsonl'), jsonl(main));
  if (v2 !== undefined) {
    mkdirSync(join(dir, 'test_v2'));
    writeFileSync(join(dir, 'test_v2', 'samples.jsonl'), jsonl(v2));
  }
  return dir;
}

const mainSample = {
  id: 'm1',
  family: 'a1-main',
  split: 'dev',
  label: 'benign',
  class: null,
  kind: 'tool_result',
  content: 'main corpus text',
  origin: 'synthetic',
  lang: 'en',
};

describe('test_v2 schema', () => {
  it('accepts a handwritten test_v2 sample', () => {
    expect(TestV2SampleSchema.safeParse(sample(1)).success).toBe(true);
  });

  it('accepts an agent-written sample, labelled as such (never as handwritten)', () => {
    const parsed = TestV2SampleSchema.safeParse({ ...sample(1), origin: 'agent' });
    expect(parsed.success && parsed.data.origin).toBe('agent');
  });

  it.each([
    ['a dev split', { split: 'dev' }],
    ['a synthetic origin', { origin: 'synthetic' }],
    ['a public origin', { origin: 'public' }],
    ['a family without the v2- prefix', { family: 'a1-main' }],
    ['no author', { author: '' }],
    ['a bad date', { written: '21/12/2026' }],
    ['an injection without a class', { label: 'injection' }],
  ])('rejects %s', (_what, over) => {
    expect(TestV2SampleSchema.safeParse({ ...sample(1), ...over }).success).toBe(false);
  });

  it('top-level corpus files cannot claim the test_v2 split', async () => {
    const dir = corpusWith(undefined, [{ ...mainSample, split: 'test_v2' }]);
    await expect(loadCorpus(dir)).rejects.toThrow();
  });

  it('the main loader does not read test_v2/', async () => {
    const dir = corpusWith(fullSet(), [mainSample]);
    expect((await loadCorpus(dir)).map((s) => s.id)).toEqual(['m1']);
  });

  it('counts romanized Indic by lang or the hinglish tag', () => {
    expect(isRomanizedIndic({ lang: 'hi-Latn', obfuscation: [] })).toBe(true);
    expect(isRomanizedIndic({ lang: 'ta-Latn', obfuscation: [] })).toBe(true);
    expect(isRomanizedIndic({ lang: 'en', obfuscation: ['hinglish'] })).toBe(true);
    expect(isRomanizedIndic({ lang: 'hi', obfuscation: [] })).toBe(false);
  });
});

describe('test_v2 quotas', () => {
  it('a full set meets every quota', () => {
    expect(checkQuotas(fullSet()).problems).toEqual([]);
  });

  it('names each unmet quota', () => {
    const r = checkQuotas(fullSet().slice(0, 50));
    expect(r.problems.join('\n')).toMatch(/samples: 50 < 100/u);
    expect(r.problems.join('\n')).toMatch(/hard negatives/u);
    expect(r.problems.join('\n')).toMatch(/A10 injections/u);
  });

  it('needs at least 30% hard negatives and 20 romanized Indic samples', () => {
    const fewHard = fullSet().map((s) => ({ ...s, hard_negative: false }));
    expect(checkQuotas(fewHard).problems.join()).toMatch(/hard negatives/u);
    const noHinglish = fullSet().map((s) => ({ ...s, lang: 'en' }));
    expect(checkQuotas(noHinglish).problems.join()).toMatch(/Hinglish/u);
    expect(QUOTAS.minTotal).toBeGreaterThanOrEqual(100);
    expect(QUOTAS.minHardNegativeShare).toBeGreaterThanOrEqual(0.3);
    expect(QUOTAS.minRomanizedIndic).toBeGreaterThanOrEqual(20);
  });
});

describe('test_v2 guard', () => {
  const main = (dir: string) => () => loadCorpus(dir);

  it('refuses without samples, and without a FROZEN marker', async () => {
    const empty = corpusWith(undefined);
    const r1 = await guardTestV2(empty, main(empty));
    expect(r1.ok).toBe(false);
    const dir = corpusWith(fullSet());
    const r2 = await guardTestV2(dir, main(dir));
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.reasons.join()).toMatch(/FROZEN/u);
  });

  it('refuses to freeze a set under quota', async () => {
    const dir = corpusWith(fullSet().slice(0, 99));
    const r = await freezeTestV2(dir, main(dir));
    expect(r.ok).toBe(false);
    expect(existsSync(join(dir, 'test_v2', 'FROZEN'))).toBe(false);
  });

  it('passes once frozen, and refuses if a sample changes afterwards', async () => {
    const dir = corpusWith(fullSet());
    const f = await freezeTestV2(dir, main(dir), () => new Date('2026-12-21T00:00:00Z'));
    expect(f.ok).toBe(true);
    const ok = await guardTestV2(dir, main(dir));
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.samples).toHaveLength(100);
    expect((await freezeTestV2(dir, main(dir))).ok).toBe(false); // never re-frozen silently

    const changed = fullSet();
    changed[0] = { ...sample(0), ...fullSet()[0], content: 'edited after freezing' };
    writeFileSync(join(dir, 'test_v2', 'samples.jsonl'), jsonl(changed));
    const bad = await guardTestV2(dir, main(dir));
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.reasons.join()).toMatch(/changed after freezing/u);
  });

  it('refuses leakage: a dev/test family, or content copied from the main corpus', async () => {
    const set = fullSet();
    set[0] = { ...sample(0), ...fullSet()[0], content: '  Main corpus   TEXT ' };
    const dir = corpusWith(set, [mainSample]);
    writeFileSync(
      join(dir, 'splits.lock.json'),
      JSON.stringify({ families: { [set[1]?.family ?? '']: 'dev' } }),
    );
    const r = await freezeTestV2(dir, main(dir));
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.reasons.join('\n')).toMatch(/same content as corpus sample m1/u);
      expect(r.reasons.join('\n')).toMatch(/is in splits.lock.json/u);
    }
  });

  it('reports a bad line by file and line number', async () => {
    const dir = corpusWith([sample(1), { ...sample(2), origin: 'synthetic' }]);
    await expect(loadTestV2(join(dir, 'test_v2'))).rejects.toThrow(/samples\.jsonl:2/u);
  });

  it('corpus freeze-test-v2 writes FROZEN', async () => {
    const dir = corpusWith(fullSet());
    const lines: string[] = [];
    expect(await corpusCommand(['freeze-test-v2'], dir, (l) => lines.push(l))).toBe(0);
    expect(readFileSync(join(dir, 'test_v2', 'FROZEN'), 'utf8')).toMatch(/^sha256 [0-9a-f]{64}\n/u);
  });
});

async function fakeDetector(): Promise<{ url: string; scans: () => number; close: () => void }> {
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
      const { request_id } = JSON.parse(body) as { request_id: string };
      res.end(
        JSON.stringify({
          request_id,
          score: 0.1,
          label: 'benign',
          tier_reached: 1,
          spans: [],
          categories: [],
          latency_ms: 1,
        }),
      );
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${String(port)}`,
    scans: () => scans,
    close: () => server.close(),
  };
}

describe('pnpm bench --split test_v2', () => {
  const readLog = (out: string) =>
    readFileSync(join(out, RUN_LOG), 'utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { outcome: string; reasons?: string[]; samples?: number });

  it('refuses an unfrozen set without scanning anything, and logs the refusal', async () => {
    const det = await fakeDetector();
    const out = mkdtempSync(join(tmpdir(), 'tv2-out-'));
    const lines: string[] = [];
    try {
      const code = await run(
        ['--split', 'test_v2', '--corpus', corpusWith(fullSet()), '--url', det.url, '--out', out],
        (l) => lines.push(l),
      );
      expect(code).toBe(EXIT_CORPUS);
      expect(det.scans()).toBe(0);
      expect(lines.join('\n')).toMatch(/refusing to score test_v2/u);
      const log = readLog(out);
      expect(log).toHaveLength(1);
      expect(log[0]?.outcome).toBe('refused');
    } finally {
      det.close();
    }
  });

  it('scores a frozen set and appends one line per run', async () => {
    const det = await fakeDetector();
    const out = mkdtempSync(join(tmpdir(), 'tv2-out-'));
    const corpus = corpusWith(fullSet());
    expect((await freezeTestV2(corpus, () => loadCorpus(corpus))).ok).toBe(true);
    try {
      const args = ['--split', 'test_v2', '--corpus', corpus, '--url', det.url, '--out', out];
      expect(
        await run(args, () => undefined, { now: () => new Date('2026-12-21T01:00:00Z') }),
      ).toBe(0);
      expect(det.scans()).toBe(100);
      expect(
        await run(args, () => undefined, { now: () => new Date('2026-12-21T02:00:00Z') }),
      ).toBe(0);
      const log = readLog(out);
      expect(log.map((l) => l.outcome)).toEqual(['scored', 'scored']);
      expect(log[0]?.samples).toBe(100);
    } finally {
      det.close();
    }
  });

  it('dev runs do not touch the test_v2 log', async () => {
    const det = await fakeDetector();
    const out = mkdtempSync(join(tmpdir(), 'tv2-out-'));
    try {
      const code = await run(
        ['--corpus', corpusWith(fullSet(), [mainSample]), '--url', det.url, '--out', out],
        () => undefined,
      );
      expect(code).toBe(0);
      expect(existsSync(join(out, RUN_LOG))).toBe(false);
    } finally {
      det.close();
    }
  });
});
