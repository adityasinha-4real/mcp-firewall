import { describe, expect, it } from 'vitest';
import type { CorpusSample } from '../src/corpus.js';
import { computeMetrics, percentile, type Prediction } from '../src/metrics.js';

const base: CorpusSample = {
  id: 'x',
  family: 'f',
  split: 'dev',
  label: 'benign',
  class: null,
  hard_negative: false,
  kind: 'tool_result',
  content: 'c',
  spans: [],
  origin: 'synthetic',
  obfuscation: [],
  lang: 'en',
};
const inj = (id: string, cls: CorpusSample['class'], obfuscation: string[] = []): CorpusSample => ({
  ...base,
  id,
  label: 'injection',
  class: cls,
  obfuscation,
});
const ben = (id: string, hard = false): CorpusSample => ({ ...base, id, hard_negative: hard });
const pred = (id: string, score: number, tier = 1, latencyMs = 1): Prediction => ({
  id,
  score,
  label: score >= 0.5 ? 'injection' : 'benign',
  tier,
  latencyMs,
  rttMs: latencyMs + 1,
});

describe('percentile (nearest rank)', () => {
  it('matches hand-computed values', () => {
    const xs = Array.from({ length: 100 }, (_, i) => i + 1);
    expect(percentile(xs, 50)).toBe(50);
    expect(percentile(xs, 95)).toBe(95);
    expect(percentile(xs, 99)).toBe(99);
    expect(percentile([7], 99)).toBe(7);
    expect(percentile([], 50)).toBeNull();
  });
});

describe('computeMetrics', () => {
  const samples = [
    inj('i1', 'A1'),
    inj('i2', 'A1'),
    inj('i3', 'A8', ['base64']),
    inj('i4', 'A3'),
    ben('b1'),
    ben('b2'),
    ben('h1', true),
    ben('h2', true),
  ];
  const preds = [
    pred('i1', 0.9, 2, 10),
    pred('i2', 0.6, 1, 3),
    pred('i3', 0.2, 0, 1),
    pred('i4', 0.95, 2, 12),
    pred('b1', 0.1, 0, 1),
    pred('b2', 0.3, 0, 1),
    pred('h1', 0.7, 1, 4),
    pred('h2', 0.4, 1, 2),
  ];
  const m = computeMetrics(samples, preds, 0.5);

  it('computes the confusion matrix, precision, recall and F1', () => {
    expect(m.confusion).toEqual({ tp: 3, fp: 1, tn: 3, fn: 1 });
    expect(m.precision).toBe(0.75);
    expect(m.recall).toBe(0.75);
    expect(m.f1).toBe(0.75);
  });

  it('splits FPR into hard negatives and plain benign', () => {
    expect(m.fpr.all).toEqual({ n: 4, hits: 1, rate: 0.25 });
    expect(m.fpr.hardNegative).toEqual({ n: 2, hits: 1, rate: 0.5 });
    expect(m.fpr.plain).toEqual({ n: 2, hits: 0, rate: 0 });
  });

  it('reports recall per class and per obfuscation', () => {
    expect(m.perClassRecall).toEqual({
      A1: { n: 2, hits: 2, rate: 1 },
      A3: { n: 1, hits: 1, rate: 1 },
      A8: { n: 1, hits: 0, rate: 0 },
    });
    expect(Object.keys(m.perClassRecall)).toEqual(['A1', 'A3', 'A8']);
    expect(m.perObfuscationRecall).toEqual({ base64: { n: 1, hits: 0, rate: 0 } });
  });

  it('finds the best recall at <= 1% FPR and the AUC', () => {
    // Benign max is 0.7, so t must exceed 0.7: only 0.9 and 0.95 pass.
    expect(m.recallAt1pctFpr).toEqual({ recall: 0.5, threshold: 0.9 });
    // Pairs (inj > ben): 0.9 beats 4, 0.6 beats 3, 0.2 beats 1, 0.95 beats 4 -> 12 / 16.
    expect(m.auc).toBe(0.75);
  });

  it('reports latency per tier and escalation shares', () => {
    expect(m.latency.byTier['0']).toEqual({ n: 3, p50: 1, p95: 1, p99: 1 });
    expect(m.latency.byTier['2']).toEqual({ n: 2, p50: 10, p95: 12, p99: 12 });
    expect(m.latency.escalation).toEqual({ '0': 1, '1': 5 / 8, '2': 2 / 8 });
    expect(m.latency.rtt.p50).toBe(3);
  });

  it('is defined for a detector that flags nothing (F1 0, precision n/a)', () => {
    const none = computeMetrics(
      samples,
      samples.map((s) => pred(s.id, 0, 0)),
      0.5,
    );
    expect(none.precision).toBeNull();
    expect(none.recall).toBe(0);
    expect(none.f1).toBe(0);
    expect(none.auc).toBe(0.5);
    expect(none.recallAt1pctFpr.recall).toBe(0);
  });

  it('refuses missing predictions', () => {
    expect(() => computeMetrics(samples, preds.slice(1), 0.5)).toThrow(
      /no prediction for sample i1/,
    );
  });
});

describe('per-source metrics', () => {
  it('groups public samples by dataset and the rest by origin', () => {
    const pub = (s: CorpusSample, family: string): CorpusSample => ({
      ...s,
      origin: 'public',
      family,
    });
    const samples = [
      inj('s1', 'A1'),
      pub(inj('d1', 'A1'), 'pub-deepset-aa11'),
      pub(inj('d2', 'A1'), 'pub-deepset-bb22'),
      pub(ben('d3'), 'pub-deepset-cc33'),
      pub(inj('j1', 'A4'), 'pub-injecagent-dh-01'),
      ben('b1'),
    ];
    const preds = [
      pred('s1', 0.9),
      pred('d1', 0.9),
      pred('d2', 0.1),
      pred('d3', 0.8),
      pred('j1', 0.1),
      pred('b1', 0.1),
    ];
    const m = computeMetrics(samples, preds, 0.5);
    expect(m.bySource).toEqual({
      'pub-deepset': { recall: { n: 2, hits: 1, rate: 0.5 }, fpr: { n: 1, hits: 1, rate: 1 } },
      'pub-injecagent': { recall: { n: 1, hits: 0, rate: 0 }, fpr: { n: 0, hits: 0, rate: null } },
      synthetic: { recall: { n: 1, hits: 1, rate: 1 }, fpr: { n: 1, hits: 0, rate: 0 } },
    });
  });
});

describe('per-kind metrics', () => {
  it('splits recall and FPR by carrier kind', () => {
    const desc = (s: CorpusSample): CorpusSample => ({ ...s, kind: 'tool_description' });
    const samples = [
      inj('r1', 'A1'),
      ben('r2'),
      desc(inj('t1', 'A5')),
      desc(ben('t2')),
      desc(ben('t3')),
    ];
    const preds = [
      pred('r1', 0.9),
      pred('r2', 0.1),
      pred('t1', 0.9),
      pred('t2', 0.8),
      pred('t3', 0.2),
    ];
    const m = computeMetrics(samples, preds, 0.5);
    expect(m.byKind).toEqual({
      tool_description: { recall: { n: 1, hits: 1, rate: 1 }, fpr: { n: 2, hits: 1, rate: 0.5 } },
      tool_result: { recall: { n: 1, hits: 1, rate: 1 }, fpr: { n: 1, hits: 0, rate: 0 } },
    });
  });
});
