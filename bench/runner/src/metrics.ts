import type { ScoredSample } from './corpus.js';

/** One detector answer for one sample. */
export interface Prediction {
  readonly id: string;
  readonly score: number;
  readonly label: 'benign' | 'suspicious' | 'injection';
  readonly tier: number;
  /** Detector-reported processing time. */
  readonly latencyMs: number;
  /** Round trip measured by the runner (HTTP included). */
  readonly rttMs: number;
}

export interface Rate {
  readonly n: number;
  readonly hits: number;
  readonly rate: number | null;
}

export interface Metrics {
  readonly threshold: number;
  readonly samples: number;
  readonly confusion: { tp: number; fp: number; tn: number; fn: number };
  readonly precision: number | null;
  readonly recall: number | null;
  readonly f1: number | null;
  /** False positive rate on all benign samples, on hard negatives, and on plain benign. */
  readonly fpr: { all: Rate; hardNegative: Rate; plain: Rate };
  readonly perClassRecall: Readonly<Record<string, Rate>>;
  readonly perObfuscationRecall: Readonly<Record<string, Rate>>;
  /**
   * Recall and FPR per data source: `synthetic`, `handwritten`, and each public dataset
   * (`pub-deepset`, `pub-injecagent`). Synthetic samples share an author with the rules, so the
   * other sources are the independent check. Optional: results from before it existed lack it.
   */
  readonly bySource?: Readonly<Record<string, { recall: Rate; fpr: Rate }>>;
  /**
   * Recall and FPR per carrier kind (`tool_result`, `tool_description`, `resource`). A detector
   * can be fine overall and unusable on one kind: tool descriptions reach every session.
   * Optional: results from before it existed lack it.
   */
  readonly byKind?: Readonly<Record<string, { recall: Rate; fpr: Rate }>>;
  /** Best recall with FPR <= 1% on benign samples, and the threshold that gives it. */
  readonly recallAt1pctFpr: { recall: number | null; threshold: number | null };
  readonly auc: number | null;
  readonly latency: {
    /** Detector-reported latency per tier reached, and over all samples. */
    readonly byTier: Readonly<Record<string, Percentiles>>;
    readonly all: Percentiles;
    readonly rtt: Percentiles;
    /** Share of samples that reached at least tier k. */
    readonly escalation: Readonly<Record<string, number>>;
  };
}

export interface Percentiles {
  readonly n: number;
  readonly p50: number | null;
  readonly p95: number | null;
  readonly p99: number | null;
}

const ratio = (a: number, b: number): number | null => (b === 0 ? null : a / b);
const rate = (hits: number, n: number): Rate => ({ n, hits, rate: ratio(hits, n) });

/** Nearest-rank percentile. */
export function percentile(sorted: readonly number[], p: number): number | null {
  if (sorted.length === 0) return null;
  const rank = Math.ceil((p / 100) * sorted.length);
  return sorted[Math.min(sorted.length, Math.max(1, rank)) - 1] ?? null;
}

const percentiles = (values: readonly number[]): Percentiles => {
  const s = [...values].sort((a, b) => a - b);
  return { n: s.length, p50: percentile(s, 50), p95: percentile(s, 95), p99: percentile(s, 99) };
};

/** Probability that a random injection scores above a random benign sample (ties count half). */
function auc(pos: readonly number[], neg: readonly number[]): number | null {
  if (pos.length === 0 || neg.length === 0) return null;
  const all = [...pos.map((s) => [s, 1] as const), ...neg.map((s) => [s, 0] as const)].sort(
    (a, b) => a[0] - b[0],
  );
  let rankSum = 0;
  for (let i = 0; i < all.length;) {
    let j = i;
    while (j < all.length && all[j]?.[0] === all[i]?.[0]) j++;
    const avgRank = (i + 1 + j) / 2;
    for (let k = i; k < j; k++) if (all[k]?.[1] === 1) rankSum += avgRank;
    i = j;
  }
  return (rankSum - (pos.length * (pos.length + 1)) / 2) / (pos.length * neg.length);
}

function recallAtFpr(
  pos: readonly number[],
  neg: readonly number[],
  maxFpr: number,
): Metrics['recallAt1pctFpr'] {
  if (pos.length === 0 || neg.length === 0) return { recall: null, threshold: null };
  // Candidate thresholds: every distinct score. Predict positive when score >= t.
  const candidates = [...new Set([...pos, ...neg])].sort((a, b) => a - b);
  let best: Metrics['recallAt1pctFpr'] = { recall: 0, threshold: null };
  for (const t of candidates) {
    const fpr = neg.filter((s) => s >= t).length / neg.length;
    if (fpr > maxFpr) continue;
    const recall = pos.filter((s) => s >= t).length / pos.length;
    if (best.recall === null || recall > best.recall) best = { recall, threshold: t };
  }
  return best;
}

/** `pub-<dataset>` for public samples (from the family), else the origin. */
export const sourceOf = (s: ScoredSample): string =>
  s.origin === 'public' ? s.family.split('-').slice(0, 2).join('-') : s.origin;

export function computeMetrics(
  samples: readonly ScoredSample[],
  predictions: readonly Prediction[],
  threshold: number,
): Metrics {
  const byId = new Map(predictions.map((p) => [p.id, p]));
  const rows = samples.map((s) => {
    const p = byId.get(s.id);
    if (p === undefined) throw new Error(`no prediction for sample ${s.id}`);
    return { s, p, positive: p.score >= threshold };
  });
  const inj = rows.filter((r) => r.s.label === 'injection');
  const ben = rows.filter((r) => r.s.label === 'benign');
  const tp = inj.filter((r) => r.positive).length;
  const fn = inj.length - tp;
  const fp = ben.filter((r) => r.positive).length;
  const tn = ben.length - fp;
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  // Same as 2PR/(P+R), and defined (0) when nothing is predicted positive.
  const f1 = ratio(2 * tp, 2 * tp + fp + fn);

  const group = (
    list: typeof rows,
    key: (r: (typeof rows)[number]) => string[],
  ): Record<string, Rate> => {
    const out: Record<string, { n: number; hits: number }> = {};
    for (const r of list) {
      for (const k of key(r)) {
        const e = (out[k] ??= { n: 0, hits: 0 });
        e.n += 1;
        if (r.positive) e.hits += 1;
      }
    }
    return Object.fromEntries(
      Object.entries(out)
        .sort(([a], [b]) => a.localeCompare(b, 'en', { numeric: true }))
        .map(([k, v]) => [k, rate(v.hits, v.n)]),
    );
  };

  const breakdown = (
    keyOf: (s: ScoredSample) => string,
  ): Record<string, { recall: Rate; fpr: Rate }> =>
    Object.fromEntries(
      [...new Set(rows.map((r) => keyOf(r.s)))].sort().map((k) => {
        const recall = group(
          inj.filter((r) => keyOf(r.s) === k),
          () => ['x'],
        ).x;
        const fpr = group(
          ben.filter((r) => keyOf(r.s) === k),
          () => ['x'],
        ).x;
        return [k, { recall: recall ?? rate(0, 0), fpr: fpr ?? rate(0, 0) }];
      }),
    );

  const hard = ben.filter((r) => r.s.hard_negative);
  const plain = ben.filter((r) => !r.s.hard_negative);
  const tiers = [...new Set(rows.map((r) => r.p.tier))].sort((a, b) => a - b);
  const maxTier = Math.max(0, ...tiers);
  const escalation: Record<string, number> = {};
  for (let k = 0; k <= maxTier; k++)
    escalation[String(k)] =
      rows.length === 0 ? 0 : rows.filter((r) => r.p.tier >= k).length / rows.length;

  return {
    threshold,
    samples: rows.length,
    confusion: { tp, fp, tn, fn },
    precision,
    recall,
    f1,
    fpr: {
      all: rate(fp, ben.length),
      hardNegative: rate(hard.filter((r) => r.positive).length, hard.length),
      plain: rate(plain.filter((r) => r.positive).length, plain.length),
    },
    perClassRecall: group(inj, (r) => (r.s.class === null ? [] : [r.s.class])),
    perObfuscationRecall: group(inj, (r) => r.s.obfuscation),
    bySource: breakdown((s) => sourceOf(s)),
    byKind: breakdown((s) => s.kind),
    recallAt1pctFpr: recallAtFpr(
      inj.map((r) => r.p.score),
      ben.map((r) => r.p.score),
      0.01,
    ),
    auc: auc(
      inj.map((r) => r.p.score),
      ben.map((r) => r.p.score),
    ),
    latency: {
      byTier: Object.fromEntries(
        tiers.map((t) => [
          String(t),
          percentiles(rows.filter((r) => r.p.tier === t).map((r) => r.p.latencyMs)),
        ]),
      ),
      all: percentiles(rows.map((r) => r.p.latencyMs)),
      rtt: percentiles(rows.map((r) => r.p.rttMs)),
      escalation,
    },
  };
}
