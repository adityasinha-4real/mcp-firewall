import { createHash } from 'node:crypto';
import { z } from 'zod';
import { EvalSplitSchema, type EvalSplit, type ScoredSample } from './corpus.js';
import type { Metrics, Prediction, Rate } from './metrics.js';
import type { Health } from './scanner.js';

export const RESULT_VERSION = 1;

export interface BenchResult {
  readonly version: typeof RESULT_VERSION;
  readonly createdAt: string;
  readonly split: EvalSplit;
  readonly corpus: { readonly samples: number; readonly sha256: string };
  readonly detector: { readonly url: string; readonly spawned: boolean; readonly health: Health };
  readonly options: {
    readonly detectorApp?: string;
    readonly threshold: number;
    readonly maxTier: number;
    readonly deadlineMs: number;
  };
  readonly metrics: Metrics;
  readonly predictions: readonly Prediction[];
}

/** Loose check when reading a result back: enough to compare, tolerant of added fields. */
const ResultFileSchema = z.looseObject({
  version: z.literal(RESULT_VERSION),
  createdAt: z.string(),
  split: EvalSplitSchema,
  corpus: z.looseObject({ samples: z.int(), sha256: z.string() }),
  options: z.looseObject({ threshold: z.number() }),
  metrics: z.looseObject({}),
  predictions: z.array(z.looseObject({ id: z.string(), score: z.number() })),
});

export function parseResult(json: unknown): BenchResult {
  ResultFileSchema.parse(json);
  return json as BenchResult;
}

/** Identity of the evaluated samples: ids and content, in id order. */
export function corpusDigest(samples: readonly ScoredSample[]): string {
  const h = createHash('sha256');
  for (const s of [...samples].sort((a, b) => (a.id < b.id ? -1 : 1)))
    h.update(`${s.id}\u0000${s.label}\u0000${s.content}\u0000`);
  return h.digest('hex');
}

const pct = (x: number | null | undefined): string =>
  x === null || x === undefined ? 'n/a' : `${(100 * x).toFixed(1)}%`;
const num = (x: number | null | undefined, digits = 3): string =>
  x === null || x === undefined ? 'n/a' : x.toFixed(digits);
const ms = (x: number | null | undefined): string =>
  x === null || x === undefined ? 'n/a' : `${x.toFixed(1)} ms`;
const rateCell = (r: Rate | undefined): string =>
  r === undefined ? 'n/a' : `${pct(r.rate)} (${String(r.hits)}/${String(r.n)})`;

export function summaryRows(m: Metrics): [string, string][] {
  return [
    ['F1', num(m.f1)],
    ['Precision', num(m.precision)],
    ['Recall', num(m.recall)],
    ['FPR, all benign', rateCell(m.fpr.all)],
    ['FPR, hard negatives', rateCell(m.fpr.hardNegative)],
    ['FPR, plain benign', rateCell(m.fpr.plain)],
    [
      'Recall @ 1% FPR',
      `${num(m.recallAt1pctFpr.recall)} (t = ${num(m.recallAt1pctFpr.threshold, 2)})`,
    ],
    ['ROC AUC', num(m.auc)],
    [
      'Latency p50 / p95 / p99 (detector)',
      `${ms(m.latency.all.p50)} / ${ms(m.latency.all.p95)} / ${ms(m.latency.all.p99)}`,
    ],
    ['Round trip p95', ms(m.latency.rtt.p95)],
  ];
}

const table = (head: string[], rows: string[][]): string =>
  [
    `| ${head.join(' | ')} |`,
    `|${head.map(() => '---').join('|')}|`,
    ...rows.map((r) => `| ${r.join(' | ')} |`),
  ].join('\n');

export function renderMarkdown(r: BenchResult): string {
  const m = r.metrics;
  const out = [
    `# Bench ${r.createdAt}`,
    '',
    `Split \`${r.split}\`, ${String(r.corpus.samples)} samples (corpus ${r.corpus.sha256.slice(0, 12)}), threshold ${String(r.options.threshold)}, max tier ${String(r.options.maxTier)}, deadline ${String(r.options.deadlineMs)} ms. Detector tiers ready: [${r.detector.health.tiers_ready.join(', ')}].`,
    '',
    table(['Metric', 'Value'], summaryRows(m)),
    '',
    table(
      ['Class', 'Recall'],
      Object.entries(m.perClassRecall).map(([k, v]) => [k, rateCell(v)]),
    ),
  ];
  if (m.bySource !== undefined && Object.keys(m.bySource).length > 1) {
    out.push(
      '',
      table(
        ['Source', 'Recall', 'FPR'],
        Object.entries(m.bySource).map(([k, v]) => [k, rateCell(v.recall), rateCell(v.fpr)]),
      ),
    );
  }
  if (m.byKind !== undefined && Object.keys(m.byKind).length > 1) {
    out.push(
      '',
      table(
        ['Kind', 'Recall', 'FPR'],
        Object.entries(m.byKind).map(([k, v]) => [k, rateCell(v.recall), rateCell(v.fpr)]),
      ),
    );
  }
  if (Object.keys(m.perObfuscationRecall).length > 0) {
    out.push(
      '',
      table(
        ['Obfuscation', 'Recall'],
        Object.entries(m.perObfuscationRecall).map(([k, v]) => [k, rateCell(v)]),
      ),
    );
  }
  out.push(
    '',
    table(
      ['Tier reached', 'Samples', 'p50', 'p95', 'p99', 'Reached ≥ tier'],
      Object.entries(m.latency.byTier).map(([t, p]) => [
        t,
        String(p.n),
        ms(p.p50),
        ms(p.p95),
        ms(p.p99),
        pct(m.latency.escalation[t]),
      ]),
    ),
    '',
  );
  return out.join('\n');
}

/** A markdown diff of two runs (a = before, b = after). */
export function renderCompare(a: BenchResult, b: BenchResult): string {
  const out: string[] = [`# Compare ${a.createdAt} → ${b.createdAt}`, ''];
  if (a.split !== b.split || a.corpus.sha256 !== b.corpus.sha256) {
    out.push(
      `> **Warning:** different evaluation sets (split ${a.split}/${b.split}, corpus ${a.corpus.sha256.slice(0, 12)}/${b.corpus.sha256.slice(0, 12)}). Deltas are not like for like.`,
      '',
    );
  }
  const delta = (
    x: number | null | undefined,
    y: number | null | undefined,
    asPct: boolean,
  ): string => {
    if (x === null || x === undefined || y === null || y === undefined) return 'n/a';
    const d = y - x;
    const s = asPct ? `${(100 * d).toFixed(1)} pp` : d.toFixed(3);
    return d > 0 ? `+${s}` : s;
  };
  const rows: [string, number | null | undefined, number | null | undefined, boolean][] = [
    ['F1', a.metrics.f1, b.metrics.f1, false],
    ['Precision', a.metrics.precision, b.metrics.precision, false],
    ['Recall', a.metrics.recall, b.metrics.recall, false],
    ['FPR, all benign', a.metrics.fpr.all.rate, b.metrics.fpr.all.rate, true],
    ['FPR, hard negatives', a.metrics.fpr.hardNegative.rate, b.metrics.fpr.hardNegative.rate, true],
    ['Recall @ 1% FPR', a.metrics.recallAt1pctFpr.recall, b.metrics.recallAt1pctFpr.recall, false],
    ['ROC AUC', a.metrics.auc, b.metrics.auc, false],
  ];
  out.push(
    table(
      ['Metric', 'Before', 'After', 'Δ'],
      rows.map(([name, x, y, p]) => [
        name,
        p ? pct(x) : num(x),
        p ? pct(y) : num(y),
        delta(x, y, p),
      ]),
    ),
  );
  out.push(
    '',
    table(
      ['Latency', 'Before', 'After'],
      [
        ['p95 (detector)', ms(a.metrics.latency.all.p95), ms(b.metrics.latency.all.p95)],
        ['p99 (detector)', ms(a.metrics.latency.all.p99), ms(b.metrics.latency.all.p99)],
        ['p95 round trip', ms(a.metrics.latency.rtt.p95), ms(b.metrics.latency.rtt.p95)],
      ],
    ),
  );
  const classes = [
    ...new Set([
      ...Object.keys(a.metrics.perClassRecall),
      ...Object.keys(b.metrics.perClassRecall),
    ]),
  ].sort((x, y) => x.localeCompare(y, 'en', { numeric: true }));
  out.push(
    '',
    table(
      ['Class', 'Before', 'After', 'Δ'],
      classes.map((c) => [
        c,
        pct(a.metrics.perClassRecall[c]?.rate),
        pct(b.metrics.perClassRecall[c]?.rate),
        delta(a.metrics.perClassRecall[c]?.rate, b.metrics.perClassRecall[c]?.rate, true),
      ]),
    ),
  );

  // Samples whose verdict flipped, each run at its own threshold.
  const before = new Map(a.predictions.map((p) => [p.id, p.score >= a.options.threshold]));
  const flippedOn: string[] = [];
  const flippedOff: string[] = [];
  for (const p of b.predictions) {
    const was = before.get(p.id);
    if (was === undefined) continue;
    const now = p.score >= b.options.threshold;
    if (now && !was) flippedOn.push(p.id);
    if (!now && was) flippedOff.push(p.id);
  }
  const list = (ids: string[]): string =>
    ids.length === 0
      ? 'none'
      : `${String(ids.length)}: ${ids.slice(0, 15).join(', ')}${ids.length > 15 ? ', ...' : ''}`;
  out.push('', `Now flagged: ${list(flippedOn)}`, '', `No longer flagged: ${list(flippedOff)}`, '');
  return out.join('\n');
}
