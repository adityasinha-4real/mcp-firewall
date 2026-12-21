import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { CorpusError, EvalSplitSchema, loadCorpus, type ScoredSample } from './corpus.js';
import { computeMetrics, type Prediction } from './metrics.js';
import {
  corpusDigest,
  parseResult,
  renderCompare,
  renderMarkdown,
  RESULT_VERSION,
  type BenchResult,
} from './report.js';
import { DetectorError, health, scan } from './scanner.js';
import { spawnDetector, type SpawnedDetector } from './spawn-detector.js';
import { appendRunLog, guardTestV2, RUN_LOG } from './test-v2.js';

/**
 * `pnpm bench [--split dev|test|test_v2] [--corpus <dir>] [--url <detector>] [--threshold 0.5]
 *             [--max-tier 3] [--deadline-ms 120] [--out <dir>]`
 * `pnpm bench --compare <a.json> <b.json>`
 *
 * Scans every sample of the split through the detector's /v1/scan, writes
 * `<out>/<timestamp>.json` and `.md`, and prints the table. Without `--url` it starts the local
 * detector with uv. Never tune on `test`: it is for final numbers only.
 *
 * `--split test_v2` scores the handwritten set in `<corpus>/test_v2/` only after `guardTestV2`
 * passes (>= 100 samples, quotas met, a FROZEN marker matching the samples). Every attempt is
 * appended to `<out>/test_v2_runs.log`, so the number of looks at the held-out set is on record.
 */

export const DEFAULT_CORPUS = fileURLToPath(new URL('../../corpus/', import.meta.url));
export const DEFAULT_RESULTS = fileURLToPath(new URL('../../results/', import.meta.url));

/**
 * Paths on the command line are relative to where the user ran `pnpm bench`: pnpm runs the
 * script inside bench/runner but records the caller's directory in INIT_CWD.
 */
export const userPath = (p: string): string => resolve(process.env.INIT_CWD ?? process.cwd(), p);

export const EXIT_USAGE = 2;
export const EXIT_CORPUS = 3;
export const EXIT_DETECTOR = 4;

export interface RunDeps {
  /** Start a detector when no --url is given (injectable for tests). */
  spawn?: (log: (l: string) => void) => Promise<SpawnedDetector>;
  now?: () => Date;
}

const numberOpt = (raw: string, name: string, min: number, max: number): number => {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max)
    throw new Error(`--${name} must be a number in [${String(min)}, ${String(max)}], got "${raw}"`);
  return n;
};

export async function run(
  argv: string[],
  log: (line: string) => void,
  deps: RunDeps = {},
): Promise<number> {
  let values: Record<string, string | boolean | string[] | undefined>;
  let positionals: string[];
  try {
    ({ values, positionals } = parseArgs({
      // `pnpm bench -- --split test` forwards the separator itself; drop it.
      args: argv[0] === '--' ? argv.slice(1) : argv,
      allowPositionals: true,
      options: {
        split: { type: 'string', default: 'dev' },
        corpus: { type: 'string', default: DEFAULT_CORPUS },
        compare: { type: 'boolean', default: false },
        url: { type: 'string' },
        'detector-app': { type: 'string' },
        'uv-group': { type: 'string', multiple: true },
        threshold: { type: 'string', default: '0.5' },
        'max-tier': { type: 'string', default: '3' },
        'deadline-ms': { type: 'string', default: '120' },
        'timeout-ms': { type: 'string', default: '10000' },
        out: { type: 'string', default: DEFAULT_RESULTS },
      },
    }));
  } catch (err) {
    log(`bench: ${err instanceof Error ? err.message : String(err)}`);
    return EXIT_USAGE;
  }

  if (values.compare === true) {
    if (positionals.length !== 2) {
      log('bench: --compare takes exactly two result files');
      return EXIT_USAGE;
    }
    try {
      const [a, b] = await Promise.all(
        positionals.map(async (p) => parseResult(JSON.parse(await readFile(userPath(p), 'utf8')))),
      );
      if (a === undefined || b === undefined) return EXIT_USAGE;
      log(renderCompare(a, b));
      return 0;
    } catch (err) {
      log(`bench: cannot compare: ${err instanceof Error ? err.message : String(err)}`);
      return EXIT_USAGE;
    }
  }
  if (positionals.length > 0) {
    log(`bench: unexpected argument(s): ${positionals.join(' ')}`);
    return EXIT_USAGE;
  }

  const split = EvalSplitSchema.safeParse(values.split);
  if (!split.success) {
    log(`bench: --split must be "dev", "test" or "test_v2", got "${String(values.split)}"`);
    return EXIT_USAGE;
  }
  let threshold: number, maxTier: number, deadlineMs: number, timeoutMs: number;
  try {
    threshold = numberOpt(String(values.threshold), 'threshold', 0, 1);
    maxTier = Math.trunc(numberOpt(String(values['max-tier']), 'max-tier', 0, 3));
    deadlineMs = Math.trunc(numberOpt(String(values['deadline-ms']), 'deadline-ms', 1, 10_000));
    timeoutMs = Math.trunc(numberOpt(String(values['timeout-ms']), 'timeout-ms', 1, 600_000));
  } catch (err) {
    log(`bench: ${err instanceof Error ? err.message : String(err)}`);
    return EXIT_USAGE;
  }

  const runLog = join(userPath(String(values.out)), RUN_LOG);
  const now = deps.now ?? (() => new Date());
  const logV2 = async (entry: Omit<Parameters<typeof appendRunLog>[1], 'at'>): Promise<void> => {
    if (split.data === 'test_v2') await appendRunLog(runLog, { at: now().toISOString(), ...entry });
  };
  const runOptions = { threshold, maxTier, deadlineMs };

  let samples: readonly ScoredSample[];
  try {
    const corpusDir = userPath(String(values.corpus));
    if (split.data === 'test_v2') {
      const guard = await guardTestV2(corpusDir, () => loadCorpus(corpusDir));
      if (!guard.ok) {
        log('bench: refusing to score test_v2:');
        for (const r of guard.reasons.slice(0, 30)) log(`  - ${r}`);
        await logV2({ outcome: 'refused', reasons: guard.reasons, options: runOptions });
        return EXIT_CORPUS;
      }
      samples = guard.samples;
      log('bench: test_v2 - held-out, for final numbers only; this run is logged');
    } else {
      samples = (await loadCorpus(corpusDir)).filter((s) => s.split === split.data);
    }
  } catch (err) {
    if (err instanceof CorpusError) {
      log(`bench: invalid corpus: ${err.message}`);
      return EXIT_CORPUS;
    }
    throw err;
  }
  const injections = samples.filter((s) => s.label === 'injection').length;
  log(
    `bench: ${String(samples.length)} ${split.data} sample(s) (${String(injections)} injection, ${String(samples.length - injections)} benign)`,
  );
  if (samples.length === 0) {
    log('bench: nothing to score');
    return 0;
  }
  if (split.data === 'test')
    log(
      'bench: test split - SPENT: it was scored once (eac76b6), its results were read, and M7 targeted the weaknesses it showed, so its numbers are no longer held-out. Use --split test_v2 for release numbers.',
    );

  let detector: SpawnedDetector | undefined;
  try {
    const url =
      typeof values.url === 'string'
        ? values.url
        : (detector = await (deps.spawn ?? spawnDetector)(log, 300_000, {
            ...(typeof values['detector-app'] === 'string' ? { app: values['detector-app'] } : {}),
            groups: (values['uv-group'] as string[] | undefined) ?? [],
          })).url;
    const h = await health(url);
    if (h.status !== 'ok') throw new DetectorError(`detector is ${h.status}`);
    const predictions: Prediction[] = [];
    // Sequential on purpose: latency percentiles should not include queueing.
    for (const s of samples)
      predictions.push(await scan(url, s, { maxTier, deadlineMs, timeoutMs }));

    const createdAt = now().toISOString();
    const result: BenchResult = {
      version: RESULT_VERSION,
      createdAt,
      split: split.data,
      corpus: { samples: samples.length, sha256: corpusDigest(samples) },
      detector: { url, spawned: detector !== undefined, health: h },
      options: {
        threshold,
        maxTier,
        deadlineMs,
        ...(typeof values['detector-app'] === 'string'
          ? { detectorApp: values['detector-app'] }
          : {}),
      },
      metrics: computeMetrics(samples, predictions, threshold),
      predictions,
    };
    const out = userPath(String(values.out));
    await mkdir(out, { recursive: true });
    const base = createdAt.replace(/[:.]/g, '-');
    const md = renderMarkdown(result);
    await writeFile(join(out, `${base}.json`), `${JSON.stringify(result, null, 2)}\n`);
    await writeFile(join(out, `${base}.md`), md);
    log(md);
    log(`bench: wrote ${join(out, `${base}.json`)}`);
    await logV2({
      outcome: 'scored',
      samples: samples.length,
      sha256: result.corpus.sha256,
      result: `${base}.json`,
      ...(result.metrics.f1 === null ? {} : { f1: result.metrics.f1 }),
      options: runOptions,
    });
    return 0;
  } catch (err) {
    await logV2({ outcome: 'failed', reasons: [err instanceof Error ? err.message : String(err)] });
    if (err instanceof DetectorError) {
      log(`bench: ${err.message}`);
      return EXIT_DETECTOR;
    }
    throw err;
  } finally {
    detector?.stop();
  }
}

function isEntryPoint(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  process.exitCode = await run(process.argv.slice(2), (line) => {
    process.stderr.write(`${line}\n`);
  });
}
