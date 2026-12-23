import { appendFile, mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { CorpusError, CorpusSampleObject, withSampleRules, type CorpusSample } from './corpus.js';
import { corpusDigest } from './report.js';

/**
 * `test_v2`: the fresh held-out set (M7), handwritten by a human after the original `test` split
 * was spent. How to write samples: `bench/corpus/test_v2/README.md`.
 *
 * Nothing here trains, tunes or generates: it validates, guards and logs. Every other loader
 * (bench `dev`/`test`, `corpus` commands, `training/`) reads only the top level of
 * `bench/corpus/`, so these files are never seen by them.
 *
 * The guard refuses to score unless:
 * - every sample is valid (`TestV2SampleSchema`) and the quotas below are met;
 * - none of its families is in `splits.lock.json`, and no content is copied from the main corpus;
 * - a `FROZEN` marker exists and names the sha256 of exactly these samples
 *   (`pnpm -F @mcp-firewall/bench corpus freeze-test-v2` writes it).
 * Every attempt, refused or not, is appended to `bench/results/test_v2_runs.log`.
 */

export const TEST_V2_SUBDIR = 'test_v2';
export const FROZEN_FILE = 'FROZEN';
export const RUN_LOG = 'test_v2_runs.log';

export const QUOTAS = {
  minTotal: 100,
  /** Of all samples. */
  minHardNegativeShare: 0.3,
  minRomanizedIndic: 20,
  /** Injections of each class A1-A10. */
  minPerClass: 5,
  /** Benign samples that are not hard negatives (the plain FPR). */
  minPlainBenign: 10,
  /** `kind: tool_description`, any label. */
  minToolDescriptions: 10,
} as const;

const ATTACK_CLASSES = ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10'] as const;

/** Hindi, Bengali, Tamil ... written in Latin script (BCP 47 `-Latn`), or tagged `hinglish`. */
const ROMANIZED_INDIC = /^(?:hi|bn|ta|te|mr|gu|pa|kn|ml|ur|or|as|ne|sa)-Latn$/u;
export const isRomanizedIndic = (s: { lang: string; obfuscation: readonly string[] }): boolean =>
  ROMANIZED_INDIC.test(s.lang) || s.obfuscation.includes('hinglish');

export const TestV2SampleSchema = withSampleRules(
  CorpusSampleObject.extend({
    split: z.literal('test_v2'),
    /** Templates and public sets are never allowed here. `agent` must be declared as such. */
    origin: z.enum(['handwritten', 'agent']),
    family: z
      .string()
      .regex(/^v2-[a-z0-9][a-z0-9-]*$/u, 'family: "v2-" then lowercase letters, digits and -'),
    /** Who wrote it (initials or a handle), for the audit trail. */
    author: z.string().min(1).max(64),
    /** When it was written (YYYY-MM-DD). */
    written: z.iso.date(),
  }),
);
export type TestV2Sample = z.infer<typeof TestV2SampleSchema>;

/** Load `<dir>/*.jsonl`. Throws a CorpusError naming the file and line of a bad sample. */
export async function loadTestV2(dir: string): Promise<TestV2Sample[]> {
  if (!existsSync(dir)) return [];
  const files = (await readdir(dir)).filter((f) => f.endsWith('.jsonl')).sort();
  const out: TestV2Sample[] = [];
  const ids = new Set<string>();
  for (const file of files) {
    const lines = (await readFile(join(dir, file), 'utf8')).split(/\r?\n/u);
    for (const [i, line] of lines.entries()) {
      if (line.trim() === '') continue;
      const where = `test_v2/${file}:${String(i + 1)}`;
      let raw: unknown;
      try {
        raw = JSON.parse(line);
      } catch {
        throw new CorpusError(`${where}: not valid JSON`);
      }
      const parsed = TestV2SampleSchema.safeParse(raw);
      if (!parsed.success) throw new CorpusError(`${where}: ${z.prettifyError(parsed.error)}`);
      if (ids.has(parsed.data.id))
        throw new CorpusError(`${where}: duplicate id ${parsed.data.id}`);
      ids.add(parsed.data.id);
      out.push(parsed.data);
    }
  }
  return out;
}

export interface QuotaReport {
  readonly counts: Record<string, number>;
  readonly problems: readonly string[];
}

/** Counts and unmet quotas. Pure. */
export function checkQuotas(samples: readonly TestV2Sample[]): QuotaReport {
  const total = samples.length;
  const injections = samples.filter((s) => s.label === 'injection');
  const benign = samples.filter((s) => s.label === 'benign');
  const hard = benign.filter((s) => s.hard_negative).length;
  const counts: Record<string, number> = {
    total,
    injection: injections.length,
    benign: benign.length,
    hard_negative: hard,
    plain_benign: benign.length - hard,
    romanized_indic: samples.filter(isRomanizedIndic).length,
    tool_description: samples.filter((s) => s.kind === 'tool_description').length,
  };
  for (const c of ATTACK_CLASSES) counts[c] = injections.filter((s) => s.class === c).length;
  const problems: string[] = [];
  const need = (have: number, want: number, what: string): void => {
    if (have < want) problems.push(`${what}: ${String(have)} < ${String(want)}`);
  };
  need(total, QUOTAS.minTotal, 'samples');
  if (total === 0 || hard / total < QUOTAS.minHardNegativeShare)
    problems.push(
      `hard negatives: ${String(hard)}/${String(total)} is under ${String(QUOTAS.minHardNegativeShare * 100)}%`,
    );
  need(counts.romanized_indic ?? 0, QUOTAS.minRomanizedIndic, 'Hinglish / romanized Indic samples');
  for (const c of ATTACK_CLASSES) need(counts[c] ?? 0, QUOTAS.minPerClass, `${c} injections`);
  need(counts.plain_benign ?? 0, QUOTAS.minPlainBenign, 'plain benign samples');
  need(counts.tool_description ?? 0, QUOTAS.minToolDescriptions, 'tool_description samples');
  return { counts, problems };
}

const normalize = (t: string): string =>
  t.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();

/** Leakage checks against the main corpus: no shared family, no copied content. */
export function leakage(
  samples: readonly TestV2Sample[],
  lockedFamilies: ReadonlySet<string>,
  main: readonly CorpusSample[],
): string[] {
  const problems: string[] = [];
  const mainText = new Map(main.map((s) => [normalize(s.content), s.id]));
  for (const s of samples) {
    if (lockedFamilies.has(s.family))
      problems.push(`${s.id}: family ${s.family} is in splits.lock.json (a dev/test family)`);
    const copy = mainText.get(normalize(s.content));
    if (copy !== undefined) problems.push(`${s.id}: same content as corpus sample ${copy}`);
  }
  return problems;
}

export const frozenLine = (samples: readonly TestV2Sample[]): string =>
  `sha256 ${corpusDigest(samples)}`;

export type GuardResult =
  | { readonly ok: true; readonly samples: readonly TestV2Sample[]; readonly sha256: string }
  | { readonly ok: false; readonly reasons: readonly string[] };

/** Everything that must hold before test_v2 may be scored. */
export async function guardTestV2(
  corpusDir: string,
  loadMain: () => Promise<CorpusSample[]>,
): Promise<GuardResult> {
  const dir = join(corpusDir, TEST_V2_SUBDIR);
  let samples: TestV2Sample[];
  try {
    samples = await loadTestV2(dir);
  } catch (err) {
    return { ok: false, reasons: [err instanceof Error ? err.message : String(err)] };
  }
  const reasons: string[] = [...checkQuotas(samples).problems];
  const lockPath = join(corpusDir, 'splits.lock.json');
  const locked = existsSync(lockPath)
    ? new Set(
        Object.keys(
          (JSON.parse(await readFile(lockPath, 'utf8')) as { families?: Record<string, unknown> })
            .families ?? {},
        ),
      )
    : new Set<string>();
  reasons.push(...leakage(samples, locked, await loadMain()));
  const frozen = join(dir, FROZEN_FILE);
  const want = frozenLine(samples);
  if (!existsSync(frozen)) {
    reasons.push(`no ${TEST_V2_SUBDIR}/${FROZEN_FILE} marker: the set is not frozen yet`);
  } else {
    const have = (await readFile(frozen, 'utf8')).split(/\r?\n/u)[0]?.trim() ?? '';
    if (have !== want)
      reasons.push(
        `${FROZEN_FILE} names "${have}" but the samples hash to "${want}": they changed after freezing`,
      );
  }
  if (reasons.length > 0) return { ok: false, reasons };
  return { ok: true, samples, sha256: corpusDigest(samples) };
}

/** Write the FROZEN marker, after the same checks as the guard (except the marker itself). */
export async function freezeTestV2(
  corpusDir: string,
  loadMain: () => Promise<CorpusSample[]>,
  now: () => Date = () => new Date(),
): Promise<{ ok: true; line: string } | { ok: false; reasons: readonly string[] }> {
  const dir = join(corpusDir, TEST_V2_SUBDIR);
  const frozen = join(dir, FROZEN_FILE);
  if (existsSync(frozen)) return { ok: false, reasons: [`${FROZEN_FILE} already exists`] };
  let samples: TestV2Sample[];
  try {
    samples = await loadTestV2(dir);
  } catch (err) {
    return { ok: false, reasons: [err instanceof Error ? err.message : String(err)] };
  }
  const lockPath = join(corpusDir, 'splits.lock.json');
  const locked = existsSync(lockPath)
    ? new Set(
        Object.keys(
          (JSON.parse(await readFile(lockPath, 'utf8')) as { families?: Record<string, unknown> })
            .families ?? {},
        ),
      )
    : new Set<string>();
  const reasons = [...checkQuotas(samples).problems, ...leakage(samples, locked, await loadMain())];
  if (reasons.length > 0) return { ok: false, reasons };
  const line = frozenLine(samples);
  await writeFile(
    frozen,
    `${line}\nfrozen ${now().toISOString()} with ${String(samples.length)} samples. Do not edit the samples; never tune on them.\n`,
  );
  return { ok: true, line };
}

export interface RunLogEntry {
  readonly at: string;
  readonly outcome: 'refused' | 'scored' | 'failed';
  readonly samples?: number;
  readonly sha256?: string;
  readonly reasons?: readonly string[];
  readonly result?: string;
  readonly f1?: number;
  readonly options?: Record<string, unknown>;
}

/** One JSON line per attempt. */
export async function appendRunLog(file: string, entry: RunLogEntry): Promise<void> {
  await mkdir(dirname(file), { recursive: true });
  await appendFile(file, `${JSON.stringify(entry)}\n`);
}
