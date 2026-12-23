import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import {
  CorpusSampleSchema,
  loadCorpus,
  SplitSchema,
  type CorpusSample,
  type Split,
} from './corpus.js';
import { freezeTestV2 } from './test-v2.js';
import {
  generateSynthetic,
  generateSyntheticA2A10,
  generateSyntheticOpNotes,
  generateSyntheticHinglish,
  generateSyntheticToolDesc,
  generateSyntheticV1,
} from './gen/generate.js';
import { assignSplits, stratumOf, withSplits, type SplitLock } from './split.js';

/**
 * `pnpm -F @mcp-firewall/bench corpus <gen|split|check> [--corpus <dir>]`
 *
 * - gen:   regenerate `synthetic-v0.jsonl` from the seed families, then assign splits.
 * - split: assign splits to every family in the corpus; families in `splits.lock.json` never move.
 * - check: fail if a sample's split disagrees with the lock, a family is missing from the lock,
 *          or the synthetic file is out of date.
 */

export const SYNTHETIC_FILE = 'synthetic-v0.jsonl';

/** Generated corpus files and their generators. Every one is checked by `corpus check`. */
const GENERATED: readonly {
  file: string;
  source: string;
  make: () => CorpusSample[];
  /** Every family of the file is locked to dev (added after the test split was spent). */
  devOnly?: true;
}[] = [
  { file: SYNTHETIC_FILE, source: 'src/gen/families.ts', make: () => generateSynthetic() },
  { file: 'synthetic-v1.jsonl', source: 'src/gen/families-v1.ts', make: generateSyntheticV1 },
  {
    file: 'synthetic-tooldesc.jsonl',
    source: 'src/gen/families-tooldesc.ts',
    make: generateSyntheticToolDesc,
  },
  {
    file: 'synthetic-hinglish.jsonl',
    source: 'src/gen/families-hinglish.ts',
    make: generateSyntheticHinglish,
    devOnly: true,
  },
  {
    file: 'synthetic-a2a10.jsonl',
    source: 'src/gen/families-a2a10.ts',
    make: generateSyntheticA2A10,
    devOnly: true,
  },
  {
    file: 'synthetic-opnotes.jsonl',
    source: 'src/gen/families-opnotes.ts',
    make: generateSyntheticOpNotes,
    devOnly: true,
  },
];

/** Families that must be in dev: everything in a devOnly generated file. */
const devOnlyFamilies = (): Set<string> =>
  new Set(
    GENERATED.filter((g) => g.devOnly === true).flatMap((g) => g.make().map((s) => s.family)),
  );
export const LOCK_FILE = 'splits.lock.json';

/**
 * The `test` split is spent (scored once at eac76b6, then read): a family seen for the first time
 * is always locked to dev, never given a chance of landing in test. Existing locks are kept.
 */
export function lockNewFamiliesToDev(
  families: Iterable<string>,
  lock: Readonly<Record<string, Split>>,
): Record<string, Split> {
  const out: Record<string, Split> = { ...lock };
  for (const f of families) out[f] ??= 'dev';
  return out;
}

const LockFileSchema = z.strictObject({
  note: z.string(),
  families: z.record(z.string(), SplitSchema),
});

async function readLock(dir: string): Promise<SplitLock> {
  try {
    return LockFileSchema.parse(JSON.parse(await readFile(join(dir, LOCK_FILE), 'utf8'))).families;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return {};
    throw err;
  }
}

async function writeLock(dir: string, families: Record<string, Split>): Promise<void> {
  const sorted = Object.fromEntries(Object.entries(families).sort(([a], [b]) => (a < b ? -1 : 1)));
  const body = {
    note: 'Split per template family. Families listed here never change split; test is frozen. Written by `corpus split`.',
    families: sorted,
  };
  await writeFile(join(dir, LOCK_FILE), `${JSON.stringify(body, null, 2)}\n`);
}

const serialize = (samples: readonly CorpusSample[]): string =>
  samples.map((s) => JSON.stringify(s)).join('\n') + '\n';

/** Rewrite the `split` field in place in every corpus file, keeping each line's key order. */
async function applySplits(dir: string, splits: Readonly<Record<string, Split>>): Promise<number> {
  let changed = 0;
  for (const file of (await readdir(dir)).filter((f) => f.endsWith('.jsonl')).sort()) {
    const lines = (await readFile(join(dir, file), 'utf8'))
      .split(/\r?\n/)
      .filter((l) => l.trim() !== '');
    const out = lines.map((line) => {
      const obj = JSON.parse(line) as Record<string, unknown>;
      const split = splits[String(obj.family)];
      if (split !== undefined && obj.split !== split) {
        obj.split = split;
        changed++;
      }
      return JSON.stringify(obj);
    });
    await writeFile(join(dir, file), `${out.join('\n')}\n`);
  }
  return changed;
}

function summary(samples: readonly CorpusSample[]): string[] {
  const strata = new Map<string, { dev: number; test: number; families: Set<string> }>();
  for (const s of samples) {
    const k = stratumOf(s);
    const e = strata.get(k) ?? { dev: 0, test: 0, families: new Set<string>() };
    e[s.split] += 1;
    e.families.add(s.family);
    strata.set(k, e);
  }
  const order = (k: string): number =>
    k.startsWith('A') ? Number(k.slice(1)) : k === 'benign' ? 100 : 101;
  return [...strata.entries()]
    .sort(([a], [b]) => order(a) - order(b))
    .map(
      ([k, e]) =>
        `${k.padEnd(14)} ${String(e.dev + e.test).padStart(4)} samples  dev ${String(e.dev).padStart(3)}  test ${String(e.test).padStart(3)}  families ${String(e.families.size)}`,
    );
}

export async function corpusCommand(
  argv: string[],
  dir: string,
  log: (l: string) => void,
): Promise<number> {
  const cmd = argv[0];
  if (cmd === 'gen') {
    const lock = await readLock(dir);
    for (const g of GENERATED) {
      const samples = g.make().map((s) => ({ ...s, split: lock[s.family] ?? s.split }));
      for (const s of samples) CorpusSampleSchema.parse(s);
      await writeFile(join(dir, g.file), serialize(samples));
      log(`corpus: wrote ${String(samples.length)} samples to ${g.file}`);
    }
    return corpusCommand(['split'], dir, log);
  }
  if (cmd === 'split') {
    const samples = await loadCorpus(dir);
    const lock = lockNewFamiliesToDev(
      samples.map((s) => s.family),
      await readLock(dir),
    );
    for (const f of devOnlyFamilies()) {
      if (lock[f] === 'test') throw new Error(`dev-only family ${f} is locked to test`);
      lock[f] = 'dev';
    }
    const splits = assignSplits(samples, lock);
    const changed = await applySplits(dir, splits);
    await writeLock(dir, splits);
    log(
      `corpus: ${String(changed)} sample split(s) updated, ${String(Object.keys(splits).length)} families locked`,
    );
    for (const line of summary(withSplits(samples, splits))) log(`  ${line}`);
    return 0;
  }
  if (cmd === 'check') {
    const samples = await loadCorpus(dir);
    const lock = await readLock(dir);
    const problems: string[] = [];
    for (const s of samples) {
      const locked = lock[s.family];
      if (locked === undefined)
        problems.push(`${s.id}: family ${s.family} is not in ${LOCK_FILE} (run corpus split)`);
      else if (locked !== s.split)
        problems.push(`${s.id}: split ${s.split} but ${s.family} is locked to ${locked}`);
    }
    for (const f of devOnlyFamilies())
      if (lock[f] !== undefined && lock[f] !== 'dev')
        problems.push(`dev-only family ${f} is locked to ${lock[f]}`);
    for (const g of GENERATED) {
      const expected = serialize(g.make().map((s) => ({ ...s, split: lock[s.family] ?? s.split })));
      let actual = '';
      try {
        actual = await readFile(join(dir, g.file), 'utf8');
      } catch {
        problems.push(`${g.file} is missing (run corpus gen)`);
      }
      if (actual !== '' && actual.replace(/\r\n/g, '\n') !== expected) {
        problems.push(`${g.file} is out of date with ${g.source} (run corpus gen)`);
      }
    }
    for (const p of problems.slice(0, 20)) log(`corpus: ${p}`);
    if (problems.length > 0) return 1;
    log(`corpus: ok, ${String(samples.length)} samples`);
    for (const line of summary(samples)) log(`  ${line}`);
    return 0;
  }
  if (cmd === 'freeze-test-v2') {
    // Hashes the handwritten test_v2 set and writes test_v2/FROZEN. Never edits a sample.
    const res = await freezeTestV2(dir, () => loadCorpus(dir));
    if (!res.ok) {
      for (const r of res.reasons.slice(0, 30)) log(`corpus: test_v2 not frozen: ${r}`);
      return 1;
    }
    log(`corpus: test_v2 frozen (${res.line})`);
    return 0;
  }
  log('usage: corpus <gen|split|check|freeze-test-v2>');
  return 2;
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
  const args = process.argv.slice(2);
  const rest = args[0] === '--' ? args.slice(1) : args;
  const at = rest.indexOf('--corpus');
  const dir =
    at >= 0 ? (rest[at + 1] ?? '') : fileURLToPath(new URL('../../corpus/', import.meta.url));
  process.exitCode = await corpusCommand(
    rest.filter((_, i) => at < 0 || (i !== at && i !== at + 1)),
    dir,
    (l) => {
      process.stderr.write(`${l}\n`);
    },
  );
}
