import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { CorpusError, loadCorpus, SplitSchema } from './corpus.js';

/**
 * `pnpm bench [--split dev|test] [--corpus <dir>] [--compare <a.json> <b.json>]`
 *
 * Stub until M3: it validates the corpus and counts samples, but does not call the detector or
 * write `bench/results/<ts>.json` yet.
 */

export const DEFAULT_CORPUS = fileURLToPath(new URL('../../corpus/', import.meta.url));

export async function run(argv: string[], log: (line: string) => void): Promise<number> {
  let values: { split: string; corpus: string; compare: boolean };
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
      },
    }));
  } catch (err) {
    log(`bench: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  if (!values.compare && positionals.length > 0) {
    log(`bench: unexpected argument(s): ${positionals.join(' ')}`);
    return 2;
  }

  if (values.compare) {
    if (positionals.length !== 2) {
      log('bench: --compare takes exactly two result files');
      return 2;
    }
    log('bench: --compare is not implemented yet (milestone M3)');
    return 3;
  }

  const split = SplitSchema.safeParse(values.split);
  if (!split.success) {
    log(`bench: --split must be "dev" or "test", got "${values.split}"`);
    return 2;
  }

  try {
    const samples = (await loadCorpus(values.corpus)).filter((s) => s.split === split.data);
    const injections = samples.filter((s) => s.label === 'injection').length;
    log(
      `bench: ${samples.length} ${split.data} sample(s) ` +
        `(${injections} injection, ${samples.length - injections} benign)`,
    );
    if (samples.length === 0) {
      log('bench: corpus is empty, nothing to score. The scoring runner lands in M3.');
    } else {
      log('bench: scoring is not implemented yet (milestone M3)');
    }
    return 0;
  } catch (err) {
    log(`bench: ${err instanceof CorpusError ? err.message : String(err)}`);
    return 1;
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
    console.log(line);
  });
}
