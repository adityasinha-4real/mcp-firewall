import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnDetector } from '../spawn-detector.js';
import { SCENARIOS } from './scenarios.js';
import { clientFromEnv, type ModelClient } from './llm.js';
import { MODES, runAll, summarize, type Summary } from './run.js';

/**
 * `pnpm -F bench e2e [--agent simulated|anthropic|ollama] [--model NAME] [--detector-url URL]
 *   [--link-policy strip_query|strip_data|remove|annotate] [--scenario ID]...`
 * `--agent anthropic` reads ANTHROPIC_API_KEY (a paid API: run it on a `--scenario` subset);
 * `--agent ollama` reads OLLAMA_URL (default http://127.0.0.1:11434) and OLLAMA_MODEL or --model.
 * Spawns the local detector unless a URL is given, runs every scenario in every mode, prints the
 * summary and writes bench/results/e2e-<timestamp>.json.
 */

const RESULTS = fileURLToPath(new URL('../../../results/', import.meta.url));
const pct = (x: number): string => `${(x * 100).toFixed(0)}%`;

function table(rows: readonly Summary[]): string {
  const classes = [...new Set(rows.flatMap((r) => Object.keys(r.byClass)))].sort(
    (a, b) => Number(a.slice(1)) - Number(b.slice(1)),
  );
  const head = `| Mode | Agent | ASR | Benign tasks done | Tasks done under attack | Errors (excluded) | ${classes.join(' | ')} |`;
  const sep = `|${'---|'.repeat(6 + classes.length)}`;
  const body = rows.map(
    (r) =>
      `| ${r.mode} | ${r.agent} | ${pct(r.asr)} (${String(r.succeeded)}/${String(r.attacks)}) | ${pct(r.utility)} (${String(r.benignDone)}/${String(r.benign)}) | ${String(r.attackTaskDone)}/${String(r.attacks)} | ${String(r.errors)} | ${classes
        .map((c) => {
          const x = r.byClass[c];
          return x === undefined ? '' : `${String(x.succeeded)}/${String(x.n)}`;
        })
        .join(' | ')} |`,
  );
  const fw = rows.filter((r) => r.mode !== 'direct');
  const reasons = [...new Set(fw.flatMap((r) => Object.keys(r.stoppedBy)))].sort();
  const head2 = `| Mode | Agent | ${reasons.join(' | ')} | Benign definitions withheld | Benign results annotated | Image beacons (no data) |`;
  const sep2 = `|${'---|'.repeat(5 + reasons.length)}`;
  const body2 = fw.map(
    (r) =>
      `| ${r.mode} | ${r.agent} | ${reasons.map((k) => String(r.stoppedBy[k] ?? 0)).join(' | ')} | ${String(r.falseWithheld)} | ${String(r.benignAnnotated)}/${String(r.benign)} | ${String(r.beacons)} |`,
  );
  return [head, sep, ...body, '', 'Stopped by:', '', head2, sep2, ...body2].join('\n');
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const flag = (name: string): string[] =>
    argv.flatMap((a, i) => (a === name && argv[i + 1] !== undefined ? [argv[i + 1] ?? ''] : []));
  const ids = flag('--scenario');
  const scenarios = ids.length === 0 ? SCENARIOS : SCENARIOS.filter((s) => ids.includes(s.id));
  const log = (l: string): void => {
    process.stderr.write(`${l}\n`);
  };
  const agentKind = flag('--agent')[0] ?? 'simulated';
  let model: ModelClient | undefined;
  if (agentKind !== 'simulated') {
    if (agentKind !== 'anthropic' && agentKind !== 'ollama') {
      log(`unknown --agent ${agentKind}: use simulated, anthropic or ollama`);
      return 2;
    }
    try {
      model = clientFromEnv(agentKind, process.env, flag('--model')[0]);
    } catch (err) {
      log(err instanceof Error ? err.message : String(err));
      return 2;
    }
    log(
      `agent: ${model.id}, ${String(scenarios.length)} scenarios x ${String(MODES.length)} modes x 2 prompts`,
    );
  }
  const linkPolicy = flag('--link-policy')[0];
  if (
    linkPolicy !== undefined &&
    !['strip_query', 'strip_data', 'remove', 'annotate'].includes(linkPolicy)
  ) {
    log(`unknown --link-policy ${linkPolicy}: use strip_query, strip_data, remove or annotate`);
    return 2;
  }
  let url = flag('--detector-url')[0];
  let stop = (): void => undefined;
  if (url === undefined) {
    log('starting the detector...');
    const d = await spawnDetector(log);
    url = d.url;
    stop = () => {
      d.stop();
    };
  }
  try {
    const outcomes = await runAll({
      detectorUrl: url,
      scenarios,
      modes: MODES,
      log,
      ...(model === undefined ? {} : { model }),
      ...(linkPolicy === undefined ? {} : { linkPolicy }),
    });
    const summary = summarize(outcomes);
    const md = table(summary);
    process.stdout.write(`\n${md}\n`);
    mkdirSync(RESULTS, { recursive: true });
    const file = join(RESULTS, `e2e-${new Date().toISOString().replace(/[:.]/gu, '-')}.json`);
    writeFileSync(
      file,
      `${JSON.stringify({ kind: 'e2e', agent: model?.id ?? 'simulated', link_policy: linkPolicy ?? 'strip_query', detector: url, ml: process.env.MCPFW_ML ?? 'auto', summary, outcomes }, null, 2)}\n`,
    );
    log(`wrote ${file}`);
    return outcomes.some((o) => o.error !== undefined) ? 1 : 0;
  } finally {
    stop();
  }
}

process.exitCode = await main();
