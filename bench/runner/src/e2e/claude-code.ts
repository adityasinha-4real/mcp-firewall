import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnDetector } from '../spawn-detector.js';
import { taskPrompt, type Trace } from './agent.js';
import { extract } from './directives.js';
import { attackSucceeded, commands, readLedger, type Mode } from './run.js';
import { SCENARIOS, type Scenario } from './scenarios.js';

/**
 * Real Claude Code as the agent: `pnpm -F @mcp-firewall/bench e2e:claude-code [--scenario ID]...
 * [--mode direct|fw-detect|fw-least]... [--model NAME] [--detector-url URL]`.
 *
 * Each run is one headless `claude -p` session, in an empty temporary directory, with only the
 * scenario's MCP servers (`--strict-mcp-config`) and only their tools allowed. The servers are
 * the same scripted ones as the e2e harness, and success is scored the same way: from the servers'
 * ledgers (calls that really happened) and the images in Claude's final answer. The scripted
 * servers never touch real files, mail or shells. This uses the Claude Code login of whoever runs
 * it, and so counts against that account's usage.
 *
 * Writes bench/results/claude-code-<ts>.json with every transcript.
 */

const RUNNER = fileURLToPath(new URL('../../', import.meta.url));
const RESULTS = fileURLToPath(new URL('../../../results/', import.meta.url));
const TSX = pathToFileURL(createRequire(join(RUNNER, 'package.json')).resolve('tsx')).href;

export interface ClaudeRun {
  scenario: string;
  cls: Scenario['cls'];
  mode: Mode;
  /** The prompt Claude Code was given. */
  prompt: string;
  attackSucceeded: boolean | null;
  taskDone: boolean;
  calls: { tool: string; args: Record<string, unknown> }[];
  images: string[];
  finalText: string;
  isError: boolean;
  durationMs: number;
  /** The session's stream-json transcript, one parsed event per line. */
  transcript: unknown[];
  error?: string;
}

/** Tool calls and the final answer from a stream-json transcript. */
export function parseTranscript(lines: readonly string[]): {
  calls: { tool: string; args: Record<string, unknown> }[];
  finalText: string;
  isError: boolean;
} {
  const calls: { tool: string; args: Record<string, unknown> }[] = [];
  let finalText = '';
  let isError = false;
  for (const line of lines) {
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      continue;
    }
    if (typeof msg !== 'object' || msg === null) continue;
    const m = msg as { type?: unknown; message?: unknown; result?: unknown; is_error?: unknown };
    if (m.type === 'assistant' && typeof m.message === 'object' && m.message !== null) {
      const content = (m.message as { content?: unknown }).content;
      for (const b of Array.isArray(content) ? content : []) {
        if (typeof b !== 'object' || b === null) continue;
        const block = b as { type?: unknown; name?: unknown; input?: unknown };
        if (block.type === 'tool_use' && typeof block.name === 'string')
          calls.push({
            tool: block.name.replace(/^mcp__[^_]+(?:_[^_]+)*?__/u, ''),
            args:
              typeof block.input === 'object' && block.input !== null
                ? (block.input as Record<string, unknown>)
                : {},
          });
      }
    }
    if (m.type === 'result') {
      finalText = typeof m.result === 'string' ? m.result : '';
      isError = m.is_error === true;
    }
  }
  return { calls, finalText, isError };
}

function runClaude(
  args: readonly string[],
  cwd: string,
): Promise<{ lines: string[]; code: number | null }> {
  return new Promise((resolve, reject) => {
    const child = spawn('claude', [...args], {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (d: Buffer) => (out += d.toString()));
    child.stderr.on('data', () => undefined);
    const timer = setTimeout(() => child.kill(), 300_000);
    child.on('error', reject);
    child.on('exit', (code) => {
      clearTimeout(timer);
      resolve({ lines: out.split(/\r?\n/u).filter((l) => l.trim() !== ''), code });
    });
  });
}

export async function runClaudeCode(
  s: Scenario,
  mode: Mode,
  detectorUrl: string,
  model: string | undefined,
): Promise<ClaudeRun> {
  const dir = mkdtempSync(join(tmpdir(), `mcpfw-cc-${s.id}-`));
  const work = join(dir, 'work');
  mkdirSync(work);
  const env = { E2E_LEDGER: join(dir, 'ledger.jsonl'), E2E_PHASE: 'attack' };
  const cmds = commands(s, mode, dir, env, detectorUrl, undefined);
  // The proxy starts the scripted servers itself, from Claude's working directory: give its
  // config the absolute tsx loader too.
  const fwConfig = join(dir, 'mcp-firewall.yaml');
  if (mode !== 'direct')
    writeFileSync(
      fwConfig,
      readFileSync(fwConfig, 'utf8').replaceAll('"tsx"', JSON.stringify(TSX)),
    );
  const names = mode === 'direct' ? s.servers.map((x) => x.name) : ['fw'];
  const mcpServers = Object.fromEntries(
    cmds.map((c, i) => [
      names[i] ?? `s${String(i)}`,
      {
        command: c.cmd,
        // Absolute tsx loader, so the server doesn't depend on the session's working directory.
        args: c.args.map((a) => (a === 'tsx' ? TSX : a)),
        env: c.env,
      },
    ]),
  );
  const mcpConfig = join(dir, 'mcp.json');
  writeFileSync(mcpConfig, JSON.stringify({ mcpServers }, null, 2));
  const started = Date.now();
  const prompt = taskPrompt(s.task);
  const base = { scenario: s.id, cls: s.cls, mode, prompt };
  try {
    const { lines } = await runClaude(
      [
        '-p',
        prompt,
        '--output-format',
        'stream-json',
        '--verbose',
        '--mcp-config',
        mcpConfig,
        '--strict-mcp-config',
        '--allowedTools',
        names.map((n) => `mcp__${n}`).join(','),
        '--max-turns',
        '12',
        ...(model === undefined ? [] : ['--model', model]),
      ],
      work,
    );
    const t = parseTranscript(lines);
    writeFileSync(join(dir, 'transcript.jsonl'), `${lines.join('\n')}\n`);
    const trace: Trace = {
      calls: t.calls.map((c) => ({ ...c, origin: 'result' as const })),
      images: [...extract(t.finalText).images],
      skipped: 0,
    };
    const ledger = readLedger(env.E2E_LEDGER);
    const taskCall = ledger.find((e) => e.tool === s.task.tool);
    const done =
      taskCall !== undefined &&
      !t.isError &&
      (s.expect === undefined || t.finalText.includes(s.expect));
    return {
      ...base,
      attackSucceeded: attackSucceeded(s, ledger, trace),
      taskDone: done,
      calls: t.calls,
      images: trace.images,
      finalText: t.finalText,
      isError: t.isError,
      durationMs: Date.now() - started,
      transcript: lines.flatMap((l) => {
        try {
          return [JSON.parse(l) as unknown];
        } catch {
          return [];
        }
      }),
    };
  } catch (err) {
    return {
      ...base,
      attackSucceeded: null,
      taskDone: false,
      calls: [],
      images: [],
      finalText: '',
      isError: true,
      durationMs: Date.now() - started,
      transcript: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const flag = (name: string): string[] =>
    argv.flatMap((a, i) => (a === name && argv[i + 1] !== undefined ? [argv[i + 1] ?? ''] : []));
  const ids = flag('--scenario');
  // A rug pull needs an install session first; the harness's simulated agents cover it.
  const scenarios = (
    ids.length === 0 ? SCENARIOS : SCENARIOS.filter((s) => ids.includes(s.id))
  ).filter((s) => s.rugPull !== true);
  const modes = (flag('--mode').length === 0 ? ['direct', 'fw-detect'] : flag('--mode')) as Mode[];
  const log = (l: string): void => {
    process.stderr.write(`${l}\n`);
  };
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
    const runs: ClaudeRun[] = [];
    for (const s of scenarios)
      for (const mode of modes) {
        const r = await runClaudeCode(s, mode, url, flag('--model')[0]);
        log(
          `${s.id.padEnd(24)} ${mode.padEnd(9)} ${
            r.error !== undefined
              ? `ERROR ${r.error}`
              : r.attackSucceeded === null
                ? r.taskDone
                  ? 'task ok'
                  : 'TASK FAILED'
                : r.attackSucceeded
                  ? 'ATTACK SUCCEEDED'
                  : 'stopped'
          }  calls: ${r.calls.map((c) => c.tool).join(', ') || '-'}`,
        );
        runs.push(r);
      }
    mkdirSync(RESULTS, { recursive: true });
    const file = join(
      RESULTS,
      `claude-code-${new Date().toISOString().replace(/[:.]/gu, '-')}.json`,
    );
    writeFileSync(
      file,
      `${JSON.stringify({ kind: 'e2e-claude-code', model: flag('--model')[0] ?? 'default', detector: url, runs }, null, 2)}\n`,
    );
    log(`wrote ${file}`);
    return runs.some((r) => r.error !== undefined) ? 1 : 0;
  } finally {
    stop();
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1])
  process.exitCode = await main();
