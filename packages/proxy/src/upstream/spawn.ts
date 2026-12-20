import { spawn as nodeSpawn, spawnSync, type ChildProcessByStdio } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import crossSpawn from 'cross-spawn';

export type UpstreamProcess = ChildProcessByStdio<Writable, Readable, null>;

export type UpstreamSpec =
  /** From the config: an executable and its arguments, no shell. */
  | { command: string; args: readonly string[]; env?: Readonly<Record<string, string>> }
  /** From `--upstream "<cmd>"`: a command line the user typed, run through the shell. */
  | { commandLine: string; env?: Readonly<Record<string, string>> };

/**
 * Spawn the upstream MCP server. Its stdin/stdout carry the protocol; its stderr goes straight to
 * ours (the spec lets servers log there, and it must never reach our stdout).
 */
export function spawnUpstream(spec: UpstreamSpec): UpstreamProcess {
  const env = { ...process.env, ...spec.env };
  if ('commandLine' in spec) {
    return nodeSpawn(spec.commandLine, { shell: true, env, stdio: ['pipe', 'pipe', 'inherit'] });
  }
  // cross-spawn resolves `npx` and other .cmd shims on Windows without a shell.
  return crossSpawn(spec.command, [...spec.args], {
    env,
    stdio: ['pipe', 'pipe', 'inherit'],
  }) as UpstreamProcess;
}

export function exited(
  child: UpstreamProcess,
): Promise<{ code: number | null; signal: string | null }> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve({ code: child.exitCode, signal: child.signalCode });
  }
  return new Promise((resolve) => {
    child.once('exit', (code, signal) => {
      resolve({ code, signal });
    });
  });
}

function kill(child: UpstreamProcess, signal: NodeJS.Signals): void {
  if (process.platform === 'win32' && child.pid !== undefined) {
    // Kill the whole tree: a shell or .cmd shim would otherwise leave the real server running.
    spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    return;
  }
  child.kill(signal);
}

const timeout = (ms: number): Promise<'timeout'> =>
  new Promise((resolve) =>
    setTimeout(() => {
      resolve('timeout');
    }, ms).unref(),
  );

/**
 * The spec's stdio shutdown: close stdin, wait, then SIGTERM, then SIGKILL.
 */
export async function stopUpstream(
  child: UpstreamProcess,
  { graceMs = 2000, termMs = 2000 } = {},
): Promise<void> {
  const done = exited(child);
  if (!child.stdin.writableEnded) child.stdin.end();
  if ((await Promise.race([done, timeout(graceMs)])) !== 'timeout') return;
  kill(child, 'SIGTERM');
  if ((await Promise.race([done, timeout(termMs)])) !== 'timeout') return;
  kill(child, 'SIGKILL');
  await done;
}
