import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { DetectorError, health } from './scanner.js';

const DETECTOR_DIR = fileURLToPath(new URL('../../../packages/detector/', import.meta.url));

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => {
        if (addr !== null && typeof addr === 'object') resolve(addr.port);
        else reject(new Error('no port'));
      });
    });
  });
}

export interface SpawnedDetector {
  readonly url: string;
  stop(): void;
}

/** Start the local detector (`uv run uvicorn`) and wait until /healthz says ok. */
export async function spawnDetector(
  log: (l: string) => void,
  timeoutMs = 90_000,
  /** The ASGI app (a baseline, for example) and extra uv dependency groups it needs. */
  opts: { app?: string; groups?: readonly string[] } = {},
): Promise<SpawnedDetector> {
  const app = opts.app ?? 'detector.app:app';
  if (!/^[a-z_][a-z0-9_.]*:[a-z_][a-z0-9_]*$/.test(app))
    throw new Error(`bad detector app: ${app}`);
  const port = await freePort();
  const url = `http://127.0.0.1:${String(port)}`;
  const child: ChildProcess = spawn(
    'uv',
    [
      'run',
      ...(opts.groups ?? []).flatMap((g) => ['--group', g]),
      // `python -m`, not the uvicorn.exe launcher: Windows Application Control can block
      // console-script launchers in the venv while allowing the interpreter.
      'python',
      '-m',
      'uvicorn',
      app,
      '--host',
      '127.0.0.1',
      '--port',
      String(port),
      '--log-level',
      'warning',
    ],
    {
      cwd: DETECTOR_DIR,
      stdio: ['ignore', 'ignore', 'inherit'],
    },
  );
  const stop = (): void => {
    if (child.exitCode !== null || child.pid === undefined) return;
    if (process.platform === 'win32')
      spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    else child.kill('SIGTERM');
  };
  const state = { exited: false };
  child.once('exit', () => {
    state.exited = true;
  });
  const deadline = Date.now() + timeoutMs;
  log(`bench: starting the detector on ${url}`);
  while (Date.now() < deadline) {
    if (state.exited)
      throw new DetectorError(
        'the detector exited during startup (is uv installed and `uv sync` done?)',
      );
    try {
      if ((await health(url, 1000)).status === 'ok') return { url, stop };
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  stop();
  throw new DetectorError(
    `the detector did not become healthy within ${String(timeoutMs / 1000)}s`,
  );
}
