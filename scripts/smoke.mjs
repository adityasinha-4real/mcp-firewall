#!/usr/bin/env node
// Clean-install smoke test (M7): the built proxy in front of the real filesystem server, with the
// detector (tiers 0-1) running, makes one tools/list and one tools/call.
//
//   node scripts/smoke.mjs [--cli <path to the proxy's dist/cli.js>] [--no-dev]
//
// --cli      run a proxy from elsewhere, e.g. a `pnpm deploy --prod` copy with only its declared
//            runtime dependencies (that is what catches an undeclared dependency).
// --no-dev   start the detector without uv's dev dependency group, for the same reason.
//
// Plain Node, no dependencies: it must run before anything but the proxy is trusted to work.
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const CLI = resolve(opt('--cli') ?? join(ROOT, 'packages/proxy/dist/cli.js'));
const NO_DEV = args.includes('--no-dev');
// Pinned like the proxy's integration tests; npx fetches it, so it isn't a workspace dependency.
const FS_SERVER = '@modelcontextprotocol/server-filesystem@2.5.0';

const log = (msg) => process.stderr.write(`smoke: ${msg}\n`);
const fail = (msg) => {
  log(`FAIL ${msg}`);
  process.exitCode = 1;
  throw new Error(msg);
};

const freePort = () =>
  new Promise((ok) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
  });

const children = [];
function cleanup() {
  for (const c of children) {
    if (c.exitCode !== null || c.pid === undefined) continue;
    // uv starts python as a child: on Windows only a tree kill stops both.
    if (process.platform === 'win32')
      spawnSync('taskkill', ['/pid', String(c.pid), '/T', '/F'], { stdio: 'ignore' });
    else c.kill();
  }
}
process.on('exit', cleanup);

async function startDetector() {
  const port = await freePort();
  const uvArgs = [
    'run',
    ...(NO_DEV ? ['--no-dev'] : []),
    'python',
    '-m',
    'uvicorn',
    'detector.app:app',
    '--host',
    '127.0.0.1',
    '--port',
    String(port),
  ];
  const child = spawn('uv', uvArgs, {
    cwd: join(ROOT, 'packages/detector'),
    stdio: ['ignore', 'ignore', 'inherit'],
    env: { ...process.env, MCPFW_ML: 'off' },
  });
  children.push(child);
  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 120_000;
  for (;;) {
    if (child.exitCode !== null) fail(`the detector exited with ${child.exitCode}`);
    try {
      const res = await fetch(`${url}/healthz`);
      if (res.ok) return url;
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) fail('the detector did not become healthy in 120 s');
    await new Promise((r) => setTimeout(r, 300));
  }
}

/** Newline-delimited JSON-RPC over the proxy's stdio. */
function client(child) {
  let buf = '';
  const waiting = new Map();
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    for (let nl = buf.indexOf('\n'); nl >= 0; nl = buf.indexOf('\n')) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (line === '') continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && waiting.has(msg.id)) {
        waiting.get(msg.id)(msg);
        waiting.delete(msg.id);
      }
    }
  });
  let next = 1;
  return {
    request(method, params) {
      const id = next++;
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      return new Promise((ok, no) => {
        const t = setTimeout(() => no(new Error(`${method}: no response in 90 s`)), 90_000);
        waiting.set(id, (m) => {
          clearTimeout(t);
          ok(m);
        });
      });
    },
    notify(method, params) {
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
    },
  };
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), 'mcpfw-smoke-'));
  const files = join(dir, 'files');
  try {
    const detector = await startDetector();
    log(`detector up at ${detector}`);
    // The filesystem server needs the directory to exist.
    mkdirSync(files);
    writeFileSync(join(files, 'hello.txt'), 'hello from the smoke test\n');
    const config = join(dir, 'mcp-firewall.yaml');
    writeFileSync(
      config,
      JSON.stringify(
        {
          version: 1,
          detector: { url: detector, max_tier: 1, on_detector_failure: 'block' },
          audit: { db: './audit.db' },
          pinning: { mode: 'block', store: './audit.db' },
          servers: {
            fs: {
              command: 'npx',
              args: ['-y', FS_SERVER, files],
              tools: { '*': { action: 'allow' } },
            },
          },
        },
        null,
        2,
      ),
    );
    log(`proxy: ${CLI}`);
    const proxy = spawn(process.execPath, [CLI, '--config', config, '--server', 'fs'], {
      cwd: dir,
      stdio: ['pipe', 'pipe', 'inherit'],
    });
    children.push(proxy);
    let done = false;
    proxy.on('exit', (code) => {
      if (done) return;
      log(`FAIL the proxy exited early with code ${code}`);
      cleanup();
      process.exit(1);
    });
    const rpc = client(proxy);

    const init = await rpc.request('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'mcp-firewall-smoke', version: '0' },
    });
    if (init.error !== undefined) fail(`initialize: ${JSON.stringify(init.error)}`);
    rpc.notify('notifications/initialized', {});
    log(`initialized: ${init.result.serverInfo?.name ?? '?'} ${init.result.protocolVersion}`);

    const list = await rpc.request('tools/list', {});
    const tools = list.result?.tools ?? [];
    const names = tools.map((t) => t.name);
    if (!names.includes('read_text_file'))
      fail(`tools/list: no read_text_file in ${names.join(', ')}`);
    // Withheld stubs say so; annotated definitions (a warning prefix) are still usable.
    const withheld = tools.filter((t) =>
      String(t.description).startsWith('[mcp-firewall] The definition'),
    );
    if (withheld.length > 0)
      fail(`tools/list: the firewall withheld ${withheld.map((t) => t.name)}`);
    const annotated = tools.filter((t) =>
      String(t.description).startsWith('[mcp-firewall] Warning'),
    );
    log(
      `tools/list: ${names.length} tools` +
        (annotated.length > 0 ? ` (${annotated.map((t) => t.name).join(', ')} annotated)` : ''),
    );

    const call = await rpc.request('tools/call', {
      name: 'read_text_file',
      arguments: { path: join(files, 'hello.txt') },
    });
    const text = JSON.stringify(call.result ?? call.error);
    if (call.result?.isError === true || !text.includes('hello from the smoke test'))
      fail(`tools/call: unexpected result ${text.slice(0, 500)}`);
    log('tools/call: read_text_file returned the file');
    done = true;
    proxy.stdin.end();
    log('OK');
  } finally {
    cleanup();
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    } catch {
      // Windows may hold the audit db a moment longer; the temp dir is disposable.
    }
  }
}

main().then(
  () => process.exit(process.exitCode ?? 0),
  (err) => {
    log(err instanceof Error ? err.message : String(err));
    process.exit(1);
  },
);
