#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command, CommanderError } from 'commander';
import { AuditLogger } from './audit/logger.js';
import { ConfigError, loadConfigFile } from './config/load.js';
import type { FirewallConfig, ServerConfig } from './config/schema.js';
import { DetectorClient } from './detector/client.js';
import { Inspector } from './inbound/inspect.js';
import { decide, type Decision, type ServerPolicy, type ToolCall } from './policy/engine.js';
import { systemEnv } from './policy/env.js';
import { RateLimiter } from './policy/ratelimit.js';
import { PinChecker } from './pinning/pins.js';
import { SqlitePinStore } from './pinning/store.js';
import { PassThrough } from 'node:stream';
import { Aggregator } from './proxy/aggregator.js';
import { ProxySession, type SessionOptions } from './proxy/session.js';
import { answer, fileApprover, listPending } from './approval/file-queue.js';
import { connectUpstream, type UpstreamTarget } from './upstream/connect.js';
import { expandHeaders } from './transport/http.js';

/**
 * CLI entry point. stdout is reserved for the MCP protocol, so every human-facing message,
 * including commander's help and errors, goes to stderr.
 */

export const EXIT_OK = 0;
export const EXIT_CONFIG = 2;
export const EXIT_UPSTREAM = 4;
export const EXIT_AUDIT = 5;

const log = (msg: string): void => {
  console.error(`[mcp-firewall] ${msg}`);
};

async function checkConfig(path: string): Promise<number> {
  try {
    const config = await loadConfigFile(path);
    const servers = Object.keys(config.servers);
    log(`config OK: ${path} (${servers.length} server(s): ${servers.join(', ')})`);
    return EXIT_OK;
  } catch (err) {
    log(err instanceof ConfigError ? err.message : `cannot read config ${path}: ${String(err)}`);
    return EXIT_CONFIG;
  }
}

interface ProxyOptions {
  config: string;
  aggregate?: boolean;
  server?: string;
  upstream?: string;
  auditDb?: string;
}

interface Resolved {
  target: UpstreamTarget;
  config: FirewallConfig | undefined;
  serverName: string;
}

/** Where a configured server lives. Throws if a header needs an unset environment variable. */
function targetFor(server: ServerConfig): UpstreamTarget {
  if (server.url !== undefined) {
    const host = new URL(server.url).hostname;
    if (server.url.startsWith('http:') && !['localhost', '127.0.0.1', '[::1]'].includes(host))
      log(`WARNING ${server.url} is plain HTTP: traffic and any credentials travel unencrypted`);
    return {
      kind: 'http',
      url: server.url,
      headers: expandHeaders(server.headers ?? {}, process.env),
    };
  }
  const command = server.command ?? '';
  return {
    kind: 'spawn',
    spec:
      server.env === undefined
        ? { command, args: server.args }
        : { command, args: server.args, env: server.env },
  };
}

function resolvedFor(
  config: FirewallConfig,
  name: string,
  server: ServerConfig,
): Resolved | number {
  try {
    return { target: targetFor(server), config, serverName: name };
  } catch (err) {
    log(`server "${name}": ${err instanceof Error ? err.message : String(err)}`);
    return EXIT_CONFIG;
  }
}

/** Decide what to spawn. Returns an exit code on a config problem. */
async function resolveUpstream(opts: ProxyOptions): Promise<Resolved | number> {
  let config: FirewallConfig | undefined;
  try {
    config = await loadConfigFile(opts.config);
  } catch (err) {
    const missing = err instanceof Error && 'code' in err && err.code === 'ENOENT';
    if (!(missing && opts.upstream !== undefined)) {
      log(
        err instanceof ConfigError
          ? err.message
          : `cannot read config ${opts.config}: ${String(err)}`,
      );
      return EXIT_CONFIG;
    }
    // M1: no policy is enforced yet, so --upstream may run without a config file.
    log(`no config at ${opts.config}; proxying --upstream with no policy (audit only)`);
  }

  const names = config === undefined ? [] : Object.keys(config.servers);
  const name = opts.server ?? (names.length === 1 ? names[0] : undefined);
  const server = name === undefined ? undefined : config?.servers[name];

  if (opts.upstream !== undefined) {
    if (/^https?:\/\//iu.test(opts.upstream)) {
      return {
        target: { kind: 'http', url: opts.upstream, headers: {} },
        config,
        serverName: name ?? 'upstream',
      };
    }
    return {
      target: {
        kind: 'spawn',
        spec:
          server?.env === undefined
            ? { commandLine: opts.upstream }
            : { commandLine: opts.upstream, env: server.env },
      },
      config,
      serverName: name ?? 'upstream',
    };
  }
  if (server === undefined) {
    log(
      name === undefined
        ? `pick a server with --server (configured: ${names.join(', ')})`
        : `server "${name}" is not in ${opts.config} (configured: ${names.join(', ')})`,
    );
    return EXIT_CONFIG;
  }
  return config === undefined ? EXIT_CONFIG : resolvedFor(config, name ?? 'upstream', server);
}

/** The approval queue directory, relative to the config file like the audit db. */
function approvalDir(configPath: string, config: FirewallConfig): string {
  return resolve(dirname(resolve(configPath)), config.approval.dir);
}

/** Session options for `require_approval`: the file queue when configured, else none (deny). */
function approvalOptions(
  configPath: string,
  config: FirewallConfig | undefined,
): Pick<SessionOptions, 'approver' | 'approvalTimeoutMs'> {
  if (config === undefined || config.approval.mode !== 'file') return {};
  const dir = approvalDir(configPath, config);
  return {
    approver: fileApprover(dir, {
      onPending: (p) => {
        log(
          `approval needed for ${p.server}/${p.tool} (${p.reason}): mcp-firewall approvals approve ${p.id} (or deny)`,
        );
      },
    }),
    approvalTimeoutMs: config.approval.timeout_ms,
  };
}

/** The pin store, relative to the config file like the audit db. */
function pinStorePath(configPath: string, config: FirewallConfig): string {
  return resolve(dirname(resolve(configPath)), config.pinning.store);
}

function openPins(opts: ProxyOptions, r: Resolved): PinChecker | undefined | number {
  if (r.config === undefined || r.config.pinning.mode === 'off') return undefined;
  const path = pinStorePath(opts.config, r.config);
  try {
    return new PinChecker(new SqlitePinStore(path), r.serverName, r.config.pinning.mode);
  } catch (err) {
    // Pinning was asked for: don't run without it.
    log(`cannot open the pin store at ${path}: ${String(err)}`);
    return EXIT_AUDIT;
  }
}

/** Inbound detection, on whenever there is a config. Fail-closed handling lives in Inspector. */
function openInspector(
  r: Resolved,
  shared?: DetectorClient,
): { inspector: Inspector; client: DetectorClient } | undefined {
  const config = r.config;
  if (config === undefined) return undefined;
  const d = config.detector;
  const server = config.servers[r.serverName];
  const tools = server?.tools ?? {};
  const client = shared ?? openDetectorClient(config);
  const inspector = new Inspector({
    scan: client.scan,
    server: r.serverName,
    detector: d,
    inboundFor: (tool) => (tool === undefined ? undefined : (tools[tool] ?? tools['*'])?.inbound),
    log,
    // The exfil link guard is on whenever there is a config (A3; default strip_query).
    links: {
      policy: server?.link_policy ?? 'strip_query',
      allowedHosts: server?.allowed_link_hosts ?? [],
    },
  });
  return { inspector, client };
}

function openDetectorClient(config: FirewallConfig): DetectorClient {
  const d = config.detector;
  const client = new DetectorClient({
    url: d.url,
    maxTier: d.max_tier,
    minTier: d.min_tier,
    deadlineMs: d.deadline_ms,
    ...(d.timeout_ms === undefined ? {} : { timeoutMs: d.timeout_ms }),
    cacheSize: d.cache_size,
    maxScanChars: d.max_scan_chars,
  });
  // Say early if the detector is down, rather than on the first blocked result.
  void client.health().then(
    (h) => {
      log(`detector at ${d.url}: tiers ready ${h.tiersReady.join(', ')}`);
    },
    (err: unknown) => {
      log(
        `WARNING detector at ${d.url} is not reachable (${err instanceof Error ? err.message : String(err)}); inbound content gets on_detector_failure: ${d.on_detector_failure}`,
      );
    },
  );
  return client;
}

/** `audit.db` is relative to the config file: MCP clients start us from arbitrary directories. */
function openAudit(
  opts: ProxyOptions,
  r: Resolved,
  sessionId: string = randomUUID(),
): AuditLogger | number {
  const path =
    opts.auditDb !== undefined
      ? resolve(opts.auditDb)
      : r.config !== undefined
        ? resolve(dirname(resolve(opts.config)), r.config.audit.db)
        : resolve('data', 'audit.db');
  try {
    return AuditLogger.open({
      path,
      sessionId,
      server: r.serverName,
      logPayloads: r.config?.audit.log_payloads ?? 'redacted',
      log,
    });
  } catch (err) {
    // The audit trail is a core guarantee: don't proxy without it.
    log(`cannot open the audit log at ${path}: ${String(err)}`);
    return EXIT_AUDIT;
  }
}

/** The `tools/call` policy of one server: engine decision, then its rate limits. */
function buildPolicy(resolved: Resolved): (call: ToolCall) => Decision {
  // No config means audit-only (M1 behaviour); with a config, unlisted tools are denied.
  const serverConfig = resolved.config?.servers[resolved.serverName];
  const policy: ServerPolicy =
    resolved.config === undefined
      ? null
      : {
          tools: serverConfig?.tools ?? {},
          ...(serverConfig?.arg_rules === undefined ? {} : { arg_rules: serverConfig.arg_rules }),
        };
  const env = systemEnv();
  const limiter =
    serverConfig === undefined
      ? undefined
      : new RateLimiter({
          tools: serverConfig.tools,
          ...(serverConfig.rate_limit === undefined ? {} : { rate_limit: serverConfig.rate_limit }),
        });
  if (
    policy !== null &&
    resolved.config?.approval.mode !== 'file' &&
    Object.values(policy.tools).some((t) => t.action === 'require_approval')
  ) {
    log(
      `${resolved.serverName}: tools marked require_approval will be denied: set approval.mode: file to approve them out of band`,
    );
  }
  return (call) => {
    const decision = decide(call, policy, env);
    return limiter === undefined ? decision : limiter.apply(call, decision);
  };
}

/**
 * `--aggregate`: every server in the config behind one endpoint. Each server keeps its own
 * session (policy, pins, detection, audit rows under its name); the aggregator merges and routes.
 */
async function runAggregate(opts: ProxyOptions): Promise<number> {
  if (opts.upstream !== undefined || opts.server !== undefined) {
    log('--aggregate proxies every server in the config; drop --server and --upstream');
    return EXIT_CONFIG;
  }
  let config: FirewallConfig;
  try {
    config = await loadConfigFile(opts.config);
  } catch (err) {
    log(
      err instanceof ConfigError
        ? err.message
        : `cannot read config ${opts.config}: ${String(err)}`,
    );
    return EXIT_CONFIG;
  }
  const sessionId = randomUUID();
  const audits: AuditLogger[] = [];
  const closeAll = (): void => {
    for (const a of audits) a.close();
  };
  const own = openAudit(
    opts,
    { target: { kind: 'spawn', spec: { commandLine: '' } }, config, serverName: 'mcp-firewall' },
    sessionId,
  );
  if (typeof own === 'number') return own;
  audits.push(own);

  const detector = openDetectorClient(config);
  const upstreams: ReturnType<typeof connectUpstream>[] = [];
  const members: { name: string; input: PassThrough; output: PassThrough }[] = [];
  const failed = new Set<string>();
  for (const [name, server] of Object.entries(config.servers)) {
    const r = resolvedFor(config, name, server);
    if (typeof r === 'number') {
      closeAll();
      return r;
    }
    const audit = openAudit(opts, r, sessionId);
    if (typeof audit === 'number') {
      closeAll();
      return audit;
    }
    audits.push(audit);
    const pins = openPins(opts, r);
    if (typeof pins === 'number') {
      closeAll();
      return pins;
    }
    const detection = openInspector(r, detector);
    const up = connectUpstream(r.target, (m) => {
      log(`${name}: ${m}`);
    });
    void up.failed.then((why) => {
      failed.add(name);
      log(`cannot start server "${name}": ${why}`);
    });
    upstreams.push(up);
    const toSession = new PassThrough();
    const fromSession = new PassThrough();
    new ProxySession({
      client: { input: toSession, output: fromSession },
      upstream: { input: up.input, output: up.output },
      log: (m) => {
        log(`${name}: ${m}`);
      },
      server: name,
      ...(pins === undefined ? {} : { pins }),
      ...(detection === undefined ? {} : { inspector: detection.inspector }),
      policy: buildPolicy(r),
      ...approvalOptions(opts.config, config),
      onEvent: (event) => {
        audit.record(event);
      },
    }).start();
    members.push({ name, input: fromSession, output: toSession });
  }
  log(`aggregating ${String(members.length)} server(s): ${members.map((m) => m.name).join(', ')}`);

  const aggregator = new Aggregator({
    client: { input: process.stdin, output: process.stdout },
    members,
    shadowing: config.aggregator.shadowing,
    log,
    onEvent: (event) => {
      own.record(event);
    },
    endClientOutput: false,
  });
  const { clientDone, membersDone } = aggregator.start();
  const stopAll = (graceMs?: number): Promise<unknown> =>
    Promise.all(upstreams.map((u) => u.stop(graceMs)));
  void clientDone.then(() => stopAll());
  const onSignal = (): void => {
    void stopAll(0);
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  await Promise.all([membersDone, ...upstreams.map((u) => u.done)]);
  await aggregator.flush();
  detector.close();
  closeAll();
  return failed.size === members.length ? EXIT_UPSTREAM : EXIT_OK;
}

async function runProxy(opts: ProxyOptions): Promise<number> {
  if (opts.aggregate === true) return runAggregate(opts);
  const resolved = await resolveUpstream(opts);
  if (typeof resolved === 'number') return resolved;
  const audit = openAudit(opts, resolved);
  if (typeof audit === 'number') return audit;
  const pins = openPins(opts, resolved);
  if (typeof pins === 'number') return pins;

  const policy = buildPolicy(resolved);
  const detection = openInspector(resolved);

  const up = connectUpstream(resolved.target, log);
  const spawnFailed = up.failed.then((why) => {
    log(`cannot start upstream: ${why}`);
    return EXIT_UPSTREAM;
  });

  const session = new ProxySession({
    client: { input: process.stdin, output: process.stdout },
    upstream: { input: up.input, output: up.output },
    log,
    server: resolved.serverName,
    ...(pins === undefined ? {} : { pins }),
    ...(detection === undefined ? {} : { inspector: detection.inspector }),
    policy,
    ...approvalOptions(opts.config, resolved.config),
    onEvent: (event) => {
      audit.record(event);
    },
    endClientOutput: false,
  });
  const { clientDone, serverDone } = session.start();

  // Client went away: run the shutdown sequence on the upstream.
  void clientDone.then(() => up.stop());
  const onSignal = (): void => {
    void up.stop(0);
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  const outcome = await Promise.race([
    spawnFailed,
    Promise.all([serverDone, up.done]).then(([, exit]) => exit),
  ]);
  await session.flush();
  detection?.client.close();
  audit.close();
  if (typeof outcome === 'number') return outcome;
  if (outcome.code !== 0 && outcome.code !== null) log(`upstream exited with code ${outcome.code}`);
  return outcome.code ?? (outcome.signal === null ? EXIT_OK : EXIT_UPSTREAM);
}

export function buildProgram(setExitCode: (code: number) => void): Command {
  const program = new Command()
    .name('mcp-firewall')
    .description('Policy and prompt-injection firewall for MCP servers.')
    .enablePositionalOptions()
    .exitOverride()
    .configureOutput({
      writeOut: (str) => process.stderr.write(str),
      writeErr: (str) => process.stderr.write(str),
    });

  program
    .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
    .option('-s, --server <name>', 'server from the config to proxy')
    .option(
      '-u, --upstream <command>',
      'upstream MCP server: a command line, or an http(s):// Streamable HTTP endpoint (overrides the config)',
    )
    .option('--audit-db <path>', 'audit database (overrides audit.db in the config)')
    .option(
      '-a, --aggregate',
      'proxy every server in the config behind one endpoint (tools named server__tool)',
    )
    .action(async (opts: ProxyOptions) => {
      setExitCode(await runProxy(opts));
    });

  program
    .command('check')
    .description('validate a policy file and exit')
    .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
    .action(async (opts: { config: string }) => {
      setExitCode(await checkConfig(opts.config));
    });

  const pinsCmd = program.command('pins').description('inspect or reset tool pins');
  pinsCmd
    .command('list')
    .description('list pinned tool definitions')
    .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
    .argument('[server]', 'only this server')
    .action(async (server: string | undefined, opts: { config: string }) => {
      setExitCode(
        await pinsCommand(opts.config, (store) => {
          for (const p of store.list(server)) {
            process.stdout.write(
              `${p.server}\t${p.tool}\t${p.sha256.slice(0, 16)}\t${new Date(p.firstSeen).toISOString()}\t${p.approvedBy ?? ''}\n`,
            );
          }
        }),
      );
    });
  pinsCmd
    .command('reset')
    .description('forget the pins of a server or one tool; they are pinned again on next sight')
    .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
    .argument('<server>')
    .argument('[tool]')
    .action(async (server: string, tool: string | undefined, opts: { config: string }) => {
      setExitCode(
        await pinsCommand(opts.config, (store) => {
          log(`removed ${String(store.remove(server, tool))} pin(s)`);
        }),
      );
    });

  const approvalsCmd = program
    .command('approvals')
    .description(
      'answer require_approval calls waiting in the approval queue (approval.mode: file)',
    );
  approvalsCmd
    .command('list')
    .description('list calls waiting for approval')
    .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
    .action(async (opts: { config: string }) => {
      setExitCode(
        await approvalsCommand(opts.config, (dir) => {
          for (const p of listPending(dir)) {
            process.stdout.write(
              `${p.id}\t${new Date(p.at).toISOString()}\t${p.server}\t${p.tool}\t${JSON.stringify(p.args)}\t${p.reason}\n`,
            );
          }
        }),
      );
    });
  for (const [verb, approved] of [
    ['approve', true],
    ['deny', false],
  ] as const) {
    approvalsCmd
      .command(verb)
      .description(`${verb} a waiting call`)
      .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
      .option('--by <name>', 'who decided, for the record')
      .argument('<id>')
      .action(async (id: string, opts: { config: string; by?: string }) => {
        setExitCode(
          await approvalsCommand(opts.config, (dir) => {
            answer(dir, id, approved, opts.by);
            log(`${approved ? 'approved' : 'denied'} ${id}`);
          }),
        );
      });
  }

  return program;
}

async function approvalsCommand(configPath: string, run: (dir: string) => void): Promise<number> {
  let config: FirewallConfig;
  try {
    config = await loadConfigFile(configPath);
  } catch (err) {
    log(err instanceof ConfigError ? err.message : String(err));
    return EXIT_CONFIG;
  }
  try {
    run(approvalDir(configPath, config));
  } catch (err) {
    log(err instanceof Error ? err.message : String(err));
    return EXIT_CONFIG;
  }
  return EXIT_OK;
}

async function pinsCommand(
  configPath: string,
  run: (store: SqlitePinStore) => void,
): Promise<number> {
  let config: FirewallConfig;
  try {
    config = await loadConfigFile(configPath);
  } catch (err) {
    log(err instanceof ConfigError ? err.message : String(err));
    return EXIT_CONFIG;
  }
  const store = new SqlitePinStore(pinStorePath(configPath, config));
  try {
    run(store);
  } finally {
    store.close();
  }
  return EXIT_OK;
}

export async function main(argv: readonly string[]): Promise<number> {
  let exitCode = EXIT_OK;
  const program = buildProgram((code) => {
    exitCode = code;
  });
  try {
    // `pnpm -F proxy dev -- <args>` forwards the separator itself; drop it.
    const args = argv[0] === '--' ? argv.slice(1) : argv;
    await program.parseAsync(args, { from: 'user' });
  } catch (err) {
    if (err instanceof CommanderError) {
      return err.exitCode;
    }
    throw err;
  }
  return exitCode;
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
  const code = await main(process.argv.slice(2));
  // Let the process end by itself once its handles close: forcing an exit while sockets (HTTP
  // upstreams) are mid-close trips a libuv assertion on Windows. stdin is released so it cannot
  // keep us alive, and an unref'd timer forces the exit only if something still lingers.
  process.exitCode = code;
  process.stdin.destroy();
  setTimeout(() => process.exit(code), 3000).unref();
}
