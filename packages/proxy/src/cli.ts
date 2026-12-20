#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command, CommanderError } from 'commander';
import { AuditLogger } from './audit/logger.js';
import { ConfigError, loadConfigFile } from './config/load.js';
import type { FirewallConfig } from './config/schema.js';
import { DetectorClient } from './detector/client.js';
import { Inspector } from './inbound/inspect.js';
import { decide, type ServerPolicy } from './policy/engine.js';
import { systemEnv } from './policy/env.js';
import { RateLimiter } from './policy/ratelimit.js';
import { PinChecker } from './pinning/pins.js';
import { SqlitePinStore } from './pinning/store.js';
import { ProxySession } from './proxy/session.js';
import { exited, spawnUpstream, stopUpstream, type UpstreamSpec } from './upstream/spawn.js';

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
  server?: string;
  upstream?: string;
  auditDb?: string;
}

interface Resolved {
  spec: UpstreamSpec;
  config: FirewallConfig | undefined;
  serverName: string;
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
    const spec: UpstreamSpec =
      server?.env === undefined
        ? { commandLine: opts.upstream }
        : { commandLine: opts.upstream, env: server.env };
    return { spec, config, serverName: name ?? 'upstream' };
  }
  if (server === undefined) {
    log(
      name === undefined
        ? `pick a server with --server (configured: ${names.join(', ')})`
        : `server "${name}" is not in ${opts.config} (configured: ${names.join(', ')})`,
    );
    return EXIT_CONFIG;
  }
  const spec: UpstreamSpec =
    server.env === undefined
      ? { command: server.command, args: server.args }
      : { command: server.command, args: server.args, env: server.env };
  return { spec, config, serverName: name ?? 'upstream' };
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
function openInspector(r: Resolved): { inspector: Inspector; client: DetectorClient } | undefined {
  const config = r.config;
  if (config === undefined) return undefined;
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
  const tools = config.servers[r.serverName]?.tools ?? {};
  const inspector = new Inspector({
    scan: client.scan,
    server: r.serverName,
    detector: d,
    inboundFor: (tool) => (tool === undefined ? undefined : (tools[tool] ?? tools['*'])?.inbound),
    log,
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
  return { inspector, client };
}

/** `audit.db` is relative to the config file: MCP clients start us from arbitrary directories. */
function openAudit(opts: ProxyOptions, r: Resolved): AuditLogger | number {
  const path =
    opts.auditDb !== undefined
      ? resolve(opts.auditDb)
      : r.config !== undefined
        ? resolve(dirname(resolve(opts.config)), r.config.audit.db)
        : resolve('data', 'audit.db');
  try {
    return AuditLogger.open({
      path,
      sessionId: randomUUID(),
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

async function runProxy(opts: ProxyOptions): Promise<number> {
  const resolved = await resolveUpstream(opts);
  if (typeof resolved === 'number') return resolved;
  const audit = openAudit(opts, resolved);
  if (typeof audit === 'number') return audit;
  const pins = openPins(opts, resolved);
  if (typeof pins === 'number') return pins;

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
  if (policy !== null && Object.values(policy.tools).some((t) => t.action === 'require_approval')) {
    log('tools marked require_approval will be denied: no approver is configured yet');
  }

  const detection = openInspector(resolved);

  const child = spawnUpstream(resolved.spec);
  const spawnFailed = new Promise<number>((resolve) => {
    child.once('error', (err) => {
      log(`cannot start upstream: ${err.message}`);
      resolve(EXIT_UPSTREAM);
    });
  });

  const session = new ProxySession({
    client: { input: process.stdin, output: process.stdout },
    upstream: { input: child.stdout, output: child.stdin },
    log,
    server: resolved.serverName,
    ...(pins === undefined ? {} : { pins }),
    ...(detection === undefined ? {} : { inspector: detection.inspector }),
    policy: (call) => {
      const decision = decide(call, policy, env);
      return limiter === undefined ? decision : limiter.apply(call, decision);
    },
    onEvent: (event) => {
      audit.record(event);
    },
    endClientOutput: false,
  });
  const { clientDone, serverDone } = session.start();

  // Client went away: run the shutdown sequence on the upstream.
  void clientDone.then(() => stopUpstream(child));
  const onSignal = (): void => {
    void stopUpstream(child, { graceMs: 0 });
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  const outcome = await Promise.race([
    spawnFailed,
    Promise.all([serverDone, exited(child)]).then(([, exit]) => exit),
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
    .option('-u, --upstream <command>', 'upstream MCP server command line (overrides the config)')
    .option('--audit-db <path>', 'audit database (overrides audit.db in the config)')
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

  return program;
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
  // Exit explicitly: an open stdin would otherwise keep the process alive after the upstream exits.
  process.exit(await main(process.argv.slice(2)));
}
