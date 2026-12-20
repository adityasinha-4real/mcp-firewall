#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Command, CommanderError } from 'commander';
import { ConfigError, loadConfigFile } from './config/load.js';

/**
 * CLI entry point. stdout is reserved for the MCP protocol, so every human-facing message,
 * including commander's help and errors, goes to stderr.
 */

export const EXIT_OK = 0;
export const EXIT_CONFIG = 2;
export const EXIT_NOT_IMPLEMENTED = 3;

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
    .option('-u, --upstream <command>', 'upstream MCP server command (overrides the config)')
    .action(async (opts: { config: string }) => {
      const code = await checkConfig(opts.config);
      if (code !== EXIT_OK) {
        setExitCode(code);
        return;
      }
      log('the stdio proxy is not implemented yet (milestone M1)');
      setExitCode(EXIT_NOT_IMPLEMENTED);
    });

  program
    .command('check')
    .description('validate a policy file and exit')
    .option('-c, --config <path>', 'policy file', './mcp-firewall.yaml')
    .action(async (opts: { config: string }) => {
      setExitCode(await checkConfig(opts.config));
    });

  return program;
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
  process.exitCode = await main(process.argv.slice(2));
}
