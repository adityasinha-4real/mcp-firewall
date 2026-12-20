import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { EXIT_CONFIG, EXIT_OK, main } from '../src/cli.js';

const EXAMPLE_PATH = fileURLToPath(new URL('../../../policies/example.yaml', import.meta.url));

describe('cli', () => {
  let stdout: MockInstance;
  let stderr: MockInstance;

  beforeEach(() => {
    stdout = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    stderr = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('check: accepts the example policy', async () => {
    expect(await main(['check', '--config', EXAMPLE_PATH])).toBe(EXIT_OK);
    expect(stderr).toHaveBeenCalledWith(expect.stringContaining('config OK'));
  });

  it('check: rejects an invalid policy with a config exit code', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcp-firewall-'));
    const bad = join(dir, 'bad.yaml');
    writeFileSync(
      bad,
      'version: 1\nservers:\n  fs: { command: npx, tools: { x: { action: nope } } }\n',
    );
    expect(await main(['check', '--config', bad])).toBe(EXIT_CONFIG);
    expect(stderr).toHaveBeenCalledWith(expect.stringContaining('servers.fs.tools.x.action'));
  });

  it('check: reports a missing file', async () => {
    expect(await main(['check', '--config', 'does-not-exist.yaml'])).toBe(EXIT_CONFIG);
  });

  it('accepts a forwarded "--" separator (pnpm dev -- ...)', async () => {
    expect(await main(['--', 'check', '--config', EXAMPLE_PATH])).toBe(EXIT_OK);
  });

  it('proxy mode needs --server when the config has several servers', async () => {
    expect(await main(['--config', EXAMPLE_PATH])).toBe(EXIT_CONFIG);
    expect(stderr).toHaveBeenCalledWith(expect.stringContaining('pick a server with --server'));
  });

  it('proxy mode rejects a server that is not configured', async () => {
    expect(await main(['--config', EXAMPLE_PATH, '--server', 'nope'])).toBe(EXIT_CONFIG);
  });

  it('proxy mode refuses to run without a config unless --upstream is given', async () => {
    expect(await main(['--config', 'missing.yaml'])).toBe(EXIT_CONFIG);
  });

  it('never writes to stdout (stdout carries the protocol)', async () => {
    const stderrWrite = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    await main(['check', '--config', EXAMPLE_PATH]);
    await main(['--help']);
    await main(['--bogus-flag']);
    expect(stdout).not.toHaveBeenCalled();
    expect(stderrWrite).toHaveBeenCalled();
  });
});
