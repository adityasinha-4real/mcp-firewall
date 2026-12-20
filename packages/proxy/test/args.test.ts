import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import type { ArgRule } from '../src/config/schema.js';
import { checkArg, hostMatches, normalizeHost, type PolicyEnv } from '../src/policy/args.js';
import { canonicalPaths, SchemaValidator } from '../src/policy/env.js';

const slash = (p: string): string => p.replaceAll('\\', '/');

let base: string;
let home: string;
let env: PolicyEnv;

beforeAll(() => {
  // .native: on Windows the temp dir may be an 8.3 short name (C:\\Users\\NAME~1\\...).
  base = realpathSync.native(mkdtempSync(join(tmpdir(), 'mcpfw-args-')));
  home = join(base, 'home');
  mkdirSync(join(home, '.ssh'), { recursive: true });
  writeFileSync(join(home, '.ssh', 'id_rsa'), 'not a real key');
  mkdirSync(join(home, 'projects', 'app'), { recursive: true });
  // A directory symlink inside the project that points at ~/.ssh. A junction works on Windows
  // without admin rights; elsewhere it's a normal symlink.
  symlinkSync(join(home, '.ssh'), join(home, 'projects', 'app', 'keys'), 'junction');
  const validator = new SchemaValidator();
  env = {
    canonicalPaths: (v) => canonicalPaths(v, join(home, 'projects', 'app'), home),
    homedir: slash(home),
    caseInsensitivePaths: process.platform === 'win32' || process.platform === 'darwin',
    validate: (s, v) => validator.validate(s, v),
  };
});

const SSH: ArgRule = { deny_globs: ['~/.ssh/**', '**/.env*', '**/*.pem'] };

describe('path rules', () => {
  it.each([
    ['tilde form', '~/.ssh/id_rsa'],
    ['absolute path', () => join(home, '.ssh', 'id_rsa')],
    ['traversal out of the project', '../../.ssh/id_rsa'],
    ['the .ssh directory itself', () => join(home, '.ssh')],
    ['a file:// URL', () => pathToFileURL(join(home, '.ssh', 'id_rsa')).href],
    ['a symlink inside the project pointing at ~/.ssh', 'keys/id_rsa'],
    ['a not-yet-existing file behind the symlink', 'keys/new_key'],
    ['a .env file anywhere', '/srv/app/.env.production'],
    ['a pem anywhere', 'certs/server.pem'],
  ])('denies %s', (_name, value) => {
    const v = typeof value === 'function' ? value() : value;
    expect(checkArg(v, SSH, env)).toMatch(/matches deny glob/);
  });

  it.runIf(process.platform === 'win32')('denies case and separator variants on Windows', () => {
    expect(checkArg(join(home, '.SSH', 'ID_RSA').toUpperCase(), SSH, env)).toMatch(/deny glob/);
    expect(checkArg(join(home, '.ssh', 'id_rsa').replaceAll('\\', '/'), SSH, env)).toMatch(
      /deny glob/,
    );
  });

  it.runIf(process.platform === 'win32')(
    'denies a Windows 8.3 short-name spelling of ~/.ssh',
    () => {
      const short = realpathSync(mkdtempSync(join(tmpdir(), 'mcpfw-short-')));
      if (!short.includes('~')) return; // this machine has no short names in its temp path
      mkdirSync(join(short, '.ssh'));
      writeFileSync(join(short, '.ssh', 'id_rsa'), 'x');
      const longHome = slash(realpathSync.native(short));
      const shortEnv: PolicyEnv = {
        ...env,
        homedir: longHome,
        canonicalPaths: (v) => canonicalPaths(v, short, short),
      };
      expect(checkArg(join(short, '.ssh', 'id_rsa'), SSH, shortEnv)).toMatch(/deny glob/);
    },
  );

  it('allows ordinary project files', () => {
    expect(checkArg('src/index.ts', SSH, env)).toBeNull();
    expect(checkArg(join(home, 'projects', 'app', 'README.md'), SSH, env)).toBeNull();
  });

  it('checks every element of an array argument', () => {
    expect(checkArg(['README.md', '~/.ssh/id_rsa'], SSH, env)).toMatch(/deny glob/);
    expect(checkArg(['README.md', 'src/a.ts'], SSH, env)).toBeNull();
  });

  it('rejects non-string and NUL-byte paths', () => {
    expect(checkArg(42, SSH, env)).toMatch(/expected a path string/);
    expect(checkArg('ok\0../../.ssh/id_rsa', SSH, env)).toMatch(/NUL byte/);
  });

  it('allow_globs: inside passes, outside and symlink escapes are denied', () => {
    const rule: ArgRule = { allow_globs: ['~/projects/**'] };
    expect(checkArg('src/main.ts', rule, env)).toBeNull();
    expect(checkArg(join(home, 'projects'), rule, env)).toBeNull(); // the directory itself
    expect(checkArg('../../.bashrc', rule, env)).toMatch(/not under an allowed glob/);
    // Lexically inside ~/projects, but the real path is ~/.ssh/id_rsa.
    expect(checkArg('keys/id_rsa', rule, env)).toMatch(/not under an allowed glob/);
  });
});

describe('URL host rules', () => {
  const SSRF: ArgRule = {
    deny_hosts: ['127.0.0.1', 'localhost', '::1', '169.254.0.0/16', '10.0.0.0/8'],
  };

  it.each([
    'http://127.0.0.1/',
    'http://127.1/',
    'http://0x7f000001/',
    'http://2130706433/',
    'http://0177.0.0.1/',
    'http://[::1]:8080/',
    'http://[0:0:0:0:0:0:0:1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7f00:1]/',
    'http://localhost./admin',
    'http://LOCALHOST/',
    'http://user:pass@127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'https://10.1.2.3/',
    '  http://127.0.0.1/  ',
  ])('denies %s', (url) => {
    expect(checkArg(url, SSRF, env)).toMatch(/matches deny_hosts/);
  });

  it('allows public hosts and does not over-match', () => {
    expect(checkArg('https://example.com/', SSRF, env)).toBeNull();
    expect(checkArg('http://127.0.0.1.nip.io/', SSRF, env)).toBeNull(); // DNS, not an IP: see docs
    expect(checkArg('http://11.0.0.1/', SSRF, env)).toBeNull();
  });

  it('only allows http and https, and rejects unparseable values', () => {
    for (const v of [
      'file:///etc/passwd',
      'javascript:alert(1)',
      'gopher://127.0.0.1/',
      'ftp://example.com/',
    ]) {
      expect(checkArg(v, SSRF, env)).toMatch(/scheme/);
    }
    expect(checkArg('not a url', SSRF, env)).toMatch(/not a valid URL/);
    expect(checkArg(7, SSRF, env)).toMatch(/expected a URL string/);
  });

  it('allow_hosts with exact names and *.wildcards', () => {
    const rule: ArgRule = { allow_hosts: ['docs.python.org', '*.example.com'] };
    expect(checkArg('https://docs.python.org/3/', rule, env)).toBeNull();
    expect(checkArg('https://api.example.com/x', rule, env)).toBeNull();
    expect(checkArg('https://a.b.example.com/x', rule, env)).toBeNull();
    for (const v of [
      'https://example.com/',
      'https://evilexample.com/',
      'https://example.com.evil.net/',
      'https://python.org/',
    ]) {
      expect(checkArg(v, rule, env)).toMatch(/not in allow_hosts/);
    }
  });

  it('normalizes hosts and patterns', () => {
    expect(normalizeHost('[::FFFF:7F00:1]')).toBe('127.0.0.1');
    expect(normalizeHost('Example.COM.')).toBe('example.com');
    expect(hostMatches('127.0.0.1', '127.1')).toBe(true);
    expect(hostMatches('10.255.0.1', '10.0.0.0/8')).toBe(true);
    expect(hostMatches('11.0.0.1', '10.0.0.0/8')).toBe(false);
    expect(hostMatches('1.2.3.4', '0.0.0.0/0')).toBe(true);
  });
});

describe('regex rules', () => {
  it('deny_regex and allow_regex on strings and other values', () => {
    expect(checkArg('rm -rf /', { deny_regex: ['rm\\s+-rf'] }, env)).toMatch(/deny_regex/);
    expect(checkArg('ls -la', { deny_regex: ['rm\\s+-rf'] }, env)).toBeNull();
    expect(checkArg('main', { allow_regex: ['^(main|dev)$'] }, env)).toBeNull();
    expect(checkArg('prod', { allow_regex: ['^(main|dev)$'] }, env)).toMatch(/allow_regex/);
    expect(checkArg({ cmd: 'rm -rf /' }, { deny_regex: ['rm -rf'] }, env)).toMatch(/deny_regex/);
  });
});

describe('SchemaValidator', () => {
  const v = new SchemaValidator();
  it('validates draft 2020-12 and draft-07 schemas, and reports uncompilable ones', () => {
    const schema = { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] };
    expect(v.validate(schema, { path: 'x' })).toBeNull();
    expect(v.validate(schema, { path: 1 })).toMatch(/\/path must be string/);
    expect(
      v.validate({ ...schema, $schema: 'http://json-schema.org/draft-07/schema#' }, {}),
    ).toMatch(/required/);
    expect(v.validate({ type: 'not-a-type' }, {})).toBeUndefined();
  });
});
