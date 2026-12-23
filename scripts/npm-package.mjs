#!/usr/bin/env node
// Stage the proxy as the public `mcp-firewall` npm package (used by .github/workflows/release.yml).
//
//   node scripts/npm-package.mjs <proxy dir> <out dir> <version>
//
// The workspace package stays private as @mcp-firewall/proxy; this writes a clean manifest
// (no scripts, no devDependencies) next to a copy of dist/, the README and the licence.
import { cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

/** The published manifest for a workspace package.json. */
export function npmManifest(pkg, version) {
  if (!SEMVER.test(version)) throw new Error(`version must be semver, got ${version}`);
  const deps = pkg.dependencies ?? {};
  for (const [name, range] of Object.entries(deps))
    if (String(range).startsWith('workspace:'))
      throw new Error(`dependency ${name} uses a workspace: range`);
  return {
    name: 'mcp-firewall',
    version,
    description:
      'A transparent MCP proxy: audit log, policy enforcement, prompt-injection detection and tool pinning.',
    license: pkg.license,
    type: pkg.type,
    engines: pkg.engines,
    bin: pkg.bin,
    exports: pkg.exports,
    files: [...(pkg.files ?? ['dist']), 'README.md', 'LICENSE'],
    repository: { type: 'git', url: 'git+https://github.com/adityasinha-4real/mcp-firewall.git' },
    keywords: [
      'mcp',
      'model-context-protocol',
      'prompt-injection',
      'firewall',
      'security',
      'proxy',
    ],
    dependencies: deps,
  };
}

const isMain =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const [proxyDir, outDir, version] = process.argv.slice(2);
  if (proxyDir === undefined || outDir === undefined || version === undefined) {
    console.error('usage: node scripts/npm-package.mjs <proxy dir> <out dir> <version>');
    process.exit(2);
  }
  const root = resolve(proxyDir, '../..');
  const pkg = JSON.parse(readFileSync(join(proxyDir, 'package.json'), 'utf8'));
  mkdirSync(outDir, { recursive: true });
  cpSync(join(proxyDir, 'dist'), join(outDir, 'dist'), { recursive: true });
  cpSync(join(root, 'README.md'), join(outDir, 'README.md'));
  cpSync(join(root, 'LICENSE'), join(outDir, 'LICENSE'));
  writeFileSync(
    join(outDir, 'package.json'),
    `${JSON.stringify(npmManifest(pkg, version), null, 2)}\n`,
  );
  console.log(`staged mcp-firewall@${version} in ${outDir}`);
}
