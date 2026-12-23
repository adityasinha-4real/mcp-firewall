import { describe, expect, it } from 'vitest';
// @ts-expect-error plain .mjs script without type declarations
import { npmManifest } from '../../../scripts/npm-package.mjs';

const manifest = npmManifest as (
  pkg: Record<string, unknown>,
  version: string,
) => Record<string, unknown>;

describe('scripts/npm-package.mjs (the published `mcp-firewall` package)', () => {
  const workspace = {
    name: '@mcp-firewall/proxy',
    version: '0.0.0',
    private: true,
    license: 'MIT',
    type: 'module',
    engines: { node: '>=22.12.0' },
    bin: { 'mcp-firewall': './dist/cli.js' },
    exports: { '.': { types: './dist/index.d.ts', default: './dist/index.js' } },
    files: ['dist'],
    scripts: { build: 'tsc' },
    dependencies: { zod: '4.6.7' },
    devDependencies: { vitest: '5.1.2' },
  };

  it('publishes as mcp-firewall at the tag version, public, with runtime deps only', () => {
    const m = manifest(workspace, '0.1.0');
    expect(m.name).toBe('mcp-firewall');
    expect(m.version).toBe('0.1.0');
    expect(m.private).toBeUndefined();
    expect(m.devDependencies).toBeUndefined();
    expect(m.scripts).toBeUndefined();
    expect(m.dependencies).toEqual({ zod: '4.6.7' });
    expect(m.bin).toEqual({ 'mcp-firewall': './dist/cli.js' });
    expect(m.engines).toEqual({ node: '>=22.12.0' });
  });

  it('refuses a version that is not semver', () => {
    expect(() => manifest(workspace, 'main')).toThrow(/version/);
  });

  it('refuses workspace: dependencies, which npm cannot resolve', () => {
    expect(() => manifest({ ...workspace, dependencies: { x: 'workspace:*' } }, '0.1.0')).toThrow(
      /workspace/,
    );
  });
});
