import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';

interface Pkg {
  name: string;
  engines?: { node?: string };
}
const require = createRequire(import.meta.url);
const { hooks } = require('../../../.pnpmfile.cjs') as {
  hooks: { readPackage: (pkg: Pkg) => Pkg };
};

describe('.pnpmfile.cjs (engine-strict stays on)', () => {
  it('widens only the test-only filesystem server to the Node range we support', () => {
    expect(
      hooks.readPackage({
        name: '@modelcontextprotocol/server-filesystem',
        engines: { node: '>=24' },
      }).engines,
    ).toEqual({ node: '>=22.12.0' });
  });

  it('leaves every other package as declared', () => {
    expect(hooks.readPackage({ name: 'some-dep', engines: { node: '>=24' } }).engines).toEqual({
      node: '>=24',
    });
    expect(hooks.readPackage({ name: '@modelcontextprotocol/sdk' }).engines).toBeUndefined();
  });
});
