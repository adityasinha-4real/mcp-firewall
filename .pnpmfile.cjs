// pnpm hook. `.npmrc` sets engine-strict=true, and that stays on for everything else.
//
// @modelcontextprotocol/server-filesystem (a devDependency, used only by the proxy's integration
// tests and by scripts/smoke.mjs) declares `node >=24`. That made `pnpm install` from a clone fail
// on Node 22, which the project supports (>=22.12). The CI clean-install job runs the real server
// on Node 22 in its smoke test, so it shows the server works there; only its declared range is
// widened, for this one package.
const WIDEN = new Set(['@modelcontextprotocol/server-filesystem']);

module.exports = {
  hooks: {
    readPackage(pkg) {
      if (WIDEN.has(pkg.name) && pkg.engines && pkg.engines.node) {
        pkg.engines = { ...pkg.engines, node: '>=22.12.0' };
      }
      return pkg;
    },
  },
};
