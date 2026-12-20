# packages/proxy

Node 22.12+, TypeScript strict, ESM. Tests use vitest; the CLI uses commander. The SQLite driver is better-sqlite3 in WAL mode.

## Layout
```
src/
  cli.ts                 # entry: mcp-firewall --config ... --upstream ...
  transport/stdio.ts     # line-delimited JSON-RPC framing, backpressure
  transport/http.ts      # Streamable HTTP client for url: upstreams (sessions, SSE, fail closed)
  protocol/schemas.ts    # zod schemas for JSON-RPC + MCP messages we inspect
  protocol/router.ts     # id tracking: map request id -> method so we know what a response is
  proxy/session.ts       # pumps both directions: validate, track, forward original bytes
  proxy/aggregator.ts    # --aggregate: several sessions behind one endpoint, server__tool names
  proxy/shadowing.ts     # pure cross-server shadowing detection
  upstream/spawn.ts      # spawn the upstream (cross-spawn / shell for --upstream), spec shutdown
  upstream/connect.ts    # one interface over spawned (stdio) and url (HTTP) upstreams
  policy/engine.ts       # pure function: (call, policy, state) -> Decision
  policy/pins.ts         # canonical JSON + sha256 tool pinning
  detector/client.ts     # HTTP client, LRU cache, deadline, fail-closed
  actions/apply.ts       # annotate / redact / block, always returning a valid MCP result
  audit/logger.ts
  audit/redact.ts
test/
  fixtures/              # recorded JSON-RPC transcripts
  fake-upstream.ts       # scriptable MCP server for tests
```

## Rules
- Keep `policy/engine.ts` pure: no I/O, and the clock is injected. That makes it fully unit-testable.
- Unknown methods pass through. Unknown fields pass through untouched (use `.passthrough()` on zod schemas).
- Responses are matched to requests by id through `router.ts`. Never guess a response's type from its shape.
- Log to stderr only. stdout carries the protocol, and a stray `console.log` breaks the client.

## Commands
`pnpm -F proxy test` · `pnpm -F proxy test:watch` · `pnpm -F proxy build` · `pnpm -F proxy dev -- --upstream "<cmd>"`
