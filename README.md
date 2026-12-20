# mcp-firewall

> A policy and prompt-injection firewall for MCP tool calls. Drop it between your agent and its MCP servers.

**Status:** pre-alpha, under construction. See [docs/ROADMAP.md](docs/ROADMAP.md).

## What it does
- **Audit:** every tool call and result is logged, with secrets redacted.
- **Policy:** allow, deny or require approval per tool, with argument rules (path globs, URL allowlists, schemas) and rate limits.
- **Injection detection:** scans tool results, resources and tool descriptions with a tiered detector (heuristics → embeddings → classifier).
- **Tool pinning:** alerts when a server silently changes a tool's definition.

## Quick start (target UX)
```jsonc
// your MCP client config
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["mcp-firewall", "--config", "./mcp-firewall.yaml", "--server", "filesystem"]
    }
  }
}
```

## Try it now (pre-release)
Nothing is published yet, so run the proxy from a clone. It proxies stdio transparently and logs every message to SQLite, with secrets redacted. It also enforces the outbound policy: per-tool allow, deny or approval, argument rules (paths, URLs, regex, JSON Schema) and rate limits. And it pins tool definitions, so a server that silently changes a tool's description (a rug pull) is flagged or blocked. Injection detection on inbound content arrives in M3.

```bash
pnpm install && pnpm -F proxy build
cp policies/example.yaml mcp-firewall.yaml   # then edit the servers you need
node packages/proxy/dist/cli.js check --config mcp-firewall.yaml
```

Point your MCP client at the firewall instead of the server, for example in an `--mcp-config` file for Claude Code:

```json
{ "mcpServers": { "filesystem": {
  "command": "node",
  "args": ["/path/to/mcp-firewall/packages/proxy/dist/cli.js",
           "--config", "/path/to/mcp-firewall.yaml", "--server", "filesystem"]
} } }
```

Every message is written to the `audit.db` set in the config, resolved relative to the config file. `--upstream "<command>"` proxies any server command directly, in audit-only mode.

Tool pins are created the first time the firewall sees a server's tools. With `pinning.mode: block`, a changed definition is withheld from the model and calls to that tool are refused until you review the change:

```bash
node packages/proxy/dist/cli.js pins list --config mcp-firewall.yaml
node packages/proxy/dist/cli.js pins reset filesystem read_text_file --config mcp-firewall.yaml
```

## Benchmark
_Results table goes here after M5 (test split, with baselines)._

## Docs
[Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Benchmark](docs/BENCHMARK.md)

## License
MIT
