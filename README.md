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

## Benchmark
_Results table goes here after M5 (test split, with baselines)._

## Docs
[Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Benchmark](docs/BENCHMARK.md)

## License
MIT
