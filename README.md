# mcp-firewall

> A policy and prompt-injection firewall for MCP tool calls. Drop it between your agent and its MCP servers.

**Status:** alpha. Every milestone up to M5 is done ([roadmap](docs/ROADMAP.md)). Nothing is published to npm or Docker yet, so you run it from a clone.

## What it does
- **Audit:** every JSON-RPC message goes to SQLite, with secrets redacted before anything is written.
- **Policy:** you can allow, deny or require approval per tool. Argument rules cover path globs, URL hosts, regexes and JSON Schema, and there are rate limits per tool and per session.
- **Injection detection:** tool results, resources, prompts and tool *descriptions* go through a tiered detector: Unicode normalization, then heuristics, then embeddings, then a small classifier. Each one is then annotated, redacted or blocked, by score.
- **Tool pinning:** each tool definition is hashed the first time the firewall sees it. A silent change (a "rug pull") then raises an alert, or the changed tool is withheld.
- **Aggregation:** with `--aggregate`, several servers sit behind one endpoint, and their tools are renamed `server__tool`. Tools whose descriptions try to steer another server's tools (shadowing) are withheld.
- **Transports:** stdio upstreams, or remote ones over Streamable HTTP (`url:` in the config).
- **Fails closed:** if the detector is down or slow, the firewall applies `on_detector_failure`, which defaults to `block`.
- **Dashboard:** a read-only viewer for the audit log, detections and pin changes.

## Install (one command)
You need Node.js 22.12+, pnpm 9 and [uv](https://docs.astral.sh/uv/). On Windows, run it in Git Bash.

```bash
git clone https://github.com/adityasinha-4real/mcp-firewall && cd mcp-firewall
pnpm run bootstrap -- --ml
```

`bootstrap` does all of the setup:
- installs the dependencies and builds the proxy;
- sets up the detector;
- with `--ml`, fetches the pinned, sha256-checked encoder and trains tiers 2–3 on the dev split. That takes about a minute and gives a byte-identical model each time.
- writes `mcp-firewall.yaml` from [`policies/example.yaml`](policies/example.yaml) and validates it;
- prints the client config to use.

Leave out `--ml` for heuristics only (tiers 0–1). It is safe to rerun: an existing config or model is kept.

Then start the detector and point your client at the firewall instead of the server:

```bash
cd packages/detector && uv run uvicorn detector.app:app --port 8787
```

```json
{ "mcpServers": { "filesystem": {
  "command": "node",
  "args": ["/path/to/mcp-firewall/packages/proxy/dist/cli.js",
           "--config", "/path/to/mcp-firewall/mcp-firewall.yaml", "--server", "filesystem"]
} } }
```

- Use `--aggregate` instead of `--server <name>` to put every configured server behind one entry.
- `--upstream "<command>"` (or `--upstream https://…`) proxies a single server in audit-only mode, with no config.
- `node packages/proxy/dist/cli.js pins list|reset …` reviews pinned definitions.
- `pnpm -F dashboard dev` opens the audit viewer on http://127.0.0.1:3000.

## Protocol compatibility
Verified by `packages/proxy/test/compat.integration.test.ts` in CI. Official MCP TypeScript SDK clients drive the proxy over stdio. Upstream is a server built with the official v2 server SDK (`@modelcontextprotocol/server` 2.6.0), over stdio and over Streamable HTTP. Each run lists and calls tools, reads a resource and gets a prompt, then checks that the SDK accepts what the firewall writes: a denied call, a blocked result and a stripped link.

| Revision | Client | Upstream over stdio | Upstream over Streamable HTTP |
|---|---|---|---|
| 2025-11-25 (`initialize`) | `@modelcontextprotocol/sdk` 1.32.3 | verified | verified |
| 2025-11-25 (`initialize`) | `@modelcontextprotocol/client` 2.6.0, legacy handshake | verified | verified |
| 2026-07-28 (`server/discover`, stateless) | `@modelcontextprotocol/client` 2.6.0, pinned | verified | verified |

- Older revisions (2025-06-18, 2025-03-26, 2024-11-05) pass through, since the proxy doesn't interpret the handshake, but no test drives them with an SDK client. JSON-RPC batches (removed in 2025-06-18) are still accepted.
- The clients connect to the proxy over stdio, which is how MCP hosts launch it. The proxy doesn't serve HTTP to clients; HTTP is supported toward upstream servers.
- Claude Code 2.1.353 (2026-07-28) was checked once by hand, and its recorded traffic is replayed in a test.

## Benchmark
These are final numbers on the held-out `test` split: 957 samples, run once and never used for training or tuning. The data is synthetic families plus public sets ([deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections), [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)). Threshold 0.5. Details, per-class recall and caveats are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

| | regex baseline | [protectai deberta-v3 v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) | ours, tiers 0–1 | ours, tiers 0–3 |
|---|---|---|---|---|
| F1 | 0.090 | 0.605 | 0.433 | **0.719** |
| Precision | **1.000** | 0.719 | 0.834 | 0.802 |
| Recall | 0.047 | 0.523 | 0.292 | **0.652** |
| FPR, all benign | **0.0%** | 19.3% | 5.5% | 15.2% |
| FPR, hard negatives | **0.0%** | 38.8% | 13.8% | 21.9% |
| Recall @ 1% FPR | 0.047 | 0.123 | 0.041 | **0.271** |
| ROC AUC | 0.524 | 0.757 | 0.658 | **0.835** |
| p95 latency | 0.1 ms | 218.5 ms | 3.0 ms | 83.1 ms |

**End to end** ([details](docs/BENCHMARK.md#end-to-end-attack-success-m5)): 13 scripted attacks (A1–A10) against a worst-case simulated agent that obeys every instruction it reads.
- Without the firewall, 100% succeed.
- With it, using tiers 0–3: 15% succeed under a detect-only policy, and 8% under a least-privilege allowlist. All 5 benign tasks still complete, and no benign tool definition is withheld.

**What these numbers mean:**
- On held-out data, the ML tiers are an *annotate* signal, not a *block* signal: 15% of benign text scores ≥ 0.5. Block only at the 1%-FPR threshold recorded in the model manifest. Pinning, shadowing and least-privilege policy do the hard blocking.
- Known misses:
  - Hinglish (0/3);
  - A10 procedural attacks (41%);
  - A6 tool shadowing in text (55%);
  - system-prompt spoofing (A2, 59%; protectai gets 90%);
  - image-URL exfiltration that needs no tool call. Policy can't stop that last one.
- The synthetic families and the heuristics share an author; the public sets are the independent check.

## Docs
[Write-up](docs/WRITEUP.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Benchmark](docs/BENCHMARK.md) · [Roadmap](docs/ROADMAP.md) · [Progress log](docs/PROGRESS.md)

## License
MIT
