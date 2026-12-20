# Roadmap

Work top to bottom. Each milestone ends with something you can demo.

## M0: Skeleton (day 1–2)
- [x] pnpm workspace with `packages/proxy` and `packages/dashboard`, and a uv project in `packages/detector`
- [x] Shared lint/format/typecheck config; GitHub Actions CI running tests for all three packages
- [x] `mcp-firewall.yaml` loader with a zod schema (see `policies/example.yaml`)

## M1: Transparent stdio proxy (week 1)
- [x] Spawn the upstream, pipe JSON-RPC both ways, validate with zod, preserve ids, forward notifications and cancellation
- [x] Audit logger to SQLite with a secret redactor (AWS keys, GitHub tokens, JWTs, private keys, `.env` lines)
- [x] Integration test: Claude Code → firewall → `@modelcontextprotocol/server-filesystem` works unchanged
- **Demo:** Claude Code uses a filesystem server through the proxy, and every call shows up in SQLite.

## M2: Policy engine (week 2)
- [x] Per-tool `allow` / `deny` / `require_approval`
- [x] Argument rules: JSON-Schema validation, path globs (deny `~/.ssh/**`), URL allow/deny lists, regex on argument values
- [x] Token-bucket rate limits per tool and per session
- [x] Tool pinning: canonical-JSON sha256 of each tool definition, with alert or block on change
- **Demo:** the agent is blocked from reading `~/.ssh/id_rsa`, and a modified tool description gets flagged.

## M3: Detector v1 + corpus (week 3–4)
- [x] Corpus v0: 300 samples across A1–A10 plus hard negatives, with the split assignment script
- [x] Bench runner with metrics and results JSON
- [x] Tier 0 normalization and tier 1 heuristics, with a cascade API that respects `deadline_ms`
- [x] Proxy detector client with keep-alive, an LRU cache, fail-closed behaviour, and annotate/redact/block actions
- [x] Scale the corpus to about 3,000 samples, then run baselines 1 and 2
- [ ] [HUMAN] Write at least 100 handwritten corpus samples (docs/BENCHMARK.md)
- **Demo:** a poisoned web page fetched through the `fetch` server gets redacted before the model sees it.

## M4: ML tiers + aggregator (week 5–6)
- [x] Tier 2 embedding centroids; tier 3 fine-tuned small classifier, exported to ONNX for CPU inference
- [x] Score calibration (temperature scaling on dev)
- [x] Aggregator mode with namespacing and shadowing detection; Streamable HTTP transport
- **Demo:** an obfuscated A8 attack is caught by tier 3 and missed by the regex baseline.

## M5: Dashboard + end-to-end eval (week 7)
- [x] Next.js dashboard: event timeline, detection detail with highlighted spans, pin-change alerts, policy-decision filters
- [x] E2E harness: scripted malicious MCP server plus an agent loop, measuring attack success rate with and without the firewall
- [x] Fix tier-3 false positives on benign tool descriptions found by the E2E harness (17 withheld): report metrics by `kind`, rebalance or extend the dev training data, measure with `pnpm bench` on dev. This must land before the one-shot test run.
- [x] Final `test` split run

## M6: Ship (week 8)
- [x] README with install instructions for one command, and the benchmark table
- [ ] [HUMAN] Record the demo GIF for the README
- [ ] Technical write-up/blog: threat model, design, results, failure cases (be honest about misses)
- [ ] [HUMAN] Publish to npm as `mcp-firewall`, and the detector as a Docker image
