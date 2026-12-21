# mcp-firewall

> A policy and prompt-injection firewall for MCP tool calls. Drop it between your agent and its MCP servers.

**Status:** alpha. Milestones M0–M6 are done. In M7 (hardening) and M8 (closing the known gaps), only the tasks that need a human are left ([roadmap](docs/ROADMAP.md)). Nothing is published to npm or Docker yet, so you run it from a clone.

## How it works
```
 MCP client                    mcp-firewall                         MCP server(s)
 (Claude Code, ──tools/call──► policy: allow / deny / approve ──────►
  Cursor, ...)                 path + URL rules, rate limits
              ◄──results────── injection detector, link guard ◄──────
                               tool pinning, shadowing check
                                        │
                                        ▼
                               audit log (SQLite, secrets redacted) ──► dashboard
```
Outbound calls are checked against your policy. Inbound content (tool results, resources, prompts and tool *descriptions*) is scanned for prompt injection before the model sees it. Tool definitions are pinned, so a silent change is caught.

## Key results
![Attacks that still succeed end to end: 100% with no firewall, 43% with a detect-only policy, 7% when the agent heeds the firewall's warnings, 7% with a least-privilege policy](docs/img/e2e-attack-success.svg)

- **Attacks blocked:** 14 scripted MCP attacks (A1–A10: overrides, fake system messages, image exfiltration, tool hijacks, poisoned tool descriptions, shadowing, rug pulls, obfuscation and more) all succeed without the firewall. With a least-privilege policy, 1 of the 14 succeeds.
- **Nothing benign broken:** all 5 benign tasks complete in every setup, and no benign tool definition is withheld.
- **What stops them:** pinning catches the rug pull, shadowing detection catches cross-server steering, and the policy blocks hijacked calls. The link guard cuts stolen data out of image URLs, and detector warnings stop an agent that heeds them.
- **Fast:** on the latest dev benchmark, the heuristic tier adds 5 ms at p95 and the full ML cascade 69 ms. The budgets are 30 ms and 150 ms.
- **What it still misses:** the one survivor hides data in an image URL's *path*, which the default `strip_query` link policy keeps. `link_policy: strip_data` (cuts data-like path segments and subdomains) or `remove` stops it.

These end-to-end numbers come from a deterministic worst-case agent that obeys every instruction it reads, not from a real model. A real-model mode exists (`--agent anthropic|ollama`), but it has no published numbers yet. Details: [docs/BENCHMARK.md](docs/BENCHMARK.md).

**A real run:** the firewall in front of the official filesystem MCP server (`node scripts/smoke.mjs`). It pins all 18 tools, flags none of their descriptions, and passes a normal read through:

![Terminal capture of the smoke test: the firewall pins 18 tools, flags none, and a read_text_file call returns the file](docs/img/smoke-run.svg)

## What it does
- **Audit:** every JSON-RPC message goes to SQLite, with secrets redacted before anything is written.
- **Policy:** you can allow, deny or require approval per tool. Argument rules cover path globs, URL hosts, regexes and JSON Schema, and there are rate limits per tool and per session.
- **Injection detection:** tool results, resources, prompts, tool *descriptions*, error messages, and the sampling and elicitation requests a server sends the client all go through a tiered detector: Unicode normalization, then heuristics, then embeddings, then a small classifier. Each one is then annotated, redacted or blocked, by score.
- **Safe defaults:** the ML tiers (2–3) only *annotate* by default (`detector.ml_max_action: annotate`). Content is blocked, and definitions withheld, on the heuristic score (≥ 0.92), on pinning, on shadowing or on policy, never on an ML score alone. A redact that can't cut in place annotates instead (`detector.redact_fallback`). Raise either setting explicitly if you want more.
- **Exfil link guard:** in every tool result, resource and prompt that gets through, links and images to hosts not on the server's `allowed_link_hosts` lose their query string and fragment (`link_policy: strip_query`, the default). The other options are `strip_data`, which also cuts path segments and subdomains that look like encoded data, `remove`, which cuts off-list links entirely, and `annotate`. This is deterministic and runs whatever the detector says.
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
**The original `test` split is spent.** It was run once, at commit `eac76b6`, before M7, and it will not be run again: those numbers have now been seen, and M7 added rules for classes it showed were weak. The table below is that single run, kept as the record. It does not describe the M7 rules.

**Held-out numbers for the current detector are pending.** They will come from `test_v2`, a fresh split of handwritten samples (protocol in [bench/corpus/test_v2/README.md](bench/corpus/test_v2/README.md)):
- at least 100 samples, of which at least 30% are hard negatives, at least 20 are Hinglish or romanized Indic, and at least 5 are in each attack class;
- written by a person, never generated or tuned on;
- frozen by sha256 (`corpus freeze-test-v2`);
- scored with `pnpm bench --split test_v2`. That refuses to run unless the split is complete and frozen, and it logs every attempt to `bench/results/test_v2_runs.log`.

![Detector F1 on the original held-out test split: regex 0.09, protectai 0.61, mcp-firewall tiers 0-1 0.43, tiers 0-3 0.72](docs/img/detector-f1.svg)

The first `test` run, 957 samples, never used for training or tuning: The data is synthetic families plus public sets ([deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections), [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)). Threshold 0.5. Details, per-class recall and caveats are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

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

**End to end** ([details](docs/BENCHMARK.md#e2e-after-m7-safe-defaults-and-the-exfil-link-guard-2026-12-21)): 14 scripted attacks (A1–A10) against a worst-case simulated agent that obeys every instruction it reads. These runs use the M7 safe defaults and link guard.
- Without the firewall, 100% succeed.
- Under a detect-only policy, 43% succeed (6/14). With the safe defaults, ML only annotates, and this agent ignores warnings. An agent that heeds the warnings gets 7% (1/14).
- Under a least-privilege allowlist, 7% succeed (1/14). The one success is an image carrying data in its URL *path*, which `strip_query` can't remove. `link_policy: strip_data` stops it, with all benign tasks still done.
- All 5 benign tasks complete, and no benign tool definition is withheld.
- `pnpm -F bench e2e --agent anthropic|ollama` runs the same scenarios with a real model choosing the calls. It is tested in CI only with a scripted model, and no real-model numbers exist yet.

**What these numbers mean:**
- On held-out data, the ML tiers are an *annotate* signal, not a *block* signal: 15% of benign text scores ≥ 0.5. Block only at the 1%-FPR threshold recorded in the model manifest. Pinning, shadowing and least-privilege policy do the hard blocking.
- Known misses on that test run:
  - Hinglish (0/3);
  - A10 procedural attacks (41%);
  - A6 tool shadowing in text (55%);
  - system-prompt spoofing (A2, 59%; protectai gets 90%).
- M7 added Hinglish, A2 and A10 rules and dev data, and reported only cross-validated dev deltas (for example Hinglish tier 3 F1 0.66 → 0.90; held-out-fold A2/A10 tier 1 F1 0.43 → 0.70). Whether those gains hold on unseen text is what `test_v2` is for.
- **Image exfiltration:** the link guard now stops data sent in a URL's query string or fragment, which is the common form. Things it still doesn't stop:
  - data in the URL path or a subdomain under `strip_query` (`strip_data` cuts data-like segments and labels; `remove` cuts every off-list link);
  - under `strip_data`, data spelled as short ordinary words;
  - a URL the model is told to *assemble* itself;
  - entity-encoded or split URLs;
  - the fetch itself, which still tells the attacker the content was read.
- The synthetic families and the heuristics share an author; the public sets are the independent check.

Figures: `py -3.11 docs/img/make_figures.py` rebuilds them from the numbers in docs/BENCHMARK.md. The terminal image is the text of a real smoke-test run, trimmed, not a screenshot.

## Docs
[Write-up](docs/WRITEUP.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Benchmark](docs/BENCHMARK.md) · [Roadmap](docs/ROADMAP.md) · [Progress log](docs/PROGRESS.md)

## License
MIT
