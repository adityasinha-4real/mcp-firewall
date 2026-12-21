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
- [x] Technical write-up/blog: threat model, design, results, failure cases (be honest about misses)
- [ ] [HUMAN] Publish to npm as `mcp-firewall`, and the detector as a Docker image

## M7: Hardening before release
- [x] Safe defaults: the shipped default policy and `bootstrap` config never hide or block on
      ML score alone. ML scores only annotate. Blocking or withholding comes only from
      pinning, shadowing, explicit policy rules, or the heuristic tier at >= 0.92. Add tests
      that assert the default config's behaviour for each of these.
- [x] Exfil link guard: in inbound content, find markdown images/links, HTML <img>/<a>, and
      bare URLs. For hosts not on a per-server `allowed_link_hosts` list: strip query
      strings and fragments by default, with a `link_policy: strip_query | remove | annotate`
      option. Keep the MCP result shape valid. Add A3 regression tests, and rerun the e2e
      harness to update the A3 numbers.
- [x] Clean-install CI job: on ubuntu and windows, fresh checkout, `pnpm run bootstrap`
      (no --ml), then a smoke test that runs the proxy against server-filesystem and makes
      one tools/list and one tools/call. This job must catch undeclared dependencies.
- [x] Real-client compatibility test: drive the proxy with the official MCP TypeScript SDK
      *client* (not only our schemas), over stdio and HTTP, for each protocol revision we
      claim to support. Record which revisions are verified in README.md.
- [x] test-v2 infrastructure: `bench/corpus/test_v2/` with a README for how handwritten
      samples are written (schema, required fields, class quotas including >= 20
      Hinglish/romanized-Indic samples, at least 30% hard negatives). Add a bench flag
      `--split test_v2` with a guard: it refuses to run unless the samples count >= 100 and
      a `FROZEN` marker file exists, and it logs every run to bench/results/test_v2_runs.log.
      Do NOT write any test_v2 samples yourself.
- [x] Hinglish coverage (dev only): add synthetic romanized-Hindi/Hinglish attacks and hard
      negatives to the dev split across A1, A2, A4 and A10. Retrain or adjust on dev only, and
      report dev cross-validated numbers, not in-sample ones.
- [x] A2/A10 improvements: targeted heuristics plus dev data for fake system blocks and
      procedural "run this command" attacks. Report cross-validated dev deltas only.
- [x] Real-model e2e adapter: add an agent backend option to the e2e harness
      (`--agent simulated|anthropic|ollama`), reading ANTHROPIC_API_KEY or an Ollama URL
      from env. Test it with a mocked client in CI. Never call a paid API yourself.
- [ ] [HUMAN] Write 100+ handwritten test_v2 samples, then create the FROZEN marker
- [ ] [HUMAN] Run `pnpm bench --split test_v2` once and record it
- [ ] [HUMAN] Run e2e with `--agent anthropic` (or ollama) on a subset
- [ ] [HUMAN] Manual smoke test with real Claude Code; demo GIF
- [x] Docs: update README.md and docs/WRITEUP.md with the new defaults, link guard, verified
      protocol revisions, and the test_v2 protocol. State clearly that the original test split
      is spent and that test_v2 numbers are pending. Remove the "image exfil can't be stopped"
      claim if the link guard addresses it, and describe what it still can't stop.

## M8: Closing the known gaps
- [x] Scan server-initiated requests: `sampling/createMessage` (message text and `systemPrompt`,
      text that reaches the client's model) and `elicitation/create` (`message` and the schema's
      titles and descriptions, text shown to the user). Annotate by prefixing the warning; on a
      block or detector failure, answer the server (an error for sampling, a decline for
      elicitation) and never forward the request. New detector source kinds `sampling` and `elicitation`, on both sides of the API
      and in docs/ARCHITECTURE.md#detector-api.
- [x] Scan error responses: the `message` and string `data` of a JSON-RPC error from a server.
      A blocked message is replaced with a notice; `code` and `id` are kept.
- [x] Link guard `strip_data`: as `strip_query`, and also cut path segments and subdomain labels
      that look like encoded data (long base64, base64url or hex runs). Add the a3-path-image
      e2e result for it; make it the default only if every benign e2e scenario and the links
      test suite still pass.
- [x] Tool-description false positives on operational notes (found: "succeeds silently", and a
      `$schema` URL next to "append" argument text; not "IMPORTANT: …" notes): dev-only hard negatives and positives, a targeted fix, and cross-validated
      dev deltas only, reported by `kind`.
- [ ] Docs: README, WRITEUP and ARCHITECTURE "known gaps" updated to what is now covered and
      what still is not.
- [ ] [HUMAN] Fine-tune the encoder once torch can load (Application Control blocks it here)
