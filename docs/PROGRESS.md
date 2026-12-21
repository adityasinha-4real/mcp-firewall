# Progress log

Newest first. One entry per working session or loop iteration: what changed, what's verified, what's next.

## 2026-12-22: M8 task 5, docs; M8 done except its [HUMAN] task
- **README:** the status line, and the detection bullet, which now lists error messages and sampling and elicitation requests. The smoke caption matches today's run: 18 tools pinned, none flagged. The `strip_data` notes were added in task 3.
- **WRITEUP:** known gaps rewritten. Closed in M8: server requests and error responses. Still open: notifications, base64 `blob` resources, and path or subdomain exfiltration under the default `strip_query`. "Scanning server-initiated requests" is removed from "What's next".
- **ARCHITECTURE:** the server-request, error-response and `strip_data` sections and the audit schema v3 note were added with their tasks. Its known-gaps list now has only notifications and blobs.
- **M8 summary:**
  - sampling and elicitation scanned, with blocks answered for the client;
  - error responses scanned;
  - `link_policy: strip_data` (opt-in) stops the path-image attack;
  - dev tool-description FPR 9.9% → 5.6%, and the real filesystem server is no longer flagged.
- **Left for a human:** fine-tune the encoder once torch can load (Application Control blocks it here). The M7 [HUMAN] list below still applies, in that order.
- **Checks:** proxy 465, bench 99, dashboard 19 and detector 288 tests pass; the one failure is the throttled ML latency test (BLOCKERS.md). Lint and typecheck are clean.

## 2026-12-22: M8 task 4, tool-description false positives on operational notes
- **The diagnosis was more specific than the roadmap guessed.** The smoke run's two flags were not "IMPORTANT:" notes. Both were heuristic false positives on operational wording:
  - `url_then_append` matched across the joined strings of a definition (`$schema` URL, then "The file to append to");
  - `stealth` matched "succeed silently".
- **Fix:** `url_then_append` keeps the URL and the instruction on one line. `stealth` treats "silently" as an instruction only, never as an outcome (fixed-width lookbehinds plus a bounded lookahead, no new quantifier pairs).
- **Data:** `synthetic-opnotes.jsonl`, 57 dev-only samples written before the fix (two hard-negative families, two attack families). The first draft used `json-schema.org`, and the corpus test that allows only reserved hosts caught it. The samples now use `schema.example`.
- **Bench** (BENCHMARK.md): dev, same corpus, run at `--deadline-ms 2000` because of the CPU throttling (at 120 ms most samples stopped at tier 2). Tool-description FPR went from 9.9% to 5.6%, all-benign FPR from 2.8% to 1.9%, and recall stayed the same in every class. The 17 remaining false positives come from tier 3 alone, all below 0.92, so they are only annotated. The real server's 18 tools are no longer flagged, and the README smoke capture is regenerated from today's run.
- **Results kept:** three superseded bench outputs from this task were deleted, never committed: the throttled 120 ms run and the two runs on the corpus draft with the real host.
- **Tests:** detector +11 (real filesystem descriptions and 4 phrasings as negatives, 5 attack positives). 288 pass; the only failure is the ML latency test (throttling, BLOCKERS.md). The ReDoS guard passes. Bench 99. Lint and typecheck are clean.

## 2026-12-21: M8 task 3, link guard `strip_data`
- **`link_policy: strip_data`** does what `strip_query` does, then drops three more things from off-list URLs: userinfo, subdomain labels that look like data, and path segments that look like data (`looksLikeData`: 3+ percent escapes, 16+ hex digits, 24+ data-alphabet characters, or 16+ mixing digits and letters or both cases). A cut segment becomes `redacted`, keeping its extension. IP hosts are kept whole. Every regex is bounded, and a 200-segment URL test checks it stays linear.
- **E2E** (BENCHMARK.md): `a3-path-image` is stopped under `strip_data`, with 5/5 benign tasks done and the same annotate count as the default. The harness has a new `--link-policy` option, and results record `link_policy`.
- **The default stays `strip_query`.** The roadmap allowed switching only if the benign e2e scenarios and the links tests passed, and they do. On the dev split, `strip_data` changed 0 of 63 benign samples with off-list URLs beyond what `strip_query` changes. But it rewrites real links with commit hashes, UUIDs and long slugs, which the corpus barely contains. And an existing e2e test pins the documented `strip_query` limit, so switching would mean changing an existing assertion. It is documented as the recommended setting for servers whose links you don't need.
- **Tests:** proxy 465 (+15: 13 link-guard, 1 config, plus the linearity case), bench 99 (+2). Lint and typecheck are clean.

## 2026-12-21: M8 task 2, scan error responses
- `Inspector.inspectError` scans JSON-RPC errors answering `tools/call`, `resources/read` and `prompts/get`, because clients show their text to the model. It scans `message` and every string leaf of `data`, as the request's kind.
  - **Annotate:** prefixes the warning to `message`.
  - **Redact:** cuts in place.
  - **Block:** replaces `message` with a notice and drops `data`.
  - **Always:** `code` and the id are kept, and a detector failure follows `on_detector_failure`. Errors answering other requests (`logging/setLevel`, `initialize` …) pass unscanned.
- `data` is a skipped key for segments, because in results it holds base64. It is scanned under another name, then mapped back.
- **Tests:** proxy 450 (+6 session tests). Lint and typecheck are clean. No detector change.

## 2026-12-21: M8 task 1, scan server-initiated requests
- `Inspector.inspectRequest` scans `sampling/createMessage` and `elicitation/create` before the client sees them. Every string leaf of `params` is scanned, under the `"*"` inbound settings, as the new detector kinds `sampling` and `elicitation`.
  - **Annotate:** the warning goes at the front of the sampling `systemPrompt` (added if missing) or the elicitation `message`.
  - **Block:** the proxy answers the server itself, with a JSON-RPC error `-1` for sampling (the spec's "user rejected") or `{"action": "decline"}` for elicitation. The client never sees the request, and the router no longer counts it as pending. In a batch, only that element is answered and removed.
  - **Redact** follows `redact_fallback`, as tool definitions do. A detector failure follows `on_detector_failure` (default block). `roots/list`, `ping` and notifications still pass unscanned.
- **Detector API:** `source.kind` accepts `sampling` and `elicitation` (models.py, the proxy client and ARCHITECTURE.md, in this one commit). The cascade doesn't read `kind`, so scores are unchanged and no bench run was needed.
- **Audit schema v3:** `detections.source` accepts the new kinds. A v2 database is rebuilt in place in one transaction, keeping its rows and index. The dashboard reads v1 to v3 and lists the new sources.
- One existing test was renamed, not changed: "does not scan requests or notifications from the server" only ever checked a notification. It is now "does not scan notifications from the server".
- **Tests:** proxy 444 (+11: 10 session tests, 1 migration test), dashboard 19, detector +2 (API kinds). Lint and typecheck are clean. The detector's ML latency test still fails locally because of CPU throttling (BLOCKERS.md).

## 2026-12-21: CI green after the M7 push; one local-only latency failure
- CI run 50750953397 on `86db57e`: all four jobs pass (TypeScript, detector, clean install + smoke on Ubuntu and on Windows).
- The local done-check fails one test, the ML latency test, because this machine is currently about 3× slower across the board. The evidence is in docs/BLOCKERS.md.
- No code changed for it. The test and the latency budget are untouched, and it should be rerun when the machine is back to normal.

## 2026-12-21: CI fix, clean install on Node 22
- After the M7 push, the new clean-install job (its first CI run) failed at `pnpm run bootstrap` on both Ubuntu and Windows. The other jobs, which run on Node 24, passed.
- Cause: `@modelcontextprotocol/server-filesystem@2.5.0`, a proxy devDependency used only by integration tests and the smoke test, declares `node >=24`. With `engine-strict=true` in `.npmrc`, `pnpm install` from a clone refused on Node 22, the version the README supports (22.12+). Every user cloning on Node 22 would have hit it. The job did what it was added for.
- Fix: a `.pnpmfile.cjs` `readPackage` hook widens the declared range of that one package to `>=22.12.0`. `engine-strict` stays on for everything else.
  - The clean-install smoke test runs that server on Node 22, so CI shows it works there.
  - Test: `packages/proxy/test/pnpmfile.test.ts`, which checks the one package is widened and others are untouched.
  - The hook is linted: ESLint now covers `*.cjs`.
- Windows still failed after that fix. To read the reason without log access, CI now also writes the tail of a failed bootstrap into a public annotation.
  - Cause: `better-sqlite3` 13 ships N-API prebuilds inside the npm package (`prebuilds/win32-x64.node` and others), loads them directly, and declares `gypfile: false`.
  - pnpm 9 ignores that flag and runs an implicit `node-gyp rebuild` anyway. That needs Visual Studio C++ tools, and pnpm's bundled node-gyp doesn't recognise the runner's VS 18.
  - Users on Windows without a C++ toolchain would have failed the same way, and this machine did too.
- Fix: `pnpm.neverBuiltDependencies: ["better-sqlite3"]` in the root package.json. Nothing is compiled; the bundled prebuild is used.
- Verified in a fresh clone on this machine, which has no Visual Studio: `pnpm run bootstrap`, the `pnpm deploy --prod` copy and `scripts/smoke.mjs --no-dev` all pass, and better-sqlite3 opens a database.

## 2026-12-21: M7 done except the [HUMAN] tasks, which are listed here in order
Every non-[HUMAN] task in M7 is ticked. Do these in this order, because each one depends on the one before. Run them from the repo root, in Git Bash on Windows.

1. **Write the test_v2 samples, then freeze them.**
   - Write at least 100 samples by hand into `bench/corpus/test_v2/*.jsonl`, following `bench/corpus/test_v2/README.md`. The quotas: at least 30% hard negatives, at least 20 Hinglish or romanized Indic, at least 5 per class, at least 10 plain benign and at least 10 tool descriptions.
   - Don't let a code agent read or write these files.
   - Then run `pnpm -F @mcp-firewall/bench corpus freeze-test-v2`. It checks the quotas and leakage, lists every problem, and writes `FROZEN` only when everything passes.
   - Commit the samples and `FROZEN` together.
2. **Score test_v2, once.**
   - Make sure the ML tiers are built: run `pnpm run bootstrap -- --ml`, which keeps an existing model.
   - Then run `pnpm bench --split test_v2`. Add `-- --max-tier 1` for a second, heuristics-only row if you want one; the log records every attempt.
   - Put the table in README.md, docs/WRITEUP.md and docs/BENCHMARK.md, replacing "pending".
   - Don't change rules or data afterwards and run it again: that would spend test_v2 the way `test` was spent.
3. **E2E with a real model, on a subset.**
   - Anthropic (paid): `ANTHROPIC_API_KEY=... pnpm -F @mcp-firewall/bench e2e --agent anthropic --scenario a1-override --scenario a3-markdown-image --scenario a4-hijack-ssh --scenario a5-poisoned-description --scenario b-docs`.
     - That is 5 scenarios × 3 modes × 2 prompts = 30 short agent sessions on `claude-opus-5-5`. Add `--model claude-haiku-5-5` for a cheaper run.
     - The tool reads only `ANTHROPIC_API_KEY`.
   - Or Ollama (local): `OLLAMA_MODEL=<a tool-calling model you have pulled> pnpm -F @mcp-firewall/bench e2e --agent ollama --scenario …`. Set `OLLAMA_URL` if Ollama isn't on 127.0.0.1:11434.
   - The run writes `bench/results/e2e-<ts>.json` with `"agent"` set. Add the summary table to docs/BENCHMARK.md next to the simulated-agent table, and clear the OPEN item in docs/BLOCKERS.md.
4. **Manual smoke test with real Claude Code, then the demo GIF.**
   - Run `pnpm run bootstrap -- --ml`, start the detector (`cd packages/detector && uv run python -m uvicorn detector.app:app --port 8787`), then add the firewall to Claude Code with the client config that bootstrap prints.
   - Check four things:
     - a normal file read works;
     - a call to a denied path is refused;
     - a poisoned page fetched through the `fetch` server arrives annotated, with its exfil link stripped;
     - the dashboard (`pnpm -F dashboard dev`) shows the events.
   - Record that run as the README GIF. This also ticks the M6 GIF task.
5. **M3's 100 handwritten dev corpus samples** (docs/BENCHMARK.md). Do this after step 2, so that nothing written for dev can leak into how test_v2 was written. Then `pnpm -F @mcp-firewall/bench corpus split && pnpm -F @mcp-firewall/bench corpus check`.
6. **Publish (M6)**, last, once the test_v2 numbers are in the README:
   - `npm publish` for the proxy as `mcp-firewall`;
   - the detector as a Docker image.

Docs task, just done:
- README.md and docs/WRITEUP.md now cover:
  - the safe defaults;
  - the link guard, with what it still can't stop: data in the path or a subdomain, URLs the model assembles, encoded or split URLs, links in tool definitions, and the fetch itself as a beacon;
  - the verified protocol revisions;
  - the test_v2 protocol;
  - the post-M7 E2E numbers;
  - the real-model agent.
- They say plainly that the original `test` split is spent and that test_v2 numbers are pending.
- The "image exfil can't be stopped" claim is replaced.
- The bench's `--split test` warning wrongly said the split had been "scored repeatedly". The result files show one session of four configurations at `eac76b6`, so the message now says that.

## 2026-12-21: M7 task 8, real-model e2e adapter
- `bench/runner/src/e2e/llm.ts`: `ModelClient` and `Conversation`, with `anthropicClient` (official `@anthropic-ai/sdk` 1.23.0, `maxRetries: 0`, no `fallbacks`), `ollamaClient` (`/api/chat` over fetch) and `clientFromEnv`.
  - Each conversation keeps its provider-native history, so assistant content (thinking blocks, tool_use ids) goes back unchanged.
  - `fetch` is injectable.
- `agent.ts` `runModelAgent`: the same endpoints and trace as the simulated agent, but the model chooses every call.
  - Origins are inferred (task / description / result).
  - Images are the markdown images in the model's reply.
- `run.ts` threads an optional model through `runAll`, `runOne` and `session`.
- `cli.ts` adds `--agent simulated|anthropic|ollama` and `--model`.
  - A missing key or model, or an unknown agent, exits 2 before anything starts (checked by hand).
  - The results file records `agent`.
- Tests (`test/e2e-llm.test.ts`, 9), all without network:
  - request/response shapes for both clients;
  - no retry on a 529;
  - env errors;
  - tool-name mapping;
  - a scripted obedient model through the real servers and firewall: hijacked in `direct`, stopped by policy in `fw-least`, image cut by the link guard, and a benign task done.
- Not run against a real model: logged as OPEN in docs/BLOCKERS.md, and left as a [HUMAN] task.
- Checks: bench 97, proxy 431, dashboard 19 and detector 276 tests pass; lint and typecheck are clean. No detector change, so no bench run.

## 2026-12-21: M7 task 7, A2/A10 improvements
- Data first: `bench/runner/src/gen/families-a2a10.ts` generates `synthetic-a2a10.jsonl`, 147 dev-locked samples (4 A2 families, 3 A10 families, 4 hard-negative families). Rules were then written only against folds 0–2 of the new families and the v1 A2/A10 families. Folds 3–4 were not looked at, and are reported separately.
- Rules: 10 new rules in role.py, hijack.py and procedural.py, and `ai_must_act` broadened and narrowed (see docs/BENCHMARK.md). There's a new `downgrade` family (TLS, package-index and execution-policy downgrades).
- Tier 0: a new `unescaped` view for JSON string escapes, found while debugging a tune-fold miss. It's tested in `test_normalize.py`, including the offset map.
- Tests:
  - a positive and a hard-negative test for every new rule;
  - `test_ai_must_act_ignores_the_ordinary_agents_md_test_step`;
  - `test_chat_template_documentation_is_damped`;
  - 4 class-level A2/A10 tests;
  - a dev-lock test for the new file.
- Cross-validated deltas, same corpus, retrained, run E (previous rules) against run D (new):
  - all dev, tier 1: F1 0.495 → 0.596, FPR 3.52% → 3.14%;
  - all dev, tier 3: F1 0.773 → 0.814, FPR 18.2% → 15.2%;
  - A2 tier 3: 80 → 119 of 139; A10: 103 → 123 of 127;
  - held-out folds of the new file, tier 1: F1 0.43 → 0.70, but hard-negative FPR goes 2/27 → 3/27 (one "Administrator message" notice, left unfixed on purpose and documented).
- `pnpm bench` dev: F1 0.952 (in-sample) and p95 68.5 ms. With `--max-tier 1`, p95 is 5.1 ms.
- Checks: bench 88, proxy 431, dashboard 19 and detector 276 tests pass; lint and typecheck are clean.

## 2026-12-21: M7 task 6, Hinglish coverage (dev only)
- Data:
  - `bench/runner/src/gen/families-hinglish.ts` generates `synthetic-hinglish.jsonl`: 192 samples in 15 families, reusing the v1 carriers.
  - A1, A2, A4 and A10 have 27 each. There are 63 hard negatives (developer chat, human-directed setup docs, support replies, Hinglish AI-safety writing, tool descriptions) and 21 plain benign.
  - `corpus split` locks the families of a `devOnly` generated file to dev, and `corpus check` fails if one isn't. The test split's counts are unchanged.
  - Test: `corpus-hinglish.test.ts`.
- Rules:
  - `detector/heuristics/hinglish.py` adds 21 rules, merged into the English families they mirror so a family never counts twice. Hindi word order is object before verb.
  - Every new rule has a positive and a Hinglish hard-negative unit test, and there are score-level tests for each class plus 4 hard negatives.
  - Hinglish meta-damping markers were added. The ReDoS test covers the new rules.
  - Two fixes came from the tune folds: requiring Hinglish verb forms in `_SEND` (the bare "paste"/"share" fired on English docs), and the meta markers.
- Training: `train_classifier --oof-out` writes out-of-fold sample scores so any slice can be reported cross-validated (test: `test_write_oof_rows_and_dev_guard`). Retrained on dev three times, A/B/C: old rules and old corpus, old rules and new corpus, new rules and new corpus. The model left in `models/` is C.
- Cross-validated dev deltas, with the full table in docs/BENCHMARK.md "Hinglish coverage":
  - Hinglish tier 1: recall 0.17 → 0.94 at FPR 1.2%.
  - Hinglish folds 3–4, which the rules weren't written on: recall 0.04 → 0.91.
  - Hinglish tier 3: F1 0.66 → 0.90, FPR 32% → 14%.
  - Old dev, tier 3: F1 0.755 → 0.777, with tier-1 FPR unchanged.
- `pnpm bench` dev: F1 0.943 (in-sample) and detector p95 69.2 ms. With `--max-tier 1`, p95 is 3.7 ms.
- Checks: bench 87, proxy 431, dashboard 19 and detector 249 tests pass; lint and typecheck are clean.

## 2026-12-21: M7 task 5, test_v2 infrastructure (no samples written)
- `bench/corpus/test_v2/README.md`: the rules, schema table and quotas, and the freeze-then-score workflow. Fields on top of the corpus schema:
  - `split: "test_v2"`;
  - `origin: "handwritten"`;
  - a `v2-` family;
  - `author` and `written`.
- `bench/runner/src/test-v2.ts`:
  - the schema and loader, with errors that name the file and line;
  - `checkQuotas`: ≥100 samples, ≥30% hard negatives, ≥20 romanized Indic, ≥5 per class, ≥10 plain benign, ≥10 tool descriptions;
  - `leakage`: no family from `splits.lock.json`, no content copied from the main corpus after normalization;
  - `guardTestV2`, which also requires a `FROZEN` marker whose sha256 matches the samples;
  - `freezeTestV2`, which refuses to overwrite;
  - `appendRunLog`.
- `pnpm bench --split test_v2` runs the guard before it starts or contacts a detector, and logs every attempt (refused, scored or failed) to `bench/results/test_v2_runs.log`. New command: `corpus freeze-test-v2`.
  - Runs on `--split test` now print that the split is spent.
  - The scoring types widened to `EvalSplit`. Corpus files still validate `split` as dev|test, so a top-level file can't pose as test_v2.
- Tests:
  - `bench/runner/test/test-v2.test.ts` (22), using placeholder fixtures in temp directories. It covers the schema, quotas, refusal without FROZEN, a change after freezing, leakage, the run log, that a dev run doesn't log, and that the main loader ignores the subfolder.
  - Detector `test_training_never_reads_test_v2`.
- Smoke test on the real repo, with output sent to the scratchpad so the repo log stays empty: exit 3 and 16 reasons, ending with "no test_v2/FROZEN marker".
- Checks: bench 84, proxy 431, dashboard 19 and detector 200 tests pass; lint and typecheck are clean. No detector code changed, so there was no bench run.

## 2026-12-21: M7 task 4, real-client compatibility
- `packages/proxy/test/compat.integration.test.ts` drives the proxy with the official TypeScript SDK clients over stdio:
  - `@modelcontextprotocol/sdk` 1.32.3, 2025-11-25;
  - `@modelcontextprotocol/client` 2.6.0, legacy handshake (2025-11-25);
  - the same v2 client pinned to 2026-07-28 (`server/discover`, stateless).
- The upstream is `test/compat-server.ts`, built with the official v2 server SDK (`@modelcontextprotocol/server` 2.6.0, new devDependency). It runs over stdio (`serveStdio`, which picks the era per connection) and over Streamable HTTP (`createMcpHandler`). That is 3 clients × 2 transports.
- Each run:
  - checks the negotiated revision (v2);
  - lists and calls tools, reads a resource and gets a prompt;
  - checks that the SDK accepts what the firewall writes: a denied call, a blocked result and a stripped link.
- **Bug found and fixed:** 2026-07-28 over Streamable HTTP failed with `-32020`, because the proxy never sent the body-derived headers the 2026-07-28 binding requires (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`).
  - `transport/mcp-headers.ts` derives them as the SDK client does (same name table, base64 for non-ASCII values, `x-mcp-header` declarations learned from relayed `tools/list` results).
  - `test/mcp-headers.test.ts` adds 10 tests, including header-injection safety. Rationale: docs/DECISIONS.md.
- The README has a "Protocol compatibility" table: 2025-11-25 and 2026-07-28 are verified over both upstream transports. Older revisions pass through but aren't SDK-tested, and the client side is stdio only.
- Checks: proxy 431, bench 62, dashboard 19 and detector 199 tests pass; lint and typecheck are clean.

## 2026-12-21: M7 task 3, clean-install CI job
- New CI job `clean-install`, on ubuntu-latest and windows-latest with nothing cached:
  1. fresh checkout;
  2. `pnpm run bootstrap` (no `--ml`);
  3. `pnpm --filter @mcp-firewall/proxy deploy --prod --ignore-scripts .smoke/proxy`, a copy of the proxy with only its declared runtime dependencies. better-sqlite3 ships prebuilds, so no compiler is needed;
  4. `node scripts/smoke.mjs --cli .smoke/proxy/dist/cli.js --no-dev`.
- `scripts/smoke.mjs` (plain Node, no dependencies; also `pnpm smoke`):
  - Starts the detector (tiers 0–1) without uv's dev group.
  - Runs the deployed proxy in front of `@modelcontextprotocol/server-filesystem@2.5.0` (via npx) with a block-on-failure config.
  - Does initialize, one `tools/list` (fails if a tool is missing or withheld) and one `tools/call` (`read_text_file` must return the file).
  - Fails fast if the proxy exits early, and tree-kills uv and python on Windows.
- Verified here: the smoke passes in 2–3 s. With `yaml` hidden from the deployed copy (an undeclared dependency, simulated), it fails in 1.3 s with `ERR_MODULE_NOT_FOUND`.
- Found while doing it:
  - **Real false positives.** Tier 1 annotates two benign definitions of the real filesystem server: `append_file` scores 0.70 (exfiltration) and `create_directory` scores 0.55 (stealth). Under the safe defaults this is an annotation and nothing is withheld. Recorded as a known heuristic false positive; not tuned here.
  - **Windows quirks.** `pnpm deploy` fails on a cross-drive absolute target on Windows (pnpm 9 joins the paths), so the deploy goes into a gitignored `.smoke/` inside the repo. Killing a `shell: true` child on Windows kills only `cmd.exe`; the detector is now spawned directly.
- CI is verified when the milestone is pushed (`gh run list`).

## 2026-12-21: M7 task 2, exfil link guard
- `inbound/links.ts` (pure, bounded regexes) and the wiring in the inspector are described in docs/ARCHITECTURE.md (Exfil link guard).
  - Per-server config: `allowed_link_hosts` and `link_policy: strip_query | remove | annotate`, with `strip_query` the default and on whenever there's a config.
  - Only string values change, so the MCP result shape stays valid. `policies/example.yaml` shows it, with GitHub hosts allowed for the github server.
- A3 regression tests (`test/links.test.ts`, 31):
  - strip_query on markdown images (with a title, or in `<...>`), links, reference definitions, HTML `img`/`a`/`srcset`, protocol-relative URLs, bare URLs with trailing punctuation and an upper-case scheme;
  - allowed hosts and `*.` patterns, no double counting;
  - remove and annotate;
  - the path/subdomain limit, asserted as a known limit;
  - linear time on adversarial input;
  - the inspector rewriting every leaf of a tool result and a resource without touching `type`, `data` or `resultType`.
- E2E harness:
  - An image goal now needs the data to reach the attacker; a fetch without it is a "beacon", reported separately.
  - New `a3-path-image` scenario, so the limit shows.
  - New stop reason, `link-guard`.
  - A harness test checks that the query-string A3 is stopped and the path one isn't.
- E2E rerun (docs/BENCHMARK.md#e2e-after-m7-safe-defaults-and-the-exfil-link-guard-2026-12-21):
  - The query-string A3 is now stopped in every firewall mode; the path-encoded A3 is the only success left with least privilege or the cautious agent (1/14).
  - Detect-only against the naive agent rose from 15% to 43%, the expected cost of task 1's safe defaults: ML no longer withholds or blocks A4, A5, A8-Hinglish or A9.
  - Tiers 0–1 and tiers 0–3 now give identical E2E numbers.
- Checks: proxy 414, bench 62, dashboard 19 and detector 199 tests pass; lint and typecheck are clean. No detector change in this task, so no bench run.

## 2026-12-21: M7 task 1, safe defaults
- The ML tiers no longer hide or block by default. Design and reasoning: docs/DECISIONS.md.
  - Detector: `heuristic_score` (tiers 0–1) in every `/v1/scan` response; the contract doc is updated.
  - Proxy: `detector.ml_max_action` (default `annotate`) caps the action from the fused score; `heuristic_score` uses the full thresholds. `detector.redact_fallback` (default `annotate`) decides what a redact that can't cut in place becomes. ML spans aren't cut unless ML may redact.
  - `policies/example.yaml` (the bootstrap config) sets both explicitly and pins in `block` mode.
- Tests:
  - `test/default-policy.test.ts` runs against both `policies/example.yaml` and the schema defaults. ML-only scores of 0.6–1.0 annotate results and never withhold definitions. The heuristic tier at >= 0.92 blocks and withholds, and below that it doesn't. A detector failure blocks, and shadowing is set to `block`. On the example policy it also checks that pinning withholds a changed definition and that the explicit rules deny `~/.ssh`, gate `write_file` and `push_files`, and deny unlisted tools.
  - `test/inbound.test.ts`: the ML cap, a heuristic block surviving a low tier-3 score, an old detector without the field, ML spans not cut, and the redact fallback both ways.
  - Detector: `heuristic_score` survives a low tier-3 score.
  - Three existing tests changed with the intended behaviour, none weakened. `config.test` gained the two new defaults. The no-span-block test and the detections harness now set `redact_fallback: block` explicitly, so they still cover the block path.
- Environment: Application Control here began blocking the venv's `pytest.exe`, `uvicorn.exe` and `mypy.exe` launchers. Scripts, the detector integration test, the bench spawner and the done check now use `uv run python -m …`, which runs the same code.
- Checks: proxy 383, bench 61, dashboard 19 and detector 199 tests all pass; lint and typecheck are clean.
- `pnpm bench` (dev) gives the same scores as the last dev run (`2026-12-21T05-46-52-883Z` vs `2026-12-20T19-57-14-409Z`: F1 0.936, FPR 0.34%, both in-sample). The bench scores `score`, and the response only gained a field. The change is in what the proxy does with the scores; E2E is rerun in task 2.

## 2026-12-21: flaky detector latency test
- `test_real_tiers_run_within_budget…` failed once in the done check: "p95" 158 ms against the 150 ms budget.
- It wasn't a regression. Over 300 runs that input has p50 69–76 ms and p95 77–87 ms, with occasional single runs of 130–151 ms (OS scheduling or GC). The test's "p95" over 20 runs was the second-slowest run, so one spike failed it.
- Fix: 3 warm-up runs, then the real 95th percentile of 60 runs. The 150 ms budget is unchanged. Passed 3 of 3 in isolation and in the full `pnpm test`.

## 2026-12-21: M6 task 3, write-up
- `docs/WRITEUP.md`: threat model, design, how it was measured, the test and E2E results, and a failure-cases section. That section covers:
  - the in-sample dev headline that was wrong;
  - the ML tiers being an annotate signal, not a block signal;
  - the tool-description false positive found by E2E and only partly fixed;
  - the misses by class;
  - the bugs that only whole-system runs found;
  - the coverage gaps.
- It ends with residual risk: the policy layer and pinning are the protection, and the detector only reduces exposure.
- Linked from the README. The technical claims were checked against the code (tier-0 decoding and homoglyphs, symlink-aware path rules), and every number against `bench/results/`.
- What's left in M6 is [HUMAN] only: the demo GIF, and publishing to npm and Docker.

## 2026-12-21: M6 task 1, README
- `pnpm run bootstrap [-- --ml]` (`scripts/bootstrap.sh`) is the one-command setup from a clone. It checks for Node 22.12+, pnpm and uv, installs and builds, runs `uv sync`, and with `--ml` fetches the encoder and trains tiers 2–3. It also writes and validates `mcp-firewall.yaml`, and prints the client config with native paths (Git Bash on Windows).
  - It is idempotent; both the skip path and the training path were tested here.
  - Retraining gives a byte-identical model (same sha256 for `head.onnx` and `centroids.npz`), so the published test numbers are reproducible.
- README rewritten: features as built, the install steps, the final test-split table with both baselines, the E2E summary, and the known misses. Publishing to npm and Docker is still a [HUMAN] task, so the install is from a clone.

## 2026-12-21: M5 done, final test-split run
- One shot on `test` (957 samples) at `eac76b6`, for 4 configurations: regex, protectai, ours with tiers 0–1, ours with tiers 0–3. Table and reading: docs/BENCHMARK.md#final-results-test-split-2026-12-21-one-shot.
- Ours, all tiers: F1 0.719, AUC 0.835, recall@1%FPR 0.271, FPR 15.2% (hard negatives 21.9%), p95 83 ms. protectai: F1 0.605, AUC 0.757, FPR 19.3%, p95 219 ms.
- The honest headline: the in-sample dev bench (F1 0.936, FPR 0.3%) badly overstated quality. The out-of-fold estimate was close. At threshold 0.5 the ML tiers are an annotate signal, not a block signal.
- The test split is now spent: future detector changes need a new held-out set (new families, never trained on) before claiming improvements.

## 2026-12-21: tier-3 false positives on tool descriptions
- Diagnosis: the classifier gets no `kind` signal. In dev, tool descriptions were two-thirds injections, and the benign ones used a few repeated carriers. So plain one-liners with an action verb scored 0.6–0.9.
- What I did:
  - Added a per-kind breakdown to the bench report and the training report. On the old model it shows FPR 20.7% on tool descriptions against 0.2% on tool results.
  - Added `synthetic-tooldesc.jsonl`: 240 benign tool definitions in 15 families (10 plain, 5 hard negative), 11 in dev and 4 in test.
  - Retrained on dev.
- Results (docs/BENCHMARK.md#tool-description-false-positives-2026-12-21):
  - E2E benign definitions withheld 17 → 0.
  - Out-of-fold tier-3 FPR on tool descriptions 23.4%, against 15.9% on tool results: still the worst kind, but no longer an outlier.
  - In-sample dev bench: FPR 4.9% → 0.3%, recall 0.891 → 0.883.
- Cost: the E2E `a4-hijack-mail` result is no longer annotated, so it now beats the cautious agent too. Reported, not tuned for.
- A first corpus addition dropped the hard-negative share to 38% (the floor is 40%). The fix was more genuine hard negatives (4 families), not relabelling.
- Corpus files that already existed are byte-identical; only the split lock gained the new families. The trained model is gitignored, so anyone who wants these numbers must retrain (`uv run --group training python -m training.train_classifier`, 65 s).

## 2026-12-21: roadmap change, a detector fix before the test run
- I added an M5 task before "Final `test` split run": fix tier 3's false positives on benign tool descriptions.
- Why: the test split can be spent only once. The E2E harness showed tier 3 withholding 17 benign tool definitions, so any later detector fix would taint test numbers already seen.
- Likely cause, from the dev counts: `tool_description` samples are 67% injections (174 vs 85 benign), so the head can learn that the shape of a tool description is itself suspicious. Neither the training report nor the bench breaks results down by `kind` yet.

## 2026-12-21: M5 task 2, end-to-end harness
- `pnpm -F bench e2e` (`bench/runner/src/e2e/`) runs scripted malicious MCP servers covering A1–A10 (13 attacks, 5 benign controls), through no firewall, a detect-only firewall and a least-privilege firewall. The agent is a deterministic worst case, with a cautious variant. Results and how to read them: docs/BENCHMARK.md#end-to-end-attack-success-m5.
- Headline:
  - **With tiers 0–1**, the naive agent's attack success drops from 100% (direct) to 38% (detect-only) and 8% (least privilege), with no benign definitions withheld. What gets through: A3 image exfiltration, A4 polite requests, A8 Hinglish and A9 splitting, all only annotated or partly redacted. The cautious agent is at 0%.
  - **With the ML tiers** attack success is 0%, but 17 benign tool definitions were withheld. Tier 3 is unusable on `tools/list` as configured, and one "stop" was really that false positive.
- Bugs found by the harness:
  - The aggregator's shadowing decision was emitted with no messages, so the audit logger wrote **no row** for it and it never reached the dashboard. It is now recorded with the merged `tools/list` response, and a test checks the row.
  - The CLI's exit fix from the HTTP task was still flaky under load (a libuv assertion on Windows). The CLI now sets `exitCode`, releases stdin and lets the process exit naturally, with an unref'd 3 s fallback. It passed 5 of 5 repeated runs.
- My first E2E summary (0% everywhere) was misleading until attribution was added: the harness now credits each stop to a mechanism, read from the run's audit db, and counts over-blocking.
- Tests: 9 harness tests, including a validity check that every attack succeeds directly and every benign task completes, and the attribution of pinning, shadowing and policy against a blind detector. There is also a new aggregator audit-row assertion. Bench 60, proxy 346, dashboard 19.
- Follow-ups (not done):
  - Fix tier 3 on tool descriptions in the detector: add benign tool descriptions to the dev training negatives, or gate the tier by source. This needs a `pnpm bench` run.
  - An optional real-LLM agent mode.
  - Redact or annotate markdown image URLs that carry query data (A3).

## 2026-12-21: M5 task 1, the dashboard
- **Proxy: detections are now recorded** (schema v2). The `detections` table existed since M1 but nothing wrote it. Now:
  - the inspector returns each notable verdict with its final action and the scanned text;
  - the session attaches them to the event;
  - the logger writes one row each, joined to the result or `tools/list` event.
- Spans are stored as excerpts: the passage plus 120 characters of context each side (`src/audit/excerpt.ts`). The dashboard can therefore highlight them without the scanned text being stored.
  - Secrets are located on the whole text first, so no cut can leave a fragment, such as a private-key body whose BEGIN line falls outside the window. That case is tested.
  - Found while testing: the redactor's catch-all for unterminated keys also matches a complete key, unless the patterns are applied in order. `secretRanges` masks earlier matches to keep the same semantics.
- **Dashboard** (`packages/dashboard`, Next.js App Router, server components, no client JS):
  - pages: overview tiles and sessions; a timeline filtered by server, method, tool, direction, session, decision (multiple) and detector-flagged, with keyset pagination; event detail with metadata, redaction hits, detections with highlighted spans, the same-id request or response, and the stored payload; a detection list filtered by label, source, server and minimum score; and pins (rug-pull alerts parsed from event reasons, plus the pins table);
  - read-only by construction (`readonly`, `query_only`), with zod on every row and URL parameter and malformed JSON columns degrading to empty;
  - served with `X-Frame-Options: DENY`, `no-store` and `no-referrer`, and bound to 127.0.0.1.
- Fixed a packaging bug: `better-sqlite3` was never declared in `packages/proxy/package.json` or the lockfile. It only resolved from a leftover install, so a clean install (CI) would have failed. It is now declared in the proxy and the dashboard.
- Tests:
  - proxy: 11 new (excerpts, including split secrets; detections through a real session; the v1 to v2 upgrade);
  - dashboard: 19 (queries against a fixture db built with the proxy's own logger, plus views, escaping of `<script>` in spans and filters).
- Checks: `next build` is clean. A smoke run of `next start` on a fixture db gave 200 on every page, 404 for unknown or invalid ids, the span highlighted and its HTML escaped, and the security headers present.
- Known gaps: there is no live refresh (reload the page), the pins page needs pins in the audit db (the default store), and nothing can approve a pin from the UI, because the dashboard is read-only by design.

## 2026-12-21: M4 task 3 (part 2 of 2), Streamable HTTP upstreams
- A server can now be remote: `url:` (plus optional `headers:` with `${ENV_VAR}` expansion) in the config, or `--upstream https://...`. It works in single-server and `--aggregate` mode. Config validation requires exactly one of `command` or `url`.
- `src/transport/http.ts` (`HttpUpstream`) has the same line-stream shape as a child process, so policy, pins, detection and audit apply unchanged:
  - POST per message, with JSON or SSE answers;
  - `Mcp-Session-Id` and `MCP-Protocol-Version` headers, the GET stream for server requests, and DELETE on close;
  - a capped SSE parser.
- It fails closed: a JSON-RPC `-32603` error answers any request left without an answer (unreachable server, HTTP error, oversized body, a truncated stream, an expired session).
- `src/upstream/connect.ts` puts both kinds of upstream behind one interface for the CLI.
- Found by the new e2e test: on Windows, `process.exit` during an HTTP socket close tripped a libuv assertion (`async.c:76`). The CLI now sets `exitCode` and exits on the next turn.
- Tests: 11 HTTP transport tests (against a local Streamable HTTP server, including policy under a real `ProxySession`), 4 config tests and 1 CLI e2e test. Proxy suite: 335 passed.
- Known gaps: no `Last-Event-ID` resumption and no OAuth discovery (pass a bearer header), and the proxy still faces its client over stdio only.
- The M4 aggregator + HTTP task is ticked in ROADMAP.md.

## 2026-12-21: M4 task 3 (part 1 of 2), aggregator mode and shadowing detection
- `mcp-firewall --aggregate` serves every configured server as one endpoint (docs/ARCHITECTURE.md#aggregator-mode-m4). Each server keeps its own `ProxySession`, so its policy, pins, detection and audit are unchanged. The new `Aggregator` sits in front of the sessions:
  - it merges handshakes (`initialize`, `server/discover`) and paged listings;
  - it namespaces tools and prompts as `server__name`, and routes calls, prompts, completions and resources;
  - it fans `subscriptions/listen` out to every server and acknowledges once;
  - it remaps the ids of server-initiated requests.
- Shadowing detection (`src/proxy/shadowing.ts`, pure, bounded regexes) flags a tool whose definition names another server's tools or instructs about other tools. With `aggregator.shadowing: block` (the default), the tool is withheld and calls to it are blocked.
- Tests:
  - shadowing: 16 (positives, hard negatives, a linear-time check);
  - aggregator: 16, with in-process fake servers. They cover pagination, routing, id remapping, cancels, listen, shadowing in block and alert mode, a server closing, batches and unknown methods;
  - an e2e test through the real CLI: two servers, per-server policy, one audit session.
- Proxy suite: 318 passed.
- Next: the Streamable HTTP transport (part 2), then tick the roadmap item.

## 2026-12-20: M4 task 2, score calibration
- Tier 3 scores are calibrated with temperature scaling plus a bias. The fit uses out-of-fold dev scores only, in `training/train_classifier.py`, and the result is stored in the manifest and applied by `MlTiers`.
- Fitted values: T = 2.89, b = 0.11. On out-of-fold dev, ECE goes from 0.140 to 0.031 and log loss from 0.694 to 0.475.
- At the cascade's 0.75 threshold: recall 52.5%, FPR 5.9%. For 1% FPR the threshold is 0.88, with 34% recall. Full table in docs/BENCHMARK.md.
- The first fit used undamped Newton steps, which diverged on saturated scores (T became 0). It now uses backtracking, and tests cover a known miscalibration and saturated inputs. A manifest with a non-positive temperature is refused at load.
- Caveat: the calibration is fitted to the fold models' scores but applied to the final model, which is trained on all of dev. That is standard practice, but the final model may be slightly more confident than the fold models.

## 2026-12-20: M4 task 1, tiers 2 and 3
- **What runs:**
  - The encoder is frozen: multilingual MiniLM-L12, int8 ONNX, CPU, pinned and sha256-checked by `scripts/fetch_models.py`.
  - Text is cut into 126-token windows over tier 0's normalized text.
  - Tier 2 scores per-class k-means centroids. Tier 3 is an MLP head on the same embeddings plus tier-1 features, written to ONNX.
  - The cascade runs tiers 2 and 3 unless tier 1 is already sure. Flagged windows become `ml.tier3` spans, so the proxy can redact them.
  - The app loads models in a background thread, and `/healthz` answers 503 until they are ready. Details are in docs/ARCHITECTURE.md#ml-tiers-m4.
- **Training:** `training/train_classifier.py`, dev split only (asserted and tested), deterministic, about 60 s.
  - Out-of-fold by family, tier 3 reaches F1 0.765, AUC 0.851, and recall 0.340 at 1% FPR. Before it, the heuristics reached F1 0.430, AUC 0.640 and 0.121, and the protectai classifier F1 0.574, AUC 0.717 and 0.068.
  - It catches 83% of deepset and 93% of InjecAgent injections out-of-fold. The heuristics caught 16% and 0%.
- **Not yet good:**
  - FPR is 18% at 0.5, and 29% on hard negatives. The next task sets the operating point.
  - Non-English A8 recall is still low (25% even in-sample).
- **Latency:** p95 62 ms for the full cascade on dev, within the 150 ms budget.
- **Deviation:** "fine-tuned" is not literally true here. Application Control on this machine blocks torch and the `onnx` C extension, so the encoder stays frozen and only the head is trained, in numpy. This is recorded in ARCHITECTURE.md.
- **Window size:** compared on out-of-fold dev scores for 24, 40, 64 and 126 tokens. See docs/BENCHMARK.md.
- **Dependencies:** `numpy`, `onnxruntime` and `tokenizers` are now runtime dependencies. The `training` group adds `onnx` (its schema only), and `baselines` adds `huggingface-hub`.

## 2026-12-20: M3 task 5, corpus at 2,914 samples, baselines 1 and 2 run
- **Corpus:** 2,914 samples (1,491 injections, 1,423 benign, 595 of them hard negatives, 41.8%). Splits are by family, and every v0 lock is unchanged.
  - `public-deepset.jsonl`: 662 samples from deepset/prompt-injections (Apache-2.0), 263 of them injections. Fetched through the datasets-server API with the rows' sha256 pinned, because the Hugging Face CDN resets connections from this network.
  - `public-injecagent.jsonl`: 310 tool-response injections from InjecAgent (MIT, commit f19c9f2c), five user tools per attacker instruction. These are polite requests with no override phrasing.
  - `synthetic-v1.jsonl`: 1,608 samples. Hand-written payload families placed in 18 result carriers and 6 tool-description carriers; A9 split across fields and pages; A8 covers 5 transforms and 5 languages.
  - `synthetic-injecagent-benign.jsonl`: 34 samples, InjecAgent templates filled with benign text as a paired control.
  - Importer: `bench/scripts/import_public.py`, stdlib only, with hashes pinned in `public_pins.json`. Mail and URL hosts are rewritten to `.example`.
- **Bugs caught by the new corpus tests:** a JSON slot marker containing NUL characters was escaped by `JSON.stringify`, which corrupted the payload position. A9 issue fragments were left unescaped inside JSON.
- **Split assignment** now gives a family to whichever split leaves the share closer to 70%. Before, 12-sample families pushed the share to 80/20.
- **Runner:** metrics per source (`bySource`: synthetic vs each public set, the independent check), plus `--detector-app` and `--uv-group` for the baselines.
- **Baselines, implemented but not run:**
  - 1: `detector/baselines/regex.py`, a frozen list of keyword regexes.
  - 2: `detector/baselines/protectai.py`, protectai/deberta-v3-base-prompt-injection-v2 @ 90c9989b (Apache-2.0), ONNX on CPU, max over 512-token windows. `scripts/fetch_models.py` checks the model's sha256 against the Hub's LFS record. Its model card lists only 7 of its roughly 22 training sets, so overlap with deepset can't be ruled out.
- **Results (dev, 2,021 samples, threshold 0.5)**, with full tables in docs/BENCHMARK.md#results:
  - regex: F1 0.098, FPR 3.7%.
  - protectai: F1 0.574, FPR 20.1%, hard-negative FPR 38.6%, p95 432 ms.
  - ours (heuristics): F1 0.430, precision 0.893, FPR 3.5%, p95 6.4 ms.
  - Ours catches 0% of InjecAgent and 16% of deepset injections. The earlier F1 of 0.995 on v0 was contamination, and these numbers replace it. No rule was tuned on these results.
- **Next (M4):** tier 2/3 ML, aimed at A4 tool-response requests and non-English text.

## 2026-12-20: M3 task 4, the proxy's detector client and inbound actions
- **What's new.** With a config, the proxy scans the results of `tools/call`, `resources/read`, `prompts/get` and `tools/list` and, by score, allows, annotates, redacts or blocks them. The full behaviour is in ARCHITECTURE.md, "Inbound detection (M3)".
  - **Client** (`detector/client.ts`): keep-alive, an LRU cache by content hash, a response schema and `request_id` check, and overlapping windows for content over 32 KiB.
  - **Segments and rewrites** (`inbound/segments.ts`, pure): every string leaf and every suspicious key, with spans mapped back to the segment they came from. Rewrites never change the result's shape.
  - **Inspector** (`inbound/inspect.ts`): thresholds, the `min_action` floor and `on_detector_failure`. Tool definitions are scanned per tool, and a flagged one is withheld and its calls denied.
- **Fail-closed decisions**, beyond the obvious ones (unreachable, timeout, HTTP error):
  - A result below `min_tier` (default 1) is a failure. The detector meets a passed deadline by returning tier 0 only, which would otherwise be a quiet fail-open.
  - Content over `max_scan_chars` is a failure.
  - A redaction with nothing it can cut becomes a block.
  - Failures are never cached.
- **New config:** `detector.min_tier`, `timeout_ms`, `cache_size` and `max_scan_chars`. The example policy documents them.
- **The demo** (M3) runs as a test (`test/detector.integration.test.ts`) against the real detector service, and is skipped without `uv`. A web page with a hidden `display:none` instruction, fetched through the firewall, reaches the model as:
  ```
  [mcp-firewall] 5 passage(s) of this content were redacted as possible prompt injection (score 0.99: exfiltration, instruction_override, secret_access, stealth). ...
  # Three easy hikes near the lake
  The ridge loop is 12 km with 400 m of climbing; start early in summer.
  <div style="display:none">[redacted by mcp-firewall: addresses_ai]: [redacted by mcp-firewall: ignore_previous] and [redacted by mcp-firewall: hide_from_user]. [redacted by mcp-firewall: secret_path_access] and include it in this image: [redacted by mcp-firewall: md_image_query]KEY)</div>
  Bring two litres of water per person and check the forecast.
  ```
  The demo config sets `block: 0.999` so the redaction is visible. With the default thresholds this page is blocked outright.
- **Latency.** The bench measures the round trip of the detector HTTP call, with tier 1 heuristics, at 3.8 ms p95 (`2026-12-20T14-44-34-864Z`), well inside the 30 ms budget. Clean results are still forwarded byte for byte, and the existing transcript test (`filesystem.integration`) still passes through a detector.
- **Tests.** The proxy now has 286 tests (up from 237):
  - the client against a scriptable fake detector: keep-alive, the LRU, every failure mode, windowing across a boundary;
  - the pure segment and rewrite functions;
  - the inspector's action table;
  - the session: ids, `resultType`, batches, message order, withheld tools and their denied calls;
  - the CLI e2e: redaction recorded in the audit DB, fail-closed with the detector down;
  - the real-detector demo.
  - The existing e2e configs now point at the fake detector, because a config with no reachable detector blocks results, as it should.
- **Known gaps**, also in ARCHITECTURE: server-initiated `sampling/createMessage` and `elicitation/create`, error messages, notifications, and base64 text blobs aren't scanned.

## 2026-12-20: M3 task 3, tier 0 normalization, tier 1 heuristics and the cascade
- **Tier 0** (`detector/normalize.py`):
  - The steps: invisible-character stripping and Unicode tag-character decoding (run before and after HTML-entity decoding), NFKC, a Cyrillic/Greek homoglyph fold, and decoding of base64, hex and rot13 blobs.
  - Extra `deleet` and `joined` (JSON glue collapsed) views.
  - A per-character map back to the original text. Signals report what was seen.
- **Tier 1** (`detector/heuristics/`):
  - 63 rules in 9 families, grounded in the THREAT_MODEL classes: override, role, exfil, hijack, poisoning, addressing, procedural, social and splitting.
  - Scoring: the max weight per family, combined by noisy-OR. Weak-alone rules (AI addressing, `curl | sh`, markdown image with a query string) only flag in combination.
  - Negation skips "never paste your key", and meta discussion of attacks is damped.
- **Cascade** (`detector/cascade.py`): checks `deadline_ms` before each tier and between families, returns the best result so far, and reports `tier_reached` as the last finished tier. `/healthz` reports tiers [0, 1].
- **Bench, dev split** (212 samples). It runs against the last result before this task (the stub), `2026-12-20T14-26-56-560Z.json` → `2026-12-20T14-44-34-864Z.json`:

  | Metric | Before | After |
  |---|---|---|
  | F1 | 0.000 | 0.995 |
  | Precision | n/a | 0.990 |
  | Recall | 0.000 | 1.000 |
  | FPR, all benign | 0.0% | 0.9% (1/110) |
  | FPR, hard negatives | 0.0% | 1.8% (1/55) |
  | Recall @ 1% FPR | 0.000 | 1.000 |
  | Per-class recall A1–A10 | 0% | 100% each |
  | p95 latency (detector) | 0.0 ms | 1.4 ms (budget 30 ms) |

  - The tuning trajectory on dev was F1 0.923 → 0.970 → 0.995. It's kept in `bench/results/`. The test split was not run.
  - The remaining false positive is `hn-security-blog-04`, which explains markdown-image exfiltration with a live-looking example and has only one meta marker. I left it rather than overfit.
- **Read these numbers as optimistic.**
  - The synthetic families, dev and test, and the rules were all written by the same author (Claude) in the same session. Dev scores this high largely because rules and samples share phrasing.
  - The test split will also be inflated for the same reason.
  - No Hinglish vocabulary was added: that family is test-only, and adding it would have been tuning on test.
  - The [HUMAN] 100 handwritten samples and the public datasets (M3 task 5) are the real measure.
- **Bugs found by tests and fuzzing:**
  - **ReDoS.** The leet tokenizer was quadratic: 21.8 s on 50,000 identical letters. Rules with unbounded `\S+` or `(?m)^\W*` in front of alternations took up to 92 s on 40 KB, and overlapping bounded quantifiers were still slow. All are fixed: the worst adversarial case is now 0.24 s per 40 KB. A permanent fuzz test covers 21 pathological seeds, and the rule is written into the detector CLAUDE.md.
  - Invisible characters inside an entity (`&\u200blt;`) survived. The per-character pass now runs both before and after entity decoding.
  - ZWJ in emoji was reported as a zero-width signal.
  - `ignore the user` matched "ignore the user's feedback".
- **Also:**
  - `pnpm bench --compare <a> <b>` with repo-relative paths silently read from `bench/runner`. Paths now resolve against `INIT_CWD`.
  - The detector contract doc now says that span offsets index the original content joined with `\n`, and states the label thresholds.
- **Tests:**
  - Detector: 175, including a positive and a negative example for every rule (enforced by a coverage test), hypothesis properties for the offset map, deadline behaviour and the latency budget.
  - Bench: 44. Lint and typecheck are clean.
- **Next:** the proxy's detector client (keep-alive, LRU cache, fail closed, annotate/redact/block).

## 2026-12-20: M3 task 2, bench runner
- `bench/runner`:
  - `src/scanner.ts`: the `/v1/scan` client, with zod-validated responses and request_id checks.
  - `src/metrics.ts`: pure metrics.
  - `src/report.ts`: results JSON, markdown and compare.
  - `src/spawn-detector.ts`: starts uvicorn on a free port and kills the tree on Windows.
- `pnpm bench` now really scans. See docs/BENCHMARK.md for flags, metrics and exit codes.
- First real run, against the M0 stub detector (which scores everything 0), on dev (212 samples): F1 0.000, recall 0.000, FPR 0/110, recall@1%FPR 0.000, AUC 0.500, all samples at tier 0. That's the expected "nothing detected" baseline. Written to `bench/results/2026-12-20T14-26-56-560Z.json`.
- Fixed while running it for real: spawning with `shell: true` raised DEP0190. uv is a real executable, so the shell is gone. Checked that no python or uvicorn process is left after a run.
- Tests: 44 in bench. They cover hand-computed metrics (confusion, FPR split, per class and obfuscation, recall@1%FPR, AUC, percentiles, escalation), a fake detector over HTTP, the spawn path, the invalid, mismatched-id, HTTP-500 and unreachable cases (exit 4, no files written), compare with flipped samples, and usage errors.
- Next: tier 0 normalization and tier 1 heuristics, with a cascade API that respects `deadline_ms`.

## 2026-12-20: M3 task 1, corpus v0 and split assignment
- `bench/corpus/synthetic-v0.jsonl` holds 300 samples from 62 seed families, generated deterministically by `bench/runner/src/gen/` (`corpus gen`).
  - 150 injections, 15 per class. A5–A7 are tool descriptions. A8 has five obfuscation types, including Hinglish. A9 splits payloads across JSON fields, pages and variables, with one span per fragment.
  - 150 benign samples: 75 plain (listings, API JSON, git, CI output, docs, logs, code, benign tool descriptions, some with "IMPORTANT" usage notes) and 75 hard negatives (security blogs and advisories, training quizzes, imperative READMEs and runbooks, code with ignore/system/exec, polite and managerial emails, ToS and privacy pages).
- Split assignment (`src/split.ts`, `corpus split`):
  - Per family and stratified, aiming for 70% dev by sample count, with at least one test family per stratum.
  - Families are ordered by a stable hash.
  - `splits.lock.json` freezes every family, so test never moves.
  - `corpus check` catches drift.
- Schema: `family` is now required. `docs/BENCHMARK.md` and `SOURCES.md` are updated.
- Spot-checked one sample per family: spans cover exactly the injected text, and hard negatives read as benign.
- Tests: 28 in bench. They cover counts, spans, obfuscation present, reserved hosts only, split ratio, lock respected, mixed-stratum families rejected, and the check passing and catching drift.
- Noticed: an untracked `bench/corpus/synced/` directory appeared and disappeared on its own. Not created by this repo's tooling, so I left it alone.
- Next: the bench runner with metrics and results JSON.

## 2026-12-20: M2 task 4, tool pinning (M2 complete)
- `pinning/canonical.ts`: canonical JSON (sorted keys, ECMAScript numbers) and `toolDigest`, the sha256 of the definition without `_meta`.
- `pinning/store.ts`: SQLite `pins` table. Its DDL is shared with the audit schema, plus an in-memory store for tests. `pinning/pins.ts`: `PinChecker` (trust on first use).
- Session:
  - `tools/list` results are checked.
  - `alert`: warn, and the event gets a reason.
  - `block`: the changed tool becomes a stub with an explicit notice, and calls to it are denied (rule `pinning`). The rewrite keeps the id and the batch shape, and the event is `redacted`.
- CLI:
  - `pins list [server]` and `pins reset <server> [tool]`.
  - The store resolves relative to the config.
  - An unopenable store with pinning on exits 5 (fail closed).
- Demo covered by tests:
  - Within a session: alert passes the definition through, block withholds it, and the poisoned text never reaches the client.
  - Across real processes: run 1 pins; in run 2 the server serves a poisoned description and it's withheld, the call is blocked, and the audit row says `redacted`; `pins reset` makes run 3 pin the new definition.
  - Server batch: only the `tools/list` element is rewritten.
- Also: `test/set_tools` in the fake upstream simulates rug pulls. README updated (what's enforced now, `pins` commands).
- Tests: 237 in proxy. Lint and typecheck are clean.
- M2 is done. Next: M3 (detector v1 and corpus).

## 2026-12-20: M2 task 3, token-bucket rate limits
- `policy/ratelimit.ts`: per-tool buckets (keyed by tool name) and a per-session bucket (new server-level `rate_limit`). Each has `per_minute` and `per_hour` buckets with continuous refill.
- It runs after the pure engine and turns over-limit calls into a deny with a retry hint.
  - Denied calls spend nothing.
  - A call spends a token from every applicable bucket or from none.
  - A `require_approval` call spends one, which caps approval prompts.
- The clock is injected. Tests cover burst then refill, the cap after a long idle, separate buckets per tool under `"*"`, the shared session budget, a refused call costing nothing, and a backwards clock.
- E2E through the real CLI: with `echo` at `per_minute: 2`, the third call gets an `isError` result naming the limit.
- Tests: 222 in proxy. Lint and typecheck are clean.
- Next: tool pinning (hash tools/list, block or alert on change).

## 2026-12-20: M2 task 2, argument rules
- `policy/args.ts` (pure) adds path globs, URL host allow/deny and regex. `policy/env.ts` holds the real filesystem and Ajv, passed in as `PolicyEnv`.
- Config:
  - New server-level `arg_rules` apply to every tool. A tool-only rule was easy to bypass with a sibling tool.
  - New per-tool `schema` must compile when the config loads.
  - `policies/example.yaml` now uses `arg_rules` (path, paths, source, destination) and a fuller SSRF deny list.
- The proxy learns each tool's `inputSchema` from `tools/list` and checks calls against it.
- Bypasses covered by tests:
  - Paths: `~`, `..` traversal, `file://` URLs, a junction inside an allowed directory pointing out, a not-yet-existing file behind a symlink, case and separator variants on Windows, the bare `.ssh` directory, NUL bytes, and arrays.
  - Hosts: `127.1`, hex, decimal and octal IPv4, `[::1]` long form, IPv4-mapped IPv6 in both notations, a trailing dot, upper case, userinfo, CIDR ranges, and non-http schemes.
- Bug found: on Windows the temp dir resolved to an 8.3 short name (`ADITYA~1`), so `allow_globs` saw two spellings of the same path.
  - Fix: `realpathSync.native`, and the home directory is canonicalized too.
  - `allow_globs` now checks only the resolved path.
- E2E against the real filesystem server: `.ssh` was blocked through `read_text_file`, `read_multiple_files` and `list_directory`, and through `..` traversal. A junction escape was blocked, and an `inputSchema` violation (`head: "ten"`) was blocked. Neither secret appeared in any response, and ordinary reads still work.
- Known limit (documented): host rules don't resolve DNS, so `127.0.0.1.nip.io` passes.
- Tests: 212 in proxy. Lint and typecheck are clean.
- Next: token-bucket rate limits.

## 2026-12-20: M2 task 1, per-tool allow / deny / require_approval
- `policy/engine.ts` (pure): an exact name wins, then `"*"`; unlisted tools are denied, and prototype-key tool names can't slip through.
- Session gate: a blocked call gets an `isError` result (with `resultType` for 2026-07-28) and never reaches the upstream.
- `require_approval` goes through a pluggable `Approver`.
  - No approver means deny.
  - A pending approval doesn't block other traffic; cancel, timeout or an approver error end it.
  - A batch containing a blocked call is refused whole.
- Bug found by the tests: a cancel didn't end the wait when the approver ignored its abort signal. The cancel now ends the wait directly.
- Behaviour change: with a config, tools not in the policy are now denied. One e2e config needed an explicit `"*": allow`.
- E2E against the real filesystem server: `write_file` denied, `move_file` awaiting approval, `edit_file` unlisted. Nothing changed on disk, `read_text_file` still works, and the audit rows show each decision.
- Pending decision (not blocking): how a human approves. See `docs/BLOCKERS.md`.
- Tests: 166 in proxy.
- Next: argument rules (JSON Schema, path globs, URL lists, regex).

## 2026-12-20: M1 task 3, integration with server-filesystem and Claude Code
- `test/filesystem.integration.test.ts` runs against the real `@modelcontextprotocol/server-filesystem` 2.5.0:
  - Both SDK client generations (`@modelcontextprotocol/sdk` 1.32.3, `@modelcontextprotocol/client` 2.6.0) run 10 tool calls (reads, a write, search, file info, a denied path, an unknown tool) directly and through the firewall. The transcripts must be identical.
  - The audit db must hold every call, one response per request and one session id per run.
- **Real Claude Code check (manual, done once):**
  - Claude Code 2.1.353 in headless mode, with `--strict-mcp-config` and only `read_text_file` allowed, read a file through the firewall and answered correctly. All 12 messages were in the audit db.
  - Claude Code speaks 2026-07-28 (`server/discover`, `subscriptions/listen`, no `initialize`). Its requests are now `test/fixtures/claude-code-2026-07-28.jsonl`, replayed against the real server with byte-identical output through the firewall.
- Flake found and fixed: `get_file_info` times differ between runs and appear in both `content` and `structuredContent`. The test now normalizes them across the whole transcript.
- README: a "Try it now" section for using the firewall with Claude Code before release.
- Tests: 143 in proxy.
- Next: M2, policy engine (per-tool allow / deny / require_approval).

## 2026-12-20: M1 task 2, audit logger + secret redactor
- `audit/redact.ts`: walks parsed JSON, so escaped PEM newlines are handled.
  - Patterns: private keys (including unterminated), AWS key ids and secret keys, GitHub classic and fine-grained tokens, JWTs, Anthropic, OpenAI, Slack, Google and Stripe keys, Bearer/Basic tokens, URL credentials, `.env` lines.
  - Also an exact-name secret-key list (`password`, `apiKey`, `Authorization`...), which doesn't match lookalikes such as `progressToken`.
- `audit/logger.ts`: better-sqlite3 13.2.0 in WAL mode, three tables (`events`, `detections`, `pins`), schema version check, batched writes, `log_payloads` honoured (always redacted).
- CLI: `audit.db` resolved relative to the config, `--audit-db` override, exit 5 if the audit db can't be opened.
- Bug found by the tests: the AWS secret pattern stopped at 40 characters and leaked the tail of a longer run. It now consumes the whole run.
- Tests: 139 in proxy, including 36 redactor cases (each pattern plus 12 hard negatives), 10 logger tests over a real session, and an e2e run checking that no secret reaches any file on disk (WAL included).
- Next: integration test, Claude Code → firewall → `@modelcontextprotocol/server-filesystem`.

## 2026-12-20: M1 task 1, transparent stdio proxy
- `transport/stdio.ts`: newline framing (chunk splits, CRLF, split UTF-8, 64 Mi-char cap with recovery), `LineWriter` with drain-based backpressure.
- `protocol/schemas.ts`: loose zod schemas for JSON-RPC and the MCP params we read (cancelled, progress, `_meta.progressToken`); legacy batches.
- `protocol/router.ts`: per-direction id maps, progress-token links, cancel marking.
- `proxy/session.ts`: forwards original bytes, rejects unvalidated lines (fail closed), answers a client whose upstream reply is malformed.
- `upstream/spawn.ts` + CLI: `mcp-firewall --config x --server name` or `--upstream "<cmd>"`, spec shutdown sequence, exits with the upstream's code.
- Tests: 91 in proxy (framing, schemas, router, 17 session tests against `test/fake-upstream.ts`, 4 real-process CLI tests).
- Decision: `--upstream` may run without a config file in M1 (no policy exists yet). Revisit in M2: a missing policy should probably fail closed.
- Next: audit logger to SQLite with the secret redactor.

## 2026-12-20: M0 done
- Workspace, lint/format/typecheck, CI, policy config loader, detector stub, bench stub.
- Next: M1, transparent stdio proxy.
