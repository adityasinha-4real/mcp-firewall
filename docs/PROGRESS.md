# Progress log

Newest first. One entry per working session or loop iteration: what changed, what's verified, what's next.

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
