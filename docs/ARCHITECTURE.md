# Architecture

```
 MCP client (Claude Code, etc.)
        │  stdio / Streamable HTTP
        ▼
 ┌──────────────────────── proxy (TS) ────────────────────────┐
 │ transport ─► protocol (zod) ─► router (per upstream server) │
 │                    │                                         │
 │     outbound: tools/call ─► POLICY ENGINE ─► allow/deny/ask  │
 │     inbound:  results, resources, tools/list                 │
 │                    └─► PIN CHECK ─► DETECTOR CLIENT ─► action │
 │                                                              │
 │ audit logger (redacted) ─► SQLite (WAL) ◄── dashboard reads  │
 └──────────────────────────────────────────────────────────────┘
        │  stdio / HTTP (one connection per upstream)
        ▼
  upstream MCP servers (filesystem, github, fetch, ...)

 detector (Python, FastAPI, localhost:8787)
   tier 0: normalization (unicode NFKC, zero-width strip, homoglyph map, base64/rot13 decode, HTML/markdown -> text)
   tier 1: heuristics (regex + structural rules)      ~1 ms
   tier 2: embedding similarity to attack centroids   ~10 ms
   tier 3: classifier (DeBERTa-small fine-tuned)       ~40-80 ms CPU
   cascade: escalate to the next tier only when the current score is uncertain
```

## Proxy modes
- **stdio wrapper (MVP):** the client config points at `mcp-firewall --upstream "npx @modelcontextprotocol/server-filesystem /tmp"`. The proxy spawns the upstream and pipes both ways.
- **Aggregator (M4):** a single proxy fronts several upstreams and namespaces tools as `server__tool`. This lets us detect cross-server shadowing.
- **Streamable HTTP (M4):** for remote servers.

## Message handling
| Direction | Method | Checks |
|---|---|---|
| server→client | `tools/list` result | pin/hash compare, detector on every description + schema text, shadowing rules |
| client→server | `tools/call` | policy: allowlist, zod/JSON-Schema arg validation, path & URL rules, rate limit, `require_approval` |
| server→client | `tools/call` result | detector on all `text` content and embedded resources, exfil URL scan |
| server→client | `resources/read` result | detector |
| server→client | `prompts/get` result | detector |
| any | notifications, ping, cancel, progress | pass through, logged |

### Wire handling (stdio, implemented in M1)
- **Both protocol revisions.** The proxy never interprets the handshake. A 2025-11-25 `initialize` exchange and the stateless 2026-07-28 style (version and capabilities in each request's `_meta`) both pass through unchanged.
  - Claude Code 2.1.353 already uses 2026-07-28: it sends `server/discover` and `subscriptions/listen` and never `initialize`. Policy, pinning and detection must not depend on seeing a handshake.
  - `test/fixtures/claude-code-2026-07-28.jsonl` records this flow, and an integration test replays it.
- **Original bytes are forwarded.** A valid line is forwarded exactly as received and is never re-serialized, so ids, field order and unknown fields are preserved. A redaction or block (M3) is the only case where the proxy writes its own message for a forwarded one.
- **Fail closed on invalid lines.** A line that doesn't validate as JSON-RPC is not forwarded. From the client it gets a `-32700`/`-32600` error. From the upstream it is dropped and logged by length and reason only, never content. If its id matches a pending client request, the client gets a `-32603` so it doesn't hang. Legacy batches pass only if every element is valid.
- **Ids are tracked in both directions.** `protocol/router.ts` keeps separate maps for client-sent and server-sent requests (both sides may use id 1 at once), links `notifications/progress` by token, and marks requests hit by `notifications/cancelled`. A late response to a cancelled request is still forwarded.
- **Shutdown follows the spec.** When the client closes stdin, the proxy closes the upstream's stdin, waits, then sends SIGTERM and then SIGKILL (`taskkill /T` on Windows). When the upstream exits, the proxy exits with its code.

### Policy on `tools/call` (M2)
- **The engine.** `policy/engine.ts` is pure. An exact tool name wins, then `"*"`, and a tool the policy doesn't list is **denied**. With no config file the proxy runs audit-only and allows everything; it says so at startup.
- **What a blocked call returns.** The firewall answers the request itself with a valid `tools/call` result: `isError: true` and the text `[mcp-firewall] Tool call blocked: <reason>`, plus `resultType: "complete"` for 2026-07-28 style requests. It's a tool error rather than a protocol error, so the model sees why and can adapt. The upstream never sees the call, and the audit row has `decision = 'blocked'` and the reason.
- **`require_approval`.** The call goes to an `Approver`. With none configured it is denied (fail closed).
  - While a call waits, other traffic keeps flowing.
  - A `notifications/cancelled` for it ends the wait, sends no reply and isn't forwarded (`decision = 'handled'`).
  - A timeout (120 s) or an approver error denies the call.
  - The human-facing approver is not built yet; see `docs/BLOCKERS.md`.
- **Argument rules.** They're checked for `allow` and `require_approval` calls, and a call that breaks one is denied without asking anyone. In order:
  1. The server-wide `arg_rules`, keyed by argument name. They apply to every tool of the server, because a rule on `read_file` alone misses `read_text_file`, `read_multiple_files` and the rest.
  2. The tool's own `args`.
  3. The tool's advertised `inputSchema`, learned from `tools/list` results. A schema that won't compile is skipped.
  4. An optional `schema` in the tool's policy, which must compile when the config loads.
  - An array argument is checked element by element. A rule on an argument that isn't present is skipped.
  - Rule kinds:
    - **Path globs.** The value is canonicalised: `~` and `file://` are expanded, it's resolved against the proxy's cwd, `..` is removed, and the existing prefix is `realpath`'d. That last step resolves symlinks, junctions and Windows 8.3 short names.
      - `deny_globs` are tested against both the lexical and the resolved form.
      - `allow_globs` are tested against the resolved form, so a symlink inside an allowed directory can't escape it.
      - Matching is case-insensitive on Windows and macOS. A directory also matches `dir/**`.
    - **URL hosts.** Only `http` and `https` are accepted. The host goes through WHATWG URL parsing, which normalizes `127.1`, `0x7f000001` and `2130706433`. IPv4-mapped IPv6 is unwrapped and a trailing dot is dropped. Patterns can be an exact host, `*.suffix` (subdomains only), an IP, or an IPv4 CIDR.
    - **Regex.** Strings are tested as they are; other values are tested as JSON.
  - **Known limit.** Host rules see names, not DNS answers, so `127.0.0.1.nip.io` passes a `127.0.0.0/8` deny. Closing that needs resolution at call time (planned with network egress rules). Use `allow_hosts` where you can.
  - Policy code stays pure: the filesystem and the JSON Schema compiler (Ajv, draft 2020-12 or draft-07 by `$schema`) come in through `PolicyEnv` (`policy/env.ts`).
- **Rate limits** (`policy/ratelimit.ts`) use token buckets.
  - They're stateful, so they run after the pure engine, and only calls the engine would let through spend tokens.
  - `per_minute: N` is a bucket of N that refills continuously: a burst of up to N, then N per minute steady. `per_hour` is a second bucket, and a call needs a token from each.
  - Scopes:
    - The tool entry's `rate_limit` is per tool name (`"*"` gives every tool its own budget).
    - The server's `rate_limit` is shared by all tool calls in the session. With stdio, one session is one proxy process.
  - A call over a limit is denied, with the rule and a retry hint.
  - A `require_approval` call spends its token before asking, so the limit also caps approval prompts.
  - Known over-count: in a legacy batch that's refused whole, the allowed calls have already spent their tokens.
- **Tool pinning** (`pinning/`) uses trust on first use.
  - **The digest** is the sha256 of the tool's canonical JSON: keys sorted, no whitespace, `_meta` left out. Anything the model reads changes it: name, title, description, input and output schema, annotations.
  - **First sight.** The first time a server's tool is seen in a `tools/list` result it's pinned, and it stays pinned across sessions. A new tool appearing later is pinned on first sight too.
  - **`alert`** logs a warning and records the reason on the audit event. The definition passes through, and the old pin is kept, so the alert repeats until someone acts.
  - **`block`** replaces the changed tool in the result with a stub that has the same name, a `[mcp-firewall] ... withheld` description and `{"type":"object"}` as its schema. The model never sees the new text.
    - Calls to that tool are denied for the rest of the session (rule `pinning`).
    - The rewritten line is a valid result with the same id; in a batch, only the affected element changes. The event is `redacted`, and its raw payload is what the server sent.
  - **Re-approving.** After a human reviews the change, `mcp-firewall pins reset <server> [tool]` forgets the pin, and the next listing pins the new definition.
- **Legacy batches.** A batch containing any call that isn't allowed is refused whole, because forwarding original bytes means it can't be split. Every request in it gets an answer.

Possible actions on inbound content: `allow`, `annotate` (prefix content with a warning block the model sees), `redact` (replace flagged spans), `block` (return `isError: true` with a reason). Which action applies depends on score thresholds set in the policy.

## Detector API
`POST /v1/scan`
```json
{
  "request_id": "uuid",
  "source": {"server": "fetch", "tool": "fetch_url", "kind": "tool_result|tool_description|resource|prompt"},
  "content": [{"type": "text", "text": "..."}],
  "context": {"user_task": "optional, the original user ask if known"},
  "max_tier": 3,
  "deadline_ms": 120
}
```
Response:
```json
{
  "request_id": "uuid",
  "score": 0.0,
  "label": "benign|suspicious|injection",
  "tier_reached": 2,
  "spans": [{"start": 120, "end": 188, "rule": "imperative_override", "score": 0.91}],
  "categories": ["instruction_override", "exfiltration"],
  "latency_ms": 14
}
```
Contract rules: `score` is calibrated to [0,1], `spans` offsets refer to the concatenated normalized text plus a mapping back to the original, and the detector must respect `deadline_ms` by returning the best result so far with `tier_reached`.

As implemented in M3 (`packages/detector/detector/cascade.py`):
- **Offsets.** Span `start`/`end` are offsets into the **original** content texts joined with `"\n"`. Tier 0 keeps a per-character map from every normalized view back to that text, and text decoded from a blob maps to the whole blob.
- **Tiers.** Tier 0 normalizes (`normalize.py`) and tier 1 runs the heuristics (`heuristics/`). `tier_reached` is the last tier that **finished**. The deadline is checked before each tier and between rule families, and when it passes the response carries the best score so far. With `max_tier: 0` the score comes only from tier 0 signals (tag characters, invisible characters, homoglyphs).
- **Labels.** `benign` below 0.4, `suspicious` from 0.4, `injection` from 0.75. The proxy maps scores to actions with the policy thresholds; the label is informational.
- **Known limit.** Normalization itself isn't interruptible. Its cost is linear: about 1 s per MB of adversarial text, and well under 1 ms for typical results. The proxy should cap the content size it sends (M3 task 4).

## Storage
SQLite in WAL mode (`PRAGMA user_version` = schema version, currently 1). The path is `audit.db` from the policy, resolved relative to the policy file, because MCP clients start the proxy from arbitrary working directories. `--audit-db` overrides it. If the database can't be opened, the proxy refuses to start.

- `events`: one row per JSON-RPC message (a legacy batch gives several rows).
  - Columns: `id`, `ts` (ms), `session_id` (one UUID per proxy run), `direction` (`client_to_server` | `server_to_client`), `server`, `kind` (`request` | `notification` | `result` | `error` | `invalid`), `rpc_id` (JSON-encoded, so `1` and `"1"` stay distinct), `method`, `tool`, `payload`, `redactions`, `decision`, `reason` and `latency_ms`.
  - Responses and notifications inherit `method`, `tool` and `rpc_id` from the request they belong to, so a timeline can be joined without parsing payloads.
  - `latency_ms` is the request→response round trip, not the proxy's added latency.
- `detections`: event_id, score, label, categories, spans. Created now, filled in M3.
- `pins`: server, tool, sha256 of the canonical definition, first_seen, approved_by (`tofu` for trust on first use). Written by `pinning/store.ts`, in the file `pinning.store` names; by default that's the audit database.

Payloads are always redacted (`audit/redact.ts`) before they are stored, whatever `log_payloads` says. `none` stores no payload, `redacted` also truncates strings over 16 KiB, and `full` skips the truncation. Redaction runs before truncation, so a cut never leaves half a secret. Rows are queued and written in one transaction per event-loop tick, off the forwarding path.

The dashboard opens the database read-only.

## Key design decisions
- **Detector runs as a separate Python service.** The ML ecosystem is in Python, and keeping it out of process isolates crashes. We pay for that with a localhost HTTP hop, so the client uses keep-alive connections and in-process LRU caching keyed by content hash.
- **Heuristics come first.** Most real attacks are lazy ("ignore previous instructions"), and cheap rules plus normalization catch them. The ML tiers are there for paraphrased or obfuscated attacks.
- **Context-aware scoring (stretch).** Flag a tool result that tells the model to call tools unrelated to `user_task`. This catches attacks that look like benign prose.
