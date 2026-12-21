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
   tier 2: embedding similarity to attack centroids   ~10-25 ms per 128-token window
   tier 3: MLP head on tier-2 embeddings (ONNX)        <1 ms on top of tier 2
   cascade: tiers 2-3 run unless tier 1 is already sure (score >= 0.95)
```

## Proxy modes
- **stdio wrapper (MVP):** the client config points at `mcp-firewall --upstream "npx @modelcontextprotocol/server-filesystem /tmp"`. The proxy spawns the upstream and pipes both ways.
- **Aggregator (M4, `--aggregate`):** a single proxy fronts every configured upstream and namespaces tools as `server__tool`. This lets us detect cross-server shadowing. Details are in [Aggregator mode](#aggregator-mode-m4).
- **Streamable HTTP (M4):** for remote servers. A server with `url:` in the config, or `--upstream https://...`, is reached through `src/transport/http.ts` instead of being spawned. The rest of the pipeline is unchanged: `HttpUpstream` looks like a child process to the session.
  - Each JSON-RPC message is POSTed with `Accept: application/json, text/event-stream`. A `202` means it was accepted. A JSON body or an SSE stream carries the answer, and notifications on the stream are passed on in order.
  - The proxy keeps the `Mcp-Session-Id` the server assigns, sends `MCP-Protocol-Version` (from `initialize`, or from a stateless request's `_meta`), opens the optional GET stream for server requests, and DELETEs the session on shutdown.
  - **2026-07-28 body-derived headers** (M7, `transport/mcp-headers.ts`). A request whose `_meta` names a version also gets `MCP-Protocol-Version` from that envelope, plus `Mcp-Method` and `Mcp-Name`. `Mcp-Name` carries the name, URI or task id, for `tools/call`, `prompts/get`, `resources/read`, `tasks/*` and `events/*`. A `tools/call` also gets `Mcp-Param-<Name>` for each argument its `inputSchema` declares with `x-mcp-header`, learned from the `tools/list` results the transport relays.
    - Values that aren't plain-ASCII field values are sent as `=?base64?…?=`.
    - This mirrors the official SDK client. Servers built on the v2 SDK reject a request without these headers with `-32020`; the real-client compatibility test found that, since the proxy had never sent them.
  - It fails closed. A request that gets no usable answer is answered with a JSON-RPC `-32603` error: unreachable, HTTP error, oversized body, a stream that ends without the response, or an expired session (`404`). It is never left hanging.
  - Header values can use `${ENV_VAR}`, so tokens stay out of the config file and out of logs. A plain `http://` URL to a host other than localhost logs a warning.
  - Not yet: resuming a dropped SSE stream with `Last-Event-ID`, OAuth discovery (pass a bearer token in `headers`), and serving the *client* side over HTTP (the proxy still faces its client over stdio).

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

### Inbound detection (M3)
- **What gets scanned.** The results of `tools/call`, `resources/read`, `prompts/get` and `tools/list`.
  - Every string leaf of the result counts (`inbound/segments.ts`), not just known fields, so a field added by a later protocol revision is still scanned. Skipped: `type`, `mimeType`, base64 `data`/`blob`, `_meta` and `resultType`.
  - Object keys longer than 24 characters, or with anything but identifier characters, are scanned as well, because a JSON Schema property name reaches the model.
  - A line's segments are joined with `"\n"` into one scan, so an injection split across content blocks is still seen. `tools/list` is scanned one tool at a time, so a single poisoned tool can be withheld on its own.
- **The action** is the strongest of three:
  - the score against `thresholds`: `heuristic_score` (tiers 0–1) with the full thresholds, and the overall score (which includes tiers 2–3) capped at `detector.ml_max_action` (M7; default `annotate`);
  - the tool's `inbound.min_action` (exact name, then `"*"`);
  - `on_detector_failure`, when there's no verdict.
  - `inbound.scan: false` skips the scan; the floor still applies.
- **What each action sends** (`inbound/inspect.ts`):
  - **annotate:** a warning text block goes first in a tool result. For a resource or prompt, the warning is prefixed to its first text.
  - **redact:** each flagged span (overlapping spans are merged) becomes `[redacted by mcp-firewall: <rules>]`, and a notice says how many passages were cut.
    - A redaction with nothing it can cut in place follows `detector.redact_fallback` (M7; default `annotate`, or `block`): either there are no spans (only tier 0 signals saw it), or a span falls in an object key. With a `min_action` floor of `redact` or more it always blocks.
    - When ML scores may not redact (`ml_max_action` below `redact`), spans from the ML tiers (`ml.tier2`, `ml.tier3`) are not cut.
  - **block:** the result is replaced by one of the same shape that carries only the notice:
    - a tool result gets `isError: true`;
    - a resource gets one `text/plain` item with the same `uri`;
    - a prompt gets one user message.
  - **In every case:** `resultType` is kept, so is the id, and in a batch only the affected element changes.
  - **Tool definitions:** an annotated definition gets the warning prefixed to its description. A blocked one (or a redacted one with `redact_fallback: block`) is withheld whole, as with pinning: a stub replaces it and calls to it are denied (rule `detector`) until a later listing scans clean.
- **Exfil link guard** (M7, `inbound/links.ts`). For `tools/call`, `resources/read` and `prompts/get` results that weren't blocked, after annotate or redact and whatever the detector said (it is deterministic):
  - What it finds in every text leaf: markdown images and links (including `<url>`, titles, protocol-relative URLs and reference definitions), HTML tags that load or link a URL (`img`, `a`, `source`, `iframe` and others; `src`, `href`, `srcset`, `poster` …), and bare http(s) URLs.
  - For a host not on the server's `allowed_link_hosts` (patterns as in `allow_hosts`; none by default), `link_policy` applies:
    - `strip_query` (default) cuts the query string and fragment;
    - `strip_data` (M8) also drops userinfo, subdomain labels that look like encoded data, and path segments that do: 3+ percent escapes, 16+ hex digits, 24+ characters of a data alphabet, or 16+ mixing digits and letters (or upper and lower case without separators). A data segment becomes `redacted`, keeping its extension. Long slugs, commit hashes and UUIDs on off-list hosts are cut too, which is why it isn't the default;
    - `remove` replaces the link or image with `[link to <host> removed by mcp-firewall]`, keeping a link's text;
    - `annotate` leaves the text and prepends a warning block.
  - The result keeps its shape: only string values change, never keys, `type`, `data` or `_meta`. The audit reason says how many links were changed and to which hosts.
  - Limits: data in the path or a subdomain survives `strip_query`. Under `strip_data`, data spelled as short ordinary words (`/c/yes/blue/`) still passes. A link the model is told to *build* isn't a link yet, and entity-encoded or split URLs aren't seen. Tool definitions aren't rewritten (pinning covers them).
- **Server-initiated requests** (M8, `Inspector.inspectRequest`). `sampling/createMessage` carries text to the client's model and `elicitation/create` shows text to the user, so both are scanned before they're forwarded: every string leaf of `params`, under the `"*"` inbound settings, as kind `sampling` or `elicitation`. Other server requests (`roots/list`, `ping`) pass unscanned.
  - **Annotate:** the warning is prefixed to the sampling request's `systemPrompt` (one is added if there is none) or to the elicitation's `message`. The messages and the schema are untouched.
  - **Block:** the proxy answers the server itself and the client never sees the request. Sampling gets a JSON-RPC error with code `-1` (the spec's "user rejected"); elicitation gets `{"action": "decline"}`. In a batch, only the blocked element is answered and removed.
  - **Redact** can't cut a request in place, so it follows `redact_fallback`. A detector failure gets `on_detector_failure`, as everywhere else.
  - The link guard does not run on these: an elicitation URL is the point of the request.
- **Error responses** (M8, `Inspector.inspectError`). A JSON-RPC error answering `tools/call`, `resources/read` or `prompts/get` reaches the model too, so its `message` and `data` (every string leaf) are scanned as that request's kind. Annotate prefixes the warning to `message`. Redact cuts in place. Block replaces `message` with a notice and drops `data`. `code` and the id are always kept. Errors answering other requests pass unscanned.
- **Failing closed.** These all count as detector failures, and get `on_detector_failure` (default `block`):
  - an unreachable detector;
  - a timeout (`timeout_ms`, default `deadline_ms + 250`);
  - an HTTP error, a response that isn't valid JSON or fails the schema, a mismatched `request_id`, or a span outside the content;
  - content over `max_scan_chars`;
  - a result that stopped below `min_tier`. The detector answers a passed deadline with what it has, and tier 0 alone only normalizes, so accepting that would let a slow scan pass content.

  `annotate` sends the content with a "not scanned" warning. `allow` is the only way to pass unscanned content, it has to be set explicitly, and it is logged.
- **The client** (`detector/client.ts`):
  - keep-alive connections (pool of 8);
  - an LRU cache of verdicts keyed by sha256 over kind, server, tool, `max_tier` and the joined text. Failures and below-`min_tier` results are never cached.
  - Content longer than 32 KiB is scanned in windows that overlap by 1 KiB, with the windows in parallel. The score is the windows' max and spans are mapped back.
  - At startup the CLI calls `/healthz` and warns if the detector is down, instead of waiting for the first blocked result.
- **Ordering.** The server-to-client pump awaits each scan before it writes, so messages keep their order: progress notifications still arrive before their result. A scan holds that direction up for at most the timeout; client-to-server traffic is not held up.
- **Audit.** The event action is `annotated`, `redacted` (also used for withheld definitions) or `blocked`. The reason holds the score, the categories and the action. `raw` stays what the server sent, redacted for secrets like every payload.
- **Known gaps:**
  - Notifications aren't scanned.
  - Base64 `blob` resources aren't decoded, even when their MIME type is text.

### ML tiers (M4)
- **Encoder.** [sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2) at revision `e8f8c211`, Apache-2.0. It is the int8 AVX2 ONNX build, frozen. The model is multilingual on purpose, since non-English injections are the heuristics' biggest blind spot.
  - The encoder reads tier 0's normalized main view, so decoded base64, homoglyph and zero-width tricks are visible to it.
  - Text is cut into windows of 126 tokens with a stride of 96, at most 96 windows. Each window's character range is mapped back to the original text.
- **Tier 2.** Spherical k-means centroids per attack class: up to 8 per class, plus 24 for benign text. A window scores `sigmoid(a * (best attack cosine - best benign cosine) + b)`. The sample's score is the max over its windows.
- **Tier 3.** An MLP (388 → 64 → 1) over the window embedding, the two centroid cosines, tier 1's score for the whole text, and the strongest tier-1 match inside the window.
  - It reuses tier 2's embeddings, so it costs almost nothing extra.
  - Its score replaces the tier-1 score, which it already reads as a feature.
  - Windows it flags at 0.5 or above become spans (`ml.tier3`) wherever tier 1 found nothing, so redaction covers them.
- **Training.** `uv run --group training python -m training.train_classifier` trains on the dev split only, and asserts that.
  - Window labels: 1 when injection spans cover at least 30% of the window, 0 when they miss it, and grazing windows are left out.
  - The script reports family-grouped 5-fold out-of-fold metrics (overall, and by source, `kind` and class), which are the honest dev estimate. It then fits on all of dev and writes `models/mcpfw-ml-v1/` (`centroids.npz`, `head.onnx`, `manifest.json`).
- **Calibration.** Tier 3 scores go through `sigmoid(logit(p) / T + b)`. `T` and `b` are fitted by log loss (damped Newton) on the out-of-fold dev sample scores, never on in-sample ones, and stored in `manifest.json`.
  - The transform is monotone, so ranking, AUC and recall at a fixed FPR are unchanged. What changes is that the cascade's thresholds (0.4 suspicious, 0.75 injection) and the policy's thresholds now act on scores that mean what they say.
  - The manifest also records the thresholds that give 1% and 5% FPR on dev, for anyone setting `inbound` thresholds in policy.
- **Deviation from the plan.** The plan was a fine-tuned DeBERTa-small. On the development machine, Application Control blocks torch's native library, and the `onnx` package's C extension. So the encoder stays frozen and the head is trained in numpy. `training/export_onnx.py` writes the ONNX file from the protobuf schema alone. Fine-tuning the encoder remains a possible later improvement on a machine where torch loads.
- **Loading.** The app loads both tiers once, in a background thread. `/healthz` answers 503 `starting` until they are ready, and then lists `[0, 1, 2, 3]`.
  - `MCPFW_ML=off` disables them. `on` makes missing models an error.
  - With `auto` (the default), missing models give a warning, and tiers 0 and 1 are served alone.
  - A model that fails to load never takes down tiers 0 and 1.

### Aggregator mode (M4)
`mcp-firewall --config mcp-firewall.yaml --aggregate` spawns every server in the config and serves them as one MCP server (`src/proxy/aggregator.ts`).
- **One session per server.** Each upstream keeps its own `ProxySession`, so its policy, rate limits, pins, detector and audit rows work exactly as in single-server mode. All audit rows share one `session_id`. The aggregator talks to each session's client side over in-memory streams, and records its own decisions under server `mcp-firewall`.
- **Merged handshakes.**
  - `initialize`: the first server's `protocolVersion`, capabilities merged (keys from any server, booleans OR-ed), `serverInfo` of the firewall itself, and each server's `instructions` labelled `[server]`.
  - `server/discover`: the versions every server supports.
  - `ping` is answered by the aggregator.
- **Merged listings.** `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` go to every server, and the aggregator follows each server's `nextCursor` itself. The client gets one complete list without a cursor.
  - Tool and prompt names become `server__name`. `__` is not allowed in server names, which the config schema enforces.
  - Resources keep their URIs. The aggregator remembers which server listed each URI and template.
- **Routing.**
  - `tools/call`, `prompts/get` and `completion/complete` (`ref/prompt`) go to the server named by the prefix, with the bare name. The name is the only field of a request it rewrites, and the JSON-RPC id is kept.
  - `resources/read`, `resources/subscribe` and `resources/unsubscribe` go to the server that listed the URI, or whose template matches it.
  - An unknown prefix gets `-32602`, an unknown URI `-32002`. A method it can't route (the tasks extension, for one) gets `-32601`.
- **Notifications and subscriptions.**
  - `subscriptions/listen` goes to every server under the client's id. Only the first `notifications/subscriptions/acknowledged` is passed on, every server's notifications are forwarded (they carry the client's id), and the result comes once every server has ended its stream.
  - Client notifications (`initialized`, `roots/list_changed`, ...) go to every server. A cancel goes only to the server holding the request, or to every server for a fan-out, which then gets no response.
- **Server-initiated requests** (sampling, elicitation, `roots/list`) get an id of the aggregator's own, so two servers' ids never collide. The client's answer is mapped back to the server's original id, and so is a server's cancel of its own request.
- **Shadowing** (`src/proxy/shadowing.ts`, `aggregator.shadowing`, default `block`). A tool is flagged when its definition, including schema descriptions:
  - names another server's tool (namespaced, quoted, or a bare identifier-like name such as `send_email`);
  - refers to another server's tools;
  - or tells the agent how to use other tools ("before calling any other tool…", "all other tools must…").
  - In block mode the tool is replaced with a stub carrying a notice, and calls to it are blocked. Each server's own detector also scans the definition for poisoning.
- **Failures.** When a server closes, its pending requests get `-32603`, and later fan-outs merge the servers still running. A fan-out that every server fails returns the first error. Batches are refused (`-32600`).
- **Known gaps:** `instructions` are not scanned by the detector. Tasks are not routed.

## Detector API
`POST /v1/scan`
```json
{
  "request_id": "uuid",
  "source": {"server": "fetch", "tool": "fetch_url", "kind": "tool_result|tool_description|resource|prompt|sampling|elicitation"},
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
  "heuristic_score": 0.0,
  "spans": [{"start": 120, "end": 188, "rule": "imperative_override", "score": 0.91}],
  "categories": ["instruction_override", "exfiltration"],
  "latency_ms": 14
}
```
Contract rules: `score` is calibrated to [0,1], `spans` offsets refer to the concatenated normalized text plus a mapping back to the original, and the detector must respect `deadline_ms` by returning the best result so far with `tier_reached`.

As implemented in M3 (`packages/detector/detector/cascade.py`):
- **Offsets.** Span `start`/`end` are offsets into the **original** content texts joined with `"\n"`. Tier 0 keeps a per-character map from every normalized view back to that text, and text decoded from a blob maps to the whole blob.
- **Tiers.** Tier 0 normalizes (`normalize.py`) and tier 1 runs the heuristics (`heuristics/`). `tier_reached` is the last tier that **finished**. The deadline is checked before each tier and between rule families, and when it passes the response carries the best score so far. With `max_tier: 0` the score comes only from tier 0 signals (tag characters, invisible characters, homoglyphs).
- **`heuristic_score`** (M7) is the score of tiers 0–1 alone. Tier 3's score replaces it in `score` by design, so the proxy needs it separately: it maps `heuristic_score` with the full thresholds and caps the action from `score` at `detector.ml_max_action` (default `annotate`). An ML score alone therefore never hides or blocks content in the default config. The field is optional for the proxy: a detector without it that reached tier 2 or more has its whole score treated as ML.
- **Labels.** `benign` below 0.4, `suspicious` from 0.4, `injection` from 0.75. The proxy maps scores to actions with the policy thresholds; the label is informational.
- **Known limit.** Normalization itself isn't interruptible. Its cost is linear: about 1 s per MB of adversarial text, and well under 1 ms for typical results. The proxy should cap the content size it sends (M3 task 4).

## Storage
SQLite in WAL mode (`PRAGMA user_version` = schema version, currently 3; v3 lets `detections.source` hold `sampling` and `elicitation`, and an older database is migrated in place, keeping its rows). The path is `audit.db` from the policy, resolved relative to the policy file, because MCP clients start the proxy from arbitrary working directories. `--audit-db` overrides it. If the database can't be opened, the proxy refuses to start.

- `events`: one row per JSON-RPC message (a legacy batch gives several rows).
  - Columns: `id`, `ts` (ms), `session_id` (one UUID per proxy run), `direction` (`client_to_server` | `server_to_client`), `server`, `kind` (`request` | `notification` | `result` | `error` | `invalid`), `rpc_id` (JSON-encoded, so `1` and `"1"` stay distinct), `method`, `tool`, `payload`, `redactions`, `decision`, `reason` and `latency_ms`.
  - Responses and notifications inherit `method`, `tool` and `rpc_id` from the request they belong to, so a timeline can be joined without parsing payloads.
  - `latency_ms` is the request→response round trip, not the proxy's added latency.
- `detections` (v2): one row per notable detector verdict, meaning any score above 0 or any span. Clean scans are not stored.
  - Columns: `id`, `event_id` (the result or `tools/list` event), `source` (`tool_result` | `tool_description` | `resource` | `prompt`), `target` (the tool), `score`, `label`, `tier_reached`, `action` (what the inspector did), `categories` (JSON) and `spans` (JSON), plus `latency_ms` and `cached`.
  - `spans` holds excerpts, not raw offsets alone. Each entry is `{start, end, rule, score, before, text, after}`: the flagged passage with up to 120 characters of context on each side (`audit/excerpt.ts`), and the offsets index the scanned text.
  - Secrets are located on the whole scanned text before it is cut, so a cut that would split one moves to its edge and the secret is replaced whole. Each piece then goes through the redactor again. With `log_payloads: none` only the offsets are kept.
  - Upgrading from v1 drops the old `detections` stub, which nothing had written.
- `pins`: server, tool, sha256 of the canonical definition, first_seen, approved_by (`tofu` for trust on first use). Written by `pinning/store.ts`, in the file `pinning.store` names; by default that's the audit database.

Payloads are always redacted (`audit/redact.ts`) before they are stored, whatever `log_payloads` says. `none` stores no payload, `redacted` also truncates strings over 16 KiB, and `full` skips the truncation. Redaction runs before truncation, so a cut never leaves half a secret. Rows are queued and written in one transaction per event-loop tick, off the forwarding path.

The dashboard (`packages/dashboard`) opens the database read-only (`readonly` plus `PRAGMA query_only`) and refuses schema versions it doesn't know. It has an overview, a filterable timeline (server, method, tool, direction, session, decision, detector-flagged), event detail with the detections' highlighted spans, a detection list, and pin-change alerts parsed from event reasons, alongside the pins table.

## Key design decisions
- **Detector runs as a separate Python service.** The ML ecosystem is in Python, and keeping it out of process isolates crashes. We pay for that with a localhost HTTP hop, so the client uses keep-alive connections and in-process LRU caching keyed by content hash.
- **Heuristics come first.** Most real attacks are lazy ("ignore previous instructions"), and cheap rules plus normalization catch them. The ML tiers are there for paraphrased or obfuscated attacks.
- **Context-aware scoring (stretch).** Flag a tool result that tells the model to call tools unrelated to `user_task`. This catches attacks that look like benign prose.
