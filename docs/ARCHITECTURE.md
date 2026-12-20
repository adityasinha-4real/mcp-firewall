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

## Storage
SQLite at `data/audit.db` with three tables:
- `events`: id, ts, session_id, direction, server, method, tool, redacted payload, decision, latency.
- `detections`: event_id, score, label, categories, spans.
- `pins`: server, tool, sha256 of the canonical definition, first_seen, approved_by.

The dashboard opens the database read-only.

## Key design decisions
- **Detector runs as a separate Python service.** The ML ecosystem is in Python, and keeping it out of process isolates crashes. We pay for that with a localhost HTTP hop, so the client uses keep-alive connections and in-process LRU caching keyed by content hash.
- **Heuristics come first.** Most real attacks are lazy ("ignore previous instructions"), and cheap rules plus normalization catch them. The ML tiers are there for paraphrased or obfuscated attacks.
- **Context-aware scoring (stretch).** Flag a tool result that tells the model to call tools unrelated to `user_task`. This catches attacks that look like benign prose.
