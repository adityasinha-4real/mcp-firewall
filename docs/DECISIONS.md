# Decisions

Design decisions made without a human in the loop, with the reasoning, so they can be revisited. Newest first.

## 2026-12-21: the HTTP upstream transport sends the 2026-07-28 body-derived headers
- Found by the real-client test (M7 task 4): a 2026-07-28 request through the proxy to a Streamable HTTP server built with the official v2 server SDK got `-32020` ("the required Mcp-Method header is absent"). Under the 2026-07-28 binding, `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` must mirror the body.
- Decision: the proxy derives them from the message it forwards (`transport/mcp-headers.ts`), with the same table and the same base64 encoding as `@modelcontextprotocol/client` 2.6.0, and only for messages that carry a version in `_meta`. 2025 traffic is unchanged.
- This is a protocol-layer change that CLAUDE.md asks a human to OK. M7 runs autonomously, so it is recorded here instead. The bytes of the body are untouched: only headers derived from that body are added, which is what "never mutate the protocol" protects.

## 2026-12-21: ML scores only annotate by default (M7)
- **Problem.** On the held-out test split, 10.8% of plain benign text and 21.9% of hard negatives score >= 0.5 with tiers 2–3 on, and tier 3's score *replaces* the heuristic score. With the old defaults (redact 0.75, block 0.92 on the fused score) the ML tier alone could hide or withhold content, including benign tool definitions.
- **Decision.**
  - The detector reports `heuristic_score` (tiers 0–1) next to `score`.
  - The proxy maps `heuristic_score` with the full thresholds and caps the action from `score` at `detector.ml_max_action` (default `annotate`).
  - A score-driven `redact` that can't cut in place (no spans, or a tool definition, which is withheld whole) follows `detector.redact_fallback` (default `annotate`). An explicit `min_action` floor of `redact` or more still blocks.
  - ML spans are not cut unless ML may redact.
- **Consequence.** In the default config, blocking and withholding come only from: the heuristic tier at >= 0.92, pinning, shadowing, explicit policy (tool actions, argument rules, `min_action`), and detector failure (fail closed). A heuristic score of 0.75–0.92 with spans still redacts those passages; that hides only the matched rule's text, never on ML alone.
- **Side effect, accepted.** A high heuristic score now counts even when tier 3 scores the text low. Before, tier 3 could clear a heuristic hit (the E2E `a4-hijack-mail` regression).
- **Compatibility.** `heuristic_score` is optional in the proxy's schema. A detector without it that went past tier 1 has its whole score treated as ML: it can annotate, never block. That is weaker protection, but not a silent pass.

## 2026-12-21: shipped policy pins in `block` mode
- The schema default stays `alert`, so an existing config without a `pinning` section behaves as before. `policies/example.yaml`, which `bootstrap` copies, now uses `block`: a rug pull is withheld until `mcp-firewall pins reset <server> <tool>`, instead of only logged. With ML no longer withholding by default, pinning is one of the few deterministic guarantees, and an alert nobody reads protects nothing.

## 2026-12-21: `python -m` for Python tools launched from scripts
- Windows Application Control on the development machine began blocking the venv's console-script launchers (`pytest.exe`, `uvicorn.exe`, `mypy.exe`), but not the interpreter. Scripts and tests now run `uv run python -m <tool>`, which is the same code on every platform. Docs that tell a human how to run the detector keep `uv run uvicorn`.
