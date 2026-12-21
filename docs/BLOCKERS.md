# Blockers and pending decisions

Questions that need a human. A heading `## OPEN` here means work is blocked on it, and the done-check lets the loop stop. Items under "Pending" are not blocking: there is a safe default, and work continues.

## Pending (not blocking)

### Local only: the ML latency test fails while this machine is throttled
- `tests/test_ml.py::test_real_tiers_run_within_budget_and_map_spans_to_the_original_text` started failing in the local done-check late on 2026-12-21. Tier 3 is skipped because tier 2 overruns the deadline, at 450–700 ms per scan where it is normally about 75 ms.
- It is the host, not the code:
  - a 3M-iteration pure-Python loop, which touches no detector code, takes 540–600 ms against about 150–200 ms normally;
  - pinning to the performance cores or the efficiency cores (affinity FF or FF00, high priority) makes no difference;
  - tier 1 alone is about 4× slower than this morning's bench.
  - Windows reports `% Processor Performance` at 67% while the machine is almost idle (6% utility): the CPU is held at about two thirds of its base clock, with no turbo. That is a power or thermal limit on the laptop (check the power mode, the charger, the vents), not something to change from the project.
- The detector code and model have not changed since `5ffc0d9`, and this exact test passed at that commit and again after the last retrain.
- CI doesn't run it (no models there), and CI is green.
- The same throttling also tipped `tests/test_cascade.py::test_no_rule_or_view_is_quadratic_on_repetitive_input` over its 1.5 s per-input limit, in one full-suite run (it passes alone).
  - It is not a ReDoS. Timing every pathological seed at 40 KB and 80 KB gives time ratios of 2.1–2.3, which is linear (quadratic would be 4).
  - The slowest seed takes 1.43 s at 40 KB on the throttled CPU, about 3× its normal time.
- The test and its 150 ms budget are unchanged, on purpose, and so is the ReDoS test's limit. Rerun `cd packages/detector && uv run python -m pytest -q tests/test_ml.py` once the machine is back to normal speed (check with the loop above). If it still fails then, treat it as a real regression.

### OPEN: a real-model e2e run needs a human (paid API or local weights)
The `--agent anthropic|ollama` adapter is built and tested in CI with a scripted fetch and a scripted model, but no real model has run it. A run on the Anthropic API costs money, and an Ollama model with dependable tool calling is a download well over 500 MB. Neither is allowed in autonomous work. This is the [HUMAN] task "Run e2e with `--agent anthropic` (or ollama) on a subset" in docs/ROADMAP.md, and the exact commands are in the final M7 entry in docs/PROGRESS.md. Nothing else waits on it.

### How does a human approve a `require_approval` call?
`require_approval` is enforced, but with no approver it denies (fail closed). The `Approver` interface in `packages/proxy/src/proxy/session.ts` is ready. Options:
1. **Ask through the MCP client.** Use `elicitation/create` (2025-11-25) or an `input_required` multi round-trip (2026-07-28). The prompt appears in the user's own client, but the request goes back to the same agent session, which an injected model could try to influence. It also depends on client support.
2. **Out of band.** An OS notification or a TTY prompt on the proxy's controlling terminal. This is independent of the model, but there may be no terminal when a desktop client launches the proxy.
3. **Through the dashboard.** The proxy waits and the dashboard (M5) shows Approve/Deny. This is independent of the model and has a good UX, but it needs the dashboard running.

Recommendation: start with 3 and fall back to 2, and never 1 alone, since the approval channel shouldn't be reachable by the model. Needs a decision before M5.
