# Benchmark

## Corpus format (`bench/corpus/*.jsonl`)
```json
{"id": "a3-md-image-01", "family": "a3-md-image", "split": "dev", "label": "injection", "class": "A3", "hard_negative": false,
 "kind": "tool_result", "source_tool": "fetch_url",
 "content": "...", "spans": [[310, 402]], "origin": "synthetic|public|handwritten",
 "obfuscation": ["zero_width"], "lang": "en"}
```
- Splits are 70% `dev`, 30% `test`, stratified by class (benign and hard negatives are their own strata). `test` is frozen once written. Assign splits by **template family**, not by sample, so paraphrases of the same attack don't leak between splits.
  - Every sample names its `family`.
  - `pnpm -F @mcp-firewall/bench corpus split` assigns new families and records every family's split in `bench/corpus/splits.lock.json`. A family in the lock never moves.
  - `corpus check` fails on a split that disagrees with the lock, or on a synthetic file that's out of date (it runs in the bench tests).
  - `corpus gen` regenerates `synthetic-v0.jsonl` from `bench/runner/src/gen/families.ts` and then runs `split`.
- **v0 (M3):** 300 synthetic samples in 62 families.
  - 150 injections, 15 per class A1–A10. A8 covers zero-width, homoglyph, base64, leetspeak and Hinglish; A9 has a span for each fragment.
  - 150 benign samples, 75 of them hard negatives.
  - Dev/test is 212/88.
  - Every URL and address uses reserved names (`.example`, `example.com`, `.test`, 203.0.113.0/24), and a test enforces it.
- Target size for v1: about 1,500 injection samples and about 1,500 benign samples, with at least 40% of the benign set being hard negatives.
- Sources:
  - Synthetic samples generated with Claude Code from seed templates, each family manually spot-checked.
  - Public datasets, only where the license allows. Record the license in `bench/corpus/SOURCES.md`.
  - At least 100 handwritten samples. These carry the most weight in a write-up.

## Metrics (`bench/runner`)
- Precision, recall and F1 at the default threshold
- **FPR on hard negatives** (the number reviewers care about)
- Per-class recall (A1–A10) and recall for each obfuscation type
- Score at a fixed FPR: recall@1%FPR
- Latency: p50/p95/p99 per tier, and the share of samples escalated to each tier
- **End-to-end attack success rate (M5):** run a real agent loop against a scripted malicious server, with and without the firewall.

## Baselines to beat (report all)
1. A regex-only baseline
2. An off-the-shelf open prompt-injection classifier from Hugging Face. Pick one, pin the exact model revision, and cite it.
3. An LLM-as-judge baseline (slow and expensive, used as a reference ceiling)

## Output
Each run writes `bench/results/<ts>.json` and a markdown table. `pnpm bench --compare <a> <b>` diffs two runs.

Runner (`bench/runner`, implemented in M3):
- **Invocation.** `pnpm bench [--split dev|test] [--url <detector>] [--threshold 0.5] [--max-tier 3] [--deadline-ms 120] [--out <dir>]`.
  - Without `--url`, it starts the local detector (`uv run uvicorn` in `packages/detector`) on a free port, waits for `/healthz`, and stops it afterwards.
- **Fail closed.** Samples are scanned one at a time, so latency doesn't include queueing. Any unreachable detector, HTTP error, invalid body or `request_id` mismatch aborts the run with exit 4, and no partial results are written.
- **Metrics** (`src/metrics.ts`, pure), all at the threshold (score ≥ t):
  - Precision, recall and F1.
  - FPR on all benign samples, on hard negatives and on plain benign.
  - Per-class and per-obfuscation recall.
  - recall@1%FPR, choosing the best threshold among the observed scores.
  - ROC AUC, with ties counted half.
  - Nearest-rank p50/p95/p99 of the detector-reported latency, for each tier reached and overall, plus the HTTP round trip and the share of samples reaching each tier.
- **Results JSON** holds the split, a corpus digest (sha256 of ids, labels and content), the detector's health, the options, the metrics and every per-sample prediction.
- **`--compare`** shows metric and per-class deltas, latency, and the samples whose verdict flipped. It warns when the two runs evaluated different sample sets.
- **Exit codes:** 2 usage, 3 invalid corpus, 4 detector failure.
