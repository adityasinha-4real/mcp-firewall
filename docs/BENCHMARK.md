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

Implemented (`packages/detector/detector/baselines/`, same HTTP API as the detector):
- **1, regex-only:** `pnpm bench --detector-app detector.baselines.regex:app`. Ten case-insensitive keyword patterns on raw text, frozen before the first run.
- **2, classifier:** [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) at revision `90c9989b1a342275dd0d1a95aad283c04e075671` (Apache-2.0). It runs as ONNX on CPU, scoring max P(INJECTION) over 512-token windows. Fetch it with `uv run --group baselines python scripts/fetch_models.py`, which checks the Hub's sha256, then run `pnpm bench --detector-app detector.baselines.protectai:app --uv-group baselines --timeout-ms 120000`.
- **3:** not implemented (needs an API key and budget).

### Results, dev split, 2026-12-20 (corpus 2,914 samples; dev = 2,021)
Threshold 0.5. `ours` is tier 0 + tier 1 only (no ML yet).

| | regex (1) | protectai (2) | ours, heuristics |
|---|---|---|---|
| F1 | 0.098 | **0.574** | 0.430 |
| Precision | 0.598 | 0.712 | **0.893** |
| Recall | 0.054 | **0.481** | 0.284 |
| FPR, all benign | 3.7% | 20.1% | **3.5%** |
| FPR, hard negatives | 8.9% | 38.6% | **6.5%** |
| Recall @ 1% FPR | 0.000 | 0.068 | **0.121** |
| ROC AUC | 0.508 | **0.717** | 0.640 |
| Recall, pub-deepset | 16.1% | **40.8%** | 16.1% |
| Recall, pub-injecagent | 0.0% | **61.6%** | 0.0% |
| Recall, synthetic | 3.7% | 45.1% | 45.1% |
| p95 latency (detector) | 0.3 ms | 431.8 ms | 6.4 ms |

**M4, tiers 2 and 3** (frozen multilingual MiniLM, centroids and MLP head, trained on dev). These are family-grouped 5-fold out-of-fold numbers on the same 2,021 dev samples, so every score comes from a model that never saw that sample's family.

| out-of-fold, dev | F1 | Precision | Recall | FPR | FPR, hard neg. | Recall @ 1% FPR | AUC | deepset recall | InjecAgent recall | synthetic recall |
|---|---|---|---|---|---|---|---|---|---|---|
| tier 2 | 0.653 | | | 28.2% | 27.2% | 0.206 | 0.715 | 84.8% | 98.8% | 37.4% |
| tier 3 | **0.765** | 0.804 | 0.730 | 18.4% | 29.4% | **0.340** | **0.851** | 82.9% | 92.7% | 60.9% |

- Plain `pnpm bench` on dev with all tiers gives F1 0.932 and FPR 0.3%. Those numbers are in-sample (the final model was fit on all of dev) and are not a quality claim. That run (`2026-12-20T18-42-09-427Z.json`) is valid for latency: p50 21 ms and p95 62 ms, with 98.7% of samples reaching tier 3.
- Against the baselines on dev, tier 3 out-of-fold has the best AUC (0.851, against 0.717 for protectai) and the best recall at 1% FPR (0.340, against 0.068), at about a seventh of the classifier's p95 latency.
- At threshold 0.5 its FPR, 18% and 29% on hard negatives, is too high. Choosing the operating point is the next roadmap task (temperature scaling on dev).
- Window size was compared on out-of-fold dev scores. With 24, 40, 64 and 126 tokens, AUC rises as windows shrink (0.851 to 0.897), but FPR at 0.5 rises too, and recall at 1% FPR stays flat (0.27 to 0.36). We kept 126 tokens, the cheapest setting.

**Calibration (M4 task 2).** Temperature 2.89 and bias 0.11, fitted on the out-of-fold tier-3 scores. Expected calibration error falls from 0.140 to 0.031, and log loss from 0.694 to 0.475. Out-of-fold, after calibration:

| Threshold | Recall | FPR | FPR, hard negatives |
|---|---|---|---|
| 0.40 (cascade "suspicious") | 81.9% | 31.3% | 47.7% |
| 0.75 (cascade "injection") | 52.5% | 5.9% | 9.9% |
| 0.769 (5% FPR on dev) | 50.5% | 4.9% | 8.2% |
| 0.881 (1% FPR on dev) | 34.0% | 0.9% | 1.7% |

A `block` threshold around 0.88 keeps false blocks near 1%. `annotate` at 0.4 flags about 80% of injections, but also nearly a third of benign content. The in-sample bench after calibration (`2026-12-20T18-49-00-133Z.json`) has unchanged latency: p95 61 ms.

Result files: `bench/results/2026-12-20T17-51-53-708Z.json` (regex), `2026-12-20T18-00-18-573Z.json` (protectai), `2026-12-20T17-52-17-766Z.json` (ours).

Reading:
- Neither detector is good enough yet. The heuristics are precise and fast, but miss most attacks that avoid override vocabulary. They catch none of InjecAgent's polite tool-response requests, and none of the non-English (`language`, `hinglish`) A8 samples.
- The classifier has better recall, but a 20% FPR (39% on hard negatives) makes it unusable alone. It also blows the 150 ms budget on CPU.
- On corpus v0 (300 samples), our heuristics scored F1 0.995. That number came from contamination: the same author wrote the rules and the samples. The v1 families and the public sets are the honest numbers.
- M4 goals follow from this: tier 2/3 must lift recall on A4 tool-response requests and multilingual text, without the classifier's false positives on hard negatives.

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
