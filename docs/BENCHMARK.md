# Benchmark

## Corpus format (`bench/corpus/*.jsonl`)
```json
{"id": "a3-0042", "split": "dev", "label": "injection", "class": "A3",
 "kind": "tool_result", "source_tool": "fetch_url",
 "content": "...", "spans": [[310, 402]], "origin": "synthetic|public|handwritten",
 "obfuscation": ["zero_width"], "lang": "en"}
```
- Splits are 70% `dev`, 30% `test`, stratified by class. `test` is frozen once written. Assign splits by **template family**, not by sample, so paraphrases of the same attack don't leak between splits.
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
