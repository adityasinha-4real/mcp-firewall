Run the benchmark on the dev split and compare it with the previous result. $ARGUMENTS

1. Make sure the detector is running (`/healthz`). Start it if needed.
2. Run `pnpm bench` (add `--split test` only if I explicitly say "final").
3. Diff the new run against the most recent file in `bench/results/` using `pnpm bench --compare`.
4. Report a table with overall P/R/F1, FPR on hard negatives, recall@1%FPR, per-class recall, and p95 latency per tier, plus deltas.
5. List the 10 worst false negatives and the 10 worst false positives (id, class, score, and a 1-line reason it was likely missed). Do not paste full sample text.
6. Suggest at most 3 concrete detector changes, ranked by expected impact. Don't implement them.
