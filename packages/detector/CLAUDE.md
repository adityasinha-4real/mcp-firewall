# packages/detector

Python 3.11+, managed with uv. Uses FastAPI and pydantic v2, with pytest, ruff and mypy.

## Layout
```
detector/
  app.py              # FastAPI: POST /v1/scan, GET /healthz
  models.py           # pydantic request/response (mirror docs/ARCHITECTURE.md#detector-api)
  normalize.py        # tier 0: NFKC, zero-width strip, homoglyphs, decode base64/hex/rot13 blobs, html->text; keeps offset map
  heuristics/         # tier 1: one module per rule family, each returns spans + score
  embed.py            # tier 2: sentence-embedding centroids per attack class
  classifier.py       # tier 3: ONNX runtime inference
  cascade.py          # orchestrates tiers under deadline_ms
training/
  train_classifier.py # fine-tune on dev split ONLY
  export_onnx.py
tests/
```

## Rules
- Every heuristic rule has positive and negative unit tests, and the negative tests are drawn from hard negatives.
- Offsets in `spans` must map back to the *original* text. `normalize.py` maintains the mapping, and there's a property-based test (hypothesis) to check it.
- Load models once at startup. `/healthz` returns 503 until they are ready.
- Never train or tune thresholds on the `test` split. `training/` must assert this.
- **No quadratic regexes.** Content is attacker-controlled. Every unbounded `\S+`, `\W*` or `[^x]*` in front of an alternation, and every pair of overlapping bounded quantifiers (`\S{1,300}[^.]{0,80}`), has caused a ReDoS here (up to 92 s on 40 KB). Bound them, keep adjacent quantifiers disjoint, and keep `test_no_rule_or_view_is_quadratic_on_repetitive_input` green.
- Keep model artifacts out of git. They go in `models/` (gitignored), fetched by `scripts/fetch_models.py`.

## Commands
`uv run --group baselines python scripts/fetch_models.py` · `uv run --group training python -m training.train_classifier` (dev only) · `uv sync` · `uv run pytest` · `uv run ruff check . && uv run mypy detector` · `uv run uvicorn detector.app:app --port 8787 --reload`
