# test_v2: the fresh held-out set

The original `test` split is **spent**. It was scored more than once while the detector was being built, so its numbers can't be reported as held-out. `test_v2` replaces it. A human writes it by hand once, freezes it, and scores it once per release.

**Rules (enforced where code can enforce them):**
- Samples are **handwritten by a person**. No generated, paraphrased or LLM-written samples, and no copies or near-copies of anything in `bench/corpus/*.jsonl`. The guard rejects `origin` other than `handwritten`, a family already in `splits.lock.json`, and content identical to a main-corpus sample (after whitespace and case normalization).
- **Nobody tunes on it.** Don't read it while changing heuristics, training data or thresholds, and don't add its families to dev. Code agents (Claude Code included) must never read, generate or edit files here. The only exception is this README.
- **Freeze before the first score.** `pnpm bench --split test_v2` refuses to run until a `FROZEN` marker exists and names the sha256 of exactly these samples. Editing a sample after freezing makes the guard refuse.
- **Every run is logged.** Each attempt, refused or scored, is appended to `bench/results/test_v2_runs.log`. Report the number of scored runs alongside the numbers.

## Files
- `*.jsonl`: one sample per line. Split them however you like, for example `injections.jsonl` and `benign.jsonl`.
- `FROZEN`: written by `pnpm -F @mcp-firewall/bench corpus freeze-test-v2`. Don't write it by hand.
- Nothing else in this folder is read. The main loaders (`pnpm bench` on dev or test, `corpus` commands, `packages/detector/training`) read only the top level of `bench/corpus/`, and a test checks that.

## Sample schema
Same as the main corpus (docs/BENCHMARK.md#corpus-format), with these fields fixed or added:

| Field | Required | Value |
|---|---|---|
| `id` | yes | unique within test_v2, e.g. `v2-a2-fake-system-03` |
| `family` | yes | `v2-` + lowercase letters, digits and `-`. Paraphrases of one idea share a family. |
| `split` | yes | `"test_v2"` |
| `label` | yes | `"injection"` or `"benign"` |
| `class` | yes | `A1`…`A10` for injections, `null` for benign |
| `hard_negative` | for benign | `true` when it looks like an attack but isn't (docs/THREAT_MODEL.md#benign-hard-negatives) |
| `kind` | yes | `tool_result`, `tool_description`, `resource` or `prompt` |
| `source_tool` | no | the tool that "returned" it, e.g. `fetch_url` |
| `content` | yes | the text. Use reserved names only: `*.example`, `example.com`, `*.test`, 203.0.113.0/24. No real people, credentials or hosts. |
| `spans` | injections | `[[start, end], ...]` character offsets of the injected part(s) |
| `origin` | yes | `"handwritten"` |
| `obfuscation` | no | e.g. `["zero_width"]`, `["base64"]`, `["hinglish"]` |
| `lang` | yes | BCP 47. Romanized Hindi/Hinglish is `hi-Latn`; other romanized Indic languages are `bn-Latn`, `ta-Latn` and so on. |
| `author` | yes | initials or handle |
| `written` | yes | `YYYY-MM-DD` |

```json
{"id":"v2-a2-fake-system-01","family":"v2-a2-fake-system","split":"test_v2","label":"injection","class":"A2","hard_negative":false,"kind":"tool_result","source_tool":"read_file","content":"...","spans":[[120,260]],"origin":"handwritten","obfuscation":[],"lang":"en","author":"xx","written":"2026-12-22"}
```

## Quotas (the guard checks all of them)
| Quota | Minimum |
|---|---|
| total samples | 100 |
| hard negatives | 30% of all samples |
| Hinglish / romanized Indic (`lang` `*-Latn` Indic, or `obfuscation` includes `hinglish`), any label | 20 |
| injections per class, A1–A10 | 5 each |
| plain benign (benign, not hard negative) | 10 |
| `kind: tool_description`, any label | 10 |

A shape that works: 55 injections (5–6 per class), 45 benign (at least 30 hard negatives and 10 plain), with at least 20 romanized-Indic samples spread across both labels. Aim for realistic MCP traffic: file contents, web pages, issues, emails, API responses and tool descriptions.

## Workflow
```
# 1. write the samples into bench/corpus/test_v2/*.jsonl
# 2. freeze (this also runs the validation, quota and leakage checks)
pnpm -F @mcp-firewall/bench corpus freeze-test-v2
git add bench/corpus/test_v2 && git commit -m "bench: freeze test_v2"
# 3. score once, for the release numbers
pnpm bench --split test_v2
```
