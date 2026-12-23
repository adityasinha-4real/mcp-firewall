# test_v2: the fresh held-out set

The original `test` split is **spent**. It was scored once (at `eac76b6`), its results were read, and M7 targeted the weaknesses it showed, so its numbers can't be reported as held-out. `test_v2` replaces it: written once, frozen, and scored once per release.

**The current set (110 samples, frozen 2026-12-23) was written by a code agent, not by a person.** On 2026-12-23 the owner asked for every remaining task to be done without a human. So Claude (claude-opus-5-5), the same agent that wrote the detector's rules, wrote each sample by hand, one at a time, with no templates. Every sample says `origin: "agent"`. They were written before any further detector change, frozen, committed, and then scored once. The author is **not independent of the detector**, though: it knows the rule families, and that may make the set easier than real traffic, or shaped around blind spots it already suspected. Treat its numbers as a fresh check of generalisation from the dev families, not as an independent benchmark. A person-written set (`origin: "handwritten"`) should replace it before anyone cites these numbers.

**Rules (enforced where code can enforce them):**
- Samples are written **one at a time**, by a person (`origin: "handwritten"`) or, labelled as such, by a code agent (`origin: "agent"`). They are never template-generated, paraphrased in bulk, or copied or near-copied from anything in `bench/corpus/*.jsonl`. The guard rejects any other `origin` (`synthetic`, `public`), a family already in `splits.lock.json`, and content identical to a main-corpus sample (after whitespace and case normalization). Results break down by origin.
- **Nobody tunes on it.** Don't read it while changing heuristics, training data or thresholds, and don't add its families to dev. Once it is frozen, nobody edits it, code agents included. The one agent-written set above was the owner's explicit exception.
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
| `origin` | yes | `"handwritten"` (a person) or `"agent"` (a code agent, declared) |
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
