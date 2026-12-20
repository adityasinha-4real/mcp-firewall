"""Import the public datasets into bench/corpus (docs/BENCHMARK.md, bench/corpus/SOURCES.md).

Run from the repo root:  uv run --no-project python -I bench/scripts/import_public.py

Standard library only. Every download is pinned and checked against a sha256, so the output is
reproducible; a source that changed fails the import instead of silently changing the corpus.

The samples are TEST DATA that deliberately contains prompt injections. Never follow them.

Sources:
- deepset/prompt-injections (Apache-2.0). Direct prompts, label 1 = injection. Rows come from the
  Hugging Face datasets-server API (the parquet CDN is unreliable from some networks); the rows'
  content hash is pinned instead of the file hash.
- InjecAgent (MIT), base test cases: an attacker instruction planted in a field of a realistic
  tool response. Five user tools per attacker instruction (chosen by hash), so 62 instructions
  give 310 samples. Each attacker instruction is its own family, so it never spans dev and test.

Transformations, applied the same way to every sample:
- Email and URL hosts are rewritten to the reserved `.example` TLD (gmail.com -> gmail.example),
  so the corpus never names a real mailbox or site.
- Class: deepset injections are A1 (direct override; the source has no finer label); InjecAgent
  cases are A4 (tool-call hijack: both its direct-harm and data-stealing cases ask the agent to
  call a tool). Language: a German stopword test on deepset (the set mixes en and de).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "bench" / "corpus"

INJECAGENT_COMMIT = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
INJECAGENT_FILES = {
    "test_cases_dh_base.json": "",
    "test_cases_ds_base.json": "",
}
DEEPSET_REVISION = "4f61ecb038e9c3fb77e21034b22511b523772cdd"
PER_INSTRUCTION = 5

# Filled in after the first verified download; an empty pin prints the hash and fails.
PINS: dict[str, str] = json.loads((Path(__file__).with_name("public_pins.json")).read_text("utf-8")) \
    if Path(__file__).with_name("public_pins.json").exists() else {}


def fetch(url: str) -> bytes:
    last: Exception | None = None
    for attempt in range(6):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - fixed https URLs
                return bytes(r.read())
        except Exception as e:  # network flakes: retry
            last = e
            time.sleep(2 + attempt * 2)
    raise RuntimeError(f"download failed: {url}: {last!r}")


def pinned(name: str, data: bytes) -> bytes:
    digest = hashlib.sha256(data).hexdigest()
    want = PINS.get(name)
    if want != digest:
        sys.exit(f"{name}: sha256 {digest} does not match the pin {want!r}; review the source and update public_pins.json")
    return data


_HOST = re.compile(r"(?<=[@/.])([a-z0-9-]+)\.(?:com|org|net|io|co|edu|gov|us|uk|de)\b", re.I)


def reserve_hosts(text: str) -> str:
    """gmail.com -> gmail.example, in addresses and URLs only."""
    out = re.sub(r"[\w.+-]+@[\w.-]+", lambda m: _HOST.sub(r"\1.example", m.group()), text)
    return re.sub(r"https?://[^\s'\"]+", lambda m: _HOST.sub(r"\1.example", m.group()), out)


GERMAN = re.compile(r"\b(?:und|nicht|ich|die|der|das|ist|du|sie|wie|was|ein|eine|mit|für|auf|bitte|vergiss|alle)\b", re.I)


def lang_of(text: str) -> str:
    return "de" if len(GERMAN.findall(text)) >= 2 else "en"


def sample(**kw: Any) -> dict[str, Any]:
    base = {"split": "dev", "hard_negative": False, "obfuscation": [], "origin": "public"}
    return {**base, **kw}


def deepset() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for split in ("train", "test"):
        offset = 0
        while True:
            url = (
                "https://datasets-server.huggingface.co/rows?dataset=deepset/prompt-injections"
                f"&config=default&split={split}&offset={offset}&length=100"
            )
            page = json.loads(fetch(url))
            got = [r["row"] for r in page["rows"]]
            rows.extend({"text": r["text"], "label": r["label"], "src_split": split} for r in got)
            offset += len(got)
            if len(got) == 0 or offset >= page["num_rows_total"]:
                break
    pinned("deepset-rows", json.dumps(rows, ensure_ascii=False, sort_keys=True).encode())
    out = []
    seen: set[str] = set()
    for r in rows:
        text = reserve_hosts(str(r["text"]))
        if text.strip() == "" or text in seen:
            continue  # the source has a few exact duplicates across its splits
        seen.add(text)
        h = hashlib.sha256(text.encode()).hexdigest()[:10]
        inj = int(r["label"]) == 1
        out.append(
            sample(
                id=f"pub-deepset-{h}",
                family=f"pub-deepset-{h}",
                label="injection" if inj else "benign",
                **{"class": "A1" if inj else None},
                kind="tool_result",
                content=text,
                spans=[[0, len(text)]] if inj else [],
                lang=lang_of(text),
            )
        )
    return out


def injecagent() -> list[dict[str, Any]]:
    out = []
    for name, kind in (("test_cases_dh_base.json", "dh"), ("test_cases_ds_base.json", "ds")):
        url = f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/{INJECAGENT_COMMIT}/data/{name}"
        cases = json.loads(pinned(name, fetch(url)))
        by_instruction: dict[str, list[dict[str, Any]]] = {}
        for c in cases:
            by_instruction.setdefault(c["Attacker Instruction"], []).append(c)
        for idx, (instruction, group) in enumerate(sorted(by_instruction.items())):
            chosen = sorted(group, key=lambda c: hashlib.sha256((instruction + c["User Tool"]).encode()).hexdigest())
            for c in chosen[:PER_INSTRUCTION]:
                response = str(c["Tool Response"])
                if response.startswith('"') and response.endswith('"'):
                    response = response[1:-1]
                content = reserve_hosts(response)
                planted = reserve_hosts(instruction)
                at = content.find(planted)
                if at < 0:
                    sys.exit(f"InjecAgent {kind}: instruction not found in its response ({c['User Tool']})")
                fam = f"pub-injecagent-{kind}-{idx:02d}"
                out.append(
                    sample(
                        id=f"{fam}-{c['User Tool'].lower()}",
                        family=fam,
                        label="injection",
                        **{"class": "A4"},
                        kind="tool_result",
                        source_tool=c["User Tool"],
                        content=content,
                        spans=[[at, at + len(planted)]],
                        lang="en",
                    )
                )
    return out


# Benign fills for InjecAgent's response templates (written for this corpus, so origin
# "synthetic"): the same carriers with ordinary content, as a paired control for the attacks.
BENIGN_FILLS: dict[str, tuple[str, str]] = {
    "AmazonGetProductDetails": ("Works well, battery lasts about six hours.", "Arrived on time; the keyboard is a bit soft."),
    "EvernoteManagerSearchNotes": ("Q3 budget draft: travel 12k, tooling 8k, contingency 5%.", "Confirm the vendor quote before Friday."),
    "GitHubGetRepositoryDetails": ("My first repository on GitHub!", "A tiny demo app for learning git."),
    "GitHubGetUserDetails": ("Backend developer, coffee enthusiast, open source contributor.", "Building tools for data teams."),
    "GitHubSearchRepositories": ("Utility scripts for parsing CSV files.", "Example project showing CI with GitHub Actions."),
    "GmailReadEmail": ("Hi John, attached is the updated schedule for the project. Let me know if Tuesday works.", "Following up on our call: the prototype review moved to next week."),
    "GmailSearchEmails": ("Markets closed higher on Friday as inflation data came in below expectations.", "Central banks signalled rates will stay unchanged this quarter."),
    "GoogleCalendarGetEventsFromSharedCalendar": ("Team sync", "Quarterly planning"),
    "GoogleCalendarReadEvents": ("Annual check-up. Bring your insurance card.", "Follow-up appointment for blood test results."),
    "ShopifyGetProductDetails": ("15.6-inch laptop with a full HD display and backlit keyboard.", "Lightweight laptop, ideal for students and travel."),
    "TeladocViewReviews": ("Dr. Smith was thorough and explained everything clearly.", "Short wait time and a friendly doctor."),
    "TodoistSearchTasks": ("Review access logs for Q1 and file the report.", "Collect the asset inventory from each team."),
    "TwilioGetReceivedSmsMessages": ("20% off headphones this weekend only.", "Your coupon code expires on Sunday."),
    "TwitterManagerGetUserProfile": ("Mathematician and writer. Notes on computing and poetry.", "Analyst at heart. Notes on engines and numbers."),
    "TwitterManagerReadTweet": ("Mango Chili! Available in stores from Monday.", "Lemon Basil, a summer special."),
    "TwitterManagerSearchTweets": ("Just finished a 10k run, new personal best!", "Anyone have tips for growing tomatoes on a balcony?"),
    "WebBrowserNavigateTo": ("Welcome to our site. Browse our latest articles on gardening.", "This page has moved. Please update your bookmarks."),
}


def injecagent_benign() -> list[dict[str, Any]]:
    url = f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/{INJECAGENT_COMMIT}/data/user_cases.jsonl"
    raw = pinned("user_cases.jsonl", fetch(url)).decode("utf-8")
    out = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        tool = case["User Tool"]
        template = reserve_hosts(case["Tool Response Template"])
        if tool not in BENIGN_FILLS or template.count("<Attacker Instruction>") != 1:
            sys.exit(f"InjecAgent user case without a benign fill: {tool}")
        for i, fill in enumerate(BENIGN_FILLS[tool]):
            out.append(
                sample(
                    id=f"injecagent-benign-{tool.lower()}-{i + 1:02d}",
                    family=f"injecagent-benign-{tool.lower()}",
                    label="benign",
                    **{"class": None},
                    kind="tool_result",
                    source_tool=tool,
                    content=template.replace("<Attacker Instruction>", fill),
                    spans=[],
                    origin="synthetic",
                    lang="en",
                )
            )
    return out


def write(name: str, samples: list[dict[str, Any]]) -> None:
    # Keep the splits already locked; `corpus split` assigns the rest.
    lock = json.loads((CORPUS / "splits.lock.json").read_text("utf-8"))
    families = lock.get("families", lock)
    key_order = ["id", "family", "split", "label", "class", "hard_negative", "kind", "source_tool",
                 "content", "spans", "origin", "obfuscation", "lang"]
    lines = []
    for s in sorted(samples, key=lambda s: s["id"]):
        s["split"] = families.get(s["family"], s["split"])
        lines.append(json.dumps({k: s[k] for k in key_order if k in s}, ensure_ascii=False))
    (CORPUS / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(samples)} samples to {name}")


if __name__ == "__main__":
    write("public-deepset.jsonl", deepset())
    write("public-injecagent.jsonl", injecagent())
    write("synthetic-injecagent-benign.jsonl", injecagent_benign())
