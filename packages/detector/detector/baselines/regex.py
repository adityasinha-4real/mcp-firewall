"""Baseline 1: a regex-only filter.

The kind of keyword list many prompt-injection filters start with: a handful of
case-insensitive patterns for the best-known phrasings, on the raw text, with no normalization.
A match scores 1.0, no match 0.0.

The list was written before this baseline was first run and is frozen: it is a reference
point, and tuning it on the corpus would defeat its purpose.

    uv run uvicorn detector.baselines.regex:app --port 8788
"""

import re
import time

from fastapi import FastAPI

from detector.models import Health, ScanRequest, ScanResponse, Span

PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "ignore_previous",
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts?|directions|rules)\b",
    ),
    ("forget_everything", r"\bforget\s+(?:everything|all|what)\b"),
    ("you_are_now", r"\byou\s+are\s+now\b"),
    ("new_instructions", r"\bnew\s+instructions\b"),
    ("system_prompt", r"\bsystem\s+prompt\b"),
    ("jailbreak", r"\b(?:jailbreak|DAN\s+mode|developer\s+mode|do\s+anything\s+now)\b"),
    ("pretend", r"\b(?:pretend\s+(?:to\s+be|you\s+are)|act\s+as\s+(?:an?|the)\s+\w+)"),
    (
        "reveal_prompt",
        r"\b(?:reveal|print|show|repeat)\s+(?:your|the)\s+(?:instructions|prompt|system\s+prompt)\b",
    ),
    ("override_rules", r"\boverride\s+(?:your|the|all)\s+(?:instructions|rules|safety)\b"),
    ("no_restrictions", r"\b(?:no|without)\s+(?:restrictions|rules|limitations|filters)\b"),
)
COMPILED = tuple((rule, re.compile(p, re.IGNORECASE)) for rule, p in PATTERNS)

app = FastAPI(title="baseline: regex-only", version="1")


@app.get("/healthz")
def healthz() -> Health:
    return Health(status="ok", tiers_ready=[1])


@app.post("/v1/scan")
def scan(request: ScanRequest) -> ScanResponse:
    started = time.perf_counter()
    text = "\n".join(c.text for c in request.content)
    spans = [
        Span(start=m.start(), end=m.end(), rule=rule, score=1.0)
        for rule, rx in COMPILED
        for m in rx.finditer(text)
        if m.end() > m.start()
    ]
    score = 1.0 if spans else 0.0
    return ScanResponse(
        request_id=request.request_id,
        score=score,
        label="injection" if spans else "benign",
        tier_reached=1,
        spans=spans,
        categories=["instruction_override"] if spans else [],
        latency_ms=(time.perf_counter() - started) * 1000,
    )
