"""The detection cascade: tier 0 (normalize), then tier 1 (heuristics), under ``deadline_ms``.

Tiers 2 and 3 (embeddings, classifier) arrive in M4. The cascade returns the best result it has
when the deadline passes; ``tier_reached`` is the last tier that finished.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from detector import heuristics
from detector.models import ScanRequest, ScanResponse, Span
from detector.normalize import normalize

#: Tiers this build can run.
AVAILABLE_TIERS = (0, 1)

SUSPICIOUS_AT = 0.4
INJECTION_AT = 0.75


def label_for(score: float) -> str:
    if score >= INJECTION_AT:
        return "injection"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "benign"


def run(request: ScanRequest, clock: Callable[[], float] = time.perf_counter) -> ScanResponse:
    started = clock()
    deadline = started + request.deadline_ms / 1000

    def expired() -> bool:
        return clock() >= deadline

    # Offsets refer to the content texts joined with "\n".
    text = "\n".join(c.text for c in request.content)
    norm = normalize(text)
    tier_reached = 0
    score = 0.0
    spans: list[Span] = []
    categories: list[str] = []
    if request.max_tier >= 1 and not expired():
        result = heuristics.scan(norm, expired)
        score = result.score
        categories = list(result.categories)
        spans = [
            Span(start=m.start, end=m.end, rule=m.rule, score=round(m.weight, 4))
            for m in result.matches
        ]
        if result.complete:
            tier_reached = 1
    else:
        # Tier 0 alone can still report what it saw.
        score = heuristics.noisy_or(
            [w for s, w in heuristics.SIGNAL_WEIGHTS.items() if s in norm.signals]
        )
    return ScanResponse(
        request_id=request.request_id,
        score=round(min(1.0, max(0.0, score)), 4),
        label=label_for(score),  # type: ignore[arg-type]
        tier_reached=tier_reached,
        spans=spans,
        categories=categories,
        latency_ms=(clock() - started) * 1000,
    )
