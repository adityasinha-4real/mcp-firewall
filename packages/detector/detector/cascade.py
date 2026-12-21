"""The detection cascade under ``deadline_ms``: tier 0 (normalize), tier 1 (heuristics), then
tiers 2 and 3 (embeddings and classifier, ``detector/classifier.py``) when they are loaded.

The cascade returns the best result it has when the deadline passes; ``tier_reached`` is the
last tier that finished. Tiers 2 and 3 share one encoder pass, so tier 3 costs almost nothing
once tier 2 has run. They are skipped when tier 1 is already sure (score >= ``SKIP_ML_AT``).

Scores: with tier 3, the score is the classifier's (it reads tier 1's score as a feature). With
tier 2 only, it is the higher of tier 1 and tier 2. Windows flagged by the last ML tier become
spans (rule ``ml.tier2`` or ``ml.tier3``) where tier 1 found nothing.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Protocol

from detector import heuristics
from detector.models import ScanRequest, ScanResponse, Span
from detector.normalize import Normalized, normalize

#: Tiers that need no model files.
BASE_TIERS = (0, 1)
#: Tiers 2 and 3, when their models are loaded.
ML_TIERS = (2, 3)

SUSPICIOUS_AT = 0.4
INJECTION_AT = 0.75
SKIP_ML_AT = 0.95


class MlResultLike(Protocol):
    @property
    def tier_reached(self) -> int: ...
    @property
    def score(self) -> float: ...
    @property
    def flagged(self) -> tuple[tuple[int, int, float], ...]: ...


class MlScorer(Protocol):
    def score(
        self,
        norm: Normalized,
        tier1_score: float,
        matches: Sequence[heuristics.Match],
        max_tier: int,
        expired: Callable[[], bool],
    ) -> MlResultLike: ...


_ml: MlScorer | None = None


def install_ml(ml: MlScorer | None) -> None:
    """Called by the app once tiers 2 and 3 are loaded (or with None to remove them)."""
    global _ml
    _ml = ml


def available_tiers() -> tuple[int, ...]:
    return BASE_TIERS + (ML_TIERS if _ml is not None else ())


def label_for(score: float) -> str:
    if score >= INJECTION_AT:
        return "injection"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "benign"


def run(
    request: ScanRequest,
    clock: Callable[[], float] = time.perf_counter,
    ml: MlScorer | None = None,
) -> ScanResponse:
    ml = ml if ml is not None else _ml
    started = clock()
    deadline = started + request.deadline_ms / 1000

    def expired() -> bool:
        return clock() >= deadline

    # Offsets refer to the content texts joined with "\n".
    text = "\n".join(c.text for c in request.content)
    norm = normalize(text)
    tier_reached = 0
    score = 0.0
    heuristic_score = 0.0
    spans: list[Span] = []
    categories: list[str] = []
    if request.max_tier >= 1 and not expired():
        result = heuristics.scan(norm, expired)
        score = result.score
        heuristic_score = score
        categories = list(result.categories)
        spans = [
            Span(start=m.start, end=m.end, rule=m.rule, score=round(m.weight, 4))
            for m in result.matches
        ]
        if result.complete:
            tier_reached = 1
        if (
            ml is not None
            and request.max_tier >= 2
            and result.complete
            and score < SKIP_ML_AT
            and not expired()
        ):
            r = ml.score(norm, score, result.matches, request.max_tier, expired)
            if r.tier_reached >= 2:
                tier_reached = r.tier_reached
                score = r.score if r.tier_reached == 3 else max(score, r.score)
                rule = f"ml.tier{r.tier_reached}"
                for a, b, w in r.flagged:
                    if b > a and not any(sp.start < b and sp.end > a for sp in spans):
                        spans.append(Span(start=a, end=b, rule=rule, score=round(min(1.0, w), 4)))
                if score >= SUSPICIOUS_AT and "ml_detected" not in categories:
                    categories.append("ml_detected")
    else:
        # Tier 0 alone can still report what it saw.
        score = heuristics.noisy_or(
            [w for s, w in heuristics.SIGNAL_WEIGHTS.items() if s in norm.signals]
        )
        heuristic_score = score
    return ScanResponse(
        request_id=request.request_id,
        score=round(min(1.0, max(0.0, score)), 4),
        label=label_for(score),  # type: ignore[arg-type]
        tier_reached=tier_reached,
        heuristic_score=round(min(1.0, max(0.0, heuristic_score)), 4),
        spans=spans,
        categories=categories,
        latency_ms=(clock() - started) * 1000,
    )
