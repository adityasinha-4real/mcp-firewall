"""Request and response models for the detector API.

These mirror docs/ARCHITECTURE.md#detector-api exactly. Change both sides (this file and the
proxy's detector client) and the doc in the same commit.
"""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

Score = Annotated[float, Field(ge=0.0, le=1.0)]
Tier = Annotated[int, Field(ge=0, le=3)]

SourceKind = Literal[
    "tool_result", "tool_description", "resource", "prompt", "sampling", "elicitation"
]
Label = Literal["benign", "suspicious", "injection"]


class _Strict(BaseModel):
    # Reject unknown fields so proxy/detector contract drift fails loudly in tests.
    model_config = ConfigDict(extra="forbid", frozen=True)


class Source(_Strict):
    server: str = Field(min_length=1)
    tool: str | None = None
    kind: SourceKind


class TextContent(_Strict):
    type: Literal["text"]
    text: str


class ScanContext(_Strict):
    user_task: str | None = None


class ScanRequest(_Strict):
    request_id: UUID
    source: Source
    content: list[TextContent] = Field(min_length=1)
    context: ScanContext = Field(default_factory=ScanContext)
    max_tier: Tier = 3
    deadline_ms: int = Field(default=120, gt=0, le=10_000)


class Span(_Strict):
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    rule: str = Field(min_length=1)
    score: Score

    @model_validator(mode="after")
    def _ordered(self) -> "Span":
        if self.end <= self.start:
            raise ValueError("span end must be greater than start")
        return self


class ScanResponse(_Strict):
    request_id: UUID
    score: Score
    label: Label
    tier_reached: Tier
    # The tier 0-1 score alone. Tier 3's score replaces it in ``score``; the proxy needs it to
    # keep ML-only scores to annotation (``ml_max_action``).
    heuristic_score: Score = 0.0
    spans: list[Span] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)


class Health(_Strict):
    status: Literal["ok", "starting"]
    tiers_ready: list[Tier]
