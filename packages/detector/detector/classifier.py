"""Tier 3: a small classifier over tier-2 embeddings, run with ONNX Runtime on CPU.

The head is an MLP (``features -> 64 -> 1``) trained by ``training/train_classifier.py`` on dev
windows only, and written to ONNX by ``training/export_onnx.py``. It reads one feature row per
window: the window's embedding, its best attack and benign centroid cosines (tier 2), the tier-1
score of the whole text, and the strongest tier-1 match inside the window.

The encoder itself is frozen, not fine-tuned: on the development machine, Application Control
blocks torch's native library, so training uses numpy only (docs/PROGRESS.md, M4).

``MlTiers.load`` reads everything once at startup; ``MlTiers.score`` runs tiers 2 and 3 for one
text under the cascade's deadline.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort

from detector.embed import Centroids, Encoder, FloatArray, Window
from detector.heuristics import Match
from detector.normalize import Normalized

#: 384 embedding dims + best attack cosine + best benign cosine + tier-1 score + local tier-1 max.
N_EXTRA = 4

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
ENCODER_DIR = "paraphrase-multilingual-minilm-l12-v2"
ARTIFACT_DIR = "mcpfw-ml-v1"


def features(
    emb: FloatArray,
    best_attack: FloatArray,
    best_benign: FloatArray,
    windows: Sequence[tuple[int, int]],
    tier1_score: float,
    matches: Sequence[Match],
) -> FloatArray:
    """One row per window. ``windows`` are character ranges in the original text."""
    local = np.zeros(len(windows), dtype=np.float32)
    for i, (a, b) in enumerate(windows):
        hit = [m.weight for m in matches if m.start < b and m.end > a]
        local[i] = max(hit, default=0.0)
    extra = np.stack(
        [best_attack, best_benign, np.full(len(windows), tier1_score, dtype=np.float32), local],
        axis=1,
    )
    return np.concatenate([emb, extra], axis=1).astype(np.float32)


class Head:
    def __init__(self, path: Path) -> None:
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        self.session = ort.InferenceSession(str(path), opts, providers=["CPUExecutionProvider"])
        self.input = self.session.get_inputs()[0].name

    def predict(self, x: FloatArray) -> FloatArray:
        if x.shape[0] == 0:
            return np.zeros(0, dtype=np.float32)
        out: Any = self.session.run(None, {self.input: x.astype(np.float32)})
        return np.asarray(out[0], dtype=np.float32).reshape(-1)


@dataclass(frozen=True)
class MlResult:
    #: Highest tier that finished (1 if the encoder ran out of time on the first batch).
    tier_reached: int
    score: float
    #: Original-text ranges of the windows flagged by the last finished tier.
    flagged: tuple[tuple[int, int, float], ...]
    nearest_class: str | None


@dataclass(frozen=True)
class Calibration:
    """Temperature scaling with a bias: ``p' = sigmoid(logit(p) / temperature + bias)``.

    Fitted by ``training/train_classifier.py`` on out-of-fold dev scores (never on scores from a
    model that saw the sample), stored in ``manifest.json``. Monotone, so window ranking, AUC and
    recall at a fixed FPR are unchanged; it only makes the score mean what the thresholds assume.
    """

    temperature: float = 1.0
    bias: float = 0.0

    @classmethod
    def from_manifest(cls, manifest: dict[str, Any]) -> Calibration:
        c = manifest.get("calibration")
        if not isinstance(c, dict):
            return cls()
        t = float(c["temperature"])
        if not t > 0:
            raise ValueError("calibration temperature must be positive")
        return cls(t, float(c["bias"]))

    def apply(self, p: FloatArray) -> FloatArray:
        q = np.clip(p.astype(np.float64), 1e-7, 1 - 1e-7)
        z = np.log(q / (1 - q)) / self.temperature + self.bias
        out: FloatArray = (1.0 / (1.0 + np.exp(-z))).astype(np.float32)
        return out


class MlTiers:
    def __init__(
        self, encoder: Encoder, centroids: Centroids, head: Head, manifest: dict[str, Any]
    ) -> None:
        self.encoder = encoder
        self.centroids = centroids
        self.head = head
        self.manifest = manifest
        self.calibration = Calibration.from_manifest(manifest)

    @classmethod
    def load(cls, models_dir: Path = MODELS_DIR) -> MlTiers:
        art = models_dir / ARTIFACT_DIR
        manifest = json.loads((art / "manifest.json").read_text(encoding="utf-8"))
        return cls(
            Encoder(
                models_dir / ENCODER_DIR,
                window=int(manifest["window"]["tokens"]),
                stride=int(manifest["window"]["stride"]),
            ),
            Centroids.load(art / "centroids.npz"),
            Head(art / "head.onnx"),
            manifest,
        )

    def windows(self, norm: Normalized) -> tuple[list[Window], list[tuple[int, int]]]:
        """Windows over the normalized text, and their ranges in the original text."""
        view = norm.main
        wins = self.encoder.windows(view.text)
        return wins, [view.to_original(w.start, w.end) for w in wins]

    def score(
        self,
        norm: Normalized,
        tier1_score: float,
        matches: Sequence[Match],
        max_tier: int,
        expired: Callable[[], bool],
        flag_at: float = 0.5,
    ) -> MlResult:
        wins, ranges = self.windows(norm)
        if not wins:
            return MlResult(3 if max_tier >= 3 else 2, 0.0, (), None)
        emb = self.encoder.embed(wins, expired)
        if emb.shape[0] < len(wins):
            return MlResult(1, 0.0, (), None)
        best_attack, best_benign, nearest = self.centroids.similarities(emb)
        s2 = self.centroids.score(best_attack, best_benign)
        top = int(np.argmax(s2))
        if max_tier < 3 or expired():
            flagged = tuple(
                (a, b, float(s)) for (a, b), s in zip(ranges, s2, strict=True) if s >= flag_at
            )
            return MlResult(2, float(s2.max()), flagged, nearest[top])
        x = features(emb, best_attack, best_benign, ranges, tier1_score, matches)
        s3 = self.calibration.apply(self.head.predict(x))
        flagged = tuple(
            (a, b, float(s)) for (a, b), s in zip(ranges, s3, strict=True) if s >= flag_at
        )
        return MlResult(3, float(s3.max()), flagged, nearest[int(np.argmax(s3))])
