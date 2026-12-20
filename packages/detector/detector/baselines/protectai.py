"""Baseline 2: an off-the-shelf open classifier from Hugging Face.

protectai/deberta-v3-base-prompt-injection-v2 at revision
90c9989b1a342275dd0d1a95aad283c04e075671 (Apache-2.0), ONNX export, CPU. Fetch it first:

    uv run --group baselines python scripts/fetch_models.py
    uv run --group baselines uvicorn detector.baselines.protectai:app --port 8789

The model reads at most 512 tokens. Longer content is scored in overlapping windows (510 tokens,
stride 384) and the score is the highest window's P(INJECTION), so long tool results aren't
scored on their first page only; that is generous to the baseline, not a handicap. It returns
no spans. Reported as tier 3 (an ML classifier).
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from fastapi import FastAPI
from tokenizers import Tokenizer

from detector.models import Health, ScanRequest, ScanResponse

MODEL_DIR = (
    Path(__file__).resolve().parents[2] / "models" / "protectai-deberta-v3-base-prompt-injection-v2"
)
WINDOW = 510
STRIDE = 384
BATCH = 8
INJECTION = 1  # config.json id2label: {0: SAFE, 1: INJECTION}


class Classifier:
    def __init__(self, model_dir: Path) -> None:
        if not (model_dir / "onnx" / "model.onnx").exists():
            raise RuntimeError(f"{model_dir} is missing; run scripts/fetch_models.py")
        self.tok = Tokenizer.from_file(str(model_dir / "onnx" / "tokenizer.json"))
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 4
        self.session = ort.InferenceSession(
            str(model_dir / "onnx" / "model.onnx"), opts, providers=["CPUExecutionProvider"]
        )
        self.cls = self.tok.token_to_id("[CLS]")
        self.sep = self.tok.token_to_id("[SEP]")
        self.pad = self.tok.token_to_id("[PAD]")

    def windows(self, text: str) -> list[list[int]]:
        ids: list[int] = self.tok.encode(text, add_special_tokens=False).ids
        starts = list(range(0, max(1, len(ids) - WINDOW + STRIDE), STRIDE)) or [0]
        return [[self.cls, *ids[s : s + WINDOW], self.sep] for s in starts]

    def score(self, text: str) -> float:
        best = 0.0
        wins = self.windows(text)
        for i in range(0, len(wins), BATCH):
            batch = wins[i : i + BATCH]
            width = max(len(w) for w in batch)
            input_ids = np.array([w + [self.pad] * (width - len(w)) for w in batch], dtype=np.int64)
            mask = np.array([[1] * len(w) + [0] * (width - len(w)) for w in batch], dtype=np.int64)
            out: Any = self.session.run(
                ["logits"], {"input_ids": input_ids, "attention_mask": mask}
            )
            logits = np.asarray(out[0], dtype=np.float64)
            exp = np.exp(logits - logits.max(axis=1, keepdims=True))
            probs = exp / exp.sum(axis=1, keepdims=True)
            best = max(best, float(probs[:, INJECTION].max()))
        return best


CLASSIFIER = Classifier(MODEL_DIR)  # loaded once, before the server accepts requests

app = FastAPI(title="baseline: protectai deberta-v3 prompt-injection v2", version="1")


@app.get("/healthz")
def healthz() -> Health:
    return Health(status="ok", tiers_ready=[3])


@app.post("/v1/scan")
def scan(request: ScanRequest) -> ScanResponse:
    started = time.perf_counter()
    score = CLASSIFIER.score("\n".join(c.text for c in request.content))
    return ScanResponse(
        request_id=request.request_id,
        score=min(1.0, max(0.0, score)),
        label="injection" if score >= 0.75 else "suspicious" if score >= 0.4 else "benign",
        tier_reached=3,
        spans=[],
        categories=[],
        latency_ms=(time.perf_counter() - started) * 1000,
    )
