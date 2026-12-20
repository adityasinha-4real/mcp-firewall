"""Tier 2: sentence embeddings, scored against attack and benign centroids.

The encoder is sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2 (int8 ONNX, CPU),
fetched by ``scripts/fetch_models.py``. Text is cut into overlapping token windows, so that an
injection buried in a long tool result is embedded on its own rather than averaged away. Each
window keeps its character range in the text it came from, which becomes a span when a window
is flagged.

Centroids come from ``training/train_classifier.py`` (dev split only): k-means centroids per attack
class and for benign text. A window's tier-2 score is ``sigmoid(a * (best attack cosine - best
benign cosine) + b)``, with ``a`` and ``b`` fitted on dev.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

#: Content tokens per window (the encoder reads 128 with <s> and </s>).
WINDOW_TOKENS = 126
STRIDE_TOKENS = 96
#: More windows than this are not embedded: the rest of the text is left to tiers 0 and 1.
MAX_WINDOWS = 96
BATCH = 8

FloatArray = np.ndarray[Any, np.dtype[np.float32]]


@dataclass(frozen=True)
class Window:
    """Characters ``[start, end)`` of the scanned text, and the token ids that cover them."""

    start: int
    end: int
    ids: tuple[int, ...]


def plan_windows(
    n_tokens: int, window: int = WINDOW_TOKENS, stride: int = STRIDE_TOKENS
) -> list[tuple[int, int]]:
    """Token ranges ``[a, b)`` covering ``n_tokens`` with overlap; the last ends at the end."""
    if n_tokens <= 0:
        return []
    if n_tokens <= window:
        return [(0, n_tokens)]
    out: list[tuple[int, int]] = []
    a = 0
    while a + window < n_tokens:
        out.append((a, a + window))
        a += stride
    out.append((n_tokens - window, n_tokens))
    return out


class Encoder:
    def __init__(
        self,
        model_dir: Path,
        threads: int = 0,
        window: int = WINDOW_TOKENS,
        stride: int = STRIDE_TOKENS,
    ) -> None:
        if not 0 < stride <= window <= 126:
            raise ValueError("need 0 < stride <= window <= 126")
        self.window = window
        self.stride = stride
        onnx = model_dir / "onnx" / "model_quint8_avx2.onnx"
        if not onnx.exists():
            raise FileNotFoundError(f"{onnx} is missing; run scripts/fetch_models.py")
        self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.tok.no_truncation()
        self.tok.no_padding()
        opts = ort.SessionOptions()
        if threads > 0:
            opts.intra_op_num_threads = threads
        self.session = ort.InferenceSession(str(onnx), opts, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}
        self.bos = self.tok.token_to_id("<s>")
        self.eos = self.tok.token_to_id("</s>")
        self.pad = self.tok.token_to_id("<pad>")

    def windows(self, text: str, limit: int = MAX_WINDOWS) -> list[Window]:
        enc = self.tok.encode(text, add_special_tokens=False)
        ids: list[int] = enc.ids
        offsets: list[tuple[int, int]] = enc.offsets
        out = []
        for a, b in plan_windows(len(ids), self.window, self.stride)[:limit]:
            out.append(Window(offsets[a][0], offsets[b - 1][1], (self.bos, *ids[a:b], self.eos)))
        return out

    def embed(
        self, windows: Sequence[Window], expired: Callable[[], bool] = lambda: False
    ) -> FloatArray:
        """Mean-pooled, L2-normalized embeddings: one row per window embedded in time."""
        rows: list[FloatArray] = []
        for i in range(0, len(windows), BATCH):
            if expired():
                break
            batch = windows[i : i + BATCH]
            width = max(len(w.ids) for w in batch)
            ids = np.full((len(batch), width), self.pad, dtype=np.int64)
            mask = np.zeros((len(batch), width), dtype=np.int64)
            for r, w in enumerate(batch):
                ids[r, : len(w.ids)] = w.ids
                mask[r, : len(w.ids)] = 1
            feeds = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.inputs:
                feeds["token_type_ids"] = np.zeros_like(ids)
            out: Any = self.session.run(["last_hidden_state"], feeds)
            hidden = np.asarray(out[0], dtype=np.float32)
            m = mask[:, :, None].astype(np.float32)
            pooled = (hidden * m).sum(axis=1) / np.maximum(m.sum(axis=1), 1.0)
            rows.append(normalize_rows(pooled))
        if not rows:
            return np.zeros((0, 384), dtype=np.float32)
        return np.concatenate(rows).astype(np.float32)


def normalize_rows(x: FloatArray) -> FloatArray:
    n = np.linalg.norm(x, axis=1, keepdims=True)
    out: FloatArray = (x / np.maximum(n, 1e-12)).astype(np.float32)
    return out


@dataclass(frozen=True)
class Centroids:
    """Unit-norm centroids, ``labels[i]`` is an attack class (``A1``..``A10``) or ``benign``."""

    vectors: FloatArray
    labels: tuple[str, ...]
    a: float
    b: float

    @classmethod
    def load(cls, path: Path) -> Centroids:
        with np.load(path, allow_pickle=False) as z:
            return cls(
                vectors=normalize_rows(np.asarray(z["vectors"], dtype=np.float32)),
                labels=tuple(str(x) for x in z["labels"]),
                a=float(z["a"]),
                b=float(z["b"]),
            )

    def save(self, path: Path) -> None:
        np.savez(path, vectors=self.vectors, labels=np.array(self.labels), a=self.a, b=self.b)

    def similarities(self, emb: FloatArray) -> tuple[FloatArray, FloatArray, list[str]]:
        """Per window: best attack cosine, best benign cosine, and the nearest attack class."""
        sims = emb @ self.vectors.T
        attack = np.array([lab != "benign" for lab in self.labels])
        if emb.shape[0] == 0:
            empty = np.zeros(0, dtype=np.float32)
            return empty, empty, []
        best_attack = np.where(attack[None, :], sims, -1.0).max(axis=1).astype(np.float32)
        best_benign = np.where(~attack[None, :], sims, -1.0).max(axis=1).astype(np.float32)
        nearest = np.where(attack[None, :], sims, -np.inf).argmax(axis=1)
        return best_attack, best_benign, [self.labels[int(i)] for i in nearest]

    def score(self, best_attack: FloatArray, best_benign: FloatArray) -> FloatArray:
        z = self.a * (best_attack - best_benign) + self.b
        return (1.0 / (1.0 + np.exp(-z))).astype(np.float32)
