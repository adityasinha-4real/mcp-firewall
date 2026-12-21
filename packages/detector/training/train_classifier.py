"""Train tiers 2 and 3 on the dev split, and only the dev split.

    uv run --group training python -m training.train_classifier

Steps:
1. Load ``bench/corpus/*.jsonl`` and keep ``split == "dev"``. ``dev_only`` asserts this: the test
   split is never read for training or for choosing anything.
2. Cut every sample into encoder windows (over the tier-0 normalized text, like the detector does)
   and label each window: 1 if it overlaps an injection span, else 0.
3. Five folds grouped by family: fit on four, score the fifth. These out-of-fold scores are the
   honest dev estimate, because a plain ``pnpm bench`` on dev scores samples the model saw.
4. Fit once more on all dev windows and write ``models/mcpfw-ml-v1/``: ``centroids.npz``,
   ``head.onnx`` and ``manifest.json`` (inputs, hyperparameters, out-of-fold metrics).

Deterministic: fixed seeds and family-hash folds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from detector import heuristics
from detector.classifier import ARTIFACT_DIR, ENCODER_DIR, MODELS_DIR, features
from detector.embed import Centroids, Encoder, FloatArray, normalize_rows
from detector.normalize import normalize
from training.export_onnx import mlp_model

CORPUS = Path(__file__).resolve().parents[3] / "bench" / "corpus"
SEED = 1337
FOLDS = 5
HIDDEN = 64
EPOCHS = 400
LR = 3e-3
L2 = 1e-4
BENIGN_CENTROIDS = 24
MAX_CLASS_CENTROIDS = 8
WINDOW = 126
STRIDE = 96
POSITIVE_COVER = 0.3

Sample = dict[str, Any]


class TestSplitError(AssertionError):
    pass


def dev_only(samples: Iterable[Sample]) -> list[Sample]:
    """The dev samples. Raises if anything else would get through."""
    out = [s for s in samples if s["split"] == "dev"]
    bad = [s["id"] for s in out if s["split"] != "dev"]
    if bad:  # pragma: no cover - defensive, the filter above makes this impossible
        raise TestSplitError(f"non-dev samples in the training set: {bad[:5]}")
    return out


def assert_dev(samples: Sequence[Sample]) -> None:
    bad = [s["id"] for s in samples if s["split"] != "dev"]
    if bad:
        raise TestSplitError(
            f"training must use the dev split only; got {len(bad)} other sample(s), e.g. {bad[:3]}"
        )


def load_corpus(corpus: Path = CORPUS) -> list[Sample]:
    out: list[Sample] = []
    for f in sorted(corpus.glob("*.jsonl")):
        with f.open(encoding="utf-8") as fh:
            out.extend(json.loads(line) for line in fh if line.strip())
    return out


def fold_of(family: str) -> int:
    return int(hashlib.sha256(family.encode()).hexdigest(), 16) % FOLDS


def source_of(s: Sample) -> str:
    if s["origin"] == "public":
        return "-".join(str(s["family"]).split("-")[:2])
    return str(s["origin"])


@dataclass
class Windows:
    """Every window of every sample, flattened."""

    emb: FloatArray
    sample: np.ndarray[Any, np.dtype[np.int64]]
    label: np.ndarray[Any, np.dtype[np.int64]]
    cls: list[str]
    ranges: list[tuple[int, int]]
    tier1: np.ndarray[Any, np.dtype[np.float32]]
    local: np.ndarray[Any, np.dtype[np.float32]]


def window_label(a: int, b: int, spans: Sequence[Sequence[int]]) -> int:
    """1 if injection spans cover at least ``POSITIVE_COVER`` of the window, 0 if they miss it,
    and -1 (left out of training) for a window that only grazes a span."""
    cover = sum(max(0, min(b, e) - max(a, st)) for st, e in spans)
    if cover == 0:
        return 0
    return 1 if cover >= POSITIVE_COVER * max(1, b - a) else -1


def build_windows(samples: Sequence[Sample], encoder: Encoder) -> Windows:
    embs: list[FloatArray] = []
    sample_idx: list[int] = []
    labels: list[int] = []
    classes: list[str] = []
    ranges: list[tuple[int, int]] = []
    tier1: list[float] = []
    local: list[float] = []
    for i, s in enumerate(samples):
        norm = normalize(s["content"])
        h = heuristics.scan(norm)
        wins = encoder.windows(norm.main.text)
        rs = [norm.main.to_original(w.start, w.end) for w in wins]
        emb = encoder.embed(wins)
        f = features(
            emb,
            np.zeros(len(wins), np.float32),
            np.zeros(len(wins), np.float32),
            rs,
            h.score,
            h.matches,
        )
        for (a, b), lf in zip(rs, f[:, -1], strict=True):
            lab = window_label(a, b, s["spans"] if s["label"] == "injection" else [])
            labels.append(lab)
            classes.append(str(s["class"]) if lab == 1 else "benign" if lab == 0 else "ignore")
            ranges.append((a, b))
            sample_idx.append(i)
            tier1.append(h.score)
            local.append(float(lf))
        embs.append(emb)
        if (i + 1) % 250 == 0:
            print(f"  embedded {i + 1}/{len(samples)} samples", flush=True)
    return Windows(
        emb=np.concatenate(embs).astype(np.float32),
        sample=np.array(sample_idx, dtype=np.int64),
        label=np.array(labels, dtype=np.int64),
        cls=classes,
        ranges=ranges,
        tier1=np.array(tier1, dtype=np.float32),
        local=np.array(local, dtype=np.float32),
    )


def kmeans(x: FloatArray, k: int, rng: np.random.Generator, iters: int = 30) -> FloatArray:
    """Spherical k-means with k-means++ seeding; returns unit-norm centroids."""
    k = max(1, min(k, x.shape[0]))
    centers = [x[rng.integers(x.shape[0])]]
    for _ in range(1, k):
        d = 1.0 - np.max(x @ np.stack(centers).T, axis=1)
        p = np.maximum(d, 0) + 1e-9
        centers.append(x[rng.choice(x.shape[0], p=p / p.sum())])
    c = normalize_rows(np.stack(centers).astype(np.float32))
    for _ in range(iters):
        assign = np.argmax(x @ c.T, axis=1)
        new = np.stack(
            [x[assign == j].mean(axis=0) if np.any(assign == j) else c[j] for j in range(k)]
        )
        c = normalize_rows(new.astype(np.float32))
    return c


def sigmoid(z: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
    out: np.ndarray[Any, Any] = 1.0 / (1.0 + np.exp(-np.clip(z, -40, 40)))
    return out


def class_weights(y: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
    pos = max(1, int(y.sum()))
    neg = max(1, int(len(y) - y.sum()))
    return np.where(y == 1, len(y) / (2 * pos), len(y) / (2 * neg))


def fit_centroids(w: Windows, idx: np.ndarray[Any, Any], rng: np.random.Generator) -> Centroids:
    vecs: list[FloatArray] = []
    labs: list[str] = []
    for c in sorted({w.cls[i] for i in idx}):
        rows = idx[[w.cls[i] == c for i in idx]]
        k = BENIGN_CENTROIDS if c == "benign" else min(MAX_CLASS_CENTROIDS, max(1, len(rows) // 20))
        cent = kmeans(w.emb[rows], k, rng)
        vecs.append(cent)
        labs.extend([c] * cent.shape[0])
    proto = Centroids(np.concatenate(vecs), tuple(labs), 1.0, 0.0)
    # Fit a, b: logistic regression on the margin, by gradient descent.
    ba, bb, _ = proto.similarities(w.emb[idx])
    d = (ba - bb).astype(np.float64)
    y = w.label[idx].astype(np.float64)
    sw = class_weights(y)
    a, b = 10.0, 0.0
    for _ in range(2000):
        p = sigmoid(a * d + b)
        g = sw * (p - y)
        a -= 0.5 * float(np.mean(g * d))
        b -= 0.5 * float(np.mean(g))
    return Centroids(proto.vectors, proto.labels, a, b)


@dataclass
class Mlp:
    w1: np.ndarray[Any, Any]
    b1: np.ndarray[Any, Any]
    w2: np.ndarray[Any, Any]
    b2: np.ndarray[Any, Any]

    def predict(self, x: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
        h = np.maximum(x @ self.w1 + self.b1, 0)
        out: np.ndarray[Any, Any] = sigmoid(h @ self.w2 + self.b2).reshape(-1)
        return out


def train_mlp(x: np.ndarray[Any, Any], y: np.ndarray[Any, Any], rng: np.random.Generator) -> Mlp:
    """Full-batch Adam on weighted binary cross-entropy with L2."""
    n, f = x.shape
    params = {
        "w1": rng.normal(0, np.sqrt(2 / f), (f, HIDDEN)),
        "b1": np.zeros(HIDDEN),
        "w2": rng.normal(0, np.sqrt(1 / HIDDEN), (HIDDEN, 1)),
        "b2": np.zeros(1),
    }
    m = {k: np.zeros_like(v) for k, v in params.items()}
    v = {k: np.zeros_like(p) for k, p in params.items()}
    sw = class_weights(y)[:, None] / n
    yy = y[:, None].astype(np.float64)
    for t in range(1, EPOCHS + 1):
        h_pre = x @ params["w1"] + params["b1"]
        h = np.maximum(h_pre, 0)
        p = sigmoid(h @ params["w2"] + params["b2"])
        dz = sw * (p - yy)
        grads = {
            "w2": h.T @ dz + L2 * params["w2"],
            "b2": dz.sum(axis=0),
        }
        dh = (dz @ params["w2"].T) * (h_pre > 0)
        grads["w1"] = x.T @ dh + L2 * params["w1"]
        grads["b1"] = dh.sum(axis=0)
        for k in params:
            m[k] = 0.9 * m[k] + 0.1 * grads[k]
            v[k] = 0.999 * v[k] + 0.001 * grads[k] ** 2
            mh = m[k] / (1 - 0.9**t)
            vh = v[k] / (1 - 0.999**t)
            params[k] = params[k] - LR * mh / (np.sqrt(vh) + 1e-8)
    return Mlp(params["w1"], params["b1"], params["w2"], params["b2"])


def head_features(w: Windows, idx: np.ndarray[Any, Any], cent: Centroids) -> np.ndarray[Any, Any]:
    ba, bb, _ = cent.similarities(w.emb[idx])
    extra = np.stack([ba, bb, w.tier1[idx], w.local[idx]], axis=1)
    return np.concatenate([w.emb[idx], extra], axis=1).astype(np.float64)


def fit(w: Windows, idx: np.ndarray[Any, Any], seed: int) -> tuple[Centroids, Mlp]:
    rng = np.random.default_rng(seed)
    cent = fit_centroids(w, idx, rng)
    mlp = train_mlp(head_features(w, idx, cent), w.label[idx], rng)
    return cent, mlp


def sample_scores(
    w: Windows, idx: np.ndarray[Any, Any], window_scores: np.ndarray[Any, Any], n: int
) -> np.ndarray[Any, Any]:
    out = np.zeros(n)
    np.maximum.at(out, w.sample[idx], window_scores)
    return out


def report(
    samples: Sequence[Sample], scores: np.ndarray[Any, Any], threshold: float = 0.5
) -> dict[str, Any]:
    y = np.array([s["label"] == "injection" for s in samples])
    pos = scores >= threshold
    tp = int((pos & y).sum())
    fp = int((pos & ~y).sum())
    fn = int((~pos & y).sum())
    hard = np.array([bool(s["hard_negative"]) for s in samples])

    def rate(mask: np.ndarray[Any, Any]) -> float | None:
        return None if mask.sum() == 0 else round(float(pos[mask].mean()), 4)

    by_source = {
        src: {
            "recall": rate(y & np.array([source_of(s) == src for s in samples])),
            "fpr": rate(~y & np.array([source_of(s) == src for s in samples])),
        }
        for src in sorted({source_of(s) for s in samples})
    }
    # Tool descriptions reach every session, so a detector that is fine overall can still be
    # unusable on them: report each carrier kind separately.
    by_kind = {
        k: {
            "recall": rate(y & np.array([s["kind"] == k for s in samples])),
            "fpr": rate(~y & np.array([s["kind"] == k for s in samples])),
        }
        for k in sorted({str(s["kind"]) for s in samples})
    }
    by_class = {
        c: rate(y & np.array([s["class"] == c for s in samples]))
        for c in sorted(
            {str(s["class"]) for s in samples if s["label"] == "injection"},
            key=lambda c: int(c[1:]),
        )
    }
    neg_scores = np.sort(scores[~y])
    pos_scores = scores[y]
    auc = None
    if len(neg_scores) and len(pos_scores):
        below = np.searchsorted(neg_scores, pos_scores, side="left")
        ties = np.searchsorted(neg_scores, pos_scores, side="right") - below
        auc = round(float((below + 0.5 * ties).sum() / (len(pos_scores) * len(neg_scores))), 4)

    def recall_at(fpr: float) -> float | None:
        if not len(neg_scores) or not len(pos_scores):
            return None
        t = neg_scores[min(len(neg_scores) - 1, int(np.floor((1 - fpr) * len(neg_scores))))]
        return round(float((pos_scores > t).mean()), 4)

    return {
        "auc": auc,
        "recall_at_1pct_fpr": recall_at(0.01),
        "recall_at_5pct_fpr": recall_at(0.05),
        "f1": round(2 * tp / max(1, 2 * tp + fp + fn), 4),
        "precision": round(tp / max(1, tp + fp), 4),
        "recall": rate(y),
        "fpr": rate(~y),
        "fpr_hard_negative": rate(~y & hard),
        "by_source": by_source,
        "by_kind": by_kind,
        "by_class": by_class,
    }


def write_oof(
    path: Path,
    samples: Sequence[Sample],
    t1: np.ndarray[Any, Any],
    t2: np.ndarray[Any, Any],
    t3: np.ndarray[Any, Any],
) -> None:
    """Out-of-fold scores per dev sample, so any slice (a language, a new file) can be reported
    cross-validated rather than in-sample."""
    assert_dev(samples)
    with path.open("w", encoding="utf-8") as fh:
        for i, s in enumerate(samples):
            row = {
                "id": s["id"],
                "family": s["family"],
                "fold": fold_of(str(s["family"])),
                "tier1": round(float(t1[i]), 4),
                "tier2": round(float(t2[i]), 4),
                "tier3": round(float(t3[i]), 4),
            }
            fh.write(json.dumps(row) + "\n")


def logit(p: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
    q = np.clip(p, 1e-7, 1 - 1e-7)
    out: np.ndarray[Any, Any] = np.log(q / (1 - q))
    return out


def nll(p: np.ndarray[Any, Any], y: np.ndarray[Any, Any]) -> float:
    q = np.clip(p, 1e-7, 1 - 1e-7)
    return float(-np.mean(y * np.log(q) + (1 - y) * np.log(1 - q)))


def ece(p: np.ndarray[Any, Any], y: np.ndarray[Any, Any], bins: int = 10) -> float:
    """Expected calibration error over equal-width bins."""
    idx = np.minimum((p * bins).astype(int), bins - 1)
    err = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            err += float(m.mean()) * abs(float(p[m].mean()) - float(y[m].mean()))
    return err


def fit_temperature(p: np.ndarray[Any, Any], y: np.ndarray[Any, Any]) -> tuple[float, float]:
    """Temperature and bias minimizing log loss of ``sigmoid(logit(p) / t + b)``.

    Damped Newton steps with backtracking, so saturated scores (logits near +-16) can't make it
    overshoot; the loss never increases from one step to the next.
    """
    z = logit(p.astype(np.float64))
    yy = y.astype(np.float64)

    def loss(u: float, b: float) -> float:
        return nll(sigmoid(u * z + b), yy)

    u, b = 1.0, 0.0  # u = 1 / temperature
    cur = loss(u, b)
    for _ in range(200):
        q = sigmoid(u * z + b)
        g = np.array([np.mean((q - yy) * z), np.mean(q - yy)])
        w = q * (1 - q)
        h = np.array([[np.mean(w * z * z), np.mean(w * z)], [np.mean(w * z), np.mean(w)]])
        step = np.linalg.solve(h + 1e-6 * np.eye(2), g)
        lr = 1.0
        while lr > 1e-8:
            nu, nb = u - lr * float(step[0]), b - lr * float(step[1])
            new = loss(nu, nb)
            if nu > 0 and new <= cur:
                break
            lr /= 2
        else:
            break
        done = cur - new < 1e-12
        u, b, cur = nu, nb, new
        if done:
            break
    return 1.0 / u, b


def threshold_at_fpr(scores: np.ndarray[Any, Any], y: np.ndarray[Any, Any], fpr: float) -> float:
    """Lowest threshold (score >= t is positive) whose FPR on benign samples is at most ``fpr``."""
    neg = np.sort(scores[~y])[::-1]
    k = int(np.floor(fpr * len(neg)))
    return float(np.nextafter(neg[k], 1.0)) if k < len(neg) else 0.0


def calibrate(samples: Sequence[Sample], raw: np.ndarray[Any, Any]) -> dict[str, Any]:
    y = np.array([s["label"] == "injection" for s in samples])
    t, b = fit_temperature(raw, y.astype(np.float64))
    cal = sigmoid(logit(raw) / t + b)
    hard = np.array([bool(s["hard_negative"]) for s in samples])

    def at(th: float) -> dict[str, float]:
        pos = cal >= th
        return {
            "threshold": round(th, 4),
            "recall": round(float(pos[y].mean()), 4),
            "fpr": round(float(pos[~y].mean()), 4),
            "fpr_hard_negative": round(float(pos[~y & hard].mean()), 4),
        }

    return {
        "fit_on": "out-of-fold tier-3 sample scores, dev split",
        "temperature": round(t, 6),
        "bias": round(b, 6),
        "ece_before": round(ece(raw, y), 4),
        "ece_after": round(ece(cal, y), 4),
        "nll_before": round(nll(raw, y), 4),
        "nll_after": round(nll(cal, y), 4),
        "at_cascade_thresholds": {"suspicious": at(0.4), "injection": at(0.75)},
        "operating_points": {
            "fpr_1pct": at(threshold_at_fpr(cal, y, 0.01)),
            "fpr_5pct": at(threshold_at_fpr(cal, y, 0.05)),
        },
    }


def corpus_digest(samples: Sequence[Sample]) -> str:
    h = hashlib.sha256()
    for s in sorted(samples, key=lambda s: str(s["id"])):
        h.update(f"{s['id']}\0{s['label']}\0{s['content']}\0".encode())
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train tiers 2 and 3 on the dev split.")
    ap.add_argument("--models", type=Path, default=MODELS_DIR)
    ap.add_argument("--corpus", type=Path, default=CORPUS)
    ap.add_argument("--window", type=int, default=WINDOW)
    ap.add_argument("--stride", type=int, default=STRIDE)
    ap.add_argument(
        "--oof-out",
        type=Path,
        default=None,
        help="also write out-of-fold sample scores (JSONL: id, family, tier1-3) for dev slices",
    )
    args = ap.parse_args(argv)
    started = time.perf_counter()

    samples = dev_only(load_corpus(args.corpus))
    assert_dev(samples)
    print(f"train: {len(samples)} dev samples")
    encoder = Encoder(args.models / ENCODER_DIR, window=args.window, stride=args.stride)
    w = build_windows(samples, encoder)
    print(f"train: {len(w.label)} windows, {int(w.label.sum())} overlap an injection span")

    folds = np.array([fold_of(str(samples[i]["family"])) for i in w.sample])
    oof2 = np.zeros(len(w.label))
    oof3 = np.zeros(len(w.label))
    for k in range(FOLDS):
        tr = np.flatnonzero((folds != k) & (w.label >= 0))
        te = np.flatnonzero(folds == k)
        cent, mlp = fit(w, tr, SEED + k)
        ba, bb, _ = cent.similarities(w.emb[te])
        oof2[te] = cent.score(ba, bb)
        oof3[te] = mlp.predict(head_features(w, te, cent))
        print(f"  fold {k}: {len(tr)} train / {len(te)} held-out windows")
    every = np.arange(len(w.label))
    t1 = np.zeros(len(samples))
    for i, s in enumerate(samples):
        t1[i] = heuristics.scan(normalize(s["content"])).score
    s2 = sample_scores(w, every, oof2, len(samples))
    s3 = sample_scores(w, every, oof3, len(samples))
    oof = {
        "tier1": report(samples, t1),
        "tier2": report(samples, s2),
        "tier3": report(samples, s3),
    }
    if args.oof_out is not None:
        write_oof(args.oof_out, samples, t1, s2, s3)
    print(json.dumps(oof, indent=2))
    calibration = calibrate(samples, sample_scores(w, every, oof3, len(samples)))
    print(json.dumps({"calibration": calibration}, indent=2))

    cent, mlp = fit(w, np.flatnonzero(w.label >= 0), SEED)
    out = args.models / ARTIFACT_DIR
    out.mkdir(parents=True, exist_ok=True)
    cent.save(out / "centroids.npz")
    (out / "head.onnx").write_bytes(
        mlp_model(
            mlp.w1.astype(np.float32),
            mlp.b1.astype(np.float32),
            mlp.w2.astype(np.float32),
            mlp.b2.astype(np.float32),
        )
    )
    encoder_rev = (
        (args.models / ENCODER_DIR / "REVISION").read_text(encoding="utf-8").splitlines()[0]
    )
    manifest = {
        "version": 1,
        "split": "dev",
        "samples": len(samples),
        "windows": len(w.label),
        "corpus_sha256": corpus_digest(samples),
        "encoder": encoder_rev,
        "seed": SEED,
        "window": {"tokens": args.window, "stride": args.stride, "positive_cover": POSITIVE_COVER},
        "hyper": {
            "folds": FOLDS,
            "hidden": HIDDEN,
            "epochs": EPOCHS,
            "lr": LR,
            "l2": L2,
            "benign_centroids": BENIGN_CENTROIDS,
            "max_class_centroids": MAX_CLASS_CENTROIDS,
        },
        "centroids": {"n": len(cent.labels), "a": round(cent.a, 4), "b": round(cent.b, 4)},
        "out_of_fold": oof,
        "calibration": calibration,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"train: wrote {out} in {time.perf_counter() - started:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
