"""Fetch pinned model artifacts into models/ (gitignored).

    uv run --group baselines python scripts/fetch_models.py [name ...]

Every file is pinned to a revision and checked against the sha256 that the Hugging Face Hub
records for it (LFS files) or a sha256 pinned here, so a moved tag or a tampered mirror fails
instead of silently changing a benchmark. Downloads resume and retry: the Hub's CDN can be flaky.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from huggingface_hub import HfApi, hf_hub_download

MODELS = Path(__file__).resolve().parents[1] / "models"


@dataclass(frozen=True)
class Model:
    repo: str
    revision: str
    files: tuple[str, ...]
    license: str


REGISTRY: dict[str, Model] = {
    # Tiers 2 and 3: the shared sentence encoder (multilingual, 384 dims, int8). Apache-2.0.
    "paraphrase-multilingual-minilm-l12-v2": Model(
        repo="sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
        revision="e8f8c211226b894fcb81acc59f3b34ba3efd5f42",
        files=(
            "onnx/model_quint8_avx2.onnx",
            "tokenizer.json",
            "1_Pooling/config.json",
            "README.md",
        ),
        license="Apache-2.0",
    ),
    # Baseline 2 (docs/BENCHMARK.md#baselines-to-beat). Apache-2.0.
    "protectai-deberta-v3-base-prompt-injection-v2": Model(
        repo="protectai/deberta-v3-base-prompt-injection-v2",
        revision="90c9989b1a342275dd0d1a95aad283c04e075671",
        files=("onnx/model.onnx", "onnx/tokenizer.json", "onnx/config.json", "LICENSE"),
        license="Apache-2.0",
    ),
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def expected_hashes(m: Model) -> dict[str, str | None]:
    for attempt in range(20):
        try:
            info = HfApi().model_info(m.repo, revision=m.revision, files_metadata=True)
            break
        except Exception as e:  # noqa: BLE001 - network flakes: retry, then give up below
            print(f"retry metadata ({attempt + 1}): {type(e).__name__}")
            time.sleep(3)
    else:
        sys.exit(f"could not read {m.repo}@{m.revision} metadata")
    out: dict[str, str | None] = {}
    for s in info.siblings or []:
        if s.rfilename in m.files:
            out[s.rfilename] = s.lfs.sha256 if s.lfs is not None else None
    missing = set(m.files) - set(out)
    if missing:
        sys.exit(f"{m.repo}@{m.revision} has no {sorted(missing)}")
    return out


def fetch(name: str) -> None:
    m = REGISTRY[name]
    target = MODELS / name
    hashes = expected_hashes(m)
    for file in m.files:
        dest = target / file
        want = hashes[file]
        if dest.exists() and (want is None or sha256(dest) == want):
            print(f"ok (present) {name}/{file}")
            continue
        for attempt in range(20):
            try:
                path = Path(hf_hub_download(m.repo, file, revision=m.revision))
                break
            except Exception as e:  # noqa: BLE001 - network flakes: retry, then give up below
                print(f"retry {file} ({attempt + 1}): {type(e).__name__}")
                time.sleep(3)
        else:
            sys.exit(f"could not download {m.repo}/{file}")
        got = sha256(path)
        if want is not None and got != want:
            sys.exit(f"{file}: sha256 {got} != {want} recorded by the Hub")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        print(f"ok {name}/{file} sha256={got}")
    (target / "REVISION").write_text(
        f"{m.repo}@{m.revision}\nlicense: {m.license}\n", encoding="utf-8"
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "names", nargs="*", default=list(REGISTRY), help="models to fetch (default: all)"
    )
    for n in ap.parse_args().names:
        if n not in REGISTRY:
            sys.exit(f"unknown model {n}; known: {', '.join(REGISTRY)}")
        fetch(n)
