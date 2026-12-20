"""FastAPI app: GET /healthz and POST /v1/scan.

/v1/scan runs the cascade (detector/cascade.py). Tiers 0 and 1 need no models. Tiers 2 and 3
load once, at startup, in a background thread; /healthz answers 503 "starting" until they are
ready. Set ``MCPFW_ML=off`` to run without them; with the default ``auto`` they load when their
files are in ``models/`` (``scripts/fetch_models.py``, then ``training/train_classifier.py``), and
the detector serves tiers 0 and 1 only, with a warning, when they are not.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Response, status

from detector import cascade
from detector.models import Health, ScanRequest, ScanResponse

log = logging.getLogger("detector")

_state: dict[str, list[int]] = {"loading": []}


def _load(models_dir: Path) -> None:
    try:
        from detector.classifier import MlTiers

        cascade.install_ml(MlTiers.load(models_dir))
        log.info("tiers 2 and 3 loaded from %s", models_dir)
    except Exception:  # a broken model must not take down tiers 0 and 1
        log.exception("tiers 2 and 3 failed to load; serving tiers 0 and 1")
    finally:
        _state["loading"] = []


def start_loading(
    mode: str | None = None, models_dir: Path | None = None
) -> threading.Thread | None:
    from detector.classifier import ARTIFACT_DIR, ENCODER_DIR, MODELS_DIR

    mode = (mode or os.environ.get("MCPFW_ML", "auto")).lower()
    root = models_dir or Path(os.environ.get("MCPFW_MODELS_DIR", MODELS_DIR))
    if mode == "off":
        return None
    present = (root / ENCODER_DIR).is_dir() and (root / ARTIFACT_DIR / "head.onnx").is_file()
    if not present:
        msg = (
            "tiers 2 and 3 not loaded: no models in %s"
            " (scripts/fetch_models.py, then training/train_classifier.py)"
        )
        if mode == "on":
            raise RuntimeError(msg % root)
        log.warning(msg, root)
        return None
    _state["loading"] = list(cascade.ML_TIERS)
    t = threading.Thread(target=_load, args=(root,), name="load-models", daemon=True)
    t.start()
    return t


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    start_loading()
    yield


app = FastAPI(title="mcp-firewall detector", version="0.2.0", lifespan=lifespan)


@app.get("/healthz")
def healthz(response: Response) -> Health:
    ready = list(cascade.available_tiers())
    if _state["loading"]:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return Health(status="starting", tiers_ready=ready)
    return Health(status="ok", tiers_ready=ready)


@app.post("/v1/scan")
def scan(request: ScanRequest) -> ScanResponse:
    return cascade.run(request)
