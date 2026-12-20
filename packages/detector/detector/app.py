"""FastAPI app: GET /healthz and POST /v1/scan.

M0 stub: /v1/scan validates the request and returns a well-formed "benign" response without
running any tier. The real cascade (tier 0 normalization onward) lands in M3.
"""

import time

from fastapi import FastAPI, Response, status

from detector.models import Health, ScanRequest, ScanResponse

app = FastAPI(title="mcp-firewall detector", version="0.0.0")

# Tiers whose models are loaded. Empty until M3/M4 load them at startup; /healthz reports
# "starting" (503) while a configured tier is still loading.
_TIERS_READY: list[int] = []
_TIERS_LOADING: list[int] = []


@app.get("/healthz")
def healthz(response: Response) -> Health:
    if _TIERS_LOADING:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return Health(status="starting", tiers_ready=list(_TIERS_READY))
    return Health(status="ok", tiers_ready=list(_TIERS_READY))


@app.post("/v1/scan")
def scan(request: ScanRequest) -> ScanResponse:
    started = time.perf_counter()
    # Stub: no tier runs yet. tier_reached=0 tells the proxy nothing was actually checked.
    return ScanResponse(
        request_id=request.request_id,
        score=0.0,
        label="benign",
        tier_reached=0,
        spans=[],
        categories=[],
        latency_ms=(time.perf_counter() - started) * 1000,
    )
