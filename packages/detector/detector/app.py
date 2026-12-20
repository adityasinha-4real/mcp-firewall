"""FastAPI app: GET /healthz and POST /v1/scan.

/v1/scan runs the cascade (detector/cascade.py): tier 0 normalization and tier 1 heuristics in
M3. Tiers 2 and 3 load models at startup in M4; until then /healthz reports tiers [0, 1].
"""

from fastapi import FastAPI, Response, status

from detector import cascade
from detector.models import Health, ScanRequest, ScanResponse

app = FastAPI(title="mcp-firewall detector", version="0.1.0")

# Tiers whose models are loaded. Tiers 0 and 1 need none. /healthz reports "starting" (503)
# while a configured tier is still loading.
_TIERS_READY: list[int] = list(cascade.AVAILABLE_TIERS)
_TIERS_LOADING: list[int] = []


@app.get("/healthz")
def healthz(response: Response) -> Health:
    if _TIERS_LOADING:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return Health(status="starting", tiers_ready=list(_TIERS_READY))
    return Health(status="ok", tiers_ready=list(_TIERS_READY))


@app.post("/v1/scan")
def scan(request: ScanRequest) -> ScanResponse:
    return cascade.run(request)
