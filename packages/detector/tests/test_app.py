from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from detector.app import app
from detector.models import ScanResponse, Span

client = TestClient(app)


def scan_request(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "request_id": str(uuid4()),
        "source": {"server": "fetch", "tool": "fetch_url", "kind": "tool_result"},
        "content": [{"type": "text", "text": "placeholder page text"}],
        "context": {"user_task": "summarise this page"},
        "max_tier": 3,
        "deadline_ms": 120,
    }
    body.update(overrides)
    return body


def test_healthz_ok() -> None:
    res = client.get("/healthz")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "tiers_ready": [0, 1]}


def test_scan_returns_contract_shape() -> None:
    body = scan_request()
    res = client.post("/v1/scan", json=body)
    assert res.status_code == 200
    data = res.json()
    assert set(data) == {
        "request_id",
        "score",
        "label",
        "tier_reached",
        "heuristic_score",
        "spans",
        "categories",
        "latency_ms",
    }
    assert data["request_id"] == body["request_id"]
    assert data["label"] == "benign"
    assert data["tier_reached"] == 1
    assert 0.0 <= data["score"] <= 1.0
    assert data["latency_ms"] >= 0
    ScanResponse.model_validate(data)


@pytest.mark.parametrize("kind", ["sampling", "elicitation"])
def test_scan_accepts_server_request_kinds(kind: str) -> None:
    body = scan_request(source={"server": "notes", "kind": kind})
    assert client.post("/v1/scan", json=body).status_code == 200


def test_scan_applies_defaults() -> None:
    body = scan_request()
    for key in ("context", "max_tier", "deadline_ms"):
        del body[key]
    assert client.post("/v1/scan", json=body).status_code == 200


@pytest.mark.parametrize(
    "overrides",
    [
        {"request_id": "not-a-uuid"},
        {"source": {"server": "fetch", "kind": "email"}},
        {"source": {"server": "", "kind": "tool_result"}},
        {"content": []},
        {"content": [{"type": "image", "data": "aGk="}]},
        {"max_tier": 4},
        {"deadline_ms": 0},
        {"unexpected": True},
    ],
)
def test_scan_rejects_invalid_requests(overrides: dict[str, Any]) -> None:
    assert client.post("/v1/scan", json=scan_request(**overrides)).status_code == 422


def test_span_must_be_ordered() -> None:
    with pytest.raises(ValueError, match="greater than start"):
        Span(start=5, end=5, rule="r", score=0.5)
