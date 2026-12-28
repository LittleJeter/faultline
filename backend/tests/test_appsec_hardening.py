from __future__ import annotations

import io
import json

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.security import rate_limiter


def test_dotfile_and_traversal_blocked_404_with_security_headers(client: TestClient) -> None:
    for probe in ("/.env", "/.git/HEAD", "/.git/config", "/..%2f..%2fetc/passwd"):
        resp = client.get(probe)
        assert resp.status_code == 404
        assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_rbac_blocks_unauthenticated_and_readonly_mutations(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = {
        "fl_readonly": {"principal": "auditor@acme.io", "role": "readonly"},
        "fl_admin": {"principal": "iam.engineer@acme.io", "role": "admin"},
    }
    monkeypatch.setattr(settings, "require_auth", True)
    monkeypatch.setattr(settings, "api_keys_json", json.dumps(keys))

    assert client.get("/api/v1/overview").status_code == 401
    assert client.get("/api/v1/overview", headers={"X-API-Key": "fl_readonly"}).status_code == 200
    assert (
        client.patch(
            "/api/v1/rules/FL-DET-001/toggle",
            headers={"X-API-Key": "fl_readonly"},
            json={"enabled": False},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/rules/FL-DET-001/toggle",
            headers={"X-API-Key": "fl_admin"},
            json={"enabled": False},
        ).status_code
        == 200
    )


def test_pydantic_bounds_422_streaming_upload_413_and_rate_limit_429(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Short/invalid ARN rejected with 422
    bad_sim = client.post(
        "/api/v1/principals/simulate",
        json={"arn": "x", "action": "s3:GetObject", "resource": "*"},
    )
    assert bad_sim.status_code == 422

    # Streaming upload limit returns 413
    monkeypatch.setattr(settings, "max_upload_mb", 1)
    big_doc = b"{" + (b" " * (1024 * 1024 + 4096)) + b"}"
    r_up = client.post(
        "/api/v1/environments/upload",
        files={"file": ("big.json", io.BytesIO(big_doc), "application/json")},
    )
    assert r_up.status_code == 413

    # Rate limit enforcement
    rate_limiter.reset()
    monkeypatch.setattr(settings, "rate_limit_per_minute", 3)
    codes = [
        client.patch("/api/v1/rules/FL-DET-001/toggle", json={"enabled": True}).status_code
        for _ in range(4)
    ]
    rate_limiter.reset()
    assert codes[:3] == [200, 200, 200]
    assert codes[3] == 429
