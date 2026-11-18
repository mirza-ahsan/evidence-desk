"""Application shell, health, and browser-security header tests."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_healthz_reports_database_ready(client: TestClient) -> None:
    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "evidence-desk",
        "version": "0.1.0",
        "database": "ok",
    }
    assert response.headers["X-Request-ID"]


def test_security_headers_are_present(client: TestClient) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_landing_page_renders(client: TestClient) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "EvidenceDesk" in response.text
    assert "Sign in" in response.text


def test_unknown_page_returns_html_error(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    assert "Request failed" in response.text
    assert "EvidenceDesk" in response.text
    assert "Return home" in response.text


def test_unknown_api_route_returns_safe_json(client: TestClient) -> None:
    response = client.get("/api/does-not-exist")

    assert response.status_code == 404
    body = response.json()
    assert body["code"] == "NOT_FOUND"
    assert "Traceback" not in response.text
