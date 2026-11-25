"""TH-16, D-31: errors use stable codes and never leak exception detail.

The routes that raise are added to the app inside the tests only; ``src``
has no route that fails on purpose.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient

SECRET_DETAIL = "secret detail"


def _boom() -> HTMLResponse:
    raise RuntimeError(SECRET_DETAIL)


@pytest.fixture
def failing_client(app: FastAPI) -> Iterator[TestClient]:
    app.add_api_route("/api/test-boom", _boom, methods=["GET"])
    app.add_api_route("/test-boom", _boom, methods=["GET"], response_class=HTMLResponse)
    # The server re-raises after answering so it can log the error; the client
    # must still receive the handled 500 rather than the exception.
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def test_unhandled_exception_on_api_route_returns_internal_error_json(
    failing_client: TestClient,
) -> None:
    response = failing_client.get("/api/test-boom", headers={"X-Request-ID": "req-boom-1"})

    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "code": "INTERNAL_ERROR",
        "message": "An unexpected error occurred.",
        "request_id": "req-boom-1",
    }
    assert response.headers["X-Request-ID"] == "req-boom-1"
    assert SECRET_DETAIL not in response.text
    assert "RuntimeError" not in response.text
    assert "Traceback" not in response.text


def test_unhandled_exception_on_page_returns_generic_html(failing_client: TestClient) -> None:
    response = failing_client.get("/test-boom")

    assert response.status_code == 500
    assert response.headers["content-type"].startswith("text/html")
    assert "An unexpected error occurred." in response.text
    assert "Return home" in response.text
    assert SECRET_DETAIL not in response.text
    assert "RuntimeError" not in response.text
    assert "Traceback" not in response.text


def test_unhandled_exception_is_logged_with_its_request_id(
    failing_client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger="evidence_desk.errors"):
        failing_client.get("/api/test-boom", headers={"X-Request-ID": "req-boom-log"})

    [record] = [r for r in caplog.records if r.name == "evidence_desk.errors"]
    assert "request_id=req-boom-log" in record.getMessage()
    # The detail stays on the server side, in the log record.
    assert record.exc_info is not None
    assert str(record.exc_info[1]) == SECRET_DETAIL


def test_debug_traceback_page_is_off(app: FastAPI) -> None:
    # With debug on, ServerErrorMiddleware would render its own traceback page
    # instead of calling the INTERNAL_ERROR handler.
    assert app.debug is False


def test_json_error_body_uses_request_id_key(client: TestClient) -> None:
    response = client.get("/api/does-not-exist", headers={"X-Request-ID": "req-404"})

    assert response.status_code == 404
    assert set(response.json()) == {"code", "message", "request_id"}
    assert response.json()["request_id"] == "req-404"


def test_app_error_json_body_uses_request_id_key(client: TestClient) -> None:
    response = client.get("/api/me", headers={"X-Request-ID": "req-401"})

    assert response.status_code == 401
    assert response.json() == {
        "code": "AUTH_REQUIRED",
        "message": "Authentication required",
        "request_id": "req-401",
    }
