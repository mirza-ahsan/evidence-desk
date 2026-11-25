"""CSRF rejections are audited as csrf.rejected (contracts/application.md §4)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable

from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.services.auth import MAX_AUDITED_PATH_LENGTH, AuthUser
from tests.conftest import csrf_token, login


def _rejections(app: FastAPI) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute(
            "SELECT * FROM audit_events WHERE action = 'csrf.rejected' ORDER BY id"
        ).fetchall()


def test_rejection_without_a_session_is_audited_with_an_empty_actor(
    app: FastAPI, client: TestClient
) -> None:
    response = client.post(
        "/login",
        data={"username": "admin", "password": "anything-at-all"},
        headers={"X-Request-ID": "req-csrf-anon"},
    )

    assert response.status_code == 403
    [row] = _rejections(app)
    assert row["result"] == "denied"
    assert row["reason"] == "CSRF_FAILED"
    assert row["actor_user_id"] is None
    assert row["actor_username"] is None
    assert row["role"] is None
    assert row["target"] == "/login"
    assert row["correlation_id"] == "req-csrf-anon"
    assert json.loads(row["metadata_json"]) == {"method": "POST", "path": "/login"}
    # The submitted username and password are never recorded.
    assert "anything-at-all" not in json.dumps(dict(row))


def test_rejection_with_a_valid_session_fills_the_actor(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    analyst = create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.post("/logout", data={}, follow_redirects=False)

    assert response.status_code == 403
    [row] = _rejections(app)
    assert row["result"] == "denied"
    assert row["reason"] == "CSRF_FAILED"
    assert row["actor_user_id"] == analyst.id
    assert row["actor_username"] == "analyst"
    assert row["role"] == "analyst"
    assert json.loads(row["metadata_json"]) == {"method": "POST", "path": "/logout"}
    # The session survives: a rejected logout changes nothing.
    assert client.get("/api/me").status_code == 200


def test_invalid_session_cookie_leaves_the_actor_empty(app: FastAPI, client: TestClient) -> None:
    client.cookies.set("ed_session", "not-a-real-session-token")

    assert client.post("/logout", data={}).status_code == 403

    [row] = _rejections(app)
    assert row["actor_user_id"] is None
    assert row["actor_username"] is None


def test_token_values_are_never_audited(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303
    cookie_token = csrf_token(client)
    session_token = client.cookies.get("ed_session")
    assert session_token

    response = client.post(
        "/cases?csrf_token=query-token-value",
        data={"title": "Synthetic case", "csrf_token": "forged-form-token-value"},
        headers={"X-CSRF-Token": "forged-header-token-value"},
    )

    assert response.status_code == 403
    [row] = _rejections(app)
    stored = json.dumps(dict(row))
    for secret in (
        cookie_token,
        session_token,
        "forged-form-token-value",
        "forged-header-token-value",
        "query-token-value",
    ):
        assert secret not in stored
    assert json.loads(row["metadata_json"]) == {"method": "POST", "path": "/cases"}


def test_audited_path_is_bounded(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303

    response = client.post(f"/cases/{'X' * 2000}/manifests", data={})

    assert response.status_code == 403
    [row] = _rejections(app)
    assert len(row["target"]) == MAX_AUDITED_PATH_LENGTH
    assert len(json.loads(row["metadata_json"])["path"]) == MAX_AUDITED_PATH_LENGTH


def test_valid_csrf_token_writes_no_rejection(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    assert _rejections(app) == []
