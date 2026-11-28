"""Authentication, session, CSRF, and RBAC behaviour."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.services.auth import AuthUser
from tests.conftest import TEST_PASSWORD, csrf_token, login


def test_login_requires_csrf(client: TestClient) -> None:
    response = client.post(
        "/login",
        data={"username": "admin", "password": "anything"},
    )

    assert response.status_code == 403
    assert "CSRF" in response.text


def test_login_rejects_wrong_password(
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")

    response = login(client, password="this-is-the-wrong-password")

    assert response.status_code == 401
    assert "Invalid username or password" in response.text


def test_admin_login_and_session(
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin", role="admin")

    response = login(client, username="admin")

    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert client.cookies.get("ed_session")

    home = client.get("/")
    assert home.status_code == 200
    # An Admin lands on the all-cases register and cannot create cases (D-25).
    assert "All cases" in home.text
    assert "New case" not in home.text

    me = client.get("/api/me")
    assert me.status_code == 200
    assert me.json() == {"id": 1, "username": "admin", "role": "admin"}


def test_session_cookie_is_hardened(
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")
    response = login(client, username="admin")

    assert response.status_code == 303
    session_cookie = next(
        cookie
        for cookie in response.headers.get_list("set-cookie")
        if cookie.startswith("ed_session=")
    )
    assert "HttpOnly" in session_cookie
    assert "SameSite=lax" in session_cookie
    assert "Path=/" in session_cookie


def test_analyst_cannot_open_admin_audit(
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.get("/admin/audit")

    assert response.status_code == 403
    assert "permission" in response.text


def test_admin_can_open_audit_log(
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303

    response = client.get("/admin/audit")

    assert response.status_code == 200
    assert "auth.login" in response.text
    assert "success" in response.text


def test_logout_revokes_session(
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303
    token = csrf_token(client)

    response = client.post("/logout", data={"csrf_token": token}, follow_redirects=False)

    assert response.status_code == 303
    assert client.get("/api/me").status_code == 401


def test_failed_login_is_audited(
    app: FastAPI,
    client: TestClient,
) -> None:
    response = login(client, username="ghost", password="not-the-password")

    assert response.status_code == 401
    with app.state.database.connect() as connection:
        row = connection.execute(
            "SELECT action, result, actor_username FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["action"] == "auth.login"
    # contracts/application.md §4: auth.login results are success / failure.
    assert row["result"] == "failure"
    assert row["actor_username"] == "ghost"


def test_audit_table_rejects_update_and_delete(app: FastAPI) -> None:
    app.state.database.initialize()
    with app.state.database.transaction() as connection:
        connection.execute(
            """
            INSERT INTO audit_events (occurred_at, action, result)
            VALUES ('2026-01-01T00:00:00Z', 'test.action', 'success')
            """
        )

    with pytest.raises(sqlite3.DatabaseError), app.state.database.transaction() as connection:
        connection.execute("UPDATE audit_events SET result = 'changed'")

    with pytest.raises(sqlite3.DatabaseError), app.state.database.transaction() as connection:
        connection.execute("DELETE FROM audit_events")


def test_password_hash_round_trip() -> None:
    from evidence_desk.core.security import hash_password, verify_password

    digest = hash_password(TEST_PASSWORD)

    assert digest != TEST_PASSWORD
    assert verify_password(TEST_PASSWORD, digest)
    assert not verify_password("wrong-password", digest)
