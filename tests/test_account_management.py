"""Behaviour of admin user management and self-service account settings."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk import cli
from evidence_desk.core.config import get_settings
from evidence_desk.services.auth import AuthUser
from tests.conftest import TEST_PASSWORD, csrf_token, login

NEW_PASSWORD = "NewCorrectHorseBattery"
SHORT_PASSWORD = "tooshort"


@pytest.fixture
def admin(client: TestClient, create_user: Callable[..., AuthUser]) -> AuthUser:
    user = create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303
    return user


def _audit_for(app: FastAPI, response: Response) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute(
            "SELECT * FROM audit_events WHERE correlation_id = ? ORDER BY id",
            (response.headers["X-Request-ID"],),
        ).fetchall()


def _events(app: FastAPI, *actions: str) -> list[sqlite3.Row]:
    placeholders = ",".join("?" for _ in actions)
    with app.state.database.connect() as connection:
        return connection.execute(
            f"SELECT * FROM audit_events WHERE action IN ({placeholders}) ORDER BY id",  # noqa: S608
            actions,
        ).fetchall()


def _active_sessions(app: FastAPI, user_id: int) -> int:
    with app.state.database.connect() as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND revoked_at IS NULL",
            (user_id,),
        ).fetchone()
    assert row is not None
    return int(row["n"])


def _user_row(app: FastAPI, user_id: int) -> sqlite3.Row:
    with app.state.database.connect() as connection:
        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    assert row is not None
    return row


def _assert_one_audit(
    app: FastAPI,
    response: Response,
    *,
    action: str,
    result: str,
    target: str,
    actor: AuthUser,
    reason: str | None = None,
    metadata: dict[str, object] | None = None,
) -> sqlite3.Row:
    rows = _audit_for(app, response)
    assert len(rows) == 1
    event = rows[0]
    assert (event["action"], event["result"], event["target"]) == (action, result, target)
    assert event["actor_user_id"] == actor.id
    assert event["actor_username"] == actor.username
    assert event["role"] == actor.role
    assert event["reason"] == reason
    assert json.loads(event["metadata_json"] or "{}") == (metadata or {})
    return event


def _assert_no_secrets(app: FastAPI, *secrets: str, log_text: str = "") -> None:
    with app.state.database.connect() as connection:
        rows = connection.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
    for secret in secrets:
        assert secret
        for row in rows:
            for column, content in dict(row).items():
                assert secret not in str(content), (
                    f"secret present in audit row {row['id']}, column {column}"
                )
        assert secret not in log_text, "secret present in application logs"


def _create_via_web(
    client: TestClient,
    *,
    username: str,
    role: str = "analyst",
    password: str = TEST_PASSWORD,
    confirm: str | None = None,
) -> Response:
    return client.post(
        "/admin/users",
        data={
            "username": username,
            "role": role,
            "password": password,
            "confirm_password": TEST_PASSWORD if confirm is None else confirm,
            "csrf_token": csrf_token(client),
        },
        follow_redirects=False,
    )


def test_admin_creates_user_success(
    app: FastAPI, client: TestClient, admin: AuthUser, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = _create_via_web(client, username="new-analyst")

    assert response.status_code == 303
    assert response.headers["location"].endswith("?status=created")
    created = app.state.auth_service.get_user_by_username("new-analyst")
    _assert_one_audit(
        app,
        response,
        action="user.create",
        result="success",
        target=f"user:{created.id}",
        actor=admin,
        metadata={"created_role": "analyst"},
    )
    _assert_no_secrets(app, TEST_PASSWORD, log_text=caplog.text)


def test_admin_create_rejects_duplicate_username(
    client: TestClient, admin: AuthUser, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="taken", role="analyst")
    response = _create_via_web(client, username="taken")

    assert response.status_code == 400
    assert "already exists" in response.text


def test_admin_create_rejects_short_password(client: TestClient, admin: AuthUser) -> None:
    response = _create_via_web(
        client, username="shorty", password=SHORT_PASSWORD, confirm=SHORT_PASSWORD
    )

    assert response.status_code == 400
    assert "at least 12 characters" in response.text


def test_admin_create_rejects_mismatched_confirm(client: TestClient, admin: AuthUser) -> None:
    response = _create_via_web(client, username="mismatch", confirm="different-password")

    assert response.status_code == 400
    assert "Passwords do not match" in response.text


def test_disable_revokes_sessions_and_blocks_login(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    create_user: Callable[..., AuthUser],
    caplog: pytest.LogCaptureFixture,
) -> None:
    target = create_user(username="analyst", role="analyst")
    target_client = TestClient(app)
    assert login(target_client, username="analyst").status_code == 303
    assert target_client.get("/api/me").status_code == 200
    assert _active_sessions(app, target.id) == 1

    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = client.post(
            f"/admin/users/{target.id}/disable",
            data={"csrf_token": csrf_token(client)},
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"].endswith("?status=disabled")
    assert _active_sessions(app, target.id) == 0
    assert target_client.get("/api/me").status_code == 401
    assert login(TestClient(app), username="analyst").status_code == 401
    assert not _user_row(app, target.id)["is_active"]
    _assert_one_audit(
        app,
        response,
        action="user.disable",
        result="success",
        target=f"user:{target.id}",
        actor=admin,
    )
    _assert_no_secrets(app, TEST_PASSWORD, log_text=caplog.text)


def test_admin_cannot_disable_self(client: TestClient, admin: AuthUser) -> None:
    response = client.post(
        f"/admin/users/{admin.id}/disable",
        data={"csrf_token": csrf_token(client)},
        follow_redirects=False,
    )

    assert response.status_code == 400
    assert "cannot disable your own account" in response.text


def test_enable_restores_login(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    create_user: Callable[..., AuthUser],
) -> None:
    target = create_user(username="analyst", role="analyst")
    disable = client.post(
        f"/admin/users/{target.id}/disable",
        data={"csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert disable.status_code == 303

    response = client.post(
        f"/admin/users/{target.id}/enable",
        data={"csrf_token": csrf_token(client)},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"].endswith("?status=enabled")
    assert _user_row(app, target.id)["is_active"] == 1
    assert login(TestClient(app), username="analyst").status_code == 303
    _assert_one_audit(
        app,
        response,
        action="user.enable",
        result="success",
        target=f"user:{target.id}",
        actor=admin,
    )


def test_admin_password_reset_revokes_sessions(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    create_user: Callable[..., AuthUser],
    caplog: pytest.LogCaptureFixture,
) -> None:
    target = create_user(username="analyst", role="analyst")
    target_client = TestClient(app)
    assert login(target_client, username="analyst").status_code == 303

    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = client.post(
            f"/admin/users/{target.id}/password",
            data={
                "password": NEW_PASSWORD,
                "confirm_password": NEW_PASSWORD,
                "csrf_token": csrf_token(client),
            },
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"].endswith("?status=password-reset")
    assert _active_sessions(app, target.id) == 0
    assert target_client.get("/api/me").status_code == 401
    assert login(TestClient(app), username="analyst").status_code == 401
    assert login(TestClient(app), username="analyst", password=NEW_PASSWORD).status_code == 303
    _assert_one_audit(
        app,
        response,
        action="user.password_reset",
        result="success",
        target=f"user:{target.id}",
        actor=admin,
    )
    _assert_no_secrets(app, TEST_PASSWORD, NEW_PASSWORD, log_text=caplog.text)


def test_self_password_change_wrong_current_is_audited_and_unchanged(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = client.post(
            "/account/password",
            data={
                "current_password": "wrong-current-password",
                "new_password": NEW_PASSWORD,
                "confirm_password": NEW_PASSWORD,
                "csrf_token": csrf_token(client),
            },
            follow_redirects=False,
        )

    assert response.status_code == 400
    assert "Current password is not correct" in response.text
    _assert_one_audit(
        app,
        response,
        action="user.password_change",
        result="failure",
        target=f"user:{admin.id}",
        actor=admin,
        reason="VALIDATION_FAILED",
    )
    client.cookies.clear()
    assert login(client, username="admin").status_code == 303
    assert login(TestClient(app), username="admin", password=NEW_PASSWORD).status_code == 401
    _assert_no_secrets(
        app, TEST_PASSWORD, NEW_PASSWORD, "wrong-current-password", log_text=caplog.text
    )


def test_self_password_change_success_revokes_every_session(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    caplog: pytest.LogCaptureFixture,
) -> None:
    other = TestClient(app)
    assert login(other, username="admin").status_code == 303
    assert _active_sessions(app, admin.id) == 2

    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = client.post(
            "/account/password",
            data={
                "current_password": TEST_PASSWORD,
                "new_password": NEW_PASSWORD,
                "confirm_password": NEW_PASSWORD,
                "csrf_token": csrf_token(client),
            },
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"] == "/login?status=password-changed"
    assert _active_sessions(app, admin.id) == 0
    assert client.get("/api/me").status_code == 401
    assert other.get("/api/me").status_code == 401
    assert login(TestClient(app), username="admin").status_code == 401
    assert login(TestClient(app), username="admin", password=NEW_PASSWORD).status_code == 303
    _assert_one_audit(
        app,
        response,
        action="user.password_change",
        result="success",
        target=f"user:{admin.id}",
        actor=admin,
    )
    _assert_no_secrets(app, TEST_PASSWORD, NEW_PASSWORD, log_text=caplog.text)


def test_username_change_requires_password_and_rejects_taken_name(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    create_user: Callable[..., AuthUser],
    caplog: pytest.LogCaptureFixture,
) -> None:
    create_user(username="taken", role="analyst")

    wrong = client.post(
        "/account/username",
        data={
            "username": "renamed-admin",
            "current_password": "wrong-current-password",
            "csrf_token": csrf_token(client),
        },
        follow_redirects=False,
    )
    assert wrong.status_code == 400
    assert "Current password is not correct" in wrong.text

    conflict = client.post(
        "/account/username",
        data={
            "username": "taken",
            "current_password": TEST_PASSWORD,
            "csrf_token": csrf_token(client),
        },
        follow_redirects=False,
    )
    assert conflict.status_code == 409
    assert "already in use" in conflict.text

    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = client.post(
            "/account/username",
            data={
                "username": "renamed-admin",
                "current_password": TEST_PASSWORD,
                "csrf_token": csrf_token(client),
            },
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"].endswith("?status=username-saved")
    event = _assert_one_audit(
        app,
        response,
        action="user.username_change",
        result="success",
        target=f"user:{admin.id}",
        actor=admin,
        metadata={"new_username": "renamed-admin"},
    )
    assert json.loads(event["metadata_json"]) == {"new_username": "renamed-admin"}
    assert _user_row(app, admin.id)["username"] == "renamed-admin"
    _assert_no_secrets(app, TEST_PASSWORD, "wrong-current-password", log_text=caplog.text)


def test_promote_active_analyst_revokes_sessions(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    create_user: Callable[..., AuthUser],
    caplog: pytest.LogCaptureFixture,
) -> None:
    target = create_user(username="analyst", role="analyst")
    target_client = TestClient(app)
    assert login(target_client, username="analyst").status_code == 303

    inactive = create_user(username="inactive", role="analyst")
    app.state.auth_service.set_user_active(user_id=inactive.id, active=False, actor=admin)
    other_admin = create_user(username="admin2", role="admin")

    refused_inactive = client.post(
        f"/admin/users/{inactive.id}/promote",
        data={"confirm": "yes", "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert refused_inactive.status_code == 400
    assert "Only active analysts can be promoted" in refused_inactive.text

    refused_admin = client.post(
        f"/admin/users/{other_admin.id}/promote",
        data={"confirm": "yes", "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert refused_admin.status_code == 400
    assert "Only active analysts can be promoted" in refused_admin.text

    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        response = client.post(
            f"/admin/users/{target.id}/promote",
            data={"confirm": "yes", "csrf_token": csrf_token(client)},
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"].endswith("?status=promoted")
    assert _user_row(app, target.id)["role"] == "admin"
    assert _active_sessions(app, target.id) == 0
    assert target_client.get("/api/me").status_code == 401
    _assert_one_audit(
        app,
        response,
        action="user.promote",
        result="success",
        target=f"user:{target.id}",
        actor=admin,
        metadata={"previous_role": "analyst", "new_role": "admin"},
    )
    _assert_no_secrets(app, TEST_PASSWORD, log_text=caplog.text)


@pytest.fixture
def cli_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "test")
    monkeypatch.setenv("EVIDENCE_DESK_DATABASE_PATH", str(tmp_path / "cli.sqlite3"))
    monkeypatch.setenv("EVIDENCE_DESK_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _passwords(monkeypatch: pytest.MonkeyPatch, *values: str) -> None:
    answers = iter(values)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": next(answers))


@pytest.mark.usefixtures("cli_settings")
def test_cli_disable_enable_and_set_password(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _passwords(monkeypatch, TEST_PASSWORD, TEST_PASSWORD)
    assert cli.main(["init-db"]) == 0
    assert cli.main(["create-user", "--username", "analyst", "--role", "analyst"]) == 0
    capsys.readouterr()

    assert cli.main(["disable-user", "--username", "analyst"]) == 0
    assert "Disabled user 'analyst'" in capsys.readouterr().out

    assert cli.main(["enable-user", "--username", "analyst"]) == 0
    assert "Enabled user 'analyst'" in capsys.readouterr().out

    _passwords(monkeypatch, NEW_PASSWORD, NEW_PASSWORD)
    assert cli.main(["set-password", "--username", "analyst"]) == 0
    assert "Password reset for 'analyst'" in capsys.readouterr().out

    _passwords(monkeypatch, NEW_PASSWORD, "different")
    assert cli.main(["set-password", "--username", "analyst"]) == 1
    assert "do not match" in capsys.readouterr().err
