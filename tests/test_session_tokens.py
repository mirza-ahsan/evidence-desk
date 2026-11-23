"""Session tokens are stored as HMAC-SHA256(secret_key, token) (D-28)."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr

import evidence_desk.main as main_module
from evidence_desk.core.config import Settings, get_settings
from evidence_desk.core.security import hash_token
from evidence_desk.main import create_app
from evidence_desk.services.auth import AuthUser

from .conftest import login


def _settings_with_secret(settings: Settings, secret: str) -> Settings:
    return settings.model_copy(update={"secret_key": SecretStr(secret)})


def test_hash_token_is_keyed_hmac_sha256() -> None:
    expected = hmac.new(b"key-one", b"token", hashlib.sha256).hexdigest()

    assert hash_token("token", "key-one") == expected
    assert hash_token("token", "key-one") != hash_token("token", "key-two")
    assert hash_token("token", "key-one") != hashlib.sha256(b"token").hexdigest()
    assert len(hash_token("token", "key-one")) == 64


def test_stored_session_hash_is_hmac_of_cookie_token(
    app: FastAPI,
    client: TestClient,
    settings: Settings,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")
    assert login(client).status_code == 303
    token = client.cookies.get("ed_session")
    assert token

    with app.state.database.connect() as connection:
        stored = connection.execute("SELECT token_hash FROM sessions").fetchone()["token_hash"]

    assert stored == hash_token(token, settings.secret_key.get_secret_value())
    assert stored != hashlib.sha256(token.encode()).hexdigest()
    assert token not in stored


def test_changing_the_secret_invalidates_existing_sessions(
    client: TestClient,
    settings: Settings,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")
    assert login(client).status_code == 303
    cookies = {"ed_session": client.cookies["ed_session"]}
    assert client.get("/api/me").status_code == 200

    # Same database, same secret: the session still resolves.
    same_secret_app = create_app(settings)
    with TestClient(same_secret_app, cookies=cookies) as same_client:
        assert same_client.get("/api/me").status_code == 200

    # Same database, rotated secret: the old cookie no longer matches anything.
    rotated_app = create_app(_settings_with_secret(settings, "a-brand-new-rotated-secret"))
    with TestClient(rotated_app, cookies=cookies) as rotated_client:
        response = rotated_client.get("/api/me")
    assert response.status_code == 401
    assert response.json()["code"] == "AUTH_REQUIRED"


def test_logout_revokes_using_the_keyed_hash(
    app: FastAPI,
    client: TestClient,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")
    assert login(client).status_code == 303
    token = client.cookies["ed_csrf"]

    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)

    with app.state.database.connect() as connection:
        revoked = connection.execute("SELECT revoked_at FROM sessions").fetchone()["revoked_at"]
    assert revoked is not None


def test_importing_main_does_not_build_the_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`evidence_desk.main:app` is built lazily, so imports need no secret (D-27)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "test")
    monkeypatch.setenv("EVIDENCE_DESK_DATABASE_PATH", str(tmp_path / "lazy.sqlite3"))
    monkeypatch.setenv("EVIDENCE_DESK_UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.delitem(main_module.__dict__, "app", raising=False)
    get_settings.cache_clear()
    try:
        assert "app" not in main_module.__dict__

        application = main_module.app

        assert isinstance(application, FastAPI)
        assert main_module.app is application
        with pytest.raises(AttributeError):
            _ = main_module.not_an_attribute
    finally:
        main_module.__dict__.pop("app", None)
        get_settings.cache_clear()
