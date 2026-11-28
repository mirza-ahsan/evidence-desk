"""Shared test fixtures."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import SecretStr

from evidence_desk.core.config import Settings
from evidence_desk.main import create_app
from evidence_desk.services.auth import AuthUser

TEST_PASSWORD = "CorrectHorseBatteryStaple"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        secret_key=SecretStr("test-secret-key-that-is-not-used-in-production"),
        database_path=tmp_path / "test.sqlite3",
        upload_dir=tmp_path / "uploads",
        session_cookie_secure=False,
        log_level="WARNING",
    )


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def create_user(app: FastAPI) -> Callable[..., AuthUser]:
    def _create(
        username: str = "admin",
        password: str = TEST_PASSWORD,
        role: str = "admin",
    ) -> AuthUser:
        return app.state.auth_service.create_user(
            username=username,
            password=password,
            role=role,
        )

    return _create


def csrf_token(client: TestClient) -> str:
    client.get("/login")
    token = client.cookies.get("ed_csrf")
    assert token, "CSRF cookie was not issued"
    return token


def login(
    client: TestClient,
    username: str = "admin",
    password: str = TEST_PASSWORD,
) -> Response:
    token = csrf_token(client)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=False,
    )
