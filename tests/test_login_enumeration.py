"""TH-06: every login attempt runs exactly one Argon2 verification.

Timing is not measured directly (it is noisy in CI). Instead the tests count
calls to ``verify_password``: an unknown or inactive username must cost the
same single verification as a wrong password for a real user.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.core.security import password_needs_rehash
from evidence_desk.core.security import verify_password as real_verify_password
from evidence_desk.services import auth as auth_module
from evidence_desk.services.auth import AuthUser
from tests.conftest import TEST_PASSWORD, login


@pytest.fixture
def verify_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the hash passed to each ``verify_password`` call made by the service."""
    calls: list[str] = []

    def counting_verify(password: str, password_hash: str) -> bool:
        calls.append(password_hash)
        return real_verify_password(password, password_hash)

    monkeypatch.setattr(auth_module, "verify_password", counting_verify)
    return calls


def test_unknown_user_runs_one_verification_against_the_dummy_hash(
    client: TestClient, verify_calls: list[str]
) -> None:
    response = login(client, username="ghost", password="not-the-password")

    assert response.status_code == 401
    assert verify_calls == [auth_module._DUMMY_PASSWORD_HASH]


def test_wrong_password_runs_exactly_one_verification(
    client: TestClient,
    create_user: Callable[..., AuthUser],
    verify_calls: list[str],
) -> None:
    create_user(username="analyst", role="analyst")

    response = login(client, username="analyst", password="this-is-the-wrong-password")

    assert response.status_code == 401
    assert len(verify_calls) == 1
    assert verify_calls[0] != auth_module._DUMMY_PASSWORD_HASH


def test_inactive_user_runs_one_verification_and_gets_the_generic_failure(
    app: FastAPI,
    client: TestClient,
    create_user: Callable[..., AuthUser],
    verify_calls: list[str],
) -> None:
    user = create_user(username="retired", role="analyst")
    with app.state.database.transaction() as connection:
        connection.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user.id,))

    # Even the correct password must not reveal that the account exists.
    response = login(client, username="retired", password=TEST_PASSWORD)

    assert response.status_code == 401
    assert "Invalid username or password" in response.text
    assert verify_calls == [auth_module._DUMMY_PASSWORD_HASH]


def test_unknown_and_known_users_get_the_same_response(
    client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")

    unknown = login(client, username="ghost", password="not-the-password")
    wrong = login(client, username="analyst", password="not-the-password")

    assert unknown.status_code == wrong.status_code == 401
    assert "Invalid username or password" in unknown.text
    assert "Invalid username or password" in wrong.text


def test_successful_login_runs_exactly_one_verification(
    client: TestClient,
    create_user: Callable[..., AuthUser],
    verify_calls: list[str],
) -> None:
    create_user(username="analyst", role="analyst")

    assert login(client, username="analyst").status_code == 303
    assert len(verify_calls) == 1


def test_dummy_hash_uses_the_current_argon2_parameters() -> None:
    # Same PasswordHasher parameters as real hashes, so the work is the same.
    assert auth_module._DUMMY_PASSWORD_HASH.startswith("$argon2id$")
    assert not password_needs_rehash(auth_module._DUMMY_PASSWORD_HASH)
