"""Configuration safety tests (D-27)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from evidence_desk.core.config import (
    DEFAULT_MAX_UPLOAD_BYTES,
    DEFAULT_SECRET,
    SECRET_KEY_ERROR,
    Settings,
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    # A developer's shell may export these; tests must not depend on them.
    monkeypatch.delenv("EVIDENCE_DESK_SECRET_KEY", raising=False)
    monkeypatch.delenv("EVIDENCE_DESK_ENVIRONMENT", raising=False)


def _settings(tmp_path: Path, **values: Any) -> Settings:
    # _env_file=None keeps a local .env from leaking into the test.
    return Settings(
        _env_file=None,
        database_path=tmp_path / "db.sqlite3",
        upload_dir=tmp_path / "uploads",
        **values,
    )


@pytest.mark.parametrize("environment", ["development", "production"])
def test_missing_secret_is_refused_outside_test(tmp_path: Path, environment: str) -> None:
    with pytest.raises(ValidationError, match="evidence-desk init"):
        _settings(tmp_path, environment=environment)


@pytest.mark.parametrize("environment", ["development", "production"])
@pytest.mark.parametrize("secret", [DEFAULT_SECRET, "", "   "])
def test_default_or_blank_secret_is_refused(tmp_path: Path, environment: str, secret: str) -> None:
    with pytest.raises(ValidationError) as excinfo:
        _settings(tmp_path, environment=environment, secret_key=SecretStr(secret))

    assert SECRET_KEY_ERROR in str(excinfo.value)


def test_default_environment_is_development_and_requires_a_secret(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        _settings(tmp_path)


def test_test_environment_allows_the_default_secret(tmp_path: Path) -> None:
    settings = _settings(tmp_path, environment="test")

    assert settings.secret_key.get_secret_value() == DEFAULT_SECRET


@pytest.mark.parametrize("environment", ["development", "production"])
def test_non_default_secret_is_accepted(tmp_path: Path, environment: str) -> None:
    settings = _settings(
        tmp_path, environment=environment, secret_key=SecretStr("a-real-random-secret")
    )

    assert settings.secret_key.get_secret_value() == "a-real-random-secret"


def test_secret_is_read_from_env_file(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("EVIDENCE_DESK_SECRET_KEY=from-the-env-file\n", encoding="utf-8")

    settings = Settings(
        _env_file=env_file,
        database_path=tmp_path / "db.sqlite3",
        upload_dir=tmp_path / "uploads",
    )

    assert settings.environment == "development"
    assert settings.secret_key.get_secret_value() == "from-the-env-file"


def test_secret_is_not_shown_in_repr(tmp_path: Path) -> None:
    settings = _settings(tmp_path, secret_key=SecretStr("do-not-print-me"))

    assert "do-not-print-me" not in repr(settings)


def test_default_upload_limit_is_two_mebibytes(tmp_path: Path) -> None:
    settings = _settings(tmp_path, environment="test")

    assert settings.max_upload_bytes == DEFAULT_MAX_UPLOAD_BYTES == 2 * 1024 * 1024
