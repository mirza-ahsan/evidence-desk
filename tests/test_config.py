"""Configuration safety tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from evidence_desk.core.config import DEFAULT_SECRET, Settings


def test_production_rejects_default_secret(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_path=tmp_path / "db.sqlite3",
            upload_dir=tmp_path / "uploads",
        )


def test_non_default_secret_is_accepted(tmp_path: Path) -> None:
    settings = Settings(
        environment="production",
        secret_key=SecretStr("a-real-production-secret"),
        database_path=tmp_path / "db.sqlite3",
        upload_dir=tmp_path / "uploads",
    )

    assert settings.secret_key.get_secret_value() != DEFAULT_SECRET
