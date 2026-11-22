"""Management CLI: database init, user creation, and manifest registration."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from evidence_desk import cli
from evidence_desk.core.config import get_settings


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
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


def test_init_db_creates_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["init-db"]) == 0
    assert (tmp_path / "cli.sqlite3").exists()
    assert "Database initialized" in capsys.readouterr().out


def test_create_user_succeeds_and_rejects_duplicates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _passwords(monkeypatch, "CorrectHorseBatteryStaple", "CorrectHorseBatteryStaple")
    assert cli.main(["create-user", "--username", "admin", "--role", "admin"]) == 0
    assert "Created admin user 'admin'" in capsys.readouterr().out

    _passwords(monkeypatch, "CorrectHorseBatteryStaple", "CorrectHorseBatteryStaple")
    assert cli.main(["create-user", "--username", "admin", "--role", "admin"]) == 1


def test_create_user_rejects_mismatched_confirmation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _passwords(monkeypatch, "CorrectHorseBatteryStaple", "different")

    assert cli.main(["create-user", "--username", "analyst"]) == 1
    assert "do not match" in capsys.readouterr().err


def test_register_manifest_reports_unknown_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "m.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": "1",
                "artifact_filename": "a.json",
                "expected_sha256": "c" * 64,
            }
        ),
        encoding="utf-8",
    )

    assert cli.main(["register-manifest", "--case", "ED-missing", str(manifest)]) == 1
    assert capsys.readouterr().err.strip()
