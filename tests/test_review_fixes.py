"""Regression tests for findings from the independent completeness review."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from evidence_desk import __version__, cli
from evidence_desk.core.config import Settings, get_settings
from evidence_desk.engine.artifact import format_byte_limit
from evidence_desk.main import create_app
from tests.conftest import login
from tests.security.helpers import create_case, generated_manifest, register, upload

FIXTURES = Path(__file__).parent / "fixtures"
NORMAL_01 = FIXTURES / "normal" / "normal-01-student.json"
MIB = 1024 * 1024


def _client_with_limit(settings: Settings, limit: int) -> Iterator[tuple[TestClient, str]]:
    app = create_app(settings.model_copy(update={"max_upload_bytes": limit}))
    with TestClient(app) as client:
        app.state.auth_service.create_user(
            username="owner", password="CorrectHorseBatteryStaple", role="analyst"
        )
        assert login(client, username="owner").status_code == 303
        case_number = create_case(client)
        yield client, case_number


def _padded_artifact(size: int) -> bytes:
    """normal-01 padded with trailing JSON whitespace to exactly ``size`` bytes."""
    body = NORMAL_01.read_bytes()
    assert len(body) < size
    return body + b" " * (size - len(body))


@pytest.mark.parametrize(
    ("limit", "label"),
    [(2 * MIB, "2 MiB"), (3 * MIB // 2, "1.5 MiB"), (512 * 1024, "512 KiB"), (1000, "1000 bytes")],
)
def test_format_byte_limit(limit: int, label: str) -> None:
    assert format_byte_limit(limit) == label


def test_raised_upload_limit_is_honoured_end_to_end(settings: Settings) -> None:
    """F-01: a 3 MiB artifact is accepted when the configured limit is 4 MiB."""
    for client, case_number in _client_with_limit(settings, 4 * MIB):
        payload = _padded_artifact(3 * MIB)
        database = client.app.state.database  # type: ignore[attr-defined]
        manifest_id = register(
            database, case_number, generated_manifest("normal-01-student.json", payload)
        )
        assert "at most 4 MiB" in client.get(f"/cases/{case_number}").text

        response = upload(client, case_number, manifest_id, "normal-01-student.json", payload)

        assert response.status_code == 303


def test_lowered_upload_limit_names_the_configured_value(settings: Settings) -> None:
    """F-01: the FILE_TOO_LARGE message and the form show the same configured limit."""
    for client, case_number in _client_with_limit(settings, 1 * MIB):
        payload = _padded_artifact(MIB + 1)
        database = client.app.state.database  # type: ignore[attr-defined]
        manifest_id = register(
            database, case_number, generated_manifest("normal-01-student.json", payload)
        )

        response = upload(client, case_number, manifest_id, "normal-01-student.json", payload)

        assert response.status_code == 413
        assert "at most 1 MiB." in response.text
        assert "2 MiB" not in response.text


def test_log_level_is_validated_and_normalised(settings: Settings) -> None:
    """F-18: an unknown log level is a settings error, not a crash at app start."""
    assert settings.model_copy(update={"log_level": "INFO"}).log_level == "INFO"
    assert Settings(environment="test", log_level=" debug ").log_level == "DEBUG"
    with pytest.raises(ValidationError):
        Settings(environment="test", log_level="verbose")


def test_cli_names_invalid_settings_without_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """F-18: the CLI names the failing setting and never echoes its value."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "test")
    monkeypatch.setenv("EVIDENCE_DESK_LOG_LEVEL", "very-verbose-value")
    get_settings.cache_clear()
    try:
        assert cli.main(["init-db"]) == 1
    finally:
        get_settings.cache_clear()
    err = capsys.readouterr().err
    assert "EVIDENCE_DESK_LOG_LEVEL" in err
    assert "very-verbose-value" not in err


def test_cli_version_and_subcommand_descriptions(capsys: pytest.CaptureFixture[str]) -> None:
    """F-18: --version works and each subcommand's --help states what it does."""
    with pytest.raises(SystemExit) as version_exit:
        cli.main(["--version"])
    assert version_exit.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit):
        cli.main(["backup", "--help"])
    assert "online backup" in capsys.readouterr().out


def test_cli_user_creation_audit_has_no_role_or_free_text_reason(client: TestClient) -> None:
    """F-10: the CLI actor is not recorded as an Admin, and reason stays an error-code field."""
    client.app.state.auth_service.create_user(  # type: ignore[attr-defined]
        username="someone", password="CorrectHorseBatteryStaple", role="analyst"
    )
    with client.app.state.database.connect() as connection:  # type: ignore[attr-defined]
        row = connection.execute(
            "SELECT actor_username, role, reason, metadata_json FROM audit_events"
            " WHERE action = 'user.create'"
        ).fetchone()
    assert (row["actor_username"], row["role"], row["reason"]) == ("cli", None, None)
    assert json.loads(row["metadata_json"]) == {"created_role": "analyst"}


def test_interactive_api_docs_are_not_served(client: TestClient) -> None:
    """F-17: Swagger UI needs a CDN script that the CSP blocks, so it is not exposed."""
    assert client.get("/api/docs").status_code == 404
    assert client.get("/api/openapi.json").status_code == 404
