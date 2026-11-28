"""Case register, owner-only access, and trusted-manifest registration."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.manifests import (
    CLI_ACTOR,
    MAX_MANIFEST_BYTES,
    read_manifest_file,
    register_manifest,
)

from .conftest import csrf_token, login

DIGEST = "a" * 64


def _create_case(client: TestClient, title: str = "Synthetic profile A") -> str:
    response = client.post(
        "/cases",
        data={"title": title, "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    location = response.headers["location"]
    return location.rsplit("/", 1)[-1]


def _write_manifest(tmp_path: Path, **overrides: object) -> Path:
    payload: dict[str, object] = {
        "schema_version": "1",
        "artifact_filename": "normal-01.json",
        "expected_sha256": DIGEST,
    }
    payload.update(overrides)
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _register_file(database: Database, case_number: str, path: Path) -> bool:
    """Register a manifest file the way the CLI does (actor ``cli``)."""
    return register_manifest(database, case_number, read_manifest_file(path), CLI_ACTOR)


def _audit_actions(database: Database) -> list[str]:
    with database.connect() as connection:
        rows = connection.execute("SELECT action FROM audit_events ORDER BY id").fetchall()
    return [row["action"] for row in rows]


def test_analyst_creates_case_and_sees_it(
    client: TestClient, app: FastAPI, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    login(client, username="analyst")

    case_number = _create_case(client)

    assert case_number.startswith("ED-")
    assert case_number in client.get("/cases").text
    assert "Synthetic profile A" in client.get(f"/cases/{case_number}").text
    assert "case.create" in _audit_actions(app.state.database)


def test_invalid_case_title_is_rejected(
    client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    login(client, username="analyst")

    response = client.post("/cases", data={"title": "   ", "csrf_token": csrf_token(client)})

    assert response.status_code == 422


def test_case_create_requires_csrf(
    client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    login(client, username="analyst")

    response = client.post("/cases", data={"title": "No token"})

    assert response.status_code == 403


def test_other_users_case_is_not_found(
    client: TestClient, app: FastAPI, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="owner", role="analyst")
    create_user(username="intruder", role="analyst")
    login(client, username="owner")
    case_number = _create_case(client)
    with TestClient(app) as intruder:
        login(intruder, username="intruder")
        response = intruder.get(f"/cases/{case_number}")
        listing = intruder.get("/cases").text

    assert response.status_code == 404
    assert case_number not in listing


def test_register_manifest_records_reference_and_is_idempotent(
    client: TestClient,
    app: FastAPI,
    create_user: Callable[..., AuthUser],
    tmp_path: Path,
) -> None:
    create_user(username="analyst", role="analyst")
    login(client, username="analyst")
    case_number = _create_case(client)
    database: Database = app.state.database
    manifest = _write_manifest(tmp_path)

    assert _register_file(database, case_number, manifest) is True
    assert _register_file(database, case_number, manifest) is False
    assert DIGEST in client.get(f"/cases/{case_number}").text
    assert _audit_actions(database).count("manifest.register") == 1


def test_conflicting_manifest_is_rejected(
    client: TestClient,
    app: FastAPI,
    create_user: Callable[..., AuthUser],
    tmp_path: Path,
) -> None:
    create_user(username="analyst", role="analyst")
    login(client, username="analyst")
    case_number = _create_case(client)
    database: Database = app.state.database
    _register_file(database, case_number, _write_manifest(tmp_path))

    with pytest.raises(AppError) as excinfo:
        _register_file(database, case_number, _write_manifest(tmp_path, expected_sha256="b" * 64))

    assert excinfo.value.code == "MANIFEST_CONFLICT"
    assert excinfo.value.status_code == 409


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"expected_sha256": "not-a-digest"}, "INVALID_MANIFEST"),
        ({"artifact_filename": "../etc/passwd"}, "INVALID_MANIFEST_FILENAME"),
        ({"artifact_filename": "dir\\file.json"}, "INVALID_MANIFEST_FILENAME"),
        ({"schema_version": ""}, "INVALID_MANIFEST"),
    ],
)
def test_invalid_manifest_fields_are_rejected(
    client: TestClient, app: FastAPI, tmp_path: Path, overrides: dict[str, object], code: str
) -> None:
    with pytest.raises(AppError) as excinfo:
        _register_file(app.state.database, "ED-any", _write_manifest(tmp_path, **overrides))

    assert excinfo.value.code == code


def test_oversized_unreadable_and_malformed_manifests_are_rejected(
    client: TestClient, app: FastAPI, tmp_path: Path
) -> None:
    database: Database = app.state.database
    oversized = tmp_path / "big.json"
    oversized.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
    malformed = tmp_path / "bad.json"
    malformed.write_text("{not json", encoding="utf-8")

    codes = []
    for path in (oversized, malformed, tmp_path / "missing.json"):
        with pytest.raises(AppError) as excinfo:
            _register_file(database, "ED-any", path)
        codes.append(excinfo.value.code)

    assert codes == ["INVALID_MANIFEST", "INVALID_MANIFEST", "MANIFEST_UNREADABLE"]


def test_manifest_for_unknown_case_is_not_found(
    client: TestClient, app: FastAPI, tmp_path: Path
) -> None:
    with pytest.raises(NotFoundError):
        _register_file(app.state.database, "ED-missing", _write_manifest(tmp_path))
