"""Audit metadata goes through the per-action allowlist (D-30, application.md §4)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import (
    AUDIT_METADATA_ALLOWLIST,
    AuditRepository,
    filter_metadata,
)
from evidence_desk.services.auth import AuthUser

CONTRACT = Path(__file__).resolve().parents[1] / "docs" / "contracts" / "application.md"
SECRETS = {
    "password": "Hunter2-Password-Value",
    "token": "tok_live_secret_value",
    "session_id": "sess_secret_value",
    "cookie": "ed_session=cookie_secret_value",
    "csrf_token": "csrf_secret_value",
    "note_body": "private note body text",
    "artifact_contents": '{"visits": ["secret-url"]}',
}


@pytest.fixture
def database(tmp_path: Path) -> Database:
    database = Database(tmp_path / "audit.sqlite3")
    database.initialize()
    return database


def _append(database: Database, action: str, metadata: dict[str, object]) -> str:
    with database.transaction() as connection:
        AuditRepository().append(connection, action=action, result="success", metadata=metadata)
    with database.connect() as connection:
        row = connection.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    return json.dumps(dict(row))


def _contract_allowlist() -> dict[str, frozenset[str]]:
    section = CONTRACT.read_text(encoding="utf-8").split("## 4.", 1)[1].split("\n## ", 1)[0]
    allowlist: dict[str, frozenset[str]] = {}
    for line in section.splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 3 or not cells[0].startswith("`"):
            continue
        action = cells[0].strip("`")
        # Parenthesised notes such as "(`login` or `upload`)" list values, not keys.
        keys_cell = re.sub(r"\([^)]*\)", "", cells[2])
        allowlist[action] = frozenset(re.findall(r"`([a-z0-9_]+)`", keys_cell))
    return allowlist


def test_allowlist_matches_the_contract_table() -> None:
    contract = _contract_allowlist()

    assert len(contract) >= 13
    assert contract == AUDIT_METADATA_ALLOWLIST


@pytest.mark.parametrize("action", sorted(AUDIT_METADATA_ALLOWLIST))
def test_secrets_passed_as_metadata_are_never_stored(database: Database, action: str) -> None:
    stored = _append(database, action, dict(SECRETS))

    for value in SECRETS.values():
        assert value not in stored


def test_unknown_action_keeps_no_metadata(database: Database) -> None:
    _append(database, "something.new", {"scope": "login", **SECRETS})

    with database.connect() as connection:
        row = connection.execute("SELECT metadata_json FROM audit_events").fetchone()
    assert row["metadata_json"] is None


def test_allowed_keys_are_kept_and_others_dropped(database: Database) -> None:
    _append(
        database,
        "access.denied",
        {"method": "GET", "path": "/admin/audit", "required_role": "admin", **SECRETS},
    )

    with database.connect() as connection:
        row = connection.execute("SELECT metadata_json FROM audit_events").fetchone()
    assert json.loads(row["metadata_json"]) == {
        "method": "GET",
        "path": "/admin/audit",
        "required_role": "admin",
    }


def test_action_without_allowed_keys_stores_null_metadata(database: Database) -> None:
    _append(database, "auth.login", {"password": SECRETS["password"]})

    with database.connect() as connection:
        row = connection.execute("SELECT metadata_json FROM audit_events").fetchone()
    assert row["metadata_json"] is None


def test_filter_metadata_handles_empty_input() -> None:
    assert filter_metadata("access.denied", None) == {}
    assert filter_metadata("access.denied", {}) == {}


def test_user_create_records_only_the_created_role(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")

    with app.state.database.connect() as connection:
        row = connection.execute(
            "SELECT metadata_json FROM audit_events WHERE action = 'user.create'"
        ).fetchone()
    assert json.loads(row["metadata_json"]) == {"created_role": "analyst"}
