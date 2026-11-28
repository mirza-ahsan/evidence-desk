"""Migration 0002 (application.md §5): ordering, upgrade of a 0001 DB, and constraints."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from evidence_desk.db.database import MIGRATIONS_DIR, Database

TS = "2026-01-01T00:00:00.000000Z"


def _columns(connection: sqlite3.Connection, table: str) -> dict[str, sqlite3.Row]:
    return {
        str(row["name"]): row
        for row in connection.execute(f"PRAGMA table_info({table})")  # noqa: S608 - test-only
    }


def _seed_case(connection: sqlite3.Connection) -> int:
    connection.execute(
        "INSERT INTO users (username, password_hash, role, created_at, updated_at) "
        "VALUES ('analyst', 'x', 'analyst', ?, ?)",
        (TS, TS),
    )
    cursor = connection.execute(
        "INSERT INTO cases (case_number, title, examiner, created_by, created_at, updated_at) "
        "VALUES ('EDC-1', 'Case', 'Examiner', 1, ?, ?)",
        (TS, TS),
    )
    return int(cursor.lastrowid or 0)


def _insert_evidence(
    connection: sqlite3.Connection, case_id: int, stored: str, status: str
) -> None:
    connection.execute(
        "INSERT INTO evidence (case_id, original_filename, stored_filename, size_bytes, "
        "verification_status, created_at) VALUES (?, 'a.json', ?, 1, ?, ?)",
        (case_id, stored, status, TS),
    )


def test_migration_files_are_numbered_in_order() -> None:
    names = sorted(path.name for path in MIGRATIONS_DIR.glob("[0-9][0-9][0-9][0-9]_*.sql"))
    assert names == ["0001_initial.sql", "0002_analysis_contracts.sql"]


def test_fresh_db_applies_both_migrations_in_order(tmp_path: Path) -> None:
    database = Database(tmp_path / "fresh.sqlite3")
    database.initialize()

    with database.connect() as connection:
        versions = [
            int(row["version"])
            for row in connection.execute("SELECT version FROM schema_migrations ORDER BY rowid")
        ]
        tables = {
            str(row["name"])
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        indexes = {
            str(row["name"])
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
        }
        rules = _columns(connection, "rules")
        matches = _columns(connection, "rule_matches")
        results = _columns(connection, "analysis_results")
        events = _columns(connection, "events")
        threshold = connection.execute(
            "SELECT value FROM settings WHERE key = 'score_threshold'"
        ).fetchone()

    assert versions == [1, 2]
    assert {"skipped_records", "field_warnings"} <= tables
    assert {
        "ux_rules_code_version",
        "ux_evidence_one_verified",
        "idx_skipped_records_case_id",
    } <= indexes
    assert {"code", "event_types_json", "fields_json", "description"} <= set(rules)
    assert rules["event_types_json"]["notnull"] == 1
    assert rules["event_types_json"]["dflt_value"] == """'["visit","download","bookmark"]'"""
    assert rules["fields_json"]["dflt_value"] == """'["url","title"]'"""
    assert {"rule_code", "matched_event_ids_json"} <= set(matches)
    assert matches["matched_event_ids_json"]["dflt_value"] == "'[]'"
    assert {"evaluated_rules_json", "run_by"} <= set(results)
    assert {"evidence_id", "record_index", "source_record_id", "filename", "folder"} <= set(events)
    assert events["record_index"]["notnull"] == 1
    assert threshold["value"] == "5"


def test_0002_upgrades_an_existing_0001_database(tmp_path: Path) -> None:
    """A DB created by 0001 alone keeps its rows and gains the 0002 defaults."""
    path = tmp_path / "legacy.sqlite3"
    raw = sqlite3.connect(path)
    raw.execute(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    raw.executescript((MIGRATIONS_DIR / "0001_initial.sql").read_text(encoding="utf-8"))
    with raw:
        raw.execute("INSERT INTO schema_migrations VALUES (1, ?)", (TS,))
        raw.execute(
            "INSERT INTO rules (name, version, weight, keywords_json, created_at, updated_at) "
            "VALUES ('Legacy', 1, 1, '[\"x\"]', ?, ?)",
            (TS, TS),
        )
    raw.close()

    database = Database(path)
    database.initialize()

    with database.connect() as connection:
        versions = [
            int(r["version"]) for r in connection.execute("SELECT version FROM schema_migrations")
        ]
        legacy = connection.execute(
            "SELECT code, event_types_json, fields_json FROM rules WHERE name = 'Legacy'"
        ).fetchone()
    assert versions == [1, 2]
    assert legacy["code"] is None
    assert legacy["event_types_json"] == '["visit","download","bookmark"]'
    assert legacy["fields_json"] == '["url","title"]'


def test_partial_unique_index_rejects_second_verified_evidence(tmp_path: Path) -> None:
    database = Database(tmp_path / "evidence.sqlite3")
    database.initialize()

    with database.transaction() as connection:
        case_id = _seed_case(connection)
        _insert_evidence(connection, case_id, "rejected-1.json", "rejected")
        _insert_evidence(connection, case_id, "rejected-2.json", "rejected")
        _insert_evidence(connection, case_id, "verified-1.json", "verified")

    with (
        pytest.raises(sqlite3.IntegrityError, match="UNIQUE"),
        database.transaction() as connection,
    ):
        _insert_evidence(connection, case_id, "verified-2.json", "verified")

    with database.connect() as connection:
        counts = dict(
            connection.execute(
                "SELECT verification_status, COUNT(*) FROM evidence GROUP BY verification_status"
            ).fetchall()
        )
    assert counts == {"rejected": 2, "verified": 1}


def test_rule_code_version_is_unique(tmp_path: Path) -> None:
    database = Database(tmp_path / "rules.sqlite3")
    database.initialize()
    insert = (
        "INSERT INTO rules (code, name, version, weight, keywords_json, created_at, updated_at) "
        "VALUES ('R-X', ?, 1, 1, '[\"x\"]', ?, ?)"
    )
    with database.transaction() as connection:
        connection.execute(insert, ("First", TS, TS))
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as connection:
        connection.execute(insert, ("Second", TS, TS))


def test_skipped_records_and_warnings_cascade_with_case(tmp_path: Path) -> None:
    database = Database(tmp_path / "cascade.sqlite3")
    database.initialize()
    with database.transaction() as connection:
        case_id = _seed_case(connection)
        _insert_evidence(connection, case_id, "v.json", "verified")
        connection.execute(
            "INSERT INTO skipped_records (case_id, evidence_id, record_index, reason_code, "
            "created_at) VALUES (?, 1, 0, 'MISSING_URL', ?)",
            (case_id, TS),
        )
        connection.execute(
            "INSERT INTO field_warnings (case_id, evidence_id, record_index, field, "
            "reason_code, created_at) VALUES (?, 1, 1, 'title', 'INVALID_OPTIONAL_FIELD', ?)",
            (case_id, TS),
        )
        connection.execute("DELETE FROM cases WHERE id = ?", (case_id,))

    with database.connect() as connection:
        skipped = connection.execute("SELECT COUNT(*) FROM skipped_records").fetchone()[0]
        warnings = connection.execute("SELECT COUNT(*) FROM field_warnings").fetchone()[0]
    assert (skipped, warnings) == (0, 0)
