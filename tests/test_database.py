"""Database initialisation, migration, and schema contract tests."""

from __future__ import annotations

import sqlite3

import pytest

from evidence_desk.core.config import Settings
from evidence_desk.db.database import Database


def test_migrations_are_idempotent(settings: Settings) -> None:
    database = Database(settings.database_path)

    database.initialize()
    database.initialize()

    with database.connect() as connection:
        versions = [
            row["version"] for row in connection.execute("SELECT version FROM schema_migrations")
        ]
    assert versions == [1, 2]


def test_schema_contains_required_tables_and_defaults(settings: Settings) -> None:
    database = Database(settings.database_path)
    database.initialize()

    with database.connect() as connection:
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
            )
        }
        threshold = connection.execute(
            "SELECT value FROM settings WHERE key = 'score_threshold'"
        ).fetchone()

    assert {
        "analysis_results",
        "artifacts",
        "audit_events",
        "cases",
        "events",
        "evidence",
        "manifests",
        "notes",
        "reports",
        "rule_matches",
        "rules",
        "schema_migrations",
        "sessions",
        "settings",
        "users",
    }.issubset(tables)
    assert threshold["value"] == "5"


def test_foreign_keys_are_enforced(settings: Settings) -> None:
    database = Database(settings.database_path)
    database.initialize()

    with pytest.raises(sqlite3.IntegrityError), database.transaction() as connection:
        connection.execute(
            """
                INSERT INTO sessions (user_id, token_hash, created_at, expires_at)
                VALUES (999, ?, '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z')
                """,
            ("a" * 64,),
        )
