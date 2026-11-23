"""Versioned rule persistence (D-19). Existing rule rows are never updated."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

from evidence_desk.engine.catalogue import CatalogueRule
from evidence_desk.repositories._rows import dump_array, load_str_tuple, opt_str


@dataclass(frozen=True, slots=True)
class RuleRecord:
    id: int
    code: str
    name: str
    version: int
    weight: int
    event_types: tuple[str, ...]
    fields: tuple[str, ...]
    keywords: tuple[str, ...]
    description: str | None
    is_enabled: bool


def insert_missing_rules(
    connection: sqlite3.Connection,
    rules: Sequence[CatalogueRule],
    *,
    timestamp: str,
) -> int:
    """Insert each ``(code, version)`` not yet stored and return how many were added.

    Existing rows are left untouched. A new ``(code, version)`` whose ``(name, version)``
    already belongs to another rule raises ``sqlite3.IntegrityError``.
    """
    inserted = 0
    for rule in rules:
        cursor = connection.execute(
            """
            INSERT INTO rules (
                code, name, version, weight, keywords_json, event_types_json, fields_json,
                description, is_enabled, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT (code, version) DO NOTHING
            """,
            (
                rule.code,
                rule.name,
                rule.version,
                rule.weight,
                dump_array(rule.keywords),
                dump_array(rule.event_types),
                dump_array(rule.fields),
                rule.description,
                timestamp,
                timestamp,
            ),
        )
        inserted += cursor.rowcount if cursor.rowcount > 0 else 0
    return inserted


def list_active_rules(connection: sqlite3.Connection) -> list[RuleRecord]:
    """Return the highest enabled version of each rule code, ordered by code."""
    rows = connection.execute(
        """
        SELECT r.id, r.code, r.name, r.version, r.weight, r.keywords_json,
               r.event_types_json, r.fields_json, r.description, r.is_enabled
        FROM rules AS r
        WHERE r.is_enabled = 1
          AND r.code IS NOT NULL
          AND r.version = (
              SELECT MAX(latest.version) FROM rules AS latest
              WHERE latest.code = r.code AND latest.is_enabled = 1
          )
        ORDER BY r.code
        """
    ).fetchall()
    return [
        RuleRecord(
            id=int(row["id"]),
            code=str(row["code"]),
            name=str(row["name"]),
            version=int(row["version"]),
            weight=int(row["weight"]),
            event_types=load_str_tuple(str(row["event_types_json"])),
            fields=load_str_tuple(str(row["fields_json"])),
            keywords=load_str_tuple(str(row["keywords_json"])),
            description=opt_str(row["description"]),
            is_enabled=bool(row["is_enabled"]),
        )
        for row in rows
    ]
