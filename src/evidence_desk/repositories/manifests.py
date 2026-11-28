"""Case-scoped reference digest persistence."""

from __future__ import annotations

import sqlite3


def list_case_manifests(connection: sqlite3.Connection, case_id: int) -> list[sqlite3.Row]:
    return connection.execute(
        """SELECT id, artifact_filename, expected_sha256, schema_version, created_at
           FROM manifests WHERE case_id = ? ORDER BY artifact_filename""",
        (case_id,),
    ).fetchall()


def find_case_manifest(
    connection: sqlite3.Connection, case_id: int, manifest_id: int
) -> sqlite3.Row | None:
    """Return a manifest only if it belongs to ``case_id`` (D-11)."""
    row: sqlite3.Row | None = connection.execute(
        """SELECT id, artifact_filename, expected_sha256 FROM manifests
           WHERE id = ? AND case_id = ?""",
        (manifest_id, case_id),
    ).fetchone()
    return row


def find_case_id(connection: sqlite3.Connection, case_number: str) -> int | None:
    row = connection.execute(
        "SELECT id FROM cases WHERE case_number = ?", (case_number,)
    ).fetchone()
    return None if row is None else int(row["id"])


def find_reference(
    connection: sqlite3.Connection, case_id: int, artifact_filename: str
) -> tuple[str, str, str] | None:
    """Return ``(schema_version, expected_sha256, metadata_json)`` for a registered name."""
    row = connection.execute(
        """SELECT schema_version, expected_sha256, metadata_json FROM manifests
           WHERE case_id = ? AND artifact_filename = ?""",
        (case_id, artifact_filename),
    ).fetchone()
    if row is None:
        return None
    return (str(row[0]), str(row[1]), str(row[2]))


def insert_manifest(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    artifact_filename: str,
    schema_version: str,
    expected_sha256: str,
    metadata_json: str,
    created_by: int | None,
    timestamp: str,
) -> None:
    connection.execute(
        """INSERT INTO manifests
           (case_id, artifact_filename, schema_version, expected_sha256, metadata_json,
            created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            case_id,
            artifact_filename,
            schema_version,
            expected_sha256,
            metadata_json,
            created_by,
            timestamp,
        ),
    )
