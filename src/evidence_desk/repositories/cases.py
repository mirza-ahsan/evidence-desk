"""Persistence for cases visible to their creator."""

from __future__ import annotations

import sqlite3


def list_cases(connection: sqlite3.Connection, owner_id: int) -> list[sqlite3.Row]:
    return connection.execute(
        """SELECT cases.case_number, cases.title, cases.status, cases.created_at,
                  (SELECT COUNT(*) FROM manifests WHERE case_id = cases.id) AS manifest_count
           FROM cases WHERE created_by = ? ORDER BY cases.id DESC""",
        (owner_id,),
    ).fetchall()


def find_case(
    connection: sqlite3.Connection, owner_id: int, case_number: str
) -> sqlite3.Row | None:
    row: sqlite3.Row | None = connection.execute(
        """SELECT id, case_number, title, status, examiner, source, created_at FROM cases
           WHERE created_by = ? AND case_number = ?""",
        (owner_id, case_number),
    ).fetchone()
    return row


def insert_case(
    connection: sqlite3.Connection,
    *,
    case_number: str,
    title: str,
    examiner: str,
    owner_id: int,
    timestamp: str,
) -> None:
    connection.execute(
        """INSERT INTO cases (case_number, title, examiner, created_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (case_number, title, examiner, owner_id, timestamp, timestamp),
    )
