"""Case persistence. Analyst lookups always filter by owner in SQL (D-25)."""

from __future__ import annotations

import sqlite3

_HEADER_SELECT = """SELECT cases.id, cases.case_number, cases.title, cases.status,
                           cases.examiner, cases.source, cases.created_at,
                           cases.created_by AS owner_id, users.username AS owner_username
                    FROM cases LEFT JOIN users ON users.id = cases.created_by"""


def list_cases(connection: sqlite3.Connection, owner_id: int) -> list[sqlite3.Row]:
    return connection.execute(
        """SELECT cases.case_number, cases.title, cases.status, cases.created_at,
                  (SELECT COUNT(*) FROM manifests WHERE case_id = cases.id) AS manifest_count
           FROM cases WHERE created_by = ? ORDER BY cases.id DESC""",
        (owner_id,),
    ).fetchall()


def list_all_cases(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    """Header columns only for every case: the Admin register (D-25)."""
    return connection.execute(
        """SELECT cases.case_number, cases.title, users.username AS owner_username,
                  cases.status, cases.created_at,
                  (SELECT COUNT(*) FROM manifests WHERE case_id = cases.id) AS manifest_count
           FROM cases LEFT JOIN users ON users.id = cases.created_by
           ORDER BY cases.id DESC"""
    ).fetchall()


def find_case(
    connection: sqlite3.Connection, owner_id: int, case_number: str
) -> sqlite3.Row | None:
    """Find a case only if ``owner_id`` owns it."""
    row: sqlite3.Row | None = connection.execute(
        _HEADER_SELECT + " WHERE cases.created_by = ? AND cases.case_number = ?",
        (owner_id, case_number),
    ).fetchone()
    return row


def find_any_case(connection: sqlite3.Connection, case_number: str) -> sqlite3.Row | None:
    """Find a case without an owner filter. Only for Admin header views."""
    row: sqlite3.Row | None = connection.execute(
        _HEADER_SELECT + " WHERE cases.case_number = ?",
        (case_number,),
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


def set_case_status(
    connection: sqlite3.Connection, case_id: int, status: str, *, timestamp: str
) -> None:
    """Set a case's status; the column CHECK limits it to open, reviewing or closed."""
    connection.execute(
        "UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
        (status, timestamp, case_id),
    )
