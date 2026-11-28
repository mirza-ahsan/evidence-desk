"""Exported report persistence (FR-7, D-33)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from evidence_desk.repositories._rows import opt_int


@dataclass(frozen=True, slots=True)
class ReportRecord:
    id: int
    case_id: int
    content_hash: str
    generated_by: int | None
    generated_at: str
    content: str


def insert_report(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    content_hash: str,
    generated_by: int | None,
    generated_at: str,
    content: str,
) -> int:
    """Insert an exported report row and return its ID."""
    cursor = connection.execute(
        """
        INSERT INTO reports (case_id, content_hash, generated_by, generated_at, content)
        VALUES (?, ?, ?, ?, ?)
        """,
        (case_id, content_hash, generated_by, generated_at, content),
    )
    return int(cursor.lastrowid or 0)


def list_reports(connection: sqlite3.Connection, case_id: int) -> list[ReportRecord]:
    """Return every exported report for one case, oldest first."""
    rows = connection.execute(
        """
        SELECT id, case_id, content_hash, generated_by, generated_at, content
        FROM reports
        WHERE case_id = ?
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    return [
        ReportRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            content_hash=str(row["content_hash"]),
            generated_by=opt_int(row["generated_by"]),
            generated_at=str(row["generated_at"]),
            content=str(row["content"]),
        )
        for row in rows
    ]
