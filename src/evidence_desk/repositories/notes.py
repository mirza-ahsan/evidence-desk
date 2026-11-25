"""Case note persistence (D-32). Notes are append-only: no update or delete."""

from __future__ import annotations

import sqlite3


def insert_note(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    author_id: int,
    body: str,
    created_at: str,
) -> int:
    cursor = connection.execute(
        "INSERT INTO notes (case_id, author_id, body, created_at) VALUES (?, ?, ?, ?)",
        (case_id, author_id, body, created_at),
    )
    return int(cursor.lastrowid or 0)


def list_case_notes(connection: sqlite3.Connection, case_id: int) -> list[sqlite3.Row]:
    """Notes for one case, oldest first, each with its author's username."""
    return connection.execute(
        """SELECT notes.id, notes.body, notes.created_at, users.username AS author_username
           FROM notes JOIN users ON users.id = notes.author_id
           WHERE notes.case_id = ?
           ORDER BY notes.id ASC""",
        (case_id,),
    ).fetchall()
