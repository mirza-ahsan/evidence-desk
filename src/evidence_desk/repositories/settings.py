"""Application settings stored in the ``settings`` key/value table."""

from __future__ import annotations

import sqlite3

SCORE_THRESHOLD_KEY = "score_threshold"
MIN_SCORE_THRESHOLD = 1
MAX_SCORE_THRESHOLD = 50


def get_score_threshold(connection: sqlite3.Connection) -> int:
    """Return the stored threshold. Migration 0001 seeds it, so absence is a fault."""
    row = connection.execute(
        "SELECT value FROM settings WHERE key = ?", (SCORE_THRESHOLD_KEY,)
    ).fetchone()
    if row is None:
        raise LookupError("score_threshold setting is missing")
    return int(str(row["value"]))


def set_score_threshold(
    connection: sqlite3.Connection,
    value: int,
    *,
    updated_by: int | None,
    timestamp: str,
) -> None:
    """Store a new threshold. Range validation with user-facing errors belongs to services;
    this guard only stops an out-of-range value from ever reaching the table."""
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not MIN_SCORE_THRESHOLD <= value <= MAX_SCORE_THRESHOLD
    ):
        raise ValueError(
            "score_threshold must be an integer from "
            f"{MIN_SCORE_THRESHOLD} to {MAX_SCORE_THRESHOLD}"
        )
    connection.execute(
        """
        INSERT INTO settings (key, value, updated_at, updated_by)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at,
            updated_by = excluded.updated_by
        """,
        (SCORE_THRESHOLD_KEY, str(value), timestamp, updated_by),
    )


def compare_and_set_score_threshold(
    connection: sqlite3.Connection,
    *,
    expected: int,
    value: int,
    updated_by: int | None,
    timestamp: str,
) -> bool:
    """Store ``value`` only if the stored threshold still equals ``expected``.

    The check and the write are one statement, so a change made by another
    request between review and confirm cannot be overwritten (D-24). Returns
    False, and writes nothing, when the stored value differs.
    """
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not MIN_SCORE_THRESHOLD <= value <= MAX_SCORE_THRESHOLD
    ):
        raise ValueError(
            "score_threshold must be an integer from "
            f"{MIN_SCORE_THRESHOLD} to {MAX_SCORE_THRESHOLD}"
        )
    cursor = connection.execute(
        """
        UPDATE settings
        SET value = ?, updated_at = ?, updated_by = ?
        WHERE key = ? AND CAST(value AS INTEGER) = ?
        """,
        (str(value), timestamp, updated_by, SCORE_THRESHOLD_KEY, expected),
    )
    return cursor.rowcount == 1
