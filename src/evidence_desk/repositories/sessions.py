"""Session persistence. Only token hashes are stored."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from evidence_desk.core.time import now_iso


@dataclass(frozen=True, slots=True)
class SessionRecord:
    id: int
    user_id: int
    token_hash: str
    created_at: str
    expires_at: str
    revoked_at: str | None


class SessionRepository:
    """SQL access for server-side sessions."""

    def create(
        self,
        connection: sqlite3.Connection,
        *,
        user_id: int,
        token_hash: str,
        expires_at: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> int:
        cursor = connection.execute(
            """
            INSERT INTO sessions (
                user_id, token_hash, created_at, expires_at, ip_address, user_agent
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, token_hash, now_iso(), expires_at, ip_address, user_agent),
        )
        return int(cursor.lastrowid or 0)

    def get_active_by_token_hash(
        self, connection: sqlite3.Connection, token_hash: str
    ) -> SessionRecord | None:
        row = connection.execute(
            """
            SELECT id, user_id, token_hash, created_at, expires_at, revoked_at
            FROM sessions
            WHERE token_hash = ?
              AND revoked_at IS NULL
              AND expires_at > ?
            """,
            (token_hash, now_iso()),
        ).fetchone()
        if row is None:
            return None
        return SessionRecord(
            id=int(row["id"]),
            user_id=int(row["user_id"]),
            token_hash=str(row["token_hash"]),
            created_at=str(row["created_at"]),
            expires_at=str(row["expires_at"]),
            revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
        )

    def revoke(self, connection: sqlite3.Connection, token_hash: str) -> None:
        connection.execute(
            "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
            (now_iso(), token_hash),
        )

    def revoke_all_for_user(self, connection: sqlite3.Connection, user_id: int) -> int:
        cursor = connection.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now_iso(), user_id),
        )
        return int(cursor.rowcount if cursor.rowcount > 0 else 0)

    def delete_expired(self, connection: sqlite3.Connection) -> int:
        cursor = connection.execute(
            "DELETE FROM sessions WHERE expires_at <= ? OR revoked_at IS NOT NULL",
            (now_iso(),),
        )
        return int(cursor.rowcount if cursor.rowcount > 0 else 0)
