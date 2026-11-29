"""User persistence."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from evidence_desk.core.time import now_iso


@dataclass(frozen=True, slots=True)
class UserRecord:
    id: int
    username: str
    password_hash: str
    role: str
    is_active: bool
    created_at: str


class UserRepository:
    """SQL access for the users table. Transactions belong to the caller."""

    _COLUMNS = "id, username, password_hash, role, is_active, created_at"

    def get_by_username(self, connection: sqlite3.Connection, username: str) -> UserRecord | None:
        row = connection.execute(
            f"SELECT {self._COLUMNS} FROM users WHERE username = ?",  # noqa: S608 - fixed columns
            (username,),
        ).fetchone()
        return self._to_record(row) if row is not None else None

    def get_by_id(self, connection: sqlite3.Connection, user_id: int) -> UserRecord | None:
        row = connection.execute(
            f"SELECT {self._COLUMNS} FROM users WHERE id = ?",  # noqa: S608 - fixed columns
            (user_id,),
        ).fetchone()
        return self._to_record(row) if row is not None else None

    def create(
        self,
        connection: sqlite3.Connection,
        *,
        username: str,
        password_hash: str,
        role: str,
    ) -> UserRecord:
        timestamp = now_iso()
        cursor = connection.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, password_hash, role, timestamp, timestamp),
        )
        user_id = int(cursor.lastrowid or 0)
        created = self.get_by_id(connection, user_id)
        if created is None:
            raise RuntimeError("user insert did not produce a readable row")
        return created

    def list_all(self, connection: sqlite3.Connection) -> list[UserRecord]:
        rows = connection.execute(
            f"SELECT {self._COLUMNS} FROM users ORDER BY username COLLATE NOCASE"  # noqa: S608
        ).fetchall()
        return [self._to_record(row) for row in rows]

    def update_password_hash(
        self, connection: sqlite3.Connection, user_id: int, password_hash: str
    ) -> None:
        connection.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (password_hash, now_iso(), user_id),
        )

    def set_active(self, connection: sqlite3.Connection, user_id: int, *, active: bool) -> None:
        connection.execute(
            "UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?",
            (1 if active else 0, now_iso(), user_id),
        )

    def update_username(
        self, connection: sqlite3.Connection, user_id: int, username: str
    ) -> None:
        connection.execute(
            "UPDATE users SET username = ?, updated_at = ? WHERE id = ?",
            (username, now_iso(), user_id),
        )

    def promote(self, connection: sqlite3.Connection, user_id: int) -> None:
        connection.execute(
            "UPDATE users SET role = 'admin', updated_at = ? WHERE id = ?",
            (now_iso(), user_id),
        )

    def count(self, connection: sqlite3.Connection) -> int:
        row = connection.execute("SELECT COUNT(*) AS count FROM users").fetchone()
        return int(row["count"]) if row is not None else 0

    @staticmethod
    def _to_record(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            id=int(row["id"]),
            username=str(row["username"]),
            password_hash=str(row["password_hash"]),
            role=str(row["role"]),
            is_active=bool(row["is_active"]),
            created_at=str(row["created_at"]),
        )
