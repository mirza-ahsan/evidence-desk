"""SQLite connection management and migration execution."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from evidence_desk.core.time import now_iso

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


class Database:
    """Owns the SQLite file and applies versioned SQL migrations.

    A connection is created per unit of work. Repositories receive that
    connection explicitly, keeping transaction boundaries in the service layer.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        if str(self.path) != ":memory:":
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
        return connection

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a read connection; the caller does not need to commit."""
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Open a write transaction that commits on success and rolls back on failure."""
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def ping(self) -> None:
        """Raise if the database cannot answer a trivial query (readiness check)."""
        with self.connect() as connection:
            connection.execute("SELECT 1").fetchone()

    def initialize(self) -> None:
        """Create runtime directories and apply all pending migrations."""
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            self._apply_migrations(connection)

    def _apply_migrations(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
            """
        )
        applied = {
            int(row["version"])
            for row in connection.execute("SELECT version FROM schema_migrations").fetchall()
        }

        for migration in sorted(MIGRATIONS_DIR.glob("[0-9][0-9][0-9][0-9]_*.sql")):
            version = int(migration.name.split("_", maxsplit=1)[0])
            if version in applied:
                continue
            script = migration.read_text(encoding="utf-8")
            applied_at = now_iso().replace("'", "''")
            # executescript commits any open transaction, so the migration and
            # its version record are wrapped in one explicit SQLite transaction.
            connection.executescript(
                "BEGIN IMMEDIATE;\n"
                f"{script}\n"
                "INSERT INTO schema_migrations (version, applied_at) "
                f"VALUES ({version}, '{applied_at}');\n"
                "COMMIT;\n"
            )
