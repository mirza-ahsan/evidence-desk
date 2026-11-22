"""Case-scoped reference digest persistence."""

from __future__ import annotations

import sqlite3


def list_case_manifests(connection: sqlite3.Connection, case_id: int) -> list[sqlite3.Row]:
    return connection.execute(
        """SELECT artifact_filename, expected_sha256, schema_version
           FROM manifests WHERE case_id = ? ORDER BY artifact_filename""",
        (case_id,),
    ).fetchall()
