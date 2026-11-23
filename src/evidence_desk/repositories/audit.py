"""Append-only audit persistence."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from evidence_desk.core.time import now_iso

# Per-action metadata allowlist (contracts/application.md §4, D-30). Any key not
# listed for an action is dropped before the event is written; an action that
# is not listed keeps no metadata at all. Secrets therefore never reach the log
# even if a caller passes them by mistake.
AUDIT_METADATA_ALLOWLIST: dict[str, frozenset[str]] = {
    "auth.login": frozenset(),
    "auth.logout": frozenset(),
    "auth.rate_limited": frozenset({"scope"}),
    "access.denied": frozenset({"method", "path", "required_role"}),
    "user.create": frozenset({"created_role"}),
    "case.create": frozenset(),
    "manifest.register": frozenset({"artifact_filename", "expected_sha256", "schema_version"}),
    "evidence.upload": frozenset(
        {
            "size_bytes",
            "actual_sha256",
            "expected_sha256",
            "manifest_id",
            "event_count",
            "duplicate_count",
            "quarantined_count",
        }
    ),
    "analysis.run": frozenset(
        {"analysis_result_id", "score", "threshold", "decision", "matched_rules"}
    ),
    "config.threshold.change": frozenset({"old_value", "new_value"}),
    "config.threshold.cancel": frozenset({"old_value", "proposed_value"}),
    "note.create": frozenset({"note_id", "length"}),
    "report.export": frozenset({"report_id", "content_hash"}),
}


def filter_metadata(action: str, metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Keep only the metadata keys allowed for ``action``."""
    if not metadata:
        return {}
    allowed = AUDIT_METADATA_ALLOWLIST.get(action, frozenset())
    return {key: value for key, value in metadata.items() if key in allowed}


@dataclass(frozen=True, slots=True)
class AuditEvent:
    id: int
    occurred_at: str
    actor_user_id: int | None
    actor_username: str | None
    role: str | None
    action: str
    target: str | None
    result: str
    reason: str | None
    correlation_id: str | None
    metadata_json: str | None


class AuditRepository:
    """Insert and read audit events. No update or delete methods exist."""

    def append(
        self,
        connection: sqlite3.Connection,
        *,
        action: str,
        result: str,
        actor_user_id: int | None = None,
        actor_username: str | None = None,
        role: str | None = None,
        target: str | None = None,
        reason: str | None = None,
        correlation_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        allowed_metadata = filter_metadata(action, metadata)
        metadata_json = (
            json.dumps(allowed_metadata, sort_keys=True, separators=(",", ":"))
            if allowed_metadata
            else None
        )
        cursor = connection.execute(
            """
            INSERT INTO audit_events (
                occurred_at, actor_user_id, actor_username, role, action,
                target, result, reason, correlation_id, metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso(),
                actor_user_id,
                actor_username,
                role,
                action,
                target,
                result,
                reason,
                correlation_id,
                metadata_json,
            ),
        )
        return int(cursor.lastrowid or 0)

    def list_recent(self, connection: sqlite3.Connection, *, limit: int = 100) -> list[AuditEvent]:
        bounded_limit = max(1, min(limit, 500))
        rows = connection.execute(
            """
            SELECT id, occurred_at, actor_user_id, actor_username, role, action,
                   target, result, reason, correlation_id, metadata_json
            FROM audit_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (bounded_limit,),
        ).fetchall()
        return [
            AuditEvent(
                id=int(row["id"]),
                occurred_at=str(row["occurred_at"]),
                actor_user_id=(
                    int(row["actor_user_id"]) if row["actor_user_id"] is not None else None
                ),
                actor_username=(
                    str(row["actor_username"]) if row["actor_username"] is not None else None
                ),
                role=str(row["role"]) if row["role"] is not None else None,
                action=str(row["action"]),
                target=str(row["target"]) if row["target"] is not None else None,
                result=str(row["result"]),
                reason=str(row["reason"]) if row["reason"] is not None else None,
                correlation_id=(
                    str(row["correlation_id"]) if row["correlation_id"] is not None else None
                ),
                metadata_json=(
                    str(row["metadata_json"]) if row["metadata_json"] is not None else None
                ),
            )
            for row in rows
        ]
