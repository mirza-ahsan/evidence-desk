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
    "csrf.rejected": frozenset({"method", "path"}),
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
            f"""
            SELECT {_AUDIT_COLUMNS}
            FROM audit_events
            ORDER BY id DESC
            LIMIT ?
            """,  # noqa: S608 - fixed column list only; values are bound
            (bounded_limit,),
        ).fetchall()
        return [_to_event(row) for row in rows]

    def count_filtered(self, connection: sqlite3.Connection, filters: AuditFilters) -> int:
        where, params = _where_clause(filters)
        row = connection.execute(
            f"SELECT COUNT(*) AS total FROM audit_events {where}",  # noqa: S608 - see _where_clause
            params,
        ).fetchone()
        return int(row["total"])

    def list_filtered(
        self,
        connection: sqlite3.Connection,
        filters: AuditFilters,
        *,
        limit: int,
        offset: int,
    ) -> list[AuditEvent]:
        """Return one page of events matching ``filters``, newest first."""
        where, params = _where_clause(filters)
        rows = connection.execute(
            f"""
            SELECT {_AUDIT_COLUMNS}
            FROM audit_events
            {where}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,  # noqa: S608 - fixed columns and placeholders; values are bound
            (*params, max(1, min(limit, 500)), max(0, offset)),
        ).fetchall()
        return [_to_event(row) for row in rows]


# Only fixed column names and placeholders are interpolated into SQL below;
# every filter value is bound as a parameter.
_AUDIT_COLUMNS = (
    "id, occurred_at, actor_user_id, actor_username, role, action, "
    "target, result, reason, correlation_id, metadata_json"
)


@dataclass(frozen=True, slots=True)
class AuditFilters:
    """Already-validated audit view filters; None means "any"."""

    action: str | None = None
    result: str | None = None
    actor: str | None = None


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where_clause(filters: AuditFilters) -> tuple[str, tuple[str, ...]]:
    conditions: list[str] = []
    params: list[str] = []
    if filters.action is not None:
        conditions.append("action = ?")
        params.append(filters.action)
    if filters.result is not None:
        conditions.append("result = ?")
        params.append(filters.result)
    if filters.actor is not None:
        conditions.append("actor_username LIKE ? ESCAPE '\\'")
        params.append(f"%{_escape_like(filters.actor)}%")
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    return where, tuple(params)


def _optional_int(value: Any) -> int | None:
    return int(value) if value is not None else None


def _optional_str(value: Any) -> str | None:
    return str(value) if value is not None else None


def _to_event(row: sqlite3.Row) -> AuditEvent:
    return AuditEvent(
        id=int(row["id"]),
        occurred_at=str(row["occurred_at"]),
        actor_user_id=_optional_int(row["actor_user_id"]),
        actor_username=_optional_str(row["actor_username"]),
        role=_optional_str(row["role"]),
        action=str(row["action"]),
        target=_optional_str(row["target"]),
        result=str(row["result"]),
        reason=_optional_str(row["reason"]),
        correlation_id=_optional_str(row["correlation_id"]),
        metadata_json=_optional_str(row["metadata_json"]),
    )
