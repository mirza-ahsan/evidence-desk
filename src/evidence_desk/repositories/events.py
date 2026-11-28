"""Artifact and timeline-event persistence."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from evidence_desk.repositories._rows import opt_int, opt_str

ArtifactKind = Literal["history", "downloads", "bookmarks"]
EventType = Literal["visit", "download", "bookmark"]


@dataclass(frozen=True, slots=True)
class NewEvent:
    """An event ready to insert. ``dedupe_key`` is the D-15 fingerprint.

    ``source_fields`` holds type-specific fields that have no column (for a
    download: ``mime_type``, ``size_bytes`` and ``state``). It is stored in
    ``events.source_fields_json`` as a JSON object with sorted keys
    (artifact-and-manifest.md §5); ``None`` stores SQL NULL.
    """

    case_id: int
    evidence_id: int
    artifact_id: int
    event_type: EventType
    url: str
    title: str | None
    filename: str | None
    folder: str | None
    raw_time: str
    event_time_utc: str
    dedupe_key: str
    record_index: int
    source_record_id: str | None
    created_at: str
    source_fields: Mapping[str, object] | None = None


@dataclass(frozen=True, slots=True)
class EventRecord:
    id: int
    case_id: int
    evidence_id: int | None
    artifact_id: int
    event_type: str
    url: str
    title: str | None
    filename: str | None
    folder: str | None
    raw_time: str
    event_time_utc: str
    dedupe_key: str
    record_index: int
    source_record_id: str | None
    source_fields_json: str | None = None


def dump_source_fields(fields: Mapping[str, object] | None) -> str | None:
    """Serialize type-specific fields as a compact JSON object with sorted keys."""
    if fields is None:
        return None
    return json.dumps(dict(fields), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def insert_artifact(
    connection: sqlite3.Connection,
    *,
    evidence_id: int,
    source_format: str,
    artifact_kind: ArtifactKind,
    parsed_at: str,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO artifacts (evidence_id, source_format, artifact_kind, parsed_at)
        VALUES (?, ?, ?, ?)
        """,
        (evidence_id, source_format, artifact_kind, parsed_at),
    )
    return int(cursor.lastrowid or 0)


def insert_events(connection: sqlite3.Connection, events: Sequence[NewEvent]) -> list[int]:
    """Insert events in order and return their DB IDs in the same order."""
    ids: list[int] = []
    for event in events:
        cursor = connection.execute(
            """
            INSERT INTO events (
                case_id, evidence_id, artifact_id, event_type, url, title, filename, folder,
                raw_time, event_time_utc, dedupe_key, record_index, source_record_id,
                source_fields_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.case_id,
                event.evidence_id,
                event.artifact_id,
                event.event_type,
                event.url,
                event.title,
                event.filename,
                event.folder,
                event.raw_time,
                event.event_time_utc,
                event.dedupe_key,
                event.record_index,
                event.source_record_id,
                dump_source_fields(event.source_fields),
                event.created_at,
            ),
        )
        ids.append(int(cursor.lastrowid or 0))
    return ids


_EVENT_SELECT = """
    SELECT id, case_id, evidence_id, artifact_id, event_type, url, title, filename,
           folder, raw_time, event_time_utc, dedupe_key, record_index, source_record_id,
           source_fields_json
    FROM events
"""
# Ratified in artifact-and-manifest.md §5.
# D-16 leaves the type ranking unspecified. Keep the existing
# stored type string order (bookmark < download < visit) and ID tie-breaker.
_EVENT_ORDER = " ORDER BY event_time_utc, event_type, url, record_index, id"
_TIMELINE_WHERE = """
    WHERE case_id = :case_id
      AND (:event_type IS NULL OR event_type = :event_type)
      AND (:date_from IS NULL OR substr(event_time_utc, 1, 10) >= :date_from)
      AND (:date_to IS NULL OR substr(event_time_utc, 1, 10) <= :date_to)
      AND (:matched IS NULL OR id IN (SELECT value FROM json_each(:matched)))
      AND (:pattern IS NULL OR EXISTS (
          SELECT 1
          FROM (SELECT url AS value UNION ALL SELECT title
                UNION ALL SELECT filename UNION ALL SELECT folder)
          -- LIKE treats NUL as end-of-text. Use a literal substring test for those values.
          WHERE CASE WHEN instr(value, char(0)) OR instr(:needle, char(0))
              THEN instr(casefold(coalesce(value, '')), :needle) > 0
              ELSE casefold(coalesce(value, '')) LIKE :pattern ESCAPE '!'
          END
      ))
"""


@dataclass(frozen=True, slots=True)
class EventFilters:
    event_type: str | None = None
    q: str = ""
    date_from: str | None = None
    date_to: str | None = None
    matched_only: bool = False


@dataclass(frozen=True, slots=True)
class EventPage:
    rows: list[EventRecord]
    number: int
    page_count: int


def list_events_for_case(connection: sqlite3.Connection, case_id: int) -> list[EventRecord]:
    """Return all stored events in D-16 timeline order."""
    rows = connection.execute(
        _EVENT_SELECT + " WHERE case_id = ?" + _EVENT_ORDER, (case_id,)
    ).fetchall()
    return _event_records(rows)


def list_events_by_id(
    connection: sqlite3.Connection, case_id: int, event_ids: Sequence[int]
) -> list[EventRecord]:
    if not event_ids:
        return []
    rows = connection.execute(
        _EVENT_SELECT + " WHERE case_id = ? AND id IN (SELECT value FROM json_each(?))",  # noqa: S608
        (case_id, json.dumps(event_ids)),
    ).fetchall()
    return _event_records(rows)


def list_timeline_page(
    connection: sqlite3.Connection,
    case_id: int,
    filters: EventFilters,
    matched_ids: Sequence[int],
    *,
    page: int,
    page_size: int,
) -> EventPage:
    """Filter and paginate in SQL. The caller holds a read snapshot."""
    connection.create_function("casefold", 1, str.casefold, deterministic=True)
    needle = filters.q.casefold()
    escaped = needle.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    params: dict[str, str | int | None] = {
        "case_id": case_id,
        "event_type": filters.event_type,
        "date_from": filters.date_from,
        "date_to": filters.date_to,
        "matched": json.dumps(matched_ids) if filters.matched_only else None,
        "needle": needle,
        "pattern": f"%{escaped}%" if escaped else None,
    }
    count = connection.execute(
        "SELECT COUNT(*) FROM events" + _TIMELINE_WHERE,  # noqa: S608
        params,
    ).fetchone()[0]
    page_count = max(1, (count + page_size - 1) // page_size)
    number = min(page, page_count)
    params.update(limit=page_size, offset=(number - 1) * page_size)
    rows = connection.execute(
        _EVENT_SELECT + _TIMELINE_WHERE + _EVENT_ORDER + " LIMIT :limit OFFSET :offset", params
    ).fetchall()
    return EventPage(_event_records(rows), number, page_count)


def _event_records(rows: Sequence[sqlite3.Row]) -> list[EventRecord]:
    return [
        EventRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            evidence_id=opt_int(row["evidence_id"]),
            artifact_id=int(row["artifact_id"]),
            event_type=str(row["event_type"]),
            url=str(row["url"]),
            title=opt_str(row["title"]),
            filename=opt_str(row["filename"]),
            folder=opt_str(row["folder"]),
            raw_time=str(row["raw_time"]),
            event_time_utc=str(row["event_time_utc"]),
            dedupe_key=str(row["dedupe_key"]),
            record_index=int(row["record_index"]),
            source_record_id=opt_str(row["source_record_id"]),
            source_fields_json=opt_str(row["source_fields_json"]),
        )
        for row in rows
    ]


def count_events_by_type(connection: sqlite3.Connection, case_id: int) -> dict[str, int]:
    """Return ``{event_type: count}`` for a case's timeline events."""
    rows = connection.execute(
        """
        SELECT event_type, COUNT(*) AS total FROM events
        WHERE case_id = ?
        GROUP BY event_type
        ORDER BY event_type
        """,
        (case_id,),
    ).fetchall()
    return {str(row["event_type"]): int(row["total"]) for row in rows}
