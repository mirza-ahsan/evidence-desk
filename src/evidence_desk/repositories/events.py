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


def list_events_for_case(connection: sqlite3.Connection, case_id: int) -> list[EventRecord]:
    """Return a case's events in D-16 timeline order: (UTC time, type, URL, record index)."""
    # CONTRACT-GAP: D-16 does not define how event types are ranked; this sorts by
    # the stored type string (bookmark < download < visit). The final ``id`` key only
    # breaks ties that cannot occur within one verified evidence file.
    rows = connection.execute(
        """
        SELECT id, case_id, evidence_id, artifact_id, event_type, url, title, filename,
               folder, raw_time, event_time_utc, dedupe_key, record_index, source_record_id,
               source_fields_json
        FROM events
        WHERE case_id = ?
        ORDER BY event_time_utc, event_type, url, record_index, id
        """,
        (case_id,),
    ).fetchall()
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
