"""Timestamp normalization, deterministic ordering, and deduplication."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime

from evidence_desk.core.time import parse_iso8601_utc, to_utc_iso
from evidence_desk.engine.models import EventType, SkippedRecord, TimelineEvent

DUPLICATE = "DUPLICATE"


def compute_fingerprint(
    event_type: EventType,
    event_time_utc: datetime,
    url: str,
    *,
    filename: str | None = None,
    folder: str | None = None,
) -> str:
    """Per-type exact-duplicate fingerprint (contract §1.6, D-15).

    SHA-256 of the canonical JSON array. The type is the first element, so
    events of different types never collide.
    """
    when = to_utc_iso(event_time_utc)
    parts: list[str]
    if event_type == "download":
        parts = [event_type, when, url, filename or ""]
    elif event_type == "bookmark":
        parts = [event_type, when, url, folder or ""]
    else:
        parts = [event_type, when, url]
    canonical = json.dumps(parts, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def event_fingerprint(event: TimelineEvent) -> str:
    """Fingerprint recomputed from an event's own fields."""
    return compute_fingerprint(
        event.event_type,
        event.event_time_utc,
        event.url,
        filename=event.filename,
        folder=event.folder,
    )


def normalize_event_time(value: str) -> str:
    """Return a UTC ISO-8601 timestamp; raises ValueError for naive input."""
    return parse_iso8601_utc(value).isoformat().replace("+00:00", "Z")


def sort_events(events: Iterable[TimelineEvent]) -> list[TimelineEvent]:
    """Timeline order (D-16): UTC time, type, URL, record index."""
    return sorted(
        events,
        key=lambda event: (
            event.event_time_utc,
            event.event_type,
            event.url,
            event.record_index,
        ),
    )


def deduplicate(
    events: Iterable[TimelineEvent],
) -> tuple[list[TimelineEvent], list[SkippedRecord]]:
    """Drop exact duplicates by per-type fingerprint (contract §1.6).

    The occurrence with the lowest ``record_index`` is kept. Each later copy is
    returned as a skipped record with reason ``DUPLICATE`` that points at the
    kept record. Kept events come back in timeline order (D-16) and skipped
    records in record-index order. The fingerprint is always recomputed from the
    event's fields, so a stale ``fingerprint`` attribute cannot hide a duplicate.
    """
    kept: list[TimelineEvent] = []
    skipped: list[SkippedRecord] = []
    first_index: dict[str, int] = {}
    for event in sorted(events, key=lambda item: item.record_index):
        fingerprint = event_fingerprint(event)
        original = first_index.get(fingerprint)
        if original is not None:
            skipped.append(
                SkippedRecord(
                    record_index=event.record_index,
                    source_record_id=event.source_record_id,
                    reason_code=DUPLICATE,
                    duplicate_of_record_index=original,
                )
            )
            continue
        first_index[fingerprint] = event.record_index
        kept.append(event)
    return sort_events(kept), skipped
