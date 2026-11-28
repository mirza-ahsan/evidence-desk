"""Timestamp normalization, deterministic ordering, and deduplication."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from evidence_desk.core.time import parse_iso8601_utc
from evidence_desk.engine.models import TimelineEvent

DedupKey = Callable[[TimelineEvent], str]


def default_dedupe_key(event: TimelineEvent) -> str:
    """Documented exact-duplicate fingerprint for the MVP.

    This baseline must be ratified by the team. It intentionally includes the
    event type so a visit and bookmark at the same URL/time remain distinct.
    """
    return f"{event.event_type}|{event.url}|{event.event_time_utc.isoformat()}"


def normalize_event_time(value: str) -> str:
    """Return a UTC ISO-8601 timestamp; raises ValueError for naive input."""
    return parse_iso8601_utc(value).isoformat().replace("+00:00", "Z")


def sort_events(events: Iterable[TimelineEvent]) -> list[TimelineEvent]:
    """Deterministic timeline order used by the UI and reports."""
    return sorted(
        events,
        key=lambda event: (event.event_time_utc, event.event_type, event.url, event.id),
    )


def deduplicate(
    events: Iterable[TimelineEvent],
    *,
    key: DedupKey = default_dedupe_key,
) -> tuple[list[TimelineEvent], int]:
    """Return unique events plus the number of exact duplicates removed.

    The first occurrence in deterministic sort order is retained.
    """
    unique: list[TimelineEvent] = []
    seen: set[str] = set()
    removed = 0
    for event in sort_events(events):
        fingerprint = key(event)
        if fingerprint in seen:
            removed += 1
            continue
        seen.add(fingerprint)
        unique.append(event)
    return unique, removed
