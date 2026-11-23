"""Deduplication and timeline order: contract §1.6 (D-15) and D-16.

All payloads are synthetic and built inline. Each test parses an artifact and
then deduplicates it, as the pipeline will.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from evidence_desk.engine.artifact import parse_artifact
from evidence_desk.engine.models import SkippedRecord, TimelineEvent
from evidence_desk.engine.timeline import (
    compute_fingerprint,
    deduplicate,
    event_fingerprint,
    sort_events,
)

URL = "https://example.test/page"
Z = "2026-11-02T09:15:00Z"
OFFSET = "2026-11-02T14:15:00+05:00"
NEGATIVE_OFFSET = "2026-11-02T01:15:00-08:00"
EPOCH = 1793610900  # the same instant as Z
NAIVE_KARACHI = "2026-11-02T14:15:00"  # the same instant with source_timezone Asia/Karachi


def parse_and_dedupe(
    events: list[dict[str, Any]], **top: Any
) -> tuple[list[TimelineEvent], list[SkippedRecord]]:
    document = {
        "format": "evidencedesk.browser-artifact",
        "schema_version": "1",
        "events": events,
        **top,
    }
    parsed = parse_artifact(json.dumps(document).encode("utf-8"))
    assert parsed.quarantined == ()
    return deduplicate(parsed.events)


def record(event_type: str, timestamp: Any = Z, url: str = URL, **fields: Any) -> dict[str, Any]:
    return {"type": event_type, "timestamp": timestamp, "url": url, **fields}


def pairs(skipped: list[SkippedRecord]) -> list[tuple[int, int | None]]:
    return [(s.record_index, s.duplicate_of_record_index) for s in skipped]


TYPES = ["visit", "download", "bookmark"]


@pytest.mark.parametrize("event_type", TYPES)
def test_exact_duplicate_is_skipped(event_type: str) -> None:
    kept, skipped = parse_and_dedupe(
        [
            record(event_type, record_id="first"),
            record(event_type, record_id="copy"),
        ]
    )
    assert [e.record_index for e in kept] == [0]
    assert skipped == [
        SkippedRecord(
            record_index=1,
            source_record_id="copy",
            reason_code="DUPLICATE",
            field=None,
            duplicate_of_record_index=0,
        )
    ]


@pytest.mark.parametrize("event_type", TYPES)
def test_same_instant_as_z_offset_and_epoch_is_a_duplicate(event_type: str) -> None:
    kept, skipped = parse_and_dedupe(
        [
            record(event_type, Z),
            record(event_type, OFFSET),
            record(event_type, EPOCH),
            record(event_type, NEGATIVE_OFFSET),
            record(event_type, NAIVE_KARACHI),
        ],
        source_timezone="Asia/Karachi",
    )
    assert [e.record_index for e in kept] == [0]
    assert pairs(skipped) == [(1, 0), (2, 0), (3, 0), (4, 0)]


@pytest.mark.parametrize("event_type", TYPES)
def test_same_url_at_a_different_time_is_not_a_duplicate(event_type: str) -> None:
    kept, skipped = parse_and_dedupe(
        [
            record(event_type, "2026-11-02T09:15:00Z"),
            record(event_type, "2026-11-02T09:15:01Z"),
            record(event_type, "2026-11-02T09:15:00.000001Z"),
        ]
    )
    assert len(kept) == 3
    assert skipped == []


def test_same_url_and_time_across_types_is_not_a_duplicate() -> None:
    kept, skipped = parse_and_dedupe([record("visit"), record("download"), record("bookmark")])
    assert sorted(e.event_type for e in kept) == ["bookmark", "download", "visit"]
    assert skipped == []


def test_same_url_and_time_across_type_aliases_dedupes_on_canonical_type() -> None:
    kept, skipped = parse_and_dedupe([record("History"), record("visits"), record("Favourite")])
    assert [e.record_index for e in kept] == [2, 0]  # bookmark sorts before visit
    assert pairs(skipped) == [(1, 0)]


def test_download_fingerprint_includes_filename() -> None:
    kept, skipped = parse_and_dedupe(
        [
            record("download", filename="a.exe"),
            record("download", filename="b.exe"),
            record("download", filename="a.exe", mime_type="x/other", bytes=1, state="cut"),
            record("download"),
            record("download", filename=""),
        ]
    )
    assert sorted(e.record_index for e in kept) == [0, 1, 3]
    # Only filename is part of the key; a missing filename equals "".
    assert pairs(skipped) == [(2, 0), (4, 3)]


def test_bookmark_fingerprint_includes_folder() -> None:
    kept, skipped = parse_and_dedupe(
        [
            record("bookmark", folder="Bar/Dev"),
            record("bookmark", folder="Bar/Other"),
            record("bookmark", folder="Bar/Dev", title="Different title"),
            record("bookmark", folder=None),
            record("bookmark"),
        ]
    )
    assert sorted(e.record_index for e in kept) == [0, 1, 3]
    assert pairs(skipped) == [(2, 0), (4, 3)]


def test_visit_fingerprint_ignores_title() -> None:
    kept, skipped = parse_and_dedupe([record("visit", title="One"), record("visit", title="Two")])
    assert [e.title for e in kept] == ["One"]
    assert pairs(skipped) == [(1, 0)]


def test_urls_are_compared_exactly_after_trimming() -> None:
    kept, skipped = parse_and_dedupe(
        [
            record("visit", url="https://example.test/a"),
            record("visit", url="  https://example.test/a\t"),
            record("visit", url="https://EXAMPLE.test/a"),
            record("visit", url="https://example.test/a/"),
        ]
    )
    assert sorted(e.record_index for e in kept) == [0, 2, 3]
    assert pairs(skipped) == [(1, 0)]


def test_invalid_optional_field_does_not_change_the_fingerprint() -> None:
    kept, skipped = parse_and_dedupe(
        [record("download", filename=None), record("download", filename=42)]
    )
    assert pairs(skipped) == [(1, 0)]
    assert len(kept) == 1


def test_lowest_record_index_is_kept_whatever_the_input_order() -> None:
    parsed = parse_artifact(
        json.dumps(
            {
                "format": "evidencedesk.browser-artifact",
                "schema_version": "1",
                "events": [record("visit", record_id=f"r{i}") for i in range(4)],
            }
        ).encode()
    )
    kept, skipped = deduplicate(reversed(parsed.events))
    assert [e.record_index for e in kept] == [0]
    assert pairs(skipped) == [(1, 0), (2, 0), (3, 0)]
    assert [s.source_record_id for s in skipped] == ["r1", "r2", "r3"]


def test_duplicate_points_at_kept_record_even_after_quarantined_records() -> None:
    document = {
        "format": "evidencedesk.browser-artifact",
        "schema_version": "1",
        "events": ["junk", record("visit", url=None), record("visit"), record("visit")],
    }
    parsed = parse_artifact(json.dumps(document).encode())
    kept, skipped = deduplicate(parsed.events)
    assert [e.record_index for e in kept] == [2]
    assert pairs(skipped) == [(3, 2)]
    assert [s.reason_code for s in parsed.quarantined] == ["INVALID_RECORD", "MISSING_URL"]


@pytest.mark.parametrize(
    ("event_type", "fields", "array"),
    [
        ("visit", {}, ["visit", "2026-11-02T09:15:00.000000Z", URL]),
        (
            "download",
            {"filename": "a.exe"},
            ["download", "2026-11-02T09:15:00.000000Z", URL, "a.exe"],
        ),
        ("download", {}, ["download", "2026-11-02T09:15:00.000000Z", URL, ""]),
        (
            "bookmark",
            {"folder": "Bar/Dev"},
            ["bookmark", "2026-11-02T09:15:00.000000Z", URL, "Bar/Dev"],
        ),
        ("bookmark", {}, ["bookmark", "2026-11-02T09:15:00.000000Z", URL, ""]),
    ],
)
def test_fingerprint_is_sha256_of_canonical_json(
    event_type: str, fields: dict[str, Any], array: list[str]
) -> None:
    kept, _ = parse_and_dedupe([record(event_type, **fields)])
    canonical = json.dumps(array, separators=(",", ":"), ensure_ascii=False)
    expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert kept[0].fingerprint == expected
    assert event_fingerprint(kept[0]) == expected


def test_fingerprint_uses_utf8_not_ascii_escapes() -> None:
    url = "https://example.test/ünïcode/文件"
    kept, _ = parse_and_dedupe([record("bookmark", url=url, folder="Lesezeichen/Über")])
    canonical = (
        '["bookmark","2026-11-02T09:15:00.000000Z","https://example.test/ünïcode/文件",'
        '"Lesezeichen/Über"]'
    )
    assert kept[0].fingerprint == hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_stale_fingerprint_attribute_cannot_hide_a_duplicate() -> None:
    kept, _ = parse_and_dedupe([record("visit")])
    original = kept[0]
    tampered = dataclasses.replace(original, record_index=1, fingerprint="0" * 64)
    _, skipped = deduplicate([original, tampered])
    assert pairs(skipped) == [(1, 0)]


def test_compute_fingerprint_matches_event_fingerprint() -> None:
    when = datetime(2026, 11, 2, 9, 15, tzinfo=UTC)
    event = TimelineEvent(
        id="0",
        event_type="download",
        url=URL,
        title=None,
        event_time_utc=when,
        filename="a.exe",
    )
    assert event_fingerprint(event) == compute_fingerprint("download", when, URL, filename="a.exe")


# --- D-16 timeline order ------------------------------------------------------


def test_timeline_order_is_time_type_url_record_index() -> None:
    kept, skipped = parse_and_dedupe(
        [
            record("visit", "2026-11-02T10:00:00Z", "https://b.test/"),
            record("visit", "2026-11-02T09:00:00Z", "https://z.test/"),
            record("bookmark", "2026-11-02T10:00:00Z", "https://b.test/"),
            record("download", "2026-11-02T10:00:00Z", "https://b.test/", filename="1"),
            record("download", "2026-11-02T10:00:00Z", "https://b.test/", filename="2"),
            record("visit", "2026-11-02T10:00:00Z", "https://a.test/"),
            record("visit", "2026-11-02T15:00:00+05:00", "https://a.test/x"),
        ]
    )
    assert skipped == []
    assert [e.record_index for e in kept] == [1, 2, 3, 4, 5, 6, 0]


def test_sort_events_is_deterministic_regardless_of_input_order() -> None:
    kept, _ = parse_and_dedupe(
        [
            record("download", Z, "https://b.test/", filename="x"),
            record("download", Z, "https://b.test/", filename="y"),
            record("bookmark", Z, "https://b.test/"),
        ]
    )
    expected = [e.record_index for e in sort_events(kept)]
    assert [e.record_index for e in sort_events(reversed(kept))] == expected
    assert expected == [2, 0, 1]
