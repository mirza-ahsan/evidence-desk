"""Artifact format v1 parser: contract ``artifact-and-manifest.md`` §1.1 to §1.5.

All payloads are synthetic and built inline.
"""

from __future__ import annotations

import ast
import dataclasses
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from evidence_desk.core.time import to_utc_iso
from evidence_desk.engine import artifact as artifact_module
from evidence_desk.engine.artifact import (
    EVENT_TYPE_ALIASES,
    MAX_ARTIFACT_BYTES,
    MAX_EVENTS,
    ArtifactRejected,
    ParsedArtifact,
    parse_artifact,
)
from evidence_desk.engine.models import FieldWarning, SkippedRecord, TimelineEvent

FORMAT = "evidencedesk.browser-artifact"
URL = "https://example.test/page"
TS = "2026-11-02T09:15:00Z"
TS_UTC = datetime(2026, 11, 2, 9, 15, tzinfo=UTC)
TS_EPOCH = 1793610900  # 2026-11-02T09:15:00Z


def doc(events: Any, **top: Any) -> dict[str, Any]:
    return {"format": FORMAT, "schema_version": "1", "events": events, **top}


def encode(value: Any) -> bytes:
    return json.dumps(value).encode("utf-8")


def parse(events: Any, **top: Any) -> ParsedArtifact:
    return parse_artifact(encode(doc(events, **top)))


def visit(**fields: Any) -> dict[str, Any]:
    return {"type": "visit", "timestamp": TS, "url": URL, **fields}


def download(**fields: Any) -> dict[str, Any]:
    return {"type": "download", "timestamp": TS, "url": URL, **fields}


def bookmark(**fields: Any) -> dict[str, Any]:
    return {"type": "bookmark", "timestamp": TS, "url": URL, **fields}


def without(record: dict[str, Any], key: str) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k != key}


def only_event(
    record: dict[str, Any], **top: Any
) -> tuple[TimelineEvent, tuple[FieldWarning, ...]]:
    parsed = parse([record], **top)
    assert parsed.quarantined == ()
    assert len(parsed.events) == 1
    return parsed.events[0], parsed.warnings


def only_quarantined(record: Any, **top: Any) -> SkippedRecord:
    parsed = parse([record], **top)
    assert parsed.events == ()
    assert parsed.warnings == ()
    assert len(parsed.quarantined) == 1
    return parsed.quarantined[0]


def rejected(payload: bytes) -> str:
    with pytest.raises(ArtifactRejected) as info:
        parse_artifact(payload)
    return info.value.code


# --- §1 example ---------------------------------------------------------------


def test_contract_example_parses_all_three_types() -> None:
    parsed = parse(
        [
            {
                "record_id": "h-001",
                "type": "visit",
                "timestamp": "2026-11-02T09:15:00Z",
                "url": "https://en.wikipedia.org/wiki/Digital_forensics",
                "title": "Digital forensics",
            },
            {
                "record_id": "d-001",
                "type": "download",
                "timestamp": "2026-11-02T14:20:05+05:00",
                "url": "https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe",
                "filename": "python-3.12.7-amd64.exe",
                "mime_type": "application/x-msdownload",
                "bytes": 26542312,
                "state": "complete",
            },
            {
                "record_id": "b-001",
                "type": "bookmark",
                "timestamp": 1762077600,
                "url": "https://docs.python.org/3/",
                "title": "Python docs",
                "folder": "Bookmarks Bar/Dev",
            },
        ],
        profile_label="Synthetic profile — student research",
        source_timezone="Asia/Karachi",
    )

    assert parsed.profile_label == "Synthetic profile — student research"
    assert parsed.source_timezone == "Asia/Karachi"
    assert parsed.quarantined == ()
    assert parsed.warnings == ()
    visit_event, download_event, bookmark_event = parsed.events

    assert visit_event.event_type == "visit"
    assert visit_event.record_index == 0
    assert visit_event.source_record_id == "h-001"
    assert visit_event.title == "Digital forensics"
    assert to_utc_iso(visit_event.event_time_utc) == "2026-11-02T09:15:00.000000Z"

    assert download_event.event_type == "download"
    assert download_event.filename == "python-3.12.7-amd64.exe"
    assert download_event.mime_type == "application/x-msdownload"
    assert download_event.size_bytes == 26542312
    assert download_event.state == "complete"
    assert download_event.title is None
    assert download_event.raw_time == "2026-11-02T14:20:05+05:00"
    assert to_utc_iso(download_event.event_time_utc) == "2026-11-02T09:20:05.000000Z"

    assert bookmark_event.event_type == "bookmark"
    assert bookmark_event.folder == "Bookmarks Bar/Dev"
    assert bookmark_event.raw_time == "1762077600"
    assert to_utc_iso(bookmark_event.event_time_utc) == "2025-11-02T10:00:00.000000Z"
    assert all(len(event.fingerprint) == 64 for event in parsed.events)


# --- §1.1 file-level rejection -----------------------------------------------


def test_empty_file_is_rejected() -> None:
    assert rejected(b"") == "EMPTY_FILE"


def test_size_boundary_two_mib_accepted_one_more_byte_rejected() -> None:
    body = encode(doc([visit()]))
    exact = body + b" " * (MAX_ARTIFACT_BYTES - len(body))
    assert len(exact) == 2 * 1024 * 1024
    assert len(parse_artifact(exact).events) == 1

    assert rejected(exact + b" ") == "FILE_TOO_LARGE"


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff\xfe{}",
        b'{"format": "\xc3("}',
        '{"a": 1}'.encode("utf-16"),
        b'{"format": "\xed\xa0\x80"}',  # encoded UTF-16 surrogate is not valid UTF-8
        b"\x00\x01\x02\x80\x81\xfe",
    ],
)
def test_non_utf8_is_rejected(payload: bytes) -> None:
    assert rejected(payload) == "NOT_UTF8"


def test_utf8_bom_is_allowed() -> None:
    parsed = parse_artifact(b"\xef\xbb\xbf" + encode(doc([visit()])))
    assert len(parsed.events) == 1


@pytest.mark.parametrize(
    "payload",
    [
        b'{"format": "evidencedesk.browser-artifact", "events": [',
        b"   ",
        b"\xef\xbb\xbf",
        b"{} trailing",
        b"{'single': 'quotes'}",
        b'{"format": "evidencedesk.browser-artifact", "events": [], "x": NaN}',
        b'{"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": [Infinity]}',
        b'{"format": "evidencedesk.browser-artifact", "schema_version": "1", "x": -Infinity}',
    ],
)
def test_invalid_json_is_rejected(payload: bytes) -> None:
    assert rejected(payload) == "INVALID_JSON"


def test_nan_as_timestamp_rejects_the_whole_file() -> None:
    payload = (
        b'{"format": "evidencedesk.browser-artifact", "schema_version": "1",'
        b' "events": [{"type": "visit", "timestamp": NaN, "url": "https://a.test"}]}'
    )
    assert rejected(payload) == "INVALID_JSON"


def test_deep_nesting_is_rejected_not_crashing() -> None:
    depth = 200_000
    payload = b'{"format": "x", "deep": ' + b"[" * depth + b"]" * depth + b"}"
    assert len(payload) <= MAX_ARTIFACT_BYTES
    assert rejected(payload) == "INVALID_JSON"


@pytest.mark.parametrize("top", [[], "artifact", 42, None, True])
def test_top_level_must_be_an_object(top: Any) -> None:
    assert rejected(encode(top)) == "INVALID_STRUCTURE"


@pytest.mark.parametrize(
    "overrides",
    [
        {"format": "evidencedesk.browser-artifact.v2"},
        {"format": "EvidenceDesk.Browser-Artifact"},
        {"format": None},
        {"schema_version": "2"},
        {"schema_version": 1},
        {"schema_version": "1.0"},
        {"schema_version": None},
    ],
)
def test_wrong_format_or_schema_is_unsupported(overrides: dict[str, Any]) -> None:
    assert rejected(encode({**doc([visit()]), **overrides})) == "UNSUPPORTED_SCHEMA"


@pytest.mark.parametrize("missing", ["format", "schema_version"])
def test_missing_format_or_schema_is_unsupported(missing: str) -> None:
    assert rejected(encode(without(doc([]), missing))) == "UNSUPPORTED_SCHEMA"


def test_profile_label_limits() -> None:
    assert parse([], profile_label="p" * 200).profile_label == "p" * 200
    assert parse([], profile_label="  padded  ").profile_label == "padded"
    assert parse([], profile_label=None).profile_label is None
    assert parse([]).profile_label is None
    assert rejected(encode(doc([], profile_label="p" * 201))) == "INVALID_STRUCTURE"
    assert rejected(encode(doc([], profile_label=7))) == "INVALID_STRUCTURE"
    assert rejected(encode(doc([], profile_label=["a"]))) == "INVALID_STRUCTURE"


@pytest.mark.parametrize(
    "zone",
    [
        "Mars/Olympus_Mons",
        "asia/karachi",
        " Asia/Karachi",
        "",
        "../../../../etc/passwd",
        "/usr/share/zoneinfo/UTC",
        "Asia/Karachi\u0000",
        "\ud800",
        "x" * 5000,
        5,
        True,
        ["UTC"],
    ],
)
def test_invalid_source_timezone_is_invalid_structure(zone: Any) -> None:
    with pytest.raises(ArtifactRejected) as info:
        parse([visit()], source_timezone=zone)
    assert info.value.code == "INVALID_STRUCTURE"
    if isinstance(zone, str) and zone:
        assert zone not in info.value.message


def test_valid_source_timezone_is_kept() -> None:
    assert parse([], source_timezone="Asia/Karachi").source_timezone == "Asia/Karachi"
    assert parse([], source_timezone="UTC").source_timezone == "UTC"
    assert parse([], source_timezone=None).source_timezone is None


@pytest.mark.parametrize("events", [None, {}, "events", 3])
def test_events_must_be_an_array(events: Any) -> None:
    assert rejected(encode(doc(events))) == "INVALID_STRUCTURE"


def test_missing_events_is_invalid_structure() -> None:
    assert rejected(encode(without(doc([]), "events"))) == "INVALID_STRUCTURE"


def test_zero_events_is_valid() -> None:
    parsed = parse([])
    assert parsed.events == ()
    assert parsed.quarantined == ()


def test_event_count_boundary_5000_accepted_5001_rejected() -> None:
    record = {"type": "visit", "timestamp": TS_EPOCH, "url": "https://a.test/"}
    at_limit = encode(doc([record] * MAX_EVENTS))
    assert MAX_EVENTS == 5_000
    assert len(at_limit) <= MAX_ARTIFACT_BYTES
    assert len(parse_artifact(at_limit).events) == 5_000

    assert rejected(encode(doc([record] * (MAX_EVENTS + 1)))) == "TOO_MANY_EVENTS"


def test_unknown_top_level_keys_are_ignored() -> None:
    parsed = parse([visit()], extra={"anything": [1, 2]}, version=99)
    assert len(parsed.events) == 1


def test_rejection_carries_code_and_message() -> None:
    with pytest.raises(ArtifactRejected) as info:
        parse_artifact(b"")
    assert info.value.code == "EMPTY_FILE"
    assert info.value.message
    assert str(info.value) == info.value.message


# --- §1.3 aliases -------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        ("visit", "visit"),
        ("visits", "visit"),
        ("history", "visit"),
        ("page_visit", "visit"),
        ("download", "download"),
        ("downloads", "download"),
        ("bookmark", "bookmark"),
        ("bookmarks", "bookmark"),
        ("favorite", "bookmark"),
        ("favourite", "bookmark"),
        ("History", "visit"),
        ("DOWNLOADS", "download"),
        ("Favorite", "bookmark"),
        ("  Page_Visit\t", "visit"),
        (" BOOKMARKS ", "bookmark"),
    ],
)
def test_event_type_aliases(raw: str, canonical: str) -> None:
    event, _ = only_event(visit(type=raw))
    assert event.event_type == canonical


def test_alias_table_matches_contract_exactly() -> None:
    assert EVENT_TYPE_ALIASES == {
        "visit": "visit",
        "visits": "visit",
        "history": "visit",
        "page_visit": "visit",
        "download": "download",
        "downloads": "download",
        "bookmark": "bookmark",
        "bookmarks": "bookmark",
        "favorite": "bookmark",
        "favourite": "bookmark",
    }


# --- §1.4 quarantine codes ----------------------------------------------------


@pytest.mark.parametrize("record", [None, [], ["visit"], "visit", 7, 1.5, True])
def test_non_object_record_is_invalid_record(record: Any) -> None:
    skipped = only_quarantined(record)
    assert skipped == SkippedRecord(0, None, "INVALID_RECORD", None)


@pytest.mark.parametrize(
    ("record", "code", "field"),
    [
        (without(visit(), "type"), "MISSING_TYPE", "type"),
        (visit(type=None), "MISSING_TYPE", "type"),
        (visit(type="cookie"), "UNKNOWN_EVENT_TYPE", "type"),
        (visit(type="visit "), None, None),  # trimmed: valid
        (visit(type=""), "UNKNOWN_EVENT_TYPE", "type"),
        (visit(type="   "), "UNKNOWN_EVENT_TYPE", "type"),
        (visit(type=1), "UNKNOWN_EVENT_TYPE", "type"),
        (visit(type=True), "UNKNOWN_EVENT_TYPE", "type"),
        (visit(type=["visit"]), "UNKNOWN_EVENT_TYPE", "type"),
        (visit(type="visits_extra"), "UNKNOWN_EVENT_TYPE", "type"),
        (without(visit(), "timestamp"), "MISSING_TIMESTAMP", "timestamp"),
        (visit(timestamp=None), "MISSING_TIMESTAMP", "timestamp"),
        (without(visit(), "url"), "MISSING_URL", "url"),
        (visit(url=None), "MISSING_URL", "url"),
        (visit(url=""), "INVALID_URL", "url"),
        (visit(url="   "), "INVALID_URL", "url"),
        (visit(url=123), "INVALID_URL", "url"),
        (visit(url=True), "INVALID_URL", "url"),
        (visit(url=["https://a.test"]), "INVALID_URL", "url"),
        (visit(url={"href": "https://a.test"}), "INVALID_URL", "url"),
        (visit(url="https://a.test/" + "x" * 2034), "INVALID_URL", "url"),
        (visit(url="https://a.test/\ud800"), "INVALID_URL", "url"),
    ],
)
def test_required_field_quarantine_codes(
    record: dict[str, Any], code: str | None, field: str | None
) -> None:
    parsed = parse([record])
    if code is None:
        assert len(parsed.events) == 1
        return
    assert parsed.events == ()
    (skipped,) = parsed.quarantined
    assert (skipped.reason_code, skipped.field) == (code, field)
    assert skipped.record_index == 0
    assert skipped.duplicate_of_record_index is None


def test_url_length_boundary_and_trimming() -> None:
    at_limit = "https://a.test/" + "x" * (2048 - 15)
    assert len(at_limit) == 2048
    event, _ = only_event(visit(url=f"  {at_limit}  "))
    assert event.url == at_limit


@pytest.mark.parametrize("record", [visit(), download(), bookmark()])
def test_every_type_quarantines_missing_required_fields(record: dict[str, Any]) -> None:
    parsed = parse(
        [
            without(record, "url"),
            without(record, "timestamp"),
            {**record, "url": 42},
            without(record, "type"),
            record,
        ]
    )
    assert [s.reason_code for s in parsed.quarantined] == [
        "MISSING_URL",
        "MISSING_TIMESTAMP",
        "INVALID_URL",
        "MISSING_TYPE",
    ]
    assert [s.record_index for s in parsed.quarantined] == [0, 1, 2, 3]
    assert [e.record_index for e in parsed.events] == [4]


def test_first_failure_in_contract_order_wins() -> None:
    assert only_quarantined({"timestamp": None}).reason_code == "MISSING_TYPE"
    assert only_quarantined({"type": "visit"}).reason_code == "MISSING_TIMESTAMP"
    assert only_quarantined({"type": "visit", "timestamp": "bad"}).reason_code == (
        "INVALID_TIMESTAMP"
    )


def test_quarantine_keeps_valid_record_id_only() -> None:
    parsed = parse(
        [
            visit(record_id=" h-9 ", url=None),
            visit(record_id=99, url=None),
            visit(record_id="r" * 65, url=None),
        ]
    )
    assert [s.source_record_id for s in parsed.quarantined] == ["h-9", None, None]


def test_quarantine_continues_with_the_rest_of_the_file() -> None:
    parsed = parse([visit(), "junk", visit(url=None), bookmark(), {"type": "cookie"}])
    assert [e.record_index for e in parsed.events] == [0, 3]
    assert [(s.record_index, s.reason_code) for s in parsed.quarantined] == [
        (1, "INVALID_RECORD"),
        (2, "MISSING_URL"),
        (4, "UNKNOWN_EVENT_TYPE"),
    ]


def test_skipped_record_never_stores_raw_content() -> None:
    fields = {f.name for f in dataclasses.fields(SkippedRecord)}
    assert fields == {
        "record_index",
        "source_record_id",
        "reason_code",
        "field",
        "duplicate_of_record_index",
    }
    skipped = only_quarantined(visit(url=None, title="secret-title-text"))
    assert "secret-title-text" not in repr(skipped)


def test_quarantined_records_produce_no_field_warnings() -> None:
    parsed = parse([visit(url=None, title=5)])
    assert parsed.warnings == ()


# --- §1.5 timestamps ----------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-11-02T09:15:00Z", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02T09:15:00z", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02t09:15:00Z", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02T14:15:00+05:00", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02T01:15:00-08:00", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02T09:15:00+00:00", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02T09:15:00-00:00", "2026-11-02T09:15:00.000000Z"),
        ("2026-11-02T09:15:00.250Z", "2026-11-02T09:15:00.250000Z"),
        ("2026-11-02T09:15:00.5+05:30", "2026-11-02T03:45:00.500000Z"),
        ("2026-11-02T09:15:00.123456Z", "2026-11-02T09:15:00.123456Z"),
        ("2026-11-02T09:15:00.123456789Z", "2026-11-02T09:15:00.123456Z"),
        ("2026-11-02T04:15:00+05:00", "2026-11-01T23:15:00.000000Z"),
    ],
)
def test_aware_iso_timestamps_convert_to_utc(raw: str, expected: str) -> None:
    event, _ = only_event(visit(timestamp=raw))
    assert to_utc_iso(event.event_time_utc) == expected
    assert event.event_time_utc.tzinfo is UTC
    assert event.raw_time == raw


def test_raw_time_is_kept_exactly_including_whitespace() -> None:
    event, _ = only_event(visit(timestamp="  2026-11-02T09:15:00Z "))
    assert event.raw_time == "  2026-11-02T09:15:00Z "
    assert event.event_time_utc == TS_UTC


def test_aware_timestamp_ignores_source_timezone() -> None:
    event, _ = only_event(visit(timestamp="2026-11-02T09:15:00Z"), source_timezone="Asia/Karachi")
    assert event.event_time_utc == TS_UTC


def test_naive_timestamp_uses_source_timezone() -> None:
    event, _ = only_event(visit(timestamp="2026-11-02T14:15:00"), source_timezone="Asia/Karachi")
    assert event.event_time_utc == TS_UTC
    assert event.raw_time == "2026-11-02T14:15:00"


def test_naive_timestamp_without_source_timezone_is_quarantined() -> None:
    for raw in ["2026-11-02T14:15:00", "2026-11-02T14:15:00.5"]:
        skipped = only_quarantined(visit(timestamp=raw))
        assert (skipped.reason_code, skipped.field) == ("NAIVE_TIMESTAMP", "timestamp")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # Ambiguous (clocks fall back): fold=0 picks the first, daylight-time instant.
        ("2026-11-01T01:30:00", datetime(2026, 11, 1, 5, 30, tzinfo=UTC)),
        # Non-existent (clocks spring forward): fold=0 uses the pre-transition offset.
        ("2026-03-08T02:30:00", datetime(2026, 3, 8, 7, 30, tzinfo=UTC)),
    ],
)
def test_dst_edge_uses_fold_zero(raw: str, expected: datetime) -> None:
    event, _ = only_event(visit(timestamp=raw), source_timezone="America/New_York")
    assert event.event_time_utc == expected


def test_epoch_integer_is_utc_seconds() -> None:
    event, _ = only_event(visit(timestamp=TS_EPOCH))
    assert event.event_time_utc == TS_UTC
    assert event.raw_time == str(TS_EPOCH)


@pytest.mark.parametrize(
    "value",
    [
        1793610900.0,
        1793610900.5,
        True,
        False,
        "1793610900",
        "yesterday",
        "",
        "   ",
        [TS],
        {"iso": TS},
        "2026-11-02 09:15:00Z",
        "20261102T091500Z",
        "2026-11-02",
        "2026-11-02T09:15Z",
        "2026-11-02T09:15:00+0500",
        "2026-11-02T09:15:00+05",
        "2026-11-02T09:15:00+24:00",
        "2026-13-02T09:15:00Z",
        "2026-02-30T09:15:00Z",
        "2026-11-02T24:00:00Z",
        "2026-11-02T23:59:60Z",
        "2026-W45-1T09:15:00Z",
        "2026-11-02T09:15:00.Z",
        "2026-11-02T09:15:00ZZ",
        "2026-11-02T09:15:00 UTC",
        "２０２６-11-02T09:15:00Z",  # full-width digits
        "٢٠٢٦-11-02T09:15:00Z",  # Arabic-Indic digits
    ],
)
def test_invalid_timestamp_values(value: Any) -> None:
    skipped = only_quarantined(visit(timestamp=value))
    assert (skipped.reason_code, skipped.field) == ("INVALID_TIMESTAMP", "timestamp")


@pytest.mark.parametrize(
    ("value", "top"),
    [
        ("1999-12-31T23:59:59Z", {}),
        ("2100-01-01T00:00:01Z", {}),
        ("2000-01-01T04:59:59+05:00", {}),
        ("2000-01-01T04:00:00", {"source_timezone": "Asia/Karachi"}),
        ("9999-12-31T23:30:00-05:00", {}),
        ("0001-01-01T00:30:00+05:00", {}),
        ("9999-12-31T23:30:00", {"source_timezone": "America/New_York"}),
        ("0001-01-01T00:30:00", {"source_timezone": "Asia/Karachi"}),
        (0, {}),
        (-1, {}),
        (946684799, {}),
        (4102444801, {}),
        (10**15, {}),
        (-(10**15), {}),
        (2**63, {}),
        (10**30, {}),
    ],
)
def test_out_of_range_timestamps(value: Any, top: dict[str, Any]) -> None:
    skipped = only_quarantined(visit(timestamp=value), **top)
    assert (skipped.reason_code, skipped.field) == ("TIMESTAMP_OUT_OF_RANGE", "timestamp")


def test_huge_epoch_literal_does_not_crash() -> None:
    digits = "9" * 5000  # past CPython's 4,300-digit int conversion limit
    payload = (
        '{"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": ['
        f'{{"type": "visit", "timestamp": {digits}, "url": "https://a.test"}},'
        f'{{"type": "visit", "timestamp": -{digits}, "url": "https://a.test"}}]}}'
    ).encode()
    parsed = parse_artifact(payload)
    assert [s.reason_code for s in parsed.quarantined] == ["TIMESTAMP_OUT_OF_RANGE"] * 2


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2000-01-01T00:00:00Z", datetime(2000, 1, 1, tzinfo=UTC)),
        ("2100-01-01T00:00:00Z", datetime(2100, 1, 1, tzinfo=UTC)),
        ("2000-01-01T05:00:00+05:00", datetime(2000, 1, 1, tzinfo=UTC)),
        (946684800, datetime(2000, 1, 1, tzinfo=UTC)),
        (4102444800, datetime(2100, 1, 1, tzinfo=UTC)),
    ],
)
def test_range_boundaries_are_inclusive(value: Any, expected: datetime) -> None:
    event, _ = only_event(visit(timestamp=value))
    assert event.event_time_utc == expected


# --- §1.2 optional fields, warnings and data minimisation ---------------------


def test_missing_optional_fields_are_null_without_warnings() -> None:
    for record in (visit(), download(), bookmark()):
        event, warnings = only_event(record)
        assert warnings == ()
        assert event.source_record_id is None
        assert event.title is None
        assert event.filename is None
        assert event.mime_type is None
        assert event.size_bytes is None
        assert event.state is None
        assert event.folder is None


def test_explicit_null_optional_fields_are_null_without_warnings() -> None:
    event, warnings = only_event(
        download(record_id=None, filename=None, mime_type=None, bytes=None, state=None)
    )
    assert warnings == ()
    assert (event.filename, event.mime_type, event.size_bytes, event.state) == (
        None,
        None,
        None,
        None,
    )


@pytest.mark.parametrize(
    ("builder", "field", "limit", "attribute"),
    [
        (visit, "title", 500, "title"),
        (bookmark, "title", 500, "title"),
        (bookmark, "folder", 500, "folder"),
        (download, "filename", 255, "filename"),
        (download, "mime_type", 100, "mime_type"),
        (download, "state", 32, "state"),
        (visit, "record_id", 64, "source_record_id"),
        (download, "record_id", 64, "source_record_id"),
        (bookmark, "record_id", 64, "source_record_id"),
    ],
)
def test_optional_text_field_limits_and_types(
    builder: Any, field: str, limit: int, attribute: str
) -> None:
    event, warnings = only_event(builder(**{field: "a" * limit}))
    assert getattr(event, attribute) == "a" * limit
    assert warnings == ()

    event, warnings = only_event(builder(**{field: f"  {'a' * limit}  "}))
    assert getattr(event, attribute) == "a" * limit
    assert warnings == ()

    for bad in ("a" * (limit + 1), 5, True, ["a"], {"a": 1}, "bad\ud800"):
        event, warnings = only_event(builder(**{field: bad}))
        assert getattr(event, attribute) is None
        assert warnings == (FieldWarning(0, field, "INVALID_OPTIONAL_FIELD"),)


def test_download_bytes_validation() -> None:
    for good in (0, 1, 26542312, 2**63 - 1):
        event, warnings = only_event(download(bytes=good))
        assert event.size_bytes == good
        assert warnings == ()
    for bad in (True, False, -1, 1.5, 10.0, "10", [10], 2**63):
        event, warnings = only_event(download(bytes=bad))
        assert event.size_bytes is None
        assert warnings == (FieldWarning(0, "bytes", "INVALID_OPTIONAL_FIELD"),)


def test_oversized_bytes_literal_is_a_warning() -> None:
    payload = (
        '{"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": ['
        '{"type": "download", "timestamp": "2026-11-02T09:15:00Z", "url": "https://a.test",'
        f' "bytes": {"9" * 5000}}}]}}'
    ).encode()
    parsed = parse_artifact(payload)
    assert parsed.events[0].size_bytes is None
    assert parsed.warnings == (FieldWarning(0, "bytes", "INVALID_OPTIONAL_FIELD"),)


def test_warnings_carry_record_index_and_field_name() -> None:
    parsed = parse([visit(), download(bytes="x", state=7), bookmark(folder=[])])
    assert parsed.warnings == (
        FieldWarning(1, "bytes", "INVALID_OPTIONAL_FIELD"),
        FieldWarning(1, "state", "INVALID_OPTIONAL_FIELD"),
        FieldWarning(2, "folder", "INVALID_OPTIONAL_FIELD"),
    )
    assert len(parsed.events) == 3


def test_fields_for_other_types_are_dropped() -> None:
    event, warnings = only_event(
        visit(filename="a.exe", folder="Bar", mime_type="x/y", bytes=5, state="complete")
    )
    assert warnings == ()
    assert (event.filename, event.folder, event.mime_type, event.size_bytes, event.state) == (
        None,
        None,
        None,
        None,
        None,
    )
    event, _ = only_event(download(title="Installer", folder="Bar"))
    assert (event.title, event.folder) == (None, None)
    event, _ = only_event(bookmark(filename="a.exe", bytes=5))
    assert (event.filename, event.size_bytes) == (None, None)


def test_unknown_fields_are_dropped_and_never_stored() -> None:
    event, warnings = only_event(
        visit(cookie="session=SECRET-COOKIE", password="SECRET-PASSWORD", visit_count=3)
    )
    assert warnings == ()
    assert event.source_fields == {}
    assert "SECRET" not in repr(event)


def test_text_fields_are_trimmed() -> None:
    event, _ = only_event(
        bookmark(record_id="  b-1 ", url="  https://a.test/  ", title=" T ", folder="\tF\n")
    )
    assert (event.source_record_id, event.url, event.title, event.folder) == (
        "b-1",
        "https://a.test/",
        "T",
        "F",
    )


def test_parsed_event_ids_are_record_indexes() -> None:
    parsed = parse(["junk", visit(), bookmark()])
    assert [(e.id, e.record_index) for e in parsed.events] == [("1", 1), ("2", 2)]


# --- purity -------------------------------------------------------------------


def test_artifact_module_is_pure_engine_code() -> None:
    forbidden = (
        "fastapi",
        "starlette",
        "sqlite3",
        "httpx",
        "evidence_desk.db",
        "evidence_desk.api",
        "evidence_desk.web",
        "evidence_desk.services",
        "evidence_desk.repositories",
        "evidence_desk.core.config",
    )
    engine_dir = Path(artifact_module.__file__).parent
    for name in ("artifact.py", "timeline.py", "models.py"):
        tree = ast.parse((engine_dir / name).read_text(encoding="utf-8"))
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        for module in imported:
            assert not module.startswith(forbidden), f"{name} imports {module}"
