"""T1: timezone normalisation (FR-4, D-14, D-16), checked on the timeline page."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from tests.mandatory.helpers import OUTCOMES, fixture_events, read_timeline, upload_fixture
from tests.security.conftest import OwnedCase


def test_t1_every_utc_value_appears_on_the_timeline(
    client: TestClient, owned_case: OwnedCase, evidence: dict[str, Any]
) -> None:
    """
    ID: T1.1
    Title: Mixed timezone formats are normalised to UTC on the timeline page
    Preconditions: A signed-in Analyst owns a new case; the Admin custodian registered
        the trusted manifest for edge-timezones (source_timezone America/New_York).
    Input: Upload edge-timezones.json (Z, lower-case z, +05:00, +05:30, -08:00, -05:00,
        +00:00, fractional seconds, epoch seconds, naive local times and two
        out-of-range values), then open GET /cases/{n}/timeline.
    Expected: Every UTC value listed in outcomes.json appears on the page next to its
        original timestamp, rows are in ascending UTC order, and the two out-of-range
        records are listed as TIMESTAMP_OUT_OF_RANGE skipped records.
    """
    expect = OUTCOMES["edge-timezones"]["expect"]
    response = upload_fixture(client, owned_case.database, owned_case.number, "edge-timezones")
    assert response.status_code == 303

    page = read_timeline(client, owned_case.number)
    shown = {(row[0], row[1]) for row in page.events}
    raw_by_id = {
        event["record_id"]: str(event["timestamp"]) for event in fixture_events("edge-timezones")
    }
    expected_pairs = {
        (utc, raw_by_id[record_id]) for record_id, utc in expect["utc_by_record_id"].items()
    }
    assert expected_pairs <= shown, f"missing on page: {sorted(expected_pairs - shown)}"
    assert len(page.events) == sum(expect["event_counts"].values())

    utc_column = [row[0] for row in page.events]
    assert utc_column == sorted(utc_column)

    skipped = [(int(row[0]), row[2]) for row in page.skipped]
    assert skipped == [tuple(record) for record in expect["quarantined_records"]]

    evidence["utc_values_checked"] = len(expected_pairs)
    evidence["rows_on_page"] = len(page.events)
    evidence["examples"] = {
        raw_by_id[record_id]: expect["utc_by_record_id"][record_id]
        for record_id in ("tz-02", "tz-03", "tz-06", "tz-08", "tz-13")
    }
    evidence["ascending_utc_order"] = True
    evidence["out_of_range_skipped"] = skipped


def test_t1_naive_timestamps_without_source_timezone_are_quarantined(
    client: TestClient, owned_case: OwnedCase, evidence: dict[str, Any]
) -> None:
    """
    ID: T1.2
    Title: Timestamps with no timezone and no source_timezone are never guessed
    Preconditions: A signed-in Analyst owns a new case with the edge-naive-no-tz
        manifest registered.
    Input: Upload edge-naive-no-tz.json (no source_timezone; every other record has a
        naive timestamp), then open the timeline page.
    Expected: Each naive record is listed as a NAIVE_TIMESTAMP skipped record at its
        record index; only the records with an explicit zone reach the timeline.
    """
    expect = OUTCOMES["edge-naive-no-tz"]["expect"]
    response = upload_fixture(client, owned_case.database, owned_case.number, "edge-naive-no-tz")
    assert response.status_code == 303

    page = read_timeline(client, owned_case.number)
    skipped = [(int(row[0]), row[2]) for row in page.skipped]
    assert skipped == [tuple(record) for record in expect["quarantined_records"]]
    assert {reason for _, reason in skipped} == {"NAIVE_TIMESTAMP"}
    assert len(page.events) == sum(expect["event_counts"].values())

    naive_inputs = {
        str(fixture_events("edge-naive-no-tz")[index]["timestamp"]) for index, _ in skipped
    }
    assert not naive_inputs & {row[1] for row in page.events}

    evidence["naive_records_quarantined"] = [index for index, _ in skipped]
    evidence["reason_code"] = "NAIVE_TIMESTAMP"
    evidence["events_kept"] = len(page.events)
