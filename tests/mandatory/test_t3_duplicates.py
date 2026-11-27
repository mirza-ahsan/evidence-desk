"""T3: exact-duplicate handling across all three event types (FR-4, D-15)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from fastapi.testclient import TestClient

from evidence_desk.engine.artifact import EVENT_TYPE_ALIASES
from tests.mandatory.helpers import OUTCOMES, fixture_events, read_timeline, upload_fixture
from tests.security.conftest import OwnedCase

FIXTURE = "edge-duplicates"


def _timestamp_format(value: Any) -> str:
    if isinstance(value, int):
        return "epoch"
    text = str(value)
    if text.endswith(("Z", "z")):
        return "Z"
    return "offset" if text[-6] in "+-" else "naive"


def test_t3_duplicates_are_removed_per_type_and_never_across_types(
    client: TestClient, owned_case: OwnedCase, evidence: dict[str, Any]
) -> None:
    """
    ID: T3
    Title: Duplicate visits, downloads and bookmarks are removed with the documented
        fingerprint; records of different types are never merged
    Preconditions: A signed-in Analyst owns a new case with the edge-duplicates manifest
        registered.
    Input: Upload edge-duplicates.json: for each type an exact copy, the same instant
        written as Z, an offset and epoch seconds, padded or aliased copies, the same URL
        at another time, a different filename or folder, and the same URL and instant
        recorded as a visit, a download and a bookmark. Then open the timeline page.
    Expected: Every later copy is a DUPLICATE skipped record pointing at the first
        record (the outcomes.json pairs), each type has a duplicate written in a
        different timestamp format, kept counts per type match, and the cross-type
        records with the same URL and instant all stay on the timeline.
    """
    expect = OUTCOMES[FIXTURE]["expect"]
    response = upload_fixture(client, owned_case.database, owned_case.number, FIXTURE)
    assert response.status_code == 303

    page = read_timeline(client, owned_case.number)
    pairs = [[int(row[0]), int(row[3])] for row in page.skipped if row[2] == "DUPLICATE"]
    assert pairs == expect["duplicate_pairs"]
    assert len(pairs) == len(page.skipped) == expect["duplicates"]

    kept: dict[str, int] = defaultdict(int)
    for row in page.events:
        kept[row[2].lower()] += 1
    assert dict(kept) == expect["event_counts"]

    # Each type has a duplicate whose timestamp is written differently from the kept one.
    records = fixture_events(FIXTURE)
    formats_by_type: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for duplicate, original in pairs:
        event_type = EVENT_TYPE_ALIASES[records[original]["type"].strip().lower()]
        formats_by_type[event_type].add(
            (
                _timestamp_format(records[original]["timestamp"]),
                _timestamp_format(records[duplicate]["timestamp"]),
            )
        )
    assert set(formats_by_type) == {"visit", "download", "bookmark"}
    for kind, formats in formats_by_type.items():
        assert any(kept_fmt != dup_fmt for kept_fmt, dup_fmt in formats), kind

    # Same URL and instant under different types: one row per type, none skipped.
    types_at: dict[tuple[str, str], set[str]] = defaultdict(set)
    for row in page.events:
        types_at[(row[0], row[3])].add(row[2].lower())
    cross_type = {key: kinds for key, kinds in types_at.items() if len(kinds) > 1}
    assert any(kinds == {"visit", "download", "bookmark"} for kinds in cross_type.values())

    evidence["duplicate_pairs"] = [f"{dup}->{orig}" for dup, orig in pairs]
    evidence["kept_events"] = dict(sorted(kept.items()))
    evidence["formats_merged"] = {
        event_type: sorted(f"{a}={b}" for a, b in formats if a != b)
        for event_type, formats in sorted(formats_by_type.items())
    }
    evidence["cross_type_kept"] = {
        f"{utc} {url}": sorted(kinds) for (utc, url), kinds in sorted(cross_type.items())
    }
