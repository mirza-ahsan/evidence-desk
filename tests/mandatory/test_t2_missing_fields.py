"""T2: missing and malformed fields in all three event types (FR-3, D-09)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi.testclient import TestClient

from evidence_desk.engine.artifact import EVENT_TYPE_ALIASES
from tests.mandatory.helpers import (
    OUTCOMES,
    fixture_events,
    read_timeline,
    rows,
    upload_fixture,
)
from tests.security.conftest import OwnedCase

FIXTURE = "edge-missing-fields"


def _canonical_type(record: Any) -> str | None:
    if not isinstance(record, dict) or not isinstance(record.get("type"), str):
        return None
    return EVENT_TYPE_ALIASES.get(record["type"].strip().lower())


def test_t2_missing_fields_are_quarantined_or_warned_on_the_timeline(
    client: TestClient, owned_case: OwnedCase, evidence: dict[str, Any]
) -> None:
    """
    ID: T2
    Title: Missing and malformed fields across visits, downloads and bookmarks are
        handled safely with a clear result
    Preconditions: A signed-in Analyst owns a new case with the edge-missing-fields
        manifest registered.
    Input: Upload edge-missing-fields.json: for each type a missing URL, a missing or
        invalid timestamp, a URL of the wrong type and optional fields of the wrong type,
        plus records that are not objects, a missing type and an unknown type. Then open
        the timeline page and the case page.
    Expected: The upload is verified. Every broken required field is a skipped record
        with the outcomes.json reason code at its record index, every bad optional field
        is a field warning (INVALID_OPTIONAL_FIELD) on a kept event, both tables are on
        the timeline page, kept events per type match, and the case shows a clear result.
    """
    expect = OUTCOMES[FIXTURE]["expect"]
    response = upload_fixture(client, owned_case.database, owned_case.number, FIXTURE)
    assert response.status_code == 303

    page = read_timeline(client, owned_case.number)
    skipped = [(int(row[0]), row[2]) for row in page.skipped]
    assert skipped == [tuple(record) for record in expect["quarantined_records"]]
    warnings = [(int(row[0]), row[1], row[2]) for row in page.warnings]
    assert warnings == [
        (index, field, "INVALID_OPTIONAL_FIELD") for index, field in expect["warning_fields"]
    ]
    kept_types = Counter(row[2].lower() for row in page.events)
    assert dict(kept_types) == expect["event_counts"]

    # The quarantined and warned records cover all three canonical types.
    records = fixture_events(FIXTURE)
    quarantined_types = {_canonical_type(records[index]) for index, _ in skipped} - {None}
    warned_types = {_canonical_type(records[index]) for index, _, _ in warnings}
    assert quarantined_types == {"visit", "download", "bookmark"}
    assert warned_types == {"visit", "download", "bookmark"}

    (result,) = rows(owned_case.database, "SELECT score, decision FROM analysis_results")
    assert (result["score"], result["decision"]) == (expect["score"], expect["decision"])
    case_page = client.get(f"/cases/{owned_case.number}")
    assert case_page.status_code == 200
    assert 'aria-label="Clear"' in case_page.text

    evidence["quarantined_by_code"] = dict(sorted(Counter(code for _, code in skipped).items()))
    evidence["field_warnings"] = [f"{index}:{field}" for index, field, _ in warnings]
    evidence["quarantined_types"] = sorted(quarantined_types)
    evidence["warned_types"] = sorted(warned_types)
    evidence["kept_events"] = dict(sorted(kept_types.items()))
    evidence["decision"] = f"score {result['score']}, {result['decision']}"
