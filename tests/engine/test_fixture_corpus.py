"""Run the engine pipeline over the whole fixture corpus (S05; outcomes.json, T1-T3).

One parametrized runner checks every expectation that ``outcomes.json`` records for a
fixture, using the packaged rule catalogue and threshold 5. ``security-tampered`` is a
hash-level rejection (D-12): the pipeline never hashes, so it is covered by intake (S06b).
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from evidence_desk.core.time import to_utc_iso
from evidence_desk.engine.artifact import ArtifactRejected
from evidence_desk.engine.catalogue import load_default_catalogue
from evidence_desk.engine.models import Rule
from evidence_desk.engine.pipeline import PipelineResult, run_pipeline
from evidence_desk.engine.rules import rule_from_catalogue
from evidence_desk.engine.timeline import DUPLICATE, sort_events

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
OUTCOMES: dict[str, Any] = json.loads(
    (FIXTURES / "expected" / "outcomes.json").read_text(encoding="utf-8")
)
ENTRIES: list[dict[str, Any]] = OUTCOMES["fixtures"]
THRESHOLD = 5
HASH_LEVEL_ONLY = {"security-tampered"}

Expectation = dict[str, Any]
Check = Callable[[PipelineResult, Any], None]


def catalogue_rules() -> list[Rule]:
    return [rule_from_catalogue(rule) for rule in load_default_catalogue()]


def run_fixture(entry: dict[str, Any], *, threshold: int = THRESHOLD) -> PipelineResult:
    payload = (FIXTURES / entry["path"]).read_bytes()
    return run_pipeline(payload, catalogue_rules(), threshold=threshold)


# --- one checker per expectation key --------------------------------------------------


def check_event_counts(result: PipelineResult, expected: dict[str, int]) -> None:
    counts = Counter(event.event_type for event in result.events)
    assert dict(counts) == expected


def check_duplicates(result: PipelineResult, expected: int) -> None:
    assert sum(1 for record in result.skipped if record.reason_code == DUPLICATE) == expected


def check_duplicate_pairs(result: PipelineResult, expected: list[list[int]]) -> None:
    pairs = [
        [record.record_index, record.duplicate_of_record_index]
        for record in result.skipped
        if record.reason_code == DUPLICATE
    ]
    assert pairs == expected


def check_quarantined(result: PipelineResult, expected: dict[str, int]) -> None:
    counts = Counter(
        record.reason_code for record in result.skipped if record.reason_code != DUPLICATE
    )
    assert dict(counts) == expected


def check_quarantined_records(result: PipelineResult, expected: list[list[Any]]) -> None:
    records = [
        [record.record_index, record.reason_code]
        for record in result.skipped
        if record.reason_code != DUPLICATE
    ]
    assert records == expected


def check_warnings(result: PipelineResult, expected: dict[str, int]) -> None:
    assert dict(Counter(warning.reason_code for warning in result.warnings)) == expected


def check_warning_fields(result: PipelineResult, expected: list[list[Any]]) -> None:
    assert [[warning.record_index, warning.field] for warning in result.warnings] == expected


def check_utc_by_record_id(result: PipelineResult, expected: dict[str, str]) -> None:
    actual = {
        event.source_record_id: to_utc_iso(event.event_time_utc)
        for event in result.events
        if event.source_record_id in expected
    }
    assert actual == expected


def check_score(result: PipelineResult, expected: int) -> None:
    assert result.analysis.score == expected


def check_decision(result: PipelineResult, expected: str) -> None:
    assert result.analysis.decision == expected


def check_matched_rules(result: PipelineResult, expected: list[str]) -> None:
    assert sorted(match.rule_code for match in result.analysis.matches) == sorted(expected)


CHECKS: dict[str, Check] = {
    "event_counts": check_event_counts,
    "duplicates": check_duplicates,
    "duplicate_pairs": check_duplicate_pairs,
    "quarantined": check_quarantined,
    "quarantined_records": check_quarantined_records,
    "warnings": check_warnings,
    "warning_fields": check_warning_fields,
    "utc_by_record_id": check_utc_by_record_id,
    "score": check_score,
    "decision": check_decision,
    "matched_rules": check_matched_rules,
}
# Keys handled outside CHECKS: acceptance, the file-level error code, and the
# alternate threshold (which needs a second run).
SPECIAL_KEYS = {"accepted", "error_code", "alternate_threshold"}


def corpus_params() -> list[Any]:
    params = []
    for entry in ENTRIES:
        marks = []
        if entry["fixture_id"] in HASH_LEVEL_ONLY:
            marks.append(
                pytest.mark.skip(reason="hash-level rejection; the pipeline never hashes (S06b)")
            )
        params.append(pytest.param(entry, id=entry["fixture_id"], marks=marks))
    return params


@pytest.mark.parametrize("entry", corpus_params())
def test_fixture_matches_expected_outcome(entry: dict[str, Any]) -> None:
    expect: Expectation = entry["expect"]
    unknown = set(expect) - set(CHECKS) - SPECIAL_KEYS
    assert not unknown, f"no checker for expectation keys {sorted(unknown)}"

    if not expect["accepted"]:
        with pytest.raises(ArtifactRejected) as caught:
            run_fixture(entry)
        assert caught.value.code == expect["error_code"]
        return

    assert "error_code" not in expect
    result = run_fixture(entry)
    for key, check in CHECKS.items():
        if key in expect:
            check(result, expect[key])

    # Invariants that hold for every accepted fixture.
    assert list(result.events) == sort_events(result.events)
    indexes = [record.record_index for record in result.skipped]
    assert indexes == sorted(indexes)
    assert result.analysis.threshold == THRESHOLD


def test_threshold_boundary_alternate_threshold() -> None:
    (entry,) = [e for e in ENTRIES if "alternate_threshold" in e["expect"]]
    expect = entry["expect"]
    alternate = expect["alternate_threshold"]

    at_default = run_fixture(entry)
    assert at_default.analysis.score == THRESHOLD == expect["score"]
    assert at_default.analysis.decision == "flagged"

    raised = run_fixture(entry, threshold=alternate["threshold"])
    assert raised.analysis.score == expect["score"]
    assert raised.analysis.threshold == alternate["threshold"]
    assert raised.analysis.decision == alternate["decision"]


def test_every_catalogue_rule_fires_across_normal_and_adverse_fixtures() -> None:
    fired: set[str] = set()
    for entry in ENTRIES:
        if entry["label"] in {"normal", "adverse"}:
            fired |= {match.rule_code for match in run_fixture(entry).analysis.matches}

    assert fired == {rule.code for rule in load_default_catalogue()}


def test_bookmark_only_fixture_matches_through_bookmarks() -> None:
    (entry,) = [e for e in ENTRIES if e["fixture_id"] == "adverse-03-bookmarks"]
    result = run_fixture(entry)
    by_id = {event.id: event for event in result.events}

    matched_ids = {i for match in result.analysis.matches for i in match.event_ids}
    assert matched_ids
    assert {by_id[event_id].event_type for event_id in matched_ids} == {"bookmark"}
