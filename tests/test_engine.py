"""Engine primitives: hashing, manifests, timestamps, deduplication, and rules."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from evidence_desk.engine.hashing import sha256_bytes, sha256_file
from evidence_desk.engine.manifest import ManifestError, parse_manifest, verify_artifact
from evidence_desk.engine.models import Rule, TimelineEvent
from evidence_desk.engine.rules import build_rule, evaluate_rules
from evidence_desk.engine.timeline import deduplicate, normalize_event_time, sort_events


def event(
    event_id: str,
    event_type: str,
    url: str,
    timestamp: str,
    title: str | None = None,
    record_index: int = 0,
) -> TimelineEvent:
    return TimelineEvent(
        id=event_id,
        event_type=event_type,  # type: ignore[arg-type]
        url=url,
        title=title,
        event_time_utc=datetime.fromisoformat(timestamp.replace("Z", "+00:00")),
        record_index=record_index,
    )


def test_sha256_known_vector(tmp_path: Path) -> None:
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_bytes(b"abc") == expected

    artifact = tmp_path / "artifact.json"
    artifact.write_bytes(b"abc")
    assert sha256_file(artifact) == sha256_bytes(b"abc")


def test_manifest_validation_and_verification(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.json"
    artifact.write_bytes(b"trusted-content")
    digest = sha256_bytes(b"trusted-content")
    manifest = parse_manifest(
        json.dumps(
            {
                "schema_version": "1",
                "artifact_filename": "artifact.json",
                "expected_sha256": digest,
                "metadata": {"fixture": "normal-1"},
            }
        )
    )

    result = verify_artifact(artifact, manifest)

    assert result.matches
    assert result.status == "verified"
    assert result.expected_sha256 == digest


def test_manifest_rejects_malformed_digest() -> None:
    with pytest.raises(ManifestError):
        parse_manifest(
            {
                "schema_version": "1",
                "artifact_filename": "artifact.json",
                "expected_sha256": "not-a-digest",
            }
        )


def test_timestamp_normalization_rejects_naive_values() -> None:
    assert normalize_event_time("2026-01-01T12:00:00+02:00") == "2026-01-01T10:00:00Z"
    with pytest.raises(ValueError, match="timezone"):
        normalize_event_time("2026-01-01T12:00:00")


def test_timeline_is_sorted_and_deduplicated() -> None:
    first = event("1", "visit", "https://example.test/a", "2026-01-01T10:00:00Z", record_index=0)
    duplicate = event(
        "2", "visit", "https://example.test/a", "2026-01-01T10:00:00Z", record_index=1
    )
    later = event("3", "bookmark", "https://example.test/a", "2026-01-01T11:00:00Z", record_index=2)

    unique, skipped = deduplicate([later, duplicate, first])

    assert [item.id for item in unique] == ["1", "3"]
    assert len(skipped) == 1
    assert skipped[0].record_index == 1
    assert skipped[0].reason_code == "DUPLICATE"
    assert skipped[0].duplicate_of_record_index == 0
    assert [item.id for item in sort_events([later, first])] == ["1", "3"]


def keyword_rule(code: str, name: str, version: int, weight: int, keyword: str) -> Rule:
    return build_rule(
        rule_id=None,
        code=code,
        name=name,
        version=version,
        weight=weight,
        event_types=("visit", "download", "bookmark"),
        fields=("url", "title"),
        keywords=(keyword,),
    )


def test_weighted_rules_explain_the_score() -> None:
    events = [
        event(
            "1",
            "visit",
            "https://malware.example/dropper",
            "2026-01-01T10:00:00Z",
            "Free download",
        ),
        event(
            "2",
            "bookmark",
            "https://news.example/",
            "2026-01-01T11:00:00Z",
            "News",
        ),
    ]
    rules = [
        keyword_rule("R-HOST", "Suspicious host", 1, 4, "malware"),
        keyword_rule("R-LURE", "Download lure", 2, 3, "free download"),
        keyword_rule("R-NEWS", "News", 1, 1, "news"),
    ]

    result = evaluate_rules(events, rules, threshold=7)

    assert result.score == 8
    assert result.decision == "flagged"
    assert len(result.matches) == 3
    assert result.matches[0].matched_keywords == ("malware",)
    assert "Suspicious host v1 matched malware in 1 event(s) (+4)" in result.reasons


def test_rules_below_threshold_are_clear() -> None:
    events = [event("1", "visit", "https://example.test", "2026-01-01T10:00:00Z")]
    rules = [keyword_rule("R-EX", "Example", 1, 2, "example")]

    result = evaluate_rules(events, rules, threshold=5)

    assert result.score == 2
    assert result.decision == "clear"


def test_dedupe_keeps_cross_type_events() -> None:
    visited = event("1", "visit", "https://example.test", "2026-01-01T10:00:00Z", record_index=0)
    bookmarked = event(
        "2", "bookmark", "https://example.test", "2026-01-01T10:00:00Z", record_index=1
    )

    unique, skipped = deduplicate([visited, bookmarked])

    assert len(unique) == 2
    assert skipped == []


def test_utc_datetime_fixture_is_aware() -> None:
    parsed = event("1", "visit", "https://example.test", "2026-01-01T10:00:00Z")
    assert parsed.event_time_utc.tzinfo == UTC
