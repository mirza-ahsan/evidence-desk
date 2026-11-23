"""Unit tests for the S02 repositories against a temporary SQLite database."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from evidence_desk.db.database import Database
from evidence_desk.engine.catalogue import load_default_catalogue
from evidence_desk.repositories import _rows, analysis, events, evidence, rules, settings, skipped
from evidence_desk.repositories.cases import insert_case
from evidence_desk.repositories.users import UserRepository
from evidence_desk.services.rules import seed_rule_catalogue

TS = "2026-01-01T00:00:00.000000Z"


@dataclass(frozen=True)
class Ctx:
    connection: sqlite3.Connection
    user_id: int
    case_id: int
    other_case_id: int


@pytest.fixture
def database(tmp_path: Path) -> Database:
    db = Database(tmp_path / "repo.sqlite3")
    db.initialize()
    return db


@pytest.fixture
def ctx(database: Database) -> Iterator[Ctx]:
    """A connection with an analyst and two cases. Changes are never committed."""
    with database.connect() as connection:
        user = UserRepository().create(
            connection, username="analyst", password_hash="x", role="analyst"
        )
        for number in ("EDC-1", "EDC-2"):
            insert_case(
                connection,
                case_number=number,
                title=f"Case {number}",
                examiner="Examiner",
                owner_id=user.id,
                timestamp=TS,
            )
        ids = [int(r["id"]) for r in connection.execute("SELECT id FROM cases ORDER BY id")]
        yield Ctx(connection, user.id, ids[0], ids[1])


def _evidence(c: Ctx, case_id: int, stored: str, status: evidence.VerificationStatus) -> int:
    return evidence.insert_evidence(
        c.connection,
        case_id=case_id,
        manifest_id=None,
        original_filename="artifact.json",
        stored_filename=stored,
        content_type="application/json",
        size_bytes=123,
        actual_sha256="a" * 64,
        expected_sha256="a" * 64 if status == "verified" else "b" * 64,
        verification_status=status,
        rejection_reason=None if status == "verified" else "HASH_MISMATCH",
        uploaded_by=c.user_id,
        created_at=TS,
    )


def _new_event(
    case_id: int,
    evidence_id: int,
    artifact_id: int,
    *,
    index: int,
    event_type: events.EventType,
    time: str,
    url: str,
) -> events.NewEvent:
    return events.NewEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        artifact_id=artifact_id,
        event_type=event_type,
        url=url,
        title="Title" if event_type != "download" else None,
        filename="tool.exe" if event_type == "download" else None,
        folder="Bar/Dev" if event_type == "bookmark" else None,
        raw_time=time,
        event_time_utc=time,
        dedupe_key=f"fp-{case_id}-{index}",
        record_index=index,
        source_record_id=f"r{index}",
        created_at=TS,
    )


# --- evidence -------------------------------------------------------------


def test_insert_and_get_verified_evidence(ctx: Ctx) -> None:
    assert evidence.get_verified_evidence(ctx.connection, ctx.case_id) is None
    _evidence(ctx, ctx.case_id, "rejected.json", "rejected")
    assert evidence.get_verified_evidence(ctx.connection, ctx.case_id) is None

    verified_id = _evidence(ctx, ctx.case_id, "verified.json", "verified")
    record = evidence.get_verified_evidence(ctx.connection, ctx.case_id)

    assert record is not None
    assert record.id == verified_id
    assert record.case_id == ctx.case_id
    assert record.manifest_id is None
    assert record.stored_filename == "verified.json"
    assert record.content_type == "application/json"
    assert record.size_bytes == 123
    assert record.actual_sha256 == record.expected_sha256 == "a" * 64
    assert record.verification_status == "verified"
    assert record.rejection_reason is None
    assert record.uploaded_by == ctx.user_id
    assert record.created_at == TS


def test_second_verified_evidence_is_rejected(ctx: Ctx) -> None:
    _evidence(ctx, ctx.case_id, "one.json", "verified")
    with pytest.raises(sqlite3.IntegrityError):
        _evidence(ctx, ctx.case_id, "two.json", "verified")
    # The slot is per case: another case can still hold a verified artifact.
    _evidence(ctx, ctx.other_case_id, "three.json", "verified")


def test_list_evidence_is_scoped_and_ordered(ctx: Ctx) -> None:
    first = _evidence(ctx, ctx.case_id, "a.json", "rejected")
    _evidence(ctx, ctx.other_case_id, "other.json", "rejected")
    second = _evidence(ctx, ctx.case_id, "b.json", "verified")

    listed = evidence.list_evidence(ctx.connection, ctx.case_id)

    assert [r.id for r in listed] == [first, second]
    assert listed[0].rejection_reason == "HASH_MISMATCH"
    assert evidence.list_evidence(ctx.connection, 999) == []


# --- artifacts and events -------------------------------------------------


def test_insert_artifact_returns_id(ctx: Ctx) -> None:
    evidence_id = _evidence(ctx, ctx.case_id, "e.json", "verified")
    artifact_id = events.insert_artifact(
        ctx.connection,
        evidence_id=evidence_id,
        source_format="evidence-desk-artifact/1",
        artifact_kind="history",
        parsed_at=TS,
    )
    row = ctx.connection.execute(
        "SELECT evidence_id, artifact_kind FROM artifacts WHERE id = ?", (artifact_id,)
    ).fetchone()
    assert tuple(row) == (evidence_id, "history")


def test_insert_events_returns_ids_and_lists_in_timeline_order(ctx: Ctx) -> None:
    evidence_id = _evidence(ctx, ctx.case_id, "e.json", "verified")
    artifact_id = events.insert_artifact(
        ctx.connection,
        evidence_id=evidence_id,
        source_format="evidence-desk-artifact/1",
        artifact_kind="history",
        parsed_at=TS,
    )
    t1 = "2026-01-01T10:00:00.000000Z"
    t2 = "2026-01-01T11:00:00.000000Z"

    def make(index: int, event_type: events.EventType, time: str, url: str) -> events.NewEvent:
        return _new_event(
            ctx.case_id,
            evidence_id,
            artifact_id,
            index=index,
            event_type=event_type,
            time=time,
            url=url,
        )

    # File order deliberately differs from D-16 order.
    batch = [
        make(0, "visit", t2, "https://a.example/"),
        make(1, "visit", t1, "https://b.example/"),
        make(2, "download", t1, "https://b.example/"),
        make(3, "visit", t1, "https://a.example/"),
        make(4, "bookmark", t1, "https://z.example/"),
        make(5, "visit", t1, "https://a.example/"),
    ]
    ids = events.insert_events(ctx.connection, batch)

    assert len(ids) == len(set(ids)) == 6
    listed = events.list_events_for_case(ctx.connection, ctx.case_id)
    # (UTC time, type, URL, record index)
    assert [e.record_index for e in listed] == [4, 2, 3, 5, 1, 0]
    assert {e.id: e.record_index for e in listed} == dict(zip(ids, range(6), strict=True))

    bookmark = listed[0]
    assert bookmark.event_type == "bookmark"
    assert bookmark.folder == "Bar/Dev"
    assert bookmark.filename is None
    assert bookmark.evidence_id == evidence_id
    assert bookmark.artifact_id == artifact_id
    assert bookmark.source_record_id == "r4"
    assert bookmark.raw_time == t1
    assert bookmark.dedupe_key == f"fp-{ctx.case_id}-4"
    assert listed[1].filename == "tool.exe"
    assert listed[1].title is None


def test_insert_events_with_empty_batch(ctx: Ctx) -> None:
    assert events.insert_events(ctx.connection, []) == []
    assert events.list_events_for_case(ctx.connection, ctx.case_id) == []


def test_event_fingerprint_is_unique_per_case(ctx: Ctx) -> None:
    evidence_id = _evidence(ctx, ctx.case_id, "e.json", "verified")
    artifact_id = events.insert_artifact(
        ctx.connection,
        evidence_id=evidence_id,
        source_format="f",
        artifact_kind="history",
        parsed_at=TS,
    )
    event = _new_event(
        ctx.case_id, evidence_id, artifact_id, index=0, event_type="visit", time=TS, url="u"
    )
    events.insert_events(ctx.connection, [event])
    with pytest.raises(sqlite3.IntegrityError):
        events.insert_events(ctx.connection, [replace(event, record_index=1)])


def test_events_are_scoped_to_case(ctx: Ctx) -> None:
    other_evidence = _evidence(ctx, ctx.other_case_id, "o.json", "verified")
    artifact_id = events.insert_artifact(
        ctx.connection,
        evidence_id=other_evidence,
        source_format="f",
        artifact_kind="bookmarks",
        parsed_at=TS,
    )
    events.insert_events(
        ctx.connection,
        [
            _new_event(
                ctx.other_case_id,
                other_evidence,
                artifact_id,
                index=0,
                event_type="bookmark",
                time=TS,
                url="u",
            )
        ],
    )
    assert events.list_events_for_case(ctx.connection, ctx.case_id) == []
    assert len(events.list_events_for_case(ctx.connection, ctx.other_case_id)) == 1


# --- skipped records and field warnings -----------------------------------


def test_skipped_records_bulk_insert_and_list(ctx: Ctx) -> None:
    evidence_id = _evidence(ctx, ctx.case_id, "e.json", "verified")
    other_evidence = _evidence(ctx, ctx.other_case_id, "o.json", "verified")
    skipped.insert_skipped_records(
        ctx.connection,
        [
            skipped.NewSkippedRecord(
                case_id=ctx.case_id,
                evidence_id=evidence_id,
                record_index=7,
                source_record_id="dup",
                reason_code="DUPLICATE",
                field=None,
                duplicate_of_record_index=2,
                created_at=TS,
            ),
            skipped.NewSkippedRecord(
                case_id=ctx.case_id,
                evidence_id=evidence_id,
                record_index=3,
                source_record_id=None,
                reason_code="MISSING_URL",
                field="url",
                duplicate_of_record_index=None,
                created_at=TS,
            ),
            skipped.NewSkippedRecord(
                case_id=ctx.other_case_id,
                evidence_id=other_evidence,
                record_index=0,
                source_record_id=None,
                reason_code="INVALID_RECORD",
                field=None,
                duplicate_of_record_index=None,
                created_at=TS,
            ),
        ],
    )

    listed = skipped.list_skipped_records(ctx.connection, ctx.case_id)

    assert [(r.record_index, r.reason_code) for r in listed] == [
        (3, "MISSING_URL"),
        (7, "DUPLICATE"),
    ]
    assert listed[0].field == "url"
    assert listed[0].source_record_id is None
    assert listed[0].duplicate_of_record_index is None
    assert listed[1].duplicate_of_record_index == 2
    assert listed[1].source_record_id == "dup"
    assert listed[1].evidence_id == evidence_id
    assert listed[1].created_at == TS


def test_skipped_records_empty(ctx: Ctx) -> None:
    skipped.insert_skipped_records(ctx.connection, [])
    assert skipped.list_skipped_records(ctx.connection, ctx.case_id) == []


def test_field_warnings_bulk_insert_and_list(ctx: Ctx) -> None:
    evidence_id = _evidence(ctx, ctx.case_id, "e.json", "verified")

    def warning(index: int, field: str) -> skipped.NewFieldWarning:
        return skipped.NewFieldWarning(
            case_id=ctx.case_id,
            evidence_id=evidence_id,
            record_index=index,
            field=field,
            reason_code="INVALID_OPTIONAL_FIELD",
            created_at=TS,
        )

    skipped.insert_field_warnings(
        ctx.connection, [warning(5, "title"), warning(1, "title"), warning(1, "folder")]
    )

    listed = skipped.list_field_warnings(ctx.connection, ctx.case_id)

    assert [(w.record_index, w.field) for w in listed] == [
        (1, "folder"),
        (1, "title"),
        (5, "title"),
    ]
    assert all(w.reason_code == "INVALID_OPTIONAL_FIELD" for w in listed)
    assert all(w.evidence_id == evidence_id for w in listed)
    assert skipped.list_field_warnings(ctx.connection, ctx.other_case_id) == []


# --- rules ----------------------------------------------------------------


def test_list_active_rules_returns_seeded_catalogue(database: Database) -> None:
    seed_rule_catalogue(database)
    with database.connect() as connection:
        active = rules.list_active_rules(connection)

    assert [r.code for r in active] == ["R-ANON", "R-ANTI", "R-CRED", "R-EXEC", "R-EXFIL", "R-EXPL"]
    exec_rule = next(r for r in active if r.code == "R-EXEC")
    assert exec_rule.event_types == ("download",)
    assert exec_rule.fields == ("filename",)
    assert exec_rule.keywords == (".exe", ".scr", ".bat", ".ps1", ".vbs", ".msi")
    assert exec_rule.weight == 3
    assert exec_rule.version == 1
    assert exec_rule.is_enabled is True
    assert exec_rule.description


def test_list_active_rules_picks_highest_enabled_version(ctx: Ctx) -> None:
    insert = (
        "INSERT INTO rules (code, name, version, weight, keywords_json, is_enabled, "
        "created_at, updated_at) VALUES (?, ?, ?, ?, '[\"k\"]', ?, ?, ?)"
    )
    for code, name, version, weight, enabled in [
        ("R-A", "A", 1, 1, 1),
        ("R-A", "A", 2, 2, 1),
        ("R-A", "A", 3, 3, 0),  # disabled: not active even though highest
        ("R-B", "B", 1, 4, 0),  # no enabled version at all
        ("R-C", "C", 1, 5, 1),
    ]:
        ctx.connection.execute(insert, (code, name, version, weight, enabled, TS, TS))
    ctx.connection.execute(
        "INSERT INTO rules (name, version, weight, keywords_json, created_at, updated_at) "
        "VALUES ('Legacy without code', 1, 1, '[\"k\"]', ?, ?)",
        (TS, TS),
    )

    active = rules.list_active_rules(ctx.connection)

    assert [(r.code, r.version, r.weight) for r in active] == [("R-A", 2, 2), ("R-C", 1, 5)]
    # Migration defaults apply to rows inserted without explicit JSON columns.
    assert active[0].event_types == ("visit", "download", "bookmark")
    assert active[0].fields == ("url", "title")
    assert active[0].description is None


def test_insert_missing_rules_counts_only_new_rows(database: Database) -> None:
    catalogue = load_default_catalogue()
    with database.transaction() as connection:
        assert rules.insert_missing_rules(connection, catalogue, timestamp=TS) == 6
        assert rules.insert_missing_rules(connection, catalogue, timestamp=TS) == 0
        assert rules.insert_missing_rules(connection, [], timestamp=TS) == 0


# --- analysis -------------------------------------------------------------


def _result(
    c: Ctx, *, score: int, threshold: int, at: str, run_by: int | None
) -> analysis.NewAnalysisResult:
    return analysis.NewAnalysisResult(
        case_id=c.case_id,
        score=score,
        threshold=threshold,
        decision="flagged" if score >= threshold else "clear",
        engine_version="0.1.0",
        evaluated_rules=[
            analysis.EvaluatedRule("R-EXEC", 1),
            analysis.EvaluatedRule("R-ANON", 1),
            analysis.EvaluatedRule("R-CRED", 1),
        ],
        evaluated_at=at,
        run_by=run_by,
    )


def test_insert_analysis_result_with_matches_and_read_latest(ctx: Ctx) -> None:
    assert analysis.get_latest_analysis(ctx.connection, ctx.case_id) is None

    result_id = analysis.insert_analysis_result(
        ctx.connection,
        _result(ctx, score=8, threshold=5, at=TS, run_by=ctx.user_id),
        [
            analysis.NewRuleMatch(
                rule_id=None,
                rule_code="R-CRED",
                rule_name="Credential theft tooling",
                rule_version=1,
                rule_weight=5,
                matched_keywords=["mimikatz", "hashcat"],
                matched_event_ids=[3, 1],
            ),
            analysis.NewRuleMatch(
                rule_id=None,
                rule_code="R-EXEC",
                rule_name="Executable or script download",
                rule_version=1,
                rule_weight=3,
                matched_keywords=[".exe"],
                matched_event_ids=[2],
            ),
        ],
    )

    latest = analysis.get_latest_analysis(ctx.connection, ctx.case_id)

    assert latest is not None
    assert latest.id == result_id
    assert (latest.score, latest.threshold, latest.decision) == (8, 5, "flagged")
    assert latest.engine_version == "0.1.0"
    assert latest.evaluated_at == TS
    assert latest.run_by == ctx.user_id
    assert latest.run_by_username == "analyst"
    # Stored sorted by code regardless of input order (contract §4).
    assert [r.code for r in latest.evaluated_rules] == ["R-ANON", "R-CRED", "R-EXEC"]
    raw = ctx.connection.execute(
        "SELECT evaluated_rules_json FROM analysis_results WHERE id = ?", (result_id,)
    ).fetchone()[0]
    assert raw == (
        '[{"code":"R-ANON","version":1},{"code":"R-CRED","version":1},'
        '{"code":"R-EXEC","version":1}]'
    )
    # Matches preserve the caller's keyword and event-ID order.
    assert [m.rule_code for m in latest.matches] == ["R-CRED", "R-EXEC"]
    assert latest.matches[0].matched_keywords == ("mimikatz", "hashcat")
    assert latest.matches[0].matched_event_ids == (3, 1)
    assert latest.matches[0].analysis_result_id == result_id
    assert latest.matches[0].rule_id is None
    assert latest.matches[1].rule_weight == 3


def test_insert_analysis_result_links_rule_ids(ctx: Ctx) -> None:
    rules.insert_missing_rules(ctx.connection, load_default_catalogue(), timestamp=TS)
    rule = next(r for r in rules.list_active_rules(ctx.connection) if r.code == "R-ANON")
    analysis.insert_analysis_result(
        ctx.connection,
        _result(ctx, score=2, threshold=5, at=TS, run_by=None),
        [
            analysis.NewRuleMatch(
                rule_id=rule.id,
                rule_code=rule.code,
                rule_name=rule.name,
                rule_version=rule.version,
                rule_weight=rule.weight,
                matched_keywords=["free vpn"],
                matched_event_ids=[],
            )
        ],
    )
    latest = analysis.get_latest_analysis(ctx.connection, ctx.case_id)
    assert latest is not None
    assert latest.decision == "clear"
    assert latest.run_by is None
    assert latest.run_by_username is None
    assert latest.matches[0].rule_id == rule.id


def test_result_without_matches(ctx: Ctx) -> None:
    analysis.insert_analysis_result(
        ctx.connection, _result(ctx, score=0, threshold=5, at=TS, run_by=ctx.user_id), []
    )
    latest = analysis.get_latest_analysis(ctx.connection, ctx.case_id)
    assert latest is not None
    assert latest.matches == ()


def test_history_is_newest_first_and_results_are_not_rewritten(ctx: Ctx) -> None:
    first = analysis.insert_analysis_result(
        ctx.connection,
        _result(ctx, score=5, threshold=5, at="2026-01-01T10:00:00.000000Z", run_by=ctx.user_id),
        [],
    )
    second = analysis.insert_analysis_result(
        ctx.connection,
        _result(ctx, score=5, threshold=6, at="2026-01-01T11:00:00.000000Z", run_by=ctx.user_id),
        [],
    )

    history = analysis.list_analysis_history(ctx.connection, ctx.case_id)
    latest = analysis.get_latest_analysis(ctx.connection, ctx.case_id)

    assert [(h.id, h.threshold, h.decision) for h in history] == [
        (second, 6, "clear"),
        (first, 5, "flagged"),
    ]
    assert history[0].run_by_username == "analyst"
    assert history[0].evaluated_at == "2026-01-01T11:00:00.000000Z"
    assert latest is not None
    assert latest.id == second
    assert analysis.list_analysis_history(ctx.connection, ctx.other_case_id) == []


# --- settings -------------------------------------------------------------


def test_get_score_threshold_defaults_to_seeded_five(ctx: Ctx) -> None:
    assert settings.get_score_threshold(ctx.connection) == 5


def test_set_score_threshold_round_trips_and_records_actor(ctx: Ctx) -> None:
    settings.set_score_threshold(ctx.connection, 6, updated_by=ctx.user_id, timestamp=TS)

    assert settings.get_score_threshold(ctx.connection) == 6
    row = ctx.connection.execute(
        "SELECT value, updated_at, updated_by FROM settings WHERE key = 'score_threshold'"
    ).fetchone()
    assert tuple(row) == ("6", TS, ctx.user_id)


@pytest.mark.parametrize("value", [1, 50])
def test_set_score_threshold_accepts_bounds(ctx: Ctx, value: int) -> None:
    settings.set_score_threshold(ctx.connection, value, updated_by=None, timestamp=TS)
    assert settings.get_score_threshold(ctx.connection) == value


@pytest.mark.parametrize("value", [0, 51, -1, True, "6", 5.0])
def test_set_score_threshold_rejects_invalid_values(ctx: Ctx, value: object) -> None:
    with pytest.raises(ValueError, match="1 to 50"):
        settings.set_score_threshold(
            ctx.connection,
            value,  # type: ignore[arg-type]
            updated_by=None,
            timestamp=TS,
        )
    assert settings.get_score_threshold(ctx.connection) == 5


def test_set_score_threshold_recreates_missing_row(ctx: Ctx) -> None:
    ctx.connection.execute("DELETE FROM settings WHERE key = 'score_threshold'")
    with pytest.raises(LookupError):
        settings.get_score_threshold(ctx.connection)
    settings.set_score_threshold(ctx.connection, 7, updated_by=None, timestamp=TS)
    assert settings.get_score_threshold(ctx.connection) == 7


# --- corrupt JSON columns -------------------------------------------------


@pytest.mark.parametrize(
    ("loader", "payload"),
    [
        (_rows.load_str_tuple, '{"a": 1}'),
        (_rows.load_str_tuple, "[1]"),
        (_rows.load_int_tuple, '["1"]'),
        (_rows.load_int_tuple, "[true]"),
    ],
)
def test_json_column_loaders_reject_wrong_shapes(
    loader: Callable[[str], tuple[object, ...]], payload: str
) -> None:
    with pytest.raises(ValueError, match="expected a JSON array"):
        loader(payload)


def test_corrupt_evaluated_rules_json_is_not_silently_accepted(ctx: Ctx) -> None:
    result_id = analysis.insert_analysis_result(
        ctx.connection, _result(ctx, score=0, threshold=5, at=TS, run_by=None), []
    )
    ctx.connection.execute(
        "UPDATE analysis_results SET evaluated_rules_json = '{}' WHERE id = ?", (result_id,)
    )
    with pytest.raises(ValueError, match="JSON array"):
        analysis.get_latest_analysis(ctx.connection, ctx.case_id)
