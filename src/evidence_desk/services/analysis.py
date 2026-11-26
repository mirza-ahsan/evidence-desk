"""Stored case analysis and append-only re-runs (D-22, D-23)."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from evidence_desk import __version__
from evidence_desk.core.errors import AppError
from evidence_desk.core.time import now_iso, parse_iso8601_utc
from evidence_desk.db.database import Database
from evidence_desk.engine.models import AnalysisResult, EventType, TimelineEvent
from evidence_desk.engine.rules import (
    CLEAR_ACTION,
    FLAGGED_ACTION,
    NO_MATCH_REASON,
    TRIAGE_DISCLAIMER,
    evaluate_rules,
)
from evidence_desk.repositories.analysis import (
    AnalysisRecord,
    AnalysisSummary,
    EvaluatedRule,
    NewAnalysisResult,
    NewRuleMatch,
    RuleMatchRecord,
    get_latest_analysis,
    insert_analysis_result,
    list_analysis_history,
)
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.events import EventRecord, list_events_by_id, list_events_for_case
from evidence_desk.repositories.evidence import get_verified_evidence
from evidence_desk.repositories.rules import list_active_rules
from evidence_desk.repositories.settings import get_score_threshold
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader
from evidence_desk.services.rules import rule_from_record


@dataclass(frozen=True, slots=True)
class MatchedRuleEvidence:
    rule: RuleMatchRecord
    events: list[EventRecord]
    reason: str


@dataclass(frozen=True, slots=True)
class AnalysisPanel:
    latest: AnalysisRecord
    matched_rules: list[MatchedRuleEvidence]
    history: list[AnalysisSummary]
    recommended_action: str
    disclaimer: str = TRIAGE_DISCLAIMER
    no_match_reason: str = NO_MATCH_REASON


def matched_event_ids(result: AnalysisRecord | None) -> tuple[int, ...]:
    if result is None:
        return ()
    return tuple(
        dict.fromkeys(event_id for match in result.matches for event_id in match.matched_event_ids)
    )


def analysis_panel(database: Database, case: CaseHeader) -> AnalysisPanel | None:
    with database.connect() as connection:
        connection.execute("BEGIN")
        latest = get_latest_analysis(connection, case.id)
        if latest is None:
            return None
        events = {
            event.id: event
            for event in list_events_by_id(connection, case.id, matched_event_ids(latest))
        }
        history = list_analysis_history(connection, case.id)

    matched_rules = [
        MatchedRuleEvidence(
            rule=rule,
            events=[events[event_id] for event_id in rule.matched_event_ids if event_id in events],
            reason=(
                f"{rule.rule_name} v{rule.rule_version} matched {', '.join(rule.matched_keywords)} "
                f"in {len(rule.matched_event_ids)} event(s) (+{rule.rule_weight})"
            ),
        )
        for rule in latest.matches
    ]
    return AnalysisPanel(
        latest,
        matched_rules,
        history,
        FLAGGED_ACTION if latest.decision == "flagged" else CLEAR_ACTION,
    )


def rerun_analysis(database: Database, user: AuthUser, case: CaseHeader, request_id: str) -> int:
    with database.transaction() as connection:
        # Start before reading the threshold to serialize the run with threshold changes.
        connection.execute("BEGIN IMMEDIATE")
        if get_verified_evidence(connection, case.id) is None:
            # CONTRACT-GAP: application.md §3 assigns VALIDATION_FAILED 400.
            # S07 explicitly requires 422 for re-running without verified evidence.
            raise AppError(
                "VALIDATION_FAILED",
                "Upload and verify evidence before running the analysis.",
                status_code=422,
            )

        stored = list_events_for_case(connection, case.id)
        result = evaluate_rules(
            (_to_engine_event(event) for event in stored),
            (rule_from_record(rule) for rule in list_active_rules(connection)),
            threshold=get_score_threshold(connection),
        )
        return record_analysis_run(
            connection,
            case,
            user,
            result,
            {str(event.id): event.id for event in stored},
            timestamp=now_iso(),
            correlation_id=request_id,
            audit=AuditRepository(),
        )


def _to_engine_event(event: EventRecord) -> TimelineEvent:
    return TimelineEvent(
        id=str(event.id),
        event_type=cast(EventType, event.event_type),  # Constrained by the events schema.
        url=event.url,
        title=event.title,
        filename=event.filename,
        folder=event.folder,
        raw_time=event.raw_time,
        event_time_utc=parse_iso8601_utc(event.event_time_utc),
        record_index=event.record_index,
        source_record_id=event.source_record_id,
        fingerprint=event.dedupe_key,
    )


def record_analysis_run(
    connection: sqlite3.Connection,
    case: CaseHeader,
    user: AuthUser,
    result: AnalysisResult,
    db_id_for: Mapping[str, int],
    *,
    timestamp: str,
    correlation_id: str,
    audit: AuditRepository,
    engine_version: str = __version__,
) -> int:
    """Store a result, its matches and its audit entry in the caller's transaction."""
    result_id = insert_analysis_result(
        connection,
        NewAnalysisResult(
            case_id=case.id,
            score=result.score,
            threshold=result.threshold,
            decision=result.decision,
            engine_version=engine_version,
            evaluated_rules=[
                EvaluatedRule(code=code, version=version)
                for code, version in result.evaluated_rules
            ],
            evaluated_at=timestamp,
            run_by=user.id,
        ),
        [
            NewRuleMatch(
                rule_id=match.rule_id,
                rule_code=match.rule_code,
                rule_name=match.rule_name,
                rule_version=match.rule_version,
                rule_weight=match.rule_weight,
                matched_keywords=match.matched_keywords,
                matched_event_ids=[db_id_for[event_id] for event_id in match.event_ids],
            )
            for match in result.matches
        ],
    )
    audit.append(
        connection,
        action="analysis.run",
        result="success",
        target=case.case_number,
        actor_user_id=user.id,
        actor_username=user.username,
        role=user.role,
        correlation_id=correlation_id,
        metadata={
            "analysis_result_id": result_id,
            "score": result.score,
            "threshold": result.threshold,
            "decision": result.decision,
            "matched_rules": [match.rule_code for match in result.matches],
        },
    )
    return result_id
