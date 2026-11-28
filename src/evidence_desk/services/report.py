"""Deterministic HTML report assembly, rendering, persistence, and audit (FR-7, D-33).

The rendered HTML is built exclusively from stored case data: it never includes
the export time, request ID, exporting username, random values, or filesystem
paths. Every collection is sorted explicitly and line endings are normalised to
``\\n`` so repeated exports of unchanged case state produce byte-identical output
and equal SHA-256 digests (T6).
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from jinja2 import Environment, FileSystemLoader, select_autoescape

from evidence_desk.core.config import DEFAULT_TEMPLATE_DIR
from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.engine.hashing import sha256_bytes
from evidence_desk.engine.rules import (
    CLEAR_ACTION,
    FLAGGED_ACTION,
    NO_MATCH_REASON,
    TRIAGE_DISCLAIMER,
)
from evidence_desk.engine.timeline import DUPLICATE
from evidence_desk.repositories.analysis import get_latest_analysis
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.events import (
    EventRecord,
    count_events_by_type,
    list_events_for_case,
)
from evidence_desk.repositories.evidence import get_verified_evidence
from evidence_desk.repositories.manifests import find_case_manifest
from evidence_desk.repositories.notes import list_case_notes
from evidence_desk.repositories.reports import insert_report
from evidence_desk.repositories.skipped import (
    FieldWarning,
    SkippedRecord,
    list_field_warnings,
    list_skipped_records,
)
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader
from evidence_desk.services.intake import EVENT_TYPES

REPORT_FORMAT_VERSION: Final = "1"
REPORT_TEMPLATE: Final = "report/report.html"
HASH_CHECK_STATEMENT: Final = (
    "A hash match proves only that the uploaded bytes are identical to the bytes the custodian "
    "hashed; it does not prove who created the data, where it came from, or that it was genuine "
    "when the manifest was created."
)


@dataclass(frozen=True, slots=True)
class ReportEvidence:
    original_filename: str
    stored_filename: str
    size_bytes: int
    actual_sha256: str
    manifest_expected_sha256: str
    verification_status: str


@dataclass(frozen=True, slots=True)
class ReportSummary:
    event_counts: tuple[tuple[str, int], ...]
    total_events: int
    duplicate_count: int
    quarantined_by_code: tuple[tuple[str, int], ...]
    quarantined_total: int
    warnings: tuple[FieldWarning, ...]


@dataclass(frozen=True, slots=True)
class ReportRuleMatch:
    rule_code: str
    rule_name: str
    rule_version: int
    rule_weight: int
    matched_keywords: tuple[str, ...]
    matched_events: tuple[EventRecord, ...]


@dataclass(frozen=True, slots=True)
class ReportAnalysis:
    score: int
    threshold: int
    decision: str
    evaluated_at: str
    reasons: tuple[str, ...]
    recommended_action: str
    disclaimer: str
    matches: tuple[ReportRuleMatch, ...]


@dataclass(frozen=True, slots=True)
class ReportNote:
    id: int
    author_username: str
    created_at: str
    body: str


@dataclass(frozen=True, slots=True)
class ReportData:
    report_format: str
    case: CaseHeader
    evidence: ReportEvidence
    hash_check_statement: str
    summary: ReportSummary
    analysis: ReportAnalysis
    events: tuple[EventRecord, ...]
    notes: tuple[ReportNote, ...]
    skipped: tuple[SkippedRecord, ...]
    no_match_reason: str = NO_MATCH_REASON


@dataclass(frozen=True, slots=True)
class ExportedReport:
    report_id: int
    content_hash: str
    html: str


def _event_sort_key(event: EventRecord) -> tuple[str, str, str, int]:
    """D-16 timeline order: (UTC time, canonical type, URL, record index)."""
    return (event.event_time_utc, event.event_type, event.url, event.record_index)


def _skipped_sort_key(record: SkippedRecord) -> tuple[int, str, str, str, int]:
    return (
        record.record_index,
        record.reason_code,
        record.source_record_id or "",
        record.field or "",
        record.duplicate_of_record_index if record.duplicate_of_record_index is not None else -1,
    )


def _warning_sort_key(warning: FieldWarning) -> tuple[int, str, str]:
    return (warning.record_index, warning.field, warning.reason_code)


def _not_ready_error() -> AppError:
    # CONTRACT-GAP: contracts/application.md §3 lists no dedicated code for
    # exporting a case before verified evidence and analysis exist, and lists
    # VALIDATION_FAILED under 400. S10 returns 422 VALIDATION_FAILED with a
    # clear message.
    return AppError(
        "VALIDATION_FAILED",
        "Upload verified evidence and run analysis before exporting a report.",
        status_code=422,
    )


def build_report_data(connection: sqlite3.Connection, case: CaseHeader) -> ReportData:
    """Assemble deterministic, typed report data from stored repository records."""
    verified = get_verified_evidence(connection, case.id)
    latest_analysis = get_latest_analysis(connection, case.id)
    if verified is None or latest_analysis is None:
        raise _not_ready_error()

    manifest_digest = verified.expected_sha256 or ""
    if verified.manifest_id is not None:
        manifest_row = find_case_manifest(connection, case.id, verified.manifest_id)
        if manifest_row is not None:
            manifest_digest = str(manifest_row["expected_sha256"])

    evidence = ReportEvidence(
        original_filename=verified.original_filename,
        stored_filename=verified.stored_filename,
        size_bytes=verified.size_bytes,
        actual_sha256=verified.actual_sha256 or "",
        manifest_expected_sha256=manifest_digest,
        verification_status=verified.verification_status,
    )

    raw_counts = count_events_by_type(connection, case.id)
    event_counts = tuple((event_type, raw_counts.get(event_type, 0)) for event_type in EVENT_TYPES)

    events = tuple(sorted(list_events_for_case(connection, case.id), key=_event_sort_key))
    events_by_id = {event.id: event for event in events}

    skipped = tuple(sorted(list_skipped_records(connection, case.id), key=_skipped_sort_key))
    duplicate_count = sum(1 for record in skipped if record.reason_code == DUPLICATE)
    quarantined_counts = Counter(
        record.reason_code for record in skipped if record.reason_code != DUPLICATE
    )
    quarantined_by_code = tuple(sorted(quarantined_counts.items()))

    warnings = tuple(sorted(list_field_warnings(connection, case.id), key=_warning_sort_key))

    summary = ReportSummary(
        event_counts=event_counts,
        total_events=len(events),
        duplicate_count=duplicate_count,
        quarantined_by_code=quarantined_by_code,
        quarantined_total=sum(quarantined_counts.values()),
        warnings=warnings,
    )

    sorted_matches = sorted(
        latest_analysis.matches,
        key=lambda match: (match.rule_code or "", match.rule_name, match.rule_version),
    )
    rule_matches = tuple(
        ReportRuleMatch(
            rule_code=match.rule_code or "",
            rule_name=match.rule_name,
            rule_version=match.rule_version,
            rule_weight=match.rule_weight,
            matched_keywords=match.matched_keywords,
            matched_events=tuple(
                sorted(
                    (
                        events_by_id[event_id]
                        for event_id in match.matched_event_ids
                        if event_id in events_by_id
                    ),
                    key=_event_sort_key,
                )
            ),
        )
        for match in sorted_matches
    )
    reasons = (
        tuple(
            f"{match.rule_name} v{match.rule_version} matched "
            f"{', '.join(match.matched_keywords)} in {len(match.matched_events)} "
            f"event(s) (+{match.rule_weight})"
            for match in rule_matches
        )
        if rule_matches
        else (NO_MATCH_REASON,)
    )
    analysis = ReportAnalysis(
        score=latest_analysis.score,
        threshold=latest_analysis.threshold,
        decision=latest_analysis.decision,
        evaluated_at=latest_analysis.evaluated_at,
        reasons=reasons,
        recommended_action=(
            FLAGGED_ACTION if latest_analysis.decision == "flagged" else CLEAR_ACTION
        ),
        disclaimer=TRIAGE_DISCLAIMER,
        matches=rule_matches,
    )

    note_rows = list_case_notes(connection, case.id)
    notes = tuple(
        sorted(
            (
                ReportNote(
                    id=int(row["id"]),
                    author_username=str(row["author_username"]),
                    created_at=str(row["created_at"]),
                    body=str(row["body"]),
                )
                for row in note_rows
            ),
            key=lambda note: (note.created_at, note.id),
        )
    )

    return ReportData(
        report_format=REPORT_FORMAT_VERSION,
        case=case,
        evidence=evidence,
        hash_check_statement=HASH_CHECK_STATEMENT,
        summary=summary,
        analysis=analysis,
        events=events,
        notes=notes,
        skipped=skipped,
    )


def _report_environment(template_dir: Path) -> Environment:
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(("html", "xml"), default=True),
        newline_sequence="\n",
        keep_trailing_newline=True,
    )


def render_report(data: ReportData, *, template_dir: Path = DEFAULT_TEMPLATE_DIR) -> str:
    """Render ``ReportData`` into a standalone, deterministic HTML document."""
    environment = _report_environment(template_dir)
    template = environment.get_template(REPORT_TEMPLATE)
    rendered = template.render(report=data)
    return rendered.replace("\r\n", "\n").replace("\r", "\n")


def export_report(
    database: Database,
    user: AuthUser,
    case: CaseHeader,
    *,
    correlation_id: str,
    template_dir: Path = DEFAULT_TEMPLATE_DIR,
    audit: AuditRepository | None = None,
) -> ExportedReport:
    """Build, render, hash, persist, and audit a deterministic HTML report.

    The caller resolves ``case`` for its owning Analyst; ownership is checked
    again here as defence in depth. Storing the ``reports`` row and writing the
    ``report.export`` audit event happen in a single database transaction.
    """
    if not case.is_owned_by(user):
        raise NotFoundError("Case not found")

    with database.connect() as connection:
        data = build_report_data(connection, case)

    html = render_report(data, template_dir=template_dir)
    content_hash = sha256_bytes(html.encode("utf-8"))
    audit_repo = audit or AuditRepository()

    with database.transaction() as connection:
        report_id = insert_report(
            connection,
            case_id=case.id,
            content_hash=content_hash,
            generated_by=user.id,
            generated_at=now_iso(),
            content=html,
        )
        audit_repo.append(
            connection,
            action="report.export",
            result="success",
            target=case.case_number,
            actor_user_id=user.id,
            actor_username=user.username,
            role=user.role,
            correlation_id=correlation_id,
            metadata={"report_id": report_id, "content_hash": content_hash},
        )

    return ExportedReport(report_id=report_id, content_hash=content_hash, html=html)
