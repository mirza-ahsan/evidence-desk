"""Evidence intake (contracts/artifact-and-manifest.md §3; D-11, D-12, D-17, D-18, D-23, D-26).

The steps run in contract order:

1. The route has authenticated the user, resolved the case for its owning
   Analyst and checked CSRF. This service applies the upload rate limit.
2. The case has no verified evidence yet, and the chosen manifest belongs to it.
3. The client filename ends in ``.json``. The upload is streamed into
   ``<upload_dir>/.tmp/<uuid4>.part`` and refused once it passes the size cap.
4. The SHA-256 of the raw bytes is compared with the manifest in constant time.
   A mismatch is stored as a rejected evidence row and nothing is parsed.
5. The pipeline parses, deduplicates and scores the bytes with the active rules
   and the stored threshold. A file-level rejection is stored as a rejected row.
6. Everything is written in one transaction. Only after the commit is the
   temporary file moved to ``<upload_dir>/<uuid4>.json``.

The temporary file is deleted on every path that does not end in step 6.
"""

from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Final
from uuid import uuid4

from evidence_desk import __version__
from evidence_desk.core.errors import AppError, NotFoundError, RateLimitedError
from evidence_desk.core.security import constant_time_equal
from evidence_desk.core.time import now_iso, to_utc_iso
from evidence_desk.db.database import Database
from evidence_desk.engine.artifact import ARTIFACT_FORMAT, ArtifactRejected
from evidence_desk.engine.models import EventType, Rule, TimelineEvent
from evidence_desk.engine.pipeline import PipelineResult, run_pipeline
from evidence_desk.engine.timeline import DUPLICATE
from evidence_desk.repositories.analysis import (
    EvaluatedRule,
    NewAnalysisResult,
    NewRuleMatch,
    insert_analysis_result,
)
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.cases import set_case_status
from evidence_desk.repositories.events import (
    ArtifactKind,
    NewEvent,
    count_events_by_type,
    insert_artifact,
    insert_events,
)
from evidence_desk.repositories.evidence import (
    EvidenceRecord,
    get_verified_evidence,
    insert_evidence,
    list_evidence,
)
from evidence_desk.repositories.manifests import find_case_manifest
from evidence_desk.repositories.rules import list_active_rules
from evidence_desk.repositories.settings import get_score_threshold
from evidence_desk.repositories.skipped import (
    FieldWarning,
    NewFieldWarning,
    NewSkippedRecord,
    insert_field_warnings,
    insert_skipped_records,
    list_field_warnings,
    list_skipped_records,
)
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader
from evidence_desk.services.rules import rule_from_record
from evidence_desk.web.rate_limit import SlidingWindowLimiter

logger = logging.getLogger(__name__)

TMP_DIRNAME: Final = ".tmp"
TMP_SUFFIX: Final = ".part"
CHUNK_SIZE: Final = 64 * 1024
MAX_ORIGINAL_FILENAME_CHARS: Final = 255
STORED_CONTENT_TYPE: Final = "application/json"
REVIEWING_STATUS: Final = "reviewing"
# Bounds the manifest_id form value before int() so it cannot be abused.
_MAX_MANIFEST_ID_DIGITS: Final = 18
RECENT_REJECTIONS_SHOWN: Final = 10

EVENT_TYPES: Final[tuple[EventType, ...]] = ("visit", "download", "bookmark")
ARTIFACT_KINDS: Final[dict[EventType, ArtifactKind]] = {
    "visit": "history",
    "download": "downloads",
    "bookmark": "bookmarks",
}

# Fixed public messages per intake code (contracts/application.md §3). The
# status codes are the contract's; a message never carries request data.
_ERRORS: Final[dict[str, tuple[int, str]]] = {
    "EVIDENCE_ALREADY_VERIFIED": (409, "This case already has verified evidence."),
    "MANIFEST_REQUIRED": (422, "Choose one of this case's registered manifests."),
    "UNSUPPORTED_FILE_TYPE": (415, "Upload the artifact as a .json file."),
    "FILE_TOO_LARGE": (413, "The artifact must be at most 2 MiB."),
    "EMPTY_FILE": (422, "The artifact file is empty."),
    "HASH_MISMATCH": (
        422,
        "The artifact's SHA-256 does not match the chosen manifest. "
        "The file was not stored or parsed.",
    ),
    "NOT_UTF8": (422, "The artifact file is not valid UTF-8."),
    "INVALID_JSON": (422, "The artifact file is not valid JSON."),
    "INVALID_STRUCTURE": (422, "The artifact structure is invalid."),
    "UNSUPPORTED_SCHEMA": (422, "The artifact format or schema version is not supported."),
    "TOO_MANY_EVENTS": (422, "The artifact has more than 5,000 events."),
}


def intake_error(code: str) -> AppError:
    status_code, message = _ERRORS[code]
    return AppError(code, message, status_code=status_code)


@dataclass(frozen=True, slots=True)
class UploadedArtifact:
    """The client's file: its name (display only, D-18) and a readable byte stream."""

    filename: str | None
    stream: BinaryIO


@dataclass(frozen=True, slots=True)
class IntakeResult:
    evidence_id: int
    analysis_result_id: int
    stored_filename: str


@dataclass(frozen=True, slots=True)
class _Manifest:
    id: int
    expected_sha256: str


@dataclass(frozen=True, slots=True)
class _Spooled:
    size_bytes: int
    actual_sha256: str


class _FailureContext:
    """What is known about an attempt so far, for the evidence.upload failure audit.

    ``audited`` is set once a rejection has been stored with its own audit row.
    """

    def __init__(self) -> None:
        self.metadata: dict[str, Any] = {}
        self.audited = False


def tmp_dir(upload_dir: Path) -> Path:
    return upload_dir / TMP_DIRNAME


def remove_orphaned_temp_files(upload_dir: Path) -> int:
    """Delete every file left in the temporary upload directory (D-18, T-final).

    Called at startup, before any request is served, so no upload is in flight.
    Directories are left alone; a symlink is removed, never followed.
    Returns the number of entries removed.
    """
    directory = tmp_dir(upload_dir)
    directory.mkdir(parents=True, exist_ok=True)
    removed = 0
    for entry in directory.iterdir():
        if entry.is_symlink() or entry.is_file():
            entry.unlink(missing_ok=True)
            removed += 1
    if removed:
        logger.info("Removed %d orphaned temporary upload file(s)", removed)
    return removed


def display_filename(filename: str | None) -> str | None:
    """Return the client's base filename if it is an acceptable ``.json`` name, else None.

    CONTRACT-GAP: the contract only requires a ``.json`` name. The name is kept
    for display only, so a path prefix is dropped, and a name that is not
    printable or is longer than 255 characters is refused with
    UNSUPPORTED_FILE_TYPE as well.
    """
    if not filename:
        return None
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if (
        not name.lower().endswith(".json")
        or len(name) > MAX_ORIGINAL_FILENAME_CHARS
        or not name.isprintable()
    ):
        return None
    return name


def _parse_manifest_id(raw: str) -> int | None:
    value = raw.strip()
    if not value.isascii() or not value.isdigit() or len(value) > _MAX_MANIFEST_ID_DIGITS:
        return None
    return int(value)


def _source_fields(event: TimelineEvent) -> dict[str, object] | None:
    """Download fields with no column go in ``events.source_fields_json`` (§5)."""
    if event.event_type != "download":
        return None
    return {"mime_type": event.mime_type, "size_bytes": event.size_bytes, "state": event.state}


class IntakeService:
    """Runs the evidence intake order for one owning Analyst and one case."""

    def __init__(
        self,
        database: Database,
        *,
        upload_dir: Path,
        max_upload_bytes: int,
        limiter: SlidingWindowLimiter,
        engine_version: str = __version__,
        audit: AuditRepository | None = None,
    ) -> None:
        self._database = database
        self._upload_dir = upload_dir
        self._max_upload_bytes = max_upload_bytes
        self._limiter = limiter
        self._engine_version = engine_version
        self._audit = audit or AuditRepository()

    def upload(
        self,
        user: AuthUser,
        case: CaseHeader,
        *,
        manifest_id: str,
        artifact: UploadedArtifact,
        correlation_id: str,
    ) -> IntakeResult:
        """Run the intake order and return the stored evidence and analysis IDs.

        Raises ``AppError`` with a contract code on every refusal. The caller has
        already resolved ``case`` for ``user`` and checked CSRF.
        """
        if not case.is_owned_by(user):
            # Defence in depth: the route resolves the case for its owner first.
            raise NotFoundError("Case not found")

        # Step 1: rate limit. Every attempt counts, whatever its outcome (D-26).
        if not self._limiter.try_acquire(user.id):
            self._audit_rate_limited(user, case, correlation_id)
            raise RateLimitedError()

        failure = _FailureContext()
        try:
            return self._run(user, case, manifest_id, artifact, correlation_id, failure)
        except AppError as exc:
            if not failure.audited:
                self._audit_failure(user, case, exc.code, failure.metadata, correlation_id)
            raise

    def _run(
        self,
        user: AuthUser,
        case: CaseHeader,
        raw_manifest_id: str,
        artifact: UploadedArtifact,
        correlation_id: str,
        failure: _FailureContext,
    ) -> IntakeResult:
        # Step 2: one verified artifact per case (D-17); a manifest of this case (D-11).
        with self._database.connect() as connection:
            if get_verified_evidence(connection, case.id) is not None:
                raise intake_error("EVIDENCE_ALREADY_VERIFIED")
            manifest_id = _parse_manifest_id(raw_manifest_id)
            row = (
                find_case_manifest(connection, case.id, manifest_id)
                if manifest_id is not None
                else None
            )
        if row is None:
            raise intake_error("MANIFEST_REQUIRED")
        manifest = _Manifest(id=int(row["id"]), expected_sha256=str(row["expected_sha256"]))
        failure.metadata["manifest_id"] = manifest.id
        failure.metadata["expected_sha256"] = manifest.expected_sha256

        # Step 3: a .json name (display only), then a capped, streamed copy.
        original_filename = display_filename(artifact.filename)
        if original_filename is None:
            raise intake_error("UNSUPPORTED_FILE_TYPE")

        directory = tmp_dir(self._upload_dir)
        directory.mkdir(parents=True, exist_ok=True)
        temp_path = directory / f"{uuid4()}{TMP_SUFFIX}"
        try:
            spooled = self._spool(artifact.stream, temp_path)
            failure.metadata["size_bytes"] = spooled.size_bytes
            failure.metadata["actual_sha256"] = spooled.actual_sha256

            # Step 4: hash before parse (D-12).
            if not constant_time_equal(spooled.actual_sha256, manifest.expected_sha256):
                self._reject(
                    user,
                    case,
                    manifest,
                    original_filename,
                    spooled,
                    "HASH_MISMATCH",
                    correlation_id,
                )
                failure.audited = True
                raise intake_error("HASH_MISMATCH")

            # Step 5: parse, deduplicate and analyse.
            payload = temp_path.read_bytes()
            rules, threshold = self._load_rules_and_threshold()
            try:
                result = run_pipeline(payload, rules, threshold=threshold)
            except ArtifactRejected as exc:
                code = exc.code if exc.code in _ERRORS else "INVALID_STRUCTURE"
                self._reject(user, case, manifest, original_filename, spooled, code, correlation_id)
                failure.audited = True
                raise intake_error(code) from None

            # Step 6: one transaction, then move the file into place.
            outcome = self._persist(
                user, case, manifest, original_filename, spooled, result, correlation_id
            )
            os.replace(temp_path, self._upload_dir / outcome.stored_filename)
            return outcome
        finally:
            # A no-op after a successful move; otherwise the bytes are not kept.
            temp_path.unlink(missing_ok=True)

    def _spool(self, stream: BinaryIO, temp_path: Path) -> _Spooled:
        """Copy at most ``max_upload_bytes + 1`` bytes to ``temp_path`` and hash them."""
        digest = hashlib.sha256()
        limit = self._max_upload_bytes
        total = 0
        descriptor = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            while total <= limit:
                chunk = stream.read(min(CHUNK_SIZE, limit + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    break
                digest.update(chunk)
                handle.write(chunk)
        if total > limit:
            raise intake_error("FILE_TOO_LARGE")
        if total == 0:
            raise intake_error("EMPTY_FILE")
        return _Spooled(size_bytes=total, actual_sha256=digest.hexdigest())

    def _load_rules_and_threshold(self) -> tuple[list[Rule], int]:
        with self._database.connect() as connection:
            rules = [rule_from_record(record) for record in list_active_rules(connection)]
            threshold = get_score_threshold(connection)
        return rules, threshold

    def _reject(
        self,
        user: AuthUser,
        case: CaseHeader,
        manifest: _Manifest,
        original_filename: str,
        spooled: _Spooled,
        code: str,
        correlation_id: str,
    ) -> None:
        """Store a rejected evidence row and its failure audit in one transaction."""
        with self._database.transaction() as connection:
            insert_evidence(
                connection,
                case_id=case.id,
                manifest_id=manifest.id,
                original_filename=original_filename,
                # CONTRACT-GAP: evidence.stored_filename is NOT NULL UNIQUE, but a
                # rejected upload keeps no file. A unique placeholder that names
                # no file is stored instead.
                stored_filename=f"rejected-{uuid4()}",
                content_type=None,
                size_bytes=spooled.size_bytes,
                actual_sha256=spooled.actual_sha256,
                expected_sha256=manifest.expected_sha256,
                verification_status="rejected",
                rejection_reason=code,
                uploaded_by=user.id,
                created_at=now_iso(),
            )
            self._append_upload_audit(
                connection,
                user,
                case,
                result="failure",
                reason=code,
                correlation_id=correlation_id,
                metadata={
                    "manifest_id": manifest.id,
                    "size_bytes": spooled.size_bytes,
                    "actual_sha256": spooled.actual_sha256,
                    "expected_sha256": manifest.expected_sha256,
                },
            )

    def _persist(
        self,
        user: AuthUser,
        case: CaseHeader,
        manifest: _Manifest,
        original_filename: str,
        spooled: _Spooled,
        result: PipelineResult,
        correlation_id: str,
    ) -> IntakeResult:
        """Write the verified evidence and everything derived from it in one transaction."""
        timestamp = now_iso()
        stored_filename = f"{uuid4()}.json"
        analysis = result.analysis
        duplicate_count = sum(1 for record in result.skipped if record.reason_code == DUPLICATE)
        quarantined_count = len(result.skipped) - duplicate_count

        with self._database.transaction() as connection:
            connection.execute("BEGIN IMMEDIATE")
            # Re-checked under the write lock so two concurrent uploads cannot
            # both pass step 2 (the partial unique index is the last guard).
            if get_verified_evidence(connection, case.id) is not None:
                raise intake_error("EVIDENCE_ALREADY_VERIFIED")
            evidence_id = insert_evidence(
                connection,
                case_id=case.id,
                manifest_id=manifest.id,
                original_filename=original_filename,
                stored_filename=stored_filename,
                content_type=STORED_CONTENT_TYPE,
                size_bytes=spooled.size_bytes,
                actual_sha256=spooled.actual_sha256,
                expected_sha256=manifest.expected_sha256,
                verification_status="verified",
                rejection_reason=None,
                uploaded_by=user.id,
                created_at=timestamp,
            )

            present = {event.event_type for event in result.events}
            artifact_ids = {
                event_type: insert_artifact(
                    connection,
                    evidence_id=evidence_id,
                    # CONTRACT-GAP: artifacts.source_format has no defined value;
                    # the artifact's `format` string (§1.1) is stored.
                    source_format=ARTIFACT_FORMAT,
                    artifact_kind=ARTIFACT_KINDS[event_type],
                    parsed_at=timestamp,
                )
                for event_type in EVENT_TYPES
                if event_type in present
            }
            event_ids = insert_events(
                connection,
                [
                    NewEvent(
                        case_id=case.id,
                        evidence_id=evidence_id,
                        artifact_id=artifact_ids[event.event_type],
                        event_type=event.event_type,
                        url=event.url,
                        title=event.title,
                        filename=event.filename,
                        folder=event.folder,
                        raw_time=event.raw_time,
                        event_time_utc=to_utc_iso(event.event_time_utc),
                        dedupe_key=event.fingerprint,
                        record_index=event.record_index,
                        source_record_id=event.source_record_id,
                        created_at=timestamp,
                        source_fields=_source_fields(event),
                    )
                    for event in result.events
                ],
            )
            # Engine event IDs are record-index strings; matches must point at DB rows.
            db_id_for = dict(zip((event.id for event in result.events), event_ids, strict=True))

            insert_skipped_records(
                connection,
                [
                    NewSkippedRecord(
                        case_id=case.id,
                        evidence_id=evidence_id,
                        record_index=record.record_index,
                        source_record_id=record.source_record_id,
                        reason_code=record.reason_code,
                        field=record.field,
                        duplicate_of_record_index=record.duplicate_of_record_index,
                        created_at=timestamp,
                    )
                    for record in result.skipped
                ],
            )
            insert_field_warnings(
                connection,
                [
                    NewFieldWarning(
                        case_id=case.id,
                        evidence_id=evidence_id,
                        record_index=warning.record_index,
                        field=warning.field,
                        reason_code=warning.reason_code,
                        created_at=timestamp,
                    )
                    for warning in result.warnings
                ],
            )
            analysis_result_id = insert_analysis_result(
                connection,
                NewAnalysisResult(
                    case_id=case.id,
                    score=analysis.score,
                    threshold=analysis.threshold,
                    decision=analysis.decision,
                    engine_version=self._engine_version,
                    evaluated_rules=[
                        EvaluatedRule(code=code, version=version)
                        for code, version in analysis.evaluated_rules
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
                    for match in analysis.matches
                ],
            )
            set_case_status(connection, case.id, REVIEWING_STATUS, timestamp=timestamp)
            self._append_upload_audit(
                connection,
                user,
                case,
                result="success",
                reason=None,
                correlation_id=correlation_id,
                metadata={
                    "manifest_id": manifest.id,
                    "size_bytes": spooled.size_bytes,
                    "actual_sha256": spooled.actual_sha256,
                    "expected_sha256": manifest.expected_sha256,
                    "event_count": len(result.events),
                    "duplicate_count": duplicate_count,
                    "quarantined_count": quarantined_count,
                },
            )
            self._audit.append(
                connection,
                action="analysis.run",
                result="success",
                target=case.case_number,
                actor_user_id=user.id,
                actor_username=user.username,
                role=user.role,
                correlation_id=correlation_id,
                metadata={
                    "analysis_result_id": analysis_result_id,
                    "score": analysis.score,
                    "threshold": analysis.threshold,
                    "decision": analysis.decision,
                    "matched_rules": [match.rule_code for match in analysis.matches],
                },
            )
        return IntakeResult(
            evidence_id=evidence_id,
            analysis_result_id=analysis_result_id,
            stored_filename=stored_filename,
        )

    def _append_upload_audit(
        self,
        connection: sqlite3.Connection,
        user: AuthUser,
        case: CaseHeader,
        *,
        result: str,
        reason: str | None,
        correlation_id: str,
        metadata: dict[str, Any],
    ) -> None:
        self._audit.append(
            connection,
            action="evidence.upload",
            result=result,
            target=case.case_number,
            reason=reason,
            actor_user_id=user.id,
            actor_username=user.username,
            role=user.role,
            correlation_id=correlation_id,
            metadata=metadata,
        )

    def _audit_failure(
        self,
        user: AuthUser,
        case: CaseHeader,
        code: str,
        metadata: dict[str, Any],
        correlation_id: str,
    ) -> None:
        # CONTRACT-GAP: §3 says to store and audit hash and parse rejections; it
        # is silent on refusals in steps 2-3 (already verified, wrong manifest,
        # wrong type, too large, empty). They keep no evidence row (there is
        # nothing verified to record) but are audited as evidence.upload failures.
        with self._database.transaction() as connection:
            self._append_upload_audit(
                connection,
                user,
                case,
                result="failure",
                reason=code,
                correlation_id=correlation_id,
                metadata=metadata,
            )

    def _audit_rate_limited(self, user: AuthUser, case: CaseHeader, correlation_id: str) -> None:
        with self._database.transaction() as connection:
            self._audit.append(
                connection,
                action="auth.rate_limited",
                result="denied",
                target=case.case_number,
                reason="RATE_LIMITED",
                actor_user_id=user.id,
                actor_username=user.username,
                role=user.role,
                correlation_id=correlation_id,
                metadata={"scope": "upload"},
            )


@dataclass(frozen=True, slots=True)
class EvidenceOverview:
    """What the case owner sees in the evidence section of the case page."""

    verified: EvidenceRecord | None
    event_counts: dict[str, int]
    duplicate_count: int
    quarantined: dict[str, int]
    warnings: list[FieldWarning]
    rejected: list[EvidenceRecord]
    rejected_total: int


def evidence_overview(database: Database, case: CaseHeader) -> EvidenceOverview:
    """Summarise a case's evidence: the verified artifact and recent rejected attempts."""
    with database.connect() as connection:
        records = list_evidence(connection, case.id)
        counts = count_events_by_type(connection, case.id)
        skipped = list_skipped_records(connection, case.id)
        warnings = list_field_warnings(connection, case.id)
    verified = next((r for r in records if r.verification_status == "verified"), None)
    rejected = [r for r in records if r.verification_status == "rejected"]
    reasons = Counter(r.reason_code for r in skipped if r.reason_code != DUPLICATE)
    return EvidenceOverview(
        verified=verified,
        event_counts={event_type: counts.get(event_type, 0) for event_type in EVENT_TYPES},
        duplicate_count=sum(1 for r in skipped if r.reason_code == DUPLICATE),
        quarantined=dict(sorted(reasons.items())),
        warnings=warnings,
        rejected=list(reversed(rejected))[:RECENT_REJECTIONS_SHOWN],
        rejected_total=len(rejected),
    )
