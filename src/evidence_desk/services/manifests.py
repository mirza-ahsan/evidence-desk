"""Register trusted reference manifests (D-10).

The Admin registers manifests through the case page; an operator with shell
access can use the ``register-manifest`` CLI, whose actor is recorded as
``cli``. Both paths share this service, so the validation, idempotency and
audit rules are the same (contracts/artifact-and-manifest.md §2).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.engine.manifest import Manifest, parse_manifest
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.manifests import find_case_id, find_reference, insert_manifest
from evidence_desk.services.auth import AuthUser

MAX_MANIFEST_BYTES: Final = 64 * 1024
CLI_ACTOR: Final = "cli"
MAX_AUDITED_CASE_NUMBER_LENGTH: Final = 200

ManifestActor = AuthUser | Literal["cli"]


@dataclass(frozen=True, slots=True)
class _Reference:
    manifest: Manifest
    metadata_json: str

    def audit_metadata(self) -> dict[str, Any]:
        return {
            "artifact_filename": self.manifest.artifact_filename,
            "expected_sha256": self.manifest.expected_sha256,
            "schema_version": self.manifest.schema_version,
        }


def invalid_manifest(message: str = "Invalid manifest JSON or fields.") -> AppError:
    return AppError("INVALID_MANIFEST", message, status_code=422)


def read_manifest_file(path: Path) -> bytes:
    """Read a local manifest file, stopping one byte past the 64 KiB cap."""
    try:
        with path.open("rb") as source:
            return source.read(MAX_MANIFEST_BYTES + 1)
    except OSError as exc:
        raise AppError("MANIFEST_UNREADABLE", "Could not read the manifest file.") from exc


def _is_plain_filename(filename: str) -> bool:
    return (
        filename not in {"", ".", ".."}
        and "/" not in filename
        and "\\" not in filename
        and filename.isprintable()
        and len(filename) <= 255
    )


def _validate(payload: bytes, upload_filename: str | None) -> _Reference:
    if upload_filename is not None and not upload_filename.lower().endswith(".json"):
        # Ratified in application.md §6.
        # the contract requires a `.json` upload but names no code
        # for another extension; UNSUPPORTED_FILE_TYPE (415, application.md §3)
        # is used. The name is only checked here, never used to find anything.
        raise AppError(
            "UNSUPPORTED_FILE_TYPE", "Upload the manifest as a .json file.", status_code=415
        )
    if not payload:
        raise invalid_manifest("Choose a non-empty manifest JSON file.")
    if len(payload) > MAX_MANIFEST_BYTES:
        raise invalid_manifest("The manifest must be at most 64 KiB.")
    try:
        manifest = parse_manifest(payload)
        metadata_json = json.dumps(manifest.metadata, sort_keys=True, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise invalid_manifest() from exc
    if not _is_plain_filename(manifest.artifact_filename):
        raise AppError(
            "INVALID_MANIFEST_FILENAME", "Use a plain artifact filename.", status_code=422
        )
    return _Reference(manifest, metadata_json)


def _actor_columns(actor: ManifestActor) -> dict[str, Any]:
    if isinstance(actor, AuthUser):
        return {
            "actor_user_id": actor.id,
            "actor_username": actor.username,
            "role": actor.role,
        }
    return {"actor_username": CLI_ACTOR}


def _audit_failure(
    database: Database,
    case_number: str,
    actor: ManifestActor,
    error: AppError,
    reference: _Reference | None,
    correlation_id: str | None,
) -> None:
    with database.transaction() as connection:
        AuditRepository().append(
            connection,
            action="manifest.register",
            result="failure",
            target=case_number[:MAX_AUDITED_CASE_NUMBER_LENGTH],
            reason=error.code,
            correlation_id=correlation_id,
            metadata=reference.audit_metadata() if reference is not None else None,
            **_actor_columns(actor),
        )


def register_manifest(
    database: Database,
    case_number: str,
    payload: bytes,
    actor: ManifestActor,
    *,
    upload_filename: str | None = None,
    correlation_id: str | None = None,
) -> bool:
    """Register a manifest for a case and return whether a new reference was recorded.

    ``payload`` is the manifest file read with a cap of ``MAX_MANIFEST_BYTES + 1``.
    ``upload_filename`` is the client's name for a web upload; it is only
    checked for a ``.json`` extension. Registering an identical reference again
    is a no-op that returns ``False``.
    A different reference for the same (case, filename) raises
    ``MANIFEST_CONFLICT``. Invalid manifests and conflicts are audited as
    ``manifest.register`` failures; an unknown case raises ``NotFoundError``.
    The caller decides who may register: the web route allows only Admins.
    """
    try:
        reference = _validate(payload, upload_filename)
    except AppError as exc:
        _audit_failure(database, case_number, actor, exc, None, correlation_id)
        raise

    manifest = reference.manifest
    stored = (manifest.schema_version, manifest.expected_sha256, reference.metadata_json)
    try:
        with database.transaction() as connection:
            connection.execute("BEGIN IMMEDIATE")
            case_id = find_case_id(connection, case_number)
            if case_id is None:
                raise NotFoundError("Case not found.")
            existing = find_reference(connection, case_id, manifest.artifact_filename)
            if existing is not None:
                if existing == stored:
                    return False
                raise AppError(
                    "MANIFEST_CONFLICT",
                    "A different reference is already registered for this case and filename.",
                    status_code=409,
                )
            insert_manifest(
                connection,
                case_id=case_id,
                artifact_filename=manifest.artifact_filename,
                schema_version=manifest.schema_version,
                expected_sha256=manifest.expected_sha256,
                metadata_json=reference.metadata_json,
                created_by=actor.id if isinstance(actor, AuthUser) else None,
                timestamp=now_iso(),
            )
            AuditRepository().append(
                connection,
                action="manifest.register",
                result="success",
                target=case_number,
                correlation_id=correlation_id,
                metadata=reference.audit_metadata(),
                **_actor_columns(actor),
            )
    except NotFoundError:
        raise
    except AppError as exc:
        _audit_failure(database, case_number, actor, exc, reference, correlation_id)
        raise
    return True
