"""Register reference manifests through the local operator boundary."""

from __future__ import annotations

import json
from pathlib import Path

from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.engine.manifest import ManifestError, parse_manifest
from evidence_desk.repositories.audit import AuditRepository

MAX_MANIFEST_BYTES = 64 * 1024


def register_manifest(database: Database, case_number: str, path: Path) -> bool:
    """Return whether a new reference was recorded. Existing references cannot be replaced."""
    try:
        with path.open("rb") as source:
            payload = source.read(MAX_MANIFEST_BYTES + 1)
        if len(payload) > MAX_MANIFEST_BYTES:
            raise ManifestError("Manifest exceeds 64 KiB.")
        manifest = parse_manifest(payload)
        metadata = json.dumps(manifest.metadata, sort_keys=True, allow_nan=False)
    except OSError as exc:
        raise AppError("MANIFEST_UNREADABLE", "Could not read the manifest file.") from exc
    except (ValueError, RecursionError) as exc:
        raise AppError("INVALID_MANIFEST", "Invalid manifest JSON or fields.") from exc

    filename = manifest.artifact_filename
    if (
        filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or not filename.isprintable()
        or len(filename) > 255
    ):
        raise AppError("INVALID_MANIFEST_FILENAME", "Use a plain artifact filename.")

    with database.transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        case = connection.execute(
            "SELECT id FROM cases WHERE case_number = ?", (case_number,)
        ).fetchone()
        if case is None:
            raise NotFoundError("Case not found.")
        case_id = case["id"]
        existing = connection.execute(
            """SELECT schema_version, expected_sha256, metadata_json FROM manifests
               WHERE case_id = ? AND artifact_filename = ?""",
            (case_id, filename),
        ).fetchone()
        reference = (manifest.schema_version, manifest.expected_sha256, metadata)
        if existing is not None:
            if tuple(existing) == reference:
                return False
            raise AppError(
                "MANIFEST_CONFLICT",
                "A different reference is already registered for this case and filename.",
                status_code=409,
            )

        connection.execute(
            """INSERT INTO manifests
               (case_id, artifact_filename, schema_version, expected_sha256, metadata_json,
                created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (case_id, filename, *reference, now_iso()),
        )
        AuditRepository().append(
            connection,
            action="manifest.register",
            result="success",
            target=case_number,
            actor_username="cli",
        )
    return True
