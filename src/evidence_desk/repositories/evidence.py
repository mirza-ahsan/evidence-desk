"""Evidence persistence. One verified evidence row per case is enforced by the DB (D-17)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Literal

from evidence_desk.repositories._rows import opt_int, opt_str

VerificationStatus = Literal["pending", "verified", "rejected"]


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    id: int
    case_id: int
    manifest_id: int | None
    original_filename: str
    stored_filename: str
    content_type: str | None
    size_bytes: int
    actual_sha256: str | None
    expected_sha256: str | None
    verification_status: str
    rejection_reason: str | None
    uploaded_by: int | None
    created_at: str


_COLUMNS = """id, case_id, manifest_id, original_filename, stored_filename, content_type,
    size_bytes, actual_sha256, expected_sha256, verification_status, rejection_reason,
    uploaded_by, created_at"""


def insert_evidence(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    manifest_id: int | None,
    original_filename: str,
    stored_filename: str,
    content_type: str | None,
    size_bytes: int,
    actual_sha256: str | None,
    expected_sha256: str | None,
    verification_status: VerificationStatus,
    rejection_reason: str | None,
    uploaded_by: int | None,
    created_at: str,
) -> int:
    """Insert an evidence row and return its ID.

    A second ``verified`` row for the same case raises ``sqlite3.IntegrityError``
    from the partial unique index ``ux_evidence_one_verified``.
    """
    cursor = connection.execute(
        """
        INSERT INTO evidence (
            case_id, manifest_id, original_filename, stored_filename, content_type,
            size_bytes, actual_sha256, expected_sha256, verification_status,
            rejection_reason, uploaded_by, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            manifest_id,
            original_filename,
            stored_filename,
            content_type,
            size_bytes,
            actual_sha256,
            expected_sha256,
            verification_status,
            rejection_reason,
            uploaded_by,
            created_at,
        ),
    )
    return int(cursor.lastrowid or 0)


def get_verified_evidence(connection: sqlite3.Connection, case_id: int) -> EvidenceRecord | None:
    row = connection.execute(
        f"SELECT {_COLUMNS} FROM evidence "  # noqa: S608 - fixed column list
        "WHERE case_id = ? AND verification_status = 'verified'",
        (case_id,),
    ).fetchone()
    return _to_record(row) if row is not None else None


def list_evidence(connection: sqlite3.Connection, case_id: int) -> list[EvidenceRecord]:
    rows = connection.execute(
        f"SELECT {_COLUMNS} FROM evidence WHERE case_id = ? ORDER BY id",  # noqa: S608
        (case_id,),
    ).fetchall()
    return [_to_record(row) for row in rows]


def _to_record(row: sqlite3.Row) -> EvidenceRecord:
    return EvidenceRecord(
        id=int(row["id"]),
        case_id=int(row["case_id"]),
        manifest_id=opt_int(row["manifest_id"]),
        original_filename=str(row["original_filename"]),
        stored_filename=str(row["stored_filename"]),
        content_type=opt_str(row["content_type"]),
        size_bytes=int(row["size_bytes"]),
        actual_sha256=opt_str(row["actual_sha256"]),
        expected_sha256=opt_str(row["expected_sha256"]),
        verification_status=str(row["verification_status"]),
        rejection_reason=opt_str(row["rejection_reason"]),
        uploaded_by=opt_int(row["uploaded_by"]),
        created_at=str(row["created_at"]),
    )
