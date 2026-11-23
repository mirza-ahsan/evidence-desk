"""Quarantined/duplicate records and field warnings. Raw record content is never stored."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

from evidence_desk.repositories._rows import opt_int, opt_str


@dataclass(frozen=True, slots=True)
class NewSkippedRecord:
    case_id: int
    evidence_id: int
    record_index: int
    source_record_id: str | None
    reason_code: str
    field: str | None
    duplicate_of_record_index: int | None
    created_at: str


@dataclass(frozen=True, slots=True)
class SkippedRecord:
    id: int
    case_id: int
    evidence_id: int
    record_index: int
    source_record_id: str | None
    reason_code: str
    field: str | None
    duplicate_of_record_index: int | None
    created_at: str


@dataclass(frozen=True, slots=True)
class NewFieldWarning:
    case_id: int
    evidence_id: int
    record_index: int
    field: str
    reason_code: str
    created_at: str


@dataclass(frozen=True, slots=True)
class FieldWarning:
    id: int
    case_id: int
    evidence_id: int
    record_index: int
    field: str
    reason_code: str
    created_at: str


def insert_skipped_records(
    connection: sqlite3.Connection, records: Sequence[NewSkippedRecord]
) -> None:
    connection.executemany(
        """
        INSERT INTO skipped_records (
            case_id, evidence_id, record_index, source_record_id, reason_code, field,
            duplicate_of_record_index, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                record.case_id,
                record.evidence_id,
                record.record_index,
                record.source_record_id,
                record.reason_code,
                record.field,
                record.duplicate_of_record_index,
                record.created_at,
            )
            for record in records
        ],
    )


def list_skipped_records(connection: sqlite3.Connection, case_id: int) -> list[SkippedRecord]:
    """Return a case's skipped records ordered by record index."""
    rows = connection.execute(
        """
        SELECT id, case_id, evidence_id, record_index, source_record_id, reason_code, field,
               duplicate_of_record_index, created_at
        FROM skipped_records
        WHERE case_id = ?
        ORDER BY record_index, id
        """,
        (case_id,),
    ).fetchall()
    return [
        SkippedRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            evidence_id=int(row["evidence_id"]),
            record_index=int(row["record_index"]),
            source_record_id=opt_str(row["source_record_id"]),
            reason_code=str(row["reason_code"]),
            field=opt_str(row["field"]),
            duplicate_of_record_index=opt_int(row["duplicate_of_record_index"]),
            created_at=str(row["created_at"]),
        )
        for row in rows
    ]


def insert_field_warnings(
    connection: sqlite3.Connection, warnings: Sequence[NewFieldWarning]
) -> None:
    connection.executemany(
        """
        INSERT INTO field_warnings (
            case_id, evidence_id, record_index, field, reason_code, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [
            (
                warning.case_id,
                warning.evidence_id,
                warning.record_index,
                warning.field,
                warning.reason_code,
                warning.created_at,
            )
            for warning in warnings
        ],
    )


def list_field_warnings(connection: sqlite3.Connection, case_id: int) -> list[FieldWarning]:
    """Return a case's field warnings ordered by record index, then field name."""
    rows = connection.execute(
        """
        SELECT id, case_id, evidence_id, record_index, field, reason_code, created_at
        FROM field_warnings
        WHERE case_id = ?
        ORDER BY record_index, field, id
        """,
        (case_id,),
    ).fetchall()
    return [
        FieldWarning(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            evidence_id=int(row["evidence_id"]),
            record_index=int(row["record_index"]),
            field=str(row["field"]),
            reason_code=str(row["reason_code"]),
            created_at=str(row["created_at"]),
        )
        for row in rows
    ]
