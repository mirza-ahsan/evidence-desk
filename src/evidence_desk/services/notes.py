"""Case notes (D-32): plain text, 1-2,000 characters, append-only, audited without the body.

Only the owning Analyst adds or reads notes (D-25); the HTTP layer resolves the
case with ``api.deps.load_case_for_owner`` and this module checks ownership
again before writing.
"""

from __future__ import annotations

import sqlite3
import unicodedata

from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.notes import insert_note, list_case_notes
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader

MAX_NOTE_LENGTH = 2000
# Line breaks and tabs are part of plain text; every other control character
# (Unicode category Cc, including C1 controls and DEL) is rejected.
_ALLOWED_CONTROLS = frozenset("\n\t")


class InvalidNoteError(AppError):
    def __init__(self) -> None:
        super().__init__(
            "INVALID_NOTE",
            f"Enter a note of 1 to {MAX_NOTE_LENGTH:,} characters of plain text.",
            status_code=422,
        )


def validate_note_body(raw: str) -> str:
    """Return the normalised note body or raise ``InvalidNoteError``.

    Browsers submit textarea line breaks as CRLF but count them as one
    character for ``maxlength``; normalising to LF keeps the server limit equal
    to the client limit. The body is stripped before the length check.
    """
    body = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not 1 <= len(body) <= MAX_NOTE_LENGTH:
        raise InvalidNoteError()
    if any(unicodedata.category(char) == "Cc" and char not in _ALLOWED_CONTROLS for char in body):
        raise InvalidNoteError()
    return body


def case_notes(database: Database, case: CaseHeader) -> list[sqlite3.Row]:
    with database.connect() as connection:
        return list_case_notes(connection, case.id)


def add_note(
    database: Database, user: AuthUser, case: CaseHeader, raw_body: str, request_id: str
) -> int:
    """Validate and append a note, auditing ``note.create`` in the same transaction."""
    if not case.is_owned_by(user):
        raise NotFoundError("Case not found")
    body = validate_note_body(raw_body)
    with database.transaction() as connection:
        note_id = insert_note(
            connection, case_id=case.id, author_id=user.id, body=body, created_at=now_iso()
        )
        AuditRepository().append(
            connection,
            action="note.create",
            result="success",
            target=case.case_number,
            actor_user_id=user.id,
            actor_username=user.username,
            role=user.role,
            correlation_id=request_id,
            metadata={"note_id": note_id, "length": len(body)},
        )
    return note_id
