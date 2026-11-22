"""Case creation and its audit transaction."""

from __future__ import annotations

from uuid import uuid4

from evidence_desk.core.errors import AppError
from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.cases import insert_case
from evidence_desk.services.auth import AuthUser


def create_case(database: Database, user: AuthUser, title: str, request_id: str) -> str:
    title = title.strip()
    if not 1 <= len(title) <= 200 or not title.isprintable():
        raise AppError(
            "INVALID_CASE_TITLE",
            "Enter a title with 1 to 200 printable characters.",
            status_code=422,
        )

    case_number = f"ED-{uuid4().hex}"
    with database.transaction() as connection:
        insert_case(
            connection,
            case_number=case_number,
            title=title,
            examiner=user.username,
            owner_id=user.id,
            timestamp=now_iso(),
        )
        AuditRepository().append(
            connection,
            action="case.create",
            result="success",
            target=case_number,
            actor_user_id=user.id,
            actor_username=user.username,
            role=user.role,
            correlation_id=request_id,
        )
    return case_number
