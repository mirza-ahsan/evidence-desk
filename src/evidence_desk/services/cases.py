"""Case creation and the case access rules (D-25).

An Analyst sees and acts only on their own cases; the SQL lookup filters by
owner, so a missing case and another user's case are indistinguishable. An
Admin may view any case header and its manifests but may not use owner-only
routes. The HTTP layer (``api.deps``) turns these errors into audited
``access.denied`` responses.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import uuid4

from evidence_desk.core.errors import AppError, AuthorizationError, NotFoundError
from evidence_desk.core.limits import MAX_CASE_TITLE_LENGTH
from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.cases import (
    find_any_case,
    find_case,
    insert_case,
    list_all_cases,
    list_cases,
)
from evidence_desk.repositories.manifests import list_case_manifests
from evidence_desk.services.auth import AuthUser

ADMIN_ROLE = "admin"
ANALYST_ROLE = "analyst"
CASE_STATUSES = ("open", "reviewing", "closed")
CASE_DECISIONS = ("clear", "flagged")


@dataclass(frozen=True, slots=True)
class CaseFilters:
    status: str | None = None
    decision: str | None = None
    q: str = ""

    @classmethod
    def from_query(cls, query: Mapping[str, str]) -> CaseFilters:
        status, decision = query.get("status"), query.get("decision")
        return cls(
            status=status if status in CASE_STATUSES else None,
            decision=decision if decision in CASE_DECISIONS else None,
            q=query.get("q", ""),
        )


@dataclass(frozen=True, slots=True)
class CaseHeader:
    id: int
    case_number: str
    title: str
    status: str
    examiner: str
    source: str
    created_at: str
    owner_id: int | None
    owner_username: str | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> CaseHeader:
        return cls(
            id=int(row["id"]),
            case_number=str(row["case_number"]),
            title=str(row["title"]),
            status=str(row["status"]),
            examiner=str(row["examiner"]),
            source=str(row["source"]),
            created_at=str(row["created_at"]),
            owner_id=int(row["owner_id"]) if row["owner_id"] is not None else None,
            owner_username=(
                str(row["owner_username"]) if row["owner_username"] is not None else None
            ),
        )

    def is_owned_by(self, user: AuthUser) -> bool:
        return user.role == ANALYST_ROLE and self.owner_id == user.id


def require_analyst_role(user: AuthUser) -> None:
    """Owner-only actions (creating cases, uploads, notes, …) are for Analysts."""
    if user.role != ANALYST_ROLE:
        raise AuthorizationError()


def get_case_for_owner(database: Database, user: AuthUser, case_number: str) -> CaseHeader:
    """Return a case the Analyst owns.

    Raises ``AuthorizationError`` for a non-Analyst and the same
    ``NotFoundError`` for a missing case and another user's case.
    """
    require_analyst_role(user)
    with database.connect() as connection:
        row = find_case(connection, user.id, case_number)
    if row is None:
        raise NotFoundError("Case not found")
    return CaseHeader.from_row(row)


def get_case_for_view(database: Database, user: AuthUser, case_number: str) -> CaseHeader:
    """Return a case header the user may view: an Admin any case, an Analyst their own."""
    if user.role != ADMIN_ROLE:
        return get_case_for_owner(database, user, case_number)
    with database.connect() as connection:
        row = find_any_case(connection, case_number)
    if row is None:
        raise NotFoundError("Case not found")
    return CaseHeader.from_row(row)


def list_cases_for(
    database: Database, user: AuthUser, filters: CaseFilters = CaseFilters()
) -> list[sqlite3.Row]:
    """Analysts get their own cases; Admins get the header columns of every case."""
    with database.connect() as connection:
        if user.role == ADMIN_ROLE:
            return list_all_cases(
                connection, status=filters.status, decision=filters.decision, q=filters.q
            )
        return list_cases(
            connection, user.id, status=filters.status, decision=filters.decision, q=filters.q
        )


def case_manifests(database: Database, case: CaseHeader) -> list[sqlite3.Row]:
    with database.connect() as connection:
        return list_case_manifests(connection, case.id)


def create_case(database: Database, user: AuthUser, title: str, request_id: str) -> str:
    require_analyst_role(user)
    title = title.strip()
    if not 1 <= len(title) <= MAX_CASE_TITLE_LENGTH or not title.isprintable():
        raise AppError(
            "INVALID_CASE_TITLE",
            f"Enter a title with 1 to {MAX_CASE_TITLE_LENGTH} printable characters.",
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
