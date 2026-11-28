"""Admin-only pages."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from evidence_desk.api.deps import get_database, require_admin
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.services.auth import AuthUser
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)


@router.get("/admin/audit", response_class=HTMLResponse, response_model=None)
def admin_audit(
    request: Request,
    _admin: Annotated[AuthUser, Depends(require_admin)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    with database.connect() as connection:
        events = AuditRepository().list_recent(connection, limit=200)
    return render(request, "admin/audit.html", {"events": events})
