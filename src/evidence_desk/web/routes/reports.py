"""Deterministic HTML report download route (FR-7, D-25, D-33)."""

from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from evidence_desk.api.deps import (
    get_database,
    get_request_id,
    get_settings,
    load_case_for_owner,
    require_user,
)
from evidence_desk.core.config import Settings
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader
from evidence_desk.services.report import export_report

router = APIRouter(include_in_schema=False)

_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def _attachment_filename(case_number: str) -> str:
    safe = _UNSAFE_FILENAME_CHARS.sub("_", case_number)
    return f"{safe}-report.html"


@router.get("/cases/{case_number}/report", name="case_report", response_class=HTMLResponse)
def case_report(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    case: Annotated[CaseHeader, Depends(load_case_for_owner)],
    database: Annotated[Database, Depends(get_database)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> HTMLResponse:
    """Download the owning Analyst's deterministic HTML report (analysis-and-report.md §6).

    Access is enforced by ``load_case_for_owner``: an Admin gets an audited 403,
    and a foreign or missing case gets the same audited 404.
    """
    exported = export_report(
        database,
        user,
        case,
        correlation_id=get_request_id(request),
        template_dir=settings.template_dir,
    )
    filename = _attachment_filename(case.case_number)
    return HTMLResponse(
        content=exported.html.encode("utf-8"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
