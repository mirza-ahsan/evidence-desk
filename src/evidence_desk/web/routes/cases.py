"""Landing page and case pages.

Access (D-25, contracts/application.md §1): an Analyst lists, creates and opens
only their own cases; an Admin lists every case (header columns only), opens
any case header with its manifests, and registers manifests (D-10).
"""

from __future__ import annotations

from io import BytesIO
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse

from evidence_desk.api.deps import (
    get_current_user,
    get_database,
    get_rate_limits,
    get_request_id,
    get_settings,
    load_case_for_owner,
    load_case_for_view,
    require_admin,
    require_analyst,
    require_csrf,
    require_user,
)
from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.core.rate_limit import RateLimits
from evidence_desk.db.database import Database
from evidence_desk.engine.artifact import format_byte_limit
from evidence_desk.services.analysis import analysis_panel, rerun_analysis
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import (
    ADMIN_ROLE,
    CASE_DECISIONS,
    CASE_STATUSES,
    CaseFilters,
    CaseHeader,
    case_manifests,
    create_case,
    list_cases_for,
)
from evidence_desk.services.intake import IntakeService, UploadedArtifact, evidence_overview
from evidence_desk.services.manifests import MAX_MANIFEST_BYTES, register_manifest
from evidence_desk.services.notes import MAX_NOTE_LENGTH, add_note, case_notes
from evidence_desk.services.timeline import TIMELINE_QUERY_LIMIT, TIMELINE_TYPES, load_timeline
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)

# Fixed notices after a manifest upload; the query value only selects one.
_MANIFEST_NOTICES = {
    "registered": "Manifest registered.",
    "unchanged": "This manifest was already registered; nothing changed.",
}
_EVIDENCE_NOTICES = {
    "verified": "Evidence verified against the manifest and analysed.",
}


@router.get("/", response_class=HTMLResponse, response_model=None)
def home(
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_current_user)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    if user is None:
        return render(request, "index.html")
    return case_list(request, user, database)


@router.get("/cases", response_class=HTMLResponse)
def case_list(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    return _render_case_list(request, user, database)


def _render_case_list(
    request: Request,
    user: AuthUser,
    database: Database,
    error: AppError | None = None,
    *,
    title: str = "",
) -> HTMLResponse:
    filters = CaseFilters.from_query(request.query_params)
    return render(
        request,
        "cases/list.html",
        {
            "cases": list_cases_for(database, user, filters),
            "is_admin": user.role == ADMIN_ROLE,
            "filters": filters,
            "statuses": CASE_STATUSES,
            "decisions": CASE_DECISIONS,
            "title": title,
            "error": error.message if error else None,
        },
        status_code=error.status_code if error else 200,
    )


@router.get("/cases/new", response_class=HTMLResponse)
def case_new(
    request: Request,
    _user: Annotated[AuthUser, Depends(require_analyst)],
) -> HTMLResponse:
    return render(request, "cases/new.html")


@router.post("/cases", response_model=None)
def case_create(
    request: Request,
    user: Annotated[AuthUser, Depends(require_analyst)],
    _csrf: Annotated[None, Depends(require_csrf)],
    database: Annotated[Database, Depends(get_database)],
    title: Annotated[str, Form()] = "",
    modal: Annotated[bool, Form()] = False,
) -> HTMLResponse | RedirectResponse:
    try:
        number = create_case(database, user, title, get_request_id(request))
    except AppError as exc:
        if modal:
            return _render_case_list(request, user, database, exc, title=title)
        return render(
            request,
            "cases/new.html",
            {"title": title, "error": exc.message},
            status_code=exc.status_code,
        )
    location = request.url_for("case_detail", case_number=number).path
    return RedirectResponse(location, status_code=303)


def _render_case(
    request: Request,
    user: AuthUser,
    database: Database,
    case: CaseHeader,
    *,
    manifest_error: str | None = None,
    note_error: str | None = None,
    note_body: str = "",
    evidence_error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    is_owner = case.is_owned_by(user)
    settings: Settings = request.app.state.settings
    return render(
        request,
        "cases/detail.html",
        {
            "case": case,
            "manifests": case_manifests(database, case),
            "is_owner": is_owner,
            "can_register_manifest": user.role == ADMIN_ROLE,
            "max_manifest_kib": MAX_MANIFEST_BYTES // 1024,
            "manifest_error": manifest_error,
            "manifest_notice": _MANIFEST_NOTICES.get(request.query_params.get("manifest", "")),
            # Notes are owner-only (D-25): an Admin's page never loads them.
            "notes": case_notes(database, case) if is_owner else [],
            "max_note_length": MAX_NOTE_LENGTH,
            "note_error": note_error,
            "note_body": note_body,
            # Owner-only: an Admin never receives evidence data (D-25).
            "evidence": evidence_overview(database, case) if is_owner else None,
            "evidence_error": evidence_error,
            "analysis": analysis_panel(database, case) if is_owner else None,
            "evidence_notice": _EVIDENCE_NOTICES.get(request.query_params.get("evidence", "")),
            "max_upload_label": format_byte_limit(settings.max_upload_bytes),
        },
        status_code=status_code,
    )


@router.get("/cases/{case_number}", response_class=HTMLResponse)
def case_detail(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    case: Annotated[CaseHeader, Depends(load_case_for_view)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    return _render_case(request, user, database, case)


@router.post("/cases/{case_number}/manifests", response_model=None)
def manifest_register(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    case: Annotated[CaseHeader, Depends(load_case_for_view)],
    database: Annotated[Database, Depends(get_database)],
    manifest: Annotated[UploadFile | None, File()] = None,
) -> HTMLResponse | RedirectResponse:
    """Admin (evidence custodian) registers a trusted manifest for a case (D-10)."""
    # No file chosen gives an empty payload, which is rejected as INVALID_MANIFEST.
    payload: bytes = b""
    upload_filename: str | None = None
    if manifest is not None:
        # Read at most one byte past the cap; the service rejects anything larger.
        payload = manifest.file.read(MAX_MANIFEST_BYTES + 1)
        upload_filename = manifest.filename or None
    try:
        created = register_manifest(
            database,
            case.case_number,
            payload,
            admin,
            upload_filename=upload_filename,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return _render_case(
            request, admin, database, case, manifest_error=exc.message, status_code=exc.status_code
        )
    location = request.url_for("case_detail", case_number=case.case_number).path
    outcome = "registered" if created else "unchanged"
    return RedirectResponse(f"{location}?manifest={outcome}", status_code=303)


@router.post("/cases/{case_number}/evidence", response_model=None)
def evidence_upload(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    case: Annotated[CaseHeader, Depends(load_case_for_owner)],
    _csrf: Annotated[None, Depends(require_csrf)],
    database: Annotated[Database, Depends(get_database)],
    settings: Annotated[Settings, Depends(get_settings)],
    limits: Annotated[RateLimits, Depends(get_rate_limits)],
    artifact: Annotated[UploadFile | None, File()] = None,
    manifest_id: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    """The owning Analyst uploads the case's artifact (artifact-and-manifest.md §3).

    Dependencies run in contract order: signed in, Analyst and case owner
    (Admin 403, other cases 404, both audited), then CSRF. The service applies
    the rate limit and the rest of the intake order.
    """
    service = IntakeService(
        database,
        upload_dir=settings.upload_dir,
        max_upload_bytes=settings.max_upload_bytes,
        limiter=limits.upload,
    )
    upload = UploadedArtifact(
        filename=artifact.filename if artifact is not None else None,
        stream=artifact.file if artifact is not None else BytesIO(),
    )
    try:
        service.upload(
            user,
            case,
            manifest_id=manifest_id,
            artifact=upload,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return _render_case(
            request, user, database, case, evidence_error=exc.message, status_code=exc.status_code
        )
    location = request.url_for("case_detail", case_number=case.case_number).path
    return RedirectResponse(f"{location}?evidence=verified", status_code=303)


@router.post("/cases/{case_number}/analysis", response_model=None)
def analysis_run(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    case: Annotated[CaseHeader, Depends(load_case_for_owner)],
    _csrf: Annotated[None, Depends(require_csrf)],
    database: Annotated[Database, Depends(get_database)],
) -> RedirectResponse:
    rerun_analysis(database, user, case, get_request_id(request))
    location = request.url_for("case_detail", case_number=case.case_number).path
    return RedirectResponse(f"{location}#analysis", status_code=303)


@router.get("/cases/{case_number}/timeline", response_class=HTMLResponse)
def case_timeline(
    request: Request,
    case: Annotated[CaseHeader, Depends(load_case_for_owner)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    return render(
        request,
        "cases/timeline.html",
        {
            "case": case,
            "timeline": load_timeline(database, case, request.query_params),
            "event_types": TIMELINE_TYPES,
            "query_limit": TIMELINE_QUERY_LIMIT,
        },
    )


@router.post("/cases/{case_number}/notes", response_model=None)
def note_create(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    _csrf: Annotated[None, Depends(require_csrf)],
    case: Annotated[CaseHeader, Depends(load_case_for_owner)],
    database: Annotated[Database, Depends(get_database)],
    body: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    """The owning Analyst appends a note (D-32). Notes have no edit or delete route.

    Dependencies run in order: sign-in, CSRF, then the owner-only case lookup,
    which gives an Admin an audited 403 and a foreign or missing case an
    audited 404 (D-25).
    """
    try:
        add_note(database, user, case, body, get_request_id(request))
    except AppError as exc:
        return _render_case(
            request,
            user,
            database,
            case,
            note_error=exc.message,
            note_body=body,
            status_code=exc.status_code,
        )
    location = request.url_for("case_detail", case_number=case.case_number).path
    return RedirectResponse(f"{location}#notes", status_code=303)
