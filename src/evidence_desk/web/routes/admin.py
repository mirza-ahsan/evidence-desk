"""Admin-only pages: audit log and the confirmed threshold change (D-24, D-25)."""

from __future__ import annotations

from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from evidence_desk.api.deps import (
    get_database,
    get_request_id,
    get_settings,
    require_admin,
    require_csrf,
)
from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditFilters
from evidence_desk.repositories.settings import MAX_SCORE_THRESHOLD, MIN_SCORE_THRESHOLD
from evidence_desk.services.audit import (
    AUDIT_ACTIONS,
    AUDIT_RESULTS,
    load_audit_page,
    normalize_filters,
    normalize_page,
)
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.settings import CONFIRMATION_TTL_SECONDS, ThresholdService
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)

# Fixed messages for the redirect after confirm/cancel. Unknown values show nothing.
_STATUS_MESSAGES = {
    "changed": "The score threshold was changed.",
    "cancelled": "The change was cancelled. The threshold is unchanged.",
}


def get_threshold_service(
    database: Annotated[Database, Depends(get_database)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ThresholdService:
    """Build the service per request; tests override this to inject a clock."""
    return ThresholdService(database, settings.secret_key.get_secret_value())


def _filter_query(filters: AuditFilters, page: int) -> str:
    values = {
        key: value
        for key, value in (
            ("action", filters.action),
            ("result", filters.result),
            ("actor", filters.actor),
        )
        if value
    }
    values["page"] = str(page)
    return f"?{urlencode(values)}"


@router.get("/admin/audit", response_class=HTMLResponse, response_model=None)
def admin_audit(
    request: Request,
    _admin: Annotated[AuthUser, Depends(require_admin)],
    database: Annotated[Database, Depends(get_database)],
    action: Annotated[str | None, Query()] = None,
    result: Annotated[str | None, Query()] = None,
    actor: Annotated[str | None, Query()] = None,
    page: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    filters = normalize_filters(action, result, actor)
    audit_page = load_audit_page(database, filters, normalize_page(page))
    base = request.url.path
    return render(
        request,
        "admin/audit.html",
        {
            "audit_page": audit_page,
            "events": audit_page.events,
            "filters": filters,
            "actions": AUDIT_ACTIONS,
            "results": AUDIT_RESULTS,
            "prev_url": (
                base + _filter_query(filters, audit_page.page - 1) if audit_page.page > 1 else None
            ),
            "next_url": (
                base + _filter_query(filters, audit_page.page + 1)
                if audit_page.page < audit_page.page_count
                else None
            ),
            "clear_url": base,
        },
    )


def _render_settings(
    request: Request,
    service: ThresholdService,
    *,
    proposed: str = "",
    error: str | None = None,
    notice: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    return render(
        request,
        "admin/settings.html",
        {
            "threshold": service.current_threshold(),
            "proposed": proposed,
            "error": error,
            "notice": notice,
            "min_threshold": MIN_SCORE_THRESHOLD,
            "max_threshold": MAX_SCORE_THRESHOLD,
        },
        status_code=status_code,
    )


@router.get("/admin/settings", response_class=HTMLResponse, response_model=None)
def admin_settings(
    request: Request,
    _admin: Annotated[AuthUser, Depends(require_admin)],
    service: Annotated[ThresholdService, Depends(get_threshold_service)],
    status: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    return _render_settings(request, service, notice=_STATUS_MESSAGES.get(status or ""))


@router.post("/admin/settings/threshold/review", response_class=HTMLResponse, response_model=None)
def admin_threshold_review(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[ThresholdService, Depends(get_threshold_service)],
    threshold: Annotated[str, Form()] = "",
) -> HTMLResponse:
    try:
        review = service.review(admin, threshold)
    except AppError as exc:
        return _render_settings(
            request,
            service,
            proposed=threshold[:16],
            error=exc.message,
            status_code=exc.status_code,
        )
    if review.token is None:
        return _render_settings(
            request,
            service,
            notice=f"The threshold is already {review.current}. Nothing to change.",
        )
    return render(
        request,
        "admin/threshold_confirm.html",
        {"review": review, "confirmation_minutes": CONFIRMATION_TTL_SECONDS // 60},
    )


@router.post("/admin/settings/threshold/confirm", response_model=None)
def admin_threshold_confirm(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[ThresholdService, Depends(get_threshold_service)],
    token: Annotated[str, Form()] = "",
    decision: Annotated[str, Form()] = "",
) -> RedirectResponse:
    # The dependencies check the Admin role, then CSRF. The service then checks
    # the signature, expiry, bound user and stored value, in contract order.
    correlation_id = get_request_id(request)
    if decision == "confirm":
        service.confirm(admin, token, correlation_id=correlation_id)
        status = "changed"
    elif decision == "cancel":
        service.cancel(admin, token, correlation_id=correlation_id)
        status = "cancelled"
    else:
        raise AppError("VALIDATION_FAILED", "Choose Confirm or Cancel.", status_code=400)
    location = request.url_for("admin_settings").path
    return RedirectResponse(f"{location}?status={status}", status_code=303)
