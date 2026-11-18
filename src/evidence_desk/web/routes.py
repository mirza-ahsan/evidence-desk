"""Server-rendered pages: landing, authentication, dashboard, and audit view."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from evidence_desk.api.deps import (
    get_auth_service,
    get_current_user,
    get_database,
    get_settings,
    require_admin,
    require_csrf,
    require_user,
)
from evidence_desk.core.config import Settings
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.services.auth import AuthService, AuthUser
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)


@router.get("/", response_class=HTMLResponse, response_model=None)
def home(
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_current_user)],
) -> HTMLResponse:
    if user is None:
        return render(request, "index.html")
    return render(request, "index.html")


@router.get("/login", response_class=HTMLResponse, response_model=None)
def login_page(
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_current_user)],
) -> HTMLResponse | RedirectResponse:
    if user is not None:
        return RedirectResponse("/", status_code=303)
    return render(request, "auth/login.html")


@router.post("/login", response_class=HTMLResponse, response_model=None)
def login_submit(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    _csrf: Annotated[None, Depends(require_csrf)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> HTMLResponse | RedirectResponse:
    client_ip = request.client.host if request.client is not None else None
    result = auth.login(
        username=username,
        password=password,
        correlation_id=str(getattr(request.state, "request_id", "unknown")),
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    if result is None:
        return render(
            request,
            "auth/login.html",
            {"error": "Invalid username or password."},
            status_code=401,
        )

    response = RedirectResponse("/", status_code=303)
    response.set_cookie(
        settings.session_cookie_name,
        result.token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=settings.session_cookie_secure,
        path="/",
    )
    return response


@router.post("/logout", response_model=None)
def logout(
    request: Request,
    _csrf: Annotated[None, Depends(require_csrf)],
    user: Annotated[AuthUser, Depends(require_user)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> RedirectResponse:
    auth.logout(
        token=request.cookies.get(settings.session_cookie_name),
        user=user,
        correlation_id=str(getattr(request.state, "request_id", "unknown")),
    )
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(settings.session_cookie_name, path="/")
    return response


@router.get("/admin/audit", response_class=HTMLResponse, response_model=None)
def admin_audit(
    request: Request,
    _admin: Annotated[AuthUser, Depends(require_admin)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    with database.connect() as connection:
        events = AuditRepository().list_recent(connection, limit=200)
    return render(request, "admin/audit.html", {"events": events})
