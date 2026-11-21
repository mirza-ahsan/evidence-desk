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
from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.cases import find_case, list_cases
from evidence_desk.repositories.manifests import list_case_manifests
from evidence_desk.services.auth import AuthService, AuthUser
from evidence_desk.services.cases import create_case
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)


@router.get("/", response_class=HTMLResponse, response_model=None)
def home(
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_current_user)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    if user is None:
        return render(request, "index.html")
    return case_list(request, user, database)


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


@router.get("/cases", response_class=HTMLResponse)
def case_list(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    with database.connect() as connection:
        cases = list_cases(connection, user.id)
    return render(request, "cases/list.html", {"cases": cases})


@router.get("/cases/new", response_class=HTMLResponse)
def case_new(
    request: Request,
    _user: Annotated[AuthUser, Depends(require_user)],
) -> HTMLResponse:
    return render(request, "cases/new.html")


@router.post("/cases", response_model=None)
def case_create(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    _csrf: Annotated[None, Depends(require_csrf)],
    database: Annotated[Database, Depends(get_database)],
    title: Annotated[str, Form()] = "",
    modal: Annotated[bool, Form()] = False,
) -> HTMLResponse | RedirectResponse:
    try:
        number = create_case(
            database, user, title, str(getattr(request.state, "request_id", "unknown"))
        )
    except AppError as exc:
        with database.connect() as connection:
            cases = list_cases(connection, user.id)
        return render(
            request,
            "cases/list.html" if modal else "cases/new.html",
            {"cases": cases, "title": title, "error": exc.message},
            status_code=exc.status_code,
        )
    location = request.url_for("case_detail", case_number=number).path
    return RedirectResponse(location, status_code=303)


@router.get("/cases/{case_number}", response_class=HTMLResponse)
def case_detail(
    request: Request,
    case_number: str,
    user: Annotated[AuthUser, Depends(require_user)],
    database: Annotated[Database, Depends(get_database)],
) -> HTMLResponse:
    with database.connect() as connection:
        case = find_case(connection, user.id, case_number)
        if case is None:
            raise NotFoundError("Case not found")
        manifests = list_case_manifests(connection, case["id"])
    return render(request, "cases/detail.html", {"case": case, "manifests": manifests})
