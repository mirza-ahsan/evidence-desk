"""Landing page and case pages."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from evidence_desk.api.deps import (
    deny_access,
    get_auth_service,
    get_current_user,
    get_database,
    require_csrf,
    require_user,
)
from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.db.database import Database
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
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> HTMLResponse:
    with database.connect() as connection:
        case = find_case(connection, user.id, case_number)
        manifests = list_case_manifests(connection, case["id"]) if case is not None else []
    if case is None:
        # A missing case and another user's case return the same generic 404,
        # and both are audited as access.denied (D-25).
        # CONTRACT-GAP: application.md §4 lists `required_role` but gives no
        # value for object-ownership denials; "owner" is used for them.
        raise deny_access(
            request,
            auth,
            user,
            NotFoundError("Case not found"),
            required_role="owner",
            target=case_number,
        )
    return render(request, "cases/detail.html", {"case": case, "manifests": manifests})
