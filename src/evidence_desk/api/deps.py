"""Dependency helpers shared by HTML and JSON routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.templating import Jinja2Templates

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import (
    AppError,
    AuthenticationError,
    AuthorizationError,
    CsrfError,
    NotFoundError,
)
from evidence_desk.core.security import constant_time_equal
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthService, AuthUser
from evidence_desk.services.cases import (
    ADMIN_ROLE,
    CaseHeader,
    get_case_for_owner,
    get_case_for_view,
    require_analyst_role,
)
from evidence_desk.web.rate_limit import RateLimits


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_database(request: Request) -> Database:
    database: Database = request.app.state.database
    return database


def get_auth_service(request: Request) -> AuthService:
    service: AuthService = request.app.state.auth_service
    return service


def get_rate_limits(request: Request) -> RateLimits:
    limits: RateLimits = request.app.state.rate_limits
    return limits


def get_request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", "unknown"))


def deny_access(
    request: Request,
    auth: AuthService,
    user: AuthUser,
    error: AppError,
    *,
    required_role: str,
    target: str | None = None,
) -> AppError:
    """Audit an access denial as ``access.denied`` and return ``error`` to raise.

    The caller raises the returned error, so the client still receives the same
    generic 403/404 it would without auditing (D-25). Only the URL path is
    recorded, never the query string.
    """
    auth.record_access_denied(
        user=user,
        method=request.method,
        path=request.url.path,
        required_role=required_role,
        reason=error.code,
        correlation_id=get_request_id(request),
        target=target,
    )
    return error


def get_templates(request: Request) -> Jinja2Templates:
    templates: Jinja2Templates = request.app.state.templates
    return templates


def get_current_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthUser | None:
    token = request.cookies.get(settings.session_cookie_name)
    user = auth.resolve_session(token)
    request.state.current_user = user
    return user


def require_user(
    user: Annotated[AuthUser | None, Depends(get_current_user)],
) -> AuthUser:
    if user is None:
        raise AuthenticationError()
    return user


def require_admin(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthUser:
    if user.role != "admin":
        raise deny_access(request, auth, user, AuthorizationError(), required_role="admin")
    return user


def require_analyst(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthUser:
    """Analyst-only routes (case creation, owner actions): an Admin gets an audited 403."""
    try:
        require_analyst_role(user)
    except AuthorizationError as exc:
        raise deny_access(request, auth, user, exc, required_role="analyst") from None
    return user


def _audited_case_lookup(
    request: Request,
    auth: AuthService,
    user: AuthUser,
    case_number: str,
    lookup: Callable[[], CaseHeader],
) -> CaseHeader:
    try:
        return lookup()
    except AuthorizationError as exc:
        # An Admin on an owner-only case route (contracts/application.md §1).
        raise deny_access(
            request, auth, user, exc, required_role="analyst", target=case_number
        ) from None
    except NotFoundError as exc:
        if user.role == ADMIN_ROLE:
            # CONTRACT-GAP: an Admin may view every case, so a 404 here is a
            # missing case, not an object-ownership denial; it is not audited
            # as access.denied (no `required_role` value fits it).
            raise
        # A missing case and another user's case give the same audited 404 (D-25).
        raise deny_access(
            request, auth, user, exc, required_role="owner", target=case_number
        ) from None


def load_case_for_owner(
    request: Request,
    case_number: str,
    user: Annotated[AuthUser, Depends(require_user)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    database: Annotated[Database, Depends(get_database)],
) -> CaseHeader:
    """Resolve ``{case_number}`` for an owner-only route.

    The owning Analyst gets the case. A missing or foreign case is an audited
    ``404`` (``required_role="owner"``); an Admin gets an audited ``403``
    (``required_role="analyst"``).
    """
    return _audited_case_lookup(
        request, auth, user, case_number, lambda: get_case_for_owner(database, user, case_number)
    )


def load_case_for_view(
    request: Request,
    case_number: str,
    user: Annotated[AuthUser, Depends(require_user)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    database: Annotated[Database, Depends(get_database)],
) -> CaseHeader:
    """Resolve ``{case_number}`` for a header view: an Admin any case, an Analyst their own."""
    return _audited_case_lookup(
        request, auth, user, case_number, lambda: get_case_for_view(database, user, case_number)
    )


async def require_csrf(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> None:
    """Validate the double-submit CSRF token from a header or form field.

    A rejection is audited as ``csrf.rejected`` with the method and URL path
    only. The actor is taken from the session cookie when it names a valid
    session, and left empty otherwise.
    """
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    submitted = request.headers.get("X-CSRF-Token", "")
    if not submitted:
        form = await request.form()
        value = form.get("csrf_token", "")
        submitted = value if isinstance(value, str) else ""
    if not cookie_token or not submitted or not constant_time_equal(cookie_token, submitted):
        user = auth.resolve_session(request.cookies.get(settings.session_cookie_name))
        auth.record_csrf_rejected(
            user=user,
            method=request.method,
            path=request.url.path,
            correlation_id=get_request_id(request),
        )
        raise CsrfError()
