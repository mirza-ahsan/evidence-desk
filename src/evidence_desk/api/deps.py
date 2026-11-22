"""Dependency helpers shared by HTML and JSON routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request
from fastapi.templating import Jinja2Templates

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AuthenticationError, AuthorizationError, CsrfError
from evidence_desk.core.security import constant_time_equal
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthService, AuthUser


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_database(request: Request) -> Database:
    database: Database = request.app.state.database
    return database


def get_auth_service(request: Request) -> AuthService:
    service: AuthService = request.app.state.auth_service
    return service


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
    user: Annotated[AuthUser, Depends(require_user)],
) -> AuthUser:
    if user.role != "admin":
        raise AuthorizationError()
    return user


async def require_csrf(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> None:
    """Validate the double-submit CSRF token from a header or form field."""
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    submitted = request.headers.get("X-CSRF-Token", "")
    if not submitted:
        form = await request.form()
        value = form.get("csrf_token", "")
        submitted = value if isinstance(value, str) else ""
    if not cookie_token or not submitted or not constant_time_equal(cookie_token, submitted):
        raise CsrfError()
