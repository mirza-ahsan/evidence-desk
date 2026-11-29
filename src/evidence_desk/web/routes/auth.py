"""Sign-in and sign-out pages."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from evidence_desk.api.deps import (
    get_auth_service,
    get_current_user,
    get_rate_limits,
    get_request_id,
    get_settings,
    require_csrf,
    require_user,
)
from evidence_desk.core.config import Settings
from evidence_desk.core.errors import RateLimitedError
from evidence_desk.core.rate_limit import RateLimits, login_key
from evidence_desk.services.auth import AuthService, AuthUser
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)

_LOGIN_STATUS_MESSAGES = {
    "password-changed": "Your password was changed. Sign in again.",
}


@router.get("/login", response_class=HTMLResponse, response_model=None)
def login_page(
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_current_user)],
    status: Annotated[str | None, Query()] = None,
) -> HTMLResponse | RedirectResponse:
    if user is not None:
        return RedirectResponse("/", status_code=303)
    return render(
        request,
        "auth/login.html",
        {"notice": _LOGIN_STATUS_MESSAGES.get(status or "")},
    )


@router.post("/login", response_class=HTMLResponse, response_model=None)
def login_submit(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    _csrf: Annotated[None, Depends(require_csrf)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    limits: Annotated[RateLimits, Depends(get_rate_limits)],
) -> HTMLResponse | RedirectResponse:
    client_ip = request.client.host if request.client is not None else None
    correlation_id = get_request_id(request)
    # D-26: count failed attempts per (IP, username). A blocked attempt is
    # rejected before the password is checked and is not itself counted.
    key = login_key(client_ip, username)
    if limits.login.is_limited(key):
        auth.record_rate_limited(
            username=username, scope="login", target="session", correlation_id=correlation_id
        )
        raise RateLimitedError()

    result = auth.login(
        username=username,
        password=password,
        correlation_id=correlation_id,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    if result is None:
        limits.login.record(key)
        return render(
            request,
            "auth/login.html",
            {"error": "Invalid username or password."},
            status_code=401,
        )

    limits.login.reset(key)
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
