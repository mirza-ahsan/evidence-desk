"""Admin user management and self-service password change."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from evidence_desk.api.deps import (
    get_auth_service,
    get_request_id,
    get_settings,
    require_admin,
    require_csrf,
    require_user,
)
from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.services.auth import VALID_ROLES, AuthService, AuthUser
from evidence_desk.web.templating import render

router = APIRouter(include_in_schema=False)

_USERS_STATUS_MESSAGES = {
    "promoted": "User promoted to Admin. Their sessions were signed out.",
    "created": "User created.",
    "disabled": "User disabled. Their sessions were signed out.",
    "enabled": "User enabled.",
    "password-reset": "Password reset. Their sessions were signed out.",
}


def _render_users(
    request: Request,
    service: AuthService,
    *,
    notice: str | None = None,
    error: str | None = None,
    status_code: int = 200,
    form: dict[str, str] | None = None,
    reset_user_id: int | None = None,
) -> HTMLResponse:
    return render(
        request,
        "admin/users.html",
        {
            "users": service.list_users(),
            "roles": sorted(VALID_ROLES),
            "notice": notice,
            "error": error,
            "form": form or {},
            "reset_user_id": reset_user_id,
        },
        status_code=status_code,
    )


def _users_url(request: Request, status: str) -> str:
    return f"{request.url_for('admin_users').path}?status={status}"


@router.get("/admin/users", response_class=HTMLResponse, response_model=None)
def admin_users(
    request: Request,
    _admin: Annotated[AuthUser, Depends(require_admin)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    status: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    return _render_users(request, service, notice=_USERS_STATUS_MESSAGES.get(status or ""))


@router.post("/admin/users", response_class=HTMLResponse, response_model=None)
def admin_users_create(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    username: Annotated[str, Form()] = "",
    role: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
    confirm_password: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    form = {"username": username, "role": role}
    if password != confirm_password:
        return _render_users(
            request,
            service,
            error="Passwords do not match.",
            status_code=400,
            form=form,
        )
    try:
        service.create_user(
            username=username,
            password=password,
            role=role,
            actor=admin,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return _render_users(request, service, error=exc.message, status_code=400, form=form)
    return RedirectResponse(_users_url(request, "created"), status_code=303)


@router.post("/admin/users/{user_id}/disable", response_model=None)
def admin_user_disable(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    user_id: int,
) -> HTMLResponse | RedirectResponse:
    try:
        service.set_user_active(
            user_id=user_id,
            active=False,
            actor=admin,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return _render_users(request, service, error=exc.message, status_code=400)
    return RedirectResponse(_users_url(request, "disabled"), status_code=303)


@router.post("/admin/users/{user_id}/enable", response_model=None)
def admin_user_enable(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    user_id: int,
) -> HTMLResponse | RedirectResponse:
    try:
        service.set_user_active(
            user_id=user_id,
            active=True,
            actor=admin,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return _render_users(request, service, error=exc.message, status_code=400)
    return RedirectResponse(_users_url(request, "enabled"), status_code=303)


@router.post("/admin/users/{user_id}/password", response_model=None)
def admin_user_reset_password(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    user_id: int,
    password: Annotated[str, Form()] = "",
    confirm_password: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    if user_id == admin.id:
        return _render_users(request, service, error="Use Account settings.", status_code=400)
    if password != confirm_password:
        return _render_users(
            request,
            service,
            error="Passwords do not match.",
            reset_user_id=user_id,
            status_code=400,
        )
    try:
        service.reset_password(
            user_id=user_id,
            new_password=password,
            actor=admin,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return _render_users(
            request,
            service,
            error=exc.message,
            status_code=exc.status_code,
            reset_user_id=user_id if exc.status_code != 404 else None,
        )
    return RedirectResponse(_users_url(request, "password-reset"), status_code=303)


@router.post("/admin/users/{user_id}/promote", response_model=None)
def admin_user_promote(
    request: Request,
    admin: Annotated[AuthUser, Depends(require_admin)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    user_id: int,
    confirm: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    if confirm != "yes":
        return _render_users(request, service, error="Confirm the promotion.", status_code=400)
    try:
        service.promote_user(user_id=user_id, actor=admin, correlation_id=get_request_id(request))
    except AppError as exc:
        return _render_users(request, service, error=exc.message, status_code=exc.status_code)
    return RedirectResponse(_users_url(request, "promoted"), status_code=303)


@router.get("/account", response_class=HTMLResponse)
def account_settings(
    request: Request,
    _user: Annotated[AuthUser, Depends(require_user)],
    status: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    return render(request, "account/settings.html", {"username_saved": status == "username-saved"})


@router.get("/account/password", response_model=None)
def account_password(
    request: Request, _user: Annotated[AuthUser, Depends(require_user)]
) -> RedirectResponse:
    return RedirectResponse(request.url_for("account_settings").path, status_code=303)


@router.post("/account/username", response_model=None)
def account_username_submit(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    username: Annotated[str, Form()] = "",
    current_password: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    try:
        service.change_username(
            user=user,
            username=username,
            current_password=current_password,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return render(
            request,
            "account/settings.html",
            {"username_error": exc.message, "username_value": username},
            status_code=exc.status_code,
        )
    return RedirectResponse(
        f"{request.url_for('account_settings').path}?status=username-saved", status_code=303
    )


@router.post("/account/password", response_class=HTMLResponse, response_model=None)
def account_password_submit(
    request: Request,
    user: Annotated[AuthUser, Depends(require_user)],
    _csrf: Annotated[None, Depends(require_csrf)],
    service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    current_password: Annotated[str, Form()] = "",
    new_password: Annotated[str, Form()] = "",
    confirm_password: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    if new_password != confirm_password:
        return render(
            request,
            "account/settings.html",
            {"password_error": "Passwords do not match."},
            status_code=400,
        )
    try:
        service.change_password(
            user=user,
            current_password=current_password,
            new_password=new_password,
            correlation_id=get_request_id(request),
        )
    except AppError as exc:
        return render(
            request,
            "account/settings.html",
            {"password_error": exc.message},
            status_code=400,
        )
    response = RedirectResponse("/login?status=password-changed", status_code=303)
    response.delete_cookie(settings.session_cookie_name, path="/")
    return response
