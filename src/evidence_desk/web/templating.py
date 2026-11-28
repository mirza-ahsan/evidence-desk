"""Shared template rendering with request-scoped context."""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from evidence_desk.core.limits import MAX_CASE_TITLE_LENGTH


def template_context(request: Request, values: dict[str, Any] | None = None) -> dict[str, Any]:
    settings = request.app.state.settings
    csrf_token = getattr(
        request.state,
        "csrf_token",
        request.cookies.get(settings.csrf_cookie_name, ""),
    )
    theme = request.cookies.get("ed_theme")
    context: dict[str, Any] = {
        "theme": theme if theme in {"light", "dark"} else None,
        "app_name": settings.app_name,
        "csrf_token": csrf_token,
        "current_user": getattr(request.state, "current_user", None),
        "max_case_title_length": MAX_CASE_TITLE_LENGTH,
    }
    if values:
        context.update(values)
    return context


def render(
    request: Request,
    template_name: str,
    values: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
) -> HTMLResponse:
    templates: Jinja2Templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        template_name,
        template_context(request, values),
        status_code=status_code,
    )
