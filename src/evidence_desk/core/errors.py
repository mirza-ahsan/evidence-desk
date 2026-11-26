"""Safe application errors and HTTP exception handlers."""

from __future__ import annotations

import logging
from typing import Any, cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from evidence_desk.web.middleware import apply_security_headers

logger = logging.getLogger("evidence_desk.errors")

INTERNAL_ERROR_MESSAGE = "An unexpected error occurred."


class AppError(Exception):
    """An expected application failure with a stable public error code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details


class AuthenticationError(AppError):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__("AUTH_REQUIRED", message, status_code=401)


class AuthorizationError(AppError):
    def __init__(self, message: str = "You do not have permission to perform this action") -> None:
        super().__init__("FORBIDDEN", message, status_code=403)


class CsrfError(AppError):
    def __init__(self, message: str = "CSRF validation failed") -> None:
        super().__init__("CSRF_FAILED", message, status_code=403)


class NotFoundError(AppError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__("NOT_FOUND", message, status_code=404)


class RateLimitedError(AppError):
    def __init__(self, message: str = "Too many attempts. Please wait and try again.") -> None:
        super().__init__("RATE_LIMITED", message, status_code=429)


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", "unknown"))


def _wants_json(request: Request) -> bool:
    return request.url.path.startswith("/api/") or request.url.path == "/healthz"


def _error_payload(exc: AppError, request: Request) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "code": exc.code,
        "message": exc.message,
        "request_id": _request_id(request),
    }
    if exc.details is not None:
        payload["details"] = exc.details
    return payload


def _render_error(request: Request, status_code: int, message: str) -> HTMLResponse:
    templates = request.app.state.templates
    settings = request.app.state.settings
    return cast(
        HTMLResponse,
        templates.TemplateResponse(
            request,
            "error.html",
            {
                "app_name": settings.app_name,
                "csrf_token": getattr(request.state, "csrf_token", ""),
                "current_user": getattr(request.state, "current_user", None),
                "status_code": status_code,
                "message": message,
            },
            status_code=status_code,
        ),
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register handlers that never expose tracebacks or secrets."""

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse | HTMLResponse:
        if _wants_json(request):
            return JSONResponse(_error_payload(exc, request), status_code=exc.status_code)
        return _render_error(request, exc.status_code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse | HTMLResponse:
        if _wants_json(request):
            return JSONResponse(
                {
                    "code": "VALIDATION_FAILED",
                    "message": "The request could not be validated.",
                    "request_id": _request_id(request),
                },
                status_code=400,
            )
        return _render_error(request, 400, "The request could not be validated.")

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, exc: Exception
    ) -> JSONResponse | HTMLResponse:
        # Starlette runs this from ServerErrorMiddleware (debug off), outside the
        # app's own middleware. The exception and its request ID go to the
        # server log only; the client gets a stable code and a generic message.
        request_id = _request_id(request)
        logger.error(
            "unhandled exception request_id=%s method=%s path=%s",
            request_id,
            request.method,
            request.url.path,
            exc_info=exc,
        )
        response: JSONResponse | HTMLResponse
        if _wants_json(request):
            response = JSONResponse(
                {
                    "code": "INTERNAL_ERROR",
                    "message": INTERNAL_ERROR_MESSAGE,
                    "request_id": request_id,
                },
                status_code=500,
            )
        else:
            response = _render_error(request, 500, INTERNAL_ERROR_MESSAGE)
        response.headers["X-Request-ID"] = request_id
        apply_security_headers(response)
        return response

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse | HTMLResponse:
        message = str(exc.detail or "Request failed")
        if _wants_json(request):
            code = {
                401: "AUTH_REQUIRED",
                403: "FORBIDDEN",
                404: "NOT_FOUND",
                405: "METHOD_NOT_ALLOWED",
                429: "RATE_LIMITED",
            }.get(exc.status_code, "HTTP_ERROR")
            return JSONResponse(
                {
                    "code": code,
                    "message": message,
                    "request_id": _request_id(request),
                },
                status_code=exc.status_code,
                headers=exc.headers,
            )
        return _render_error(request, exc.status_code, message)
