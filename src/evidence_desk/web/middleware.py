"""HTTP middleware: request IDs, security headers, and CSRF cookie bootstrap."""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from evidence_desk.core.security import generate_csrf_token

RequestHandler = Callable[[Request], Awaitable[Response]]


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach a correlation ID to every request and response."""

    async def dispatch(self, request: Request, call_next: RequestHandler) -> Response:
        supplied = request.headers.get("X-Request-ID", "").strip()
        request_id = supplied[:64] if supplied else secrets.token_hex(8)
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply conservative browser security headers to every response."""

    async def dispatch(self, request: Request, call_next: RequestHandler) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), geolocation=(), microphone=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'; img-src 'self' data:; "
            "script-src 'self'; style-src 'self'; connect-src 'self'",
        )
        return response


class CsrfCookieMiddleware(BaseHTTPMiddleware):
    """Ensure a double-submit CSRF cookie exists and expose it to templates."""

    def __init__(self, app: object, *, cookie_name: str, secure: bool, max_age: int) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._cookie_name = cookie_name
        self._secure = secure
        self._max_age = max_age

    async def dispatch(self, request: Request, call_next: RequestHandler) -> Response:
        existing = request.cookies.get(self._cookie_name)
        token = existing or generate_csrf_token()
        request.state.csrf_token = token
        response = await call_next(request)
        if existing is None:
            response.set_cookie(
                self._cookie_name,
                token,
                max_age=self._max_age,
                httponly=False,
                samesite="lax",
                secure=self._secure,
                path="/",
            )
        return response
