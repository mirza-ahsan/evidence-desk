"""HTTP middleware for request context, security headers, CSRF and upload limits."""

from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from evidence_desk.core.security import generate_csrf_token
from evidence_desk.web.templating import render

RequestHandler = Callable[[Request], Awaitable[Response]]
MULTIPART_OVERHEAD_BYTES = 64 * 1024
EVIDENCE_UPLOAD_PATH = re.compile(r"/cases/[^/]+/evidence/?")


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
        apply_security_headers(response)
        return response


def apply_security_headers(response: Response) -> None:
    """Also used by the exception handler, which runs outside this middleware."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'; img-src 'self' data:; "
        "script-src 'self'; style-src 'self'; connect-src 'self'",
    )


class EvidenceUploadLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized multipart requests before FastAPI parses the form."""

    async def dispatch(self, request: Request, call_next: RequestHandler) -> Response:
        if (
            request.method == "POST"
            and EVIDENCE_UPLOAD_PATH.fullmatch(request.url.path)
            and request.headers.get("content-type", "").partition(";")[0].strip().lower()
            == "multipart/form-data"
        ):
            length = request.headers.get("content-length", "")
            limit = request.app.state.settings.max_upload_bytes + MULTIPART_OVERHEAD_BYTES
            try:
                within_limit = length.isascii() and length.isdecimal() and int(length) <= limit
            except ValueError:
                # An unbounded decimal value can exceed Python's integer conversion limit.
                within_limit = False
            if not within_limit:
                return render(
                    request,
                    "error.html",
                    {"status_code": 413, "message": "The upload is too large (FILE_TOO_LARGE)."},
                    status_code=413,
                )
        return await call_next(request)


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
