"""Browser security headers applied to every response (middleware and error handler)."""

from __future__ import annotations

from starlette.responses import Response


def apply_security_headers(response: Response) -> None:
    """Set CSP and related headers; used by the middleware and the 500 handler."""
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
