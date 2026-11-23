"""EvidenceDesk ASGI application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from evidence_desk import __version__
from evidence_desk.api.routes import health, me
from evidence_desk.core.config import Settings, get_settings
from evidence_desk.core.errors import register_exception_handlers
from evidence_desk.core.logging import RequestLoggingMiddleware, configure_logging
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthService
from evidence_desk.services.rules import seed_rule_catalogue
from evidence_desk.web.middleware import (
    CsrfCookieMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from evidence_desk.web.routes import router as pages_router


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the FastAPI application with explicit, testable dependencies."""
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)

    database = Database(resolved_settings.database_path)
    auth_service = AuthService(database, resolved_settings)
    templates = Jinja2Templates(directory=str(resolved_settings.template_dir))

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        resolved_settings.ensure_directories()
        database.initialize()
        seed_rule_catalogue(database)
        yield

    app = FastAPI(
        title=resolved_settings.app_name,
        version=__version__,
        description="Local case-management and analysis tool for synthetic browser artifacts.",
        lifespan=lifespan,
        docs_url="/api/docs" if resolved_settings.environment != "production" else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if resolved_settings.environment != "production" else None,
    )

    app.state.settings = resolved_settings
    app.state.database = database
    app.state.auth_service = auth_service
    app.state.templates = templates

    app.add_middleware(
        CsrfCookieMiddleware,
        cookie_name=resolved_settings.csrf_cookie_name,
        secure=resolved_settings.session_cookie_secure,
        max_age=resolved_settings.csrf_cookie_max_age_seconds,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(RequestContextMiddleware)

    app.mount(
        "/static",
        StaticFiles(directory=str(resolved_settings.static_dir)),
        name="static",
    )

    app.include_router(health.router)
    app.include_router(me.router)
    app.include_router(pages_router)

    register_exception_handlers(app)
    return app


app = create_app()
