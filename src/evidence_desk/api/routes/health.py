"""Liveness and readiness endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from evidence_desk import __version__
from evidence_desk.api.deps import get_database
from evidence_desk.db.database import Database

router = APIRouter(tags=["system"])


@router.get("/healthz", summary="Liveness and database readiness")
def healthz(database: Annotated[Database, Depends(get_database)]) -> dict[str, str]:
    with database.connect() as connection:
        connection.execute("SELECT 1").fetchone()
    return {
        "status": "ok",
        "service": "evidence-desk",
        "version": __version__,
        "database": "ok",
    }


@router.get("/api/health", include_in_schema=False)
def api_health(database: Annotated[Database, Depends(get_database)]) -> dict[str, str]:
    return healthz(database)
