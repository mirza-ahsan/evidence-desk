"""Authenticated identity endpoint."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from evidence_desk.api.deps import require_user
from evidence_desk.services.auth import AuthUser

router = APIRouter(tags=["auth"])


@router.get("/api/me")
def me(user: Annotated[AuthUser, Depends(require_user)]) -> dict[str, str | int]:
    return {"id": user.id, "username": user.username, "role": user.role}
