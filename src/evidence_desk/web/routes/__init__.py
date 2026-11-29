"""Server-rendered pages, grouped by area.

``auth`` holds sign-in and sign-out, ``cases`` the landing page and case pages
(owned by S06a), and ``admin`` the Admin-only pages (owned by S08).
"""

from __future__ import annotations

from fastapi import APIRouter

from evidence_desk.web.routes import admin, auth, cases, reports, users

router = APIRouter(include_in_schema=False)
router.include_router(auth.router)
router.include_router(users.router)
router.include_router(admin.router)
router.include_router(cases.router)
router.include_router(reports.router)

__all__ = ["router"]
