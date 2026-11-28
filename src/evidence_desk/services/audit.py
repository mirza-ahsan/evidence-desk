"""Audit log view: filter normalisation and pagination for GET /admin/audit."""

from __future__ import annotations

from dataclasses import dataclass

from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import (
    AUDIT_METADATA_ALLOWLIST,
    AuditEvent,
    AuditFilters,
    AuditRepository,
)

AUDIT_PAGE_SIZE = 50
AUDIT_ACTIONS: tuple[str, ...] = tuple(sorted(AUDIT_METADATA_ALLOWLIST))
AUDIT_RESULTS: tuple[str, ...] = ("success", "failure", "denied")
MAX_ACTOR_FILTER_LENGTH = 64
# Bounds the OFFSET so a huge page number cannot overflow SQLite integers.
MAX_PAGE = 1_000_000


@dataclass(frozen=True, slots=True)
class AuditPage:
    events: list[AuditEvent]
    filters: AuditFilters
    page: int
    page_count: int
    total: int


def normalize_filters(action: str | None, result: str | None, actor: str | None) -> AuditFilters:
    """Keep only recognised filter values; anything else is ignored, never an error."""
    actor_value = (actor or "").strip()
    return AuditFilters(
        action=action if action in AUDIT_ACTIONS else None,
        result=result if result in AUDIT_RESULTS else None,
        actor=(
            actor_value
            if actor_value
            and len(actor_value) <= MAX_ACTOR_FILTER_LENGTH
            and actor_value.isprintable()
            else None
        ),
    )


def normalize_page(raw: str | None) -> int:
    value = (raw or "").strip()
    if not value.isascii() or not value.isdigit():
        return 1
    return max(1, min(int(value), MAX_PAGE))


def load_audit_page(database: Database, filters: AuditFilters, page: int) -> AuditPage:
    """Return the requested page; a page past the end shows the last page."""
    repository = AuditRepository()
    with database.connect() as connection:
        total = repository.count_filtered(connection, filters)
        page_count = max(1, -(-total // AUDIT_PAGE_SIZE))
        page = min(max(1, page), page_count)
        events = repository.list_filtered(
            connection,
            filters,
            limit=AUDIT_PAGE_SIZE,
            offset=(page - 1) * AUDIT_PAGE_SIZE,
        )
    return AuditPage(events=events, filters=filters, page=page, page_count=page_count, total=total)
