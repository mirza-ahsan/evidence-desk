"""Validated queries and stored evidence for the owner's timeline."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlencode

from evidence_desk.db.database import Database
from evidence_desk.repositories.analysis import get_latest_analysis
from evidence_desk.repositories.events import EventFilters, EventPage, list_timeline_page
from evidence_desk.repositories.skipped import (
    FieldWarning,
    SkippedRecord,
    list_field_warnings,
    list_skipped_records,
)
from evidence_desk.services.analysis import matched_event_ids
from evidence_desk.services.cases import CaseHeader

TIMELINE_TYPES = ("visit", "download", "bookmark")
TIMELINE_QUERY_LIMIT = 200
_PAGE_SIZE = 100


@dataclass(frozen=True, slots=True)
class TimelineView:
    filters: EventFilters
    page: EventPage
    matched_ids: frozenset[int]
    skipped: list[SkippedRecord]
    warnings: list[FieldWarning]
    notices: list[str]
    previous_query: str | None
    next_query: str | None


def load_timeline(database: Database, case: CaseHeader, query: Mapping[str, str]) -> TimelineView:
    notices: list[str] = []
    filters = _parse_filters(query, notices)
    requested_page = _page_number(query.get("page", ""), notices)
    with database.connect() as connection:
        connection.execute("BEGIN")
        matched = matched_event_ids(get_latest_analysis(connection, case.id))
        page = list_timeline_page(
            connection, case.id, filters, matched, page=requested_page, page_size=_PAGE_SIZE
        )
        skipped = list_skipped_records(connection, case.id)
        warnings = list_field_warnings(connection, case.id)

    if requested_page != page.number:
        notices.append("Page is out of range. Showing the last page.")
    return TimelineView(
        filters=filters,
        page=page,
        matched_ids=frozenset(matched),
        skipped=skipped,
        warnings=warnings,
        notices=notices,
        previous_query=_page_query(filters, page.number - 1) if page.number > 1 else None,
        next_query=_page_query(filters, page.number + 1) if page.number < page.page_count else None,
    )


def _parse_filters(query: Mapping[str, str], notices: list[str]) -> EventFilters:
    event_type = query.get("type", "")
    if event_type and event_type not in TIMELINE_TYPES:
        notices.append("Invalid event type was ignored.")
        event_type = ""

    q = query.get("q", "")
    if len(q) > TIMELINE_QUERY_LIMIT:
        notices.append(f"Searches longer than {TIMELINE_QUERY_LIMIT} characters are ignored.")
        q = ""

    date_from = _utc_date(query, "from", notices)
    date_to = _utc_date(query, "to", notices)
    if date_from and date_to and date_from > date_to:
        notices.append("The start date is after the end date. Both dates were ignored.")
        date_from = date_to = None

    matched = query.get("matched", "")
    if matched not in ("", "1"):
        notices.append("Invalid matched filter was ignored.")
    return EventFilters(event_type or None, q, date_from, date_to, matched == "1")


def _utc_date(query: Mapping[str, str], name: str, notices: list[str]) -> str | None:
    value = query.get(name, "")
    if not value:
        return None
    try:
        if date.fromisoformat(value).isoformat() == value:
            return value
    except ValueError:
        pass
    label = "start" if name == "from" else "end"
    notices.append(f"Invalid {label} date was ignored. Use YYYY-MM-DD (UTC).")
    return None


def _page_number(value: str, notices: list[str]) -> int:
    # Ratified in application.md §6.
    # the timeline contract specifies the page size but no
    # page selector. Use a one-based page parameter, like the audit view.
    if not value:
        return 1
    digits = value.lstrip("0")
    if digits and value.isascii() and value.isdecimal() and len(digits) <= 18:
        return int(digits)
    notices.append("Invalid page was ignored. Showing page 1.")
    return 1


def _page_query(filters: EventFilters, page: int) -> str:
    params = {
        "type": filters.event_type,
        "q": filters.q,
        "from": filters.date_from,
        "to": filters.date_to,
        "matched": "1" if filters.matched_only else None,
    }
    return "?" + urlencode({"page": str(page), **{key: val for key, val in params.items() if val}})
