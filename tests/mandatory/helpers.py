"""Fixture uploads and page readers shared by the mandatory cases (T1-T6, T-final).

HTTP setup comes from ``tests.security.helpers`` and fixture expectations from the
S05 corpus runner, so the mandatory cases check the same ``outcomes.json`` values
through the real app instead of keeping their own copy.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.db.database import Database
from tests.engine.test_fixture_corpus import ENTRIES
from tests.security.helpers import FIXTURES, register, upload

OUTCOMES: dict[str, dict[str, Any]] = {entry["fixture_id"]: entry for entry in ENTRIES}


def fixture_path(fixture_id: str) -> Path:
    return FIXTURES / str(OUTCOMES[fixture_id]["path"])


def fixture_events(fixture_id: str) -> list[Any]:
    events: list[Any] = json.loads(fixture_path(fixture_id).read_text("utf-8"))["events"]
    return events


def manifest_digest(fixture_id: str) -> str:
    """The expected SHA-256 in the trusted manifest that ``outcomes.json`` names."""
    manifest = json.loads((FIXTURES / OUTCOMES[fixture_id]["manifest"]).read_text("utf-8"))
    return str(manifest["expected_sha256"])


def register_fixture_manifest(database: Database, case_number: str, fixture_id: str) -> int:
    """Register the trusted manifest that ``outcomes.json`` names for a fixture."""
    manifest = (FIXTURES / OUTCOMES[fixture_id]["manifest"]).read_bytes()
    return register(database, case_number, manifest)


def upload_fixture(
    client: TestClient, database: Database, case_number: str, fixture_id: str
) -> Response:
    """Register the fixture's manifest as custodian, then upload it as the signed-in user."""
    manifest_id = register_fixture_manifest(database, case_number, fixture_id)
    path = fixture_path(fixture_id)
    return upload(client, case_number, manifest_id, path.name, path.read_bytes())


def rows(database: Database, sql: str, *params: object) -> list[sqlite3.Row]:
    with database.connect() as connection:
        return connection.execute(sql, params).fetchall()


def count(database: Database, table: str) -> int:
    # Table names come from the tests themselves, never from request data.
    return int(rows(database, f"SELECT COUNT(*) FROM {table}")[0][0])  # noqa: S608


def stored_files(upload_dir: Path) -> list[Path]:
    return sorted(path for path in upload_dir.rglob("*") if path.is_file())


@dataclass
class TimelinePage:
    """The three tables of ``/cases/{n}/timeline``, read as the browser shows them.

    ``events`` rows are ``(utc, original time, type, url, detail, match)`` where ``utc``
    is the ``<time datetime>`` value. Long values are read from their expanded text,
    not the truncated summary.
    """

    events: list[tuple[str, ...]] = field(default_factory=list)
    skipped: list[tuple[str, ...]] = field(default_factory=list)
    warnings: list[tuple[str, ...]] = field(default_factory=list)


class _TimelineParser(HTMLParser):
    _REGIONS = {
        "Timeline events": "events",
        "Skipped records": "skipped",
        "Field warnings": "warnings",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = TimelinePage()
        self._region: str | None = None
        self._depth = 0
        self._row: list[str] | None = None
        self._cell: list[str] | None = None
        self._in_summary = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if self._region is None:
            label = attributes.get("aria-label")
            if tag == "div" and label in self._REGIONS:
                self._region, self._depth = self._REGIONS[label], 1
            return
        if tag == "div":
            self._depth += 1
        elif tag == "tr":
            self._row = []
        elif tag == "td" and self._row is not None:
            self._cell = []
        elif tag == "summary":
            self._in_summary = True
        elif tag == "time" and self._cell is not None and self._region == "events":
            # The machine-readable UTC value, exactly as stored.
            self._cell.append(attributes.get("datetime") or "")
            self._in_summary = True  # skip the human-formatted text that follows

    def handle_endtag(self, tag: str) -> None:
        if self._region is None:
            return
        if tag in ("summary", "time"):
            self._in_summary = False
        elif tag == "td" and self._row is not None and self._cell is not None:
            self._row.append(" ".join("".join(self._cell).split()))
            self._cell = None
        elif tag == "tr" and self._row:
            getattr(self.page, self._region).append(tuple(self._row))
            self._row = None
        elif tag == "div":
            self._depth -= 1
            if self._depth == 0:
                self._region = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None and not self._in_summary:
            self._cell.append(data)


def read_timeline(client: TestClient, case_number: str) -> TimelinePage:
    response = client.get(f"/cases/{case_number}/timeline")
    assert response.status_code == 200
    parser = _TimelineParser()
    parser.feed(response.text)
    page = parser.page
    # An empty table renders one placeholder row with a single cell.
    page.events = [row for row in page.events if len(row) == 6]
    return page
