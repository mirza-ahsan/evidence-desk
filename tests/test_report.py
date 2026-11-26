"""Deterministic HTML report and export tests (S10, FR-7, D-16, D-25, D-30, D-33, TH-13, T6).

Uses the S03 fixture corpus uploaded through the real intake route so the full
persistence, rendering, hashing, audit, escaping and access paths are verified
end to end.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Literal, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk import __version__
from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.core.time import now_iso, parse_iso8601_utc
from evidence_desk.db.database import Database
from evidence_desk.engine.models import EventType, TimelineEvent
from evidence_desk.engine.rules import (
    CLEAR_ACTION,
    FLAGGED_ACTION,
    NO_MATCH_REASON,
    TRIAGE_DISCLAIMER,
    evaluate_rules,
)
from evidence_desk.repositories.analysis import (
    EvaluatedRule,
    NewAnalysisResult,
    NewRuleMatch,
    insert_analysis_result,
)
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.events import list_events_for_case
from evidence_desk.repositories.evidence import insert_evidence
from evidence_desk.repositories.reports import list_reports
from evidence_desk.repositories.rules import list_active_rules
from evidence_desk.repositories.settings import get_score_threshold
from evidence_desk.services import report as report_service
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import get_case_for_owner
from evidence_desk.services.manifests import CLI_ACTOR, register_manifest
from evidence_desk.services.report import HASH_CHECK_STATEMENT, export_report
from evidence_desk.services.rules import rule_from_record
from evidence_desk.services.settings import ThresholdService

from .conftest import TEST_PASSWORD, csrf_token, login

FIXTURES = Path(__file__).resolve().parent / "fixtures"
OUTCOMES: dict[str, dict[str, Any]] = {
    entry["fixture_id"]: entry
    for entry in json.loads((FIXTURES / "expected" / "outcomes.json").read_text("utf-8"))[
        "fixtures"
    ]
}


@dataclass
class Ctx:
    client: TestClient
    app: FastAPI
    database: Database
    settings: Settings
    case_number: str
    analyst: AuthUser
    admin: AuthUser


def _create_case(client: TestClient, title: str = "Synthetic profile") -> str:
    response = client.post(
        "/cases",
        data={"title": title, "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return response.headers["location"].rsplit("/", 1)[-1]


@pytest.fixture
def ctx(
    client: TestClient, app: FastAPI, create_user: Callable[..., AuthUser], settings: Settings
) -> Ctx:
    admin = create_user(username="admin", role="admin")
    analyst = create_user(username="analyst", role="analyst")
    login(client, username="analyst")
    return Ctx(
        client=client,
        app=app,
        database=app.state.database,
        settings=settings,
        case_number=_create_case(client),
        analyst=analyst,
        admin=admin,
    )


def _register(database: Database, case_number: str, manifest_payload: bytes) -> int:
    register_manifest(database, case_number, manifest_payload, CLI_ACTOR)
    filename = json.loads(manifest_payload)["artifact_filename"]
    with database.connect() as connection:
        row = connection.execute(
            """SELECT manifests.id FROM manifests JOIN cases ON cases.id = manifests.case_id
               WHERE cases.case_number = ? AND artifact_filename = ?""",
            (case_number, filename),
        ).fetchone()
    return int(row["id"])


def _register_fixture(ctx: Ctx, fixture_id: str, case_number: str | None = None) -> int:
    manifest = (FIXTURES / OUTCOMES[fixture_id]["manifest"]).read_bytes()
    return _register(ctx.database, case_number or ctx.case_number, manifest)


def _register_digest(database: Database, case_number: str, filename: str, payload: bytes) -> int:
    manifest = {
        "schema_version": "1",
        "artifact_filename": filename,
        "expected_sha256": hashlib.sha256(payload).hexdigest(),
    }
    return _register(database, case_number, json.dumps(manifest).encode("utf-8"))


def _upload(
    client: TestClient,
    case_number: str,
    *,
    filename: str,
    payload: bytes,
    manifest_id: int,
) -> Response:
    return client.post(
        f"/cases/{case_number}/evidence",
        data={"manifest_id": str(manifest_id), "csrf_token": csrf_token(client)},
        files={"artifact": (filename, payload, "application/json")},
        follow_redirects=False,
    )


def _upload_fixture(ctx: Ctx, fixture_id: str, case_number: str | None = None) -> None:
    target = case_number or ctx.case_number
    manifest_id = _register_fixture(ctx, fixture_id, case_number=target)
    path = FIXTURES / OUTCOMES[fixture_id]["path"]
    response = _upload(
        ctx.client,
        target,
        filename=path.name,
        payload=path.read_bytes(),
        manifest_id=manifest_id,
    )
    assert response.status_code == 303


def _add_note(client: TestClient, case_number: str, body: str) -> None:
    response = client.post(
        f"/cases/{case_number}/notes",
        data={"body": body, "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303


def _rows(database: Database, sql: str, *params: object) -> list[sqlite3.Row]:
    with database.connect() as connection:
        return connection.execute(sql, params).fetchall()


def _audits(database: Database, action: str) -> list[sqlite3.Row]:
    return _rows(database, "SELECT * FROM audit_events WHERE action = ? ORDER BY id", action)


def _case_id(database: Database, case_number: str) -> int:
    (row,) = _rows(database, "SELECT id FROM cases WHERE case_number = ?", case_number)
    return int(row["id"])


def _rerun_analysis(database: Database, case_id: int, run_by: int) -> int:
    """Re-run rule evaluation on stored events using the current stored threshold."""
    with database.transaction() as connection:
        stored_events = list_events_for_case(connection, case_id)
        active_rules = [rule_from_record(r) for r in list_active_rules(connection)]
        threshold = get_score_threshold(connection)
        timeline_events = [
            TimelineEvent(
                id=str(event.id),
                event_type=cast(EventType, event.event_type),
                url=event.url,
                title=event.title,
                event_time_utc=parse_iso8601_utc(event.event_time_utc),
                record_index=event.record_index,
                source_record_id=event.source_record_id,
                raw_time=event.raw_time,
                filename=event.filename,
                folder=event.folder,
                fingerprint=event.dedupe_key,
            )
            for event in stored_events
        ]
        result = evaluate_rules(timeline_events, active_rules, threshold=threshold)
        return insert_analysis_result(
            connection,
            NewAnalysisResult(
                case_id=case_id,
                score=result.score,
                threshold=result.threshold,
                decision=cast(Literal["clear", "flagged"], result.decision),
                engine_version=__version__,
                evaluated_rules=[
                    EvaluatedRule(code=code, version=version)
                    for code, version in result.evaluated_rules
                ],
                evaluated_at=now_iso(),
                run_by=run_by,
            ),
            [
                NewRuleMatch(
                    rule_id=match.rule_id,
                    rule_code=match.rule_code,
                    rule_name=match.rule_name,
                    rule_version=match.rule_version,
                    rule_weight=match.rule_weight,
                    matched_keywords=match.matched_keywords,
                    matched_event_ids=[int(event_id) for event_id in match.event_ids],
                )
                for match in result.matches
            ],
        )


class _HtmlInspector(HTMLParser):
    """Collect tags, attributes, and <style> blocks for TH-13 assertions."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str, str | None]] = []
        self.style_blocks: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        self.tags.append(lowered)
        for name, value in attrs:
            self.attrs.append((lowered, name.lower(), value))
        if lowered == "style":
            self._in_style = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.style_blocks.append(data)


class _SectionTableParser(HTMLParser):
    """Extract table cell texts inside one section element ID."""

    def __init__(self, section_id: str) -> None:
        super().__init__(convert_charrefs=True)
        self._section_id = section_id
        self._depth = 0
        self._in_tbody = False
        self._in_cell = False
        self._current_row: list[str] = []
        self._current_cell: list[str] = []
        self.rows: list[list[str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        attr_map = dict(attrs)
        if self._depth > 0:
            self._depth += 1
        elif lowered == "section" and attr_map.get("id") == self._section_id:
            self._depth = 1
            return

        if self._depth > 0:
            if lowered == "tbody":
                self._in_tbody = True
            elif self._in_tbody and lowered == "tr":
                self._current_row = []
            elif self._in_tbody and lowered == "td":
                self._in_cell = True
                self._current_cell = []

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if self._depth == 0:
            return
        if self._in_tbody and lowered == "td" and self._in_cell:
            self._current_row.append("".join(self._current_cell).strip())
            self._in_cell = False
        elif self._in_tbody and lowered == "tr":
            if self._current_row:
                self.rows.append(self._current_row)
        elif lowered == "tbody":
            self._in_tbody = False
        self._depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._current_cell.append(data)


# --- T6 determinism, persistence, and hash changes --------------------------------------


def test_t6_repeated_exports_are_byte_identical_with_equal_sha256(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    _upload_fixture(ctx, "adverse-01-credential-tools")

    timestamps = iter(["2026-11-29T10:00:00.000000Z", "2026-11-29T18:45:12.654321Z"])
    monkeypatch.setattr(report_service, "now_iso", lambda: next(timestamps))

    first = ctx.client.get(
        f"/cases/{ctx.case_number}/report",
        headers={"X-Request-ID": "req-t6-first"},
    )
    second = ctx.client.get(
        f"/cases/{ctx.case_number}/report",
        headers={"X-Request-ID": "req-t6-second"},
    )

    for response in (first, second):
        assert response.status_code == 200
        assert response.headers["content-type"] == "text/html; charset=utf-8"
        assert (
            response.headers["content-disposition"]
            == f'attachment; filename="{ctx.case_number}-report.html"'
        )
        assert b"\r" not in response.content

    assert first.content == second.content
    expected_hash = hashlib.sha256(first.content).hexdigest()
    assert hashlib.sha256(second.content).hexdigest() == expected_hash

    case_id = _case_id(ctx.database, ctx.case_number)
    with ctx.database.connect() as connection:
        stored = list_reports(connection, case_id)
    assert len(stored) == 2
    assert stored[0].id != stored[1].id
    assert [row.content_hash for row in stored] == [expected_hash, expected_hash]
    assert [row.generated_by for row in stored] == [ctx.analyst.id, ctx.analyst.id]
    assert [row.generated_at for row in stored] == [
        "2026-11-29T10:00:00.000000Z",
        "2026-11-29T18:45:12.654321Z",
    ]
    assert stored[0].content == stored[1].content == first.text

    audits = _audits(ctx.database, "report.export")
    assert len(audits) == 2
    for row, stored_report, req_id in zip(
        audits, stored, ("req-t6-first", "req-t6-second"), strict=True
    ):
        assert row["result"] == "success"
        assert row["target"] == ctx.case_number
        assert row["actor_user_id"] == ctx.analyst.id
        assert row["actor_username"] == ctx.analyst.username
        assert row["role"] == "analyst"
        assert row["correlation_id"] == req_id
        assert json.loads(row["metadata_json"]) == {
            "report_id": stored_report.id,
            "content_hash": expected_hash,
        }


def test_adding_a_note_changes_the_hash_and_notes_appear_oldest_first(ctx: Ctx) -> None:
    _upload_fixture(ctx, "normal-01-student")

    before = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert before.status_code == 200
    assert NO_MATCH_REASON in before.text
    assert CLEAR_ACTION in before.text
    assert TRIAGE_DISCLAIMER in before.text
    assert "No case notes recorded." in before.text
    hash_before = hashlib.sha256(before.content).hexdigest()

    _add_note(ctx.client, ctx.case_number, "First analyst observation")
    after_one = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert after_one.status_code == 200
    hash_after_one = hashlib.sha256(after_one.content).hexdigest()
    assert hash_after_one != hash_before
    assert "First analyst observation" in after_one.text

    _add_note(ctx.client, ctx.case_number, "Second analyst observation\nSecond line")
    after_two = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert after_two.status_code == 200
    hash_after_two = hashlib.sha256(after_two.content).hexdigest()
    assert hash_after_two != hash_after_one
    first_pos = after_two.text.index("First analyst observation")
    second_pos = after_two.text.index("Second analyst observation\nSecond line")
    assert first_pos < second_pos


def test_admin_threshold_change_and_rerun_changes_the_report_hash(ctx: Ctx) -> None:
    _upload_fixture(ctx, "adverse-04-threshold-boundary")

    first = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert first.status_code == 200
    hash_flagged = hashlib.sha256(first.content).hexdigest()
    assert "flagged" in first.text
    assert FLAGGED_ACTION in first.text

    # Admin raises the threshold from 5 to 6 through the two-step threshold service.
    secret = ctx.settings.secret_key.get_secret_value()
    thresholds = ThresholdService(ctx.database, secret)
    review = thresholds.review(ctx.admin, "6")
    assert review.token is not None
    thresholds.confirm(ctx.admin, review.token, correlation_id="req-threshold-change")

    # Re-run analysis on the stored events with the updated threshold.
    case_id = _case_id(ctx.database, ctx.case_number)
    _rerun_analysis(ctx.database, case_id, ctx.analyst.id)

    second = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert second.status_code == 200
    hash_clear = hashlib.sha256(second.content).hexdigest()
    assert hash_clear != hash_flagged
    assert CLEAR_ACTION in second.text
    assert FLAGGED_ACTION not in second.text

    # Exporting again after the re-run is deterministic again.
    third = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert third.status_code == 200
    assert hashlib.sha256(third.content).hexdigest() == hash_clear


# --- content, §6 section order, and determinism hygiene ---------------------------------


def test_adverse_01_content_section_order_and_no_runtime_leaks(
    ctx: Ctx, create_user: Callable[..., AuthUser], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Use a distinct exporting username and stored examiner name so we can prove
    # the stored examiner appears while the exporter's username never leaks.
    exporter = create_user(username="exporter-sentinel-user", role="analyst")
    ctx.client.post("/logout", data={"csrf_token": csrf_token(ctx.client)})
    assert login(ctx.client, username=exporter.username).status_code == 303
    case_number = _create_case(ctx.client, title="Adverse credential investigation")

    with ctx.database.transaction() as connection:
        connection.execute(
            "UPDATE cases SET examiner = ? WHERE case_number = ?",
            ("Lead Forensic Examiner", case_number),
        )

    _upload_fixture(ctx, "adverse-01-credential-tools", case_number=case_number)

    frozen_export_time = "2099-12-31T23:59:59.000000Z"
    sentinel_request_id = "req-leak-check-847291"
    monkeypatch.setattr(report_service, "now_iso", lambda: frozen_export_time)

    response = ctx.client.get(
        f"/cases/{case_number}/report",
        headers={"X-Request-ID": sentinel_request_id},
    )
    assert response.status_code == 200
    html = response.text

    # §6 items 1-8 must appear in exact order.
    section_ids = [
        "section-1-header",
        "section-2-evidence",
        "section-3-summary",
        "section-4-decision",
        "section-5-matched-rules",
        "section-6-timeline",
        "section-7-notes",
        "section-8-skipped",
    ]
    positions = [html.index(f'id="{section_id}"') for section_id in section_ids]
    assert positions == sorted(positions)

    # Section 1: header, examiner, and report-format: 1.
    assert "report-format: 1" in html
    assert case_number in html
    assert "Adverse credential investigation" in html
    assert "Lead Forensic Examiner" in html

    # Section 2: evidence details and hash-check statement.
    case_id = _case_id(ctx.database, case_number)
    (evidence_row,) = _rows(
        ctx.database,
        "SELECT * FROM evidence WHERE case_id = ? AND verification_status = 'verified'",
        case_id,
    )
    assert evidence_row["stored_filename"] in html
    assert evidence_row["actual_sha256"] in html
    assert evidence_row["expected_sha256"] in html
    assert f"{int(evidence_row['size_bytes']):,} bytes" in html
    assert HASH_CHECK_STATEMENT in html

    # Section 3: counts per type.
    expect = OUTCOMES["adverse-01-credential-tools"]["expect"]
    assert f"<dt>Visit events</dt>\n        <dd>{expect['event_counts']['visit']}</dd>" in html
    assert (
        f"<dt>Download events</dt>\n        <dd>{expect['event_counts']['download']}</dd>" in html
    )
    assert (
        f"<dt>Bookmark events</dt>\n        <dd>{expect['event_counts']['bookmark']}</dd>" in html
    )

    # Section 4: decision, score, threshold, action, disclaimer, and evaluated_at.
    (analysis_row,) = _rows(
        ctx.database, "SELECT * FROM analysis_results WHERE case_id = ?", case_id
    )
    assert FLAGGED_ACTION in html
    assert TRIAGE_DISCLAIMER in html
    assert analysis_row["evaluated_at"] in html

    # Section 5: matched rules and matched events for adverse-01.
    assert "R-CRED" in html
    assert "Credential theft tooling" in html
    assert "R-EXEC" in html
    assert "Executable or script download" in html
    assert html.index("R-CRED") < html.index("R-EXEC")
    assert "mimikatz" in html
    assert "lazagne.exe" in html

    # Section 6: timeline rows match D-16 order (UTC time, type, URL, record index).
    with ctx.database.connect() as connection:
        db_events = list_events_for_case(connection, case_id)
    table_parser = _SectionTableParser("section-6-timeline")
    table_parser.feed(html)
    assert len(table_parser.rows) == len(db_events)
    assert [(row[0], row[2], row[3]) for row in table_parser.rows] == [
        (event.event_time_utc, event.event_type, event.url) for event in db_events
    ]

    # Determinism / TH-13 non-leakage checks.
    assert "2099-12-31" not in html
    assert frozen_export_time not in html
    assert sentinel_request_id not in html
    assert exporter.username not in html
    assert str(ctx.settings.upload_dir) not in html
    assert str(ctx.settings.database_path) not in html

    # Confirm the export timestamp WAS persisted on the reports table.
    with ctx.database.connect() as connection:
        (stored_report,) = list_reports(connection, case_id)
    assert stored_report.generated_at == frozen_export_time


def test_bookmarks_duplicates_quarantine_and_warnings_render_in_report(ctx: Ctx) -> None:
    # Bookmarks-only adverse fixture: bookmarks are first-class in matches and timeline.
    bm_case = _create_case(ctx.client, "Bookmarks adverse case")
    _upload_fixture(ctx, "adverse-03-bookmarks", case_number=bm_case)
    bm_html = ctx.client.get(f"/cases/{bm_case}/report").text
    for code in ("R-ANON", "R-EXFIL", "R-EXPL"):
        assert code in bm_html
    assert "Folder:" in bm_html

    # Edge missing fields + warnings + duplicates.
    for fixture_id in ("edge-missing-fields", "edge-duplicates", "normal-04-messy-types"):
        case_number = _create_case(ctx.client, fixture_id)
        _upload_fixture(ctx, fixture_id, case_number=case_number)
        html = ctx.client.get(f"/cases/{case_number}/report").text
        expect = OUTCOMES[fixture_id]["expect"]
        for reason_code in expect["quarantined"]:
            assert reason_code in html
        for warning_code in expect["warnings"]:
            assert warning_code in html
        if expect["duplicates"]:
            assert "DUPLICATE" in html
            assert "duplicate of index" in html


# --- TH-13 unsafe report rendering / XSS / external resources ---------------------------


def test_th13_hostile_payloads_are_escaped_and_no_scripts_or_external_refs(ctx: Ctx) -> None:
    case_number = _create_case(ctx.client, title='Case <script>alert("case-xss")</script>')
    artifact = {
        "format": "evidencedesk.browser-artifact",
        "schema_version": "1",
        "profile_label": "Synthetic TH-13 test",
        "events": [
            {
                "record_id": "v-xss",
                "type": "visit",
                "timestamp": "2026-11-02T09:00:00Z",
                "url": 'javascript:alert("url-xss")',
                "title": (
                    '<script>alert("title-xss")</script>'
                    '<img src="https://evil.example/pixel.png" onerror="alert(1)">'
                ),
            },
            {
                "record_id": "d-xss",
                "type": "download",
                "timestamp": "2026-11-02T09:01:00Z",
                "url": "https://evil.example/drop?<script>alert(2)</script>",
                "filename": 'payload"onerror="alert(3).exe',
            },
            {
                "record_id": "b-xss",
                "type": "bookmark",
                "timestamp": "2026-11-02T09:02:00Z",
                "url": "https://pastebin.com/raw/x?q=<img src=x onerror=alert(4)>",
                "title": "<svg onload=alert(5)>Bookmark",
                "folder": "Bar/<script>alert('folder-xss')</script>",
            },
            {
                "record_id": "<script>alert('skip-xss')</script>",
                "type": "visit",
                "timestamp": "not-a-timestamp",
                "url": "https://example.org/quarantined",
            },
        ],
    }
    payload = json.dumps(artifact, sort_keys=True, indent=2).encode("utf-8")
    manifest_id = _register_digest(ctx.database, case_number, "th13-hostile.json", payload)
    upload = _upload(
        ctx.client,
        case_number,
        filename="th13-hostile.json",
        payload=payload,
        manifest_id=manifest_id,
    )
    assert upload.status_code == 303

    _add_note(
        ctx.client,
        case_number,
        '<script>alert("note-xss")</script><img src=x onerror=alert(6)> javascript:void(0)',
    )

    response = ctx.client.get(f"/cases/{case_number}/report")
    assert response.status_code == 200
    html = response.text

    # No raw script/img/svg tags anywhere in the HTML.
    lowered = html.lower()
    assert "<script" not in lowered
    assert "<img" not in lowered
    assert "<svg" not in lowered

    # Parse every tag and attribute to prove zero scripts, zero event handlers,
    # zero javascript: attributes, and zero external http(s) resource references.
    inspector = _HtmlInspector()
    inspector.feed(html)
    forbidden_tags = {"script", "iframe", "object", "embed", "link", "img", "a", "form", "svg"}
    assert forbidden_tags.isdisjoint(inspector.tags)

    for tag, attr_name, attr_value in inspector.attrs:
        assert not attr_name.startswith("on"), f"inline handler {attr_name} on <{tag}>"
        if attr_value is not None:
            lower_val = attr_value.lower()
            assert "javascript:" not in lower_val, f"javascript: in {tag}.{attr_name}"
            assert "http://" not in lower_val, f"external http:// in {tag}.{attr_name}"
            assert "https://" not in lower_val, f"external https:// in {tag}.{attr_name}"

    css = "\n".join(inspector.style_blocks).lower()
    assert "http://" not in css
    assert "https://" not in css
    assert "@import" not in css
    assert "url(" not in css

    # Confirm the hostile payloads were preserved in escaped form, not dropped.
    assert "&lt;script&gt;alert(&#34;case-xss&#34;)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(&#34;title-xss&#34;)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(&#39;folder-xss&#39;)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(&#39;skip-xss&#39;)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(&#34;note-xss&#34;)&lt;/script&gt;" in html
    assert "onerror=&#34;alert(1)&#34;" in html
    assert "javascript:alert(&#34;url-xss&#34;)" in html


# --- access control, 422 readiness, UI link, and transaction safety ---------------------


def test_access_control_admin_403_foreign_and_missing_404_unauthenticated_401(
    ctx: Ctx, create_user: Callable[..., AuthUser]
) -> None:
    _upload_fixture(ctx, "normal-01-student")
    case_id = _case_id(ctx.database, ctx.case_number)

    # Unauthenticated -> 401.
    ctx.client.post("/logout", data={"csrf_token": csrf_token(ctx.client)})
    anon = ctx.client.get(f"/cases/{ctx.case_number}/report", follow_redirects=False)
    assert anon.status_code == 401

    # Admin -> audited 403.
    assert login(ctx.client, username="admin").status_code == 303
    admin_resp = ctx.client.get(f"/cases/{ctx.case_number}/report", follow_redirects=False)
    assert admin_resp.status_code == 403
    (admin_denial,) = _audits(ctx.database, "access.denied")
    assert (admin_denial["actor_username"], admin_denial["reason"], admin_denial["target"]) == (
        "admin",
        "FORBIDDEN",
        ctx.case_number,
    )
    assert json.loads(admin_denial["metadata_json"]) == {
        "method": "GET",
        "path": f"/cases/{ctx.case_number}/report",
        "required_role": "analyst",
    }

    # Foreign Analyst -> audited 404 identical to missing case.
    other = create_user(username="other-analyst", role="analyst")
    ctx.client.post("/logout", data={"csrf_token": csrf_token(ctx.client)})
    assert login(ctx.client, username=other.username, password=TEST_PASSWORD).status_code == 303
    foreign = ctx.client.get(f"/cases/{ctx.case_number}/report", follow_redirects=False)
    missing = ctx.client.get("/cases/ED-does-not-exist/report", follow_redirects=False)
    assert foreign.status_code == missing.status_code == 404
    assert foreign.text == missing.text

    denials = _audits(ctx.database, "access.denied")
    assert len(denials) == 3
    for denial, target in zip(denials[1:], (ctx.case_number, "ED-does-not-exist"), strict=True):
        assert (denial["actor_username"], denial["reason"], denial["target"]) == (
            other.username,
            "NOT_FOUND",
            target,
        )
        assert json.loads(denial["metadata_json"])["required_role"] == "owner"

    # Nothing was exported or audited as report.export.
    with ctx.database.connect() as connection:
        assert list_reports(connection, case_id) == []
    assert _audits(ctx.database, "report.export") == []

    # Service-layer defence in depth refuses a non-owner directly.
    case = get_case_for_owner(ctx.database, ctx.analyst, ctx.case_number)
    with pytest.raises(NotFoundError):
        export_report(ctx.database, other, case, correlation_id="direct-check")


def test_export_without_verified_evidence_or_analysis_returns_422(ctx: Ctx) -> None:
    # Fresh case with no evidence at all.
    response = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert response.status_code == 422
    assert "Upload verified evidence and run analysis before exporting a report." in response.text

    case = get_case_for_owner(ctx.database, ctx.analyst, ctx.case_number)
    with pytest.raises(AppError) as raised:
        export_report(ctx.database, ctx.analyst, case, correlation_id="req-empty")
    assert raised.value.code == "EVIDENCE_REQUIRED"
    assert raised.value.status_code == 422

    # Case with only a rejected upload is still 422.
    manifest_id = _register_fixture(ctx, "adverse-01-credential-tools")
    tampered = (FIXTURES / "security" / "security-tampered.json").read_bytes()
    rejected = _upload(
        ctx.client,
        ctx.case_number,
        filename="tampered.json",
        payload=tampered,
        manifest_id=manifest_id,
    )
    assert rejected.status_code == 422
    still_not_ready = ctx.client.get(f"/cases/{ctx.case_number}/report")
    assert still_not_ready.status_code == 422

    # Case with verified evidence but no analysis result is also 422.
    no_analysis_case_num = _create_case(ctx.client, "Verified without analysis")
    no_analysis_case = get_case_for_owner(ctx.database, ctx.analyst, no_analysis_case_num)
    with ctx.database.transaction() as connection:
        insert_evidence(
            connection,
            case_id=no_analysis_case.id,
            manifest_id=None,
            original_filename="only.json",
            stored_filename="only-verified.json",
            content_type="application/json",
            size_bytes=10,
            actual_sha256="a" * 64,
            expected_sha256="a" * 64,
            verification_status="verified",
            rejection_reason=None,
            uploaded_by=ctx.analyst.id,
            created_at=now_iso(),
        )
    with pytest.raises(AppError) as missing_analysis:
        export_report(ctx.database, ctx.analyst, no_analysis_case, correlation_id="req-no-analysis")
    assert missing_analysis.value.code == "EVIDENCE_REQUIRED"
    assert missing_analysis.value.status_code == 422

    assert _audits(ctx.database, "report.export") == []


def test_case_page_shows_report_link_to_owner_only(ctx: Ctx) -> None:
    # Before evidence is verified, the owner sees the guidance note (including PDF print hint).
    before_page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert 'id="report-heading"' in before_page
    assert "PDF" in before_page
    assert f'/cases/{ctx.case_number}/report"' not in before_page

    # After evidence is verified, the owner sees the Export report (HTML) link.
    _upload_fixture(ctx, "normal-01-student")
    owner_page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert "Export report (HTML)" in owner_page
    assert f'href="/cases/{ctx.case_number}/report"' in owner_page
    assert "PDF" in owner_page

    # Admin never sees the Report section or export link (D-25).
    ctx.client.post("/logout", data={"csrf_token": csrf_token(ctx.client)})
    assert login(ctx.client, username="admin").status_code == 303
    admin_page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert 'id="report-heading"' not in admin_page
    assert "Export report (HTML)" not in admin_page
    assert f"/cases/{ctx.case_number}/report" not in admin_page


def test_report_insert_and_audit_share_one_transaction(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    _upload_fixture(ctx, "normal-01-student")
    case = get_case_for_owner(ctx.database, ctx.analyst, ctx.case_number)

    def explode(*_args: object, **_kwargs: object) -> int:
        raise RuntimeError("injected audit failure")

    monkeypatch.setattr(AuditRepository, "append", explode)
    with pytest.raises(RuntimeError, match="injected audit failure"):
        export_report(ctx.database, ctx.analyst, case, correlation_id="req-rollback")

    with ctx.database.connect() as connection:
        assert list_reports(connection, case.id) == []
    assert _audits(ctx.database, "report.export") == []
