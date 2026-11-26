"""S07 case dashboard, re-runs, and the owner-only timeline."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.core.errors import AppError
from evidence_desk.db.database import Database
from evidence_desk.engine.rules import CLEAR_ACTION, FLAGGED_ACTION, TRIAGE_DISCLAIMER
from evidence_desk.repositories.analysis import AnalysisRecord, get_latest_analysis
from evidence_desk.repositories.manifests import list_case_manifests
from evidence_desk.services.analysis import rerun_analysis
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader, get_case_for_owner
from evidence_desk.services.manifests import CLI_ACTOR, register_manifest

from .conftest import csrf_token, login

FIXTURES = Path(__file__).parent / "fixtures"
CREDENTIALS = "adverse-01-credential-tools"
BOUNDARY = "adverse-04-threshold-boundary"
_NOTE = "Analyst-only finding about the synthetic profile"


@dataclass(frozen=True)
class Dashboard:
    client: TestClient
    database: Database
    owner: AuthUser
    case: CaseHeader

    @property
    def detail(self) -> str:
        return f"/cases/{self.case.case_number}"

    @property
    def timeline(self) -> str:
        return f"{self.detail}/timeline"

    @property
    def analysis(self) -> str:
        return f"{self.detail}/analysis"

    def latest(self) -> AnalysisRecord | None:
        with self.database.connect() as connection:
            return get_latest_analysis(connection, self.case.id)

    def post_fields(self, **fields: str) -> dict[str, str]:
        return {"csrf_token": csrf_token(self.client), **fields}

    def upload(self, filename: str, payload: bytes, manifest: bytes | None = None) -> None:
        if manifest is None:
            manifest = json.dumps(
                {
                    "schema_version": "1",
                    "artifact_filename": filename,
                    "expected_sha256": hashlib.sha256(payload).hexdigest(),
                }
            ).encode()
        register_manifest(self.database, self.case.case_number, manifest, CLI_ACTOR)
        with self.database.connect() as connection:
            manifests = list_case_manifests(connection, self.case.id)
        manifest_id = next(row["id"] for row in manifests if row["artifact_filename"] == filename)
        response = self.client.post(
            f"{self.detail}/evidence",
            data=self.post_fields(manifest_id=str(manifest_id)),
            files={"artifact": (filename, payload, "application/json")},
            follow_redirects=False,
        )
        assert response.status_code == 303, response.text
        assert response.headers["location"] == f"{self.detail}?evidence=verified"

    def upload_fixture(self, stem: str, group: str = "adverse") -> None:
        filename = f"{stem}.json"
        self.upload(
            filename,
            (FIXTURES / group / filename).read_bytes(),
            (FIXTURES / "manifests" / f"{stem}.manifest.json").read_bytes(),
        )

    def upload_events(self, events: list[dict[str, object]]) -> None:
        payload = json.dumps(
            {"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": events}
        ).encode()
        self.upload("synthetic.json", payload)


def _create_case(client: TestClient, title: str) -> str:
    response = client.post(
        "/cases",
        data={"title": title, "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return response.headers["location"].rsplit("/", 1)[1]


@pytest.fixture
def dashboard(client: TestClient, app: FastAPI, create_user: Callable[..., AuthUser]) -> Dashboard:
    owner = create_user(username="analyst", role="analyst")
    create_user(username="admin", role="admin")
    assert login(client, username=owner.username).status_code == 303
    number = _create_case(client, "Synthetic boundary profile")
    return Dashboard(
        client, app.state.database, owner, get_case_for_owner(app.state.database, owner, number)
    )


def _switch(dashboard: Dashboard, username: str) -> None:
    dashboard.client.cookies.clear()
    assert login(dashboard.client, username=username).status_code == 303


def _set_threshold(dashboard: Dashboard, threshold: int) -> None:
    _switch(dashboard, "admin")
    review = dashboard.client.post(
        "/admin/settings/threshold/review",
        data=dashboard.post_fields(threshold=str(threshold)),
    )
    assert review.status_code == 200
    token = re.search(r'name="token" value="([^"]+)"', review.text)
    assert token
    confirmed = dashboard.client.post(
        "/admin/settings/threshold/confirm",
        data=dashboard.post_fields(token=token.group(1), decision="confirm"),
        follow_redirects=False,
    )
    assert confirmed.status_code == 303


def _timeline_rows(body: str) -> list[str]:
    table = body.split('<table class="timeline-table">', 1)[1].split("</table>", 1)[0]
    tbody = table.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
    return re.findall(r"<tr>\s*(.*?)\s*</tr>", tbody, re.S)


def _event(kind: str, path: str, timestamp: str, **fields: object) -> dict[str, object]:
    return {"type": kind, "url": f"https://demo.example/{path}", "timestamp": timestamp, **fields}


def _audit(database: Database, action: str, target: str) -> list[dict[str, object]]:
    with database.connect() as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM audit_events WHERE action = ? AND target = ? ORDER BY id",
                (action, target),
            )
        ]


def test_panel_shows_adverse_01_rule_details_and_resolved_events(dashboard: Dashboard) -> None:
    dashboard.upload_fixture(CREDENTIALS)
    response = dashboard.client.get(dashboard.detail)
    assert response.status_code == 200
    panel = response.text.split('<section id="analysis"', 1)[1].split('<section id="notes"', 1)[0]
    latest = dashboard.latest()
    assert latest is not None
    assert 'aria-label="Flagged"' in panel
    assert "<dt>Triage score</dt><dd>8</dd>" in panel
    assert "<dt>Threshold</dt><dd>5</dd>" in panel
    assert f'datetime="{latest.evaluated_at}"' in panel
    assert FLAGGED_ACTION in panel
    assert TRIAGE_DISCLAIMER in panel
    assert f'href="{dashboard.timeline}"' in panel
    assert f'action="{dashboard.analysis}"' in panel

    credential, executable = panel.split('class="matched-rule"')[1:]
    assert "R-CRED" in credential
    assert "Credential theft tooling v1 matched mimikatz, lazagne in 3 event(s) (+5)" in credential
    assert 'datetime="2026-11-18T21:04:10.000000Z"' in credential
    assert "https://github.com/gentilkiwi/mimikatz" in credential
    assert "GitHub - gentilkiwi/mimikatz" in credential
    assert "https://github.com/AlessandroZ/LaZagne" in credential
    assert "R-EXEC" in executable
    assert "Executable or script download v1 matched .exe in 1 event(s) (+3)" in executable
    assert 'datetime="2026-11-18T21:08:30.000000Z"' in executable
    assert "Download" in executable
    assert "lazagne.exe" in executable
    assert "https://github.com/gentilkiwi/mimikatz" not in executable
    assert "Results history" in panel
    assert "<td>analyst</td>" in panel


def test_rerun_without_evidence_is_rejected(dashboard: Dashboard) -> None:
    assert "Upload evidence to run the analysis" in dashboard.client.get(dashboard.detail).text
    response = dashboard.client.post(dashboard.analysis, data=dashboard.post_fields())
    assert response.status_code == 422
    assert "Upload and verify evidence before running the analysis." in response.text
    with pytest.raises(AppError, match="Upload and verify evidence") as exc:
        rerun_analysis(dashboard.database, dashboard.owner, dashboard.case, "test")
    assert exc.value.code == "EVIDENCE_REQUIRED"
    assert dashboard.latest() is None
    assert not _audit(dashboard.database, "analysis.run", dashboard.case.case_number)


def test_rerun_uses_confirmed_threshold_and_keeps_old_result(
    dashboard: Dashboard, app: FastAPI
) -> None:
    dashboard.upload_fixture(BOUNDARY)
    old = dashboard.latest()
    assert old is not None
    assert (old.score, old.threshold, old.decision) == (5, 5, "flagged")
    with dashboard.database.connect() as connection:
        old_rows = connection.execute(
            "SELECT * FROM analysis_results WHERE case_id = ?", (dashboard.case.id,)
        ).fetchall()
        old_matches = connection.execute(
            "SELECT * FROM rule_matches WHERE analysis_result_id = ? ORDER BY id", (old.id,)
        ).fetchall()

    _set_threshold(dashboard, 6)
    _switch(dashboard, dashboard.owner.username)
    assert dashboard.latest() == old
    # Removing the original upload proves that re-running reads the stored events.
    upload_dir: Path = app.state.settings.upload_dir
    (stored_file,) = upload_dir.glob("*.json")
    stored_file.unlink()
    response = dashboard.client.post(
        dashboard.analysis, data=dashboard.post_fields(), follow_redirects=False
    )
    assert response.status_code == 303
    latest = dashboard.latest()
    assert latest is not None
    assert latest.id != old.id
    assert (latest.score, latest.threshold, latest.decision) == (5, 6, "clear")
    assert latest.run_by == dashboard.owner.id
    assert latest.evaluated_rules == old.evaluated_rules
    assert [match.matched_event_ids for match in latest.matches] == [
        match.matched_event_ids for match in old.matches
    ]

    with dashboard.database.connect() as connection:
        assert (
            connection.execute("SELECT * FROM analysis_results WHERE id = ?", (old.id,)).fetchall()
            == old_rows
        )
        assert (
            connection.execute(
                "SELECT * FROM rule_matches WHERE analysis_result_id = ? ORDER BY id", (old.id,)
            ).fetchall()
            == old_matches
        )
    runs = _audit(dashboard.database, "analysis.run", dashboard.case.case_number)
    assert len(runs) == 2
    assert runs[-1]["actor_user_id"] == dashboard.owner.id
    metadata = runs[-1]["metadata_json"]
    assert isinstance(metadata, str)
    assert json.loads(metadata) == {
        "analysis_result_id": latest.id,
        "score": 5,
        "threshold": 6,
        "decision": "clear",
        "matched_rules": ["R-ANON", "R-EXFIL"],
    }
    detail = dashboard.client.get(dashboard.detail).text
    assert CLEAR_ACTION in detail
    history = detail.split(
        '<div class="table-wrap" tabindex="0" role="region" aria-label="Analysis results history">',
        1,
    )[1]
    assert history.count("<td>analyst</td>") == 2
    assert history.index(f'datetime="{latest.evaluated_at}"') < history.index(
        f'datetime="{old.evaluated_at}"'
    )
    assert history.index('aria-label="Clear"') < history.index('aria-label="Flagged"')

    for username in ("analyst", "admin"):
        _switch(dashboard, username)
        flagged = dashboard.client.get("/cases", params={"decision": "flagged"})
        clear = dashboard.client.get("/cases", params={"decision": "clear"})
        assert dashboard.detail not in flagged.text
        assert dashboard.detail in clear.text


def test_timeline_marks_only_the_latest_active_rule_matches(dashboard: Dashboard) -> None:
    dashboard.upload_fixture(CREDENTIALS)
    before = dashboard.client.get(dashboard.timeline, params={"matched": "1"})
    assert len(_timeline_rows(before.text)) == 3

    with dashboard.database.transaction() as connection:
        connection.execute("UPDATE rules SET is_enabled = 0 WHERE code = ?", ("R-CRED",))
    response = dashboard.client.post(
        dashboard.analysis, data=dashboard.post_fields(), follow_redirects=False
    )
    assert response.status_code == 303
    latest = dashboard.latest()
    assert latest is not None
    assert [match.rule_code for match in latest.matches] == ["R-EXEC"]
    timeline = dashboard.client.get(dashboard.timeline, params={"matched": "1"})
    rows = _timeline_rows(timeline.text)
    assert len(rows) == 1
    assert "lazagne.exe" in rows[0]
    assert "<td>Matched</td>" in rows[0]


def test_rerun_rolls_back_result_and_matches_if_audit_fails(dashboard: Dashboard) -> None:
    dashboard.upload_fixture(BOUNDARY)
    original = dashboard.latest()
    assert original is not None
    with dashboard.database.transaction() as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_analysis_audit BEFORE INSERT ON audit_events
            WHEN NEW.action = 'analysis.run'
            BEGIN
                SELECT RAISE(ABORT, 'test audit failure');
            END
            """
        )
    with pytest.raises(sqlite3.IntegrityError, match="test audit failure"):
        rerun_analysis(dashboard.database, dashboard.owner, dashboard.case, "test")
    assert dashboard.latest() == original
    assert len(_audit(dashboard.database, "analysis.run", dashboard.case.case_number)) == 1
    with dashboard.database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM rule_matches").fetchone()[0] == len(
            original.matches
        )


@pytest.fixture
def filter_events(dashboard: Dashboard) -> Dashboard:
    dashboard.upload_events(
        [
            _event("visit", "before", "2026-11-20T00:30:00+01:00", title="Before"),
            _event("visit", "mimikatz", "2026-11-20T00:00:00Z", title="Straße title"),
            _event("download", "file", "2026-11-20T23:59:59.999999Z", filename="Run.ps1"),
            _event("bookmark", "keep", "2026-11-21T00:00:00Z", folder="Incident notes"),
            _event("visit", "after", "2026-11-22T00:00:00Z", title="After"),
        ]
    )
    return dashboard


@pytest.mark.parametrize(
    ("params", "paths"),
    [
        ({}, ["before", "mimikatz", "file", "keep", "after"]),
        ({"type": "visit"}, ["before", "mimikatz", "after"]),
        ({"type": "download"}, ["file"]),
        ({"type": "bookmark"}, ["keep"]),
        ({"q": "MiMiKaTz"}, ["mimikatz"]),
        ({"q": "STRASSE"}, ["mimikatz"]),
        ({"q": "RUN.PS1"}, ["file"]),
        ({"q": "INCIDENT"}, ["keep"]),
        ({"from": "2026-11-20"}, ["mimikatz", "file", "keep", "after"]),
        ({"to": "2026-11-20"}, ["before", "mimikatz", "file"]),
        ({"from": "2026-11-20", "to": "2026-11-20"}, ["mimikatz", "file"]),
        ({"matched": "1"}, ["mimikatz", "file"]),
        (
            {
                "type": "visit",
                "q": "title",
                "from": "2026-11-20",
                "to": "2026-11-20",
                "matched": "1",
            },
            ["mimikatz"],
        ),
        ({"type": "bookmark", "matched": "1"}, []),
        ({"q": "x" * 200}, []),
    ],
)
def test_timeline_filters(
    filter_events: Dashboard, params: dict[str, str], paths: list[str]
) -> None:
    response = filter_events.client.get(filter_events.timeline, params=params)
    assert response.status_code == 200
    rows = _timeline_rows(response.text)
    actual = [path for row in rows for path in re.findall(r"https://demo\.example/(\w+)", row)]
    assert actual == paths
    if not paths:
        assert "No events match these filters." in rows[0]
    if not params:
        assert "2026-11-19T23:30:00.000000Z" in rows[0]
        assert "2026-11-20T00:30:00+01:00" in rows[0]
        assert ["<td>Matched</td>" in row for row in rows] == [False, True, True, False, False]


def test_timeline_invalid_filters_are_ignored_with_notices(filter_events: Dashboard) -> None:
    response = filter_events.client.get(
        filter_events.timeline,
        params={
            "type": "invalid",
            "q": "x" * 201,
            "from": "20261120",
            "to": "2026-02-30",
            "matched": "true",
            "page": "9" * 80,
        },
    )
    assert response.status_code == 200
    assert len(_timeline_rows(response.text)) == 5
    for notice in (
        "Invalid event type",
        "Searches longer than 200",
        "Invalid start date",
        "Invalid end date",
        "Invalid matched filter",
        "Invalid page",
    ):
        assert notice in response.text

    reversed_dates = filter_events.client.get(
        filter_events.timeline,
        params={"type": "download", "from": "2026-11-22", "to": "2026-11-19", "page": "0"},
    )
    assert reversed_dates.status_code == 200
    assert "Both dates were ignored" in reversed_dates.text
    assert "Invalid page" in reversed_dates.text
    rows = _timeline_rows(reversed_dates.text)
    assert len(rows) == 1
    assert "Run.ps1" in rows[0]


def test_timeline_search_wildcards_and_xss_render_as_literal_text(dashboard: Dashboard) -> None:
    payload = """<img src=x onerror="alert(1)">"""
    url = f"https://x.test/{payload}"
    day = "2026-11-20T12:00:00Z"
    dashboard.upload_events(
        [
            _event("visit", "percent%_!literal", day),
            _event("visit", "percentAX!literal", day),
            _event("visit", "under_score", day),
            _event("visit", "underXscore", day),
            {"type": "visit", "url": url, "title": payload, "timestamp": day},
        ]
    )
    for query, expected in (("%_!", "percent%_!literal"), ("_", "under_score"), ("!", "!literal")):
        response = dashboard.client.get(dashboard.timeline, params={"q": query})
        assert response.status_code == 200
        rows = _timeline_rows(response.text)
        assert expected in "".join(rows)
        assert len(rows) == {"%_!": 1, "_": 2, "!": 2}[query]

    response = dashboard.client.get(dashboard.timeline)
    assert response.status_code == 200
    assert response.text.count("&lt;img src=x onerror=&#34;alert(1)&#34;&gt;") == 2
    assert "https://x.test/&lt;img" in response.text
    assert "<img src=x" not in response.text


def test_timeline_search_includes_text_after_embedded_nul(dashboard: Dashboard) -> None:
    day = "2026-11-20T12:00:00Z"
    dashboard.upload_events(
        [
            _event("visit", "has-nul", day, title="Prefix\x00suffix"),
            _event("visit", "plain", day, title="Prefix"),
        ]
    )
    for query in ("suffix", "prefix\x00suffix"):
        response = dashboard.client.get(dashboard.timeline, params={"q": query})
        assert response.status_code == 200
        rows = _timeline_rows(response.text)
        assert len(rows) == 1
        assert "has-nul" in rows[0]


def _pagination_link(body: str, rel: str) -> str:
    match = re.search(rf'<a rel="{rel}"[^>]*href="([^"]+)"', body)
    assert match is not None
    return unescape(match.group(1))


def test_timeline_paginates_with_filters_and_d16_tie_breaks(dashboard: Dashboard) -> None:
    day = "2026-11-20T12:00:00Z"
    dashboard.upload_events(
        [
            _event("bookmark", f"mimikatz/{i:03}", day, folder="Review", title=f"Item {i:03}")
            for i in reversed(range(201))
        ]
        + [
            _event("download", "mimikatz/000", day, filename="a.ps1"),
            _event("download", "mimikatz/000", day, filename="b.ps1"),
            _event("visit", "mimikatz/000", day),
        ]
    )
    filters = {
        "type": "bookmark",
        "q": "Review",
        "from": "2026-11-20",
        "to": "2026-11-20",
        "matched": "1",
    }
    first = dashboard.client.get(dashboard.timeline, params=filters)
    assert first.status_code == 200
    rows = _timeline_rows(first.text)
    assert len(rows) == 100
    assert "Item 000" in rows[0]
    assert "Item 099" in rows[-1]
    assert 'rel="prev"' not in first.text
    second_url = _pagination_link(first.text, "next")
    assert parse_qs(urlsplit(second_url).query) == {
        key: [value] for key, value in (filters | {"page": "2"}).items()
    }

    second = dashboard.client.get(second_url)
    assert second.status_code == 200
    rows = _timeline_rows(second.text)
    assert len(rows) == 100
    assert "Item 100" in rows[0]
    assert "Item 199" in rows[-1]
    assert parse_qs(urlsplit(_pagination_link(second.text, "prev")).query)["page"] == ["1"]

    last = dashboard.client.get(_pagination_link(second.text, "next"))
    assert last.status_code == 200
    rows = _timeline_rows(last.text)
    assert len(rows) == 1
    assert "Item 200" in rows[0]
    assert 'rel="next"' not in last.text
    out_of_range = dashboard.client.get(dashboard.timeline, params=filters | {"page": "4"})
    assert out_of_range.status_code == 200
    assert "Page is out of range" in out_of_range.text
    assert _timeline_rows(out_of_range.text) == rows

    all_types = dashboard.client.get(dashboard.timeline, params={"page": "3"})
    rows = _timeline_rows(all_types.text)
    assert len(rows) == 4
    assert "Item 200" in rows[0]
    assert "a.ps1" in rows[1]
    assert "b.ps1" in rows[2]
    assert "<td>Visit</td>" in rows[3]


def test_timeline_shows_skipped_records_and_field_warnings(dashboard: Dashboard) -> None:
    event = _event("visit", "kept", "2026-11-20T12:00:00Z", record_id="first", title=9)
    dashboard.upload_events([event, event | {"record_id": "repeat"}, {"type": "visit"}])
    response = dashboard.client.get(dashboard.timeline)
    assert response.status_code == 200
    body = response.text[response.text.index('id="skipped-heading"') :]
    assert re.search(
        r"<td>1</td>\s*<td>\s*repeat\s*</td>\s*"
        r'<td class="mono">DUPLICATE</td>\s*<td>0</td>',
        body,
    )
    assert "MISSING_TIMESTAMP" in body
    assert "Field warnings" in body
    assert '<td>0</td><td>title</td><td class="mono">INVALID_OPTIONAL_FIELD</td>' in body


def test_owner_only_responses_and_denial_audits(
    dashboard: Dashboard, create_user: Callable[..., AuthUser]
) -> None:
    dashboard.upload_fixture(CREDENTIALS)
    note = dashboard.client.post(
        f"{dashboard.detail}/notes", data=dashboard.post_fields(body=_NOTE), follow_redirects=False
    )
    assert note.status_code == 303
    owner_page = dashboard.client.get(dashboard.detail)
    assert _NOTE in owner_page.text
    assert "https://github.com/gentilkiwi/mimikatz" in owner_page.text
    assert "Credential theft tooling" in owner_page.text
    assert dashboard.timeline in owner_page.text

    no_csrf = dashboard.client.post(dashboard.analysis)
    assert no_csrf.status_code == 403
    csrf_audits = _audit(dashboard.database, "csrf.rejected", dashboard.analysis)
    assert len(csrf_audits) == 1
    assert csrf_audits[0]["actor_username"] == "analyst"

    create_user(username="foreign", role="analyst")
    for username, status, reason, role in (
        ("admin", 403, "FORBIDDEN", "analyst"),
        ("foreign", 404, "NOT_FOUND", "owner"),
    ):
        _switch(dashboard, username)
        detail = dashboard.client.get(dashboard.detail)
        case_list = dashboard.client.get("/cases")
        denied = dashboard.client.get(dashboard.timeline)
        rerun = dashboard.client.post(dashboard.analysis, data=dashboard.post_fields())
        assert denied.status_code == rerun.status_code == status
        assert detail.status_code == (200 if username == "admin" else 404)
        if username == "admin":
            assert "Synthetic boundary profile" in detail.text
            assert f"{CREDENTIALS}.json" in detail.text
            assert '<th scope="col">Decision</th>' not in case_list.text
        for response in (detail, case_list, denied, rerun):
            for private in (
                _NOTE,
                "https://github.com/gentilkiwi/mimikatz",
                "Credential theft tooling",
                "Results history",
                "Triage score",
                "Matched rules",
                dashboard.timeline,
                'aria-label="Flagged"',
                'id="notes-heading"',
            ):
                assert private not in response.text

        for path, method in ((dashboard.timeline, "GET"), (dashboard.analysis, "POST")):
            events = _audit(dashboard.database, "access.denied", dashboard.case.case_number)
            event = next(
                event
                for event in reversed(events)
                if json.loads(str(event["metadata_json"]))["path"] == path
            )
            assert (event["actor_username"], event["result"], event["reason"]) == (
                username,
                "denied",
                reason,
            )
            metadata = event["metadata_json"]
            assert isinstance(metadata, str)
            assert json.loads(metadata) == {"method": method, "path": path, "required_role": role}

    assert len(_audit(dashboard.database, "analysis.run", dashboard.case.case_number)) == 1


def test_case_register_filters_for_both_roles(
    dashboard: Dashboard, create_user: Callable[..., AuthUser]
) -> None:
    dashboard.upload_fixture(BOUNDARY)
    mine = _create_case(dashboard.client, "Planning % review")
    other_owner = create_user(username="other", role="analyst")
    _switch(dashboard, other_owner.username)
    other = _create_case(dashboard.client, "Planning for next week")
    routes = {dashboard.detail, f"/cases/{mine}", f"/cases/{other}"}
    for username, visible in (
        ("analyst", {dashboard.detail, f"/cases/{mine}"}),
        ("admin", routes),
    ):
        _switch(dashboard, username)
        for params, expected in (
            ({}, visible),
            ({"status": "open"}, visible - {dashboard.detail}),
            ({"status": "reviewing"}, {dashboard.detail}),
            ({"decision": "flagged"}, {dashboard.detail}),
            ({"decision": "clear"}, set()),
            ({"q": "PLANning"}, visible - {dashboard.detail}),
            ({"q": "%"}, {f"/cases/{mine}"}),
            ({"status": "reviewing", "decision": "flagged", "q": "BOUNDARY"}, {dashboard.detail}),
            ({"status": "open", "decision": "flagged", "q": "BOUNDARY"}, set()),
        ):
            response = dashboard.client.get("/cases", params=params)
            assert response.status_code == 200
            assert {route for route in routes if f'href="{route}"' in response.text} == expected
            assert ('<th scope="col">Decision</th>' in response.text) == (
                username == "analyst" and bool(expected)
            )
