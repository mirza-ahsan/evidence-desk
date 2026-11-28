"""S16 accessibility checks (WCAG 2.1 AA basics) on every rendered page.

Each page is rendered once through ``TestClient`` with seeded synthetic data and read
with the stdlib ``html.parser``. The checks cover what markup can prove:
labels, headings, landmarks and the skip link, table headers and names, text on status
indicators, CSP-safe markup (no inline handlers or scripts) and fields tied to their
errors. Contrast, focus visibility and the 360 px layout depend on CSS rendering and
are checked by hand in a browser (S16 final report).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from evidence_desk.core.config import Settings
from evidence_desk.main import create_app
from tests.conftest import TEST_PASSWORD, login
from tests.mandatory.helpers import fixture_path, register_fixture_manifest
from tests.security.helpers import (
    create_case,
    csrf_headers,
    generated_manifest,
    register,
    upload,
)

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source"}
LABELLED_CONTROLS = {"input", "select", "textarea"}
UNLABELLED_INPUT_TYPES = {"hidden", "submit", "button", "reset", "image"}
STATUS_CLASSES = {"case-status", "audit-result", "analysis-decision"}
FOCUSABLE = {"a", "button", "input", "select", "textarea", "summary"}
FLAGGED_FIXTURE = "adverse-01-credential-tools"


@dataclass
class Element:
    tag: str
    attrs: dict[str, str]
    ancestors: list[Element]
    text: list[str] = field(default_factory=list)

    @property
    def classes(self) -> set[str]:
        return set(self.attrs.get("class", "").split())

    @property
    def content(self) -> str:
        return " ".join("".join(self.text).split())


class PageParser(HTMLParser):
    """Collects every element with its attributes, ancestors and text content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[Element] = []
        self._open: list[Element] = []
        self.script_bodies: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        element = Element(tag, {k: v or "" for k, v in attrs}, list(self._open))
        self.elements.append(element)
        if tag not in VOID:
            self._open.append(element)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append(Element(tag, {k: v or "" for k, v in attrs}, list(self._open)))

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self._open) - 1, -1, -1):
            if self._open[index].tag == tag:
                closed = self._open[index]
                del self._open[index:]
                if tag == "script":
                    self.script_bodies.append(closed.content)
                return

    def handle_data(self, data: str) -> None:
        for element in self._open:
            # Text inside aria-hidden decoration is not part of an accessible name.
            if not any(a.attrs.get("aria-hidden") == "true" for a in [element, *self._open]):
                element.text.append(data)


@dataclass
class Page:
    name: str
    status: int
    html: str
    elements: list[Element]
    script_bodies: list[str]

    def by_tag(self, *tags: str) -> list[Element]:
        return [e for e in self.elements if e.tag in tags]

    def by_id(self, element_id: str) -> Element | None:
        return next((e for e in self.elements if e.attrs.get("id") == element_id), None)


def parse(name: str, status: int, html: str) -> Page:
    parser = PageParser()
    parser.feed(html)
    parser.close()
    return Page(name, status, html, parser.elements, parser.script_bodies)


# --------------------------------------------------------------------------- seeding


def _synthetic_events(total: int) -> bytes:
    """A visit-heavy synthetic artifact: enough rows for two timeline pages, one exact
    duplicate (a skipped record) and one bad optional field (a field warning)."""
    events: list[dict[str, object]] = [
        {
            "type": "visit",
            "url": f"https://docs.example.test/page/{i:03}",
            "timestamp": f"2026-11-20T{i // 60:02}:{i % 60:02}:00Z",
            "title": f"Synthetic page {i:03} with a deliberately long title to wrap",
        }
        for i in range(total)
    ]
    events.append(dict(events[0]))  # exact duplicate -> skipped
    events.append(
        {"type": "visit", "url": "https://x.example.test/", "timestamp": "2026-11-20T23:00:00Z"}
        | {"title": 9}
    )
    events.append(
        {
            "type": "bookmark",
            "url": "https://tools.example.test/mimikatz",
            "timestamp": "2026-11-20T23:30:00Z",
            "title": "Bookmark",
            "folder": "Review",
        }
    )
    payload = {"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": events}
    return json.dumps(payload).encode()


def _switch(client: TestClient, username: str) -> None:
    client.cookies.clear()
    assert login(client, username=username).status_code == 303


@pytest.fixture(scope="module")
def pages(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Page]:
    root: Path = tmp_path_factory.mktemp("a11y")
    settings = Settings(
        environment="test",
        secret_key=SecretStr("test-secret-key-that-is-not-used-in-production"),
        database_path=root / "test.sqlite3",
        upload_dir=root / "uploads",
        session_cookie_secure=False,
        log_level="WARNING",
    )
    app = create_app(settings)
    rendered: dict[str, Page] = {}

    def keep(name: str, response: object, expected: int = 200) -> None:
        status = response.status_code  # type: ignore[attr-defined]
        assert status == expected, (name, status)
        rendered[name] = parse(name, status, response.text)  # type: ignore[attr-defined]

    with TestClient(app) as client:
        auth = app.state.auth_service
        auth.create_user(username="admin", password=TEST_PASSWORD, role="admin")
        auth.create_user(username="analyst", password=TEST_PASSWORD, role="analyst")
        database = app.state.database

        # Anonymous pages.
        keep("landing", client.get("/"))
        keep("login", client.get("/login"))
        keep(
            "login error",
            client.post(
                "/login",
                data={
                    "username": "analyst",
                    "password": "not-the-password",
                    "csrf_token": client.cookies["ed_csrf"],
                },
            ),
            expected=401,
        )

        # Analyst: a flagged case with evidence, analysis and a note.
        assert login(client, username="analyst").status_code == 303
        flagged = create_case(client, "Accessibility flagged case")
        artifact = fixture_path(FLAGGED_FIXTURE)
        manifest_id = register_fixture_manifest(database, flagged, FLAGGED_FIXTURE)
        keep("case detail owner (upload form)", client.get(f"/cases/{flagged}"))
        keep(
            "case detail owner (evidence error)",
            upload(client, flagged, manifest_id, artifact.name, b'{"tampered": true}'),
            expected=422,
        )
        verified = upload(client, flagged, manifest_id, artifact.name, artifact.read_bytes())
        assert verified.status_code == 303
        note = client.post(
            f"/cases/{flagged}/notes",
            data={"body": "Synthetic finding."},
            headers=csrf_headers(client),
            follow_redirects=False,
        )
        assert note.status_code == 303
        keep("case detail owner", client.get(f"/cases/{flagged}"))
        keep(
            "case detail owner (note error)",
            client.post(
                f"/cases/{flagged}/notes", data={"body": " "}, headers=csrf_headers(client)
            ),
            expected=422,
        )

        # A second case with two timeline pages, a skipped record and a field warning.
        paged = create_case(client, "Accessibility timeline case")
        payload = _synthetic_events(150)
        paged_manifest = register(database, paged, generated_manifest("paged.json", payload))
        assert upload(client, paged, paged_manifest, "paged.json", payload).status_code == 303
        timeline = f"/cases/{paged}/timeline"
        keep(
            "timeline (filters, page 1)",
            client.get(timeline, params={"type": "visit", "q": "docs", "from": "2026-11-20"}),
        )
        keep("timeline (page 2)", client.get(timeline, params={"page": "2"}))
        keep("timeline (invalid filter notice)", client.get(timeline, params={"from": "bad"}))

        keep("case list analyst", client.get("/cases"))
        keep(
            "case list analyst (filters)",
            client.get("/cases", params={"status": "reviewing", "decision": "flagged", "q": "A"}),
        )
        keep(
            "case list analyst (dialog error)",
            client.post(
                "/cases", data={"title": "", "modal": "true"}, headers=csrf_headers(client)
            ),
            expected=422,
        )
        keep("new case", client.get("/cases/new"))
        keep(
            "new case (error)",
            client.post("/cases", data={"title": " "}, headers=csrf_headers(client)),
            expected=422,
        )
        keep("error page 404", client.get("/cases/ED-" + "0" * 32), expected=404)
        keep("error page 403", client.get("/admin/settings"), expected=403)

        # Admin: case register, case header and manifests, settings, confirm, audit.
        _switch(client, "admin")
        keep("case list admin", client.get("/cases"))
        keep("case detail admin", client.get(f"/cases/{flagged}"))
        keep(
            "case detail admin (manifest error)",
            client.post(
                f"/cases/{flagged}/manifests",
                files={"manifest": ("bad.json", b"not json", "application/json")},
                headers=csrf_headers(client),
            ),
            expected=422,
        )
        keep("admin settings", client.get("/admin/settings"))
        keep("admin settings (notice)", client.get("/admin/settings", params={"status": "changed"}))
        keep(
            "admin settings (error)",
            client.post(
                "/admin/settings/threshold/review",
                data={"threshold": "999"},
                headers=csrf_headers(client),
            ),
            expected=422,
        )
        keep(
            "threshold confirmation",
            client.post(
                "/admin/settings/threshold/review",
                data={"threshold": "6"},
                headers=csrf_headers(client),
            ),
        )
        keep("audit log", client.get("/admin/audit"))
        keep(
            "audit log (filters)",
            client.get("/admin/audit", params={"result": "denied", "actor": "analyst"}),
        )
    return rendered


PAGE_NAMES = [
    "landing",
    "login",
    "login error",
    "case detail owner (upload form)",
    "case detail owner (evidence error)",
    "case detail owner",
    "case detail owner (note error)",
    "timeline (filters, page 1)",
    "timeline (page 2)",
    "timeline (invalid filter notice)",
    "case list analyst",
    "case list analyst (filters)",
    "case list analyst (dialog error)",
    "new case",
    "new case (error)",
    "error page 404",
    "error page 403",
    "case list admin",
    "case detail admin",
    "case detail admin (manifest error)",
    "admin settings",
    "admin settings (notice)",
    "admin settings (error)",
    "threshold confirmation",
    "audit log",
    "audit log (filters)",
]

each_page = pytest.mark.parametrize("name", PAGE_NAMES)


def test_every_listed_page_was_rendered(pages: dict[str, Page]) -> None:
    assert sorted(pages) == sorted(PAGE_NAMES)


# --------------------------------------------------------------------------- forms


def _needs_label(element: Element) -> bool:
    if element.tag not in LABELLED_CONTROLS:
        return False
    return element.attrs.get("type", "text") not in UNLABELLED_INPUT_TYPES


@each_page
def test_every_form_control_has_a_programmatic_label(pages: dict[str, Page], name: str) -> None:
    page = pages[name]
    label_for = {e.attrs["for"] for e in page.by_tag("label") if e.attrs.get("for")}
    missing = []
    for control in filter(_needs_label, page.elements):
        control_id = control.attrs.get("id")
        if control_id and control_id in label_for:
            continue
        if any(a.tag == "label" for a in control.ancestors):
            continue
        if control.attrs.get("aria-label", "").strip():
            continue
        labelled_by = control.attrs.get("aria-labelledby", "").split()
        if labelled_by and all(page.by_id(ref) for ref in labelled_by):
            continue
        missing.append(control.attrs.get("name") or control_id or control.tag)
    assert not missing, f"{name}: unlabelled controls {missing}"


@each_page
def test_label_for_and_aria_references_point_at_existing_ids(
    pages: dict[str, Page], name: str
) -> None:
    page = pages[name]
    ids = [e.attrs["id"] for e in page.elements if "id" in e.attrs]
    assert len(ids) == len(set(ids)), f"{name}: duplicate ids"
    for element in page.elements:
        refs = element.attrs.get("aria-describedby", "").split()
        refs += element.attrs.get("aria-labelledby", "").split()
        if element.tag == "label" and element.attrs.get("for"):
            refs.append(element.attrs["for"])
        for ref in refs:
            assert ref in ids, f"{name}: {element.tag} references missing id {ref!r}"


@each_page
def test_invalid_fields_are_described_by_a_visible_alert(pages: dict[str, Page], name: str) -> None:
    page = pages[name]
    for control in page.elements:
        if control.attrs.get("aria-invalid") != "true":
            continue
        refs = control.attrs.get("aria-describedby", "").split()
        alerts = [page.by_id(ref) for ref in refs]
        assert any(a is not None and a.attrs.get("role") == "alert" for a in alerts), (
            f"{name}: {control.attrs.get('id')} is invalid but not described by its error"
        )


@pytest.mark.parametrize(
    ("name", "field_id", "alert_id"),
    [
        ("case detail owner (evidence error)", "evidence-file", "evidence-error"),
        ("case detail owner (note error)", "note-body", "note-error"),
        ("case list analyst (dialog error)", "case-title", "case-title-error"),
        ("new case (error)", "case-title", "case-title-error"),
        ("case detail admin (manifest error)", "manifest-file", "manifest-error"),
        ("admin settings (error)", "threshold", "threshold-error"),
    ],
)
def test_a_field_with_an_error_has_aria_invalid_and_aria_describedby(
    pages: dict[str, Page], name: str, field_id: str, alert_id: str
) -> None:
    page = pages[name]
    control = page.by_id(field_id)
    alert = page.by_id(alert_id)
    assert control is not None
    assert alert is not None
    assert control.attrs.get("aria-invalid") == "true"
    assert alert_id in control.attrs.get("aria-describedby", "").split()
    assert alert.attrs.get("role") == "alert"
    assert alert.content


def test_fields_are_not_marked_invalid_without_an_error(pages: dict[str, Page]) -> None:
    for name in ("case detail owner", "new case", "admin settings", "case list analyst"):
        assert not [e for e in pages[name].elements if e.attrs.get("aria-invalid")], name
    # The note hint stays attached when there is no error (D-32 note form).
    note = pages["case detail owner"].by_id("note-body")
    assert note is not None
    assert note.attrs["aria-describedby"] == "note-hint"


def test_login_error_is_announced_and_tied_to_both_fields(pages: dict[str, Page]) -> None:
    """The message deliberately names no field (no username enumeration), so it is
    attached to both inputs without marking either one invalid."""
    page = pages["login error"]
    alert = page.by_id("login-error")
    assert alert is not None
    assert alert.attrs.get("role") == "alert"
    for field_id in ("username", "password"):
        control = page.by_id(field_id)
        assert control is not None
        assert control.attrs.get("aria-describedby") == "login-error"
        assert "aria-invalid" not in control.attrs


@each_page
def test_notices_use_status_and_errors_use_alert(pages: dict[str, Page], name: str) -> None:
    for element in pages[name].elements:
        if "notice" in element.classes:
            assert element.attrs.get("role") == "status", name
        if "alert" in element.classes:
            assert element.attrs.get("role") == "alert", name


def test_notice_and_error_states_were_rendered(pages: dict[str, Page]) -> None:
    def roles(name: str, role: str) -> list[Element]:
        return [e for e in pages[name].elements if e.attrs.get("role") == role and e.content]

    assert roles("admin settings (notice)", "status")
    assert roles("timeline (invalid filter notice)", "status")
    assert roles("login error", "alert")
    assert roles("case detail owner (evidence error)", "alert")


# --------------------------------------------------------------------------- structure


@each_page
def test_exactly_one_h1_and_heading_levels_never_skip(pages: dict[str, Page], name: str) -> None:
    levels = [int(e.tag[1]) for e in pages[name].by_tag("h1", "h2", "h3", "h4", "h5", "h6")]
    assert levels.count(1) == 1, f"{name}: h1 count {levels.count(1)}"
    assert levels[0] == 1, f"{name}: first heading is h{levels[0]}"
    for previous, current in zip(levels, levels[1:], strict=False):
        assert current <= previous + 1, f"{name}: h{previous} followed by h{current}"
    for heading in pages[name].by_tag("h1", "h2", "h3", "h4"):
        assert heading.content, f"{name}: empty {heading.tag}"


@each_page
def test_main_landmark_and_skip_link_is_the_first_focusable_element(
    pages: dict[str, Page], name: str
) -> None:
    page = pages[name]
    mains = page.by_tag("main")
    assert len(mains) == 1
    main_id = mains[0].attrs.get("id")
    assert main_id
    focusable = [
        e
        for e in page.elements
        if (e.tag in FOCUSABLE and (e.tag != "a" or "href" in e.attrs))
        and e.attrs.get("type") != "hidden"
        and not any(a.tag == "template" for a in e.ancestors)
    ]
    first = focusable[0]
    assert first.tag == "a", name
    assert first.attrs["href"] == f"#{main_id}", name
    assert "skip-link" in first.classes
    assert first.content == "Skip to content"
    assert page.by_tag("html")[0].attrs.get("lang") == "en"
    assert page.by_tag("title")[0].content


@each_page
def test_signed_in_pages_have_a_labelled_primary_nav(pages: dict[str, Page], name: str) -> None:
    page = pages[name]
    navs = page.by_tag("nav")
    signed_in = any(e.attrs.get("action") == "/logout" for e in page.by_tag("form"))
    if not signed_in:
        return
    primary = [n for n in navs if n.attrs.get("aria-label") == "Primary"]
    assert len(primary) == 1, name
    assert all(n.attrs.get("aria-label") for n in navs), f"{name}: unlabelled nav"
    current = [a for a in page.by_tag("a") if a.attrs.get("aria-current") == "page"]
    assert len(current) <= 1


# --------------------------------------------------------------------------- tables


@each_page
def test_every_th_has_scope_and_every_table_has_a_name(pages: dict[str, Page], name: str) -> None:
    page = pages[name]
    for header in page.by_tag("th"):
        assert header.attrs.get("scope") in {"col", "row", "colgroup", "rowgroup"}, (
            f"{name}: <th>{header.content}</th> has no scope"
        )
    captions = page.by_tag("caption")
    for table in page.by_tag("table"):
        named = table.attrs.get("aria-label") or table.attrs.get("aria-labelledby")
        captioned = any(table in c.ancestors and c.content for c in captions)
        assert named or captioned, f"{name}: table without caption or aria-label"


@each_page
def test_scrolling_table_regions_are_labelled_and_focusable(
    pages: dict[str, Page], name: str
) -> None:
    for region in pages[name].elements:
        if "table-wrap" in region.classes and region.attrs.get("role") == "region":
            assert region.attrs.get("aria-label"), name
            assert region.attrs.get("tabindex") == "0", name


def test_long_values_keep_their_full_text_available(pages: dict[str, Page]) -> None:
    timeline = pages["timeline (page 2)"]
    summaries = [s for s in timeline.by_tag("summary") if s.content.endswith("…")]
    assert summaries, "long timeline values should be truncated behind a disclosure"
    for summary in summaries:
        details = summary.ancestors[-1]
        assert details.tag == "details"
        assert details.content.replace(summary.content, "", 1).strip(), "full value missing"

    for name in ("case list analyst", "case list admin"):
        for link in pages[name].elements:
            if "case-link" in link.classes:
                assert link.attrs.get("title") == link.content

    for row_time in pages["audit log"].by_tag("time"):
        assert row_time.attrs.get("title") == row_time.attrs.get("datetime")


# --------------------------------------------------------------------------- status


@each_page
def test_status_indicators_carry_text_not_only_colour(pages: dict[str, Page], name: str) -> None:
    for element in pages[name].elements:
        if not element.classes & STATUS_CLASSES:
            continue
        named = [element, *element.ancestors]
        text = element.content or next(
            (a.attrs["aria-label"] for a in reversed(named) if a.attrs.get("aria-label")), ""
        )
        assert text.strip(), f"{name}: status markup {element.classes} has no text"
        if element.attrs.get("role") == "img":
            assert element.attrs.get("aria-label"), name
        # A colour class always comes with a distinct icon shape too.
        icon_shapes = [e for e in pages[name].elements if element in e.ancestors and e.tag == "svg"]
        assert icon_shapes, f"{name}: status {element.classes} has no icon"


def test_status_values_render_as_expected_text(pages: dict[str, Page]) -> None:
    detail = pages["case detail owner"]
    labelled = [e for e in detail.elements if "case-status-labelled" in e.classes]
    assert [e.content for e in labelled] == ["Reviewing"]
    decisions = [e for e in detail.elements if "analysis-decision" in e.classes]
    assert decisions
    assert all(e.content == "Flagged" for e in decisions)
    assert all(e.attrs.get("aria-label") == "Flagged" for e in decisions)

    audit = pages["audit log"]
    results = {e.attrs.get("aria-label") for e in audit.elements if "audit-result" in e.classes}
    assert {"Success", "Failure", "Denied"} <= results

    listed = pages["case list admin"]
    statuses = [e for e in listed.elements if "case-status" in e.classes]
    assert statuses
    assert all(e.attrs.get("aria-label") in {"Open", "Reviewing"} for e in statuses)


# --------------------------------------------------------------------------- CSP


@each_page
def test_no_inline_event_handlers_or_inline_scripts(pages: dict[str, Page], name: str) -> None:
    page = pages[name]
    for element in page.elements:
        handlers = [attr for attr in element.attrs if attr.startswith("on")]
        assert not handlers, f"{name}: inline handler {handlers} on <{element.tag}>"
        for attr in ("href", "src", "action", "formaction"):
            assert not element.attrs.get(attr, "").lower().startswith("javascript:"), name
    for script in page.by_tag("script"):
        assert script.attrs.get("src"), f"{name}: inline <script>"
    assert not any(body.strip() for body in page.script_bodies), f"{name}: inline script body"
    assert not re.search(r"<style[\s>]", page.html), f"{name}: inline <style>"
