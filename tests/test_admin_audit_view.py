"""GET /admin/audit filters and pagination (application.md §1, S08)."""

from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.repositories.audit import AuditFilters, AuditRepository
from evidence_desk.services.audit import AUDIT_PAGE_SIZE, normalize_filters, normalize_page
from evidence_desk.services.auth import AuthUser

from .conftest import login

ROW = "data-audit-row"
EVENT_ID = re.compile(r'aria-label="Details for event (\d+):')


def _seed(app: FastAPI, count: int, *, action: str, result: str, username: str) -> None:
    repository = AuditRepository()
    with app.state.database.transaction() as connection:
        for _ in range(count):
            repository.append(connection, action=action, result=result, actor_username=username)


def _total(app: FastAPI) -> int:
    with app.state.database.connect() as connection:
        return int(connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])


def _link(html: str, rel: str) -> str | None:
    match = re.search(rf'rel="{rel}" href="([^"]+)"', html)
    return match.group(1).replace("&amp;", "&") if match else None


@pytest.fixture
def admin_client(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> TestClient:
    create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303
    _seed(app, 70, action="case.create", result="success", username="alice_analyst")
    _seed(app, 40, action="auth.login", result="failure", username="bob")
    _seed(app, 5, action="access.denied", result="denied", username="Alice2")
    _seed(app, 3, action="case.create", result="success", username="100%_real")
    return client


def test_first_page_shows_fifty_newest_events(app: FastAPI, admin_client: TestClient) -> None:
    response = admin_client.get("/admin/audit")

    assert response.status_code == 200
    assert response.text.count(ROW) == AUDIT_PAGE_SIZE
    ids = [int(value) for value in EVENT_ID.findall(response.text)]
    assert ids == sorted(ids, reverse=True)
    total = _total(app)
    assert f"Page 1 of {-(-total // AUDIT_PAGE_SIZE)}" in response.text
    assert _link(response.text, "prev") is None
    assert _link(response.text, "next") == "/admin/audit?page=2"


def test_pages_cover_every_event_once(app: FastAPI, admin_client: TestClient) -> None:
    total = _total(app)
    seen: list[int] = []
    url: str | None = "/admin/audit"
    while url is not None:
        html = admin_client.get(url).text
        seen.extend(int(value) for value in EVENT_ID.findall(html))
        url = _link(html, "next")

    # Each page load is not audited, so the total is stable while paging.
    assert len(seen) == total == len(set(seen))


def test_action_filter(admin_client: TestClient) -> None:
    response = admin_client.get("/admin/audit?action=access.denied")

    assert response.text.count(ROW) == 5
    assert '<option value="access.denied" selected>' in response.text


def test_result_filter_and_pagination_keep_filters(admin_client: TestClient) -> None:
    first = admin_client.get("/admin/audit?result=success").text
    assert first.count(ROW) == AUDIT_PAGE_SIZE
    next_url = _link(first, "next")
    assert next_url is not None
    assert parse_qs(urlsplit(next_url).query) == {"result": ["success"], "page": ["2"]}

    second = admin_client.get(next_url).text
    # 73 seeded case.create successes, plus user.create and the admin's sign-in.
    assert second.count(ROW) == 75 - AUDIT_PAGE_SIZE
    assert _link(second, "next") is None
    assert parse_qs(urlsplit(_link(second, "prev") or "").query) == {
        "result": ["success"],
        "page": ["1"],
    }


def test_actor_filter_is_case_insensitive_contains(admin_client: TestClient) -> None:
    response = admin_client.get("/admin/audit?actor=ALICE")

    assert response.text.count(ROW) == AUDIT_PAGE_SIZE
    assert "Page 1 of 2 · 75 events" in response.text


def test_actor_filter_treats_like_wildcards_literally(admin_client: TestClient) -> None:
    assert admin_client.get("/admin/audit?actor=%25").text.count(ROW) == 3
    underscore = admin_client.get("/admin/audit?actor=_").text
    # Only "alice_analyst" (70) and "100%_real" (3) contain a literal underscore.
    assert underscore.count(ROW) == AUDIT_PAGE_SIZE
    assert "Page 1 of 2 · 73 events" in underscore


def test_filters_combine(admin_client: TestClient) -> None:
    response = admin_client.get("/admin/audit?action=auth.login&result=failure&actor=bo")

    assert response.text.count(ROW) == 40


def test_injection_like_actor_is_just_a_search_string(
    app: FastAPI, admin_client: TestClient
) -> None:
    total = _total(app)

    response = admin_client.get("/admin/audit", params={"actor": "' OR 1=1 --"})

    assert response.status_code == 200
    assert response.text.count(ROW) == 0
    assert "No matching audit events." in response.text
    assert _total(app) == total


@pytest.mark.parametrize(
    "query",
    [
        "action=DROP%20TABLE%20audit_events",
        "result=everything",
        "actor=" + "a" * 65,
        "page=abc",
        "page=-2",
        "page=1.5",
        "action=&result=&actor=&page=",
    ],
)
def test_invalid_filter_values_are_ignored(
    app: FastAPI, admin_client: TestClient, query: str
) -> None:
    response = admin_client.get(f"/admin/audit?{query}")

    assert response.status_code == 200
    assert response.text.count(ROW) == AUDIT_PAGE_SIZE
    assert f"Page 1 of {-(-_total(app) // AUDIT_PAGE_SIZE)}" in response.text


def test_page_past_the_end_shows_the_last_page(app: FastAPI, admin_client: TestClient) -> None:
    total = _total(app)
    pages = -(-total // AUDIT_PAGE_SIZE)

    response = admin_client.get("/admin/audit?page=999999999999999999999")

    assert response.status_code == 200
    assert f"Page {pages} of {pages}" in response.text
    assert response.text.count(ROW) == total - (pages - 1) * AUDIT_PAGE_SIZE


def test_empty_result_shows_one_empty_page(admin_client: TestClient) -> None:
    response = admin_client.get("/admin/audit?action=report.export")

    assert response.status_code == 200
    assert "No matching audit events." in response.text
    assert "Page 1 of 1 · 0 events" in response.text


def test_normalize_filters_and_page() -> None:
    assert normalize_filters("case.create", "denied", "  bob ") == AuditFilters(
        action="case.create", result="denied", actor="bob"
    )
    assert normalize_filters("nope", "maybe", "\x00") == AuditFilters()
    assert normalize_page("3") == 3
    assert normalize_page("0") == 1
    assert normalize_page("٣") == 1
    assert normalize_page(None) == 1


def test_analyst_cannot_filter_audit_log(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.get("/admin/audit?action=auth.login")

    assert response.status_code == 403
    assert ROW not in response.text
