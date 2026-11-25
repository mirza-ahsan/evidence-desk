"""S09: case notes, owner-only, plain text of 1-2,000 characters, append-only, audited.

Covers D-25, D-30 and D-32 and contracts/application.md §1 (POST
/cases/{n}/notes, owner only), §3 (INVALID_NOTE 422) and §4 (note.create
metadata allowlist).
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.core.errors import AppError, NotFoundError
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import get_case_for_view
from evidence_desk.services.notes import MAX_NOTE_LENGTH, add_note, validate_note_body

from .conftest import csrf_token, login

INVALID_NOTE_MESSAGE = "Enter a note of 1 to 2,000 characters of plain text."


# --------------------------------------------------------------------------- helpers


class Users:
    """An Analyst owner, a second Analyst and an Admin, each with their own client."""

    def __init__(self, app: FastAPI, create_user: Callable[..., AuthUser]) -> None:
        self.owner = create_user(username="owner", role="analyst")
        self.other = create_user(username="other", role="analyst")
        self.admin = create_user(username="custodian", role="admin")
        self._app = app
        self._clients: list[TestClient] = []

    def client(self, username: str) -> TestClient:
        client = TestClient(self._app)
        client.__enter__()
        self._clients.append(client)
        assert login(client, username=username).status_code == 303
        return client

    def close(self) -> None:
        for client in self._clients:
            client.__exit__(None, None, None)


@pytest.fixture
def users(app: FastAPI, create_user: Callable[..., AuthUser]) -> Iterator[Users]:
    with TestClient(app):  # run startup so the database exists before users are created
        created = Users(app, create_user)
        yield created
        created.close()


@pytest.fixture
def owner(users: Users) -> TestClient:
    return users.client("owner")


@pytest.fixture
def case_number(owner: TestClient) -> str:
    response = owner.post(
        "/cases",
        data={"title": "Synthetic profile A", "csrf_token": csrf_token(owner)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return str(response.headers["location"]).rsplit("/", 1)[-1]


def _post_note(
    client: TestClient, case_number: str, body: str, *, with_csrf: bool = True
) -> Response:
    data = {"body": body}
    if with_csrf:
        data["csrf_token"] = csrf_token(client)
    return client.post(f"/cases/{case_number}/notes", data=data, follow_redirects=False)


def _note_rows(app: FastAPI) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute("SELECT * FROM notes ORDER BY id").fetchall()


def _audit_rows(app: FastAPI, action: str) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute(
            "SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)
        ).fetchall()


def _rendered_bodies(html: str) -> list[str]:
    return re.findall(r'<p class="note-body">(.*?)</p>', html, flags=re.DOTALL)


# --------------------------------------------------------------------------- create and list


def test_owner_adds_notes_and_sees_them_oldest_first(
    app: FastAPI, users: Users, owner: TestClient, case_number: str
) -> None:
    first = _post_note(owner, case_number, "First observation")
    second = _post_note(owner, case_number, "  Second observation\nwith a second line\t \n")

    for response in (first, second):
        assert response.status_code == 303
        assert response.headers["location"] == f"/cases/{case_number}#notes"

    rows = _note_rows(app)
    assert [row["body"] for row in rows] == [
        "First observation",
        "Second observation\nwith a second line",
    ]
    assert all(row["author_id"] == users.owner.id for row in rows)
    assert all(row["created_at"].endswith("Z") for row in rows)

    page = owner.get(f"/cases/{case_number}")
    assert page.status_code == 200
    assert _rendered_bodies(page.text) == [
        "First observation",
        "Second observation\nwith a second line",
    ]
    assert 'class="note-author">owner<' in page.text
    assert f'datetime="{rows[0]["created_at"]}"' in page.text
    assert " UTC</time>" in page.text


def test_browser_line_endings_are_normalised(
    app: FastAPI, owner: TestClient, case_number: str
) -> None:
    assert _post_note(owner, case_number, "line one\r\nline two\rline three").status_code == 303

    assert _note_rows(app)[0]["body"] == "line one\nline two\nline three"


def test_case_page_has_the_note_form_with_limit_and_hint(
    owner: TestClient, case_number: str
) -> None:
    page = owner.get(f"/cases/{case_number}")

    assert 'id="notes"' in page.text
    assert 'maxlength="2000"' in page.text
    assert 'aria-describedby="note-hint"' in page.text
    assert "up to 2,000 characters" in page.text
    assert "No notes yet." in page.text
    assert "notes.js" in page.text


# --------------------------------------------------------------------------- validation


@pytest.mark.parametrize(
    "body",
    ["", "   ", " \n\t\r\n ", "x" * (MAX_NOTE_LENGTH + 1)],
    ids=["empty", "spaces", "whitespace-only", "2001-chars"],
)
def test_invalid_length_is_rejected_with_422_and_text_preserved(
    app: FastAPI, owner: TestClient, case_number: str, body: str
) -> None:
    response = _post_note(owner, case_number, body)

    assert response.status_code == 422
    assert INVALID_NOTE_MESSAGE in response.text
    assert 'role="alert"' in response.text
    assert 'aria-invalid="true"' in response.text
    assert _note_rows(app) == []
    assert _audit_rows(app, "note.create") == []
    if body.strip():
        assert body in response.text


def test_exactly_2000_characters_is_accepted(
    app: FastAPI, owner: TestClient, case_number: str
) -> None:
    body = "x" * MAX_NOTE_LENGTH

    assert _post_note(owner, case_number, body).status_code == 303
    assert _note_rows(app)[0]["body"] == body


def test_length_is_counted_after_stripping(
    app: FastAPI, owner: TestClient, case_number: str
) -> None:
    body = "  " + "y" * MAX_NOTE_LENGTH + "\n\n"

    assert _post_note(owner, case_number, body).status_code == 303
    assert _note_rows(app)[0]["body"] == "y" * MAX_NOTE_LENGTH


@pytest.mark.parametrize(
    "control",
    ["\x00", "\x07", "\x1b", "\x7f", "\x85", "\x9f"],
    ids=["nul", "bell", "escape", "delete", "c1-nel", "c1-apc"],
)
def test_control_characters_are_rejected(
    app: FastAPI, owner: TestClient, case_number: str, control: str
) -> None:
    response = _post_note(owner, case_number, f"before{control}after")

    assert response.status_code == 422
    assert INVALID_NOTE_MESSAGE in response.text
    assert _note_rows(app) == []
    assert _audit_rows(app, "note.create") == []


def test_validator_allows_newlines_and_tabs_and_unicode_text() -> None:
    assert validate_note_body("col1\tcol2\nrow2 — café ✓") == "col1\tcol2\nrow2 — café ✓"


def test_validator_raises_the_stable_code() -> None:
    with pytest.raises(AppError) as caught:
        validate_note_body("bad\x00")
    assert caught.value.code == "INVALID_NOTE"
    assert caught.value.status_code == 422


# --------------------------------------------------------------------------- escaping and audit


def test_html_and_script_payload_is_rendered_escaped(owner: TestClient, case_number: str) -> None:
    payload = '<script>alert("x")</script><img src=x onerror=alert(1)> & done'

    assert _post_note(owner, case_number, payload).status_code == 303
    page = owner.get(f"/cases/{case_number}")

    assert "<script>alert" not in page.text
    assert "<img src=x" not in page.text
    assert _rendered_bodies(page.text) == [
        "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;"
        "&lt;img src=x onerror=alert(1)&gt; &amp; done"
    ]


def test_rejected_payload_is_escaped_when_redisplayed(owner: TestClient, case_number: str) -> None:
    response = _post_note(owner, case_number, "</textarea><script>alert(1)</script>\x00")

    assert response.status_code == 422
    assert "</textarea><script>" not in response.text
    assert "&lt;/textarea&gt;&lt;script&gt;" in response.text


def test_note_create_is_audited_without_the_body(
    app: FastAPI, users: Users, owner: TestClient, case_number: str
) -> None:
    secret_body = "Synthetic observation 7f3a about the downloads"

    assert _post_note(owner, case_number, secret_body).status_code == 303

    [note] = _note_rows(app)
    [row] = _audit_rows(app, "note.create")
    assert row["result"] == "success"
    assert row["target"] == case_number
    assert row["actor_user_id"] == users.owner.id
    assert row["actor_username"] == "owner"
    assert row["role"] == "analyst"
    assert json.loads(row["metadata_json"]) == {"note_id": note["id"], "length": len(secret_body)}
    assert all("7f3a" not in str(value) for value in tuple(row)), (
        "the note body must never reach the audit log"
    )


# --------------------------------------------------------------------------- access control


def test_admin_gets_an_audited_403_and_no_note_is_written(
    app: FastAPI, users: Users, case_number: str
) -> None:
    response = _post_note(users.client("custodian"), case_number, "Admin should not write this")

    assert response.status_code == 403
    assert "Admin should not write this" not in response.text
    assert _note_rows(app) == []
    assert _audit_rows(app, "note.create") == []
    [denial] = _audit_rows(app, "access.denied")
    assert denial["actor_user_id"] == users.admin.id
    assert denial["reason"] == "FORBIDDEN"
    assert denial["target"] == case_number
    assert json.loads(denial["metadata_json"]) == {
        "method": "POST",
        "path": f"/cases/{case_number}/notes",
        "required_role": "analyst",
    }


def test_foreign_and_missing_cases_get_the_same_audited_404(
    app: FastAPI, users: Users, case_number: str
) -> None:
    other = users.client("other")

    foreign = _post_note(other, case_number, "Not my case")
    missing = _post_note(other, "ED-missing", "No such case")

    assert foreign.status_code == missing.status_code == 404
    assert foreign.text == missing.text
    assert _note_rows(app) == []
    rows = _audit_rows(app, "access.denied")
    assert [row["target"] for row in rows] == [case_number, "ED-missing"]
    for row in rows:
        assert row["actor_user_id"] == users.other.id
        assert row["reason"] == "NOT_FOUND"
        assert json.loads(row["metadata_json"])["required_role"] == "owner"


def test_missing_or_wrong_csrf_is_rejected(
    app: FastAPI, owner: TestClient, case_number: str
) -> None:
    missing = _post_note(owner, case_number, "No token", with_csrf=False)
    wrong = owner.post(
        f"/cases/{case_number}/notes",
        data={"body": "Wrong token", "csrf_token": "not-the-cookie-value"},
        follow_redirects=False,
    )

    assert missing.status_code == wrong.status_code == 403
    assert "CSRF validation failed" in missing.text
    assert _note_rows(app) == []
    assert _audit_rows(app, "note.create") == []


def test_unauthenticated_note_is_rejected(
    app: FastAPI, client: TestClient, users: Users, case_number: str
) -> None:
    response = client.post(
        f"/cases/{case_number}/notes",
        data={"body": "anonymous", "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )

    assert response.status_code == 401
    assert _note_rows(app) == []


def test_admin_viewing_the_case_page_does_not_see_notes(
    users: Users, owner: TestClient, case_number: str
) -> None:
    assert _post_note(owner, case_number, "Owner-only observation").status_code == 303

    page = users.client("custodian").get(f"/cases/{case_number}")

    assert page.status_code == 200
    assert "Owner-only observation" not in page.text
    assert 'id="notes"' not in page.text
    assert "note-body" not in page.text
    assert "notes.js" not in page.text


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_notes_are_append_only(
    app: FastAPI, owner: TestClient, case_number: str, method: str
) -> None:
    assert _post_note(owner, case_number, "Keep me").status_code == 303

    response = owner.request(
        method,
        f"/cases/{case_number}/notes",
        headers={"X-CSRF-Token": csrf_token(owner)},
    )

    assert response.status_code == 405
    assert [row["body"] for row in _note_rows(app)] == ["Keep me"]


@pytest.mark.parametrize("username", ["other", "custodian"])
def test_service_rechecks_ownership_before_writing(
    app: FastAPI, users: Users, case_number: str, username: str
) -> None:
    database = app.state.database
    case = get_case_for_view(database, users.admin, case_number)
    intruder = users.other if username == "other" else users.admin

    with pytest.raises(NotFoundError):
        add_note(database, intruder, case, "Not mine", "test-request")

    assert _note_rows(app) == []
    assert _audit_rows(app, "note.create") == []
