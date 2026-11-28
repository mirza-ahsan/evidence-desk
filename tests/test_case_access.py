"""S06a: case access by role, Analyst-only creation and Admin manifest registration.

Covers contracts/application.md §1 (routes and object rules), §3 (codes), §4
(audit) and contracts/artifact-and-manifest.md §2 (manifest rules), D-10,
D-13 and D-25.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Annotated, Any

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient

from evidence_desk import cli
from evidence_desk.api.deps import load_case_for_owner
from evidence_desk.core.config import get_settings
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import CaseHeader
from evidence_desk.services.manifests import MAX_MANIFEST_BYTES

from .conftest import csrf_token, login

DIGEST = "a" * 64
D13_STATEMENT = "A hash match proves only that the uploaded bytes are identical"


# --------------------------------------------------------------------------- helpers


def _manifest_bytes(**overrides: object) -> bytes:
    payload: dict[str, object] = {
        "schema_version": "1",
        "artifact_filename": "normal-01.json",
        "expected_sha256": DIGEST,
        "metadata": {"prepared_by": "fixture-generator", "fixture_id": "normal-01"},
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _create_case(client: TestClient, title: str = "Synthetic profile A") -> str:
    response = client.post(
        "/cases",
        data={"title": title, "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return str(response.headers["location"]).rsplit("/", 1)[-1]


def _upload(
    client: TestClient,
    case_number: str,
    content: bytes,
    *,
    filename: str = "manifest.json",
    with_csrf: bool = True,
) -> Any:
    data = {"csrf_token": csrf_token(client)} if with_csrf else {}
    return client.post(
        f"/cases/{case_number}/manifests",
        data=data,
        files={"manifest": (filename, content, "application/json")},
        follow_redirects=False,
    )


def _audit_rows(app: FastAPI, action: str) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute(
            "SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)
        ).fetchall()


def _manifest_rows(app: FastAPI) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute("SELECT * FROM manifests ORDER BY id").fetchall()


def _case_count(app: FastAPI) -> int:
    with app.state.database.connect() as connection:
        return int(connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0])


class Users:
    """An Analyst owner with a case, a second Analyst, and an Admin, each with a client."""

    def __init__(self, app: FastAPI, create_user: Callable[..., AuthUser]) -> None:
        self.app = app
        self.owner = create_user(username="owner", role="analyst")
        self.other = create_user(username="other", role="analyst")
        self.admin = create_user(username="custodian", role="admin")
        self._clients: list[TestClient] = []

    def client(self, username: str) -> TestClient:
        client = TestClient(self.app)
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


# --------------------------------------------------------------------------- case list


def test_analyst_lists_only_own_cases(users: Users) -> None:
    owner, other = users.client("owner"), users.client("other")
    mine = _create_case(owner, "Owner case")
    theirs = _create_case(other, "Other case")

    page = owner.get("/cases")
    home = owner.get("/")

    assert page.status_code == home.status_code == 200
    for text in (page.text, home.text):
        assert mine in text
        assert "Owner case" in text
        assert theirs not in text
        assert "Other case" not in text
        assert "New case" in text
        assert "Owner</th>" not in text


def test_admin_lists_all_cases_with_header_columns(users: Users) -> None:
    owner, other, admin = users.client("owner"), users.client("other"), users.client("custodian")
    mine = _create_case(owner, "Owner case")
    theirs = _create_case(other, "Other case")
    assert _upload(admin, mine, _manifest_bytes()).status_code == 303

    page = admin.get("/cases")
    home = admin.get("/")

    assert page.status_code == home.status_code == 200
    for text in (page.text, home.text):
        assert "All cases" in text
        for header in ("Case number", "Title", "Owner", "Status", "Created", "Manifests"):
            assert f">{header}</th>" in text
        assert mine in text
        assert theirs in text
        assert "Owner case" in text
        assert "Other case" in text
        assert ">owner</td>" in text
        assert ">other</td>" in text
        assert "<td>1</td>" in text
        assert "<td>0</td>" in text
        assert "New case" not in text
        assert "case-form.js" not in text


# --------------------------------------------------------------------------- case creation


def test_admin_cannot_open_the_new_case_form(app: FastAPI, users: Users) -> None:
    admin = users.client("custodian")

    response = admin.get("/cases/new")

    assert response.status_code == 403
    assert "You do not have permission" in response.text
    [row] = _audit_rows(app, "access.denied")
    assert row["actor_user_id"] == users.admin.id
    assert row["reason"] == "FORBIDDEN"
    assert row["target"] == "/cases/new"
    assert json.loads(row["metadata_json"]) == {
        "method": "GET",
        "path": "/cases/new",
        "required_role": "analyst",
    }


def test_admin_cannot_create_a_case(app: FastAPI, users: Users) -> None:
    admin = users.client("custodian")

    response = admin.post(
        "/cases",
        data={"title": "Admin case", "csrf_token": csrf_token(admin)},
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert _case_count(app) == 0
    assert _audit_rows(app, "case.create") == []
    [row] = _audit_rows(app, "access.denied")
    assert row["reason"] == "FORBIDDEN"
    assert json.loads(row["metadata_json"]) == {
        "method": "POST",
        "path": "/cases",
        "required_role": "analyst",
    }


def test_analyst_can_open_new_case_form(users: Users) -> None:
    response = users.client("owner").get("/cases/new")

    assert response.status_code == 200
    assert 'name="title"' in response.text


# --------------------------------------------------------------------------- case detail


def test_admin_sees_header_and_manifests_with_upload_form(users: Users) -> None:
    owner, admin = users.client("owner"), users.client("custodian")
    case_number = _create_case(owner, "Owner case")

    response = admin.get(f"/cases/{case_number}")

    assert response.status_code == 200
    text = response.text
    assert "Owner case" in text
    assert case_number in text
    assert "Trusted manifests" in text
    assert D13_STATEMENT in text
    assert f'action="/cases/{case_number}/manifests"' in text
    assert 'enctype="multipart/form-data"' in text
    assert 'name="manifest"' in text


def test_admin_detail_view_is_not_a_denial(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))

    assert users.client("custodian").get(f"/cases/{case_number}").status_code == 200
    assert _audit_rows(app, "access.denied") == []


def test_owner_sees_manifests_read_only_with_trust_statement(users: Users) -> None:
    owner, admin = users.client("owner"), users.client("custodian")
    case_number = _create_case(owner)
    assert _upload(admin, case_number, _manifest_bytes()).status_code == 303

    text = owner.get(f"/cases/{case_number}").text

    assert "normal-01.json" in text
    assert DIGEST in text
    assert D13_STATEMENT in text
    assert "does not prove who created the data" in text
    assert f'action="/cases/{case_number}/manifests"' not in text
    assert 'name="manifest"' not in text


def test_foreign_case_is_still_a_404_for_another_analyst(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))

    response = users.client("other").get(f"/cases/{case_number}")

    assert response.status_code == 404
    [row] = _audit_rows(app, "access.denied")
    assert row["actor_user_id"] == users.other.id
    assert json.loads(row["metadata_json"])["required_role"] == "owner"


def test_admin_missing_case_is_a_plain_404(app: FastAPI, users: Users) -> None:
    response = users.client("custodian").get("/cases/ED-does-not-exist")

    assert response.status_code == 404
    # CONTRACT-GAP (see api.deps): an Admin may view every case, so a missing
    # case is not an ownership denial and is not audited as access.denied.
    assert _audit_rows(app, "access.denied") == []


# --------------------------------------------------------------------------- owner-only helper


@pytest.fixture
def owner_route(app: FastAPI) -> None:
    """Mount a probe route that uses ``load_case_for_owner`` as later sessions will."""
    router = APIRouter()

    @router.get("/cases/{case_number}/owner-probe")
    def probe(case: Annotated[CaseHeader, Depends(load_case_for_owner)]) -> dict[str, str]:
        return {"case_number": case.case_number}

    app.include_router(router)


@pytest.mark.usefixtures("owner_route")
def test_owner_only_helper_admits_the_owner(app: FastAPI, users: Users) -> None:
    owner = users.client("owner")
    case_number = _create_case(owner)

    response = owner.get(f"/cases/{case_number}/owner-probe")

    assert response.status_code == 200
    assert response.json() == {"case_number": case_number}
    assert _audit_rows(app, "access.denied") == []


@pytest.mark.usefixtures("owner_route")
def test_owner_only_helper_gives_foreign_and_missing_the_same_audited_404(
    app: FastAPI, users: Users
) -> None:
    case_number = _create_case(users.client("owner"))
    other = users.client("other")

    foreign = other.get(f"/cases/{case_number}/owner-probe")
    missing = other.get("/cases/ED-missing/owner-probe")

    assert foreign.status_code == missing.status_code == 404
    assert foreign.text == missing.text
    rows = _audit_rows(app, "access.denied")
    assert [row["target"] for row in rows] == [case_number, "ED-missing"]
    for row in rows:
        assert row["reason"] == "NOT_FOUND"
        assert json.loads(row["metadata_json"])["required_role"] == "owner"


@pytest.mark.usefixtures("owner_route")
def test_owner_only_helper_gives_admin_an_audited_403(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))

    response = users.client("custodian").get(f"/cases/{case_number}/owner-probe")

    assert response.status_code == 403
    [row] = _audit_rows(app, "access.denied")
    assert row["actor_user_id"] == users.admin.id
    assert row["reason"] == "FORBIDDEN"
    assert row["target"] == case_number
    assert json.loads(row["metadata_json"]) == {
        "method": "GET",
        "path": f"/cases/{case_number}/owner-probe",
        "required_role": "analyst",
    }


# --------------------------------------------------------------------------- manifest upload


def test_admin_registers_manifest_and_it_is_audited(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    admin = users.client("custodian")

    response = _upload(admin, case_number, _manifest_bytes())

    assert response.status_code == 303
    assert response.headers["location"] == f"/cases/{case_number}?manifest=registered"
    [manifest] = _manifest_rows(app)
    assert manifest["artifact_filename"] == "normal-01.json"
    assert manifest["expected_sha256"] == DIGEST
    assert manifest["created_by"] == users.admin.id
    [row] = _audit_rows(app, "manifest.register")
    assert row["result"] == "success"
    assert row["actor_user_id"] == users.admin.id
    assert row["actor_username"] == "custodian"
    assert row["role"] == "admin"
    assert row["target"] == case_number
    # Only the allowlisted keys; the manifest's own metadata is never audited.
    assert json.loads(row["metadata_json"]) == {
        "artifact_filename": "normal-01.json",
        "expected_sha256": DIGEST,
        "schema_version": "1",
    }
    page = admin.get(response.headers["location"])
    assert "Manifest registered." in page.text
    assert DIGEST in page.text


def test_reregistering_the_same_manifest_is_idempotent(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    admin = users.client("custodian")
    assert _upload(admin, case_number, _manifest_bytes()).status_code == 303

    # Different key order and whitespace, same reference.
    again = _upload(
        admin, case_number, json.dumps(json.loads(_manifest_bytes()), indent=2).encode()
    )

    assert again.status_code == 303
    assert again.headers["location"] == f"/cases/{case_number}?manifest=unchanged"
    assert len(_manifest_rows(app)) == 1
    assert [row["result"] for row in _audit_rows(app, "manifest.register")] == ["success"]
    assert "already registered" in admin.get(again.headers["location"]).text


def test_conflicting_manifest_rerenders_with_409_and_is_audited(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    admin = users.client("custodian")
    assert _upload(admin, case_number, _manifest_bytes()).status_code == 303

    response = _upload(admin, case_number, _manifest_bytes(expected_sha256="b" * 64))

    assert response.status_code == 409
    assert "A different reference is already registered" in response.text
    assert "Trusted manifests" in response.text
    assert case_number in response.text
    [manifest] = _manifest_rows(app)
    assert manifest["expected_sha256"] == DIGEST
    success, failure = _audit_rows(app, "manifest.register")
    assert success["result"] == "success"
    assert failure["result"] == "failure"
    assert failure["reason"] == "MANIFEST_CONFLICT"
    assert failure["actor_user_id"] == users.admin.id
    assert json.loads(failure["metadata_json"]) == {
        "artifact_filename": "normal-01.json",
        "expected_sha256": "b" * 64,
        "schema_version": "1",
    }


@pytest.mark.parametrize(
    ("content", "filename", "status", "code", "message"),
    [
        (b"{not json", "m.json", 422, "INVALID_MANIFEST", "Invalid manifest JSON or fields."),
        (
            _manifest_bytes(expected_sha256="not-a-digest"),
            "m.json",
            422,
            "INVALID_MANIFEST",
            "Invalid manifest JSON or fields.",
        ),
        (
            _manifest_bytes(artifact_filename="../etc/passwd"),
            "m.json",
            422,
            "INVALID_MANIFEST_FILENAME",
            "Use a plain artifact filename.",
        ),
        (
            _manifest_bytes(artifact_filename="dir\\file.json"),
            "m.json",
            422,
            "INVALID_MANIFEST_FILENAME",
            "Use a plain artifact filename.",
        ),
        (b"", "m.json", 422, "INVALID_MANIFEST", "Choose a non-empty manifest JSON file."),
        (
            _manifest_bytes(),
            "manifest.txt",
            415,
            "UNSUPPORTED_FILE_TYPE",
            "Upload the manifest as a .json file.",
        ),
    ],
)
def test_invalid_uploads_rerender_with_stable_code_and_are_audited(
    app: FastAPI,
    users: Users,
    content: bytes,
    filename: str,
    status: int,
    code: str,
    message: str,
) -> None:
    case_number = _create_case(users.client("owner"))
    admin = users.client("custodian")

    response = _upload(admin, case_number, content, filename=filename)

    assert response.status_code == status
    assert message in response.text
    assert 'role="alert"' in response.text
    assert "Trusted manifests" in response.text
    assert "Traceback" not in response.text
    assert _manifest_rows(app) == []
    [row] = _audit_rows(app, "manifest.register")
    assert row["result"] == "failure"
    assert row["reason"] == code
    assert row["actor_user_id"] == users.admin.id
    # Nothing from an unvalidated manifest reaches the audit log.
    assert row["metadata_json"] is None


def test_upload_without_a_file_is_invalid(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    admin = users.client("custodian")

    response = admin.post(
        f"/cases/{case_number}/manifests",
        data={"csrf_token": csrf_token(admin)},
        follow_redirects=False,
    )

    assert response.status_code == 422
    assert _manifest_rows(app) == []
    assert _audit_rows(app, "manifest.register")[0]["reason"] == "INVALID_MANIFEST"


def test_manifest_at_exactly_64_kib_is_accepted(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    base = _manifest_bytes()
    content = base + b" " * (MAX_MANIFEST_BYTES - len(base))
    assert len(content) == MAX_MANIFEST_BYTES

    response = _upload(users.client("custodian"), case_number, content)

    assert response.status_code == 303
    assert len(_manifest_rows(app)) == 1


def test_manifest_over_64_kib_is_rejected(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    base = _manifest_bytes()
    content = base + b" " * (MAX_MANIFEST_BYTES + 1 - len(base))

    response = _upload(users.client("custodian"), case_number, content)

    assert response.status_code == 422
    assert "at most 64 KiB" in response.text
    assert _manifest_rows(app) == []
    assert _audit_rows(app, "manifest.register")[0]["reason"] == "INVALID_MANIFEST"


def test_much_larger_upload_is_rejected_by_the_capped_read(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))

    response = _upload(users.client("custodian"), case_number, b"[" * (2 * 1024 * 1024))

    assert response.status_code == 422
    assert _manifest_rows(app) == []


def test_manifest_upload_requires_csrf(app: FastAPI, users: Users) -> None:
    case_number = _create_case(users.client("owner"))
    admin = users.client("custodian")

    missing = _upload(admin, case_number, _manifest_bytes(), with_csrf=False)
    wrong = admin.post(
        f"/cases/{case_number}/manifests",
        data={"csrf_token": "not-the-cookie-value"},
        files={"manifest": ("m.json", _manifest_bytes(), "application/json")},
        follow_redirects=False,
    )

    assert missing.status_code == wrong.status_code == 403
    assert "CSRF validation failed" in missing.text
    assert _manifest_rows(app) == []
    assert _audit_rows(app, "manifest.register") == []


def test_analyst_cannot_register_a_manifest_even_on_own_case(app: FastAPI, users: Users) -> None:
    owner = users.client("owner")
    case_number = _create_case(owner)

    response = _upload(owner, case_number, _manifest_bytes())

    assert response.status_code == 403
    assert "You do not have permission" in response.text
    assert _manifest_rows(app) == []
    assert _audit_rows(app, "manifest.register") == []
    [row] = _audit_rows(app, "access.denied")
    assert row["actor_user_id"] == users.owner.id
    assert row["reason"] == "FORBIDDEN"
    assert json.loads(row["metadata_json"]) == {
        "method": "POST",
        "path": f"/cases/{case_number}/manifests",
        "required_role": "admin",
    }


def test_analyst_on_foreign_case_manifest_route_gets_the_same_403(
    app: FastAPI, users: Users
) -> None:
    case_number = _create_case(users.client("owner"))
    other = users.client("other")

    foreign = _upload(other, case_number, _manifest_bytes())
    missing = _upload(other, "ED-missing", _manifest_bytes())

    # The Admin-only check runs first, so case existence is not revealed.
    assert foreign.status_code == missing.status_code == 403
    assert foreign.text == missing.text
    assert len(_audit_rows(app, "access.denied")) == 2


def test_unauthenticated_manifest_upload_is_rejected(app: FastAPI, client: TestClient) -> None:
    response = _upload(client, "ED-anything", _manifest_bytes())

    assert response.status_code == 401
    assert _audit_rows(app, "access.denied") == []


def test_admin_upload_to_missing_case_is_not_found(app: FastAPI, users: Users) -> None:
    response = _upload(users.client("custodian"), "ED-missing", _manifest_bytes())

    assert response.status_code == 404
    assert _manifest_rows(app) == []


# --------------------------------------------------------------------------- CLI path


def test_cli_registration_is_audited_with_actor_cli(
    tmp_path: Path,
    app: FastAPI,
    users: Users,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case_number = _create_case(users.client("owner"))
    manifest = tmp_path / "m.json"
    manifest.write_bytes(_manifest_bytes())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "test")
    monkeypatch.setenv("EVIDENCE_DESK_DATABASE_PATH", str(app.state.settings.database_path))
    monkeypatch.setenv("EVIDENCE_DESK_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    try:
        assert cli.main(["register-manifest", "--case", case_number, str(manifest)]) == 0
        assert cli.main(["register-manifest", "--case", case_number, str(manifest)]) == 0
    finally:
        get_settings.cache_clear()

    output = capsys.readouterr().out
    assert "Manifest registered." in output
    assert "Manifest already registered." in output
    [manifest_row] = _manifest_rows(app)
    assert manifest_row["created_by"] is None
    [row] = _audit_rows(app, "manifest.register")
    assert row["actor_username"] == "cli"
    assert row["actor_user_id"] is None
    assert row["role"] is None
    assert json.loads(row["metadata_json"])["expected_sha256"] == DIGEST
