"""T-final: robustness of the whole app (FR-1, D-09, D-12, D-17, D-18, D-25, D-26, D-31).

Malformed and oversized input, unauthorized requests, repeated submission, safe
failure and restart recovery, each through the real app and the S03 fixtures.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.core.config import Settings
from evidence_desk.main import create_app
from evidence_desk.services.auth import AuthUser
from tests.conftest import TEST_PASSWORD, csrf_token, login
from tests.mandatory.helpers import (
    OUTCOMES,
    count,
    fixture_path,
    manifest_digest,
    register_fixture_manifest,
    rows,
    stored_files,
    upload_fixture,
)
from tests.security.conftest import OwnedCase
from tests.security.helpers import (
    NORMAL_ARTIFACT,
    assert_no_internal_details,
    create_case,
    csrf_headers,
    generated_manifest,
    register,
    request_audits,
    upload,
)

MALFORMED_FIXTURES = (
    "security-malformed",
    "security-not-json",
    "security-wrong-schema",
    "security-empty",
)
GENERIC_500 = "An unexpected error occurred."


def _upload_failure(owned_case: OwnedCase, response: Any) -> str:
    """The single evidence.upload failure audit row of a request, as its reason code."""
    (audit,) = request_audits(owned_case.database, response)
    assert (audit["action"], audit["result"]) == ("evidence.upload", "failure")
    return str(audit["reason"])


def _upload_generated(client: TestClient, owned_case: OwnedCase, payload: bytes) -> Any:
    filename = f"generated-{len(payload)}.json"
    manifest_id = register(
        owned_case.database, owned_case.number, generated_manifest(filename, payload)
    )
    return upload(client, owned_case.number, manifest_id, filename, payload)


def test_tfinal_malformed_input_is_rejected_whole(
    client: TestClient, owned_case: OwnedCase, settings: Settings, evidence: dict[str, Any]
) -> None:
    """
    ID: T-final.1
    Title: Malformed artifacts are rejected whole with stable codes
    Preconditions: A signed-in Analyst owns a new case; the custodian registered the
        trusted manifest of each security fixture, so every file passes the hash check
        and reaches the parser.
    Input: Upload security-malformed (truncated JSON), security-not-json (binary
        bytes), security-wrong-schema (schema_version "2") and security-empty (0 bytes)
        to the same case.
    Expected: Each gets 422 with the outcomes.json code (INVALID_JSON, NOT_UTF8,
        UNSUPPORTED_SCHEMA, EMPTY_FILE) recorded in an evidence.upload failure audit
        row, a safe public message, no events and no stored file; the case keeps no
        verified evidence.
    """
    results = {}
    for fixture_id in MALFORMED_FIXTURES:
        response = upload_fixture(client, owned_case.database, owned_case.number, fixture_id)
        assert response.status_code == 422, fixture_id
        assert_no_internal_details(response)
        reason = _upload_failure(owned_case, response)
        assert reason == OUTCOMES[fixture_id]["expect"]["error_code"], fixture_id
        results[fixture_id] = f"{response.status_code} {reason}"

    statuses = {
        row[0] for row in rows(owned_case.database, "SELECT verification_status FROM evidence")
    }
    assert statuses <= {"rejected"}
    assert count(owned_case.database, "events") == 0
    assert stored_files(settings.upload_dir) == []

    evidence["rejections"] = results
    evidence["verified_evidence"] = 0
    evidence["files_kept"] = 0


def test_tfinal_oversized_input_is_refused(
    client: TestClient, owned_case: OwnedCase, settings: Settings, evidence: dict[str, Any]
) -> None:
    """
    ID: T-final.2
    Title: Oversized uploads and too many events are refused without storing anything
    Preconditions: A signed-in Analyst owns a new case. The inputs are generated in the
        test (D-34) and the custodian registers a matching manifest for each.
    Input: (a) normal-01 padded to 2 MiB + 1 byte; (b) a 3 MiB multipart request;
        (c) a valid artifact with 5,001 events.
    Expected: (a) 413 FILE_TOO_LARGE, audited; (b) 413 before the body is parsed;
        (c) 422 TOO_MANY_EVENTS, audited with a rejected evidence row. No events, no
        verified evidence and no stored or temporary file afterwards.
    """
    limit = settings.max_upload_bytes
    over_by_one = NORMAL_ARTIFACT.read_bytes().ljust(limit + 1, b" ")
    response = _upload_generated(client, owned_case, over_by_one)
    assert response.status_code == 413
    assert _upload_failure(owned_case, response) == "FILE_TOO_LARGE"

    far_over = b" " * (3 * 1024 * 1024)
    streamed = upload(client, owned_case.number, 1, "huge.json", far_over)
    assert streamed.status_code == 413
    assert "FILE_TOO_LARGE" in streamed.text
    assert_no_internal_details(streamed)

    event = {"type": "visit", "timestamp": "2026-11-02T09:15:00Z", "url": "https://example.org/"}
    too_many = json.dumps(
        {"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": [event] * 5001}
    ).encode()
    assert len(too_many) < limit
    counted = _upload_generated(client, owned_case, too_many)
    assert counted.status_code == 422
    assert _upload_failure(owned_case, counted) == "TOO_MANY_EVENTS"

    statuses = [
        row[0] for row in rows(owned_case.database, "SELECT verification_status FROM evidence")
    ]
    assert statuses == ["rejected"]
    assert count(owned_case.database, "events") == 0
    assert stored_files(settings.upload_dir) == []

    evidence["limit_plus_one"] = f"{len(over_by_one)} bytes -> 413 FILE_TOO_LARGE (audited)"
    evidence["three_mib_request"] = "413 before the form is parsed"
    evidence["5001_events"] = "422 TOO_MANY_EVENTS (audited, rejected row)"
    evidence["files_kept"] = 0


def test_tfinal_unauthorized_requests_are_refused(
    app: FastAPI,
    client: TestClient,
    owned_case: OwnedCase,
    create_user: Callable[..., AuthUser],
    evidence: dict[str, Any],
) -> None:
    """
    ID: T-final.3
    Title: Unauthorized upload attempts are refused and the case stays untouched
    Preconditions: An Analyst owns a case with normal-01's manifest registered; a
        second Analyst exists.
    Input: POST /cases/{n}/evidence with a valid artifact (a) with no session, (b) as
        the other Analyst, (c) as the owner without a CSRF token.
    Expected: (a) 401 AUTH_REQUIRED with no audit row (application.md §1); (b) 404
        NOT_FOUND audited as access.denied with required_role owner; (c) 403
        CSRF_FAILED audited as csrf.rejected. No evidence is stored.
    """
    manifest_id = register_fixture_manifest(
        owned_case.database, owned_case.number, "normal-01-student"
    )
    payload = NORMAL_ARTIFACT.read_bytes()

    anonymous = TestClient(app)
    csrf_token(anonymous)
    denied_anonymous = upload(anonymous, owned_case.number, manifest_id, "a.json", payload)
    assert denied_anonymous.status_code == 401
    assert request_audits(owned_case.database, denied_anonymous) == []

    no_csrf = client.post(
        f"/cases/{owned_case.number}/evidence",
        data={"manifest_id": str(manifest_id)},
        files={"artifact": (NORMAL_ARTIFACT.name, payload, "application/json")},
        follow_redirects=False,
    )
    assert no_csrf.status_code == 403
    (csrf_row,) = request_audits(owned_case.database, no_csrf)
    assert (csrf_row["action"], csrf_row["reason"]) == ("csrf.rejected", "CSRF_FAILED")

    other = create_user(username="other-analyst", role="analyst")
    assert login(client, username=other.username).status_code == 303
    foreign = upload(client, owned_case.number, manifest_id, NORMAL_ARTIFACT.name, payload)
    assert foreign.status_code == 404
    assert_no_internal_details(foreign)
    (denied,) = request_audits(owned_case.database, foreign)
    assert (denied["action"], denied["reason"], denied["actor_username"]) == (
        "access.denied",
        "NOT_FOUND",
        "other-analyst",
    )
    assert json.loads(denied["metadata_json"])["required_role"] == "owner"
    assert count(owned_case.database, "evidence") == 0

    evidence["anonymous"] = "401 AUTH_REQUIRED, not audited"
    evidence["other_analyst"] = "404 NOT_FOUND, access.denied (required_role=owner)"
    evidence["missing_csrf"] = "403 CSRF_FAILED, csrf.rejected"
    evidence["evidence_rows"] = 0


def test_tfinal_repeated_submission(
    client: TestClient, owned_case: OwnedCase, settings: Settings, evidence: dict[str, Any]
) -> None:
    """
    ID: T-final.4
    Title: A second upload is refused, while a rejected upload does not use up the case
    Preconditions: A signed-in Analyst owns two new cases. Case A has normal-01's
        manifest; case B has adverse-01's manifest.
    Input: Case A: upload normal-01, then upload it again. Case B: upload
        security-tampered (rejected), then the genuine adverse-01.
    Expected: Case A: the first upload is verified and the repeat gets 409
        EVIDENCE_ALREADY_VERIFIED (audited) with still one evidence row, one analysis and
        one stored file. Case B: HASH_MISMATCH, then the genuine file is verified (D-17).
    """
    first = upload_fixture(client, owned_case.database, owned_case.number, "normal-01-student")
    assert first.status_code == 303
    (manifest,) = rows(owned_case.database, "SELECT id FROM manifests")
    repeated = upload(
        client,
        owned_case.number,
        manifest["id"],
        NORMAL_ARTIFACT.name,
        NORMAL_ARTIFACT.read_bytes(),
    )
    assert repeated.status_code == 409
    assert _upload_failure(owned_case, repeated) == "EVIDENCE_ALREADY_VERIFIED"
    case_a = rows(
        owned_case.database,
        """SELECT verification_status FROM evidence JOIN cases ON cases.id = evidence.case_id
           WHERE case_number = ?""",
        owned_case.number,
    )
    assert [row[0] for row in case_a] == ["verified"]
    assert count(owned_case.database, "analysis_results") == 1
    assert len(stored_files(settings.upload_dir)) == 1

    case_b = create_case(client, "Re-upload after rejection")
    manifest_b = register_fixture_manifest(owned_case.database, case_b, "security-tampered")
    tampered = fixture_path("security-tampered").read_bytes()
    rejected = upload(client, case_b, manifest_b, "security-tampered.json", tampered)
    assert rejected.status_code == 422
    assert _upload_failure(owned_case, rejected) == "HASH_MISMATCH"
    genuine_path = fixture_path("adverse-01-credential-tools")
    genuine = upload(client, case_b, manifest_b, genuine_path.name, genuine_path.read_bytes())
    assert genuine.status_code == 303
    statuses_b = rows(
        owned_case.database,
        """SELECT verification_status FROM evidence JOIN cases ON cases.id = evidence.case_id
           WHERE case_number = ? ORDER BY evidence.id""",
        case_b,
    )
    assert [row[0] for row in statuses_b] == ["rejected", "verified"]
    assert len(stored_files(settings.upload_dir)) == 2

    evidence["case_a"] = "303 verified, then 409 EVIDENCE_ALREADY_VERIFIED; 1 evidence, 1 analysis"
    evidence["case_b"] = "422 HASH_MISMATCH, then 303 verified"
    evidence["stored_files"] = 2


def test_tfinal_safe_failure(
    app: FastAPI,
    client: TestClient,
    owned_case: OwnedCase,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    evidence: dict[str, Any],
) -> None:
    """
    ID: T-final.5
    Title: An unexpected failure returns a generic 500 and leaves no partial state
    Preconditions: A signed-in Analyst owns a new case with normal-01's manifest
        registered. A database error (message carrying a file path and SQL) is injected
        while the intake transaction writes events; separately the database connection
        of /healthz is made to fail.
    Input: Upload normal-01 during the injected failure; GET /healthz while the database
        is unavailable; then upload normal-01 again with the fault removed.
    Expected: The upload gets 500 with the generic HTML message and no path, SQL or
        exception name; the transaction is rolled back (no evidence, events or analysis,
        case still open, no stored or temporary file). /healthz returns the JSON body
        {code: INTERNAL_ERROR, generic message, request_id}. The retry is verified.
    """
    manifest_id = register_fixture_manifest(
        owned_case.database, owned_case.number, "normal-01-student"
    )
    # A message that carries a file path and SQL, which must never reach the client.
    detail = f"disk I/O error at {settings.database_path}: INSERT INTO events (url) VALUES (?)"  # noqa: S608

    def failing_insert(*_args: object, **_kwargs: object) -> None:
        raise sqlite3.OperationalError(detail)

    monkeypatch.setattr("evidence_desk.services.intake.insert_events", failing_insert)
    unsafe_client = TestClient(app, raise_server_exceptions=False, cookies=client.cookies)
    payload = NORMAL_ARTIFACT.read_bytes()
    failed = upload(unsafe_client, owned_case.number, manifest_id, NORMAL_ARTIFACT.name, payload)

    assert failed.status_code == 500
    assert failed.headers["content-type"].startswith("text/html")
    assert GENERIC_500 in failed.text
    assert detail not in failed.text
    assert "OperationalError" not in failed.text
    assert_no_internal_details(failed)
    for table in ("evidence", "events", "skipped_records", "analysis_results"):
        assert count(owned_case.database, table) == 0, table
    (case,) = rows(owned_case.database, "SELECT status FROM cases")
    assert case["status"] == "open"
    assert stored_files(settings.upload_dir) == []
    monkeypatch.undo()

    database = app.state.database

    def unavailable() -> None:
        raise sqlite3.OperationalError(detail)

    monkeypatch.setattr(database, "connect", unavailable)
    health = unsafe_client.get("/healthz", headers={"X-Request-ID": "tfinal-safe-failure"})
    monkeypatch.undo()
    assert health.status_code == 500
    assert health.json() == {
        "code": "INTERNAL_ERROR",
        "message": GENERIC_500,
        "request_id": "tfinal-safe-failure",
    }

    retry = upload(client, owned_case.number, manifest_id, NORMAL_ARTIFACT.name, payload)
    assert retry.status_code == 303
    assert len(stored_files(settings.upload_dir)) == 1

    evidence["upload_during_fault"] = "500 generic HTML page, no path/SQL/exception name"
    evidence["rolled_back"] = "0 evidence, 0 events, 0 analysis, case open, 0 files"
    evidence["json_route"] = health.json()
    evidence["retry"] = "303 verified"


def _snapshot(database_path: Path) -> dict[str, Any]:
    connection = sqlite3.connect(database_path)
    try:
        return {
            table: connection.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()  # noqa: S608
            for table in (
                "audit_events",
                "cases",
                "evidence",
                "events",
                "skipped_records",
                "analysis_results",
                "rule_matches",
                "notes",
                "reports",
            )
        }
    finally:
        connection.close()


def test_tfinal_restart_recovery(settings: Settings, evidence: dict[str, Any]) -> None:
    """
    ID: T-final.6
    Title: A restart keeps data, notes, results, audit rows and sessions, and resets
        the rate limiter
    Preconditions: App instance 1 runs on a database and upload directory. The owning
        Analyst uploaded adverse-01, added a note and exported the report; a tampered
        upload was rejected in a second case; five failed logins have locked the
        Analyst's sign-in; a crash left an orphaned temporary upload file.
    Input: Stop instance 1 and start instance 2 with the same settings (same database
        and upload directory). Reuse the Analyst's session cookie, open the case, export
        the report again and sign in from a new client.
    Expected: Every stored row (cases, evidence, events, skipped records, results, rule
        matches, notes, reports, audit) is unchanged; the stored artifact still matches
        its manifest digest; the orphaned temporary file is removed (D-18); the old
        session cookie still works (sessions are stored server-side); the new report has
        the same SHA-256; the sign-in that was locked (429) now succeeds (D-26).
    """
    first_app = create_app(settings)
    with TestClient(first_app) as before:
        owner = first_app.state.auth_service.create_user(
            username="owner", password=TEST_PASSWORD, role="analyst"
        )
        assert login(before, username=owner.username).status_code == 303
        case_number = create_case(before, "Restart recovery case")
        database = first_app.state.database
        assert (
            upload_fixture(before, database, case_number, "adverse-01-credential-tools").status_code
            == 303
        )
        note_body = "Restart check: note written before the restart."
        note = before.post(
            f"/cases/{case_number}/notes",
            data={"body": note_body},
            headers=csrf_headers(before),
            follow_redirects=False,
        )
        assert note.status_code == 303
        report_before = before.get(f"/cases/{case_number}/report")
        assert report_before.status_code == 200

        other_case = create_case(before, "Rejected before restart")
        manifest_id = register_fixture_manifest(database, other_case, "security-tampered")
        tampered = fixture_path("security-tampered").read_bytes()
        assert upload(before, other_case, manifest_id, "t.json", tampered).status_code == 422

        locked = TestClient(first_app)
        for _ in range(5):
            assert (
                login(locked, username=owner.username, password="wrong-password").status_code == 401
            )
        assert login(locked, username=owner.username).status_code == 429

        session_cookies = before.cookies

    orphan = settings.upload_dir / ".tmp" / f"{uuid4()}.part"
    orphan.write_bytes(b"partial upload left by a crash")
    snapshot_before = _snapshot(settings.database_path)
    files_before = stored_files(settings.upload_dir)

    second_app = create_app(settings)
    with TestClient(second_app, cookies=session_cookies) as after:
        assert _snapshot(settings.database_path) == snapshot_before
        assert not orphan.exists()
        (artifact,) = [path for path in files_before if path != orphan]
        assert stored_files(settings.upload_dir) == [artifact]
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == manifest_digest(
            "adverse-01-credential-tools"
        )

        me = after.get("/api/me")
        assert me.status_code == 200
        assert me.json()["username"] == owner.username
        case_page = after.get(f"/cases/{case_number}")
        assert case_page.status_code == 200
        assert note_body in case_page.text
        report_after = after.get(f"/cases/{case_number}/report")
        assert report_after.status_code == 200
        assert (
            hashlib.sha256(report_after.content).hexdigest()
            == hashlib.sha256(report_before.content).hexdigest()
        )

        fresh = TestClient(second_app)
        assert login(fresh, username=owner.username).status_code == 303

    evidence["rows_unchanged"] = {table: len(values) for table, values in snapshot_before.items()}
    evidence["orphan_temp_removed"] = True
    evidence["artifact_sha256_matches_manifest"] = True
    evidence["session_cookie_after_restart"] = "200 /api/me and case page with note"
    evidence["report_sha256_equal_across_restart"] = True
    evidence["login_before_restart"] = 429
    evidence["login_after_restart"] = 303
