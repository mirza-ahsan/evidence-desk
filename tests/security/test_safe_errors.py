"""Exercise the Web/API error codes in application.md §3 through HTTP."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.api.deps import get_database
from evidence_desk.core.config import Settings
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.settings import ThresholdService
from evidence_desk.web.routes.admin import get_threshold_service
from tests.conftest import TEST_PASSWORD, login
from tests.security.conftest import OwnedCase
from tests.security.helpers import (
    FIXTURES,
    NORMAL_ARTIFACT,
    assert_no_internal_details,
    create_case,
    csrf_headers,
    generated_manifest,
    manifest_bytes,
    register,
    request_audits,
    threshold_token,
    upload,
)


def assert_html_error(response: Response, status: int, message: str) -> None:
    # HTML callers get the public message and status; audit rows carry the code
    # for audited failures. JSON callers get the explicit code in the payload.
    assert response.status_code == status
    assert response.headers["content-type"].startswith("text/html")
    assert message in unescape(response.text)
    assert_no_internal_details(response)


def assert_json_error(response: Response, status: int, code: str, message: str) -> None:
    assert response.status_code == status
    assert response.headers["content-type"].startswith("application/json")
    request_id = response.headers["X-Request-ID"]
    assert request_id
    assert response.json() == {"code": code, "message": message, "request_id": request_id}
    assert_no_internal_details(response)


@pytest.mark.parametrize(
    ("path", "status", "code", "message"),
    [
        ("/api/me", 401, "AUTH_REQUIRED", "Authentication required"),
        ("/api/unknown", 404, "NOT_FOUND", "Not Found"),
    ],
)
def test_json_errors_are_stable(
    client: TestClient, path: str, status: int, code: str, message: str
) -> None:
    """Input: no session or unknown API route. Expected: §3 JSON error envelope. Threat: TH-16."""
    assert_json_error(client.get(path), status, code, message)


@pytest.mark.parametrize(
    ("path", "status", "message"),
    [
        ("/cases", 401, "Authentication required"),
        ("/no-such-page", 404, "Not Found"),
    ],
    ids=["AUTH_REQUIRED", "NOT_FOUND"],
)
def test_html_errors_are_generic(client: TestClient, path: str, status: int, message: str) -> None:
    """Input: anonymous case listing or nonexistent HTML route.

    Expected: generic 401 or 404, respectively. Threat: TH-16.
    """
    assert_html_error(client.get(path), status, message)


def test_bad_form_uses_validation_failed(client: TestClient) -> None:
    """Input: login form missing the password field. Expected: generic 400. Threat: TH-16."""
    client.get("/login")
    response = client.post("/login", data={"username": "owner"}, headers=csrf_headers(client))
    assert_html_error(response, 400, "The request could not be validated.")


@pytest.mark.parametrize(
    ("path", "data", "message"),
    [
        ("/cases", {"title": " "}, "Enter a title with 1 to 200 printable characters."),
        (
            "/cases/{number}/notes",
            {"body": " "},
            "Enter a note of 1 to 2,000 characters of plain text.",
        ),
    ],
    ids=["INVALID_CASE_TITLE", "INVALID_NOTE"],
)
def test_bad_case_input_gets_a_fixed_public_message(
    client: TestClient, owned_case: OwnedCase, path: str, data: dict[str, str], message: str
) -> None:
    """Input: whitespace-only title or note. Expected: generic 422 message. Threat: TH-16."""
    response = client.post(
        path.format(number=owned_case.number), data=data, headers=csrf_headers(client)
    )
    assert_html_error(response, 422, message)


def test_missing_and_foreign_cases_have_the_same_public_error(
    client: TestClient, owned_case: OwnedCase, create_user: Callable[..., AuthUser]
) -> None:
    """Input: nonexistent and foreign case numbers. Expected: identical 404s and
    NOT_FOUND in both audit rows. Threats: TH-03, TH-16.
    """
    other = create_user(username="other-owner", role="analyst")
    assert login(client, username=other.username).status_code == 303
    foreign_number = create_case(client)
    assert login(client, username=owned_case.owner.username).status_code == 303

    missing, foreign = [client.get(f"/cases/{number}") for number in ("ED-missing", foreign_number)]
    for response in (missing, foreign):
        assert_html_error(response, 404, "Case not found")
        (row,) = request_audits(owned_case.database, response)
        assert (row["action"], row["reason"]) == ("access.denied", "NOT_FOUND")
    assert missing.text == foreign.text


def test_role_and_csrf_failures_use_safe_messages(
    client: TestClient, owned_case: OwnedCase
) -> None:
    """Input: Analyst requests Admin view, then submits a note with no token.

    Expected: generic 403 FORBIDDEN and 403 CSRF_FAILED, each audited. Threats: TH-01, TH-04, TH-16.
    """
    forbidden = client.get("/admin/settings")
    csrf = client.post(f"/cases/{owned_case.number}/notes", data={"body": "unsubmitted note"})
    assert_html_error(forbidden, 403, "You do not have permission to perform this action")
    assert_html_error(csrf, 403, "CSRF validation failed")
    for response, code in ((forbidden, "FORBIDDEN"), (csrf, "CSRF_FAILED")):
        (row,) = request_audits(owned_case.database, response)
        assert row["reason"] == code


def test_failed_login_and_login_rate_limit_are_safe(client: TestClient, app: FastAPI) -> None:
    """Input: six sign-ins with the same unknown username and test password.

    Expected: five generic 401s followed by audited 429 RATE_LIMITED. Threats: TH-05, TH-06, TH-16.
    """
    for _ in range(5):
        response = login(client, username="unknown-safe-error-user", password=TEST_PASSWORD)
        assert_html_error(response, 401, "Invalid username or password.")

    response = login(client, username="unknown-safe-error-user", password=TEST_PASSWORD)
    assert_html_error(response, 429, "Too many attempts. Please wait and try again.")
    (row,) = request_audits(app.state.database, response)
    assert (row["action"], row["reason"]) == ("auth.rate_limited", "RATE_LIMITED")


@pytest.mark.parametrize(
    ("code", "status", "message"),
    [
        ("INVALID_MANIFEST", 422, "Invalid manifest JSON or fields."),
        ("INVALID_MANIFEST_FILENAME", 422, "Use a plain artifact filename."),
        ("UNSUPPORTED_FILE_TYPE", 415, "Upload the manifest as a .json file."),
        (
            "MANIFEST_CONFLICT",
            409,
            "A different reference is already registered for this case and filename.",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) and value.isupper() else None,
)
def test_manifest_errors_use_safe_messages(
    client: TestClient,
    owned_case: OwnedCase,
    create_user: Callable[..., AuthUser],
    code: str,
    status: int,
    message: str,
) -> None:
    """Input: malformed manifest, path-like artifact name, wrong extension or digest conflict.

    Expected: the §3 status and generic HTML message, with the code in the audit.
    Threats: TH-10, TH-16, TH-20.
    """
    admin = create_user()
    assert login(client, username=admin.username).status_code == 303
    filename = "manifest.json"
    if code == "INVALID_MANIFEST":
        payload = b"not a manifest"
    elif code == "INVALID_MANIFEST_FILENAME":
        payload = generated_manifest("../../synthetic-artifact.json", b"{}")
    else:
        payload = generated_manifest("artifact.json", b"[]")
        if code == "UNSUPPORTED_FILE_TYPE":
            filename = "manifest.txt"
        else:
            register(
                owned_case.database, owned_case.number, generated_manifest("artifact.json", b"{}")
            )

    response = client.post(
        f"/cases/{owned_case.number}/manifests",
        files={"manifest": (filename, payload, "application/json")},
        headers=csrf_headers(client),
    )
    assert_html_error(response, status, message)
    (row,) = request_audits(owned_case.database, response)
    assert (row["action"], row["reason"]) == ("manifest.register", code)


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("INVALID_JSON", "The artifact file is not valid JSON."),
        ("INVALID_STRUCTURE", "The artifact structure is invalid."),
        ("UNSUPPORTED_SCHEMA", "The artifact format or schema version is not supported."),
        ("TOO_MANY_EVENTS", "The artifact has more than 5,000 events."),
        ("HASH_MISMATCH", "The artifact's SHA-256 does not match the chosen manifest."),
    ],
)
def test_artifact_rejection_errors_use_safe_messages(
    client: TestClient, owned_case: OwnedCase, code: str, message: str
) -> None:
    """Input: malformed, unsupported, over-event-limit or tampered artifact.

    Expected: generic 422 with contract code in the audit. Threats: TH-08, TH-09, TH-16.
    """
    security = FIXTURES / "security"
    filename = "artifact.json"
    if code == "HASH_MISMATCH":
        artifact = security / "security-tampered.json"
        expected = FIXTURES / "adverse" / "adverse-01-credential-tools.json"
        payload, manifest = artifact.read_bytes(), manifest_bytes(expected)
    elif code in {"INVALID_JSON", "UNSUPPORTED_SCHEMA"}:
        stem = "security-malformed" if code == "INVALID_JSON" else "security-wrong-schema"
        artifact = security / f"{stem}.json"
        payload, manifest = artifact.read_bytes(), manifest_bytes(artifact)
    else:
        payload = (
            b"[]"
            if code == "INVALID_STRUCTURE"
            else json.dumps(
                {
                    "format": "evidencedesk.browser-artifact",
                    "schema_version": "1",
                    "events": [None] * 5001,
                }
            ).encode()
        )
        manifest = generated_manifest(filename, payload)

    manifest_id = register(owned_case.database, owned_case.number, manifest)
    response = upload(client, owned_case.number, manifest_id, filename, payload)
    assert_html_error(response, 422, message)
    (row,) = request_audits(owned_case.database, response)
    assert (row["action"], row["reason"]) == ("evidence.upload", code)


@pytest.mark.parametrize(
    ("code", "status", "message"),
    [
        ("FILE_TOO_LARGE", 413, "The artifact must be at most 2 MiB."),
        ("EMPTY_FILE", 422, "The artifact file is empty."),
        ("NOT_UTF8", 422, "The artifact file is not valid UTF-8."),
        ("EVIDENCE_ALREADY_VERIFIED", 409, "This case already has verified evidence."),
        ("MANIFEST_REQUIRED", 422, "Choose one of this case's registered manifests."),
    ],
)
def test_other_intake_errors_use_safe_messages(
    client: TestClient,
    owned_case: OwnedCase,
    settings: Settings,
    code: str,
    status: int,
    message: str,
) -> None:
    """Input: a size, encoding, evidence slot or manifest selection failure.

    Expected: the fixed public intake message and audited §3 code. Threats: TH-07, TH-08,
    TH-10, TH-16.
    """
    match code:
        case "FILE_TOO_LARGE":
            payload = b" " * (settings.max_upload_bytes + 1)
        case "EMPTY_FILE":
            payload = b""
        case "NOT_UTF8":
            payload = bytes([255])
        case _:
            payload = NORMAL_ARTIFACT.read_bytes()
    filename = NORMAL_ARTIFACT.name
    manifest_id = register(
        owned_case.database, owned_case.number, generated_manifest(filename, payload)
    )
    if code == "EVIDENCE_ALREADY_VERIFIED":
        first = upload(client, owned_case.number, manifest_id, filename, payload)
        assert first.status_code == 303
    elif code == "MANIFEST_REQUIRED":
        manifest_id = 0

    response = upload(client, owned_case.number, manifest_id, filename, payload)
    assert_html_error(response, status, message)
    (row,) = request_audits(owned_case.database, response)
    assert (row["action"], row["reason"]) == ("evidence.upload", code)


@pytest.fixture
def admin_session(client: TestClient, create_user: Callable[..., AuthUser]) -> AuthUser:
    admin = create_user()
    assert login(client, username=admin.username).status_code == 303
    return admin


@pytest.mark.usefixtures("admin_session")
def test_invalid_threshold_is_safe(client: TestClient) -> None:
    """Input: threshold above the allowed range.

    Expected: safe 422 INVALID_THRESHOLD. Threats: TH-14, TH-16.
    """
    response = client.post(
        "/admin/settings/threshold/review", data={"threshold": "51"}, headers=csrf_headers(client)
    )
    assert_html_error(response, 422, "Enter a whole number from 1 to 50.")


@pytest.mark.usefixtures("admin_session")
@pytest.mark.parametrize(
    ("code", "status", "message"),
    [
        ("CONFIRMATION_EXPIRED", 409, "This confirmation has expired. Review the change again."),
        ("STALE_CONFIRMATION", 409, "The threshold changed after this confirmation was issued."),
        ("FORBIDDEN", 403, "This confirmation is not valid."),
    ],
)
def test_confirmation_errors_are_safe(
    app: FastAPI, client: TestClient, settings: Settings, code: str, status: int, message: str
) -> None:
    """Input: expired, replayed or invalid confirmation token. Expected: fixed
    status and safe message with an audited §3 code. Threats: TH-14, TH-16.
    """
    now = datetime(2026, 11, 29, tzinfo=UTC)
    service = ThresholdService(
        app.state.database, settings.secret_key.get_secret_value(), clock=lambda: now
    )
    app.dependency_overrides[get_threshold_service] = lambda: service
    token = threshold_token(client)
    path = "/admin/settings/threshold/confirm"
    headers = csrf_headers(client)
    data = {"token": token, "decision": "confirm"}
    if code == "CONFIRMATION_EXPIRED":
        now += timedelta(minutes=5)
    elif code == "STALE_CONFIRMATION":
        assert (
            client.post(path, data=data, headers=headers, follow_redirects=False).status_code == 303
        )
    else:
        data["token"] = "invalid-confirmation"

    response = client.post(path, data=data, headers=headers)
    assert_html_error(response, status, message)
    assert token not in response.text
    (row,) = request_audits(app.state.database, response)
    assert (row["action"], row["result"], row["reason"]) == (
        "config.threshold.change",
        "failure",
        code,
    )


@pytest.mark.parametrize("path", ["/healthz", "/cases"])
def test_unhandled_database_error_is_safe_and_has_security_headers(
    app: FastAPI, client: TestClient, owned_case: OwnedCase, settings: Settings, path: str
) -> None:
    """Input: unexpected database exception on JSON and HTML routes.

    Expected: generic 500 INTERNAL_ERROR and all browser security headers.
    Threats: TH-04, TH-16.
    """
    sql = "SELECT synthetic_private_column FROM synthetic_private_table"
    filename = str(settings.database_path)

    def unavailable() -> None:
        raise sqlite3.OperationalError(f"{filename}: {sql}")

    app.dependency_overrides[get_database] = unavailable
    error_client = TestClient(app, raise_server_exceptions=False, cookies=client.cookies)
    with error_client:
        response = error_client.get(path, headers={"X-Request-ID": "safe-error-test"})
    generic_message = "An unexpected error occurred."
    if path == "/healthz":
        assert_json_error(response, 500, "INTERNAL_ERROR", generic_message)
    else:
        assert_html_error(response, 500, generic_message)
    assert response.headers["X-Request-ID"] == "safe-error-test"
    assert sql not in response.text
    assert filename not in response.text
    assert "OperationalError" not in response.text
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
