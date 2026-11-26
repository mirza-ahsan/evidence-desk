"""Check the audit table and application logs after a realistic session."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from evidence_desk.core.config import Settings
from evidence_desk.services.auth import AuthUser
from tests.conftest import TEST_PASSWORD, login
from tests.security.conftest import OwnedCase
from tests.security.helpers import (
    NORMAL_ARTIFACT,
    csrf_headers,
    manifest_bytes,
    register,
    threshold_token,
    upload,
)


def test_session_keeps_sensitive_values_out_of_audit_and_logs(
    client: TestClient,
    owned_case: OwnedCase,
    settings: Settings,
    create_user: Callable[..., AuthUser],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Input: failed/successful login, fixture upload, secret-like note, confirmed
    threshold change and a CSRF failure. Expected: audited actions and request logs
    contain none of the submitted secrets or artifact URLs. Threat: TH-15.
    """
    admin = create_user()
    note = "PRIVATE_NOTE_SYNTHETIC api_key=example-5f5b0d696da4"
    path = f"/cases/{owned_case.number}/notes"
    manifest = register(owned_case.database, owned_case.number, manifest_bytes(NORMAL_ARTIFACT))
    payload = NORMAL_ARTIFACT.read_bytes()
    urls = {event["url"] for event in json.loads(payload)["events"]}
    assert urls

    with caplog.at_level(logging.INFO, logger="evidence_desk"):
        failed = login(client, username="unknown-redaction-user", password=TEST_PASSWORD)
        signed_in = login(client, username=owned_case.owner.username, password=TEST_PASSWORD)
        assert (failed.status_code, signed_in.status_code) == (401, 303)
        session = client.cookies[settings.session_cookie_name]
        csrf = client.cookies[settings.csrf_cookie_name]
        uploaded = upload(client, owned_case.number, manifest, NORMAL_ARTIFACT.name, payload)
        added = client.post(
            path, data={"body": note}, headers=csrf_headers(client), follow_redirects=False
        )
        assert (uploaded.status_code, added.status_code) == (303, 303)

        admin_login = login(client, username=admin.username)
        assert admin_login.status_code == 303
        admin_session = client.cookies[settings.session_cookie_name]
        confirmation = threshold_token(client)
        changed = client.post(
            "/admin/settings/threshold/confirm",
            data={"token": confirmation, "decision": "confirm"},
            headers=csrf_headers(client),
            follow_redirects=False,
        )
        csrf_failure = client.post("/logout", headers={"X-CSRF-Token": f"wrong-{csrf}"})
        assert (changed.status_code, csrf_failure.status_code) == (303, 403)

    with owned_case.database.connect() as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
    outcomes = [
        ("auth.login", "failure"),
        ("auth.login", "success"),
        ("evidence.upload", "success"),
        ("analysis.run", "success"),
        ("note.create", "success"),
        ("auth.login", "success"),
        ("config.threshold.change", "success"),
        ("csrf.rejected", "denied"),
    ]
    requests = (failed, signed_in, uploaded, added, admin_login, changed, csrf_failure)
    request_ids = [response.headers["X-Request-ID"] for response in requests]
    assert [
        (row["action"], row["result"]) for row in rows if row["correlation_id"] in request_ids
    ] == outcomes
    for request_id in request_ids:
        assert any(
            record.name == "evidence_desk.http"
            and f"request_id={request_id}" in record.getMessage()
            for record in caplog.records
        )

    secrets = {
        "password": TEST_PASSWORD,
        "Analyst session cookie": session,
        "Admin session cookie": admin_session,
        "CSRF token": csrf,
        "secret key": settings.secret_key.get_secret_value(),
        "note body": note,
        "threshold confirmation token": confirmation,
        **{f"artifact URL {index}": url for index, url in enumerate(sorted(urls), start=1)},
    }
    for label, value in secrets.items():
        assert value, f"Empty redaction probe for {label}"
        for row in rows:
            for column, content in dict(row).items():
                assert value not in str(content), (
                    f"{label} present in audit row {row['id']}, column {column}"
                )
        assert value not in caplog.text, f"{label} present in application logs"
