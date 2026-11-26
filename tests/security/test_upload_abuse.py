"""Evidence upload misuse with trusted fixture digests and generated inputs."""

from __future__ import annotations

from uuid import UUID

import anyio
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response
from starlette.types import Message, Scope

from evidence_desk.core.config import Settings
from tests.security.conftest import OwnedCase
from tests.security.helpers import (
    FIXTURES,
    NORMAL_ARTIFACT,
    assert_no_internal_details,
    create_case,
    generated_manifest,
    manifest_bytes,
    register,
    request_audits,
    upload,
)


@pytest.fixture
def normal_manifest(owned_case: OwnedCase) -> int:
    return register(owned_case.database, owned_case.number, manifest_bytes(NORMAL_ARTIFACT))


def assert_failed_upload(
    case: OwnedCase,
    settings: Settings,
    response: Response,
    status: int,
    reason: str,
    *,
    rejected_row: bool = False,
) -> None:
    assert response.status_code == status
    assert_no_internal_details(response)
    (audit,) = request_audits(case.database, response)
    assert (audit["action"], audit["result"], audit["reason"]) == (
        "evidence.upload",
        "failure",
        reason,
    )
    assert (audit["actor_user_id"], audit["target"]) == (case.owner.id, case.number)
    with case.database.connect() as conn:
        assert [row[0] for row in conn.execute("SELECT verification_status FROM evidence")] == (
            ["rejected"] if rejected_row else []
        )
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert not [path for path in settings.upload_dir.rglob("*") if path.is_file()]


def upload_generated(client: TestClient, case: OwnedCase, payload: bytes) -> Response:
    filename = "generated.json"
    manifest = register(case.database, case.number, generated_manifest(filename, payload))
    return upload(client, case.number, manifest, filename, payload)


def test_one_byte_over_artifact_limit(
    client: TestClient, owned_case: OwnedCase, settings: Settings
) -> None:
    """Input: artifact one byte over the limit, within multipart overhead.

    Expected: 413 FILE_TOO_LARGE, audit, no evidence or file. Threat: TH-07.
    """
    payload = NORMAL_ARTIFACT.read_bytes().ljust(settings.max_upload_bytes + 1, b" ")
    response = upload_generated(client, owned_case, payload)
    assert_failed_upload(owned_case, settings, response, 413, "FILE_TOO_LARGE")


def test_artifact_at_exact_limit(
    client: TestClient, owned_case: OwnedCase, settings: Settings
) -> None:
    """Input: valid fixture padded to the limit. Expected: verified upload. Threat: TH-07."""
    payload = NORMAL_ARTIFACT.read_bytes().ljust(settings.max_upload_bytes, b" ")
    response = upload_generated(client, owned_case, payload)

    assert response.status_code == 303
    assert [
        (row["action"], row["result"]) for row in request_audits(owned_case.database, response)
    ] == [
        ("evidence.upload", "success"),
        ("analysis.run", "success"),
    ]
    with owned_case.database.connect() as conn:
        (evidence,) = conn.execute("SELECT * FROM evidence").fetchall()
    assert evidence["verification_status"] == "verified"
    assert (
        settings.upload_dir / evidence["stored_filename"]
    ).stat().st_size == settings.max_upload_bytes


def test_empty_artifact(client: TestClient, owned_case: OwnedCase, settings: Settings) -> None:
    """Input: empty fixture with its manifest. Expected: audited 422 EMPTY_FILE. Threat: TH-08."""
    artifact = FIXTURES / "security" / "security-empty.json"
    manifest = register(owned_case.database, owned_case.number, manifest_bytes(artifact))
    response = upload(client, owned_case.number, manifest, artifact.name, artifact.read_bytes())
    assert_failed_upload(owned_case, settings, response, 422, "EMPTY_FILE")


def test_wrong_extension(
    client: TestClient, owned_case: OwnedCase, settings: Settings, normal_manifest: int
) -> None:
    """Input: valid JSON bytes named artifact.json.txt. Expected: audited 415. Threat: TH-07."""
    response = upload(
        client,
        owned_case.number,
        normal_manifest,
        "artifact.json.txt",
        NORMAL_ARTIFACT.read_bytes(),
    )
    assert_failed_upload(owned_case, settings, response, 415, "UNSUPPORTED_FILE_TYPE")


@pytest.mark.parametrize("filename", ["../../artifact.json", r"..\..\artifact.json"])
def test_path_like_artifact_filename_uses_safe_storage_name(
    client: TestClient,
    owned_case: OwnedCase,
    settings: Settings,
    normal_manifest: int,
    filename: str,
) -> None:
    """Input: path-like upload name. Expected: only the basename is displayed and
    bytes land in a server-named file in the upload directory. Threat: TH-20.
    """
    payload = NORMAL_ARTIFACT.read_bytes()
    response = upload(client, owned_case.number, normal_manifest, filename, payload)

    assert response.status_code == 303
    with owned_case.database.connect() as conn:
        (row,) = conn.execute("SELECT original_filename, stored_filename FROM evidence").fetchall()
    assert row["original_filename"] == "artifact.json"
    stored = settings.upload_dir / row["stored_filename"]
    assert stored.parent == settings.upload_dir
    assert stored.suffix == ".json"
    assert UUID(stored.stem).version == 4
    assert stored.read_bytes() == payload
    assert list(settings.upload_dir.rglob("*.json")) == [stored]
    assert not (settings.upload_dir.parent / "artifact.json").exists()
    assert client.get(f"/static/{stored.name}").status_code == 404


def test_non_utf8(client: TestClient, owned_case: OwnedCase, settings: Settings) -> None:
    """Input: non-UTF-8 bytes with a matching digest.

    Expected: audited 422 NOT_UTF8. Threat: TH-08.
    """
    response = upload_generated(client, owned_case, b'{"title":"\xff"}')
    assert_failed_upload(owned_case, settings, response, 422, "NOT_UTF8", rejected_row=True)


def test_deeply_nested_json(client: TestClient, owned_case: OwnedCase, settings: Settings) -> None:
    """Input: JSON with 200,000 levels. Expected: audited 422 INVALID_JSON. Threat: TH-08."""
    depth = 200_000
    response = upload_generated(
        client, owned_case, b'{"deep":' + b"[" * depth + b"]" * depth + b"}"
    )
    assert_failed_upload(owned_case, settings, response, 422, "INVALID_JSON", rejected_row=True)


def timestamp_payload(value: bytes) -> bytes:
    return (
        b'{"format":"evidencedesk.browser-artifact","schema_version":"1","events":['
        b'{"type":"visit","url":"https://example.test/","timestamp":' + value + b"}]}"
    )


def test_huge_integer_timestamp(client: TestClient, owned_case: OwnedCase) -> None:
    """Input: a 5,000-digit epoch integer. Expected: verified artifact with the
    record quarantined as TIMESTAMP_OUT_OF_RANGE. Threat: TH-08.
    """
    response = upload_generated(client, owned_case, timestamp_payload(b"9" * 5_000))
    assert response.status_code == 303
    with owned_case.database.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
        (row,) = conn.execute("SELECT reason_code, field FROM skipped_records").fetchall()
    assert tuple(row) == ("TIMESTAMP_OUT_OF_RANGE", "timestamp")


def test_nan_timestamp(client: TestClient, owned_case: OwnedCase, settings: Settings) -> None:
    """Input: NaN timestamp in JSON. Expected: audited 422 INVALID_JSON. Threat: TH-08."""
    response = upload_generated(client, owned_case, timestamp_payload(b"NaN"))
    assert_failed_upload(owned_case, settings, response, 422, "INVALID_JSON", rejected_row=True)


def test_repeated_upload_after_verification(
    client: TestClient, owned_case: OwnedCase, settings: Settings, normal_manifest: int
) -> None:
    """Input: verified fixture uploaded twice. Expected: audited 409; original
    evidence and analysis remain the only versions. Threat: TH-07.
    """
    payload = NORMAL_ARTIFACT.read_bytes()
    first = upload(client, owned_case.number, normal_manifest, NORMAL_ARTIFACT.name, payload)
    assert first.status_code == 303
    repeated = upload(client, owned_case.number, normal_manifest, NORMAL_ARTIFACT.name, payload)

    assert repeated.status_code == 409
    (row,) = request_audits(owned_case.database, repeated)
    assert (row["action"], row["result"], row["reason"]) == (
        "evidence.upload",
        "failure",
        "EVIDENCE_ALREADY_VERIFIED",
    )
    with owned_case.database.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == 1
    assert len(list(settings.upload_dir.rglob("*.json"))) == 1


def test_manifest_from_a_different_case(
    client: TestClient, owned_case: OwnedCase, settings: Settings, normal_manifest: int
) -> None:
    """Input: same filename and digest but manifest ID from another case.

    Expected: audited 422 MANIFEST_REQUIRED with no fallback by filename. Threat: TH-10.
    """
    other_case = create_case(client, "Other case with matching manifest")
    foreign_id = register(owned_case.database, other_case, manifest_bytes(NORMAL_ARTIFACT))
    assert foreign_id != normal_manifest
    response = upload(
        client, owned_case.number, foreign_id, NORMAL_ARTIFACT.name, NORMAL_ARTIFACT.read_bytes()
    )
    assert_failed_upload(owned_case, settings, response, 422, "MANIFEST_REQUIRED")


def test_non_numeric_manifest_id(
    client: TestClient, owned_case: OwnedCase, settings: Settings, normal_manifest: int
) -> None:
    """Input: valid fixture with a nonnumeric manifest ID. Expected: audited
    422 MANIFEST_REQUIRED even with a matching manifest in the case. Threat: TH-10.
    """
    assert normal_manifest > 0
    response = upload(
        client,
        owned_case.number,
        "not-a-number",
        NORMAL_ARTIFACT.name,
        NORMAL_ARTIFACT.read_bytes(),
    )
    assert_failed_upload(owned_case, settings, response, 422, "MANIFEST_REQUIRED")


def test_eleventh_upload_is_rate_limited(
    client: TestClient, owned_case: OwnedCase, normal_manifest: int
) -> None:
    """Input: eleven uploads from one Analyst inside ten minutes.

    Expected: first ten reach intake; the eleventh gets audited 429 RATE_LIMITED. Threat: TH-07.
    """
    payload = NORMAL_ARTIFACT.read_bytes()
    for _ in range(10):
        assert (
            upload(client, owned_case.number, normal_manifest, "wrong.txt", payload).status_code
            == 415
        )
    response = upload(client, owned_case.number, normal_manifest, NORMAL_ARTIFACT.name, payload)

    assert response.status_code == 429
    (row,) = request_audits(owned_case.database, response)
    assert (row["action"], row["result"], row["reason"]) == (
        "auth.rate_limited",
        "denied",
        "RATE_LIMITED",
    )
    assert (row["actor_user_id"], row["target"]) == (owned_case.owner.id, owned_case.number)
    assert row["metadata_json"] == '{"scope":"upload"}'


@pytest.mark.parametrize("has_length", [True, False], ids=["oversized", "missing-length"])
def test_multipart_guard_rejects_before_receiving_body(
    app: FastAPI, settings: Settings, has_length: bool
) -> None:
    """Input: multipart evidence POST with an oversized or missing Content-Length.

    Expected: 413 FILE_TOO_LARGE with zero ASGI body reads. Threat: TH-07.
    """
    headers = [(b"content-type", b"multipart/form-data; boundary=security-test")]
    if has_length:
        headers.append((b"content-length", str(settings.max_upload_bytes + 64 * 1024 + 1).encode()))
    path = "/cases/ED-example/evidence"
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("localhost", 80),
    }
    received = 0
    messages: list[Message] = []

    async def receive() -> Message:
        nonlocal received
        received += 1
        return {"type": "http.request", "body": b"body must remain unread", "more_body": False}

    async def send(message: Message) -> None:
        messages.append(message)

    anyio.run(app, scope, receive, send)

    assert received == 0
    (start,) = [message for message in messages if message["type"] == "http.response.start"]
    assert start["status"] == 413
    body = b"".join(
        message.get("body", b"") for message in messages if message["type"] == "http.response.body"
    )
    assert b"FILE_TOO_LARGE" in body
