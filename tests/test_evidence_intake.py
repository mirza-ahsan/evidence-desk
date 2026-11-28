"""Evidence intake: POST /cases/{n}/evidence (S06b, artifact-and-manifest.md §3).

Uses the S03 fixture corpus with its real manifests, registered through
``services.manifests.register_manifest`` exactly as the custodian would.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.core.rate_limit import (
    UPLOAD_MAX_ATTEMPTS,
    UPLOAD_WINDOW_SECONDS,
    RateLimits,
    SlidingWindowLimiter,
)
from evidence_desk.db.database import Database
from evidence_desk.main import create_app
from evidence_desk.services import intake
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.cases import get_case_for_owner
from evidence_desk.services.intake import (
    IntakeService,
    UploadedArtifact,
    display_filename,
    remove_orphaned_temp_files,
)
from evidence_desk.services.manifests import CLI_ACTOR, register_manifest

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
    upload_dir: Path
    case_number: str
    analyst: AuthUser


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
    create_user(username="admin", role="admin")
    analyst = create_user(username="analyst", role="analyst")
    login(client, username="analyst")
    return Ctx(
        client=client,
        app=app,
        database=app.state.database,
        upload_dir=settings.upload_dir,
        case_number=_create_case(client),
        analyst=analyst,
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


def _register_digest(ctx: Ctx, filename: str, payload: bytes) -> int:
    manifest = {
        "schema_version": "1",
        "artifact_filename": filename,
        "expected_sha256": hashlib.sha256(payload).hexdigest(),
    }
    return _register(ctx.database, ctx.case_number, json.dumps(manifest).encode())


def _fixture_bytes(fixture_id: str) -> bytes:
    return (FIXTURES / OUTCOMES[fixture_id]["path"]).read_bytes()


def _upload(
    client: TestClient,
    case_number: str,
    *,
    filename: str,
    payload: bytes,
    manifest_id: int | str,
    with_csrf: bool = True,
) -> Response:
    data: dict[str, str] = {"manifest_id": str(manifest_id)}
    if with_csrf:
        data["csrf_token"] = csrf_token(client)
    return client.post(
        f"/cases/{case_number}/evidence",
        data=data,
        files={"artifact": (filename, payload, "application/json")},
        follow_redirects=False,
    )


def _upload_fixture(ctx: Ctx, fixture_id: str, manifest_id: int) -> Response:
    path = FIXTURES / OUTCOMES[fixture_id]["path"]
    return _upload(
        ctx.client,
        ctx.case_number,
        filename=path.name,
        payload=path.read_bytes(),
        manifest_id=manifest_id,
    )


def _rows(database: Database, sql: str, *params: object) -> list[sqlite3.Row]:
    with database.connect() as connection:
        return connection.execute(sql, params).fetchall()


def _count(database: Database, table: str) -> int:
    return int(_rows(database, f"SELECT COUNT(*) AS n FROM {table}")[0]["n"])  # noqa: S608


def _audits(database: Database, action: str) -> list[sqlite3.Row]:
    return _rows(database, "SELECT * FROM audit_events WHERE action = ? ORDER BY id", action)


def _stored_files(upload_dir: Path) -> list[Path]:
    return sorted(path for path in upload_dir.rglob("*") if path.is_file())


def _assert_nothing_persisted(ctx: Ctx) -> None:
    for table in ("events", "artifacts", "skipped_records", "field_warnings", "analysis_results"):
        assert _count(ctx.database, table) == 0, table
    assert not _rows(ctx.database, "SELECT id FROM evidence WHERE verification_status='verified'")
    assert _stored_files(ctx.upload_dir) == []


# --- successful intake ------------------------------------------------------------------


def test_normal_01_end_to_end_matches_outcomes(ctx: Ctx) -> None:
    expect = OUTCOMES["normal-01-student"]["expect"]
    manifest_id = _register_fixture(ctx, "normal-01-student")
    payload = _fixture_bytes("normal-01-student")

    response = _upload_fixture(ctx, "normal-01-student", manifest_id)

    assert response.status_code == 303
    assert response.headers["location"] == f"/cases/{ctx.case_number}?evidence=verified"

    (evidence,) = _rows(ctx.database, "SELECT * FROM evidence")
    digest = hashlib.sha256(payload).hexdigest()
    assert evidence["verification_status"] == "verified"
    assert evidence["actual_sha256"] == evidence["expected_sha256"] == digest
    assert evidence["size_bytes"] == len(payload)
    assert evidence["manifest_id"] == manifest_id
    assert evidence["original_filename"] == "normal-01-student.json"

    events = _rows(ctx.database, "SELECT * FROM events ORDER BY id")
    assert dict(Counter(row["event_type"] for row in events)) == expect["event_counts"]
    assert all(row["evidence_id"] == evidence["id"] for row in events)
    skipped = _rows(ctx.database, "SELECT reason_code FROM skipped_records")
    assert sum(1 for row in skipped if row["reason_code"] == "DUPLICATE") == expect["duplicates"]
    quarantined = Counter(
        row["reason_code"] for row in skipped if row["reason_code"] != "DUPLICATE"
    )
    assert dict(quarantined) == expect["quarantined"]
    assert _count(ctx.database, "field_warnings") == sum(expect["warnings"].values())

    # One artifacts row per event kind present (bookmarks are first class).
    kinds = sorted(row["artifact_kind"] for row in _rows(ctx.database, "SELECT * FROM artifacts"))
    assert kinds == ["bookmarks", "downloads", "history"]

    # Downloads keep mime_type, size_bytes and state as a sorted-key JSON object.
    for row in events:
        if row["event_type"] == "download":
            fields = json.loads(row["source_fields_json"])
            assert list(fields) == ["mime_type", "size_bytes", "state"]
            assert row["source_fields_json"] == json.dumps(
                fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
        else:
            assert row["source_fields_json"] is None

    (analysis,) = _rows(ctx.database, "SELECT * FROM analysis_results")
    assert (analysis["score"], analysis["decision"], analysis["threshold"]) == (
        expect["score"],
        expect["decision"],
        5,
    )
    assert analysis["run_by"] is not None
    assert len(json.loads(analysis["evaluated_rules_json"])) == 6
    assert _count(ctx.database, "rule_matches") == 0

    (case,) = _rows(ctx.database, "SELECT status FROM cases")
    assert case["status"] == "reviewing"

    stored = ctx.upload_dir / evidence["stored_filename"]
    assert evidence["stored_filename"].endswith(".json")
    assert stored.read_bytes() == payload
    assert _stored_files(ctx.upload_dir) == [stored]

    (upload_audit,) = _audits(ctx.database, "evidence.upload")
    assert upload_audit["result"] == "success"
    assert upload_audit["target"] == ctx.case_number
    assert json.loads(upload_audit["metadata_json"]) == {
        "actual_sha256": digest,
        "duplicate_count": expect["duplicates"],
        "event_count": len(events),
        "expected_sha256": digest,
        "manifest_id": manifest_id,
        "quarantined_count": 0,
        "size_bytes": len(payload),
    }
    (run_audit,) = _audits(ctx.database, "analysis.run")
    assert json.loads(run_audit["metadata_json"]) == {
        "analysis_result_id": analysis["id"],
        "decision": "clear",
        "matched_rules": [],
        "score": 0,
        "threshold": 5,
    }

    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert "Evidence verified against the manifest and analysed." not in page
    page = ctx.client.get(response.headers["location"]).text
    assert "Evidence verified against the manifest and analysed." in page
    assert digest in page
    assert "Bookmarks: 3" in page
    assert 'name="artifact"' not in page


def test_adverse_01_persists_score_decision_and_matched_event_ids(ctx: Ctx) -> None:
    expect = OUTCOMES["adverse-01-credential-tools"]["expect"]
    manifest_id = _register_fixture(ctx, "adverse-01-credential-tools")

    assert _upload_fixture(ctx, "adverse-01-credential-tools", manifest_id).status_code == 303

    (analysis,) = _rows(ctx.database, "SELECT * FROM analysis_results")
    assert analysis["score"] == expect["score"] == 8
    assert analysis["decision"] == expect["decision"] == "flagged"
    matches = _rows(ctx.database, "SELECT * FROM rule_matches ORDER BY rule_code")
    assert [row["rule_code"] for row in matches] == expect["matched_rules"]

    event_ids = {row["id"]: row for row in _rows(ctx.database, "SELECT * FROM events")}
    for match in matches:
        assert match["rule_id"] is not None
        keywords = json.loads(match["matched_keywords_json"])
        matched_ids = json.loads(match["matched_event_ids_json"])
        assert matched_ids, match["rule_code"]
        assert matched_ids == sorted(matched_ids)
        for event_id in matched_ids:
            event = event_ids[event_id]  # a real events row of this case
            text = " ".join(
                value or "" for value in (event["url"], event["title"], event["filename"])
            ).casefold()
            assert any(keyword.casefold() in text for keyword in keywords)

    (run_audit,) = _audits(ctx.database, "analysis.run")
    assert json.loads(run_audit["metadata_json"])["matched_rules"] == ["R-CRED", "R-EXEC"]


# --- hash and parse rejections ----------------------------------------------------------


def test_tampered_artifact_is_rejected_before_parsing(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_id = _register_fixture(ctx, "adverse-01-credential-tools")
    payload = (FIXTURES / "security" / "security-tampered.json").read_bytes()

    def never_parse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("tampered bytes must not be parsed")

    monkeypatch.setattr(intake, "run_pipeline", never_parse)
    response = _upload(
        ctx.client,
        ctx.case_number,
        filename="security-tampered.json",
        payload=payload,
        manifest_id=manifest_id,
    )

    assert response.status_code == 422
    assert "does not match the chosen manifest" in response.text
    actual = hashlib.sha256(payload).hexdigest()
    expected = json.loads(
        (FIXTURES / "manifests" / "adverse-01-credential-tools.manifest.json").read_text()
    )["expected_sha256"]
    assert actual != expected

    (evidence,) = _rows(ctx.database, "SELECT * FROM evidence")
    assert evidence["verification_status"] == "rejected"
    assert evidence["rejection_reason"] == "HASH_MISMATCH"
    assert (evidence["actual_sha256"], evidence["expected_sha256"]) == (actual, expected)
    assert evidence["stored_filename"].startswith("rejected-")

    (audit,) = _audits(ctx.database, "evidence.upload")
    assert (audit["result"], audit["reason"]) == ("failure", "HASH_MISMATCH")
    metadata = json.loads(audit["metadata_json"])
    assert (metadata["actual_sha256"], metadata["expected_sha256"]) == (actual, expected)

    _assert_nothing_persisted(ctx)
    (case,) = _rows(ctx.database, "SELECT status FROM cases")
    assert case["status"] == "open"
    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert "Rejected attempts" in page
    assert "HASH_MISMATCH" in page


@pytest.mark.parametrize(
    ("fixture_id", "status_code", "stores_rejection"),
    [
        ("security-malformed", 422, True),
        ("security-wrong-schema", 422, True),
        ("security-not-json", 422, True),
        # 0 bytes is refused in step 3, before hashing, so no evidence row exists.
        ("security-empty", 422, False),
    ],
)
def test_security_fixtures_are_rejected_with_their_code(
    ctx: Ctx, fixture_id: str, status_code: int, stores_rejection: bool
) -> None:
    code = OUTCOMES[fixture_id]["expect"]["error_code"]
    manifest_id = _register_fixture(ctx, fixture_id)

    response = _upload_fixture(ctx, fixture_id, manifest_id)

    assert response.status_code == status_code
    assert 'role="alert"' in response.text
    rejected = _rows(ctx.database, "SELECT rejection_reason FROM evidence")
    assert [row["rejection_reason"] for row in rejected] == ([code] if stores_rejection else [])
    (audit,) = _audits(ctx.database, "evidence.upload")
    assert (audit["result"], audit["reason"]) == ("failure", code)
    _assert_nothing_persisted(ctx)


def test_oversized_upload_is_refused_without_a_row_or_file(ctx: Ctx) -> None:
    payload = b"{" + b" " * (2 * 1024 * 1024) + b"}"
    manifest_id = _register_digest(ctx, "big.json", payload)

    response = _upload(
        ctx.client, ctx.case_number, filename="big.json", payload=payload, manifest_id=manifest_id
    )

    assert response.status_code == 413
    assert "at most 2 MiB" in response.text
    assert _count(ctx.database, "evidence") == 0
    (audit,) = _audits(ctx.database, "evidence.upload")
    assert audit["reason"] == "FILE_TOO_LARGE"
    _assert_nothing_persisted(ctx)


def test_exactly_max_size_passes_the_size_check(ctx: Ctx) -> None:
    payload = b" " * (2 * 1024 * 1024)
    manifest_id = _register_digest(ctx, "edge.json", payload)

    response = _upload(
        ctx.client, ctx.case_number, filename="edge.json", payload=payload, manifest_id=manifest_id
    )

    # The size and hash checks pass; whitespace only is not valid JSON.
    assert response.status_code == 422
    (evidence,) = _rows(ctx.database, "SELECT * FROM evidence")
    assert (evidence["rejection_reason"], evidence["size_bytes"]) == ("INVALID_JSON", len(payload))


def test_too_many_events_is_a_stored_rejection(ctx: Ctx) -> None:
    event = {"type": "visit", "timestamp": "2026-11-02T09:15:00Z", "url": "https://example.org/"}
    artifact = {
        "format": "evidencedesk.browser-artifact",
        "schema_version": "1",
        "events": [event] * 5_001,
    }
    payload = json.dumps(artifact, separators=(",", ":")).encode()
    assert len(payload) <= 2 * 1024 * 1024
    manifest_id = _register_digest(ctx, "many.json", payload)

    response = _upload(
        ctx.client, ctx.case_number, filename="many.json", payload=payload, manifest_id=manifest_id
    )

    assert response.status_code == 422
    (evidence,) = _rows(ctx.database, "SELECT * FROM evidence")
    assert evidence["rejection_reason"] == "TOO_MANY_EVENTS"
    _assert_nothing_persisted(ctx)


@pytest.mark.parametrize("filename", ["normal-01-student.txt", "artifact", "notes.json.exe"])
def test_non_json_filename_is_refused(ctx: Ctx, filename: str) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")

    response = _upload(
        ctx.client,
        ctx.case_number,
        filename=filename,
        payload=_fixture_bytes("normal-01-student"),
        manifest_id=manifest_id,
    )

    assert response.status_code == 415
    assert _count(ctx.database, "evidence") == 0
    (audit,) = _audits(ctx.database, "evidence.upload")
    assert audit["reason"] == "UNSUPPORTED_FILE_TYPE"
    _assert_nothing_persisted(ctx)


def test_uppercase_json_extension_is_accepted(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")
    response = _upload(
        ctx.client,
        ctx.case_number,
        filename="NORMAL.JSON",
        payload=_fixture_bytes("normal-01-student"),
        manifest_id=manifest_id,
    )
    assert response.status_code == 303


# --- manifest and slot rules ------------------------------------------------------------


def test_manifest_of_another_case_is_refused(ctx: Ctx) -> None:
    other_case = _create_case(ctx.client, "Another profile")
    foreign_id = _register_fixture(ctx, "normal-01-student", case_number=other_case)

    response = _upload_fixture(ctx, "normal-01-student", foreign_id)

    assert response.status_code == 422
    assert "registered manifests" in response.text
    assert _count(ctx.database, "evidence") == 0
    (audit,) = _audits(ctx.database, "evidence.upload")
    assert audit["reason"] == "MANIFEST_REQUIRED"


@pytest.mark.parametrize("manifest_id", ["", "abc", "-1", "9999", "1" * 40, "１"])
def test_missing_or_malformed_manifest_id_is_refused(ctx: Ctx, manifest_id: str) -> None:
    _register_fixture(ctx, "normal-01-student")
    response = _upload(
        ctx.client,
        ctx.case_number,
        filename="normal-01-student.json",
        payload=_fixture_bytes("normal-01-student"),
        manifest_id=manifest_id,
    )
    assert response.status_code == 422
    assert _count(ctx.database, "evidence") == 0


def test_second_upload_after_verified_is_409(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")
    assert _upload_fixture(ctx, "normal-01-student", manifest_id).status_code == 303

    response = _upload_fixture(ctx, "normal-01-student", manifest_id)

    assert response.status_code == 409
    assert "already has verified evidence" in response.text
    assert _count(ctx.database, "evidence") == 1
    assert _count(ctx.database, "analysis_results") == 1
    assert len(_stored_files(ctx.upload_dir)) == 1
    audits = _audits(ctx.database, "evidence.upload")
    assert [(row["result"], row["reason"]) for row in audits] == [
        ("success", None),
        ("failure", "EVIDENCE_ALREADY_VERIFIED"),
    ]


def test_rejected_upload_does_not_block_a_later_valid_one(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "adverse-01-credential-tools")
    tampered = (FIXTURES / "security" / "security-tampered.json").read_bytes()
    first = _upload(
        ctx.client, ctx.case_number, filename="x.json", payload=tampered, manifest_id=manifest_id
    )
    assert first.status_code == 422

    second = _upload_fixture(ctx, "adverse-01-credential-tools", manifest_id)

    assert second.status_code == 303
    statuses = _rows(ctx.database, "SELECT verification_status FROM evidence ORDER BY id")
    assert [row["verification_status"] for row in statuses] == ["rejected", "verified"]
    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert "HASH_MISMATCH" in page  # the rejected attempt is still listed


def test_concurrent_verified_insert_is_caught_under_the_write_lock(ctx: Ctx) -> None:
    """A verified row that appears between step 2 and step 6 still gives 409."""
    manifest_id = _register_fixture(ctx, "normal-01-student")
    user, case = _service_inputs(ctx)
    service = _service(ctx)
    real = intake.get_verified_evidence
    calls = {"n": 0}

    def racing(connection: sqlite3.Connection, case_id: int) -> object:
        calls["n"] += 1
        if calls["n"] == 1:
            return None  # step 2 sees an empty slot
        return object()  # step 6 sees a concurrent winner

    intake.get_verified_evidence = racing  # type: ignore[assignment]
    try:
        with pytest.raises(AppError) as raised:
            service.upload(
                user,
                case,
                manifest_id=str(manifest_id),
                artifact=UploadedArtifact("n.json", BytesIO(_fixture_bytes("normal-01-student"))),
                correlation_id="test",
            )
    finally:
        intake.get_verified_evidence = real
    assert raised.value.code == "EVIDENCE_ALREADY_VERIFIED"
    _assert_nothing_persisted(ctx)
    (audit,) = _audits(ctx.database, "evidence.upload")
    assert audit["reason"] == "EVIDENCE_ALREADY_VERIFIED"


# --- access control, CSRF and rate limit ------------------------------------------------


def test_admin_upload_is_forbidden_and_audited(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")
    ctx.client.post("/logout", data={"csrf_token": csrf_token(ctx.client)})
    login(ctx.client, username="admin")

    response = _upload_fixture(ctx, "normal-01-student", manifest_id)

    assert response.status_code == 403
    (denied,) = _audits(ctx.database, "access.denied")
    assert (denied["actor_username"], denied["reason"]) == ("admin", "FORBIDDEN")
    assert json.loads(denied["metadata_json"])["required_role"] == "analyst"
    assert _count(ctx.database, "evidence") == 0
    # The Admin's case view never shows the evidence section.
    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert 'id="evidence-heading"' not in page


def test_foreign_analyst_gets_audited_404(ctx: Ctx, create_user: Callable[..., AuthUser]) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")
    create_user(username="other", role="analyst")
    ctx.client.post("/logout", data={"csrf_token": csrf_token(ctx.client)})
    login(ctx.client, username="other", password=TEST_PASSWORD)

    response = _upload_fixture(ctx, "normal-01-student", manifest_id)

    assert response.status_code == 404
    (denied,) = _audits(ctx.database, "access.denied")
    assert (denied["actor_username"], denied["reason"]) == ("other", "NOT_FOUND")
    assert json.loads(denied["metadata_json"])["required_role"] == "owner"
    assert _count(ctx.database, "evidence") == 0


def test_missing_csrf_is_refused(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")

    response = _upload(
        ctx.client,
        ctx.case_number,
        filename="normal-01-student.json",
        payload=_fixture_bytes("normal-01-student"),
        manifest_id=manifest_id,
        with_csrf=False,
    )

    assert response.status_code == 403
    assert _count(ctx.database, "evidence") == 0
    assert _audits(ctx.database, "evidence.upload") == []
    _assert_nothing_persisted(ctx)


def test_unauthenticated_upload_is_refused(app: FastAPI, client: TestClient) -> None:
    response = client.post(
        "/cases/ED-missing/evidence",
        data={"manifest_id": "1", "csrf_token": csrf_token(client)},
        files={"artifact": ("a.json", b"{}", "application/json")},
        follow_redirects=False,
    )
    assert response.status_code == 401


def test_eleventh_upload_in_window_is_rate_limited_and_audited(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "normal-01-student")
    for _ in range(UPLOAD_MAX_ATTEMPTS):
        response = _upload(
            ctx.client,
            ctx.case_number,
            filename="wrong.txt",
            payload=b"{}",
            manifest_id=manifest_id,
        )
        assert response.status_code == 415

    response = _upload_fixture(ctx, "normal-01-student", manifest_id)

    assert response.status_code == 429
    (limited,) = _audits(ctx.database, "auth.rate_limited")
    assert (limited["result"], limited["reason"]) == ("denied", "RATE_LIMITED")
    assert limited["actor_username"] == "analyst"
    assert limited["target"] == ctx.case_number
    assert json.loads(limited["metadata_json"]) == {"scope": "upload"}
    assert _count(ctx.database, "evidence") == 0


def test_upload_limiter_is_ten_per_ten_minutes() -> None:
    clock = [0.0]
    limits = RateLimits.create(clock=lambda: clock[0])
    assert (limits.upload.limit, limits.upload.window_seconds) == (10, 600.0)
    assert (UPLOAD_MAX_ATTEMPTS, UPLOAD_WINDOW_SECONDS) == (10, 600.0)
    for _ in range(10):
        assert limits.upload.try_acquire(1)
    assert not limits.upload.try_acquire(1)
    assert limits.upload.try_acquire(2)  # keyed per user
    clock[0] = 600.0
    assert limits.upload.try_acquire(1)


# --- transaction safety and temp files --------------------------------------------------


def _service_inputs(ctx: Ctx) -> tuple[AuthUser, Any]:
    return ctx.analyst, get_case_for_owner(ctx.database, ctx.analyst, ctx.case_number)


def _service(ctx: Ctx, settings: Settings | None = None) -> IntakeService:
    resolved = settings or ctx.app.state.settings
    return IntakeService(
        ctx.database,
        upload_dir=resolved.upload_dir,
        max_upload_bytes=resolved.max_upload_bytes,
        limiter=SlidingWindowLimiter(limit=100, window_seconds=60),
    )


def test_failure_before_commit_leaves_no_rows_and_no_file(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_id = _register_fixture(ctx, "adverse-01-credential-tools")
    user, case = _service_inputs(ctx)
    audits_before = _count(ctx.database, "audit_events")

    def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("injected failure before commit")

    # The last write inside the transaction fails, after every insert has run.
    monkeypatch.setattr(intake, "set_case_status", explode)
    with pytest.raises(RuntimeError, match="injected"):
        _service(ctx).upload(
            user,
            case,
            manifest_id=str(manifest_id),
            artifact=UploadedArtifact(
                "a.json", BytesIO(_fixture_bytes("adverse-01-credential-tools"))
            ),
            correlation_id="test",
        )

    assert _count(ctx.database, "evidence") == 0
    assert _count(ctx.database, "rule_matches") == 0
    assert _count(ctx.database, "audit_events") == audits_before
    _assert_nothing_persisted(ctx)
    (row,) = _rows(ctx.database, "SELECT status FROM cases")
    assert row["status"] == "open"


def test_service_refuses_a_case_the_user_does_not_own(ctx: Ctx) -> None:
    user, case = _service_inputs(ctx)
    other = AuthUser(id=user.id + 100, username="intruder", role="analyst")
    with pytest.raises(AppError) as raised:
        _service(ctx).upload(
            other,
            case,
            manifest_id="1",
            artifact=UploadedArtifact("a.json", BytesIO(b"{}")),
            correlation_id="test",
        )
    assert raised.value.code == "NOT_FOUND"


def test_orphaned_temp_files_are_removed_at_startup(settings: Settings) -> None:
    tmp_dir = settings.upload_dir / ".tmp"
    tmp_dir.mkdir(parents=True)
    (tmp_dir / "crashed.part").write_bytes(b"partial")
    (tmp_dir / "other").write_bytes(b"x")
    (tmp_dir / "nested").mkdir()
    kept = settings.upload_dir / "11111111-1111-1111-1111-111111111111.json"
    kept.write_bytes(b"{}")

    with TestClient(create_app(settings)):
        pass

    assert sorted(path.name for path in tmp_dir.iterdir()) == ["nested"]
    assert kept.read_bytes() == b"{}"


def test_remove_orphaned_temp_files_creates_the_directory(tmp_path: Path) -> None:
    assert remove_orphaned_temp_files(tmp_path / "uploads") == 0
    assert (tmp_path / "uploads" / ".tmp").is_dir()


def test_temp_file_is_removed_after_every_outcome(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "adverse-01-credential-tools")
    tampered = (FIXTURES / "security" / "security-tampered.json").read_bytes()
    _upload(
        ctx.client, ctx.case_number, filename="t.json", payload=tampered, manifest_id=manifest_id
    )
    _upload_fixture(ctx, "adverse-01-credential-tools", manifest_id)

    assert list((ctx.upload_dir / ".tmp").iterdir()) == []
    assert len(_stored_files(ctx.upload_dir)) == 1


# --- page rendering ---------------------------------------------------------------------


def test_owner_sees_upload_form_with_case_manifests(ctx: Ctx) -> None:
    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert "An Admin must register a trusted manifest" in page
    assert 'name="artifact"' not in page

    manifest_id = _register_fixture(ctx, "normal-01-student")
    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    assert 'name="artifact"' in page
    assert f'<option value="{manifest_id}">normal-01-student.json</option>' in page
    assert "at most 2 MiB" in page


def test_verified_view_lists_quarantine_and_warnings(ctx: Ctx) -> None:
    manifest_id = _register_fixture(ctx, "normal-04-messy-types")
    assert _upload_fixture(ctx, "normal-04-messy-types", manifest_id).status_code == 303

    page = ctx.client.get(f"/cases/{ctx.case_number}").text
    expect = OUTCOMES["normal-04-messy-types"]["expect"]
    for code in expect["warnings"]:
        assert code in page
    assert _count(ctx.database, "field_warnings") == sum(expect["warnings"].values())


def test_edge_duplicates_and_quarantine_are_persisted(ctx: Ctx) -> None:
    for fixture_id in ("edge-duplicates", "edge-missing-fields"):
        case_number = _create_case(ctx.client, fixture_id)
        manifest_id = _register_fixture(ctx, fixture_id, case_number=case_number)
        path = FIXTURES / OUTCOMES[fixture_id]["path"]
        response = _upload(
            ctx.client,
            case_number,
            filename=path.name,
            payload=path.read_bytes(),
            manifest_id=manifest_id,
        )
        assert response.status_code == 303
        expect = OUTCOMES[fixture_id]["expect"]
        skipped = _rows(
            ctx.database,
            """SELECT reason_code FROM skipped_records JOIN cases ON cases.id = case_id
               WHERE case_number = ?""",
            case_number,
        )
        duplicates = sum(1 for row in skipped if row["reason_code"] == "DUPLICATE")
        assert duplicates == expect["duplicates"]
        quarantined = Counter(
            row["reason_code"] for row in skipped if row["reason_code"] != "DUPLICATE"
        )
        assert dict(quarantined) == expect["quarantined"]
        page = ctx.client.get(f"/cases/{case_number}").text
        assert f"<dt>Duplicates removed</dt><dd>{duplicates}</dd>" in page


# --- filename handling ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("a.json", "a.json"),
        ("C:\\Users\\x\\a.JSON", "a.JSON"),
        ("../../etc/a.json", "a.json"),
        ("  a.json ", "a.json"),
        (None, None),
        ("", None),
        ("a.json\x00", None),
        ("a\nb.json", None),
        ("x" * 252 + ".json", None),
        ("a.txt", None),
    ],
)
def test_display_filename(raw: str | None, expected: str | None) -> None:
    assert display_filename(raw) == expected
