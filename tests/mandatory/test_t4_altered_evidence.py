"""T4: altered evidence is rejected before parsing (FR-2, D-12)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi.testclient import TestClient

from evidence_desk.core.config import Settings
from tests.mandatory.helpers import (
    OUTCOMES,
    count,
    fixture_path,
    manifest_digest,
    register_fixture_manifest,
    rows,
    stored_files,
)
from tests.security.conftest import OwnedCase
from tests.security.helpers import assert_no_internal_details, request_audits, upload


def test_t4_tampered_artifact_is_rejected_with_both_digests_audited(
    client: TestClient, owned_case: OwnedCase, settings: Settings, evidence: dict[str, Any]
) -> None:
    """
    ID: T4
    Title: An artifact changed after its manifest was created is rejected with
        HASH_MISMATCH
    Preconditions: A signed-in Analyst owns a new case; the custodian registered
        adverse-01's trusted manifest (security-tampered has no manifest of its own).
    Input: Upload security-tampered.json (adverse-01 with one byte changed in a URL)
        against adverse-01's manifest.
    Expected: 422 with the fixed HASH_MISMATCH message; one evidence.upload failure audit
        row with reason HASH_MISMATCH carrying the actual and expected SHA-256; one
        rejected evidence row; no events, skipped records or analysis; no stored or
        temporary file.
    """
    assert OUTCOMES["security-tampered"]["expect"]["error_code"] == "HASH_MISMATCH"
    manifest_id = register_fixture_manifest(
        owned_case.database, owned_case.number, "security-tampered"
    )
    expected_sha256 = manifest_digest("security-tampered")
    tampered = fixture_path("security-tampered").read_bytes()
    actual_sha256 = hashlib.sha256(tampered).hexdigest()
    assert actual_sha256 != expected_sha256
    assert hashlib.sha256(fixture_path("adverse-01-credential-tools").read_bytes()).hexdigest() == (
        expected_sha256
    )

    response = upload(client, owned_case.number, manifest_id, "security-tampered.json", tampered)

    assert response.status_code == 422
    assert "does not match the chosen manifest" in response.text
    assert_no_internal_details(response)
    (audit,) = request_audits(owned_case.database, response)
    assert (audit["action"], audit["result"], audit["reason"]) == (
        "evidence.upload",
        "failure",
        "HASH_MISMATCH",
    )
    metadata = json.loads(audit["metadata_json"])
    assert metadata["actual_sha256"] == actual_sha256
    assert metadata["expected_sha256"] == expected_sha256
    assert metadata["manifest_id"] == manifest_id

    (stored,) = rows(
        owned_case.database,
        "SELECT verification_status, rejection_reason, actual_sha256, expected_sha256"
        " FROM evidence",
    )
    assert tuple(stored) == ("rejected", "HASH_MISMATCH", actual_sha256, expected_sha256)
    for table in ("events", "skipped_records", "field_warnings", "analysis_results"):
        assert count(owned_case.database, table) == 0, table
    assert stored_files(settings.upload_dir) == []

    evidence["status"] = response.status_code
    evidence["audit"] = f"{audit['action']} {audit['result']} {audit['reason']}"
    evidence["actual_sha256"] = actual_sha256
    evidence["expected_sha256"] = expected_sha256
    evidence["evidence_rows"] = ["rejected"]
    evidence["events_stored"] = 0
    evidence["files_kept"] = 0
