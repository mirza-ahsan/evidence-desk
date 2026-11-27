"""T6: the exported report is repeatable byte for byte (FR-7, D-33)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi.testclient import TestClient

from tests.mandatory.helpers import rows, upload_fixture
from tests.security.conftest import OwnedCase
from tests.security.helpers import csrf_headers, request_audits


def test_t6_two_exports_are_byte_identical_with_equal_hashes(
    client: TestClient, owned_case: OwnedCase, evidence: dict[str, Any]
) -> None:
    """
    ID: T6
    Title: Exporting the report twice from unchanged data gives identical bytes and
        equal SHA-256 hashes
    Preconditions: The owning Analyst uploaded adverse-01 (flagged, with matched rules)
        and added a note; nothing changes between the two exports.
    Input: GET /cases/{n}/report twice.
    Expected: Both responses are 200 attachments with identical bodies; the SHA-256 of
        each body is equal and equals the content_hash stored in both reports rows and
        in both report.export audit rows.
    """
    response = upload_fixture(
        client, owned_case.database, owned_case.number, "adverse-01-credential-tools"
    )
    assert response.status_code == 303
    note = client.post(
        f"/cases/{owned_case.number}/notes",
        data={"body": "Matched credential tooling; review the download before concluding."},
        headers=csrf_headers(client),
        follow_redirects=False,
    )
    assert note.status_code == 303

    first = client.get(f"/cases/{owned_case.number}/report")
    second = client.get(f"/cases/{owned_case.number}/report")

    for export in (first, second):
        assert export.status_code == 200
        assert export.headers["content-disposition"] == (
            f'attachment; filename="{owned_case.number}-report.html"'
        )
    assert first.content == second.content
    first_hash = hashlib.sha256(first.content).hexdigest()
    second_hash = hashlib.sha256(second.content).hexdigest()
    assert first_hash == second_hash

    stored = [row["content_hash"] for row in rows(owned_case.database, "SELECT * FROM reports")]
    assert stored == [first_hash, second_hash]
    audited = [
        json.loads(row["metadata_json"])["content_hash"]
        for export in (first, second)
        for row in request_audits(owned_case.database, export)
        if row["action"] == "report.export"
    ]
    assert audited == [first_hash, second_hash]

    evidence["bytes_identical"] = True
    evidence["sha256_equal"] = True
    evidence["report_size_bytes_equal"] = len(first.content) == len(second.content)
    evidence["reports_rows_with_same_hash"] = len(stored)
    evidence["report_export_audits_with_same_hash"] = len(audited)
