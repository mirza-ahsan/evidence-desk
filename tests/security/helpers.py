"""HTTP setup and audit queries shared by the security suite."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.db.database import Database
from evidence_desk.services.manifests import CLI_ACTOR, register_manifest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
NORMAL_ARTIFACT = FIXTURES / "normal" / "normal-01-student.json"


def csrf_headers(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("ed_csrf")
    assert token
    return {"X-CSRF-Token": token}


def create_case(client: TestClient, title: str = "Security test case") -> str:
    response = client.post(
        "/cases", data={"title": title}, headers=csrf_headers(client), follow_redirects=False
    )
    assert response.status_code == 303
    return response.headers["location"].rsplit("/", 1)[-1]


def manifest_bytes(artifact: Path) -> bytes:
    return (FIXTURES / "manifests" / f"{artifact.stem}.manifest.json").read_bytes()


def register(database: Database, case_number: str, manifest: bytes) -> int:
    assert register_manifest(database, case_number, manifest, CLI_ACTOR)
    with database.connect() as connection:
        row = connection.execute(
            """SELECT manifests.id FROM manifests JOIN cases ON cases.id = manifests.case_id
               WHERE case_number = ? AND artifact_filename = ?""",
            (case_number, json.loads(manifest)["artifact_filename"]),
        ).fetchone()
    assert row is not None
    return int(row["id"])


def generated_manifest(filename: str, payload: bytes) -> bytes:
    return json.dumps(
        {
            "schema_version": "1",
            "artifact_filename": filename,
            "expected_sha256": hashlib.sha256(payload).hexdigest(),
        }
    ).encode()


def upload(
    client: TestClient,
    case_number: str,
    manifest_id: int | str,
    filename: str,
    payload: bytes,
) -> Response:
    return client.post(
        f"/cases/{case_number}/evidence",
        headers=csrf_headers(client),
        data={"manifest_id": str(manifest_id)},
        files={"artifact": (filename, payload, "application/json")},
        follow_redirects=False,
    )


def threshold_token(client: TestClient, threshold: str = "6") -> str:
    response = client.post(
        "/admin/settings/threshold/review",
        data={"threshold": threshold},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    match = re.search(r'name="token" value="([^"]+)"', response.text)
    assert match is not None
    return match[1]


def request_audits(database: Database, response: Response) -> list[sqlite3.Row]:
    with database.connect() as connection:
        return connection.execute(
            "SELECT * FROM audit_events WHERE correlation_id = ? ORDER BY id",
            (response.headers["X-Request-ID"],),
        ).fetchall()


def assert_no_internal_details(response: Response) -> None:
    assert not re.search(
        r"traceback|/(?:home|tmp|var|etc)/|[A-Z]:\\|\.py[\x22\x27]:?\s*,?\s*line \d+"
        r"|\b(?:SELECT .+ FROM|INSERT INTO|DELETE FROM|sqlite3\.)",
        response.text,
        re.IGNORECASE,
    )
