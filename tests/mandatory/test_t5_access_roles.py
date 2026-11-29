"""T5: role separation (D-25), checked over every route the contract gives one role.

The route lists come from the S11a route matrix (``tests/security/test_route_matrix.py``),
so a route added to the contract table is covered here without a second list.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.repositories.settings import get_score_threshold
from evidence_desk.services.auth import AuthUser
from tests.conftest import login
from tests.mandatory.helpers import count, rows, upload_fixture
from tests.security.conftest import OwnedCase
from tests.security.helpers import (
    NORMAL_ARTIFACT,
    csrf_headers,
    manifest_bytes,
    request_audits,
    threshold_token,
)
from tests.security.test_route_matrix import (
    ADMIN_ONLY,
    ANALYST_ONLY,
    CONTRACT_ROUTES,
    OWNER_ONLY,
    Route,
)

# Analyst column is index 1, other Analyst 2, Admin 3 (ROLES in the matrix).
ADMIN_ROUTES = [
    route
    for route in CONTRACT_ROUTES
    if route.outcomes[1] is ADMIN_ONLY and not route.path.startswith("/admin/users")
]
OWNER_ROUTES = [
    route
    for route in CONTRACT_ROUTES
    if route.outcomes[2] is OWNER_ONLY and route.outcomes[3] is ANALYST_ONLY
]


def _send(
    client: TestClient, route: Route, case_number: str, *, manifest_id: int, token: str
) -> Response:
    """Send a request that would succeed for the right role, so only the role is wrong."""
    path = route.path.replace("{case_number}", case_number)
    data: dict[str, str] = {}
    files: dict[str, tuple[str, bytes, str]] = {}
    if path.endswith("/manifests"):
        files = {"manifest": ("trusted.json", manifest_bytes(NORMAL_ARTIFACT), "application/json")}
    elif path.endswith("/evidence"):
        data = {"manifest_id": str(manifest_id)}
        files = {"artifact": (NORMAL_ARTIFACT.name, NORMAL_ARTIFACT.read_bytes(), "text/json")}
    elif path.endswith("/notes"):
        data = {"body": "Note the Admin must not be able to add"}
    elif path.endswith("/review"):
        data = {"threshold": "6"}
    elif path.endswith("/confirm"):
        data = {"decision": "confirm", "token": token}
    return client.request(
        route.method,
        path,
        data=data or None,
        files=files or None,
        headers=csrf_headers(client) if route.method == "POST" else None,
        follow_redirects=False,
    )


def _assert_denied_and_audited(
    owned_case: OwnedCase, response: Response, route: Route, case_number: str, actor: str
) -> str:
    expected = ADMIN_ONLY if route in ADMIN_ROUTES else ANALYST_ONLY
    assert response.status_code == 403, route.label
    (audit,) = request_audits(owned_case.database, response)
    assert (audit["action"], audit["result"], audit["reason"]) == (
        "access.denied",
        "denied",
        "FORBIDDEN",
    ), route.label
    assert audit["actor_username"] == actor
    assert json.loads(audit["metadata_json"]) == {
        "method": route.method,
        "path": route.path.replace("{case_number}", case_number),
        "required_role": expected.required_role,
    }
    return f"{route.label} -> 403 access.denied (required_role={expected.required_role})"


def test_t5_analyst_is_denied_every_admin_route(
    app: FastAPI,
    client: TestClient,
    owned_case: OwnedCase,
    create_user: Callable[..., AuthUser],
    evidence: dict[str, Any],
) -> None:
    """
    ID: T5.1
    Title: An Analyst cannot perform any Admin-only action
    Preconditions: An Admin and an Analyst exist; the Analyst owns a case and is signed
        in. The Admin has opened a genuine threshold review, so a validly signed
        confirmation token exists.
    Input: As the Analyst, send a well-formed request with a valid CSRF token to each
        Admin-only route in the contract: register a manifest, view the audit log, view
        settings, review a threshold change and confirm it with the Admin's real token.
    Expected: Every request gets 403 FORBIDDEN and exactly one access.denied audit row
        (actor = the Analyst, required_role admin); the threshold stays 5 and no
        manifest is registered.
    """
    assert {route.path for route in ADMIN_ROUTES} == {
        "/cases/{case_number}/manifests",
        "/admin/audit",
        "/admin/settings",
        "/admin/settings/threshold/review",
        "/admin/settings/threshold/confirm",
    }
    admin = create_user()
    admin_client = TestClient(app)
    assert login(admin_client, username=admin.username).status_code == 303
    admin_token = threshold_token(admin_client, "6")

    denials = []
    for route in ADMIN_ROUTES:
        response = _send(client, route, owned_case.number, manifest_id=0, token=admin_token)
        denials.append(
            _assert_denied_and_audited(
                owned_case, response, route, owned_case.number, owned_case.owner.username
            )
        )

    with owned_case.database.connect() as connection:
        assert get_score_threshold(connection) == 5
    assert count(owned_case.database, "manifests") == 0
    assert not rows(
        owned_case.database,
        "SELECT id FROM audit_events WHERE action LIKE 'config.threshold.%'",
    )

    evidence["denied"] = denials
    evidence["threshold_after"] = 5
    evidence["manifests_registered"] = 0


def test_t5_admin_is_denied_every_owner_route(
    app: FastAPI,
    client: TestClient,
    owned_case: OwnedCase,
    create_user: Callable[..., AuthUser],
    evidence: dict[str, Any],
) -> None:
    """
    ID: T5.2
    Title: The Admin cannot act on an Analyst's case data (separation of duties)
    Preconditions: The owning Analyst has uploaded normal-01 to their case, so the
        evidence, analysis, timeline and report exist. An Admin is signed in.
    Input: As the Admin, send a well-formed request with a valid CSRF token to each
        owner-only route in the contract: upload evidence, re-run analysis, view the
        timeline, add a note and download the report.
    Expected: Every request gets 403 FORBIDDEN and exactly one access.denied audit row
        (actor = the Admin, required_role analyst); evidence, analysis results, notes
        and reports are unchanged.
    """
    assert {route.path for route in OWNER_ROUTES} == {
        "/cases/{case_number}/evidence",
        "/cases/{case_number}/analysis",
        "/cases/{case_number}/timeline",
        "/cases/{case_number}/notes",
        "/cases/{case_number}/report",
    }
    response = upload_fixture(client, owned_case.database, owned_case.number, "normal-01-student")
    assert response.status_code == 303
    (manifest,) = rows(owned_case.database, "SELECT id FROM manifests")
    manifest_id = int(manifest["id"])
    tables = ("evidence", "analysis_results", "notes", "reports", "events")
    before = {table: count(owned_case.database, table) for table in tables}

    admin = create_user()
    assert login(client, username=admin.username).status_code == 303
    denials = []
    for route in OWNER_ROUTES:
        response = _send(client, route, owned_case.number, manifest_id=manifest_id, token="")
        denials.append(
            _assert_denied_and_audited(
                owned_case, response, route, owned_case.number, admin.username
            )
        )
        assert "Security test case" not in response.text  # the case title does not leak

    assert {table: count(owned_case.database, table) for table in tables} == before
    evidence["denied"] = denials
    evidence["rows_unchanged"] = before
