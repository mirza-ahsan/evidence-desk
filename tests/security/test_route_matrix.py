"""Route access matrix for application.md §1 and the request guards in D-25."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from httpx2 import Response
from starlette.routing import Mount

from evidence_desk.services.auth import AuthUser
from tests.conftest import TEST_PASSWORD, login
from tests.security.conftest import OwnedCase
from tests.security.helpers import (
    NORMAL_ARTIFACT,
    assert_no_internal_details,
    create_case,
    csrf_headers,
    manifest_bytes,
    register,
    request_audits,
    threshold_token,
    upload,
)

ROLES = ("anonymous", "owner", "other-analyst", "admin")


@dataclass(frozen=True)
class Outcome:
    status: int
    action: str | None = None
    reason: str | None = None
    required_role: str | None = None


PUBLIC = Outcome(200)
REDIRECT = Outcome(303)
# CONTRACT-GAP: D-25 requires audit coverage for denials, but §4 does not spell
# out access.denied fields when an unauthenticated caller has no actor or role.
# Unauthenticated requests are refused without an audit row (application.md §1).
AUTH = Outcome(401, None, "AUTH_REQUIRED")
ADMIN_ONLY = Outcome(403, "access.denied", "FORBIDDEN", "admin")
ANALYST_ONLY = Outcome(403, "access.denied", "FORBIDDEN", "analyst")
OWNER_ONLY = Outcome(404, "access.denied", "NOT_FOUND", "owner")


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    outcomes: tuple[Outcome, Outcome, Outcome, Outcome]
    pending: str | None = None

    @property
    def key(self) -> tuple[str, str]:
        return self.method, self.path

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


# Columns in order: anonymous, owning Analyst, other Analyst, Admin.
CONTRACT_ROUTES = (
    Route("GET", "/healthz", (PUBLIC, PUBLIC, PUBLIC, PUBLIC)),
    Route("GET", "/api/me", (AUTH, PUBLIC, PUBLIC, PUBLIC)),
    Route("GET", "/login", (PUBLIC, REDIRECT, REDIRECT, REDIRECT)),
    Route("POST", "/login", (REDIRECT, REDIRECT, REDIRECT, REDIRECT)),
    Route("POST", "/logout", (AUTH, REDIRECT, REDIRECT, REDIRECT)),
    Route("GET", "/", (PUBLIC, PUBLIC, PUBLIC, PUBLIC)),  # public landing page when signed out
    Route("GET", "/cases", (AUTH, PUBLIC, PUBLIC, PUBLIC)),
    Route("GET", "/cases/new", (AUTH, PUBLIC, PUBLIC, ANALYST_ONLY)),
    Route("POST", "/cases", (AUTH, REDIRECT, REDIRECT, ANALYST_ONLY)),
    Route("GET", "/cases/{case_number}", (AUTH, PUBLIC, OWNER_ONLY, PUBLIC)),
    Route("POST", "/cases/{case_number}/manifests", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
    Route("POST", "/cases/{case_number}/evidence", (AUTH, REDIRECT, OWNER_ONLY, ANALYST_ONLY)),
    Route(
        "POST", "/cases/{case_number}/analysis", (AUTH, REDIRECT, OWNER_ONLY, ANALYST_ONLY), "S07"
    ),
    Route("GET", "/cases/{case_number}/timeline", (AUTH, PUBLIC, OWNER_ONLY, ANALYST_ONLY), "S07"),
    Route("POST", "/cases/{case_number}/notes", (AUTH, REDIRECT, OWNER_ONLY, ANALYST_ONLY)),
    Route("GET", "/cases/{case_number}/report", (AUTH, PUBLIC, OWNER_ONLY, ANALYST_ONLY), "S10"),
    Route("GET", "/account", (AUTH, PUBLIC, PUBLIC, PUBLIC)),
    Route("GET", "/account/password", (AUTH, REDIRECT, REDIRECT, REDIRECT)),
    Route("POST", "/account/username", (AUTH, REDIRECT, REDIRECT, REDIRECT)),
    Route("POST", "/account/password", (AUTH, REDIRECT, REDIRECT, REDIRECT)),
    Route("GET", "/admin/users", (AUTH, ADMIN_ONLY, ADMIN_ONLY, PUBLIC)),
    Route("POST", "/admin/users", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
    Route("POST", "/admin/users/{user_id}/disable", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
    Route("POST", "/admin/users/{user_id}/enable", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
    Route("POST", "/admin/users/{user_id}/password", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
    Route("POST", "/admin/users/{user_id}/promote", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
    Route("GET", "/admin/audit", (AUTH, ADMIN_ONLY, ADMIN_ONLY, PUBLIC)),
    Route("GET", "/admin/settings", (AUTH, ADMIN_ONLY, ADMIN_ONLY, PUBLIC)),
    Route("POST", "/admin/settings/threshold/review", (AUTH, ADMIN_ONLY, ADMIN_ONLY, PUBLIC)),
    Route("POST", "/admin/settings/threshold/confirm", (AUTH, ADMIN_ONLY, ADMIN_ONLY, REDIRECT)),
)

# Public infrastructure outside §1, listed explicitly so discovery has no exclusions.
INFRASTRUCTURE_ROUTES = (
    Route("GET", "/api/health", (PUBLIC, PUBLIC, PUBLIC, PUBLIC)),
    Route("GET", "/static", (PUBLIC, PUBLIC, PUBLIC, PUBLIC)),
    Route("HEAD", "/static", (PUBLIC, PUBLIC, PUBLIC, PUBLIC)),
)
ROUTES = CONTRACT_ROUTES + INFRASTRUCTURE_ROUTES


@pytest.fixture
def installed_routes(app: FastAPI) -> set[tuple[str, str]]:
    # FastAPI stores included routers as wrappers. The iterator resolves
    # nested includes and prefixes, including routes excluded from OpenAPI.
    routes = set()
    for route in iter_route_contexts(app.routes):
        assert route.path is not None, f"Unclassified app route: {route.original_route!r}"
        original = route.original_route
        if isinstance(original, Mount) and isinstance(original.app, StaticFiles):
            methods = {"GET", "HEAD"}
        else:
            methods = route.methods or {type(original).__name__}
        routes.update((method, route.path) for method in methods)
    return routes


def test_matrix_accounts_for_installed_routes(installed_routes: set[tuple[str, str]]) -> None:
    """Input: app.routes. Expected: every method/path has a table row. Threat: TH-01–TH-04."""
    table = {route.key for route in ROUTES}
    required = {route.key for route in ROUTES if route.pending is None}
    assert len(table) == len(ROUTES), "Duplicate matrix rows"
    assert not installed_routes - table, f"Routes missing from matrix: {installed_routes - table}"
    assert not required - installed_routes, (
        f"Required routes missing: {required - installed_routes}"
    )


def require_installed(route: Route, installed: set[tuple[str, str]]) -> None:
    if route.pending and route.key not in installed:
        pytest.skip(f"{route.label} is pending {route.pending}")


def route_path(route: Route, owned_case: OwnedCase) -> str:
    return route.path.replace("{case_number}", owned_case.number).replace(
        "{user_id}", str(owned_case.owner.id)
    )


@pytest.fixture
def request_as(
    client: TestClient, owned_case: OwnedCase, create_user: Callable[..., AuthUser]
) -> Callable[..., Response]:
    def send(route: Route, role: str, *, with_csrf: bool = True) -> Response:
        path = route_path(route, owned_case)
        data: dict[str, str] = {}
        files: dict[str, tuple[str, bytes, str]] = {}

        if route.path.endswith(("/evidence", "/analysis", "/timeline", "/report")):
            manifest_id = register(
                owned_case.database, owned_case.number, manifest_bytes(NORMAL_ARTIFACT)
            )
            body = NORMAL_ARTIFACT.read_bytes()
            if route.path.endswith("/evidence"):
                data = {"manifest_id": str(manifest_id)}
                files = {"artifact": (NORMAL_ARTIFACT.name, body, "application/json")}
            else:
                assert (
                    upload(
                        client, owned_case.number, manifest_id, NORMAL_ARTIFACT.name, body
                    ).status_code
                    == 303
                )

        if role == "anonymous":
            client.cookies.delete("ed_session")
        elif role != "owner":
            actor = create_user(username=role, role="admin" if role == "admin" else "analyst")
            assert login(client, username=actor.username).status_code == 303

        if route.key == ("POST", "/login"):
            data = {"username": owned_case.owner.username, "password": TEST_PASSWORD}
        elif route.key == ("POST", "/cases"):
            data = {"title": "Another security test case"}
        elif route.key == ("POST", "/admin/users"):
            data = {
                "username": "new-matrix-user",
                "role": "analyst",
                "password": TEST_PASSWORD,
                "confirm_password": TEST_PASSWORD,
            }
        elif route.key == ("POST", "/admin/users/{user_id}/password"):
            data = {"password": TEST_PASSWORD + "2", "confirm_password": TEST_PASSWORD + "2"}
        elif route.key == ("POST", "/admin/users/{user_id}/promote"):
            data = {"confirm": "yes"}
        elif route.key == ("POST", "/account/username"):
            data = {"username": "renamed-matrix-user", "current_password": TEST_PASSWORD}
        elif route.key == ("POST", "/account/password"):
            data = {
                "current_password": TEST_PASSWORD,
                "new_password": TEST_PASSWORD + "2",
                "confirm_password": TEST_PASSWORD + "2",
            }
        elif path.endswith("/manifests"):
            files = {
                "manifest": ("trusted.json", manifest_bytes(NORMAL_ARTIFACT), "application/json")
            }
        elif path.endswith("/notes"):
            data = {"body": "A case note for the route matrix"}
        elif path.endswith("/review"):
            data = {"threshold": "6"}
        elif path.endswith("/confirm"):
            token = threshold_token(client) if role == "admin" else "unused"
            data = {"decision": "confirm", "token": token}
        elif path == "/static":
            path = "/static/app.css"

        return client.request(
            route.method,
            path,
            data=data or None,
            files=files or None,
            headers=csrf_headers(client) if with_csrf and route.method == "POST" else None,
            follow_redirects=False,
        )

    return send


@pytest.mark.parametrize(
    ("route", "role", "expected"),
    [
        pytest.param(
            route,
            role,
            outcome,
            id=f"{route.label}-{role}",
        )
        for route in ROUTES
        for role, outcome in zip(ROLES, route.outcomes, strict=True)
    ],
)
def test_route_role_matrix(
    route: Route,
    role: str,
    expected: Outcome,
    installed_routes: set[tuple[str, str]],
    request_as: Callable[..., Response],
    owned_case: OwnedCase,
) -> None:
    """Input: valid route request as each role. Expected: table status and denial audit.

    Threats: TH-01 (Analyst to Admin), TH-02 (Admin to Analyst), TH-03 (foreign case),
    TH-10 (manifest registration), TH-14 (threshold changes) and TH-19 (audit).
    """
    require_installed(route, installed_routes)
    response = request_as(route, role)
    assert response.status_code == expected.status
    if expected.status >= 400:
        assert_no_internal_details(response)
    denied = [
        row for row in request_audits(owned_case.database, response) if row["result"] == "denied"
    ]
    if expected.action is None:
        assert denied == []
    else:
        (row,) = denied
        assert (row["action"], row["reason"]) == (expected.action, expected.reason)
        assert row["actor_username"] == role
        metadata = json.loads(row["metadata_json"])
        assert metadata == {
            "method": route.method,
            "path": route_path(route, owned_case),
            "required_role": expected.required_role,
        }


@pytest.mark.parametrize(
    "route", [r for r in CONTRACT_ROUTES if r.method == "POST"], ids=lambda r: r.label
)
def test_each_post_rejects_missing_csrf(
    route: Route,
    installed_routes: set[tuple[str, str]],
    request_as: Callable[..., Response],
    owned_case: OwnedCase,
) -> None:
    """Input: valid POST from an eligible caller without a submitted token.

    Expected: 403 CSRF_FAILED and one csrf.rejected audit row. Threat: TH-04.
    """
    require_installed(route, installed_routes)
    role = next(
        role for role, outcome in zip(ROLES, route.outcomes, strict=True) if outcome.status < 400
    )
    response = request_as(route, role, with_csrf=False)
    assert response.status_code == 403
    assert "CSRF validation failed" in response.text
    (row,) = request_audits(owned_case.database, response)
    assert (row["action"], row["result"], row["reason"]) == (
        "csrf.rejected",
        "denied",
        "CSRF_FAILED",
    )
    assert row["actor_username"] == (None if role == "anonymous" else role)
    assert json.loads(row["metadata_json"]) == {
        "method": "POST",
        "path": route_path(route, owned_case),
    }


@pytest.mark.parametrize(
    "route",
    [r for r in CONTRACT_ROUTES if r.outcomes[0] is AUTH],
    ids=lambda r: r.label,
)
def test_anonymous_request_is_refused_without_audit(
    route: Route,
    installed_routes: set[tuple[str, str]],
    request_as: Callable[..., Response],
    owned_case: OwnedCase,
) -> None:
    """Input: anonymous request to a session-required route.

    Expected: 401 AUTH_REQUIRED, no protected data, and no audit row. Unauthenticated
    requests carry no identity and are routine after session expiry, so auditing them
    would let anyone flood the log (application.md §1). Threats: TH-01, TH-19.
    """
    require_installed(route, installed_routes)
    response = request_as(route, "anonymous")
    assert response.status_code == AUTH.status
    assert_no_internal_details(response)
    assert request_audits(owned_case.database, response) == []


def test_case_lists_and_admin_header_keep_case_data_scoped(
    client: TestClient, owned_case: OwnedCase, create_user: Callable[..., AuthUser]
) -> None:
    """Input: two Analysts' titled cases and an owner note. Expected: isolated lists and
    Admin access to both headers, with the note visible only to its owner. Threats: TH-02, TH-03.
    """
    owner_note = "private note for forensic profile owner"
    assert (
        client.post(
            f"/cases/{owned_case.number}/notes",
            data={"body": owner_note},
            headers=csrf_headers(client),
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert owner_note in client.get(f"/cases/{owned_case.number}").text

    other = create_user(username="second", role="analyst")
    assert login(client, username=other.username).status_code == 303
    other_case = create_case(client, "Second Analyst profile")
    for path in ("/", "/cases"):
        response = client.get(path)
        assert other_case in response.text
        assert owned_case.number not in response.text

    admin = create_user()
    assert login(client, username=admin.username).status_code == 303
    listing = client.get("/cases")
    assert all(number in listing.text for number in (owned_case.number, other_case))
    response = client.get(f"/cases/{owned_case.number}")
    assert response.status_code == 200
    assert owned_case.number in response.text
    assert owner_note not in response.text
