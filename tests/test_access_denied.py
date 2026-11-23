"""Denials are audited as access.denied and still answer generically (D-25)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable

from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.services.auth import MAX_AUDITED_PATH_LENGTH, AuthUser

from .conftest import csrf_token, login


def _denials(app: FastAPI) -> list[sqlite3.Row]:
    with app.state.database.connect() as connection:
        return connection.execute(
            "SELECT * FROM audit_events WHERE action = 'access.denied' ORDER BY id"
        ).fetchall()


def _create_case(client: TestClient) -> str:
    response = client.post(
        "/cases",
        data={"title": "Synthetic case", "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return str(response.headers["location"]).rsplit("/", 1)[-1]


def test_analyst_on_admin_route_gets_generic_403_and_is_audited(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    analyst = create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.get("/admin/audit", headers={"X-Request-ID": "req-denied-1"})

    assert response.status_code == 403
    assert "You do not have permission" in response.text
    [row] = _denials(app)
    assert row["result"] == "denied"
    assert row["reason"] == "FORBIDDEN"
    assert row["actor_user_id"] == analyst.id
    assert row["actor_username"] == "analyst"
    assert row["role"] == "analyst"
    assert row["target"] == "/admin/audit"
    assert row["correlation_id"] == "req-denied-1"
    assert json.loads(row["metadata_json"]) == {
        "method": "GET",
        "path": "/admin/audit",
        "required_role": "admin",
    }


def test_query_string_is_never_audited(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.get("/admin/audit?token=super-secret-value")

    assert response.status_code == 403
    [row] = _denials(app)
    assert json.loads(row["metadata_json"])["path"] == "/admin/audit"
    assert "super-secret-value" not in json.dumps(dict(row))


def test_unauthenticated_requests_are_not_audited_as_denials(
    app: FastAPI, client: TestClient
) -> None:
    assert client.get("/admin/audit").status_code == 401
    assert client.get("/cases/ED-anything").status_code == 401

    assert _denials(app) == []


def test_admin_route_allows_admin_without_a_denial(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303

    assert client.get("/admin/audit").status_code == 200
    assert _denials(app) == []


def test_missing_and_foreign_cases_get_the_same_404_and_both_are_audited(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="owner", role="analyst")
    intruder = create_user(username="intruder", role="analyst")
    assert login(client, username="owner").status_code == 303
    owned_case = _create_case(client)
    assert client.get(f"/cases/{owned_case}").status_code == 200

    client.cookies.clear()
    assert login(client, username="intruder").status_code == 303
    foreign = client.get(f"/cases/{owned_case}")
    missing = client.get("/cases/ED-does-not-exist")

    assert foreign.status_code == missing.status_code == 404
    assert foreign.text == missing.text
    assert "Synthetic case" not in foreign.text

    rows = _denials(app)
    assert [row["target"] for row in rows] == [owned_case, "ED-does-not-exist"]
    for row in rows:
        assert row["result"] == "denied"
        assert row["reason"] == "NOT_FOUND"
        assert row["actor_user_id"] == intruder.id
        metadata = json.loads(row["metadata_json"])
        assert metadata["method"] == "GET"
        assert metadata["required_role"] == "owner"
        assert metadata["path"] == f"/cases/{row['target']}"


def test_owner_viewing_own_case_is_not_a_denial(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="owner", role="analyst")
    assert login(client, username="owner").status_code == 303

    assert client.get(f"/cases/{_create_case(client)}").status_code == 200
    assert _denials(app) == []


def test_audited_path_and_target_are_bounded(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303
    long_number = "X" * 2000

    assert client.get(f"/cases/{long_number}").status_code == 404

    [row] = _denials(app)
    assert len(row["target"]) == MAX_AUDITED_PATH_LENGTH
    assert len(json.loads(row["metadata_json"])["path"]) == MAX_AUDITED_PATH_LENGTH
