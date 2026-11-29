"""Admin threshold change with signed two-step confirmation (D-21, D-24, C3)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.repositories.settings import get_score_threshold, set_score_threshold
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.settings import (
    CONFIRMATION_TTL_SECONDS,
    ThresholdService,
    issue_confirmation_token,
    parse_threshold,
    verify_confirmation_signature,
)
from evidence_desk.web.routes.admin import get_threshold_service

from .conftest import csrf_token, login

START = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
TOKEN_PATTERN = re.compile(r'name="token" value="([^"]+)"')


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock(app: FastAPI, settings: Settings) -> FakeClock:
    fake = FakeClock(START)
    secret = settings.secret_key.get_secret_value()
    app.dependency_overrides[get_threshold_service] = lambda: ThresholdService(
        app.state.database, secret, clock=fake
    )
    return fake


@pytest.fixture
def admin(client: TestClient, create_user: Callable[..., AuthUser]) -> AuthUser:
    user = create_user(username="admin", role="admin")
    assert login(client, username="admin").status_code == 303
    return user


def _secret(settings: Settings) -> str:
    return settings.secret_key.get_secret_value()


def _threshold(app: FastAPI) -> int:
    with app.state.database.connect() as connection:
        return get_score_threshold(connection)


def _events(app: FastAPI, *actions: str) -> list[sqlite3.Row]:
    placeholders = ",".join("?" for _ in actions)
    with app.state.database.connect() as connection:
        return connection.execute(
            f"SELECT * FROM audit_events WHERE action IN ({placeholders}) ORDER BY id",  # noqa: S608
            actions,
        ).fetchall()


def _review(client: TestClient, value: str) -> str:
    response = client.post(
        "/admin/settings/threshold/review",
        data={"threshold": value, "csrf_token": csrf_token(client)},
    )
    assert response.status_code == 200
    match = TOKEN_PATTERN.search(response.text)
    assert match, "review page did not include a confirmation token"
    return match.group(1)


def _confirm(client: TestClient, token: str, decision: str = "confirm") -> Response:
    return client.post(
        "/admin/settings/threshold/confirm",
        data={"token": token, "decision": decision, "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# --- Token format (application.md §2) -------------------------------------------------


def test_token_matches_the_contract_format() -> None:
    token = issue_confirmation_token("k", uid=3, old=5, new=7, now=START)

    encoded, signature = token.split(".")
    payload = _unb64(encoded)
    assert json.loads(payload) == {
        "uid": 3,
        "old": 5,
        "new": 7,
        "exp": int(START.timestamp()) + CONFIRMATION_TTL_SECONDS,
    }
    assert list(json.loads(payload)) == ["uid", "old", "new", "exp"]
    assert signature == hmac.new(b"k", payload, hashlib.sha256).hexdigest()
    assert "=" not in encoded


def test_token_round_trips_and_rejects_another_key() -> None:
    token = issue_confirmation_token("k", uid=3, old=5, new=7, now=START)

    payload = verify_confirmation_signature("k", token)

    assert (payload.uid, payload.old, payload.new) == (3, 5, 7)
    assert payload.expires_at == "2026-11-29T12:05:00.000000Z"
    with pytest.raises(AppError) as excinfo:
        verify_confirmation_signature("other-key", token)
    assert excinfo.value.code == "FORBIDDEN"


@pytest.mark.parametrize(
    "token",
    [
        "",
        "no-dot",
        "a.b.c",
        "!!!." + "0" * 64,
        "abc." + "Z" * 64,
        "abc." + "0" * 63,
        "x" * 600 + "." + "0" * 64,
    ],
)
def test_malformed_tokens_are_rejected(token: str) -> None:
    with pytest.raises(AppError) as excinfo:
        verify_confirmation_signature("k", token)
    assert excinfo.value.code == "FORBIDDEN"


@pytest.mark.parametrize(
    "payload",
    [
        b"[1, 2, 3]",
        b'{"uid": 1, "old": 5, "new": 7}',
        b'{"uid": 1, "old": 5, "new": 7, "exp": 1, "extra": 1}',
        b'{"uid": true, "old": 5, "new": 7, "exp": 1}',
        b'{"uid": 1, "old": "5", "new": 7, "exp": 1}',
        b"\xff\xfe",
    ],
)
def test_signed_but_malformed_payloads_are_rejected(payload: bytes) -> None:
    token = f"{_b64(payload)}.{hmac.new(b'k', payload, hashlib.sha256).hexdigest()}"
    with pytest.raises(AppError) as excinfo:
        verify_confirmation_signature("k", token)
    assert excinfo.value.code == "FORBIDDEN"


@pytest.mark.parametrize("raw", ["1", "5", "50", " 7 ", "07"])
def test_parse_threshold_accepts_whole_numbers_in_range(raw: str) -> None:
    assert parse_threshold(raw) == int(raw)


@pytest.mark.parametrize(
    "raw", ["0", "51", "-1", "100", "", " ", "abc", "7.5", "1e1", "+5", "٥", "5000"]
)
def test_parse_threshold_rejects_other_values(raw: str) -> None:
    with pytest.raises(AppError) as excinfo:
        parse_threshold(raw)
    assert excinfo.value.code == "INVALID_THRESHOLD"
    assert excinfo.value.status_code == 422


# --- Settings page and review --------------------------------------------------------


@pytest.mark.usefixtures("clock")
def test_settings_page_shows_current_threshold(client: TestClient, admin: AuthUser) -> None:
    response = client.get("/admin/settings")

    assert response.status_code == 200
    assert 'id="current-threshold">5<' in response.text
    assert 'action="/admin/settings/threshold/review"' in response.text
    assert "not proof of malicious activity" in response.text


@pytest.mark.usefixtures("clock")
def test_review_shows_current_and_proposed_with_token_and_csrf(
    client: TestClient, admin: AuthUser
) -> None:
    response = client.post(
        "/admin/settings/threshold/review",
        data={"threshold": "7", "csrf_token": csrf_token(client)},
    )

    assert response.status_code == 200
    assert 'id="confirm-current">5<' in response.text
    assert 'id="confirm-proposed">7<' in response.text
    assert 'name="csrf_token"' in response.text
    assert 'value="confirm"' in response.text
    assert 'value="cancel"' in response.text
    assert TOKEN_PATTERN.search(response.text)


@pytest.mark.usefixtures("clock")
def test_review_of_unchanged_value_issues_no_token(
    app: FastAPI, client: TestClient, admin: AuthUser
) -> None:
    response = client.post(
        "/admin/settings/threshold/review",
        data={"threshold": "5", "csrf_token": csrf_token(client)},
    )

    assert response.status_code == 200
    assert "already 5" in response.text
    assert not TOKEN_PATTERN.search(response.text)
    assert _events(app, "config.threshold.change", "config.threshold.cancel") == []


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize("value", ["0", "51", "-3", "abc", "7.5", "", "1e1"])
def test_review_rejects_out_of_range_and_non_integer_values(
    app: FastAPI, client: TestClient, admin: AuthUser, value: str
) -> None:
    response = client.post(
        "/admin/settings/threshold/review",
        data={"threshold": value, "csrf_token": csrf_token(client)},
    )

    assert response.status_code == 422
    assert "whole number from 1 to 50" in response.text
    assert not TOKEN_PATTERN.search(response.text)
    assert _threshold(app) == 5


# --- Confirm and cancel --------------------------------------------------------------


def test_confirm_applies_change_and_audits_old_and_new_values(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    token = _review(client, "7")
    clock.advance(CONFIRMATION_TTL_SECONDS - 1)

    response = client.post(
        "/admin/settings/threshold/confirm",
        data={"token": token, "decision": "confirm", "csrf_token": csrf_token(client)},
        headers={"X-Request-ID": "req-threshold-1"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/admin/settings?status=changed"
    assert _threshold(app) == 7
    [event] = _events(app, "config.threshold.change")
    assert event["result"] == "success"
    assert event["actor_user_id"] == admin.id
    assert event["actor_username"] == "admin"
    assert event["role"] == "admin"
    assert event["correlation_id"] == "req-threshold-1"
    assert json.loads(event["metadata_json"]) == {"old_value": 5, "new_value": 7}
    with app.state.database.connect() as connection:
        row = connection.execute(
            "SELECT updated_by FROM settings WHERE key = 'score_threshold'"
        ).fetchone()
    assert row["updated_by"] == admin.id

    page = client.get("/admin/settings?status=changed")
    assert 'id="current-threshold">7<' in page.text
    assert "was changed" in page.text


def test_confirmation_token_is_never_written_to_audit(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    token = _review(client, "8")
    _confirm(client, token)
    _confirm(client, token)  # replay: now stale, audited as a failure

    with app.state.database.connect() as connection:
        rows = connection.execute("SELECT * FROM audit_events").fetchall()
    dumped = json.dumps([dict(row) for row in rows])
    assert token not in dumped
    assert token.split(".")[1] not in dumped


def test_cancel_changes_nothing_and_is_audited(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    token = _review(client, "9")

    response = _confirm(client, token, decision="cancel")

    assert response.status_code == 303
    assert response.headers["location"] == "/admin/settings?status=cancelled"
    assert _threshold(app) == 5
    assert _events(app, "config.threshold.change") == []
    [event] = _events(app, "config.threshold.cancel")
    assert event["result"] == "success"
    assert event["actor_user_id"] == admin.id
    assert json.loads(event["metadata_json"]) == {"old_value": 5, "proposed_value": 9}


def test_forged_signature_is_rejected(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    forged = issue_confirmation_token("attacker-key", uid=admin.id, old=5, new=40, now=START)

    response = _confirm(client, forged)

    assert response.status_code == 403
    assert _threshold(app) == 5
    [event] = _events(app, "config.threshold.change")
    assert (event["result"], event["reason"]) == ("failure", "FORBIDDEN")
    assert event["metadata_json"] is None


def test_tampered_payload_is_rejected(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    encoded, signature = _review(client, "7").split(".")
    payload = json.loads(_unb64(encoded))
    payload["new"] = 50
    tampered = f"{_b64(json.dumps(payload, separators=(',', ':')).encode())}.{signature}"

    response = _confirm(client, tampered)

    assert response.status_code == 403
    assert _threshold(app) == 5
    assert [row["result"] for row in _events(app, "config.threshold.change")] == ["failure"]


@pytest.mark.parametrize("decision", ["confirm", "cancel"])
def test_tampered_token_cannot_be_cancelled_either(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock, decision: str
) -> None:
    token = _review(client, "7")
    tampered = token[:-1] + ("0" if token[-1] != "0" else "1")

    response = _confirm(client, tampered, decision=decision)

    assert response.status_code == 403
    assert _events(app, "config.threshold.cancel") == []
    assert _threshold(app) == 5


def test_expired_token_is_rejected(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    token = _review(client, "7")
    clock.advance(CONFIRMATION_TTL_SECONDS)

    response = _confirm(client, token)

    assert response.status_code == 409
    assert "expired" in response.text
    assert _threshold(app) == 5
    [event] = _events(app, "config.threshold.change")
    assert (event["result"], event["reason"]) == ("failure", "CONFIRMATION_EXPIRED")
    assert json.loads(event["metadata_json"]) == {"old_value": 5, "new_value": 7}


def test_expired_token_can_still_be_cancelled(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    token = _review(client, "7")
    clock.advance(CONFIRMATION_TTL_SECONDS * 10)

    assert _confirm(client, token, decision="cancel").status_code == 303
    assert _threshold(app) == 5


def test_another_admins_token_is_rejected(
    app: FastAPI,
    client: TestClient,
    admin: AuthUser,
    clock: FakeClock,
    create_user: Callable[..., AuthUser],
) -> None:
    token = _review(client, "7")
    other = create_user(username="admin2", role="admin")
    other_client = TestClient(app)
    assert login(other_client, username="admin2").status_code == 303

    response = _confirm(other_client, token)

    assert response.status_code == 403
    assert _threshold(app) == 5
    [event] = _events(app, "config.threshold.change")
    assert (event["result"], event["reason"]) == ("failure", "FORBIDDEN")
    assert event["actor_user_id"] == other.id
    assert _confirm(other_client, token, decision="cancel").status_code == 403


def test_stale_value_between_review_and_confirm_is_rejected(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    token = _review(client, "7")
    with app.state.database.transaction() as connection:
        set_score_threshold(connection, 9, updated_by=admin.id, timestamp="2026-11-29T12:01:00Z")

    response = _confirm(client, token)

    assert response.status_code == 409
    assert _threshold(app) == 9
    [event] = _events(app, "config.threshold.change")
    assert (event["result"], event["reason"]) == ("failure", "STALE_CONFIRMATION")


def test_replayed_token_is_stale_after_it_was_used(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    first = _review(client, "7")
    second = _review(client, "12")
    assert _confirm(client, first).status_code == 303

    assert _confirm(client, first).status_code == 409
    assert _confirm(client, second).status_code == 409
    assert _threshold(app) == 7


@pytest.mark.usefixtures("clock")
def test_unknown_decision_is_rejected(app: FastAPI, client: TestClient, admin: AuthUser) -> None:
    token = _review(client, "7")

    response = _confirm(client, token, decision="yes")

    assert response.status_code == 400
    assert _threshold(app) == 5


def test_client_flag_without_token_is_not_trusted(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock
) -> None:
    response = client.post(
        "/admin/settings/threshold/confirm",
        data={
            "decision": "confirm",
            "confirmed": "true",
            "threshold": "40",
            "csrf_token": csrf_token(client),
        },
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert _threshold(app) == 5


# --- Role and CSRF -------------------------------------------------------------------


@pytest.mark.usefixtures("clock")
def test_analyst_post_to_confirm_with_valid_looking_token_is_denied_and_audited(
    app: FastAPI,
    client: TestClient,
    settings: Settings,
    create_user: Callable[..., AuthUser],
) -> None:
    admin = create_user(username="admin", role="admin")
    analyst = create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303
    # Correctly signed with the real key, even bound to the analyst's own ID.
    for uid in (admin.id, analyst.id):
        token = issue_confirmation_token(_secret(settings), uid=uid, old=5, new=40, now=START)
        response = _confirm(client, token)
        assert response.status_code == 403

    assert _threshold(app) == 5
    assert _events(app, "config.threshold.change") == []
    denials = _events(app, "access.denied")
    assert len(denials) == 2
    for row in denials:
        assert row["actor_user_id"] == analyst.id
        assert row["reason"] == "FORBIDDEN"
        assert json.loads(row["metadata_json"]) == {
            "method": "POST",
            "path": "/admin/settings/threshold/confirm",
            "required_role": "admin",
        }


@pytest.mark.usefixtures("clock")
def test_analyst_role_check_runs_before_csrf(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.post(
        "/admin/settings/threshold/confirm",
        data={"token": "x.y", "decision": "confirm"},
    )

    assert response.status_code == 403
    assert "You do not have permission" in response.text
    assert len(_events(app, "access.denied")) == 1


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/admin/settings"),
        ("POST", "/admin/settings/threshold/review"),
    ],
)
def test_analyst_cannot_reach_settings_or_review(
    app: FastAPI,
    client: TestClient,
    create_user: Callable[..., AuthUser],
    method: str,
    path: str,
) -> None:
    create_user(username="analyst", role="analyst")
    assert login(client, username="analyst").status_code == 303

    response = client.request(method, path, data={"threshold": "7", "csrf_token": "x"})

    assert response.status_code == 403
    assert TOKEN_PATTERN.search(response.text) is None
    [row] = _events(app, "access.denied")
    assert json.loads(row["metadata_json"])["path"] == path


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/admin/settings"),
        ("POST", "/admin/settings/threshold/review"),
        ("POST", "/admin/settings/threshold/confirm"),
    ],
)
def test_signed_out_requests_need_authentication(
    client: TestClient, method: str, path: str
) -> None:
    assert client.request(method, path).status_code == 401


@pytest.mark.parametrize("csrf", [None, "wrong-token"])
def test_confirm_without_valid_csrf_is_rejected(
    app: FastAPI, client: TestClient, admin: AuthUser, clock: FakeClock, csrf: str | None
) -> None:
    token = _review(client, "7")
    data = {"token": token, "decision": "confirm"}
    if csrf is not None:
        data["csrf_token"] = csrf

    response = client.post("/admin/settings/threshold/confirm", data=data)

    assert response.status_code == 403
    assert "CSRF" in response.text
    assert _threshold(app) == 5
    assert _events(app, "config.threshold.change") == []


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize("csrf", [None, "wrong-token"])
def test_review_without_valid_csrf_is_rejected(
    client: TestClient, admin: AuthUser, csrf: str | None
) -> None:
    data = {"threshold": "7"}
    if csrf is not None:
        data["csrf_token"] = csrf

    response = client.post("/admin/settings/threshold/review", data=data)

    assert response.status_code == 403
    assert TOKEN_PATTERN.search(response.text) is None


@pytest.mark.usefixtures("clock")
def test_navigation_shows_admin_links_only_to_admins(
    client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="admin", role="admin")
    create_user(username="analyst", role="analyst")

    assert login(client, username="admin").status_code == 303
    admin_page = client.get("/admin/settings").text
    assert 'href="/admin/settings"' in admin_page
    assert 'href="/admin/audit"' in admin_page

    client.post("/logout", data={"csrf_token": csrf_token(client)})
    assert login(client, username="analyst").status_code == 303
    analyst_page = client.get("/cases").text
    assert 'href="/admin/settings"' not in analyst_page
    assert 'href="/admin/audit"' not in analyst_page


def test_full_flow_with_the_real_clock_and_service(
    app: FastAPI, client: TestClient, admin: AuthUser
) -> None:
    # No dependency override: the production service wiring is exercised.
    assert get_threshold_service not in app.dependency_overrides
    token = _review(client, "6")

    assert _confirm(client, token).status_code == 303
    assert _threshold(app) == 6
    assert "<h1>Analysis settings</h1>" in client.get("/admin/settings").text
