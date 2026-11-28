"""Sliding-window rate limiter and the login limit (D-26)."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.core.rate_limit import (
    LOGIN_MAX_FAILURES,
    LOGIN_WINDOW_SECONDS,
    RateLimits,
    SlidingWindowLimiter,
    login_key,
)
from evidence_desk.services.auth import AuthUser

from .conftest import TEST_PASSWORD, login


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --- limiter unit tests --------------------------------------------------------


def test_limits_after_the_configured_number_of_events() -> None:
    limiter = SlidingWindowLimiter(limit=3, window_seconds=60, clock=FakeClock())

    for _ in range(2):
        limiter.record("k")
        assert not limiter.is_limited("k")
    limiter.record("k")

    assert limiter.is_limited("k")


def test_window_slides_so_old_events_expire() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=2, window_seconds=60, clock=clock)
    limiter.record("k")
    clock.advance(30)
    limiter.record("k")
    assert limiter.is_limited("k")

    clock.advance(29.9)  # the first event is 59.9 s old: still inside the window
    assert limiter.is_limited("k")

    clock.advance(0.1)  # exactly 60 s old: it has left the window
    assert not limiter.is_limited("k")

    clock.advance(30)  # both events have expired
    assert not limiter.is_limited("k")
    assert limiter.tracked_keys() == 0


def test_keys_are_independent_and_reset_clears_one_key() -> None:
    limiter = SlidingWindowLimiter(limit=1, window_seconds=60, clock=FakeClock())
    limiter.record("a")
    limiter.record("b")

    limiter.reset("a")

    assert not limiter.is_limited("a")
    assert limiter.is_limited("b")
    limiter.reset("never-seen")  # resetting an unknown key is harmless


def test_try_acquire_records_until_the_limit() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=2, window_seconds=10, clock=clock)

    assert limiter.try_acquire("u")
    assert limiter.try_acquire("u")
    assert not limiter.try_acquire("u")

    clock.advance(10)
    assert limiter.try_acquire("u")


def test_retry_after_reports_when_the_key_frees_up() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=2, window_seconds=60, clock=clock)
    assert limiter.retry_after("k") == 0.0

    limiter.record("k")
    clock.advance(20)
    limiter.record("k")

    assert limiter.retry_after("k") == pytest.approx(40)
    clock.advance(40)
    assert limiter.retry_after("k") == 0.0


def test_memory_per_key_is_capped_at_the_limit() -> None:
    limiter = SlidingWindowLimiter(limit=3, window_seconds=60, clock=FakeClock())

    for _ in range(100):
        limiter.record("k")

    assert limiter.is_limited("k")
    assert limiter.retry_after("k") > 0


def test_expired_keys_are_swept_when_many_are_tracked() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=5, window_seconds=60, clock=clock, sweep_threshold=10)
    for index in range(10):
        limiter.record(f"old-{index}")
    assert limiter.tracked_keys() == 10

    clock.advance(61)
    limiter.record("fresh")

    assert limiter.tracked_keys() == 1


@pytest.mark.parametrize(("limit", "window"), [(0, 60), (5, 0), (5, -1)])
def test_invalid_configuration_is_rejected(limit: int, window: float) -> None:
    with pytest.raises(ValueError, match="must be"):
        SlidingWindowLimiter(limit=limit, window_seconds=window)


def test_try_acquire_is_thread_safe() -> None:
    limiter = SlidingWindowLimiter(limit=500, window_seconds=3600)
    acquired: list[bool] = []
    acquired_lock = threading.Lock()
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        results = [limiter.try_acquire("shared") for _ in range(200)]
        with acquired_lock:
            acquired.extend(results)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(acquired) == 1600
    assert sum(acquired) == 500


def test_login_key_casefolds_the_username_and_handles_a_missing_ip() -> None:
    assert login_key("10.0.0.1", "  ADMIN ") == login_key("10.0.0.1", "admin")
    assert login_key("10.0.0.1", "Straße") == login_key("10.0.0.1", "STRASSE")
    assert login_key("10.0.0.1", "admin") != login_key("10.0.0.2", "admin")
    assert login_key(None, "admin") == ("unknown", "admin")


def test_default_login_limits_match_d26() -> None:
    limits = RateLimits.create()

    assert LOGIN_MAX_FAILURES == 5
    assert LOGIN_WINDOW_SECONDS == 300
    assert limits.login.limit == 5
    assert limits.login.window_seconds == 300


# --- login integration -----------------------------------------------------------


@pytest.fixture
def clock(app: FastAPI) -> FakeClock:
    fake = FakeClock()
    app.state.rate_limits = RateLimits.create(clock=fake)
    return fake


def _audit_rows(app: FastAPI, action: str) -> list[dict[str, object]]:
    with app.state.database.connect() as connection:
        rows = connection.execute(
            "SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)
        ).fetchall()
    return [dict(row) for row in rows]


def _fail(client: TestClient, times: int, username: str = "admin") -> None:
    for _ in range(times):
        assert login(client, username=username, password="wrong-password-x").status_code == 401


def test_sixth_attempt_is_blocked_without_checking_the_password(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")
    _fail(client, LOGIN_MAX_FAILURES)

    blocked = login(client, username="admin", password=TEST_PASSWORD)

    assert blocked.status_code == 429
    assert "Too many attempts" in blocked.text
    assert "Traceback" not in blocked.text
    assert "ed_session" not in client.cookies
    # The password was never checked: no further auth.login event was written.
    assert len(_audit_rows(app, "auth.login")) == LOGIN_MAX_FAILURES
    [limited] = _audit_rows(app, "auth.rate_limited")
    assert limited["result"] == "denied"
    assert limited["reason"] == "RATE_LIMITED"
    assert limited["actor_username"] == "admin"
    assert json.loads(str(limited["metadata_json"])) == {"scope": "login"}
    assert TEST_PASSWORD not in json.dumps(limited)


def test_blocked_attempts_are_each_audited_and_do_not_extend_the_window(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
    create_user: Callable[..., AuthUser],
) -> None:
    create_user(username="admin")
    _fail(client, LOGIN_MAX_FAILURES)
    clock.advance(LOGIN_WINDOW_SECONDS - 1)
    for _ in range(3):
        assert login(client, username="admin").status_code == 429

    clock.advance(1)  # the window of the five failures has now passed

    assert login(client, username="admin").status_code == 303
    assert len(_audit_rows(app, "auth.rate_limited")) == 3


def test_username_is_casefolded_for_the_limit(
    client: TestClient, clock: FakeClock, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="admin")
    for username in ["admin", "Admin", "ADMIN", " admin ", "aDmIn"]:
        _fail(client, 1, username=username)

    assert login(client, username="admin").status_code == 429


def test_limit_is_per_username(
    client: TestClient, clock: FakeClock, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="admin")
    create_user(username="analyst", role="analyst")
    _fail(client, LOGIN_MAX_FAILURES, username="admin")

    assert login(client, username="analyst").status_code == 303


def test_unknown_usernames_are_limited_too(client: TestClient, clock: FakeClock) -> None:
    _fail(client, LOGIN_MAX_FAILURES, username="ghost")

    assert login(client, username="ghost").status_code == 429


def test_successful_login_clears_the_failure_count(
    client: TestClient, clock: FakeClock, create_user: Callable[..., AuthUser]
) -> None:
    create_user(username="admin")
    _fail(client, LOGIN_MAX_FAILURES - 1)
    assert login(client, username="admin").status_code == 303
    client.cookies.delete("ed_session")

    # Without the reset, the very next failure would reach the limit.
    _fail(client, LOGIN_MAX_FAILURES - 1)
    assert login(client, username="admin").status_code == 303


def test_csrf_is_still_checked_before_the_limiter(client: TestClient, clock: FakeClock) -> None:
    response = client.post("/login", data={"username": "admin", "password": "x"})

    assert response.status_code == 403
