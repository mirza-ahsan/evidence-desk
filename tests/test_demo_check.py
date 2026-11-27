"""In-process tests for scripts/demo_check.py (S14a, docs/PLAN.md §5)."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.core.config import Settings
from evidence_desk.repositories.settings import get_score_threshold
from evidence_desk.services.auth import AuthUser
from evidence_desk.services.maintenance import seed_demo

from .conftest import TEST_PASSWORD

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "demo_check.py"


def _load_demo_check() -> ModuleType:
    module_name = "evidence_desk_demo_check_script"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def test_all_six_demo_steps_pass_and_are_safe_to_rerun(
    app: FastAPI, client: TestClient, settings: Settings
) -> None:
    demo_check = _load_demo_check()
    admin_secret = f"Admin-{TEST_PASSWORD}"
    analyst_secret = f"Analyst-{TEST_PASSWORD}"
    passwords = {
        "admin": admin_secret,
        "analyst": analyst_secret,
        "analyst2": f"Analyst2-{TEST_PASSWORD}",
    }
    seed_demo(
        app.state.database,
        settings,
        password_provider=lambda username, _role: passwords[username],
    )

    first_run = demo_check.run_demo_checks(
        client,
        admin_password=admin_secret,
        analyst_password=analyst_secret,
        run_tag="run-1",
    )
    assert [step.number for step in first_run] == [1, 2, 3, 4, 5, 6]
    assert all(step.passed for step in first_run), [
        (step.number, step.reason) for step in first_run if not step.passed
    ]

    with app.state.database.connect() as connection:
        assert get_score_threshold(connection) == 5

    # Re-running against the same app must also pass (fresh timestamped cases;
    # the seeded adverse-04 case now has verified evidence so Step 5 falls back
    # cleanly to a fresh case).
    second_run = demo_check.run_demo_checks(
        client,
        admin_password=admin_secret,
        analyst_password=analyst_secret,
        run_tag="run-2",
    )
    assert [step.number for step in second_run] == [1, 2, 3, 4, 5, 6]
    assert all(step.passed for step in second_run), [
        (step.number, step.reason) for step in second_run if not step.passed
    ]

    # Passwords must never appear in printed step reasons.
    for step in (*first_run, *second_run):
        assert admin_secret not in step.reason
        assert analyst_secret not in step.reason


def test_demo_steps_pass_when_only_users_are_seeded(
    app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    demo_check = _load_demo_check()
    create_user(username="admin", password=TEST_PASSWORD, role="admin")
    create_user(username="analyst", password=TEST_PASSWORD, role="analyst")

    results = demo_check.run_demo_checks(
        client,
        admin_password=TEST_PASSWORD,
        analyst_password=TEST_PASSWORD,
        run_tag="users-only",
    )
    assert len(results) == 6
    assert all(step.passed for step in results), [
        (step.number, step.reason) for step in results if not step.passed
    ]


def test_cli_requires_env_passwords_and_never_uses_defaults(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    demo_check = _load_demo_check()
    monkeypatch.delenv("DEMO_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("DEMO_ANALYST_PASSWORD", raising=False)

    exit_code = demo_check.main(["--base-url", "http://127.0.0.1:8000"])

    assert exit_code != 0
    stderr = capsys.readouterr().err
    assert "DEMO_ADMIN_PASSWORD" in stderr
    assert "DEMO_ANALYST_PASSWORD" in stderr


def test_wrong_credentials_fail_cleanly_without_leaking_passwords(
    client: TestClient, create_user: Callable[..., AuthUser]
) -> None:
    demo_check = _load_demo_check()
    create_user(username="admin", password=TEST_PASSWORD, role="admin")
    create_user(username="analyst", password=TEST_PASSWORD, role="analyst")
    bad_secret = "WrongSecretPassword999!"

    results = demo_check.run_demo_checks(
        client,
        admin_password=bad_secret,
        analyst_password=bad_secret,
        run_tag="bad-creds",
    )

    assert len(results) == 6
    assert not all(step.passed for step in results)
    for step in results:
        assert bad_secret not in step.reason
