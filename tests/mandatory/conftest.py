"""Mandatory evaluation cases: shared fixtures and the per-test results recorder.

Every test in this package states, in its docstring, the fields the test plan
asks for (TESTING_AND_FIXTURES.md, "For each test record ..."):

    ID: T4
    Title: ...
    Preconditions: ...
    Input: ...
    Expected: ...

Collection fails if a field is missing. When ``MANDATORY_RESULTS_PATH`` is set,
the hooks below write one JSON record per test to that path: the docstring fields,
the actual outcome, the evidence the test recorded through the ``evidence``
fixture (or the assertion summary when it failed) and pass/fail. ``scripts/measure.py``
turns that file into the T1-T6/T-final table of ``docs/testing/results.md``.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

from tests.security.conftest import owned_case  # noqa: F401  (shared fixture)

RESULTS_ENV = "MANDATORY_RESULTS_PATH"
DOC_FIELDS = ("ID", "Title", "Preconditions", "Input", "Expected")
_FIELD_LINE = re.compile(rf"^({'|'.join(DOC_FIELDS)}):\s*(.*)$")
_RESULTS = pytest.StashKey[dict[str, dict[str, Any]]]()
_MAX_FAILURE_CHARS = 400


def parse_doc_fields(doc: str | None) -> dict[str, str]:
    """Read the labelled fields of a mandatory test's docstring.

    A field runs from its label to the next label or blank line; wrapped lines
    are joined with single spaces.
    """
    fields: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in (doc or "").splitlines():
        line = raw_line.strip()
        match = _FIELD_LINE.match(line)
        if match:
            current = match[1]
            fields[current] = [match[2]] if match[2] else []
        elif not line:
            current = None
        elif current is not None:
            fields[current].append(line)
    return {name: " ".join(parts) for name, parts in fields.items()}


def _in_this_package(item: pytest.Item) -> bool:
    return Path(str(item.path)).parent == Path(__file__).parent


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        if not _in_this_package(item) or not isinstance(item, pytest.Function):
            continue
        fields = parse_doc_fields(item.function.__doc__)
        missing = [name for name in DOC_FIELDS if not fields.get(name)]
        if missing:
            raise pytest.UsageError(f"{item.nodeid}: docstring is missing {', '.join(missing)}")


@pytest.fixture
def evidence() -> dict[str, Any]:
    """Key values a mandatory test records as its evidence (JSON-serialisable)."""
    return {}


def _outcome(report: pytest.TestReport) -> str:
    if hasattr(report, "wasxfail"):
        return "xfailed" if report.skipped else "xpassed"
    if report.when != "call" and report.failed:
        return "error"
    return report.outcome


def _failure_summary(report: pytest.TestReport) -> str:
    crash = getattr(report.longrepr, "reprcrash", None)
    text = crash.message if crash is not None else str(report.longrepr)
    text = " ".join(text.split())
    return text[:_MAX_FAILURE_CHARS] + ("…" if len(text) > _MAX_FAILURE_CHARS else "")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    if not os.environ.get(RESULTS_ENV) or not isinstance(item, pytest.Function):
        return report
    # The setup report decides only when the test never ran; teardown only on error.
    if report.when == "setup" and report.passed:
        return report
    if report.when == "teardown" and not report.failed:
        return report

    results = item.config.stash.setdefault(_RESULTS, {})
    fields = parse_doc_fields(item.function.__doc__)
    outcome = _outcome(report)
    recorded = item.funcargs.get("evidence") if hasattr(item, "funcargs") else None
    record: dict[str, Any] = {
        "id": fields.get("ID", item.nodeid),
        "title": fields.get("Title", ""),
        "preconditions": fields.get("Preconditions", ""),
        "input": fields.get("Input", ""),
        "expected": fields.get("Expected", ""),
        "nodeid": item.nodeid,
        "outcome": outcome,
        "passed": outcome == "passed",
        "evidence": dict(recorded) if isinstance(recorded, dict) else {},
        "failure": _failure_summary(report) if report.failed else None,
        "defect": getattr(report, "wasxfail", None) or None,
    }
    results[item.nodeid] = record
    return report


def pytest_sessionfinish(session: pytest.Session) -> None:
    destination = os.environ.get(RESULTS_ENV)
    if not destination:
        return
    results = session.config.stash.get(_RESULTS, {})
    payload = {"results": list(results.values())}
    Path(destination).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8"
    )
