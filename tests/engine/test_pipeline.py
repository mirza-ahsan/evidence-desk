"""run_pipeline: parse, deduplicate and score one artifact (analysis-and-report.md §5)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from evidence_desk.engine import pipeline as pipeline_module
from evidence_desk.engine.artifact import ArtifactRejected
from evidence_desk.engine.catalogue import load_default_catalogue
from evidence_desk.engine.pipeline import run_pipeline
from evidence_desk.engine.rules import rule_from_catalogue

RULES = [rule_from_catalogue(rule) for rule in load_default_catalogue()]


def artifact(events: list[Any]) -> bytes:
    return json.dumps(
        {"format": "evidencedesk.browser-artifact", "schema_version": "1", "events": events}
    ).encode("utf-8")


def test_pipeline_orders_events_and_merges_skipped_records_by_index() -> None:
    payload = artifact(
        [
            {"type": "visit", "timestamp": "2026-11-01T10:00:00Z", "url": "https://b.test/"},
            {"type": "visit", "timestamp": "2026-11-01T09:00:00Z", "url": "https://a.test/"},
            {"type": "visit", "timestamp": "2026-11-01T09:00:00", "url": "https://n.test/"},
            {"type": "history", "timestamp": "2026-11-01T11:00:00+01:00", "url": "https://b.test/"},
            {
                "type": "favourite",
                "timestamp": "2026-11-01T08:00:00Z",
                "url": "https://pastebin.com/x",
                "folder": "Paste",
            },
            "not-an-object",
            {
                "type": "download",
                "timestamp": "2026-11-01T12:00:00Z",
                "url": "https://dl.test/",
                "filename": "tool.ps1",
                "bytes": "many",
            },
        ]
    )

    result = run_pipeline(payload, RULES, threshold=5)

    assert [event.record_index for event in result.events] == [4, 1, 0, 6]
    assert [
        (r.record_index, r.reason_code, r.duplicate_of_record_index) for r in result.skipped
    ] == [
        (2, "NAIVE_TIMESTAMP", None),
        (3, "DUPLICATE", 0),
        (5, "INVALID_RECORD", None),
    ]
    assert [(w.record_index, w.field) for w in result.warnings] == [(6, "bytes")]
    assert result.analysis.score == 3 + 3
    assert result.analysis.decision == "flagged"
    assert {m.rule_code: m.event_ids for m in result.analysis.matches} == {
        "R-EXEC": ("6",),
        "R-EXFIL": ("4",),
    }


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (b"", "EMPTY_FILE"),
        (b"\xff\xfe", "NOT_UTF8"),
        (b"{", "INVALID_JSON"),
        (b"[]", "INVALID_STRUCTURE"),
        (b'{"format": "other", "schema_version": "1", "events": []}', "UNSUPPORTED_SCHEMA"),
    ],
)
def test_file_level_problems_propagate(payload: bytes, code: str) -> None:
    with pytest.raises(ArtifactRejected) as caught:
        run_pipeline(payload, RULES, threshold=5)
    assert caught.value.code == code


def test_empty_event_list_is_clear() -> None:
    result = run_pipeline(artifact([]), RULES, threshold=5)

    assert result.events == ()
    assert result.skipped == ()
    assert result.analysis.score == 0
    assert result.analysis.decision == "clear"
    assert len(result.analysis.evaluated_rules) == len(RULES)


def test_pipeline_imports_only_engine_and_stdlib() -> None:
    # Pure engine code: no hashing, database, HTTP or settings dependencies (§5).
    tree = ast.parse(Path(pipeline_module.__file__).read_text(encoding="utf-8"))
    imported = {
        node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
    } | {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }

    assert "evidence_desk.engine.hashing" not in imported
    assert {name for name in imported if name.startswith("evidence_desk.")} <= {
        "evidence_desk.engine.artifact",
        "evidence_desk.engine.models",
        "evidence_desk.engine.rules",
        "evidence_desk.engine.timeline",
    }
    assert not imported & {"hashlib", "sqlite3", "fastapi", "starlette"}
