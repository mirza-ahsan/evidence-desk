"""Analysis results and their rule matches (D-22, D-23). Results are never rewritten."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from evidence_desk.repositories._rows import (
    dump_array,
    load_int_tuple,
    load_str_tuple,
    opt_int,
    opt_str,
)

Decision = Literal["clear", "flagged"]


@dataclass(frozen=True, slots=True)
class EvaluatedRule:
    code: str
    version: int


@dataclass(frozen=True, slots=True)
class NewAnalysisResult:
    case_id: int
    score: int
    threshold: int
    decision: Decision
    engine_version: str
    evaluated_rules: Sequence[EvaluatedRule]
    evaluated_at: str
    run_by: int | None


@dataclass(frozen=True, slots=True)
class NewRuleMatch:
    rule_id: int | None
    rule_code: str
    rule_name: str
    rule_version: int
    rule_weight: int
    matched_keywords: Sequence[str]
    matched_event_ids: Sequence[int]


@dataclass(frozen=True, slots=True)
class RuleMatchRecord:
    id: int
    analysis_result_id: int
    rule_id: int | None
    rule_code: str | None
    rule_name: str
    rule_version: int
    rule_weight: int
    matched_keywords: tuple[str, ...]
    matched_event_ids: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class AnalysisSummary:
    """One row of the case's result history."""

    id: int
    case_id: int
    score: int
    threshold: int
    decision: str
    evaluated_at: str
    run_by: int | None
    run_by_username: str | None


@dataclass(frozen=True, slots=True)
class AnalysisRecord:
    id: int
    case_id: int
    score: int
    threshold: int
    decision: str
    engine_version: str
    evaluated_rules: tuple[EvaluatedRule, ...]
    evaluated_at: str
    run_by: int | None
    run_by_username: str | None
    matches: tuple[RuleMatchRecord, ...]


def insert_analysis_result(
    connection: sqlite3.Connection,
    result: NewAnalysisResult,
    matches: Sequence[NewRuleMatch],
) -> int:
    """Insert a result and all its rule matches; return the result ID.

    ``evaluated_rules`` is stored sorted by code (then version) as the contract requires.
    Matches are stored in the order given.
    """
    evaluated = sorted(result.evaluated_rules, key=lambda rule: (rule.code, rule.version))
    evaluated_json = json.dumps(
        [{"code": rule.code, "version": rule.version} for rule in evaluated],
        separators=(",", ":"),
        sort_keys=True,
    )
    cursor = connection.execute(
        """
        INSERT INTO analysis_results (
            case_id, score, threshold, decision, engine_version, evaluated_rules_json,
            evaluated_at, run_by
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result.case_id,
            result.score,
            result.threshold,
            result.decision,
            result.engine_version,
            evaluated_json,
            result.evaluated_at,
            result.run_by,
        ),
    )
    result_id = int(cursor.lastrowid or 0)
    connection.executemany(
        """
        INSERT INTO rule_matches (
            analysis_result_id, rule_id, rule_code, rule_name, rule_version, rule_weight,
            matched_keywords_json, matched_event_ids_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                result_id,
                match.rule_id,
                match.rule_code,
                match.rule_name,
                match.rule_version,
                match.rule_weight,
                dump_array(match.matched_keywords),
                dump_array(match.matched_event_ids),
            )
            for match in matches
        ],
    )
    return result_id


def get_latest_analysis(connection: sqlite3.Connection, case_id: int) -> AnalysisRecord | None:
    """Return the most recently inserted result for a case, with its matches."""
    row = connection.execute(
        """
        SELECT a.id, a.case_id, a.score, a.threshold, a.decision, a.engine_version,
               a.evaluated_rules_json, a.evaluated_at, a.run_by, u.username AS run_by_username
        FROM analysis_results AS a
        LEFT JOIN users AS u ON u.id = a.run_by
        WHERE a.case_id = ?
        ORDER BY a.id DESC
        LIMIT 1
        """,
        (case_id,),
    ).fetchone()
    if row is None:
        return None
    result_id = int(row["id"])
    return AnalysisRecord(
        id=result_id,
        case_id=int(row["case_id"]),
        score=int(row["score"]),
        threshold=int(row["threshold"]),
        decision=str(row["decision"]),
        engine_version=str(row["engine_version"]),
        evaluated_rules=_load_evaluated_rules(str(row["evaluated_rules_json"])),
        evaluated_at=str(row["evaluated_at"]),
        run_by=opt_int(row["run_by"]),
        run_by_username=opt_str(row["run_by_username"]),
        matches=tuple(_list_matches(connection, result_id)),
    )


def list_analysis_history(connection: sqlite3.Connection, case_id: int) -> list[AnalysisSummary]:
    """Return every result for a case, newest first."""
    rows = connection.execute(
        """
        SELECT a.id, a.case_id, a.score, a.threshold, a.decision, a.evaluated_at, a.run_by,
               u.username AS run_by_username
        FROM analysis_results AS a
        LEFT JOIN users AS u ON u.id = a.run_by
        WHERE a.case_id = ?
        ORDER BY a.id DESC
        """,
        (case_id,),
    ).fetchall()
    return [
        AnalysisSummary(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            score=int(row["score"]),
            threshold=int(row["threshold"]),
            decision=str(row["decision"]),
            evaluated_at=str(row["evaluated_at"]),
            run_by=opt_int(row["run_by"]),
            run_by_username=opt_str(row["run_by_username"]),
        )
        for row in rows
    ]


def _list_matches(connection: sqlite3.Connection, result_id: int) -> list[RuleMatchRecord]:
    rows = connection.execute(
        """
        SELECT id, analysis_result_id, rule_id, rule_code, rule_name, rule_version, rule_weight,
               matched_keywords_json, matched_event_ids_json
        FROM rule_matches
        WHERE analysis_result_id = ?
        ORDER BY id
        """,
        (result_id,),
    ).fetchall()
    return [
        RuleMatchRecord(
            id=int(row["id"]),
            analysis_result_id=int(row["analysis_result_id"]),
            rule_id=opt_int(row["rule_id"]),
            rule_code=opt_str(row["rule_code"]),
            rule_name=str(row["rule_name"]),
            rule_version=int(row["rule_version"]),
            rule_weight=int(row["rule_weight"]),
            matched_keywords=load_str_tuple(str(row["matched_keywords_json"])),
            matched_event_ids=load_int_tuple(str(row["matched_event_ids_json"])),
        )
        for row in rows
    ]


def _load_evaluated_rules(payload: str) -> tuple[EvaluatedRule, ...]:
    values = json.loads(payload)
    if not isinstance(values, list):
        raise ValueError("evaluated_rules_json must be a JSON array")
    return tuple(
        EvaluatedRule(code=str(item["code"]), version=int(item["version"])) for item in values
    )
