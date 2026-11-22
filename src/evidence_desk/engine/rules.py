"""Explainable weighted keyword rules."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

from evidence_desk.engine.models import AnalysisResult, Rule, RuleMatch, TimelineEvent


def evaluate_rules(
    events: Iterable[TimelineEvent],
    rules: Iterable[Rule],
    *,
    threshold: int,
) -> AnalysisResult:
    """Score events against weighted keyword rules.

    A rule fires at most once and contributes its weight once. Matching is
    case-insensitive substring matching over URL and title. Results include the
    matched keywords and event IDs so the decision can be reviewed.
    """
    if threshold < 0:
        raise ValueError("threshold must be non-negative")

    event_list = list(events)
    matches: list[RuleMatch] = []
    reasons: list[str] = []
    score = 0

    for rule in rules:
        if rule.weight < 0:
            raise ValueError("rule weight must be non-negative")
        matched_keywords: list[str] = []
        matched_event_ids: list[str] = []
        for event in event_list:
            haystack = f"{event.url} {event.title or ''}".casefold()
            for keyword in rule.keywords:
                needle = keyword.strip().casefold()
                if needle and needle in haystack:
                    if keyword not in matched_keywords:
                        matched_keywords.append(keyword)
                    if event.id not in matched_event_ids:
                        matched_event_ids.append(event.id)
        if not matched_keywords:
            continue

        score += rule.weight
        matches.append(
            RuleMatch(
                rule_id=rule.id,
                rule_name=rule.name,
                rule_version=rule.version,
                rule_weight=rule.weight,
                matched_keywords=tuple(matched_keywords),
                event_ids=tuple(matched_event_ids),
            )
        )
        reasons.append(
            f"{rule.name} v{rule.version} matched {', '.join(matched_keywords)} (+{rule.weight})"
        )

    decision: Literal["clear", "flagged"] = "flagged" if score >= threshold else "clear"
    if not reasons:
        reasons.append("No configured rules matched.")
    return AnalysisResult(
        score=score,
        threshold=threshold,
        decision=decision,
        matches=tuple(matches),
        reasons=tuple(reasons),
    )
