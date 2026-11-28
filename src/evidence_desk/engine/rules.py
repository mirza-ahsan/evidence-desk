"""Explainable weighted keyword rules (analysis-and-report.md §1-§3, D-20, D-21)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from evidence_desk.engine.catalogue import CatalogueRule
from evidence_desk.engine.models import (
    AnalysisResult,
    Decision,
    EventType,
    Rule,
    RuleField,
    RuleMatch,
    TimelineEvent,
)
from evidence_desk.engine.timeline import sort_events

NO_MATCH_REASON: Final = "No configured rules matched."
FLAGGED_ACTION: Final = (
    "Review the matched evidence below and record findings in case notes "
    "before drawing conclusions."
)
CLEAR_ACTION: Final = (
    "No rule reached the threshold. Spot-check the timeline; "
    "a clear result is not proof of benign activity."
)
TRIAGE_DISCLAIMER: Final = (
    "The triage score is an explainable review indicator based on keyword rules. "
    "It is not proof of malicious activity or user intent."
)

_EVENT_TYPES: Final[Mapping[str, EventType]] = {
    "visit": "visit",
    "download": "download",
    "bookmark": "bookmark",
}
_FIELDS: Final[Mapping[str, RuleField]] = {
    "url": "url",
    "title": "title",
    "filename": "filename",
    "folder": "folder",
}


def build_rule(
    *,
    rule_id: int | None,
    code: str,
    name: str,
    version: int,
    weight: int,
    event_types: Iterable[str],
    fields: Iterable[str],
    keywords: Iterable[str],
) -> Rule:
    """Build an engine :class:`Rule`, rejecting unknown event types or fields."""
    return Rule(
        id=rule_id,
        code=code,
        name=name,
        version=version,
        weight=weight,
        event_types=_narrow(event_types, _EVENT_TYPES, "event type"),
        fields=_narrow(fields, _FIELDS, "field"),
        keywords=tuple(keywords),
    )


def rule_from_catalogue(rule: CatalogueRule) -> Rule:
    """Convert a packaged catalogue entry. It has no database ID yet."""
    return build_rule(
        rule_id=None,
        code=rule.code,
        name=rule.name,
        version=rule.version,
        weight=rule.weight,
        event_types=rule.event_types,
        fields=rule.fields,
        keywords=rule.keywords,
    )


def searchable_text(event: TimelineEvent, fields: Iterable[RuleField]) -> str:
    """The rule's fields joined by a single space; a missing value is ``""`` (§1)."""
    return " ".join(_field_value(event, field) or "" for field in fields)


def evaluate_rules(
    events: Iterable[TimelineEvent],
    rules: Iterable[Rule],
    *,
    threshold: int,
) -> AnalysisResult:
    """Score events against weighted keyword rules (D-20, D-21).

    A rule only looks at events whose type is in ``rule.event_types`` and only
    searches ``rule.fields``. Matching casefolds both sides and tests for a
    substring. A rule contributes its weight once, however many events match it.
    Matched keywords keep the rule's keyword order; event IDs follow timeline
    order (D-16). Matches, reasons and the evaluated-rule snapshot are sorted by
    rule code so the result does not depend on the order rules were passed in.
    """
    if threshold < 0:
        raise ValueError("threshold must be non-negative")

    ordered_events = sort_events(events)
    ordered_rules = sorted(rules, key=lambda rule: rule.code)
    _check_rules(ordered_rules)

    matches: list[RuleMatch] = []
    reasons: list[str] = []
    score = 0
    for rule in ordered_rules:
        match = _match_rule(rule, ordered_events)
        if match is None:
            continue
        score += rule.weight
        matches.append(match)
        reasons.append(
            f"{rule.name} v{rule.version} matched {', '.join(match.matched_keywords)} "
            f"in {len(match.event_ids)} event(s) (+{rule.weight})"
        )

    decision: Decision = "flagged" if score >= threshold else "clear"
    return AnalysisResult(
        score=score,
        threshold=threshold,
        decision=decision,
        matches=tuple(matches),
        reasons=tuple(reasons) if reasons else (NO_MATCH_REASON,),
        evaluated_rules=tuple((rule.code, rule.version) for rule in ordered_rules),
        recommended_action=FLAGGED_ACTION if decision == "flagged" else CLEAR_ACTION,
    )


def _match_rule(rule: Rule, events: Iterable[TimelineEvent]) -> RuleMatch | None:
    # Blank keywords would match every event, so they are ignored.
    needles = [(keyword, keyword.casefold()) for keyword in rule.keywords if keyword.strip()]
    hit_keywords: set[str] = set()
    event_ids: list[str] = []
    for event in events:
        if event.event_type not in rule.event_types:
            continue
        haystack = searchable_text(event, rule.fields).casefold()
        hits = {keyword for keyword, needle in needles if needle in haystack}
        if hits:
            hit_keywords |= hits
            event_ids.append(event.id)
    if not event_ids:
        return None
    matched_keywords = tuple(dict.fromkeys(kw for kw in rule.keywords if kw in hit_keywords))
    return RuleMatch(
        rule_id=rule.id,
        rule_code=rule.code,
        rule_name=rule.name,
        rule_version=rule.version,
        rule_weight=rule.weight,
        matched_keywords=matched_keywords,
        event_ids=tuple(event_ids),
    )


def _check_rules(rules: Iterable[Rule]) -> None:
    seen: set[str] = set()
    for rule in rules:
        if rule.weight < 0:
            raise ValueError("rule weight must be non-negative")
        if rule.code in seen:
            # Two versions of one code would be counted twice; only the active
            # (highest enabled) version may be evaluated.
            raise ValueError(f"rule code {rule.code} appears more than once")
        seen.add(rule.code)
        _narrow(rule.event_types, _EVENT_TYPES, "event type")
        _narrow(rule.fields, _FIELDS, "field")


def _field_value(event: TimelineEvent, field: RuleField) -> str | None:
    if field == "url":
        return event.url
    if field == "title":
        return event.title
    if field == "filename":
        return event.filename
    return event.folder


def _narrow[T](values: Iterable[str], table: Mapping[str, T], what: str) -> tuple[T, ...]:
    narrowed: list[T] = []
    for value in values:
        if value not in table:
            raise ValueError(f"unknown rule {what}: {value!r}")
        narrowed.append(table[value])
    return tuple(narrowed)
