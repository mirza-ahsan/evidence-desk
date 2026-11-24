"""Shared engine value objects."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

EventType = Literal["visit", "download", "bookmark"]


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    """Normalized event passed between parsing, deduplication, and rules.

    ``event_time_utc`` is an aware UTC datetime; serialise it with
    ``core.time.to_utc_iso``. ``raw_time`` keeps the timestamp exactly as it
    appeared in the artifact (``str(value)`` for epoch integers).
    """

    id: str
    event_type: EventType
    url: str
    title: str | None
    event_time_utc: datetime
    source_fields: dict[str, object] = field(default_factory=dict)
    record_index: int = 0
    source_record_id: str | None = None
    raw_time: str = ""
    filename: str | None = None
    folder: str | None = None
    mime_type: str | None = None
    size_bytes: int | None = None
    state: str | None = None
    fingerprint: str = ""


@dataclass(frozen=True, slots=True)
class SkippedRecord:
    """A record kept out of the timeline: quarantined (§1.4) or a duplicate (§1.6)."""

    record_index: int
    source_record_id: str | None
    reason_code: str
    field: str | None = None
    duplicate_of_record_index: int | None = None


@dataclass(frozen=True, slots=True)
class FieldWarning:
    """An optional field that was present but invalid and was set to null (§1.2)."""

    record_index: int
    field: str
    reason_code: str = "INVALID_OPTIONAL_FIELD"


RuleField = Literal["url", "title", "filename", "folder"]
Decision = Literal["clear", "flagged"]


@dataclass(frozen=True, slots=True)
class Rule:
    """An active rule as the engine evaluates it (analysis-and-report.md §1).

    ``id`` is the database row ID when the rule came from the ``rules`` table, or
    ``None`` for a rule taken straight from the packaged catalogue.
    """

    id: int | None
    code: str
    name: str
    version: int
    weight: int
    event_types: tuple[EventType, ...]
    fields: tuple[RuleField, ...]
    keywords: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """One rule that matched at least one event (D-22)."""

    rule_id: int | None
    rule_code: str
    rule_name: str
    rule_version: int
    rule_weight: int
    matched_keywords: tuple[str, ...]
    event_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Score, decision and the evidence behind them (analysis-and-report.md §3, §4).

    ``evaluated_rules`` is the ``(code, version)`` snapshot of every rule that was
    evaluated, sorted by code. ``matches`` and ``reasons`` are sorted by code too.
    """

    score: int
    threshold: int
    decision: Decision
    matches: tuple[RuleMatch, ...]
    reasons: tuple[str, ...]
    evaluated_rules: tuple[tuple[str, int], ...]
    recommended_action: str
