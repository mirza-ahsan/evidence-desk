"""Shared engine value objects."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

EventType = Literal["visit", "download", "bookmark"]


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    """Normalized event passed between parsing, deduplication, and rules."""

    id: str
    event_type: EventType
    url: str
    title: str | None
    event_time_utc: datetime
    source_fields: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    version: int
    weight: int
    keywords: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule_id: str
    rule_name: str
    rule_version: int
    rule_weight: int
    matched_keywords: tuple[str, ...]
    event_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    score: int
    threshold: int
    decision: Literal["clear", "flagged"]
    matches: tuple[RuleMatch, ...]
    reasons: tuple[str, ...]
