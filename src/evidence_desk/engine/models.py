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
