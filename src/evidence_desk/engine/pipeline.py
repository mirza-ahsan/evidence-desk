"""Artifact-to-analysis pipeline (analysis-and-report.md §5).

Pure engine code: no database, HTTP or settings access. Hashing is not part of
the pipeline; the intake service verifies the digest before calling it (D-12).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from evidence_desk.engine.artifact import MAX_ARTIFACT_BYTES, parse_artifact
from evidence_desk.engine.models import (
    AnalysisResult,
    FieldWarning,
    Rule,
    SkippedRecord,
    TimelineEvent,
)
from evidence_desk.engine.rules import evaluate_rules
from evidence_desk.engine.timeline import deduplicate


@dataclass(frozen=True, slots=True)
class PipelineResult:
    """Kept events in timeline order (D-16), skipped records, warnings and analysis.

    ``skipped`` holds quarantined records and duplicates together, sorted by
    ``record_index``.
    """

    events: tuple[TimelineEvent, ...]
    skipped: tuple[SkippedRecord, ...]
    warnings: tuple[FieldWarning, ...]
    analysis: AnalysisResult


def run_pipeline(
    payload: bytes,
    rules: Sequence[Rule],
    *,
    threshold: int,
    max_bytes: int = MAX_ARTIFACT_BYTES,
) -> PipelineResult:
    """Parse, deduplicate and score one artifact.

    File-level problems raise :class:`~evidence_desk.engine.artifact.ArtifactRejected`
    and nothing is returned.
    """
    parsed = parse_artifact(payload, max_bytes=max_bytes)
    kept, duplicates = deduplicate(parsed.events)
    skipped = sorted([*parsed.quarantined, *duplicates], key=lambda record: record.record_index)
    analysis = evaluate_rules(kept, rules, threshold=threshold)
    return PipelineResult(
        events=tuple(kept),
        skipped=tuple(skipped),
        warnings=parsed.warnings,
        analysis=analysis,
    )
