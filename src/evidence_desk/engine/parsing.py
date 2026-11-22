"""Parser boundary for the single agreed synthetic artifact format.

The exact JSON/CSV schema is an open decision. This protocol keeps handlers and
the service layer independent of the eventual concrete parser.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from evidence_desk.engine.models import TimelineEvent


class ParseError(ValueError):
    """Raised when an artifact cannot be parsed safely."""


class ArtifactParser(Protocol):
    """Contract implemented by the eventual synthetic-format parser."""

    def parse(self, payload: bytes) -> Sequence[TimelineEvent]:
        """Return validated events or raise ParseError without partial output."""
        ...
