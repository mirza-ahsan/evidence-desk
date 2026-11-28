"""Fixed input limits shared by services, templates and messages."""

from __future__ import annotations

from typing import Final

# Matches the CHECK constraint on cases.title in 0001_initial.sql.
MAX_CASE_TITLE_LENGTH: Final = 200
