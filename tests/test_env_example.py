"""The .env.example template documents every setting the app reads, and nothing else."""

from __future__ import annotations

import re
from pathlib import Path

from evidence_desk.core.config import Settings

TEMPLATE = Path(__file__).resolve().parents[1] / ".env.example"


def test_env_example_lists_exactly_the_settings_fields() -> None:
    listed = {
        key.lower()
        for key in re.findall(r"^#?\s*EVIDENCE_DESK_([A-Z_]+)=", TEMPLATE.read_text("utf-8"), re.M)
    }
    assert listed == set(Settings.model_fields)


def test_env_example_never_contains_a_secret_value() -> None:
    (line,) = [
        line
        for line in TEMPLATE.read_text("utf-8").splitlines()
        if line.startswith("EVIDENCE_DESK_SECRET_KEY")
    ]
    assert line == "EVIDENCE_DESK_SECRET_KEY="
