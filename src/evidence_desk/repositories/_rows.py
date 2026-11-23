"""Shared row-conversion helpers: nullable columns and canonical JSON arrays."""

from __future__ import annotations

import json
from collections.abc import Sequence


def dump_array(values: Sequence[object]) -> str:
    """Serialize a sequence as compact, deterministic JSON."""
    return json.dumps(list(values), separators=(",", ":"), ensure_ascii=False)


def load_str_tuple(payload: str) -> tuple[str, ...]:
    values = json.loads(payload)
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError("expected a JSON array of strings")
    return tuple(values)


def load_int_tuple(payload: str) -> tuple[int, ...]:
    values = json.loads(payload)
    if not isinstance(values, list) or not all(
        isinstance(value, int) and not isinstance(value, bool) for value in values
    ):
        raise ValueError("expected a JSON array of integers")
    return tuple(values)


def opt_int(value: object) -> int | None:
    return int(value) if isinstance(value, int) else None


def opt_str(value: object) -> str | None:
    return str(value) if value is not None else None
