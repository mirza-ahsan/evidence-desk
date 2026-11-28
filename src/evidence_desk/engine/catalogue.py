"""Versioned rule catalogue loader and validator (D-19).

The catalogue is a JSON array shipped inside the package. Parsing and validation
are pure; only :func:`load_default_catalogue` reads the packaged resource.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources
from typing import Any

CATALOGUE_RESOURCE = "rules_catalogue.json"
ALLOWED_EVENT_TYPES = frozenset({"visit", "download", "bookmark"})
ALLOWED_FIELDS = frozenset({"url", "title", "filename", "folder"})
MIN_WEIGHT = 0
MAX_WEIGHT = 100

_CODE_PATTERN = re.compile(r"^R-[A-Z]+$")
_REQUIRED_KEYS = frozenset(
    {"code", "name", "version", "weight", "event_types", "fields", "keywords", "description"}
)


class CatalogueError(ValueError):
    """The rule catalogue is malformed. Startup must not continue with it."""


@dataclass(frozen=True, slots=True)
class CatalogueRule:
    code: str
    name: str
    version: int
    weight: int
    event_types: tuple[str, ...]
    fields: tuple[str, ...]
    keywords: tuple[str, ...]
    description: str


def parse_catalogue(payload: str | bytes) -> tuple[CatalogueRule, ...]:
    """Parse and validate a catalogue document, preserving file order."""
    try:
        document = json.loads(payload)
    except (ValueError, RecursionError) as exc:
        raise CatalogueError("catalogue is not valid JSON") from exc
    if not isinstance(document, list) or not document:
        raise CatalogueError("catalogue must be a non-empty JSON array")

    rules = tuple(_parse_rule(index, item) for index, item in enumerate(document))

    seen_codes: set[tuple[str, int]] = set()
    seen_names: set[tuple[str, int]] = set()
    for rule in rules:
        code_key = (rule.code, rule.version)
        name_key = (rule.name, rule.version)
        if code_key in seen_codes:
            raise CatalogueError(f"duplicate rule {rule.code} v{rule.version}")
        if name_key in seen_names:
            raise CatalogueError(f"duplicate rule name {rule.name!r} v{rule.version}")
        seen_codes.add(code_key)
        seen_names.add(name_key)
    return rules


def load_default_catalogue() -> tuple[CatalogueRule, ...]:
    """Load the catalogue that ships inside the ``evidence_desk.engine`` package."""
    resource = resources.files("evidence_desk.engine").joinpath(CATALOGUE_RESOURCE)
    return parse_catalogue(resource.read_bytes())


def _parse_rule(index: int, item: Any) -> CatalogueRule:
    where = f"rule #{index}"
    if not isinstance(item, dict):
        raise CatalogueError(f"{where}: must be an object")
    keys = set(item)
    if missing := _REQUIRED_KEYS - keys:
        raise CatalogueError(f"{where}: missing {sorted(missing)}")
    if unknown := keys - _REQUIRED_KEYS:
        raise CatalogueError(f"{where}: unknown keys {sorted(unknown)}")

    code = item["code"]
    if not isinstance(code, str) or not _CODE_PATTERN.fullmatch(code):
        raise CatalogueError(f"{where}: code must match ^R-[A-Z]+$")
    where = f"{code}"

    name = _non_empty_str(item["name"], f"{where}: name")
    description = _non_empty_str(item["description"], f"{where}: description")
    version = _int(item["version"], f"{where}: version")
    if version < 1:
        raise CatalogueError(f"{where}: version must be >= 1")
    weight = _int(item["weight"], f"{where}: weight")
    if not MIN_WEIGHT <= weight <= MAX_WEIGHT:
        raise CatalogueError(f"{where}: weight must be between {MIN_WEIGHT} and {MAX_WEIGHT}")

    event_types = _str_set(item["event_types"], ALLOWED_EVENT_TYPES, f"{where}: event_types")
    fields = _str_set(item["fields"], ALLOWED_FIELDS, f"{where}: fields")
    keywords = _keywords(item["keywords"], f"{where}: keywords")

    return CatalogueRule(
        code=code,
        name=name,
        version=version,
        weight=weight,
        event_types=event_types,
        fields=fields,
        keywords=keywords,
        description=description,
    )


def _non_empty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CatalogueError(f"{where} must be a non-empty string")
    return value


def _int(value: Any, where: str) -> int:
    # bool is a subclass of int; reject it explicitly.
    if not isinstance(value, int) or isinstance(value, bool):
        raise CatalogueError(f"{where} must be an integer")
    return value


def _str_set(value: Any, allowed: frozenset[str], where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise CatalogueError(f"{where} must be a non-empty array")
    if not all(isinstance(entry, str) for entry in value):
        raise CatalogueError(f"{where} must contain only strings")
    if len(set(value)) != len(value):
        raise CatalogueError(f"{where} must not contain duplicates")
    if not set(value) <= allowed:
        raise CatalogueError(f"{where} must be a subset of {sorted(allowed)}")
    return tuple(value)


def _keywords(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise CatalogueError(f"{where} must contain at least one keyword")
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            raise CatalogueError(f"{where} must be non-empty strings")
    return tuple(value)
