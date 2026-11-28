"""Rule catalogue loader/validator (analysis-and-report.md §1–§2) and startup seeding."""

from __future__ import annotations

import copy
import dataclasses
import json
import sqlite3
from importlib import resources
from typing import Any

import pytest
from fastapi.testclient import TestClient

from evidence_desk.core.config import Settings
from evidence_desk.db.database import Database
from evidence_desk.engine.catalogue import (
    CatalogueError,
    CatalogueRule,
    load_default_catalogue,
    parse_catalogue,
)
from evidence_desk.main import create_app
from evidence_desk.repositories.rules import list_active_rules
from evidence_desk.services.rules import seed_rule_catalogue

ALL = ("visit", "download", "bookmark")

# Catalogue v1 exactly as analysis-and-report.md §2.
EXPECTED = [
    (
        "R-CRED",
        "Credential theft tooling",
        5,
        ALL,
        ("url", "title", "filename"),
        ("mimikatz", "lazagne", "hashcat", "password dump", "credential dump"),
    ),
    (
        "R-ANTI",
        "Anti-forensics activity",
        4,
        ALL,
        ("url", "title", "filename"),
        ("bleachbit", "ccleaner", "clear browser history", "wipe free space", "timestomp"),
    ),
    (
        "R-EXPL",
        "Exploit or leak forum",
        4,
        ALL,
        ("url", "title"),
        ("exploit-db.com", "breachforums", "0day", "leaked database"),
    ),
    (
        "R-EXEC",
        "Executable or script download",
        3,
        ("download",),
        ("filename",),
        (".exe", ".scr", ".bat", ".ps1", ".vbs", ".msi"),
    ),
    (
        "R-EXFIL",
        "File-sharing or paste site",
        3,
        ALL,
        ("url",),
        ("pastebin.com", "mega.nz", "transfer.sh", "anonfiles", "file.io"),
    ),
    (
        "R-ANON",
        "Anonymisation service",
        2,
        ALL,
        ("url", "title"),
        ("torproject.org", ".onion", "free vpn", "proxy list"),
    ),
]

_DROP = object()

VALID: dict[str, Any] = {
    "code": "R-TEST",
    "name": "Test rule",
    "version": 1,
    "weight": 3,
    "event_types": ["visit"],
    "fields": ["url"],
    "keywords": ["needle"],
    "description": "A rule used in tests.",
}


def _doc(**overrides: Any) -> str:
    rule = copy.deepcopy(VALID)
    for key, value in overrides.items():
        if value is _DROP:
            del rule[key]
        else:
            rule[key] = value
    return json.dumps([rule])


def _rule(code: str, version: int, name: str, weight: int = 1) -> CatalogueRule:
    return CatalogueRule(
        code=code,
        name=name,
        version=version,
        weight=weight,
        event_types=("visit",),
        fields=("url",),
        keywords=("needle",),
        description="test",
    )


# --- loader ---------------------------------------------------------------


def test_default_catalogue_matches_contract_table() -> None:
    rules = load_default_catalogue()
    actual = [(r.code, r.name, r.weight, r.event_types, r.fields, r.keywords) for r in rules]
    assert actual == EXPECTED
    assert all(r.version == 1 for r in rules)
    assert all(r.description.strip() for r in rules)
    assert rules[0].description == "Tools or content commonly used to extract stored credentials."


def test_catalogue_ships_inside_the_package() -> None:
    resource = resources.files("evidence_desk.engine").joinpath("rules_catalogue.json")
    assert resource.is_file()


def test_catalogue_rules_are_frozen() -> None:
    rule = load_default_catalogue()[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.weight = 99  # type: ignore[misc]


def test_valid_minimal_document_parses() -> None:
    (rule,) = parse_catalogue(_doc())
    assert rule == CatalogueRule(
        code="R-TEST",
        name="Test rule",
        version=1,
        weight=3,
        event_types=("visit",),
        fields=("url",),
        keywords=("needle",),
        description="A rule used in tests.",
    )


def test_boundary_weights_are_accepted() -> None:
    assert parse_catalogue(_doc(weight=0))[0].weight == 0
    assert parse_catalogue(_doc(weight=100))[0].weight == 100


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("not json", "not valid JSON"),
        ("{}", "non-empty JSON array"),
        ("[]", "non-empty JSON array"),
        ("[1]", "must be an object"),
        (_doc(code="R-cred"), "code must match"),
        (_doc(code="R-"), "code must match"),
        (_doc(code="X-CRED"), "code must match"),
        (_doc(code="R-CRED1"), "code must match"),
        (_doc(code=7), "code must match"),
        (_doc(version=0), "version must be >= 1"),
        (_doc(version=True), "version must be an integer"),
        (_doc(version="1"), "version must be an integer"),
        (_doc(weight=-1), "weight must be between"),
        (_doc(weight=101), "weight must be between"),
        (_doc(weight=2.5), "weight must be an integer"),
        (_doc(event_types=[]), "event_types must be a non-empty array"),
        (_doc(event_types=["visit", "cookie"]), "event_types must be a subset"),
        (_doc(event_types=["visit", "visit"]), "event_types must not contain duplicates"),
        (_doc(event_types=[1]), "event_types must contain only strings"),
        (_doc(fields=["url", "body"]), "fields must be a subset"),
        (_doc(fields="url"), "fields must be a non-empty array"),
        (_doc(keywords=[]), "at least one keyword"),
        (_doc(keywords=["ok", "  "]), "keywords must be non-empty strings"),
        (_doc(keywords=[3]), "keywords must be non-empty strings"),
        (_doc(name=""), "name must be a non-empty string"),
        (_doc(description=None), "description must be a non-empty string"),
        (_doc(description=_DROP), "missing"),
        (_doc(extra=1), "unknown keys"),
    ],
)
def test_invalid_catalogue_is_rejected(payload: str, message: str) -> None:
    with pytest.raises(CatalogueError, match=message):
        parse_catalogue(payload)


def test_duplicate_code_version_is_rejected() -> None:
    first = dict(VALID)
    second = dict(VALID, name="Other name")
    with pytest.raises(CatalogueError, match="duplicate rule R-TEST v1"):
        parse_catalogue(json.dumps([first, second]))


def test_duplicate_name_version_is_rejected() -> None:
    first = dict(VALID)
    second = dict(VALID, code="R-OTHER")
    with pytest.raises(CatalogueError, match="duplicate rule name"):
        parse_catalogue(json.dumps([first, second]))


def test_same_code_with_new_version_is_allowed() -> None:
    rules = parse_catalogue(json.dumps([VALID, dict(VALID, version=2, weight=4)]))
    assert [(r.code, r.version) for r in rules] == [("R-TEST", 1), ("R-TEST", 2)]


# --- seeding --------------------------------------------------------------


@pytest.fixture
def database(settings: Settings) -> Database:
    db = Database(settings.database_path)
    db.initialize()
    return db


def _rule_rows(database: Database) -> list[tuple[Any, ...]]:
    with database.connect() as connection:
        return [
            tuple(row)
            for row in connection.execute(
                "SELECT id, code, name, version, weight, keywords_json, event_types_json, "
                "fields_json, description, is_enabled, created_at, updated_at "
                "FROM rules ORDER BY id"
            )
        ]


def test_app_startup_seeds_catalogue_and_is_idempotent(settings: Settings) -> None:
    with TestClient(create_app(settings)):
        pass
    database = Database(settings.database_path)
    first = _rule_rows(database)
    assert [row[1] for row in first] == [code for code, *_ in EXPECTED]
    assert first[3][6] == '["download"]'  # R-EXEC event types stored as canonical JSON

    with TestClient(create_app(settings)):
        pass
    assert _rule_rows(database) == first


def test_seeding_never_updates_existing_rows(database: Database) -> None:
    assert seed_rule_catalogue(database) == 6
    with database.transaction() as connection:
        connection.execute("UPDATE rules SET weight = 42, is_enabled = 0 WHERE code = 'R-CRED'")

    assert seed_rule_catalogue(database) == 0

    with database.connect() as connection:
        row = connection.execute(
            "SELECT weight, is_enabled FROM rules WHERE code = 'R-CRED'"
        ).fetchone()
    assert tuple(row) == (42, 0)


def test_seeding_adds_new_versions_alongside_old(database: Database) -> None:
    seed_rule_catalogue(database, [_rule("R-TEST", 1, "Test", weight=1)])
    assert (
        seed_rule_catalogue(
            database, [_rule("R-TEST", 1, "Test", weight=9), _rule("R-TEST", 2, "Test", weight=2)]
        )
        == 1
    )

    with database.connect() as connection:
        versions = connection.execute(
            "SELECT version, weight FROM rules WHERE code = 'R-TEST' ORDER BY version"
        ).fetchall()
        active = list_active_rules(connection)
    assert [tuple(v) for v in versions] == [(1, 1), (2, 2)]
    assert [(r.code, r.version, r.weight) for r in active] == [("R-TEST", 2, 2)]


def test_seeding_name_clash_fails_and_rolls_back(database: Database) -> None:
    seed_rule_catalogue(database, [_rule("R-ONE", 1, "Shared name")])
    clashing = [_rule("R-NEW", 1, "Unique"), _rule("R-TWO", 1, "Shared name")]
    with pytest.raises(sqlite3.IntegrityError):
        seed_rule_catalogue(database, clashing)
    with database.connect() as connection:
        codes = [r[0] for r in connection.execute("SELECT code FROM rules ORDER BY id")]
    assert codes == ["R-ONE"]
