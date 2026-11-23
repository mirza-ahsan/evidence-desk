"""Integrity checks for the fixture corpus (S03; D-34, D-35; artifact-and-manifest.md §4).

These tests do not run the engine. They check that the committed corpus is exactly what the
generator produces, that every trusted manifest matches its fixture, and that the hand-written
expectations in ``outcomes.json`` are complete and internally consistent.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from evidence_desk.engine.manifest import parse_manifest

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "tests" / "fixtures"
GENERATOR = REPO_ROOT / "scripts" / "make_fixtures.py"
OUTCOMES = json.loads((FIXTURES / "expected" / "outcomes.json").read_text(encoding="utf-8"))
ENTRIES: list[dict[str, Any]] = OUTCOMES["fixtures"]
BY_ID = {entry["fixture_id"]: entry for entry in ENTRIES}

# The corpus required by artifact-and-manifest.md §4.
CONTRACT_FIXTURE_IDS = {
    "normal-01-student",
    "normal-02-developer",
    "normal-03-shopper",
    "normal-04-messy-types",
    "adverse-01-credential-tools",
    "adverse-02-anti-forensics",
    "adverse-03-bookmarks",
    "adverse-04-threshold-boundary",
    "edge-timezones",
    "edge-missing-fields",
    "edge-duplicates",
    "edge-naive-no-tz",
    "security-tampered",
    "security-malformed",
    "security-wrong-schema",
    "security-not-json",
    "security-empty",
}
TAMPERED_ID = "security-tampered"
TAMPERED_SOURCE_ID = "adverse-01-credential-tools"

# Catalogue v1, copied from analysis-and-report.md §2: code -> (weight, keywords).
RULE_KEYWORDS: dict[str, tuple[int, tuple[str, ...]]] = {
    "R-CRED": (5, ("mimikatz", "lazagne", "hashcat", "password dump", "credential dump")),
    "R-ANTI": (
        4,
        ("bleachbit", "ccleaner", "clear browser history", "wipe free space", "timestomp"),
    ),
    "R-EXPL": (4, ("exploit-db.com", "breachforums", "0day", "leaked database")),
    "R-EXEC": (3, (".exe", ".scr", ".bat", ".ps1", ".vbs", ".msi")),
    "R-EXFIL": (3, ("pastebin.com", "mega.nz", "transfer.sh", "anonfiles", "file.io")),
    "R-ANON": (2, ("torproject.org", ".onion", "free vpn", "proxy list")),
}
DEFAULT_THRESHOLD = 5

QUARANTINE_CODES = {
    "INVALID_RECORD",
    "MISSING_TYPE",
    "UNKNOWN_EVENT_TYPE",
    "MISSING_TIMESTAMP",
    "INVALID_TIMESTAMP",
    "NAIVE_TIMESTAMP",
    "TIMESTAMP_OUT_OF_RANGE",
    "MISSING_URL",
    "INVALID_URL",
}
FILE_ERROR_CODES = {
    "EMPTY_FILE",
    "FILE_TOO_LARGE",
    "NOT_UTF8",
    "INVALID_JSON",
    "INVALID_STRUCTURE",
    "UNSUPPORTED_SCHEMA",
    "TOO_MANY_EVENTS",
    "HASH_MISMATCH",
}
UTC_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")


def _ids(label: str | None = None, *, accepted: bool | None = None) -> list[str]:
    return [
        entry["fixture_id"]
        for entry in ENTRIES
        if (label is None or entry["label"] == label)
        and (accepted is None or entry["expect"]["accepted"] is accepted)
    ]


def _payload(fixture_id: str) -> bytes:
    return (FIXTURES / BY_ID[fixture_id]["path"]).read_bytes()


def _document(fixture_id: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(_payload(fixture_id).decode("utf-8"))
    return document


def _manifest(fixture_id: str) -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads(
        (FIXTURES / BY_ID[fixture_id]["manifest"]).read_text(encoding="utf-8")
    )
    return manifest


def _corpus_files(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name != "README.md"
    }


@pytest.fixture(scope="module")
def generator() -> Iterator[ModuleType]:
    spec = importlib.util.spec_from_file_location("_make_fixtures_under_test", GENERATOR)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolves annotations through sys.modules
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop(spec.name, None)


# --------------------------------------------------------------------------------------
# Corpus layout and outcomes completeness
# --------------------------------------------------------------------------------------


def test_outcomes_cover_exactly_the_contract_corpus() -> None:
    assert [entry["fixture_id"] for entry in ENTRIES].count(TAMPERED_ID) == 1
    assert set(BY_ID) == CONTRACT_FIXTURE_IDS
    assert len(ENTRIES) == len(CONTRACT_FIXTURE_IDS)


@pytest.mark.parametrize("fixture_id", sorted(CONTRACT_FIXTURE_IDS))
def test_outcome_entry_points_to_existing_files(fixture_id: str) -> None:
    entry = BY_ID[fixture_id]
    assert entry["label"] in {"normal", "adverse", "edge", "security"}
    assert entry["path"] == f"{entry['label']}/{fixture_id}.json"
    assert fixture_id.startswith(f"{entry['label']}-")
    assert (FIXTURES / entry["path"]).is_file()
    assert (FIXTURES / entry["manifest"]).is_file()


def test_every_fixture_except_tampered_has_its_own_manifest() -> None:
    manifest_names = {path.name for path in (FIXTURES / "manifests").glob("*.json")}
    expected = {f"{fid}.manifest.json" for fid in CONTRACT_FIXTURE_IDS - {TAMPERED_ID}}
    assert manifest_names == expected
    for fixture_id in CONTRACT_FIXTURE_IDS - {TAMPERED_ID}:
        assert BY_ID[fixture_id]["manifest"] == f"manifests/{fixture_id}.manifest.json"
    assert BY_ID[TAMPERED_ID]["manifest"] == f"manifests/{TAMPERED_SOURCE_ID}.manifest.json"


# --------------------------------------------------------------------------------------
# Manifests (trusted digests)
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("fixture_id", sorted(CONTRACT_FIXTURE_IDS - {TAMPERED_ID}))
def test_manifest_digest_matches_fixture_bytes(fixture_id: str) -> None:
    raw_manifest = (FIXTURES / BY_ID[fixture_id]["manifest"]).read_bytes()
    manifest = parse_manifest(raw_manifest)
    assert len(raw_manifest) <= 64 * 1024
    assert manifest.schema_version == "1"
    assert manifest.artifact_filename == f"{fixture_id}.json"
    assert manifest.expected_sha256 == hashlib.sha256(_payload(fixture_id)).hexdigest()
    assert manifest.metadata == {"prepared_by": "fixture-generator", "fixture_id": fixture_id}
    # The raw file already holds the lowercase digest; parse_manifest does not have to fix it.
    assert _manifest(fixture_id)["expected_sha256"] == manifest.expected_sha256


def test_tampered_fixture_differs_from_adverse_01_by_exactly_one_byte() -> None:
    original = _payload(TAMPERED_SOURCE_ID)
    tampered = _payload(TAMPERED_ID)
    assert len(tampered) == len(original)
    diffs = [index for index, (a, b) in enumerate(zip(original, tampered, strict=True)) if a != b]
    assert len(diffs) == 1
    line = tampered[: diffs[0]].rsplit(b"\n", 1)[-1]
    assert line.lstrip().startswith(b'"url": "https://'), "the changed byte must be in a URL"
    # Still a valid artifact, so only the hash check can reject it.
    assert json.loads(tampered)["schema_version"] == "1"
    expected = _manifest(TAMPERED_SOURCE_ID)["expected_sha256"]
    assert hashlib.sha256(tampered).hexdigest() != expected
    assert hashlib.sha256(original).hexdigest() == expected


def test_security_fixtures_have_the_intended_defect() -> None:
    assert _payload("security-empty") == b""
    with pytest.raises(UnicodeDecodeError):
        _payload("security-not-json").decode("utf-8")
    malformed = _payload("security-malformed").decode("utf-8")
    with pytest.raises(json.JSONDecodeError):
        json.loads(malformed)
    wrong_schema = _document("security-wrong-schema")
    assert wrong_schema["format"] == "evidencedesk.browser-artifact"
    assert wrong_schema["schema_version"] == "2"


# --------------------------------------------------------------------------------------
# Determinism
# --------------------------------------------------------------------------------------


def test_regeneration_is_byte_identical(generator: ModuleType, tmp_path: Path) -> None:
    assert generator.main(["--out", str(tmp_path)]) == 0
    regenerated = _corpus_files(tmp_path)
    committed = _corpus_files(FIXTURES)
    assert sorted(regenerated) == sorted(committed)
    for rel, payload in committed.items():
        assert regenerated[rel] == payload, f"{rel} differs from a fresh generator run"


def test_generator_runs_twice_with_identical_output(generator: ModuleType, tmp_path: Path) -> None:
    generator.main(["--out", str(tmp_path / "a")])
    generator.main(["--out", str(tmp_path / "b")])
    assert _corpus_files(tmp_path / "a") == _corpus_files(tmp_path / "b")


def test_generator_does_not_import_the_application() -> None:
    tree = ast.parse(GENERATOR.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not any(name.split(".")[0] == "evidence_desk" for name in imported)


@pytest.mark.parametrize("fixture_id", _ids(accepted=True) + ["security-wrong-schema"])
def test_json_fixtures_are_canonical(fixture_id: str) -> None:
    payload = _payload(fixture_id)
    assert b"\r" not in payload
    assert payload.endswith(b"}\n")
    canonical = json.dumps(json.loads(payload), sort_keys=True, indent=2, ensure_ascii=False)
    assert payload == (canonical + "\n").encode("utf-8")


def test_outcomes_and_manifests_are_canonical() -> None:
    for path in [FIXTURES / "expected" / "outcomes.json", *(FIXTURES / "manifests").glob("*")]:
        payload = path.read_bytes()
        canonical = json.dumps(json.loads(payload), sort_keys=True, indent=2, ensure_ascii=False)
        assert payload == (canonical + "\n").encode("utf-8"), path.name


# --------------------------------------------------------------------------------------
# Hand-written expectations: shape and internal consistency
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("fixture_id", _ids(accepted=False))
def test_rejected_expectation_shape(fixture_id: str) -> None:
    expect = BY_ID[fixture_id]["expect"]
    assert set(expect) == {"accepted", "error_code"}
    assert expect["error_code"] in FILE_ERROR_CODES


def test_rejected_fixture_codes_match_the_contract() -> None:
    assert {fid: BY_ID[fid]["expect"]["error_code"] for fid in _ids("security")} == {
        "security-tampered": "HASH_MISMATCH",
        "security-malformed": "INVALID_JSON",
        "security-wrong-schema": "UNSUPPORTED_SCHEMA",
        "security-not-json": "NOT_UTF8",
        "security-empty": "EMPTY_FILE",
    }


@pytest.mark.parametrize("fixture_id", _ids(accepted=True))
def test_accepted_expectation_is_consistent(fixture_id: str) -> None:
    expect = BY_ID[fixture_id]["expect"]
    events = _document(fixture_id)["events"]
    counts = expect["event_counts"]
    assert set(counts) == {"visit", "download", "bookmark"}
    assert 10 <= len(events) <= 40
    assert set(expect["quarantined"]) <= QUARANTINE_CODES
    assert set(expect["warnings"]) <= {"INVALID_OPTIONAL_FIELD"}
    # Every input record is accounted for exactly once.
    kept = sum(counts.values())
    assert len(events) == kept + expect["duplicates"] + sum(expect["quarantined"].values())
    # Score is the sum of distinct matched-rule weights; the decision follows the threshold.
    assert expect["matched_rules"] == sorted(set(expect["matched_rules"]))
    assert set(expect["matched_rules"]) <= set(RULE_KEYWORDS)
    assert expect["score"] == sum(RULE_KEYWORDS[code][0] for code in expect["matched_rules"])
    assert expect["decision"] == ("flagged" if expect["score"] >= DEFAULT_THRESHOLD else "clear")
    if "alternate_threshold" in expect:
        alt = expect["alternate_threshold"]
        assert alt["decision"] == ("flagged" if expect["score"] >= alt["threshold"] else "clear")
    # Detailed lists, where given, agree with the counts.
    if "quarantined_records" in expect:
        listed: dict[str, int] = {}
        for index, code in expect["quarantined_records"]:
            assert 0 <= index < len(events)
            listed[code] = listed.get(code, 0) + 1
        assert listed == expect["quarantined"]
    if "warning_fields" in expect:
        assert len(expect["warning_fields"]) == expect["warnings"].get("INVALID_OPTIONAL_FIELD")
    if "duplicate_pairs" in expect:
        pairs = expect["duplicate_pairs"]
        assert len(pairs) == expect["duplicates"]
        duplicate_indexes = [dup for dup, _ in pairs]
        assert len(set(duplicate_indexes)) == len(duplicate_indexes)
        kept_indexes = {kept_index for _, kept_index in pairs}
        assert not kept_indexes & set(duplicate_indexes)
        assert all(kept_index < dup < len(events) for dup, kept_index in pairs)


def test_expected_score_table_matches_the_contract() -> None:
    expected = {
        "normal-01-student": (0, "clear", []),
        "normal-02-developer": (3, "clear", ["R-EXEC"]),
        "normal-03-shopper": (0, "clear", []),
        "normal-04-messy-types": (2, "clear", ["R-ANON"]),
        "adverse-01-credential-tools": (8, "flagged", ["R-CRED", "R-EXEC"]),
        "adverse-02-anti-forensics": (10, "flagged", ["R-ANTI", "R-EXEC", "R-EXFIL"]),
        "adverse-03-bookmarks": (9, "flagged", ["R-ANON", "R-EXFIL", "R-EXPL"]),
        "adverse-04-threshold-boundary": (5, "flagged", ["R-ANON", "R-EXFIL"]),
    }
    for fixture_id, (score, decision, rules) in expected.items():
        expect = BY_ID[fixture_id]["expect"]
        assert (expect["score"], expect["decision"], expect["matched_rules"]) == (
            score,
            decision,
            rules,
        ), fixture_id
    assert BY_ID["normal-04-messy-types"]["expect"]["warnings"] == {"INVALID_OPTIONAL_FIELD": 1}
    assert BY_ID["adverse-04-threshold-boundary"]["expect"]["alternate_threshold"] == {
        "threshold": 6,
        "decision": "clear",
    }


def test_edge_timezones_lists_a_utc_time_for_every_kept_record() -> None:
    expect = BY_ID["edge-timezones"]["expect"]
    utc = expect["utc_by_record_id"]
    record_ids = {event["record_id"] for event in _document("edge-timezones")["events"]}
    assert set(utc) <= record_ids
    assert len(utc) == sum(expect["event_counts"].values())
    assert all(UTC_ISO.fullmatch(value) for value in utc.values())


def test_edge_duplicates_lists_pairs() -> None:
    expect = BY_ID["edge-duplicates"]["expect"]
    assert expect["duplicates"] > 0
    assert len(expect["duplicate_pairs"]) == expect["duplicates"]


def test_edge_naive_fixture_has_no_source_timezone() -> None:
    document = _document("edge-naive-no-tz")
    assert "source_timezone" not in document
    assert set(BY_ID["edge-naive-no-tz"]["expect"]["quarantined"]) == {"NAIVE_TIMESTAMP"}


# --------------------------------------------------------------------------------------
# Rule coverage and keyword sanity
# --------------------------------------------------------------------------------------


def test_every_rule_fires_in_some_normal_or_adverse_fixture() -> None:
    fired = {
        code
        for fixture_id in _ids("normal") + _ids("adverse")
        for code in BY_ID[fixture_id]["expect"]["matched_rules"]
    }
    assert fired == set(RULE_KEYWORDS)


@pytest.mark.parametrize("fixture_id", _ids("normal"))
def test_normal_fixtures_contain_only_intended_keywords(fixture_id: str) -> None:
    text = _payload(fixture_id).decode("utf-8").casefold()
    intended = set(BY_ID[fixture_id]["expect"]["matched_rules"])
    for code, (_, keywords) in RULE_KEYWORDS.items():
        present = [keyword for keyword in keywords if keyword.casefold() in text]
        if code in intended:
            assert present, f"{fixture_id}: intended rule {code} has no keyword"
        else:
            assert not present, f"{fixture_id}: unintended {code} keyword(s) {present}"


def test_adverse_03_matches_only_in_bookmarks() -> None:
    all_keywords = [kw.casefold() for _, keywords in RULE_KEYWORDS.values() for kw in keywords]
    bookmark_hits = 0
    for event in _document("adverse-03-bookmarks")["events"]:
        text = json.dumps(event, ensure_ascii=False).casefold()
        hit = any(keyword in text for keyword in all_keywords)
        if event["type"] == "bookmark":
            bookmark_hits += hit
        else:
            assert not hit, f"non-bookmark record {event['record_id']} contains a rule keyword"
    assert bookmark_hits == 3
