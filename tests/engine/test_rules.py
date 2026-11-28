"""Rule scoping, scoring and explanation (analysis-and-report.md §1-§3; D-20, D-21)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from evidence_desk.engine.catalogue import load_default_catalogue
from evidence_desk.engine.models import EventType, Rule, TimelineEvent
from evidence_desk.engine.rules import (
    CLEAR_ACTION,
    FLAGGED_ACTION,
    NO_MATCH_REASON,
    build_rule,
    evaluate_rules,
    rule_from_catalogue,
    searchable_text,
)
from evidence_desk.repositories.rules import RuleRecord
from evidence_desk.services.rules import rule_from_record

BASE = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)
CATALOGUE = {rule.code: rule_from_catalogue(rule) for rule in load_default_catalogue()}


def ev(
    event_id: str,
    event_type: EventType,
    url: str,
    *,
    minute: int = 0,
    title: str | None = None,
    filename: str | None = None,
    folder: str | None = None,
) -> TimelineEvent:
    return TimelineEvent(
        id=event_id,
        event_type=event_type,
        url=url,
        title=title,
        event_time_utc=BASE + timedelta(minutes=minute),
        record_index=int(event_id),
        filename=filename,
        folder=folder,
    )


def rule(
    code: str = "R-TEST",
    *,
    weight: int = 3,
    keywords: tuple[str, ...] = ("needle",),
    event_types: tuple[EventType, ...] = ("visit", "download", "bookmark"),
    fields: tuple[str, ...] = ("url", "title", "filename", "folder"),
    version: int = 1,
) -> Rule:
    return build_rule(
        rule_id=None,
        code=code,
        name=f"Rule {code}",
        version=version,
        weight=weight,
        event_types=event_types,
        fields=fields,
        keywords=keywords,
    )


# --- event_types and fields scoping ---------------------------------------------------


def test_exec_rule_ignores_a_visit_url_ending_in_exe() -> None:
    events = [ev("0", "visit", "https://downloads.example.test/setup.exe", title="setup.exe")]

    result = evaluate_rules(events, [CATALOGUE["R-EXEC"]], threshold=5)

    assert result.matches == ()
    assert result.score == 0


def test_exec_rule_ignores_a_download_url_and_only_searches_filename() -> None:
    url_only = ev("0", "download", "https://example.test/tool.exe", filename="report.pdf")
    by_name = ev("1", "download", "https://example.test/get?id=1", minute=1, filename="Tool.EXE")

    result = evaluate_rules([url_only, by_name], [CATALOGUE["R-EXEC"]], threshold=5)

    (match,) = result.matches
    assert match.event_ids == ("1",)
    assert match.matched_keywords == (".exe",)


def test_event_types_scope_applies_even_when_the_field_is_present() -> None:
    # Isolates the event-type check from field scoping: this visit carries a
    # filename (it cannot come from the parser, but a rule must still skip it).
    visit = replace(ev("0", "visit", "https://example.test/setup.exe"), filename="setup.exe")
    bookmark_only = rule(event_types=("bookmark",), fields=("url",), keywords=("example",))

    assert evaluate_rules([visit], [CATALOGUE["R-EXEC"]], threshold=5).matches == ()
    assert evaluate_rules([visit], [bookmark_only], threshold=5).matches == ()


def test_rule_limited_to_bookmarks_fires_only_on_bookmarks() -> None:
    events = [
        ev("0", "visit", "https://example.test/needle"),
        ev("1", "download", "https://example.test/needle", minute=1),
        ev("2", "bookmark", "https://example.test/needle", minute=2),
    ]

    (match,) = evaluate_rules(events, [rule(event_types=("bookmark",))], threshold=5).matches
    assert match.event_ids == ("2",)


def test_exfil_rule_searches_url_only_not_title() -> None:
    title_only = ev("0", "visit", "https://notes.example.test/", title="copied from pastebin.com")

    assert evaluate_rules([title_only], [CATALOGUE["R-EXFIL"]], threshold=5).matches == ()


def test_folder_field_is_searched_for_bookmarks() -> None:
    bookmark = ev("0", "bookmark", "https://example.test/", folder="Tools/Needle")
    scoped = rule(fields=("folder",), event_types=("bookmark",))

    (match,) = evaluate_rules([bookmark], [scoped], threshold=5).matches
    assert match.event_ids == ("0",)


def test_missing_fields_count_as_empty_and_fields_are_space_joined() -> None:
    event = ev("0", "visit", "https://example.test/alpha", title=None)

    assert searchable_text(event, ("title", "url", "folder")) == " https://example.test/alpha "
    # Fields are joined by one space, so a keyword containing a space can span two fields.
    spanning = rule(keywords=("alpha beta",), fields=("url", "title"))
    split = ev("1", "visit", "https://example.test/alpha", minute=1, title="beta")
    assert evaluate_rules([split], [spanning], threshold=5).score == 3


def test_matching_is_case_insensitive_substring() -> None:
    events = [ev("0", "visit", "https://EXAMPLE.test/MiMiKaTz-guide")]

    (match,) = evaluate_rules(events, [CATALOGUE["R-CRED"]], threshold=5).matches
    assert match.matched_keywords == ("mimikatz",)


def test_known_overmatch_limitation_is_substring_based() -> None:
    # Documented limitation (§2): ".bat" matches inside ".batch".
    download = ev("0", "download", "https://example.test/", filename="notes.batch.txt")

    assert evaluate_rules([download], [CATALOGUE["R-EXEC"]], threshold=5).score == 3


# --- scoring --------------------------------------------------------------------------


def test_weight_is_counted_once_per_rule_however_many_events_match() -> None:
    events = [
        ev("0", "visit", "https://example.test/mimikatz"),
        ev("1", "download", "https://example.test/x", minute=1, filename="lazagne.zip"),
        ev("2", "bookmark", "https://example.test/hashcat", minute=2),
    ]

    result = evaluate_rules(events, [CATALOGUE["R-CRED"]], threshold=50)

    assert result.score == 5
    (match,) = result.matches
    assert match.event_ids == ("0", "1", "2")
    assert match.matched_keywords == ("mimikatz", "lazagne", "hashcat")


def test_score_is_sum_of_distinct_matched_rule_weights() -> None:
    events = [
        ev("0", "visit", "https://pastebin.com/abc"),
        ev("1", "visit", "https://www.torproject.org/", minute=1),
    ]
    rules = [CATALOGUE["R-EXFIL"], CATALOGUE["R-ANON"], CATALOGUE["R-CRED"]]

    assert evaluate_rules(events, rules, threshold=50).score == 3 + 2


@pytest.mark.parametrize(
    ("threshold", "decision", "action"),
    [(4, "flagged", FLAGGED_ACTION), (5, "flagged", FLAGGED_ACTION), (6, "clear", CLEAR_ACTION)],
)
def test_score_equal_to_threshold_is_flagged(threshold: int, decision: str, action: str) -> None:
    events = [
        ev("0", "visit", "https://pastebin.com/abc"),
        ev("1", "visit", "https://vpn.example.test/", minute=1, title="Free VPN"),
    ]
    rules = [CATALOGUE["R-EXFIL"], CATALOGUE["R-ANON"]]

    result = evaluate_rules(events, rules, threshold=threshold)

    assert result.score == 5
    assert result.decision == decision
    assert result.recommended_action == action


def test_no_match_reason_and_clear_action() -> None:
    result = evaluate_rules([ev("0", "visit", "https://example.test/")], CATALOGUE.values(),
                            threshold=5)  # fmt: skip

    assert result.reasons == (NO_MATCH_REASON,)
    assert result.decision == "clear"
    assert result.recommended_action == CLEAR_ACTION


# --- explanation and ordering ---------------------------------------------------------


def test_reason_text_follows_the_contract() -> None:
    events = [
        ev("0", "visit", "https://example.test/hashcat"),
        ev("1", "visit", "https://example.test/mimikatz", minute=1),
    ]

    result = evaluate_rules(events, [CATALOGUE["R-CRED"]], threshold=5)

    assert result.reasons == (
        "Credential theft tooling v1 matched mimikatz, hashcat in 2 event(s) (+5)",
    )


def test_keywords_in_catalogue_order_and_event_ids_in_timeline_order() -> None:
    # Record order differs from timeline order; matched IDs must follow D-16.
    late = ev("0", "visit", "https://example.test/hashcat", minute=30)
    early = ev("1", "visit", "https://example.test/mimikatz", minute=5)

    (match,) = evaluate_rules([late, early], [CATALOGUE["R-CRED"]], threshold=5).matches

    assert match.event_ids == ("1", "0")
    assert match.matched_keywords == ("mimikatz", "hashcat")


def test_results_are_sorted_by_code_whatever_the_input_order() -> None:
    events = [
        ev("0", "visit", "https://pastebin.com/abc"),
        ev("1", "visit", "https://example.test/mimikatz", minute=1),
    ]
    forward = evaluate_rules(events, list(CATALOGUE.values()), threshold=5)
    backward = evaluate_rules(events, list(reversed(CATALOGUE.values())), threshold=5)

    assert forward == backward
    assert [code for code, _ in forward.evaluated_rules] == sorted(CATALOGUE)
    assert forward.evaluated_rules == tuple((code, 1) for code in sorted(CATALOGUE))
    assert [match.rule_code for match in forward.matches] == ["R-CRED", "R-EXFIL"]


def test_match_carries_rule_identity() -> None:
    stored = replace(CATALOGUE["R-ANON"], id=42, version=3)

    (match,) = evaluate_rules([ev("0", "visit", "https://x.onion/")], [stored], threshold=5).matches

    assert (match.rule_id, match.rule_code, match.rule_version, match.rule_weight) == (
        42,
        "R-ANON",
        3,
        2,
    )


# --- validation and converters --------------------------------------------------------


def test_duplicate_rule_codes_are_rejected() -> None:
    with pytest.raises(ValueError, match="more than once"):
        evaluate_rules([], [rule(version=1), rule(version=2)], threshold=5)


def test_negative_weight_and_threshold_are_rejected() -> None:
    with pytest.raises(ValueError, match="weight"):
        evaluate_rules([], [rule(weight=-1)], threshold=5)
    with pytest.raises(ValueError, match="threshold"):
        evaluate_rules([], [], threshold=-1)


def test_unknown_field_or_event_type_is_rejected() -> None:
    with pytest.raises(ValueError, match="field"):
        rule(fields=("url", "body"))
    with pytest.raises(ValueError, match="event type"):
        build_rule(
            rule_id=None,
            code="R-X",
            name="x",
            version=1,
            weight=1,
            event_types=("cookie",),
            fields=("url",),
            keywords=("x",),
        )


def test_blank_keywords_never_match() -> None:
    assert evaluate_rules([ev("0", "visit", "https://e.test/")], [rule(keywords=(" ",))],
                          threshold=1).score == 0  # fmt: skip


def test_catalogue_converter_keeps_every_field() -> None:
    (source,) = [r for r in load_default_catalogue() if r.code == "R-EXEC"]
    converted = rule_from_catalogue(source)

    assert converted == Rule(
        id=None,
        code="R-EXEC",
        name=source.name,
        version=source.version,
        weight=source.weight,
        event_types=("download",),
        fields=("filename",),
        keywords=source.keywords,
    )


def test_record_converter_keeps_the_database_id() -> None:
    record = RuleRecord(
        id=7,
        code="R-EXFIL",
        name="File-sharing or paste site",
        version=2,
        weight=3,
        event_types=("visit", "bookmark"),
        fields=("url",),
        keywords=("pastebin.com",),
        description=None,
        is_enabled=True,
    )

    converted = rule_from_record(record)

    assert converted.id == 7
    assert (converted.code, converted.version, converted.weight) == ("R-EXFIL", 2, 3)
    assert converted.event_types == ("visit", "bookmark")
    assert converted.fields == ("url",)
    assert converted.keywords == ("pastebin.com",)
