"""Generate the EvidenceDesk fixture corpus, its trusted manifests and expected outcomes.

Session S03 (decisions D-34 and D-35, contract ``docs/contracts/artifact-and-manifest.md`` §4).

This script is the *trusted fixture-preparation step* of the trust model: it writes every
fixture from the declarative data below, hashes the exact bytes it wrote and records the
digest in a manifest. It deliberately does **not** import ``evidence_desk``: the expected
outcomes next to each fixture are written by hand from the contracts, never computed by
engine code, so the corpus checks the engine instead of mirroring it.

Output is byte-deterministic: JSON is written with sorted keys, ``indent=2``, ``\\n`` line
endings and a final newline; the non-JSON security fixtures are fixed bytes.

All data is synthetic. Domains are fictional (``*.example.com``, a made-up ``.onion`` name)
or well-known public sites. Nothing comes from a real browsing profile.

Usage::

    uv run python scripts/make_fixtures.py [--out DIR]   # default: tests/fixtures
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FORMAT = "evidencedesk.browser-artifact"
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
LABELS = ("normal", "adverse", "edge", "security")

#: Assumptions behind every expected score (contracts/analysis-and-report.md §2–§3).
DEFAULT_THRESHOLD = 5
CATALOGUE_VERSION = 1

Event = dict[str, Any]


# --------------------------------------------------------------------------------------
# Small builders. They only shape data; they never decide an outcome.
# --------------------------------------------------------------------------------------


def ev(type_: str, record_id: str, timestamp: Any, url: Any, **fields: Any) -> Event:
    """Build one event record. ``type_`` is written verbatim, so aliases stay messy."""
    record: Event = {"record_id": record_id, "type": type_, "timestamp": timestamp, "url": url}
    record.update(fields)
    return record


def artifact(
    events: list[Any],
    *,
    profile_label: str,
    source_timezone: str | None = None,
    schema_version: str = "1",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "format": FORMAT,
        "schema_version": schema_version,
        "profile_label": profile_label,
        "events": events,
    }
    if source_timezone is not None:
        doc["source_timezone"] = source_timezone
    if extra:
        doc.update(extra)
    return doc


def dump_json(obj: Any) -> bytes:
    """Canonical, byte-stable JSON: sorted keys, indent=2, ``\\n`` and a final newline."""
    text = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def accepted(
    *,
    visit: int,
    download: int,
    bookmark: int,
    score: int,
    decision: str,
    matched_rules: list[str],
    duplicates: int = 0,
    quarantined: dict[str, int] | None = None,
    warnings: dict[str, int] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    expect: dict[str, Any] = {
        "accepted": True,
        "event_counts": {"bookmark": bookmark, "download": download, "visit": visit},
        "duplicates": duplicates,
        "quarantined": quarantined or {},
        "warnings": warnings or {},
        "score": score,
        "decision": decision,
        "matched_rules": sorted(matched_rules),
    }
    expect.update(extra)
    return expect


def rejected(error_code: str) -> dict[str, Any]:
    return {"accepted": False, "error_code": error_code}


@dataclass(frozen=True)
class Fixture:
    fixture_id: str
    label: str
    payload: bytes
    expect: dict[str, Any]
    #: Fixture whose manifest this one is checked against. ``None`` means its own.
    manifest_of: str | None = None

    @property
    def path(self) -> str:
        return f"{self.label}/{self.fixture_id}.json"

    @property
    def has_own_manifest(self) -> bool:
        return self.manifest_of is None

    @property
    def manifest_path(self) -> str:
        return f"manifests/{self.manifest_of or self.fixture_id}.manifest.json"


# --------------------------------------------------------------------------------------
# Declarative fixture data. Kept hand-aligned for review, so the formatter is paused.
# Every expected value below was written by hand from the contracts.
# --------------------------------------------------------------------------------------

# fmt: off

# ---- normal -------------------------------------------------------------------------

# Research and reading; all three types; mixed Z / offset / epoch / fractional timestamps.
NORMAL_01 = artifact(
    profile_label="Synthetic profile — student research",
    events=[
        ev("visit", "h-001", "2026-11-02T08:05:00Z",
           "https://en.wikipedia.org/wiki/Digital_forensics",
           title="Digital forensics - Wikipedia"),
        ev("visit", "h-002", "2026-11-02T13:20:00+05:00",
           "https://www.khanacademy.org/computing/computer-science/cryptography",
           title="Cryptography | Computer science | Khan Academy"),
        ev("visit", "h-003", 1793626800,  # 2026-11-02T13:40:00Z
           "https://scholar.google.com/scholar?q=browser+artifact+timeline",
           title="Google Scholar"),
        ev("visit", "h-004", "2026-11-02T14:02:41.250Z",
           "https://www.bbc.co.uk/news/technology", title="Technology - BBC News"),
        ev("visit", "h-005", "2026-11-03T02:10:00-05:00",
           "https://arxiv.org/list/cs.CR/recent",
           title="Cryptography and Security - recent submissions"),
        ev("visit", "h-006", 1793689800,  # 2026-11-03T07:10:00Z
           "https://docs.python.org/3/library/zoneinfo.html",
           title="zoneinfo — IANA time zone support"),
        ev("visit", "h-007", "2026-11-04T16:20:00Z",
           "https://www.gutenberg.org/ebooks/1342",
           title="Pride and Prejudice by Jane Austen | Project Gutenberg"),
        ev("download", "d-001", "2026-11-04T16:21:30Z",
           "https://www.gutenberg.org/cache/epub/1342/pg1342.txt",
           filename="pg1342.txt", mime_type="text/plain", bytes=772419, state="complete"),
        ev("download", "d-002", "2026-11-03T12:15:00+05:00",
           "https://www.rfc-editor.org/rfc/rfc3339.txt",
           filename="rfc3339.txt", mime_type="text/plain", bytes=35064, state="complete"),
        ev("download", "d-003", 1793872800,  # 2026-11-05T10:00:00Z
           "https://www.rfc-editor.org/rfc/rfc8446.txt",
           filename="rfc8446.txt", mime_type="text/plain", bytes=415141, state="complete"),
        ev("bookmark", "b-001", "2026-11-02T08:30:00Z", "https://docs.python.org/3/",
           title="Python 3 documentation", folder="Bookmarks Bar/Study"),
        ev("bookmark", "b-002", 1793955600,  # 2026-11-06T09:00:00Z
           "https://en.wikipedia.org/wiki/Hash_function",
           title="Hash function - Wikipedia", folder="Bookmarks Bar/Study/Security"),
        ev("bookmark", "b-003", "2026-11-06T10:00:00+01:00", "https://ocw.mit.edu/",
           title="MIT OpenCourseWare", folder="Other Bookmarks"),
    ],
)
NORMAL_01_EXPECT = accepted(
    visit=7, download=3, bookmark=3, score=0, decision="clear", matched_rules=[],
)

# Developer work. The python-…exe installer is the only rule hit (R-EXEC, weight 3 < 5).
NORMAL_02 = artifact(
    profile_label="Synthetic profile — developer workstation",
    events=[
        ev("visit", "h-101", "2026-11-09T09:00:00Z", "https://github.com/python/cpython",
           title="GitHub - python/cpython: The Python programming language"),
        ev("visit", "h-102", "2026-11-09T14:05:12+05:00",
           "https://docs.python.org/3/whatsnew/3.12.html", title="What's New In Python 3.12"),
        ev("visit", "h-103", 1794238200,  # 2026-11-09T15:30:00Z
           "https://pypi.org/project/fastapi/", title="fastapi · PyPI"),
        ev("visit", "h-104", "2026-11-09T15:45:00.5Z",
           "https://stackoverflow.com/questions/tagged/python",
           title="Newest 'python' Questions - Stack Overflow"),
        ev("visit", "h-105", "2026-11-10T06:11:00-05:00",
           "https://www.python.org/downloads/windows/", title="Python Releases for Windows"),
        ev("visit", "h-106", "2026-11-10T11:20:00Z", "https://git-scm.com/doc",
           title="Git - Documentation"),
        ev("download", "d-101", "2026-11-10T11:12:30Z",
           "https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe",
           filename="python-3.12.7-amd64.exe", mime_type="application/x-msdownload",
           bytes=26542312, state="complete"),
        ev("download", "d-102", 1794309060,  # 2026-11-10T11:11:00Z
           "https://codeload.github.com/python/cpython/zip/refs/heads/main",
           filename="cpython-main.zip", mime_type="application/zip", bytes=41239876,
           state="interrupted"),
        ev("download", "d-103", "2026-11-10T20:00:00+09:00",
           "https://nodejs.org/dist/v22.11.0/node-v22.11.0-linux-x64.tar.xz",
           filename="node-v22.11.0-linux-x64.tar.xz", mime_type="application/x-xz",
           bytes=29061244, state="complete"),
        ev("bookmark", "b-101", "2026-11-09T09:01:00Z", "https://github.com/",
           title="GitHub", folder="Bookmarks Bar/Dev"),
        ev("bookmark", "b-102", 1794423600,  # 2026-11-11T19:00:00Z
           "https://docs.python.org/3/library/", title="The Python Standard Library",
           folder="Bookmarks Bar/Dev/Python"),
        ev("bookmark", "b-103", "2026-11-11T19:30:00Z",
           "https://developer.mozilla.org/en-US/docs/Web/HTTP", title="HTTP | MDN",
           folder="Bookmarks Bar/Dev/Web"),
    ],
)
NORMAL_02_EXPECT = accepted(
    visit=6, download=3, bookmark=3, score=3, decision="clear", matched_rules=["R-EXEC"],
)

# Shopping. Most timestamps carry no zone and rely on source_timezone (Asia/Karachi, +05:00).
NORMAL_03 = artifact(
    profile_label="Synthetic profile — online shopper",
    source_timezone="Asia/Karachi",
    events=[
        ev("visit", "h-201", "2026-11-12T19:05:00", "https://www.ikea.com/", title="IKEA"),
        ev("visit", "h-202", "2026-11-12T19:12:30",
           "https://www.etsy.com/search?q=handmade+desk+organiser",
           title="Handmade desk organiser - Etsy"),
        ev("visit", "h-203", "2026-11-12T19:40:00.125",
           "https://www.bestbuy.com/site/searchpage.jsp?st=usb+c+hub",
           title="usb c hub - Best Buy"),
        ev("visit", "h-204", "2026-11-13T08:00:00", "https://www.amazon.com/gp/cart/view.html",
           title="Amazon.com Shopping Cart"),
        ev("visit", "h-205", "2026-11-13T08:03:00Z",
           "https://www.ebay.com/sch/i.html?_nkw=mechanical+keyboard",
           title="mechanical keyboard | eBay"),
        ev("visit", "h-206", "2026-11-13T21:15:00",
           "https://www.ikea.com/us/en/cat/desks-20649/", title="Desks - IKEA"),
        ev("download", "d-201", "2026-11-13T08:10:00",
           "https://www.amazon.com/gp/css/summary/print.html",
           filename="order-summary.pdf", mime_type="application/pdf", bytes=48211,
           state="complete"),
        ev("download", "d-202", "2026-11-13T21:20:00",
           "https://www.ikea.com/us/en/assembly_instructions/desk.pdf",
           filename="desk-assembly-instructions.pdf", mime_type="application/pdf",
           bytes=2201911, state="complete"),
        ev("bookmark", "b-201", "2026-11-12T19:13:00", "https://www.etsy.com/",
           title="Etsy", folder="Shopping"),
        ev("bookmark", "b-202", "2026-11-12T19:41:00", "https://www.bestbuy.com/",
           title="Best Buy", folder="Shopping/Electronics"),
        ev("bookmark", "b-203", "2026-11-13T08:05:00", "https://www.ebay.com/",
           title="eBay", folder="Shopping"),
        ev("bookmark", "b-204", "2026-11-13T21:30:00", "https://www.ikea.com/us/en/",
           title="IKEA US", folder="Shopping/Home"),
    ],
)
NORMAL_03_EXPECT = accepted(
    visit=6, download=2, bookmark=4, score=0, decision="clear", matched_rules=[],
)

# Messy but supported: aliases with odd casing and whitespace, unknown fields (dropped
# silently), padded text, one wrong-typed optional field and a "free vpn" article (R-ANON).
NORMAL_04 = artifact(
    profile_label="  Synthetic profile — messy export  ",
    extra={"exported_by": "SyntheticBrowser 0.9 (fictional)", "export_notes": "ignored key"},
    events=[
        ev(" History ", "x-001", "2026-11-16T10:00:00Z",
           "https://www.theguardian.com/technology",
           title="Technology | The Guardian", visit_count=3, transition="typed"),
        ev("visits", "x-002", 1794824400,  # 2026-11-16T10:20:00Z
           "https://www.reuters.com/technology/", title="Technology News | Reuters"),
        ev("PAGE_VISIT", "x-003", "2026-11-16T15:30:00+05:00",
           "https://reviews.example.com/free-vpn-comparison",
           title="Free VPN comparison: what the fine print says"),
        ev("Visit", "x-004", "2026-11-16T11:45:00.000Z", "https://www.wikipedia.org/",
           title="  Wikipedia  "),
        # The single field warning in this fixture: bytes is a string.
        ev("DOWNLOADS", "x-005", "2026-11-16T12:00:00Z",
           "https://www.rfc-editor.org/rfc/rfc9110.txt",
           filename="rfc9110.txt", mime_type="text/plain", bytes="1.2 MB", state="complete"),
        ev(" Downloads", "x-006", "2026-11-16T07:30:00-05:00",
           "https://www.gutenberg.org/cache/epub/84/pg84.txt",
           filename="pg84.txt", mime_type="text/plain", bytes=448821, state="complete",
           danger_type="not_dangerous"),
        ev("download", "x-007", 1794835800,  # 2026-11-16T13:30:00Z
           "https://www.rfc-editor.org/rfc/rfc3986.txt", filename="rfc3986.txt"),
        ev("Favorite", "x-008", "2026-11-16T13:00:00Z", "https://www.theguardian.com/",
           title="The Guardian", folder="Favorites Bar"),
        ev("favourite ", "x-009", "2026-11-16T18:10:00+05:00", "https://www.bbc.com/news",
           title="BBC News", folder="Favorites Bar/News"),
        ev("BOOKMARKS", "x-010", 1794837600,  # 2026-11-16T14:00:00Z
           "https://www.nature.com/", title="Nature", folder="  Other Bookmarks  ",
           guid="00000000-0000-4000-8000-000000000001"),
        ev("bookmark", "x-011", "2026-11-17T09:00:00.5+00:00", "https://www.wikipedia.org/",
           title="Wikipedia (bookmark)"),
        ev("HISTORY", "x-012", "2026-11-17T09:15:00Z",
           "  https://www.nature.com/subjects/computer-science  ",
           title="Computer science | Nature"),
    ],
)
NORMAL_04_EXPECT = accepted(
    visit=5, download=3, bookmark=4, score=2, decision="clear", matched_rules=["R-ANON"],
    warnings={"INVALID_OPTIONAL_FIELD": 1},
)

# ---- adverse ------------------------------------------------------------------------

# R-CRED (mimikatz, lazagne) + R-EXEC (lazagne.exe) = 5 + 3 = 8.
ADVERSE_01_MIMIKATZ_URL = "https://github.com/gentilkiwi/mimikatz"
ADVERSE_01 = artifact(
    profile_label="Synthetic profile — adverse: credential tooling",
    events=[
        ev("visit", "a1-01", "2026-11-18T21:02:00Z",
           "https://www.google.com/search?q=windows+password+recovery+tool",
           title="windows password recovery tool - Google Search"),
        ev("visit", "a1-02", "2026-11-18T21:04:10Z", ADVERSE_01_MIMIKATZ_URL,
           title="GitHub - gentilkiwi/mimikatz: A little tool to play with Windows security"),
        ev("visit", "a1-03", 1795035960,  # 2026-11-18T21:06:00Z
           "https://github.com/AlessandroZ/LaZagne",
           title="GitHub - AlessandroZ/LaZagne: Credentials recovery project"),
        ev("download", "a1-04", "2026-11-19T02:08:30+05:00",
           "https://github.com/AlessandroZ/LaZagne/releases/download/v2.4.6/LaZagne.exe",
           filename="lazagne.exe", mime_type="application/x-msdownload", bytes=9311534,
           state="complete"),
        ev("visit", "a1-05", "2026-11-18T21:15:00Z",
           "https://en.wikipedia.org/wiki/Microsoft_Defender_Antivirus",
           title="Microsoft Defender Antivirus - Wikipedia"),
        ev("visit", "a1-06", "2026-11-18T16:20:00-05:00",
           "https://learn.microsoft.com/en-us/windows/security/",
           title="Windows security | Microsoft Learn"),
        ev("download", "a1-07", "2026-11-18T21:30:00Z",
           "https://www.7-zip.org/a/7z2408-linux-x64.tar.xz",
           filename="7z2408-linux-x64.tar.xz", mime_type="application/x-xz", bytes=1564880,
           state="complete"),
        ev("download", "a1-08", 1795038000,  # 2026-11-18T21:40:00Z
           "https://www.rfc-editor.org/rfc/rfc4120.txt",
           filename="rfc4120.txt", mime_type="text/plain", bytes=340014, state="complete"),
        ev("bookmark", "a1-09", "2026-11-18T21:05:00Z", "https://github.com/gentilkiwi",
           title="gentilkiwi · GitHub", folder="Tools"),
        ev("bookmark", "a1-10", "2026-11-18T22:00:00Z", "https://learn.microsoft.com/",
           title="Microsoft Learn", folder="Bookmarks Bar"),
        ev("visit", "a1-11", "2026-11-18T22:10:00Z", "https://www.bbc.co.uk/news",
           title="BBC News"),
        ev("bookmark", "a1-12", 1795040400,  # 2026-11-18T22:20:00Z
           "https://en.wikipedia.org/wiki/Credential", title="Credential - Wikipedia",
           folder="Reading"),
    ],
)
ADVERSE_01_EXPECT = accepted(
    visit=6, download=3, bookmark=3, score=8, decision="flagged",
    matched_rules=["R-CRED", "R-EXEC"],
)

# R-ANTI (bleachbit, clear browser history) + R-EXEC (setup.exe) + R-EXFIL (mega.nz) = 10.
ADVERSE_02 = artifact(
    profile_label="Synthetic profile — adverse: anti-forensics",
    events=[
        ev("visit", "a2-01", "2026-11-20T23:40:00Z",
           "https://www.google.com/search?q=how+to+clear+browser+history+permanently",
           title="how to clear browser history permanently - Google Search"),
        ev("visit", "a2-02", "2026-11-20T23:42:00Z", "https://www.bleachbit.org/",
           title="BleachBit - Clean Your System and Free Disk Space"),
        ev("download", "a2-03", "2026-11-21T04:43:15+05:00",
           "https://download.bleachbit.org/BleachBit-4.6.0-setup.exe",
           filename="BleachBit-4.6.0-setup.exe", mime_type="application/x-msdownload",
           bytes=12688434, state="complete"),
        ev("visit", "a2-04", "2026-11-20T23:55:00Z", "https://mega.nz/filerequest",
           title="Upload files - MEGA"),
        ev("visit", "a2-05", 1795219500,  # 2026-11-21T00:05:00Z
           "https://www.wikipedia.org/", title="Wikipedia"),
        ev("visit", "a2-06", "2026-11-20T18:00:00-05:00", "https://www.reuters.com/",
           title="Reuters"),
        ev("download", "a2-07", "2026-11-20T23:20:00Z",
           "https://www.gutenberg.org/cache/epub/11/pg11.txt",
           filename="pg11.txt", mime_type="text/plain", bytes=174313, state="complete"),
        ev("download", "a2-08", 1795219800,  # 2026-11-21T00:10:00Z
           "https://www.rfc-editor.org/rfc/rfc2616.txt",
           filename="rfc2616.txt", mime_type="text/plain", bytes=422279, state="complete"),
        ev("bookmark", "a2-09", "2026-11-20T23:00:30Z", "https://www.reuters.com/",
           title="Reuters", folder="News"),
        ev("bookmark", "a2-10", "2026-11-20T23:21:00Z", "https://www.gutenberg.org/",
           title="Project Gutenberg", folder="Reading"),
        ev("bookmark", "a2-11", 1795219560,  # 2026-11-21T00:06:00Z
           "https://www.wikipedia.org/", title="Wikipedia", folder="Reading"),
        ev("visit", "a2-12", "2026-11-21T00:20:00Z", "https://www.bbc.co.uk/weather",
           title="BBC Weather"),
    ],
)
ADVERSE_02_EXPECT = accepted(
    visit=6, download=3, bookmark=3, score=10, decision="flagged",
    matched_rules=["R-ANTI", "R-EXEC", "R-EXFIL"],
)

# Matches ONLY in bookmarks: R-ANON (.onion) + R-EXFIL (pastebin.com) + R-EXPL (exploit-db.com).
ADVERSE_03 = artifact(
    profile_label="Synthetic profile — adverse: bookmarks only",
    events=[
        ev("visit", "a3-01", "2026-11-23T19:30:00Z", "https://www.wikipedia.org/",
           title="Wikipedia"),
        ev("visit", "a3-02", "2026-11-24T00:35:00+05:00", "https://www.bbc.co.uk/news",
           title="BBC News"),
        ev("visit", "a3-03", 1795462800,  # 2026-11-23T19:40:00Z
           "https://stackoverflow.com/", title="Stack Overflow"),
        ev("visit", "a3-04", "2026-11-23T14:45:00-05:00", "https://www.reuters.com/",
           title="Reuters"),
        ev("download", "a3-05", "2026-11-23T19:50:00Z",
           "https://www.rfc-editor.org/rfc/rfc7230.txt",
           filename="rfc7230.txt", mime_type="text/plain", bytes=235053, state="complete"),
        ev("download", "a3-06", "2026-11-23T19:55:00.75Z",
           "https://www.gutenberg.org/cache/epub/98/pg98.txt",
           filename="pg98.txt", mime_type="text/plain", bytes=807231, state="complete"),
        ev("bookmark", "a3-07", "2026-11-23T20:00:00Z",
           "http://fictionalmarket7xq2kd3vb.onion/",
           title="Market (fictional)", folder="Bookmarks Bar/Private"),
        ev("bookmark", "a3-08", "2026-11-23T20:05:00+00:00",
           "https://pastebin.com/u/fictional_user",
           title="Pastes by fictional_user", folder="Bookmarks Bar/Private"),
        ev("bookmark", "a3-09", 1795464600,  # 2026-11-23T20:10:00Z
           "https://www.exploit-db.com/", title="Exploit Database",
           folder="Bookmarks Bar/Private"),
        ev("bookmark", "a3-10", "2026-11-23T20:15:00Z", "https://www.wikipedia.org/",
           title="Wikipedia", folder="Bookmarks Bar"),
        ev("bookmark", "a3-11", "2026-11-23T20:20:00Z", "https://stackoverflow.com/",
           title="Stack Overflow", folder="Bookmarks Bar/Dev"),
        ev("visit", "a3-12", "2026-11-23T20:30:00Z", "https://www.bbc.co.uk/sport",
           title="BBC Sport"),
    ],
)
ADVERSE_03_EXPECT = accepted(
    visit=5, download=2, bookmark=5, score=9, decision="flagged",
    matched_rules=["R-ANON", "R-EXFIL", "R-EXPL"],
)

# Exactly at the default threshold: R-EXFIL (pastebin.com) + R-ANON (free vpn) = 3 + 2 = 5.
ADVERSE_04 = artifact(
    profile_label="Synthetic profile — adverse: threshold boundary",
    events=[
        ev("visit", "a4-01", "2026-11-25T10:00:00Z", "https://pastebin.com/raw/Xy7Qp2Lm",
           title="Pastebin raw paste"),
        ev("visit", "a4-02", "2026-11-25T15:10:00+05:00",
           "https://reviews.example.com/best-free-vpn",
           title="Best free VPN for travellers (fictional review)"),
        ev("visit", "a4-03", 1795602000,  # 2026-11-25T10:20:00Z
           "https://www.wikipedia.org/", title="Wikipedia"),
        ev("visit", "a4-04", "2026-11-25T05:30:00-05:00", "https://www.reuters.com/",
           title="Reuters"),
        ev("visit", "a4-05", "2026-11-25T10:40:00.125Z", "https://www.bbc.co.uk/news",
           title="BBC News"),
        ev("download", "a4-06", "2026-11-25T10:50:00Z",
           "https://www.rfc-editor.org/rfc/rfc5321.txt",
           filename="rfc5321.txt", mime_type="text/plain", bytes=225487, state="complete"),
        ev("download", "a4-07", 1795604400,  # 2026-11-25T11:00:00Z
           "https://www.gutenberg.org/cache/epub/1661/pg1661.txt",
           filename="pg1661.txt", mime_type="text/plain", bytes=607788, state="complete"),
        ev("download", "a4-08", "2026-11-25T16:10:00+05:00",
           "https://www.rfc-editor.org/rfc/rfc6749.txt",
           filename="rfc6749.txt", mime_type="text/plain", bytes=184120, state="complete"),
        ev("bookmark", "a4-09", "2026-11-25T11:20:00Z", "https://www.wikipedia.org/",
           title="Wikipedia", folder="Reading"),
        ev("bookmark", "a4-10", "2026-11-25T11:30:00Z", "https://www.reuters.com/",
           title="Reuters", folder="News"),
        ev("bookmark", "a4-11", 1795606800,  # 2026-11-25T11:40:00Z
           "https://www.bbc.co.uk/news", title="BBC News", folder="News"),
        ev("visit", "a4-12", "2026-11-25T11:50:00Z", "https://stackoverflow.com/",
           title="Stack Overflow"),
    ],
)
ADVERSE_04_EXPECT = accepted(
    visit=6, download=3, bookmark=3, score=5, decision="flagged",
    matched_rules=["R-ANON", "R-EXFIL"],
    alternate_threshold={"threshold": 6, "decision": "clear"},
)

# ---- edge ---------------------------------------------------------------------------

# T1. source_timezone is America/New_York so naive values exercise a DST-aware zone
# (EDT -04:00 in July, EST -05:00 after 2026-11-01). No naive value sits on a DST change.
EDGE_TIMEZONES = artifact(
    profile_label="Synthetic profile — edge: timezones",
    source_timezone="America/New_York",
    events=[
        ev("visit", "tz-01", "2026-11-02T09:15:00Z",
           "https://en.wikipedia.org/wiki/Coordinated_Universal_Time", title="UTC"),
        ev("visit", "tz-02", "2026-11-02T14:15:00+05:00",
           "https://en.wikipedia.org/wiki/Pakistan_Standard_Time", title="PKT"),
        ev("download", "tz-03", "2026-11-01T23:30:00-08:00",
           "https://www.rfc-editor.org/rfc/rfc3339.txt", filename="rfc3339.txt"),
        ev("visit", "tz-04", "2026-11-02T09:15:00.250Z",
           "https://en.wikipedia.org/wiki/ISO_8601", title="ISO 8601"),
        ev("bookmark", "tz-05", "2026-11-02T10:00:00.123456+05:30",
           "https://en.wikipedia.org/wiki/Indian_Standard_Time", title="IST", folder="Time"),
        ev("visit", "tz-06", 1793610900,
           "https://en.wikipedia.org/wiki/Unix_time", title="Unix time"),
        ev("download", "tz-07", 1793622600,
           "https://www.rfc-editor.org/rfc/rfc5545.txt", filename="rfc5545.txt"),
        ev("visit", "tz-08", "2026-07-15T12:00:00",
           "https://en.wikipedia.org/wiki/Eastern_Time_Zone", title="Eastern Time Zone"),
        ev("bookmark", "tz-09", "2026-11-20T12:00:00",
           "https://www.timeanddate.com/", title="timeanddate.com", folder="Time"),
        ev("visit", "tz-10", "2026-11-03T18:45:00z",
           "https://en.wikipedia.org/wiki/Military_time_zone", title="Military time zone"),
        ev("download", "tz-11", "2026-11-04T00:00:00+00:00",
           "https://www.rfc-editor.org/rfc/rfc2822.txt", filename="rfc2822.txt"),
        ev("visit", "tz-12", "2026-11-05T03:00:00+05:00",
           "https://en.wikipedia.org/wiki/Time_zone", title="Time zone"),
        ev("bookmark", "tz-13", "2026-11-06T08:00:00.750",
           "https://en.wikipedia.org/wiki/Daylight_saving_time", title="DST", folder="Time"),
        ev("visit", "tz-14", "2028-02-29T23:59:59-01:00",
           "https://en.wikipedia.org/wiki/February_29", title="February 29"),
        ev("download", "tz-15", "2026-12-31T22:00:00-05:00",
           "https://www.gutenberg.org/cache/epub/1342/pg1342.txt", filename="pg1342.txt"),
        ev("bookmark", "tz-16", 1793872800,
           "https://www.iana.org/time-zones", title="IANA time zones", folder="Time"),
        # Valid but outside 2000-01-01T00:00:00Z .. 2100-01-01T00:00:00Z.
        ev("visit", "tz-17", "1999-12-31T23:59:59Z",
           "https://en.wikipedia.org/wiki/Year_2000_problem", title="Year 2000 problem"),
        ev("download", "tz-18", 4102444801,  # 2100-01-01T00:00:01Z
           "https://www.rfc-editor.org/rfc/rfc1305.txt", filename="rfc1305.txt"),
    ],
)
EDGE_TIMEZONES_EXPECT = accepted(
    visit=8, download=4, bookmark=4, score=0, decision="clear", matched_rules=[],
    quarantined={"TIMESTAMP_OUT_OF_RANGE": 2},
    quarantined_records=[[16, "TIMESTAMP_OUT_OF_RANGE"], [17, "TIMESTAMP_OUT_OF_RANGE"]],
    # Converted by hand. Format is core.time.to_utc_iso (microseconds, trailing Z).
    utc_by_record_id={
        "tz-01": "2026-11-02T09:15:00.000000Z",  # Z
        "tz-02": "2026-11-02T09:15:00.000000Z",  # +05:00
        "tz-03": "2026-11-02T07:30:00.000000Z",  # -08:00, crosses midnight forwards
        "tz-04": "2026-11-02T09:15:00.250000Z",  # fractional, Z
        "tz-05": "2026-11-02T04:30:00.123456Z",  # fractional, +05:30
        "tz-06": "2026-11-02T09:15:00.000000Z",  # epoch 1793610900
        "tz-07": "2026-11-02T12:30:00.000000Z",  # epoch 1793622600
        "tz-08": "2026-07-15T16:00:00.000000Z",  # naive, New York EDT (-04:00)
        "tz-09": "2026-11-20T17:00:00.000000Z",  # naive, New York EST (-05:00)
        "tz-10": "2026-11-03T18:45:00.000000Z",  # lowercase z
        "tz-11": "2026-11-04T00:00:00.000000Z",  # +00:00
        "tz-12": "2026-11-04T22:00:00.000000Z",  # +05:00, crosses midnight backwards
        "tz-13": "2026-11-06T13:00:00.750000Z",  # naive fractional, EST
        "tz-14": "2028-03-01T00:59:59.000000Z",  # leap day, -01:00
        "tz-15": "2027-01-01T03:00:00.000000Z",  # -05:00, crosses the year end
        "tz-16": "2026-11-05T10:00:00.000000Z",  # epoch 1793872800
    },
)

# T2. One problem per record, so each quarantine code is unambiguous.
_LONG_MIME = "application/" + "x" * 89  # 101 characters: one over the limit of 100
_LONG_URL_PREFIX = "https://www.wikipedia.org/?q="
_LONG_URL = _LONG_URL_PREFIX + "a" * (2049 - len(_LONG_URL_PREFIX))  # 2,049 > 2,048
_RFC = "https://www.rfc-editor.org/rfc/"
EDGE_MISSING_FIELDS = artifact(
    profile_label="Synthetic profile — edge: missing and wrong-typed fields",
    events=[
        # 0-6 visits
        {"record_id": "m-v1", "type": "visit", "timestamp": "2026-11-26T09:00:00Z",
         "title": "Visit with no URL"},
        {"record_id": "m-v2", "type": "visit", "url": "https://www.wikipedia.org/",
         "title": "Visit with no timestamp"},
        # Ratified in artifact-and-manifest.md §5.
        # §1.2 gives no code for a wrong-typed URL; INVALID_URL is assumed
        # (MISSING_URL is kept for an absent key). Null and blank URLs are avoided here.
        ev("visit", "m-v3", "2026-11-26T09:02:00Z", 12345),
        ev("visit", "m-v4", "2026-11-26T09:03:00Z", "https://www.wikipedia.org/wiki/Main_Page"),
        ev("visit", "m-v5", "2026-11-26T09:04:00Z", "https://www.bbc.co.uk/news",
           title=["BBC", "News"]),
        ev("visit", "m-v6", None, "https://www.reuters.com/"),
        ev("visit", "m-v7", "yesterday", "https://stackoverflow.com/questions"),
        # 7-14 downloads
        {"record_id": "m-d1", "type": "download", "timestamp": "2026-11-26T10:00:00Z",
         "filename": "orphan.pdf"},
        {"record_id": "m-d2", "type": "download", "url": _RFC + "rfc768.txt",
         "filename": "rfc768.txt"},
        ev("download", "m-d3", "2026-11-26T10:02:00Z", {"href": _RFC + "rfc791.txt"}),
        ev("download", "m-d4", "2026-11-26T10:03:00Z", _RFC + "rfc793.txt"),
        ev("download", "m-d5", "2026-11-26T10:04:00Z", _RFC + "rfc826.txt",
           filename="rfc826.txt", bytes="1024"),
        ev("download", "m-d6", "2026-11-26T10:05:00Z", _RFC + "rfc854.txt",
           filename="rfc854.txt", bytes=-1),
        ev("download", "m-d7", 1795689000.5, _RFC + "rfc959.txt", filename="rfc959.txt"),
        ev("download", "m-d8", "2026-11-26T10:07:00Z", _RFC + "rfc1034.txt",
           filename="rfc1034.txt", mime_type=_LONG_MIME),
        # 15-21 bookmarks
        {"record_id": "m-b1", "type": "bookmark", "timestamp": "2026-11-26T11:00:00Z",
         "title": "Bookmark with no URL", "folder": "Broken"},
        {"record_id": "m-b2", "type": "bookmark", "url": "https://www.nature.com/",
         "title": "Bookmark with no timestamp", "folder": "Broken"},
        ev("bookmark", "m-b3", "2026-11-26T11:02:00Z", True, folder="Broken"),
        ev("bookmark", "m-b4", "2026-11-26T11:03:00Z", "https://www.gutenberg.org/"),
        ev("bookmark", "m-b5", "2026-11-26T11:04:00Z", "https://www.iana.org/",
           title="IANA", folder=42),
        ev("bookmark", "m-b6", True, "https://www.nist.gov/", title="NIST"),
        ev("bookmark", "m-b7", "2026-11-26T11:06:00Z", _LONG_URL, title="Overlong URL"),
        # 22-25 records that are not objects
        "not an object",
        None,
        [1, 2, 3],
        42,
        # 26-27 type problems
        {"record_id": "m-x1", "timestamp": "2026-11-26T12:00:00Z",
         "url": "https://www.wikipedia.org/", "title": "No type"},
        ev("cookie", "m-x2", "2026-11-26T12:01:00Z", "https://www.wikipedia.org/"),
        # 28 record_id of the wrong type: the event is kept, with a field warning.
        # Ratified in artifact-and-manifest.md §5.
        # record_id is listed as optional in §1.2, so the optional-field
        # rule (null + INVALID_OPTIONAL_FIELD) is assumed to apply to it as well.
        {"record_id": 9001, "type": "visit", "timestamp": "2026-11-26T12:02:00Z",
         "url": "https://stackoverflow.com/", "title": "Stack Overflow"},
        # 29-31 complete, valid records
        ev("visit", "m-f1", "2026-11-26T12:03:00+01:00", "https://www.theguardian.com/",
           title="The Guardian"),
        ev("download", "m-f2", 1795867200,  # 2026-11-28T12:00:00Z
           _RFC + "rfc1035.txt", filename="rfc1035.txt", mime_type="text/plain",
           bytes=125626, state="complete"),
        ev("bookmark", "m-f3", "2026-11-26T12:05:00Z", "https://www.rfc-editor.org/",
           title="RFC Editor", folder="Reference"),
    ],
)
EDGE_MISSING_FIELDS_EXPECT = accepted(
    visit=4, download=5, bookmark=3, score=0, decision="clear", matched_rules=[],
    quarantined={
        "INVALID_RECORD": 4,
        "INVALID_TIMESTAMP": 3,
        "INVALID_URL": 4,
        "MISSING_TIMESTAMP": 4,
        "MISSING_TYPE": 1,
        "MISSING_URL": 3,
        "UNKNOWN_EVENT_TYPE": 1,
    },
    warnings={"INVALID_OPTIONAL_FIELD": 6},
    # [record_index, reason_code] for every quarantined record.
    quarantined_records=[
        [0, "MISSING_URL"], [1, "MISSING_TIMESTAMP"], [2, "INVALID_URL"],
        [5, "MISSING_TIMESTAMP"], [6, "INVALID_TIMESTAMP"],
        [7, "MISSING_URL"], [8, "MISSING_TIMESTAMP"], [9, "INVALID_URL"],
        [13, "INVALID_TIMESTAMP"],
        [15, "MISSING_URL"], [16, "MISSING_TIMESTAMP"], [17, "INVALID_URL"],
        [20, "INVALID_TIMESTAMP"], [21, "INVALID_URL"],
        [22, "INVALID_RECORD"], [23, "INVALID_RECORD"], [24, "INVALID_RECORD"],
        [25, "INVALID_RECORD"],
        [26, "MISSING_TYPE"], [27, "UNKNOWN_EVENT_TYPE"],
    ],
    # [record_index, field] for every INVALID_OPTIONAL_FIELD warning.
    warning_fields=[
        [4, "title"], [11, "bytes"], [12, "bytes"], [14, "mime_type"], [19, "folder"],
        [28, "record_id"],
    ],
)

# T3. source_timezone lets a naive value join the "same instant, other format" set.
_DUP_A = "https://en.wikipedia.org/wiki/Timeline"
_DUP_B = "https://www.gutenberg.org/cache/epub/1342/pg1342.txt"
_DUP_C = "https://www.nature.com/"
_DUP_V0 = ev("visit", "dv-01", "2026-11-02T09:15:00Z", _DUP_A, title="Timeline - Wikipedia")
_DUP_D9 = ev("download", "dd-01", "2026-11-02T11:00:00Z", _DUP_B, filename="pg1342.txt",
             mime_type="text/plain", bytes=772419, state="complete")
_DUP_B15 = ev("bookmark", "db-01", "2026-11-02T12:30:00Z", _DUP_C, title="Nature",
              folder="Bookmarks Bar/Reading")
EDGE_DUPLICATES = artifact(
    profile_label="Synthetic profile — edge: duplicates",
    source_timezone="Asia/Karachi",
    events=[
        # 0-8 visits on URL A
        _DUP_V0,                                                             # 0  kept
        dict(_DUP_V0),                                                       # 1  exact copy
        ev("visit", "dv-03", "2026-11-02T14:15:00+05:00", _DUP_A),           # 2  offset
        ev("visit", "dv-04", 1793610900, _DUP_A),                            # 3  epoch
        ev("visit", "dv-05", "2026-11-02T14:15:00", _DUP_A),                 # 4  naive + tz
        ev("visit", "dv-06", "2026-11-02T09:15:00.000Z", _DUP_A),            # 5  .000Z
        ev("visit", "dv-07", "2026-11-02T10:15:00Z", _DUP_A),                # 6  kept: time
        ev("visit", "dv-08", "2026-11-02T10:15:00Z", f"  {_DUP_A} ",         # 7  padded URL
           title="Timeline (reopened)"),
        ev(" VISITS ", "dv-09", "2026-11-02T10:15:00+00:00", _DUP_A),        # 8  alias
        # 9-14 downloads on URL B
        _DUP_D9,                                                             # 9  kept
        dict(_DUP_D9),                                                       # 10 exact copy
        ev("download", "dd-03", "2026-11-02T03:00:00-08:00", _DUP_B,         # 11 offset
           filename="pg1342.txt"),
        ev("DOWNLOADS", "dd-04", 1793617200, _DUP_B, filename="pg1342.txt"),  # 12 epoch
        ev("download", "dd-05", "2026-11-02T11:00:00Z", _DUP_B,              # 13 kept: name
           filename="pg1342 (1).txt"),
        ev("download", "dd-06", "2026-11-02T12:00:00Z", _DUP_B,              # 14 kept: time
           filename="pg1342.txt"),
        # 15-20 bookmarks on URL C
        _DUP_B15,                                                            # 15 kept
        dict(_DUP_B15),                                                      # 16 exact copy
        ev("favourite", "db-03", "2026-11-02T18:00:00+05:30", _DUP_C,        # 17 +05:30
           folder="Bookmarks Bar/Reading"),
        ev("bookmark", "db-04", "2026-11-02T12:30:00Z", _DUP_C,              # 18 kept: folder
           folder="Other Bookmarks"),
        ev("bookmark", "db-05", 1793622600, _DUP_C,                          # 19 epoch
           folder="Bookmarks Bar/Reading"),
        ev("bookmark", "db-06", "2026-11-02T13:30:00Z", _DUP_C,              # 20 kept: time
           folder="Bookmarks Bar/Reading"),
        # 21-23 same URL and instant as another type: never a duplicate
        ev("visit", "dx-01", "2026-11-02T12:30:00Z", _DUP_C, title="Nature"),  # 21 kept
        ev("download", "dx-02", "2026-11-02T12:30:00Z", _DUP_C),               # 22 kept
        ev("bookmark", "dx-03", "2026-11-02T09:15:00Z", _DUP_A),               # 23 kept
        # 24 padded folder at +05:00, same instant as 15
        ev("bookmark", "db-07", "2026-11-02T17:30:00+05:00", _DUP_C,
           folder="  Bookmarks Bar/Reading  "),
    ],
)
EDGE_DUPLICATES_EXPECT = accepted(
    visit=3, download=4, bookmark=4, score=0, decision="clear", matched_rules=[],
    duplicates=14,
    # [duplicate_index, kept_index]
    duplicate_pairs=[
        [1, 0], [2, 0], [3, 0], [4, 0], [5, 0],
        [7, 6], [8, 6],
        [10, 9], [11, 9], [12, 9],
        [16, 15], [17, 15], [19, 15], [24, 15],
    ],
)

# Naive timestamps with no source_timezone: never guessed, always NAIVE_TIMESTAMP.
EDGE_NAIVE_NO_TZ = artifact(
    profile_label="Synthetic profile — edge: naive timestamps without a source timezone",
    events=[
        ev("visit", "n-01", "2026-11-27T09:00:00", "https://www.wikipedia.org/",
           title="Wikipedia"),
        ev("visit", "n-02", "2026-11-27T09:05:00Z", "https://www.bbc.co.uk/news",
           title="BBC News"),
        ev("download", "n-03", "2026-11-27T09:10:00.500", _RFC + "rfc5280.txt",
           filename="rfc5280.txt"),
        ev("download", "n-04", "2026-11-27T09:15:00+01:00", _RFC + "rfc6125.txt",
           filename="rfc6125.txt"),
        ev("bookmark", "n-05", "2026-11-27T09:20:00", "https://www.nature.com/",
           title="Nature", folder="Reading"),
        ev("bookmark", "n-06", 1795771500,  # 2026-11-27T09:25:00Z
           "https://www.gutenberg.org/", title="Project Gutenberg", folder="Reading"),
        ev(" History ", "n-07", "2026-11-27T21:30:00", "https://www.reuters.com/",
           title="Reuters"),
        ev("visit", "n-08", "2026-11-27T09:35:00-03:00", "https://stackoverflow.com/",
           title="Stack Overflow"),
        ev("Downloads", "n-09", "2026-11-27T09:40:00", _RFC + "rfc5246.txt",
           filename="rfc5246.txt"),
        ev("download", "n-10", 1795772700,  # 2026-11-27T09:45:00Z
           _RFC + "rfc6066.txt", filename="rfc6066.txt"),
        ev("Favourite", "n-11", "2026-11-27T09:50:00.000001", "https://www.iana.org/",
           title="IANA", folder="Reference"),
        ev("bookmark", "n-12", "2026-11-27T09:55:00z", "https://www.rfc-editor.org/",
           title="RFC Editor", folder="Reference"),
    ],
)
EDGE_NAIVE_NO_TZ_EXPECT = accepted(
    visit=2, download=2, bookmark=2, score=0, decision="clear", matched_rules=[],
    quarantined={"NAIVE_TIMESTAMP": 6},
    quarantined_records=[
        [0, "NAIVE_TIMESTAMP"], [2, "NAIVE_TIMESTAMP"], [4, "NAIVE_TIMESTAMP"],
        [6, "NAIVE_TIMESTAMP"], [8, "NAIVE_TIMESTAMP"], [10, "NAIVE_TIMESTAMP"],
    ],
)

# ---- security -----------------------------------------------------------------------

# Valid JSON in every other respect; only the schema version is unsupported.
SECURITY_WRONG_SCHEMA = artifact(
    profile_label="Synthetic profile — security: future schema",
    schema_version="2",
    extra={"schema_note": "fields of a hypothetical v2 format"},
    events=[
        ev("visit", f"ws-{i:02d}", f"2026-11-28T10:{i:02d}:00Z", "https://www.wikipedia.org/",
           title="Wikipedia", v2_engagement_ms=1000 * i)
        for i in range(1, 11)
    ],
)

# A JSON document cut off in the middle of a string. Fixed bytes, valid UTF-8.
SECURITY_MALFORMED = (
    b'{\n  "events": [\n    {\n      "record_id": "h-001",\n'
    b'      "timestamp": "2026-11-02T09:15:00Z",\n      "type": "visit",\n'
    b'      "url": "https://en.wikip'
)

# Binary bytes (a tiny PNG) in a .json file. The first byte, 0x89, can never start a UTF-8
# sequence, so the encoding check fails before any JSON parsing: NOT_UTF8.
SECURITY_NOT_JSON = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06"
    b"\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe"
    b"\x02\xfe\xa7\x35\x81\x84\x00\x00\x00\x00IEND\xaeB`\x82"
)

# fmt: on


def tamper(original: bytes) -> bytes:
    """Change exactly one byte inside adverse-01's mimikatz URL (final 'z' -> 'Z')."""
    needle = f'"url": "{ADVERSE_01_MIMIKATZ_URL}"'.encode()
    if original.count(needle) != 1:
        raise RuntimeError("tamper target must occur exactly once in adverse-01")
    offset = original.index(needle) + len(needle) - 2  # the 'z' before the closing quote
    if original[offset : offset + 1] != b"z":
        raise RuntimeError("unexpected tamper target byte")
    return original[:offset] + b"Z" + original[offset + 1 :]


# --------------------------------------------------------------------------------------
# Corpus assembly and output
# --------------------------------------------------------------------------------------


def build_corpus() -> list[Fixture]:
    adverse_01 = dump_json(ADVERSE_01)
    return [
        Fixture("normal-01-student", "normal", dump_json(NORMAL_01), NORMAL_01_EXPECT),
        Fixture("normal-02-developer", "normal", dump_json(NORMAL_02), NORMAL_02_EXPECT),
        Fixture("normal-03-shopper", "normal", dump_json(NORMAL_03), NORMAL_03_EXPECT),
        Fixture("normal-04-messy-types", "normal", dump_json(NORMAL_04), NORMAL_04_EXPECT),
        Fixture("adverse-01-credential-tools", "adverse", adverse_01, ADVERSE_01_EXPECT),
        Fixture("adverse-02-anti-forensics", "adverse", dump_json(ADVERSE_02), ADVERSE_02_EXPECT),
        Fixture("adverse-03-bookmarks", "adverse", dump_json(ADVERSE_03), ADVERSE_03_EXPECT),
        Fixture(
            "adverse-04-threshold-boundary", "adverse", dump_json(ADVERSE_04), ADVERSE_04_EXPECT
        ),
        Fixture("edge-timezones", "edge", dump_json(EDGE_TIMEZONES), EDGE_TIMEZONES_EXPECT),
        Fixture(
            "edge-missing-fields",
            "edge",
            dump_json(EDGE_MISSING_FIELDS),
            EDGE_MISSING_FIELDS_EXPECT,
        ),
        Fixture("edge-duplicates", "edge", dump_json(EDGE_DUPLICATES), EDGE_DUPLICATES_EXPECT),
        Fixture("edge-naive-no-tz", "edge", dump_json(EDGE_NAIVE_NO_TZ), EDGE_NAIVE_NO_TZ_EXPECT),
        Fixture(
            "security-tampered",
            "security",
            tamper(adverse_01),
            rejected("HASH_MISMATCH"),
            manifest_of="adverse-01-credential-tools",
        ),
        Fixture("security-malformed", "security", SECURITY_MALFORMED, rejected("INVALID_JSON")),
        Fixture(
            "security-wrong-schema",
            "security",
            dump_json(SECURITY_WRONG_SCHEMA),
            rejected("UNSUPPORTED_SCHEMA"),
        ),
        Fixture("security-not-json", "security", SECURITY_NOT_JSON, rejected("NOT_UTF8")),
        Fixture("security-empty", "security", b"", rejected("EMPTY_FILE")),
    ]


def manifest_for(fixture: Fixture) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "artifact_filename": f"{fixture.fixture_id}.json",
        "expected_sha256": hashlib.sha256(fixture.payload).hexdigest(),
        # Ratified in artifact-and-manifest.md §5.
        # the §2 example shows fixture_id "adverse-01"; the full §4 ID is used
        # so that every fixture_id is unique and matches its file name.
        "metadata": {"prepared_by": "fixture-generator", "fixture_id": fixture.fixture_id},
    }


def outcomes_for(corpus: list[Fixture]) -> dict[str, Any]:
    # Ratified in artifact-and-manifest.md §5.
    # no contract fixes the outcomes.json shape. Beyond the fields the S03
    # prompt requires, it adds quarantined_records, warning_fields and
    # alternate_threshold (adverse-04 at threshold 6), described under "assumptions".
    return {
        "outcomes_version": "1",
        "assumptions": {
            "threshold": DEFAULT_THRESHOLD,
            "rule_catalogue_version": CATALOGUE_VERSION,
            "paths": "relative to the fixtures root (tests/fixtures)",
            "event_counts": "kept timeline events per canonical type, after quarantine "
            "and duplicate removal",
            "duplicates": "skipped records with reason_code DUPLICATE",
            "duplicate_pairs": "[duplicate record_index, kept record_index]",
            "quarantined": "skipped records by reason_code, excluding DUPLICATE",
            "quarantined_records": "[record_index, reason_code]",
            "warnings": "field warnings by code",
            "warning_fields": "[record_index, field]",
            "utc_by_record_id": "event_time_utc as produced by core.time.to_utc_iso",
        },
        "fixtures": [
            {
                "fixture_id": fx.fixture_id,
                "label": fx.label,
                "path": fx.path,
                "manifest": fx.manifest_path,
                "expect": fx.expect,
            }
            for fx in corpus
        ],
    }


def write_corpus(out: Path) -> list[Path]:
    """Write every fixture, manifest and the outcomes file under ``out``."""
    corpus = build_corpus()
    written: list[Path] = []

    def put(rel: str, payload: bytes) -> None:
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        written.append(target)

    for fx in corpus:
        if fx.label not in LABELS:
            raise RuntimeError(f"unknown label {fx.label!r}")
        put(fx.path, fx.payload)
        if fx.has_own_manifest:
            put(fx.manifest_path, dump_json(manifest_for(fx)))
    put("expected/outcomes.json", dump_json(outcomes_for(corpus)))
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate the EvidenceDesk fixture corpus deterministically."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help="output directory (default: tests/fixtures)",
    )
    args = parser.parse_args(argv)
    written = write_corpus(args.out)
    print(f"wrote {len(written)} files under {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
