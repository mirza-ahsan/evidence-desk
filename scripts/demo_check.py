"""Automated end-to-end check of the six EvidenceDesk demo steps (S14a, docs/PLAN.md §5).

Runs against a live local EvidenceDesk instance over HTTP using ``httpx2`` (or
in-process via Starlette ``TestClient`` in ``tests/test_demo_check.py``).
Credentials are read strictly from environment variables and never hard-coded
or printed.

Usage::

    DEMO_ADMIN_PASSWORD=... DEMO_ANALYST_PASSWORD=... \\
        uv run python scripts/demo_check.py --base-url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Protocol

import httpx2

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
SEEDED_ADVERSE_04_TITLE = "Adverse profile \u2014 threshold boundary"
ADMIN_USERNAME = "admin"
ANALYST_USERNAME = "analyst"
CSRF_COOKIE = "ed_csrf"
SESSION_COOKIE = "ed_session"


class HttpClient(Protocol):
    """Subset of ``httpx2.Client`` shared with Starlette's ``TestClient``."""

    @property
    def cookies(self) -> Any: ...

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> httpx2.Response: ...

    def post(
        self,
        url: str,
        *,
        data: Mapping[str, str] | None = None,
        files: Mapping[str, tuple[str, bytes, str]] | None = None,
        follow_redirects: bool = False,
    ) -> httpx2.Response: ...


@dataclass(frozen=True, slots=True)
class StepResult:
    """Outcome of a single PLAN §5 demonstration step."""

    number: int
    name: str
    passed: bool
    reason: str


class StepFailure(RuntimeError):
    """Raised when a check inside a demo step fails with a one-line explanation."""


# --- minimal stdlib HTML parsers -------------------------------------------------------


class _CaseLinkParser(HTMLParser):
    """Locate ``<a class="case-link" href="/cases/ED-..." title="...">``."""

    def __init__(self, target_title: str) -> None:
        super().__init__(convert_charrefs=True)
        self._target = target_title
        self.case_number: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.case_number is not None or tag.lower() != "a":
            return
        attr_map = dict(attrs)
        classes = (attr_map.get("class") or "").split()
        href = attr_map.get("href") or ""
        if "case-link" in classes and attr_map.get("title") == self._target and "/cases/" in href:
            self.case_number = href.rsplit("/", 1)[-1]


class _ManifestSelectParser(HTMLParser):
    """Extract ``<option value="...">filename</option>`` from ``select[name=manifest_id]``."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_select = False
        self._current_value: str | None = None
        self._text: list[str] = []
        self.options: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        attr_map = dict(attrs)
        if lowered == "select" and attr_map.get("name") == "manifest_id":
            self._in_select = True
        elif self._in_select and lowered == "option":
            self._current_value = attr_map.get("value")
            self._text = []

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered == "select":
            self._in_select = False
        elif self._in_select and lowered == "option" and self._current_value is not None:
            label = "".join(self._text).strip()
            self.options[label] = self._current_value
            self._current_value = None

    def handle_data(self, data: str) -> None:
        if self._current_value is not None:
            self._text.append(data)


class _HiddenInputParser(HTMLParser):
    """Extract ``value`` from ``<input name="...">``."""

    def __init__(self, field_name: str) -> None:
        super().__init__(convert_charrefs=True)
        self._field_name = field_name
        self.value: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.value is not None or tag.lower() != "input":
            return
        attr_map = dict(attrs)
        if attr_map.get("name") == self._field_name:
            self.value = attr_map.get("value")


class _ElementIdTextParser(HTMLParser):
    """Extract text inside an element matching ``id=...``."""

    def __init__(self, element_id: str) -> None:
        super().__init__(convert_charrefs=True)
        self._element_id = element_id
        self._depth = 0
        self._chunks: list[str] = []

    @property
    def text(self) -> str:
        return "".join(self._chunks).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._depth > 0:
            self._depth += 1
        elif dict(attrs).get("id") == self._element_id:
            self._depth = 1

    def handle_endtag(self, tag: str) -> None:
        if self._depth > 0:
            self._depth -= 1

    def handle_data(self, data: str) -> None:
        if self._depth > 0:
            self._chunks.append(data)


class _TableRowsParser(HTMLParser):
    """Extract ``tbody`` row cell texts from a table matched by class or region aria-label."""

    def __init__(
        self, *, table_class: str | None = None, region_aria_label: str | None = None
    ) -> None:
        super().__init__(convert_charrefs=True)
        self._table_class = table_class
        self._region_aria_label = region_aria_label
        self._region_depth = 0
        self._table_depth = 0
        self._in_tbody = False
        self._in_td = False
        self._row: list[str] = []
        self._cell: list[str] = []
        self.rows: list[list[str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        attr_map = dict(attrs)
        if self._region_aria_label is not None:
            if self._region_depth > 0:
                self._region_depth += 1
            elif attr_map.get("aria-label") == self._region_aria_label:
                self._region_depth = 1

        if self._table_depth > 0:
            self._table_depth += 1
        elif lowered == "table":
            class_match = self._table_class is None or self._table_class in (
                (attr_map.get("class") or "").split()
            )
            region_match = self._region_aria_label is None or self._region_depth > 0
            if class_match and region_match:
                self._table_depth = 1
                return

        if self._table_depth > 0:
            if lowered == "tbody":
                self._in_tbody = True
            elif self._in_tbody and lowered == "tr":
                self._row = []
            elif self._in_tbody and lowered == "td":
                self._in_td = True
                self._cell = []

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if self._table_depth > 0:
            if self._in_tbody and lowered == "td" and self._in_td:
                self._row.append(" ".join("".join(self._cell).split()))
                self._in_td = False
            elif self._in_tbody and lowered == "tr":
                if self._row:
                    self.rows.append(self._row)
            elif lowered == "tbody":
                self._in_tbody = False
            self._table_depth -= 1

        if self._region_depth > 0:
            self._region_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_td:
            self._cell.append(data)


class _AuditTemplateParser(HTMLParser):
    """Parse ``<template>`` detail blocks from ``/admin/audit`` rows."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_template = False
        self._current_tag: str | None = None
        self._label: list[str] = []
        self._value: list[str] = []
        self._current_key: str | None = None
        self._entry: dict[str, str] = {}
        self.entries: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered == "template":
            self._in_template = True
            self._entry = {}
            self._current_key = None
        elif self._in_template and lowered in {"dt", "dd"}:
            self._current_tag = lowered
            if lowered == "dt":
                self._label = []
            else:
                self._value = []

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered == "template" and self._in_template:
            if self._entry:
                self.entries.append(self._entry)
            self._in_template = False
            self._current_tag = None
        elif self._in_template and lowered == "dt" and self._current_tag == "dt":
            self._current_key = "".join(self._label).strip()
            self._current_tag = None
        elif self._in_template and lowered == "dd" and self._current_tag == "dd":
            if self._current_key is not None:
                self._entry[self._current_key] = "".join(self._value).strip()
            self._current_tag = None

    def handle_data(self, data: str) -> None:
        if self._current_tag == "dt":
            self._label.append(data)
        elif self._current_tag == "dd":
            self._value.append(data)


def _find_case_number_by_title(html: str, title: str) -> str | None:
    parser = _CaseLinkParser(title)
    parser.feed(html)
    return parser.case_number


def _find_manifest_id(html: str, artifact_filename: str) -> str | None:
    parser = _ManifestSelectParser()
    parser.feed(html)
    return parser.options.get(artifact_filename)


def _find_hidden_input(html: str, field_name: str) -> str | None:
    parser = _HiddenInputParser(field_name)
    parser.feed(html)
    return parser.value


def _element_text(html: str, element_id: str) -> str:
    parser = _ElementIdTextParser(element_id)
    parser.feed(html)
    return parser.text


def _parse_audit_entries(html: str) -> list[dict[str, str]]:
    parser = _AuditTemplateParser()
    parser.feed(html)
    return parser.entries


def _parse_timeline_types(html: str) -> set[str]:
    parser = _TableRowsParser(table_class="timeline-table")
    parser.feed(html)
    return {row[2] for row in parser.rows if len(row) >= 3}


def _parse_history_rows(html: str) -> list[tuple[str, str, str]]:
    parser = _TableRowsParser(region_aria_label="Analysis results history")
    parser.feed(html)
    return [(row[2], row[3], row[4]) for row in parser.rows if len(row) >= 5]


# --- HTTP / session helpers ------------------------------------------------------------


def _csrf_token(client: HttpClient) -> str:
    token = client.cookies.get(CSRF_COOKIE)
    if not token:
        client.get("/login", follow_redirects=False)
        token = client.cookies.get(CSRF_COOKIE)
    if not token:
        raise StepFailure(f"Missing {CSRF_COOKIE} cookie from server.")
    return str(token)


def _logout(client: HttpClient) -> None:
    if not client.cookies.get(SESSION_COOKIE):
        return
    token = _csrf_token(client)
    response = client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    if response.status_code != 303:
        raise StepFailure(f"POST /logout returned HTTP {response.status_code} (expected 303).")


def _login(client: HttpClient, username: str, password: str) -> None:
    _logout(client)
    page = client.get("/login", follow_redirects=False)
    if page.status_code == 303:
        _logout(client)
        page = client.get("/login", follow_redirects=False)
    if page.status_code != 200:
        raise StepFailure(f"GET /login returned HTTP {page.status_code} (expected 200).")
    token = _csrf_token(client)
    response = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=False,
    )
    if response.status_code != 303:
        raise StepFailure(
            f"Sign-in as '{username}' failed with HTTP {response.status_code} (check credentials)."
        )


def _create_case(client: HttpClient, title: str) -> str:
    response = client.post(
        "/cases",
        data={"title": title, "csrf_token": _csrf_token(client)},
        follow_redirects=False,
    )
    if response.status_code != 303:
        raise StepFailure(f"POST /cases returned HTTP {response.status_code} (expected 303).")
    location = response.headers.get("location", "")
    if "/cases/" not in location:
        raise StepFailure(f"Unexpected redirect after POST /cases: {location!r}.")
    return location.rsplit("/", 1)[-1]


def _register_manifest(client: HttpClient, case_number: str, manifest_path: Path) -> None:
    payload = manifest_path.read_bytes()
    response = client.post(
        f"/cases/{case_number}/manifests",
        data={"csrf_token": _csrf_token(client)},
        files={"manifest": (manifest_path.name, payload, "application/json")},
        follow_redirects=False,
    )
    if response.status_code != 303:
        raise StepFailure(
            f"Admin manifest upload for {case_number} returned HTTP {response.status_code}."
        )


def _upload_evidence(
    client: HttpClient,
    case_number: str,
    *,
    manifest_artifact_filename: str,
    artifact_path: Path,
) -> httpx2.Response:
    detail = client.get(f"/cases/{case_number}", follow_redirects=False)
    if detail.status_code != 200:
        raise StepFailure(f"GET /cases/{case_number} returned HTTP {detail.status_code}.")
    manifest_id = _find_manifest_id(detail.text, manifest_artifact_filename)
    if manifest_id is None:
        raise StepFailure(
            f"Manifest '{manifest_artifact_filename}' not selectable on case {case_number}."
        )
    return client.post(
        f"/cases/{case_number}/evidence",
        data={"manifest_id": manifest_id, "csrf_token": _csrf_token(client)},
        files={"artifact": (artifact_path.name, artifact_path.read_bytes(), "application/json")},
        follow_redirects=False,
    )


def _change_threshold(client: HttpClient, target_value: int) -> None:
    settings_page = client.get("/admin/settings", follow_redirects=False)
    if settings_page.status_code != 200:
        raise StepFailure(f"GET /admin/settings returned HTTP {settings_page.status_code}.")
    current = _element_text(settings_page.text, "current-threshold")
    if current == str(target_value):
        return
    review = client.post(
        "/admin/settings/threshold/review",
        data={"threshold": str(target_value), "csrf_token": _csrf_token(client)},
        follow_redirects=False,
    )
    if review.status_code != 200:
        raise StepFailure(
            f"POST /admin/settings/threshold/review returned HTTP {review.status_code}."
        )
    confirm_token = _find_hidden_input(review.text, "token")
    if not confirm_token:
        raise StepFailure("Threshold review page did not contain a signed confirmation token.")
    confirm = client.post(
        "/admin/settings/threshold/confirm",
        data={
            "token": confirm_token,
            "decision": "confirm",
            "csrf_token": _csrf_token(client),
        },
        follow_redirects=False,
    )
    if confirm.status_code != 303:
        raise StepFailure(
            f"POST /admin/settings/threshold/confirm returned HTTP {confirm.status_code}."
        )
    verify = client.get("/admin/settings", follow_redirects=False)
    if verify.status_code != 200 or _element_text(verify.text, "current-threshold") != str(
        target_value
    ):
        raise StepFailure(f"Threshold did not update to {target_value} after confirmation.")


def _fetch_audit(
    client: HttpClient, *, action: str, result: str | None = None, actor: str | None = None
) -> list[dict[str, str]]:
    params = {"action": action}
    if result is not None:
        params["result"] = result
    if actor is not None:
        params["actor"] = actor
    response = client.get("/admin/audit", params=params, follow_redirects=False)
    if response.status_code != 200:
        raise StepFailure(f"GET /admin/audit returned HTTP {response.status_code}.")
    return _parse_audit_entries(response.text)


# --- the six PLAN §5 demo steps --------------------------------------------------------


def step_1_normal_case(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
    fixtures_dir: Path,
    run_tag: str,
) -> tuple[StepResult, str | None]:
    """Step 1: upload normal-01 -> verified, all three event types on timeline, clear."""
    try:
        _login(client, ANALYST_USERNAME, analyst_password)
        case_number = _create_case(client, f"Demo S1 normal-01 ({run_tag})")

        _login(client, ADMIN_USERNAME, admin_password)
        _register_manifest(
            client, case_number, fixtures_dir / "manifests" / "normal-01-student.manifest.json"
        )

        _login(client, ANALYST_USERNAME, analyst_password)
        upload = _upload_evidence(
            client,
            case_number,
            manifest_artifact_filename="normal-01-student.json",
            artifact_path=fixtures_dir / "normal" / "normal-01-student.json",
        )
        if upload.status_code != 303:
            raise StepFailure(
                f"normal-01 upload returned HTTP {upload.status_code} (expected 303)."
            )

        detail = client.get(f"/cases/{case_number}", follow_redirects=False)
        if detail.status_code != 200:
            raise StepFailure(f"GET /cases/{case_number} returned HTTP {detail.status_code}.")
        if "Verified against the manifest" not in detail.text:
            raise StepFailure("Case page does not confirm manifest verification.")
        if 'aria-label="Clear"' not in detail.text:
            raise StepFailure("normal-01 analysis decision is not Clear.")

        timeline = client.get(f"/cases/{case_number}/timeline", follow_redirects=False)
        if timeline.status_code != 200:
            raise StepFailure(
                f"GET /cases/{case_number}/timeline returned HTTP {timeline.status_code}."
            )
        event_types = _parse_timeline_types(timeline.text)
        expected_types = {"Visit", "Download", "Bookmark"}
        if not expected_types.issubset(event_types):
            missing = sorted(expected_types - event_types)
            raise StepFailure(f"Timeline missing event type(s): {', '.join(missing)}.")

        return (
            StepResult(
                1,
                "Normal case (normal-01)",
                True,
                f"Case {case_number} verified; timeline has Visit/Download/Bookmark; Clear.",
            ),
            case_number,
        )
    except StepFailure as exc:
        return StepResult(1, "Normal case (normal-01)", False, str(exc)), None


def step_2_adverse_case(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
    fixtures_dir: Path,
    run_tag: str,
) -> tuple[StepResult, str | None]:
    """Step 2: upload adverse-01 -> flagged with R-CRED and R-EXEC named on case page."""
    try:
        _login(client, ANALYST_USERNAME, analyst_password)
        case_number = _create_case(client, f"Demo S2 adverse-01 ({run_tag})")

        _login(client, ADMIN_USERNAME, admin_password)
        _register_manifest(
            client,
            case_number,
            fixtures_dir / "manifests" / "adverse-01-credential-tools.manifest.json",
        )

        _login(client, ANALYST_USERNAME, analyst_password)
        upload = _upload_evidence(
            client,
            case_number,
            manifest_artifact_filename="adverse-01-credential-tools.json",
            artifact_path=fixtures_dir / "adverse" / "adverse-01-credential-tools.json",
        )
        if upload.status_code != 303:
            raise StepFailure(
                f"adverse-01 upload returned HTTP {upload.status_code} (expected 303)."
            )

        detail = client.get(f"/cases/{case_number}", follow_redirects=False)
        if detail.status_code != 200:
            raise StepFailure(f"GET /cases/{case_number} returned HTTP {detail.status_code}.")
        if 'aria-label="Flagged"' not in detail.text:
            raise StepFailure("adverse-01 analysis decision is not Flagged.")
        for rule_code in ("R-CRED", "R-EXEC"):
            if rule_code not in detail.text:
                raise StepFailure(f"Expected matched rule {rule_code} not shown on case page.")

        return (
            StepResult(
                2,
                "Adverse case (adverse-01)",
                True,
                f"Case {case_number} flagged with R-CRED and R-EXEC named on the case page.",
            ),
            case_number,
        )
    except StepFailure as exc:
        return StepResult(2, "Adverse case (adverse-01)", False, str(exc)), None


def step_3_tampered_evidence(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
    fixtures_dir: Path,
    run_tag: str,
) -> StepResult:
    """Step 3: upload security-tampered against adverse-01 manifest -> HASH_MISMATCH + audit."""
    try:
        _login(client, ANALYST_USERNAME, analyst_password)
        case_number = _create_case(client, f"Demo S3 tampered ({run_tag})")

        _login(client, ADMIN_USERNAME, admin_password)
        _register_manifest(
            client,
            case_number,
            fixtures_dir / "manifests" / "adverse-01-credential-tools.manifest.json",
        )

        _login(client, ANALYST_USERNAME, analyst_password)
        tampered_path = fixtures_dir / "security" / "security-tampered.json"
        upload = _upload_evidence(
            client,
            case_number,
            manifest_artifact_filename="adverse-01-credential-tools.json",
            artifact_path=tampered_path,
        )
        if upload.status_code != 422:
            raise StepFailure(f"Tampered upload returned HTTP {upload.status_code} (expected 422).")
        if "HASH_MISMATCH" not in upload.text:
            raise StepFailure("HASH_MISMATCH was not shown after tampered upload.")

        _login(client, ADMIN_USERNAME, admin_password)
        entries = _fetch_audit(client, action="evidence.upload", result="failure")
        matching = [
            entry
            for entry in entries
            if entry.get("Target") == case_number and entry.get("Reason") == "HASH_MISMATCH"
        ]
        if not matching:
            raise StepFailure(
                f"Admin audit log missing evidence.upload HASH_MISMATCH for {case_number}."
            )
        metadata = json.loads(matching[0].get("Metadata", "{}"))
        if not metadata.get("actual_sha256") or not metadata.get("expected_sha256"):
            raise StepFailure("Audit entry for HASH_MISMATCH did not record both SHA-256 digests.")
        if metadata["actual_sha256"] == metadata["expected_sha256"]:
            raise StepFailure("Audit digests for tampered upload unexpectedly matched.")

        return StepResult(
            3,
            "Tampered evidence (security-tampered)",
            True,
            f"Case {case_number} rejected (422 HASH_MISMATCH) and audited with both digests.",
        )
    except StepFailure as exc:
        return StepResult(3, "Tampered evidence (security-tampered)", False, str(exc))


def step_4_analyst_denied_admin_route(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
) -> StepResult:
    """Step 4: Analyst GET /admin/settings -> 403; Admin audit log shows access.denied."""
    try:
        _login(client, ANALYST_USERNAME, analyst_password)
        denied = client.get("/admin/settings", follow_redirects=False)
        if denied.status_code != 403:
            raise StepFailure(
                f"Analyst GET /admin/settings returned HTTP {denied.status_code} (expected 403)."
            )

        _login(client, ADMIN_USERNAME, admin_password)
        entries = _fetch_audit(
            client, action="access.denied", result="denied", actor=ANALYST_USERNAME
        )
        found = False
        for entry in entries:
            if entry.get("Reason") != "FORBIDDEN":
                continue
            metadata_raw = entry.get("Metadata", "{}")
            try:
                metadata = json.loads(metadata_raw)
            except ValueError:
                continue
            if (
                metadata.get("path") == "/admin/settings"
                and metadata.get("required_role") == "admin"
            ):
                found = True
                break
        if not found:
            raise StepFailure(
                "Admin audit log missing access.denied entry for analyst on /admin/settings."
            )

        return StepResult(
            4,
            "RBAC denial (Analyst -> /admin/settings)",
            True,
            "Analyst received 403 and Admin audit log recorded access.denied for /admin/settings.",
        )
    except StepFailure as exc:
        return StepResult(4, "RBAC denial (Analyst -> /admin/settings)", False, str(exc))


def _prepare_adverse_04_case(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
    fixtures_dir: Path,
    run_tag: str,
) -> str:
    """Use seed-demo's adverse-04 case when still unused; otherwise create a fresh one."""
    _login(client, ANALYST_USERNAME, analyst_password)
    cases_page = client.get("/cases", follow_redirects=False)
    if cases_page.status_code != 200:
        raise StepFailure(f"GET /cases returned HTTP {cases_page.status_code}.")

    seeded_number = _find_case_number_by_title(cases_page.text, SEEDED_ADVERSE_04_TITLE)
    if seeded_number is not None:
        detail = client.get(f"/cases/{seeded_number}", follow_redirects=False)
        if (
            detail.status_code == 200
            and _find_manifest_id(detail.text, "adverse-04-threshold-boundary.json") is not None
        ):
            return seeded_number

    case_number = _create_case(client, f"Demo S5 adverse-04 ({run_tag})")
    _login(client, ADMIN_USERNAME, admin_password)
    _register_manifest(
        client,
        case_number,
        fixtures_dir / "manifests" / "adverse-04-threshold-boundary.manifest.json",
    )
    _login(client, ANALYST_USERNAME, analyst_password)
    return case_number


def step_5_threshold_change_and_rerun(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
    fixtures_dir: Path,
    run_tag: str,
) -> StepResult:
    """Step 5: threshold 5 -> 6 with confirm, re-run adverse-04 -> clear, then restore to 5."""
    raised_to_six = False
    try:
        # Ensure we begin at the baseline threshold of 5.
        _login(client, ADMIN_USERNAME, admin_password)
        _change_threshold(client, 5)

        case_number = _prepare_adverse_04_case(
            client,
            admin_password=admin_password,
            analyst_password=analyst_password,
            fixtures_dir=fixtures_dir,
            run_tag=run_tag,
        )

        upload = _upload_evidence(
            client,
            case_number,
            manifest_artifact_filename="adverse-04-threshold-boundary.json",
            artifact_path=fixtures_dir / "adverse" / "adverse-04-threshold-boundary.json",
        )
        if upload.status_code != 303:
            raise StepFailure(
                f"adverse-04 upload returned HTTP {upload.status_code} (expected 303)."
            )

        initial = client.get(f"/cases/{case_number}", follow_redirects=False)
        if initial.status_code != 200 or 'aria-label="Flagged"' not in initial.text:
            raise StepFailure("adverse-04 did not start as Flagged at threshold 5.")

        _login(client, ADMIN_USERNAME, admin_password)
        _change_threshold(client, 6)
        raised_to_six = True

        _login(client, ANALYST_USERNAME, analyst_password)
        rerun = client.post(
            f"/cases/{case_number}/analysis",
            data={"csrf_token": _csrf_token(client)},
            follow_redirects=False,
        )
        if rerun.status_code != 303:
            raise StepFailure(
                f"POST /cases/{case_number}/analysis returned HTTP {rerun.status_code}."
            )

        after = client.get(f"/cases/{case_number}", follow_redirects=False)
        if after.status_code != 200:
            raise StepFailure(f"GET /cases/{case_number} after re-run failed.")
        history = _parse_history_rows(after.text)
        if ("6", "5", "Clear") not in history or ("5", "5", "Flagged") not in history:
            raise StepFailure(
                f"Results history did not show both Flagged (5) and Clear (6): {history}."
            )

        _login(client, ADMIN_USERNAME, admin_password)
        audit_entries = _fetch_audit(client, action="config.threshold.change", result="success")
        change_logged = any(
            json.loads(entry.get("Metadata", "{}")) == {"old_value": 5, "new_value": 6}
            for entry in audit_entries
        )
        if not change_logged:
            raise StepFailure("Audit log missing config.threshold.change (5 -> 6).")

        _change_threshold(client, 5)
        raised_to_six = False

        return StepResult(
            5,
            "Threshold 5 -> 6, re-run adverse-04, restore 5",
            True,
            f"Case {case_number} flipped Flagged -> Clear; both results and audit logged; "
            "threshold restored to 5.",
        )
    except StepFailure as exc:
        return StepResult(5, "Threshold 5 -> 6, re-run adverse-04, restore 5", False, str(exc))
    finally:
        if raised_to_six:
            try:
                _login(client, ADMIN_USERNAME, admin_password)
                _change_threshold(client, 5)
            except StepFailure:
                pass


def step_6_deterministic_report(
    client: HttpClient,
    *,
    analyst_password: str,
    adverse_01_case_number: str | None,
) -> StepResult:
    """Step 6: export the adverse-01 report twice -> identical SHA-256."""
    if not adverse_01_case_number:
        return StepResult(
            6,
            "Deterministic report export (T6)",
            False,
            "Skipped because Step 2 did not produce an adverse-01 case.",
        )
    try:
        _login(client, ANALYST_USERNAME, analyst_password)
        first = client.get(f"/cases/{adverse_01_case_number}/report", follow_redirects=False)
        second = client.get(f"/cases/{adverse_01_case_number}/report", follow_redirects=False)
        for index, response in ((1, first), (2, second)):
            if response.status_code != 200:
                raise StepFailure(
                    f"Report export #{index} returned HTTP {response.status_code} (expected 200)."
                )
            if "text/html" not in response.headers.get("content-type", ""):
                raise StepFailure(f"Report export #{index} did not return text/html.")

        digest_1 = hashlib.sha256(first.content).hexdigest()
        digest_2 = hashlib.sha256(second.content).hexdigest()
        if first.content != second.content or digest_1 != digest_2:
            raise StepFailure(f"Report SHA-256 mismatch between exports: {digest_1} != {digest_2}.")
        if "report-format: 1" not in first.text or "R-CRED" not in first.text:
            raise StepFailure("Exported report is missing expected header or matched rule content.")

        return StepResult(
            6,
            "Deterministic report export (T6)",
            True,
            f"Two exports of {adverse_01_case_number} matched byte-for-byte "
            f"(SHA-256 {digest_1[:16]}...).",
        )
    except StepFailure as exc:
        return StepResult(6, "Deterministic report export (T6)", False, str(exc))


def run_demo_checks(
    client: HttpClient,
    *,
    admin_password: str,
    analyst_password: str,
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR,
    run_tag: str | None = None,
) -> list[StepResult]:
    """Run all six PLAN §5 demo steps using an ``httpx2``-compatible client."""
    tag = run_tag or datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
    results: list[StepResult] = []

    step1, _ = step_1_normal_case(
        client,
        admin_password=admin_password,
        analyst_password=analyst_password,
        fixtures_dir=fixtures_dir,
        run_tag=tag,
    )
    results.append(step1)

    step2, adverse_01_case = step_2_adverse_case(
        client,
        admin_password=admin_password,
        analyst_password=analyst_password,
        fixtures_dir=fixtures_dir,
        run_tag=tag,
    )
    results.append(step2)

    results.append(
        step_3_tampered_evidence(
            client,
            admin_password=admin_password,
            analyst_password=analyst_password,
            fixtures_dir=fixtures_dir,
            run_tag=tag,
        )
    )

    results.append(
        step_4_analyst_denied_admin_route(
            client,
            admin_password=admin_password,
            analyst_password=analyst_password,
        )
    )

    results.append(
        step_5_threshold_change_and_rerun(
            client,
            admin_password=admin_password,
            analyst_password=analyst_password,
            fixtures_dir=fixtures_dir,
            run_tag=tag,
        )
    )

    results.append(
        step_6_deterministic_report(
            client,
            analyst_password=analyst_password,
            adverse_01_case_number=adverse_01_case,
        )
    )
    return results


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the six EvidenceDesk demo checks (docs/PLAN.md §5) over HTTP."
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"Base URL of the running EvidenceDesk server (default: {DEFAULT_BASE_URL}).",
    )
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=DEFAULT_FIXTURES_DIR,
        help="Path to the synthetic fixtures directory (default: tests/fixtures).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    admin_password = os.environ.get("DEMO_ADMIN_PASSWORD", "")
    analyst_password = os.environ.get("DEMO_ANALYST_PASSWORD", "")
    missing = [
        name
        for name, value in (
            ("DEMO_ADMIN_PASSWORD", admin_password),
            ("DEMO_ANALYST_PASSWORD", analyst_password),
        )
        if not value
    ]
    if missing:
        print(
            f"Missing required environment variable(s): {', '.join(missing)}.",
            file=sys.stderr,
        )
        return 2

    base_url = args.base_url.rstrip("/")
    try:
        with httpx2.Client(base_url=base_url, timeout=30.0, follow_redirects=False) as client:
            results = run_demo_checks(
                client,
                admin_password=admin_password,
                analyst_password=analyst_password,
                fixtures_dir=args.fixtures_dir,
            )
    except httpx2.HTTPError as exc:
        print(f"FAIL Connection error talking to {base_url}: {exc}", file=sys.stderr)
        return 1

    for result in results:
        status = "PASS" if result.passed else "FAIL"
        print(f"{status} Step {result.number} ({result.name}): {result.reason}")

    return 0 if all(result.passed for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
