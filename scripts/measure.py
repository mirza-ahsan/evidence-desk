"""Measure EvidenceDesk against its acceptance criteria and write docs/testing/results.md.

Run from the repository root:

    uv run python scripts/measure.py

Steps (session S11b, D-36):

a. run the mandatory cases (tests/mandatory) with MANDATORY_RESULTS_PATH set, so the
   conftest hook records ID, expected result, actual outcome, evidence and pass/fail;
b. run the whole suite with line+branch coverage and read the JUnit and coverage
   reports for the test counts, pass rate and coverage;
c. run the engine pipeline over the S03 corpus with the rules and threshold stored by a
   freshly started app: rule coverage, false positives, false negatives, confusion table;
d. time each fixture: 20 runs of run_pipeline, and 5 full HTTP uploads (one new case each);
e. write docs/testing/results.md.

Everything except the timings and the run metadata (commit, UTC time, platform) is
deterministic. The corpus is small and synthetic, so the detection figures describe
this corpus only and are not a real-world accuracy estimate.
"""

from __future__ import annotations

import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET  # noqa: S405  (parses our own pytest JUnit output)
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402
from pydantic import SecretStr  # noqa: E402
from tests.conftest import TEST_PASSWORD, login  # noqa: E402
from tests.engine.test_fixture_corpus import ENTRIES  # noqa: E402
from tests.mandatory.helpers import fixture_path, register_fixture_manifest  # noqa: E402
from tests.security.helpers import create_case, upload  # noqa: E402

from evidence_desk.core.config import Settings  # noqa: E402
from evidence_desk.engine.artifact import ArtifactRejected  # noqa: E402
from evidence_desk.engine.models import Rule  # noqa: E402
from evidence_desk.engine.pipeline import run_pipeline  # noqa: E402
from evidence_desk.main import create_app  # noqa: E402
from evidence_desk.repositories.rules import list_active_rules  # noqa: E402
from evidence_desk.repositories.settings import get_score_threshold  # noqa: E402
from evidence_desk.services.rules import rule_from_record  # noqa: E402

RESULTS_MD = ROOT / "docs" / "testing" / "results.md"
PIPELINE_RUNS = 20
HTTP_RUNS = 5
HASH_LEVEL_ONLY = {"security-tampered"}  # rejected by intake before the pipeline (D-12)
PASS_RATE_TARGET = 80.0


# --- small pure helpers ------------------------------------------------------------


def percentile(samples: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile: the smallest sample with at least ``pct``% at or below it."""
    ordered = sorted(samples)
    rank = max(1, math.ceil(pct / 100 * len(ordered)))
    return ordered[rank - 1]


def cell(value: object) -> str:
    """Render a value for one Markdown table cell."""
    if isinstance(value, dict):
        text = "; ".join(f"{key}: {cell(item)}" for key, item in value.items())
    elif isinstance(value, list | tuple):
        text = ", ".join(cell(item) for item in value)
    else:
        text = str(value)
    return " ".join(text.split()).replace("|", "\\|")


def table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(cell(value) for value in row) + " |" for row in rows]
    return "\n".join(lines)


def run(command: Sequence[str], env: dict[str, str]) -> int:
    print("$", " ".join(command), flush=True)
    return subprocess.run(command, cwd=ROOT, env=env, check=False).returncode  # noqa: S603


def clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("MANDATORY_RESULTS_PATH", None)
    return env


# --- a. mandatory cases --------------------------------------------------------------


def run_mandatory(workdir: Path) -> tuple[int, list[dict[str, Any]]]:
    results_path = workdir / "mandatory.json"
    env = clean_env() | {"MANDATORY_RESULTS_PATH": str(results_path)}
    code = run(
        [sys.executable, "-m", "pytest", "tests/mandatory", "-q", "-p", "no:cacheprovider"], env
    )
    if not results_path.exists():
        return code, []
    return code, json.loads(results_path.read_text("utf-8"))["results"]


# --- b. whole suite with coverage -------------------------------------------------------


@dataclass
class SuiteSummary:
    exit_code: int
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int
    xfailed: int
    by_area: dict[str, dict[str, int]]
    xfail_reasons: list[str]
    skip_reasons: list[str]
    line_pct: float
    branch_pct: float
    combined_pct: float
    statements: int
    branches: int

    @property
    def executed(self) -> int:
        return self.total - self.skipped

    @property
    def pass_rate(self) -> float:
        return 100 * self.passed / self.executed if self.executed else 0.0


def _area(classname: str) -> str:
    parts = classname.split(".")
    if len(parts) > 2 and parts[1] in {"engine", "security", "mandatory"}:
        return f"tests/{parts[1]}"
    return "tests (top level)"


def run_suite(workdir: Path) -> SuiteSummary:
    junit = workdir / "junit.xml"
    coverage_json = workdir / "coverage.json"
    code = run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--cov",
            f"--cov-report=json:{coverage_json}",
            f"--junitxml={junit}",
        ],
        clean_env(),
    )
    root = ET.parse(junit).getroot()  # noqa: S314  (our own pytest output)
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "xfailed": 0}
    by_area: dict[str, dict[str, int]] = {}
    xfail_reasons: list[str] = []
    skip_reasons: list[str] = []
    for case in root.iter("testcase"):
        area = by_area.setdefault(_area(case.get("classname", "")), dict.fromkeys(counts, 0))
        skipped = case.find("skipped")
        if case.find("failure") is not None:
            kind = "failed"
        elif case.find("error") is not None:
            kind = "errors"
        elif skipped is not None and skipped.get("type") == "pytest.xfail":
            kind = "xfailed"
            xfail_reasons.append(
                f"{case.get('classname')}::{case.get('name')}: {skipped.get('message')}"
            )
        elif skipped is not None:
            kind = "skipped"
            skip_reasons.append(
                f"{case.get('classname')}::{case.get('name')}: {skipped.get('message')}"
            )
        else:
            kind = "passed"
        counts[kind] += 1
        area[kind] += 1

    totals = json.loads(coverage_json.read_text("utf-8"))["totals"]
    return SuiteSummary(
        exit_code=code,
        total=sum(counts.values()),
        passed=counts["passed"],
        failed=counts["failed"],
        errors=counts["errors"],
        skipped=counts["skipped"],
        xfailed=counts["xfailed"],
        by_area=dict(sorted(by_area.items())),
        xfail_reasons=sorted(xfail_reasons),
        skip_reasons=sorted(skip_reasons),
        line_pct=100 * totals["covered_lines"] / totals["num_statements"],
        branch_pct=100 * totals["covered_branches"] / totals["num_branches"],
        combined_pct=totals["percent_covered"],
        statements=totals["num_statements"],
        branches=totals["num_branches"],
    )


# --- c. detection metrics over the S03 corpus ---------------------------------------------


@dataclass
class FixtureOutcome:
    fixture_id: str
    label: str
    expected: str
    actual: str
    score: int | None
    expected_rules: list[str]
    matched_rules: list[str]

    @property
    def as_expected(self) -> bool:
        return self.expected == self.actual and self.expected_rules == self.matched_rules


@dataclass
class Detection:
    threshold: int
    rules: list[Rule]
    outcomes: list[FixtureOutcome] = field(default_factory=list)

    def fired(self, labels: set[str]) -> dict[str, list[str]]:
        """Rule code -> fixtures (with the given labels) where it matched."""
        fired: dict[str, list[str]] = {rule.code: [] for rule in self.rules}
        for outcome in self.outcomes:
            if outcome.label in labels:
                for code in outcome.matched_rules:
                    fired[code].append(outcome.fixture_id)
        return fired

    def labelled(self, label: str) -> list[FixtureOutcome]:
        return [outcome for outcome in self.outcomes if outcome.label == label]


def stored_rules_and_threshold(database: Any) -> tuple[list[Rule], int]:
    with database.connect() as connection:
        rules = [rule_from_record(record) for record in list_active_rules(connection)]
        return rules, get_score_threshold(connection)


def evaluate_corpus(rules: list[Rule], threshold: int) -> Detection:
    detection = Detection(threshold=threshold, rules=rules)
    for entry in ENTRIES:
        expect = entry["expect"]
        if entry["fixture_id"] in HASH_LEVEL_ONLY:
            continue
        try:
            result = run_pipeline(
                fixture_path(entry["fixture_id"]).read_bytes(), rules, threshold=threshold
            )
        except ArtifactRejected as exc:
            actual, score, matched = f"rejected {exc.code}", None, []
        else:
            actual = result.analysis.decision
            score = result.analysis.score
            matched = sorted(match.rule_code for match in result.analysis.matches)
        expected = expect["decision"] if expect["accepted"] else f"rejected {expect['error_code']}"
        detection.outcomes.append(
            FixtureOutcome(
                fixture_id=entry["fixture_id"],
                label=entry["label"],
                expected=expected,
                actual=actual,
                score=score,
                expected_rules=sorted(expect.get("matched_rules", [])),
                matched_rules=matched,
            )
        )
    return detection


# --- d. latency -----------------------------------------------------------------------------


@dataclass
class Latency:
    fixture_id: str
    pipeline_ms: list[float]
    http_ms: list[float]
    http_status: int


def time_ms(action: Callable[[], object]) -> tuple[float, object]:
    start = time.perf_counter_ns()
    value = action()
    return (time.perf_counter_ns() - start) / 1e6, value


def pipeline_latency(fixture_id: str, rules: list[Rule], threshold: int) -> list[float]:
    if fixture_id in HASH_LEVEL_ONLY:
        return []
    payload = fixture_path(fixture_id).read_bytes()

    def once() -> object:
        try:
            return run_pipeline(payload, rules, threshold=threshold)
        except ArtifactRejected as exc:
            return exc.code

    return [time_ms(once)[0] for _ in range(PIPELINE_RUNS)]


def http_latency(
    app: Any, client: TestClient, index: int, fixture_id: str
) -> tuple[list[float], int]:
    """Time HTTP_RUNS uploads of one fixture, each into a new case of a fresh Analyst.

    A fresh Analyst per fixture keeps every upload under the per-user limit (D-26).
    Only the upload request is timed, not the case or manifest setup.
    """
    analyst = app.state.auth_service.create_user(
        username=f"measure-{index:02d}", password=TEST_PASSWORD, role="analyst"
    )
    if login(client, username=analyst.username).status_code != 303:
        raise RuntimeError("measurement Analyst could not sign in")
    path = fixture_path(fixture_id)
    payload = path.read_bytes()
    samples: list[float] = []
    statuses: set[int] = set()
    for run_number in range(HTTP_RUNS):
        case_number = create_case(client, f"Latency {fixture_id} run {run_number + 1}")
        manifest_id = register_fixture_manifest(app.state.database, case_number, fixture_id)
        start = time.perf_counter_ns()
        response = upload(client, case_number, manifest_id, path.name, payload)
        elapsed = (time.perf_counter_ns() - start) / 1e6
        samples.append(elapsed)
        statuses.add(response.status_code)
    (status,) = statuses
    return samples, status


# --- e. report ------------------------------------------------------------------------------


def git(*args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,  # noqa: S607
    ).stdout.strip()


def fmt_ms(samples: list[float], pct: float | None = None) -> str:
    if not samples:
        return "n/a"
    value = statistics.median(samples) if pct is None else percentile(samples, pct)
    return f"{value:.3f}"


def mandatory_table(results: list[dict[str, Any]]) -> str:
    rows = []
    for record in results:
        if record["outcome"] == "passed":
            actual = "As expected; every assertion held."
            verdict = "PASS"
        elif record["outcome"] == "xfailed":
            actual = f"Known defect (strict xfail): {record['defect']}"
            verdict = "FAIL (known defect)"
        else:
            actual = record["failure"] or record["outcome"]
            verdict = "FAIL"
        rows.append(
            [
                record["id"],
                record["title"],
                record["input"],
                record["expected"],
                actual,
                record["evidence"] or "-",
                verdict,
                f"`{record['nodeid'].split('::')[0]}`",
            ]
        )
    return table(
        ["ID", "Title", "Input / action", "Expected", "Actual", "Evidence", "Result", "File"], rows
    )


def write_report(
    mandatory: list[dict[str, Any]],
    mandatory_exit: int,
    suite: SuiteSummary,
    detection: Detection,
    latencies: list[Latency],
) -> str:
    commit = git("rev-parse", "HEAD") or "unknown"
    dirty = "yes" if git("status", "--porcelain") else "no"
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    mandatory_passed = sum(1 for record in mandatory if record["outcome"] == "passed")

    fired_labelled = detection.fired({"normal", "adverse"})
    fired_all = detection.fired({"normal", "adverse", "edge", "security"})
    never = [code for code, fixtures in fired_labelled.items() if not fixtures]
    rule_cov = 100 * (len(detection.rules) - len(never)) / len(detection.rules)
    normals, adverses = detection.labelled("normal"), detection.labelled("adverse")
    false_positives = [o.fixture_id for o in normals if o.actual == "flagged"]
    false_negatives = [o.fixture_id for o in adverses if o.actual != "flagged"]
    intended_missed = [o.fixture_id for o in adverses if o.matched_rules != o.expected_rules]
    tp = len(adverses) - len(false_negatives)
    tn = len(normals) - len(false_positives)

    security = suite.by_area.get("tests/security", {})
    security_open = (
        security.get("failed", 0) + security.get("errors", 0) + security.get("xfailed", 0)
    )
    acceptance = [
        [
            "At least 80% of automated tests pass",
            f"{suite.pass_rate:.2f}% ({suite.passed}/{suite.executed} executed)",
            "met" if suite.pass_rate >= PASS_RATE_TARGET else "NOT met",
        ],
        [
            "Mandatory cases T1-T6 and T-final pass",
            f"{mandatory_passed}/{len(mandatory)} passed",
            "met" if mandatory and mandatory_passed == len(mandatory) else "NOT met",
        ],
        [
            "Zero unresolved critical defects (authorization, injection, secret exposure, "
            "unsafe file handling)",
            f"tests/security: {security.get('passed', 0)} passed, {security_open} failed/xfailed; "
            f"{suite.xfailed} known-defect xfails in the whole suite",
            "met (none open)"
            if security_open == 0 and suite.xfailed == 0
            else "NOT met: see known defects",
        ],
        ["Rule coverage reported", f"{rule_cov:.0f}% of {len(detection.rules)} rules", "reported"],
        [
            "False positives / false negatives reported",
            f"FP {len(false_positives)}/{len(normals)}, FN {len(false_negatives)}/{len(adverses)}",
            "reported",
        ],
        ["Per-fixture decision latency reported", f"{len(latencies)} fixtures", "reported"],
    ]

    outcome_rows = [
        [
            o.fixture_id,
            o.label,
            o.expected,
            o.actual,
            "-" if o.score is None else o.score,
            o.expected_rules or "-",
            o.matched_rules or "-",
            "yes" if o.as_expected else "NO",
        ]
        for o in detection.outcomes
    ]
    rule_rows = [
        [
            rule.code,
            rule.name,
            f"v{rule.version}",
            rule.weight,
            fired_labelled[rule.code] or "never",
            len(fired_all[rule.code]),
        ]
        for rule in detection.rules
    ]
    latency_rows = [
        [
            item.fixture_id,
            len(item.pipeline_ms),
            fmt_ms(item.pipeline_ms),
            fmt_ms(item.pipeline_ms, 95),
            len(item.http_ms),
            item.http_status,
            fmt_ms(item.http_ms),
            fmt_ms(item.http_ms, 95),
        ]
        for item in latencies
    ]
    area_rows = [
        [area, sum(c.values()), c["passed"], c["failed"], c["errors"], c["skipped"], c["xfailed"]]
        for area, c in suite.by_area.items()
    ]

    sections = [
        "# EvidenceDesk test results",
        "",
        "> **Generated file. Do not edit by hand.** Regenerate with "
        "`uv run python scripts/measure.py`. The method and the metric definitions are in "
        "[test-plan.md](test-plan.md).",
        "",
        table(
            ["Run metadata", "Value"],
            [
                ["Git commit", f"`{commit}`"],
                ["Uncommitted changes at run time", dirty],
                ["Run at (UTC)", now],
                [
                    "Python / platform",
                    f"{platform.python_version()} / {platform.system()} {platform.machine()}",
                ],
            ],
        ),
        "",
        "Everything below is deterministic except the timings and the metadata above. The "
        "fixture corpus is small and synthetic: the detection figures describe this corpus "
        "only and are **not** an estimate of real-world accuracy. A triage score is a review "
        "indicator, not proof of malicious activity or intent.",
        "",
        "## 1. Acceptance criteria",
        "",
        table(["Criterion", "Evidence", "Status"], acceptance),
        "",
        "## 2. Mandatory evaluation cases (T1-T6, T-final)",
        "",
        f"Command: `MANDATORY_RESULTS_PATH=<file> uv run pytest tests/mandatory` "
        f"(exit code {mandatory_exit}). Every case runs through the real app with a "
        "TestClient, the committed fixtures and their trusted manifests.",
        "",
        mandatory_table(mandatory),
        "",
        "## 3. Automated test suite",
        "",
        f"Command: `uv run pytest --cov` over the whole suite (exit code {suite.exit_code}).",
        "",
        table(
            ["Tests", "Passed", "Failed", "Errors", "Skipped", "Known-defect xfails", "Pass rate"],
            [
                [
                    suite.total,
                    suite.passed,
                    suite.failed,
                    suite.errors,
                    suite.skipped,
                    suite.xfailed,
                    f"{suite.pass_rate:.2f}%",
                ]
            ],
        ),
        "",
        "Pass rate = passed / executed, where executed = all tests minus skipped tests. A "
        "known-defect xfail counts as executed and not passed.",
        "",
        table(["Area", "Tests", "Passed", "Failed", "Errors", "Skipped", "Xfailed"], area_rows),
        "",
        "Skipped tests (by design):",
        "",
        *([f"- {reason}" for reason in suite.skip_reasons] or ["- none"]),
        "",
        "Known defects (strict xfails):",
        "",
        *([f"- {reason}" for reason in suite.xfail_reasons] or ["- none"]),
        "",
        "### Coverage of `src/evidence_desk`",
        "",
        table(
            [
                "Line coverage",
                "Branch coverage",
                "Line+branch (coverage.py total)",
                "Statements",
                "Branches",
            ],
            [
                [
                    f"{suite.line_pct:.2f}%",
                    f"{suite.branch_pct:.2f}%",
                    f"{suite.combined_pct:.2f}%",
                    suite.statements,
                    suite.branches,
                ]
            ],
        ),
        "",
        "## 4. Detection metrics over the S03 corpus",
        "",
        f"Rules: the {len(detection.rules)} active rules a freshly started app seeds from the "
        f"catalogue. Threshold: the stored default, **{detection.threshold}**. Runner: "
        "`run_pipeline`, the same engine call the intake service makes after the hash check. "
        "`security-tampered` is left out because it is rejected by the hash check before "
        "parsing (T4).",
        "",
        "### 4.1 Rule coverage",
        "",
        f"**{rule_cov:.0f}%** of catalogue rules fire on at least one normal or adverse fixture."
        + (f" Never fired: {', '.join(never)}." if never else " Every rule fires."),
        "",
        table(
            [
                "Rule",
                "Name",
                "Version",
                "Weight",
                "Fires on (normal/adverse)",
                "Fixtures matched (whole corpus)",
            ],
            rule_rows,
        ),
        "",
        "### 4.2 False positives, false negatives and confusion table",
        "",
        "Positive = labelled adverse; predicted positive = decision `flagged`.",
        "",
        table(
            ["", "Predicted flagged", "Predicted clear"],
            [
                [f"Adverse ({len(adverses)})", f"TP {tp}", f"FN {len(false_negatives)}"],
                [f"Normal ({len(normals)})", f"FP {len(false_positives)}", f"TN {tn}"],
            ],
        ),
        "",
        f"- False positives (normal fixtures flagged): {len(false_positives)}"
        + (f" ({', '.join(false_positives)})" if false_positives else ""),
        f"- False negatives (adverse fixtures not flagged): {len(false_negatives)}"
        + (f" ({', '.join(false_negatives)})" if false_negatives else ""),
        f"- Adverse fixtures not detected by exactly their intended rules: {len(intended_missed)}"
        + (f" ({', '.join(intended_missed)})" if intended_missed else ""),
        "",
        "### 4.3 Per-fixture outcomes",
        "",
        "Expected values come from `tests/fixtures/expected/outcomes.json`.",
        "",
        table(
            [
                "Fixture",
                "Label",
                "Expected",
                "Actual",
                "Score",
                "Intended rules",
                "Matched rules",
                "As expected",
            ],
            outcome_rows,
        ),
        "",
        "## 5. Decision latency per fixture",
        "",
        f"- **Pipeline:** {PIPELINE_RUNS} in-process runs of `run_pipeline` (parse, validate, "
        "deduplicate, score) per fixture.",
        f"- **HTTP upload:** {HTTP_RUNS} full `POST /cases/{{n}}/evidence` requests per fixture "
        "through the TestClient, each into a new case: CSRF, ownership, rate limit, streaming, "
        "SHA-256 check, pipeline, one-transaction persistence and audit. Case creation and "
        "manifest registration are not timed. `security-tampered` is timed against adverse-01's "
        "manifest (rejected with HASH_MISMATCH).",
        "- Median and p95 in milliseconds; p95 is the nearest-rank value, so with 5 samples it "
        "is the slowest run. Timings depend on the machine and vary between runs.",
        "",
        table(
            [
                "Fixture",
                "Pipeline runs",
                "Pipeline median (ms)",
                "Pipeline p95 (ms)",
                "HTTP runs",
                "HTTP status",
                "HTTP median (ms)",
                "HTTP p95 (ms)",
            ],
            latency_rows,
        ),
        "",
    ]
    return "\n".join(sections)


def measurement_settings(workdir: Path) -> Settings:
    return Settings(
        environment="test",
        secret_key=SecretStr("measurement-secret-key-for-a-throwaway-database"),
        database_path=workdir / "measure.sqlite3",
        upload_dir=workdir / "uploads",
        session_cookie_secure=False,
        log_level="WARNING",
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="evidence-desk-measure-") as tmp:
        workdir = Path(tmp)
        mandatory_exit, mandatory = run_mandatory(workdir)
        suite = run_suite(workdir)

        app = create_app(measurement_settings(workdir))
        with TestClient(app) as client:
            rules, threshold = stored_rules_and_threshold(app.state.database)
            detection = evaluate_corpus(rules, threshold)
            print("Timing fixtures ...", flush=True)
            latencies = []
            for index, entry in enumerate(ENTRIES):
                fixture_id = entry["fixture_id"]
                pipeline_ms = pipeline_latency(fixture_id, rules, threshold)
                http_ms, status = http_latency(app, client, index, fixture_id)
                latencies.append(Latency(fixture_id, pipeline_ms, http_ms, status))

    report = write_report(mandatory, mandatory_exit, suite, detection, latencies)
    RESULTS_MD.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_MD.write_text(report, encoding="utf-8")
    print(f"Wrote {RESULTS_MD.relative_to(ROOT)}")

    ok = mandatory_exit == 0 and suite.exit_code == 0 and bool(mandatory)
    print(
        f"Mandatory: {sum(r['outcome'] == 'passed' for r in mandatory)}/{len(mandatory)} passed; "
        f"suite: {suite.passed}/{suite.executed} passed ({suite.pass_rate:.2f}%), "
        f"coverage {suite.combined_pct:.2f}%"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
