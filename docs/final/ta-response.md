# Reply to the TA: approval conditions C1–C4 and recommendations R1–R2

**Subject:** EvidenceDesk (Proposal 27, Class 2 Group 12): how the approval conditions were addressed

Dear Muhammad Ammar,

Thank you for approving our scoped implementation plan on 25 November, and for the conditions and recommendations you attached. They shaped several design decisions. Below we explain, point by point, how each was addressed, with links to the exact files and tests in the repository. All test results quoted come from [`docs/testing/results.md`](../testing/results.md), generated on `main` at commit `d7fe738`: 14/14 mandatory cases and 1349/1349 executed tests passed. The full write-up is in the [final report](final-report.md), §8.

**C1: Bookmark fallback.** We removed the fallback rather than relying on it (decision D-07 in the [decision log](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md)), so FR-4 and T3 are fully met. Bookmarks go through the same pipeline as visits and downloads:

- **Parsed:** [`engine/artifact.py`](../../src/evidence_desk/engine/artifact.py).
- **Deduplicated:** the fingerprint includes the bookmark's `folder` (`tests/engine/test_dedupe.py::test_bookmark_fingerprint_includes_folder`).
- **Scored:** one adverse fixture matches *only* through bookmarks (`tests/engine/test_fixture_corpus.py::test_bookmark_only_fixture_matches_through_bookmarks`).
- **Reported:** `tests/test_report.py::test_bookmarks_duplicates_quarantine_and_warnings_render_in_report`.

The mandatory cases T2 and T3 ([`test_t2_missing_fields.py`](../../tests/mandatory/test_t2_missing_fields.py), [`test_t3_duplicates.py`](../../tests/mandatory/test_t3_duplicates.py)) cover bookmarks explicitly.

**C2: Trusted manifest.** Section 4 of the [threat model](../security/threat-model.md#4-manifest-trust-model-ta-condition-c2) answers each part:

- **Who creates it:** the fixture-preparation step, `scripts/make_fixtures.py`.
- **Who registers it:** only the Admin, acting as evidence custodian, or the shell operator through the audited CLI. Analysts cannot (`tests/test_case_access.py::test_analyst_cannot_register_a_manifest_even_on_own_case`).
- **How it is kept separate:** the manifest is stored before the upload and chosen by ID within the case. The expected digest is never taken from the upload (`tests/security/test_upload_abuse.py::test_manifest_from_a_different_case`).
- **What a match proves:** the bytes are identical to what the custodian hashed.
- **What it does not prove:** where the data came from, or anything at all if one person holds both roles or can write to the database or the CLI. In that case it only detects changes made after the manifest was created.

The same wording appears on the case page and in the report (`tests/test_case_access.py::test_owner_sees_manifests_read_only_with_trust_statement`). The hash is computed before parsing, and the mandatory case T4 ([`test_t4_altered_evidence.py`](../../tests/mandatory/test_t4_altered_evidence.py)) shows a one-byte change rejected with both digests audited.

**C3: Confirmation for high-impact actions.** The Admin threshold change is a two-step flow (D-24, [`application.md` §2](../contracts/application.md#2-threshold-confirmation-token-d-24), [`services/settings.py`](../../src/evidence_desk/services/settings.py)):

1. A review page shows the current and proposed values.
2. A confirm request carries an HMAC-signed token bound to the Admin, the old and new values and a five-minute expiry.

On confirm, the server rechecks the role, the CSRF token, the signature, the expiry and that the value has not changed in the meantime. Cancel changes nothing, and both outcomes are audited. [`tests/test_admin_threshold.py`](../../tests/test_admin_threshold.py) covers forged, tampered, expired, stale and replayed tokens, and a client-side flag without a token. T5.1 ([`test_t5_access_roles.py`](../../tests/mandatory/test_t5_access_roles.py)) shows that an Analyst replaying the Admin's real token is refused. The other high-impact actions are non-destructive by design: a registered digest cannot be replaced, analysis results are never rewritten, and notes are append-only.

**C4: Secrets and recovery.** [Threat model §5](../security/threat-model.md#5-secrets-ta-condition-c4) describes the protection:

- The app refuses to start without a non-default `EVIDENCE_DESK_SECRET_KEY` (`tests/test_config.py::test_missing_secret_is_refused_outside_test`).
- `evidence-desk init` creates it in a git-ignored `.env` with mode 0600 and never prints it (`tests/test_init_secret.py`).
- The key protects stored sessions (HMAC) and signs threshold confirmations.

The recovery instructions are in [`docs/guides/recovery.md`](../guides/recovery.md), which the [setup guide](../guides/setup.md) links to:

- rotation with `init --rotate-secret`, which invalidates sessions but loses no data (`tests/test_session_tokens.py::test_changing_the_secret_invalidates_existing_sessions`);
- what to do if the key is lost or exposed;
- verified `backup` and `restore` commands (`tests/test_maintenance.py::test_backup_then_restore_round_trip_preserves_data_and_app_starts`).

**R1: Misuse tests early.** Confirmed. The misuse and security suite was written in Week 4 as its own session (S11a, merged as PR #65, before the Week 5 report, guide and mandatory-test sessions). See [`tests/security/`](../../tests/security/): 190 of 190 passed, covering a route × role matrix, CSRF on every POST, upload abuse, redaction and safe errors. Feature sessions also shipped their own negative tests from Week 2 onwards.

**R2: Messy fixtures.** Confirmed (D-35). The corpus in [`tests/fixtures/`](../../tests/fixtures/), described in [`artifact-and-manifest.md` §4](../contracts/artifact-and-manifest.md#4-fixture-corpus-d-34-and-d-35), includes:

- `edge-timezones`: `Z`, lower-case `z`, five offsets, fractional seconds, epoch seconds, naive times with a source zone and out-of-range values;
- `edge-missing-fields`: missing or wrong-typed fields in all three types, plus non-object, typeless and unknown-type records;
- `normal-04-messy-types`: inconsistent type names such as `History`, `DOWNLOADS` and `Favorite`;
- `edge-naive-no-tz`: naive times with no zone, which are never guessed.

Their expected outcomes live in one file, [`outcomes.json`](../../tests/fixtures/expected/outcomes.json), checked by one runner.

We have also written down the system's limits, including what the hash check cannot prove and why the triage score is not proof, in [`limitations-and-ethics.md`](limitations-and-ethics.md). We would be glad to walk through any of this in the demo.

Kind regards,

Class 2, Group 12 (EvidenceDesk)
