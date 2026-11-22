# Synthetic Data, Timeline and Trusted Manifest

The binding contract is now **`docs/contracts/artifact-and-manifest.md`**. It covers artifact format v1, timestamps, quarantine, deduplication, manifest v1, the trust model, the intake order and the fixture corpus. This file keeps only the summary.

## Summary
- One synthetic JSON format (`evidencedesk.browser-artifact`, schema `"1"`) containing visits, downloads and bookmarks. There is no live browser acquisition and no other format (D-01).
- A broken file is rejected whole. A bad record is quarantined with a reason code, and the rest of the file is still processed (D-09).
- Timestamps are converted to UTC and the original is kept. A timestamp with no timezone needs the file's `source_timezone`, otherwise the record is quarantined. We never guess (D-14).
- An exact duplicate has the same type, UTC time and URL, plus `filename` for downloads or `folder` for bookmarks. Different types are never duplicates (D-15).
- **No bookmark fallback** (D-07).

## Trusted manifest (TA condition C2)
- **Created by** the trusted fixture-preparation step (`scripts/make_fixtures.py`).
- **Registered by** the Admin acting as evidence custodian (web form), or by an operator through the `register-manifest` CLI. Analysts cannot register manifests (D-10).
- **Kept separate:** the manifest is stored before upload, and the Analyst chooses it. The expected digest never comes from the upload request (D-11).
- **Hash before parse:** on a mismatch the upload is rejected and audited, and the file is neither kept nor parsed (D-12).
- **Proves:** the bytes are identical to what the custodian hashed. **Does not prove:** where the data came from, who created it, or that it was genuine. If one person controls both roles or the DB/CLI, the check only detects changes made after the manifest was created (D-13).
