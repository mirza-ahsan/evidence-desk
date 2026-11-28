# Contract: Artifact Format v1, Trusted Manifest v1, Fixtures

Implements decisions D-01, D-07 to D-18, D-34 and D-35. Do not change field names, limits or codes without adding a change record to the decision log.

## 1. Artifact format v1

An artifact is one UTF-8 JSON file (a BOM is allowed) whose top level is an object.

```json
{
  "format": "evidencedesk.browser-artifact",
  "schema_version": "1",
  "profile_label": "Synthetic profile — student research",
  "source_timezone": "Asia/Karachi",
  "events": [
    {"record_id": "h-001", "type": "visit", "timestamp": "2026-11-02T09:15:00Z",
     "url": "https://en.wikipedia.org/wiki/Digital_forensics", "title": "Digital forensics"},
    {"record_id": "d-001", "type": "download", "timestamp": "2026-11-02T14:20:05+05:00",
     "url": "https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe",
     "filename": "python-3.12.7-amd64.exe", "mime_type": "application/x-msdownload",
     "bytes": 26542312, "state": "complete"},
    {"record_id": "b-001", "type": "bookmark", "timestamp": 1762077600,
     "url": "https://docs.python.org/3/", "title": "Python docs", "folder": "Bookmarks Bar/Dev"}
  ]
}
```

### 1.1 Top-level fields

A file that breaks any of these rules is **rejected whole** and nothing is stored.

| Field | Rule | Code if broken |
|---|---|---|
| (bytes) | 1 byte to 2 MiB | `EMPTY_FILE` / `FILE_TOO_LARGE` (413) |
| (encoding) | valid UTF-8 | `NOT_UTF8` |
| (syntax) | valid JSON; top level is an object | `INVALID_JSON` / `INVALID_STRUCTURE` |
| `format` | exactly `"evidencedesk.browser-artifact"` | `UNSUPPORTED_SCHEMA` |
| `schema_version` | exactly `"1"` (string) | `UNSUPPORTED_SCHEMA` |
| `profile_label` | optional string, at most 200 characters | `INVALID_STRUCTURE` |
| `source_timezone` | optional IANA zone name that `zoneinfo` accepts | `INVALID_STRUCTURE` |
| `events` | an array of 0 to 5,000 items | `INVALID_STRUCTURE` / `TOO_MANY_EVENTS` |

Any other top-level keys are ignored.

### 1.2 Event records

Each item in `events` is validated **on its own**. A record that fails validation is **quarantined**: it is kept out of the timeline and stored as a skipped record with its index and reason code (§1.4). The rest of the file is still processed. If a record is not an object at all, it is quarantined with `INVALID_RECORD`.

| Field | Applies to | Required | Rule |
|---|---|---|---|
| `type` | all | yes | string; alias table in §1.3 |
| `timestamp` | all | yes | see §1.5 |
| `url` | all | yes | non-empty string after trimming, at most 2,048 characters |
| `record_id` | all | no | string, at most 64 characters; kept as provenance |
| `title` | visit, bookmark | no | string, at most 500 characters |
| `filename` | download | no | string, at most 255 characters |
| `mime_type` | download | no | string, at most 100 characters |
| `bytes` | download | no | integer, at least 0 |
| `state` | download | no | string, at most 32 characters |
| `folder` | bookmark | no | string, at most 500 characters |

- If an **optional** field is missing, set it to null. If it is present but has the wrong type or is too long, also set it to null and record a **field warning** (code `INVALID_OPTIONAL_FIELD`, with the field name). The event is **kept**.
- **Unknown fields are dropped and never stored.** This is data minimisation.
- Text fields are trimmed of surrounding whitespace before validation and fingerprinting.

### 1.3 Event-type aliases

Before lookup, the value is trimmed and lowercased.

| Canonical | Accepted input values |
|---|---|
| `visit` | `visit`, `visits`, `history`, `page_visit` |
| `download` | `download`, `downloads` |
| `bookmark` | `bookmark`, `bookmarks`, `favorite`, `favourite` |

Any other value is quarantined with `UNKNOWN_EVENT_TYPE`.

### 1.4 Quarantine reason codes

`INVALID_RECORD`, `MISSING_TYPE`, `UNKNOWN_EVENT_TYPE`, `MISSING_TIMESTAMP`, `INVALID_TIMESTAMP`, `NAIVE_TIMESTAMP`, `TIMESTAMP_OUT_OF_RANGE`, `MISSING_URL`, `INVALID_URL`. Each quarantined record stores `record_index` (0-based), `source_record_id` (if it was a valid string), `reason_code` and `field`. Raw record content is never stored, because the raw file is kept as evidence.

### 1.5 Timestamps

| Input | Handling |
|---|---|
| ISO-8601 string ending in `Z`/`z` or with a `±HH:MM` offset; fractional seconds allowed | Convert to UTC |
| ISO-8601 string with **no timezone** | If `source_timezone` is set, interpret the time in that zone and convert to UTC. Otherwise quarantine with `NAIVE_TIMESTAMP`. |
| JSON **integer** | Unix epoch seconds in UTC |
| JSON float, boolean, null or any other string | quarantine with `INVALID_TIMESTAMP` (or `MISSING_TIMESTAMP` if the value is null or the key is absent) |
| Valid, but outside 2000-01-01T00:00:00Z to 2100-01-01T00:00:00Z | quarantine with `TIMESTAMP_OUT_OF_RANGE` |

Store `raw_time` exactly as it appeared in the input (use `str(value)` for integers) and `event_time_utc` in the format produced by `core.time.to_utc_iso`. An ambiguous or non-existent local time during a DST change uses `fold=0` (Python's default); this is documented as a limitation.

### 1.6 Duplicates (D-15)

The fingerprint is the SHA-256 of the canonical JSON array (`json.dumps(..., separators=(",", ":"), ensure_ascii=False)`):

| Type | Fingerprint array |
|---|---|
| visit | `["visit", event_time_utc, url]` |
| download | `["download", event_time_utc, url, filename or ""]` |
| bookmark | `["bookmark", event_time_utc, url, folder or ""]` |

- The first occurrence by `record_index` is kept. Later matches become skipped records with `reason_code = "DUPLICATE"` and `duplicate_of_record_index` set.
- Different types never collide, because the type is part of the array.
- The same URL at different times is **not** a duplicate.
- The same instant written in different formats (`Z`, an offset, epoch seconds) **is** a duplicate once converted to UTC.
- The scope is one case, which holds one artifact (D-17).

## 2. Trusted manifest v1 and trust model

```json
{
  "schema_version": "1",
  "artifact_filename": "adverse-01-credential-tools.json",
  "expected_sha256": "<64 lowercase hex>",
  "metadata": {"prepared_by": "fixture-generator", "fixture_id": "adverse-01"}
}
```

`engine/manifest.py::parse_manifest` already validates this shape. The rules are: the file is at most 64 KiB; `artifact_filename` is a plain name (no path separators, at most 255 printable characters); `metadata` is an optional object. Registering the same reference twice is idempotent. Registering a different digest for the same (case, filename) is rejected with `MANIFEST_CONFLICT` (409).

### Trust model (wording for the threat model, TA condition C2)

- **Who creates it:** the trusted fixture-preparation step (`scripts/make_fixtures.py`) computes the digest when it generates the approved artifact. Manifests are kept in `tests/fixtures/manifests/` and the data stays under the custodian's control.
- **Who registers it:** the **Admin** (acting as evidence custodian) uses the Admin-only form on the case page. An operator with shell access can use the CLI instead. **Analysts cannot register manifests.**
- **How it is kept separate:** the manifest is stored in the `manifests` table before the artifact is uploaded. When uploading, the Analyst *chooses* a registered manifest. The expected digest never comes from the uploaded request, and the client filename is never used to find the manifest.
- **What a match proves:** the uploaded bytes are identical to the bytes the custodian hashed.
- **What it does not prove:** who created the data, where it came from, that the data was genuine when it was hashed, or anything at all if the same person holds both roles or can write to the DB, CLI or manifest directory. In that case the check only detects changes made after the manifest was created. Digital signatures and chain of custody are out of scope.

## 3. Intake order (FR-1 and FR-2)

1. Authenticate the user, then check: Analyst, case owner, CSRF and rate limit. Any failure is denied and audited.
2. The case has no verified artifact yet, otherwise `EVIDENCE_ALREADY_VERIFIED` (409). The chosen manifest belongs to this case, otherwise `MANIFEST_REQUIRED` (422).
3. The client filename ends in `.json`, otherwise `UNSUPPORTED_FILE_TYPE` (415). Stream the upload into a temporary file under `var/uploads/.tmp/` and stop with `FILE_TOO_LARGE` (413) once it passes 2 MiB. A 0-byte upload gets `EMPTY_FILE` (422).
4. Compute SHA-256 and compare it with the manifest using a constant-time comparison. On a mismatch, return `HASH_MISMATCH` (422), insert an `evidence` row with `verification_status='rejected'`, audit it, delete the temporary file and **stop**.
5. Parse, validate and normalise (§1), deduplicate (§1.6) and analyse (`contracts/analysis-and-report.md`). A file-level rejection is stored as a rejected evidence row and audited, and the temporary file is deleted.
6. In **one transaction**, insert the evidence row (verified), artifact rows, events, skipped records and the analysis result, and set the case status to `reviewing`. After the commit, move the temporary file to `var/uploads/<uuid4>.json`. If anything fails before the commit, nothing is written.

## 4. Fixture corpus (D-34 and D-35)

The layout is `tests/fixtures/{normal,adverse,edge,security}/<id>.json`, `tests/fixtures/manifests/<id>.manifest.json` and `tests/fixtures/expected/outcomes.json`. **Every fixture except `security-tampered` has a manifest**, so security fixtures pass the hash check and reach the parser. Everything is generated by `uv run python scripts/make_fixtures.py`, which must produce identical bytes every time it runs (sorted keys, `indent=2`, `\n` line endings, a final newline).

Expected scores assume the default threshold of 5 and catalogue v1 (`contracts/analysis-and-report.md` §2). Each fixture has 10–40 events.

| ID | Content | Expected |
|---|---|---|
| `normal-01-student` | Research and reading, with all three types and mixed `Z`, offset and epoch timestamps | score 0, clear |
| `normal-02-developer` | Dev work, including a `python-…exe` download | R-EXEC only: score 3, clear (a weak signal alone does not flag) |
| `normal-03-shopper` | Timestamps with no timezone, plus `source_timezone: "Asia/Karachi"` | score 0, clear |
| `normal-04-messy-types` | Aliases (`History`, `DOWNLOADS`, `Favorite`), a "free vpn comparison" article and one optional field with the wrong type | R-ANON only: score 2, clear, one `INVALID_OPTIONAL_FIELD` warning |
| `adverse-01-credential-tools` | A mimikatz repository visit and a `lazagne.exe` download | R-CRED + R-EXEC: score 8, flagged |
| `adverse-02-anti-forensics` | A bleachbit download, a "clear browser history" search and a mega.nz upload page | R-ANTI + R-EXEC + R-EXFIL: score 10, flagged |
| `adverse-03-bookmarks` | Matches **only in bookmarks**: an `.onion` market, pastebin and exploit-db | R-ANON + R-EXFIL + R-EXPL: score 9, flagged |
| `adverse-04-threshold-boundary` | Paste site plus "free vpn" | R-EXFIL + R-ANON: score 5, flagged; becomes clear when the threshold is 6 (used in the demo) |
| `edge-timezones` | `Z`, `+05:00`, `-08:00`, fractional seconds, epoch, and no timezone with `source_timezone` | Every UTC value is listed in `outcomes.json` (T1) |
| `edge-missing-fields` | For each type: missing URL, missing timestamp, URL of the wrong type, missing optional fields, and a record that is not an object | Exact kept and quarantined counts and codes (T2) |
| `edge-duplicates` | For each type: an exact duplicate, the same instant as `Z`, an offset and epoch, the same URL at a different time (not a duplicate), and the same URL and time across types (not a duplicate) | Exact kept count and duplicate pairs (T3) |
| `edge-naive-no-tz` | Timestamps with no timezone and no `source_timezone` | Every affected record is `NAIVE_TIMESTAMP` |
| `security-tampered` | `adverse-01` with one byte changed in a URL. **It has no manifest of its own; tests register adverse-01's manifest.** | `HASH_MISMATCH` (T4) |
| `security-malformed` | Truncated JSON | `INVALID_JSON` |
| `security-wrong-schema` | `schema_version: "2"` | `UNSUPPORTED_SCHEMA` |
| `security-not-json` | Binary bytes in a `.json` file | `NOT_UTF8` or `INVALID_JSON` |
| `security-empty` | 0 bytes | `EMPTY_FILE` |

Every rule fires at least once across the normal and adverse fixtures, so rule coverage is 100%. A test must enforce this. All domains and names are fictional or are well-known public sites; never include real personal browsing data.

## 5. Clarifications ratified after Wave 1 (2026-11-29)

The parser (S04) and the fixture corpus (S03) settled these independently, and they agree on all 17 fixtures. They are now binding.

| Topic | Rule |
|---|---|
| Timestamp grammar | Strings must match `YYYY-MM-DDTHH:MM:SS[.fraction][Z\|z\|±HH:MM]`. Anything else (no seconds, date only, a space separator, `+0500`) is `INVALID_TIMESTAMP`. Fractions finer than microseconds are truncated in `event_time_utc`, while `raw_time` keeps the full value. The range bounds 2000-01-01 and 2100-01-01 are inclusive. |
| Explicit `null` | Treated exactly like a missing key: required fields give `MISSING_*`, and optional fields give null with no warning. |
| Blank or wrong-type required fields | `type`: `UNKNOWN_EVENT_TYPE`. `url`: `INVALID_URL`. A missing key or null gives `MISSING_TYPE` / `MISSING_URL`. |
| Several failures in one record | Only the first is reported, checking in this order: type, then timestamp, then URL. |
| Wrong-type `record_id` | Treated as an optional field: set to null with an `INVALID_OPTIONAL_FIELD` warning, and the event is kept. |
| `source_timezone` | Must exactly match an IANA zone name (it is not trimmed). `profile_label` is trimmed. |
| Strings with unpaired surrogates | Counted as the wrong type. |
| `bytes` above 2⁶³−1 | `INVALID_OPTIONAL_FIELD`. |
| Duplicate JSON keys | The last value wins (Python's `json` behaviour). |
| Download fields with no column | `mime_type`, `size_bytes` and `state` go in `events.source_fields_json`, a JSON object with sorted keys. |
| Type rank in the D-16 order | Alphabetical by canonical type: `bookmark` < `download` < `visit`. |
| Engine event IDs | Before persistence, an event's ID is its 0-based `record_index` as a string. Intake maps these to database IDs before writing `matched_event_ids_json`. |
| Fixture manifest metadata | `metadata.fixture_id` is the full §4 fixture ID (for example `adverse-01-credential-tools`), so it is unique and matches the file name. |
| `outcomes.json` shape | Documented in the file's own `assumptions` key; besides the §4 expectations it may carry `quarantined_records`, `warning_fields`, `utc_by_record_id`, `duplicate_pairs` and `alternate_threshold`. |
| Rule seeding | Rules are seeded at app startup only. `init-db` does not seed them, so services must not assume rules exist before the first startup. |

