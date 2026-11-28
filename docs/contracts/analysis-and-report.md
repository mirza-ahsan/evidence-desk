# Contract: Rules, Scoring, Results and Report

Implements decisions D-16 and D-19 to D-23, plus D-33.

## 1. Rule model

`src/evidence_desk/engine/rules_catalogue.json` contains a JSON array of rule objects:

```json
{"code": "R-CRED", "name": "Credential theft tooling", "version": 1, "weight": 5,
 "event_types": ["visit", "download", "bookmark"], "fields": ["url", "title", "filename"],
 "keywords": ["mimikatz", "lazagne", "hashcat", "password dump", "credential dump"],
 "description": "Tools or content commonly used to extract stored credentials."}
```

- `code` is unique and stable across versions. `(name, version)` and `(code, version)` are both unique.
- `fields` may contain `url`, `title`, `filename` and `folder`. A field the event does not have counts as an empty string.
- On startup the catalogue is validated and every `(code, version)` that is not in the DB yet is inserted. Existing rows are **never updated**. The *active* rule set is the highest version of each code where `is_enabled = 1`.
- Matching: casefold the keyword and the field value, then do a substring test. The text being searched is the rule's fields joined by a single space.

## 2. Catalogue v1

| Code | Name | Weight | Event types | Fields | Keywords |
|---|---|---|---|---|---|
| R-CRED | Credential theft tooling | 5 | all | url, title, filename | mimikatz, lazagne, hashcat, password dump, credential dump |
| R-ANTI | Anti-forensics activity | 4 | all | url, title, filename | bleachbit, ccleaner, clear browser history, wipe free space, timestomp |
| R-EXPL | Exploit or leak forum | 4 | all | url, title | exploit-db.com, breachforums, 0day, leaked database |
| R-EXEC | Executable or script download | 3 | download | filename | .exe, .scr, .bat, .ps1, .vbs, .msi |
| R-EXFIL | File-sharing or paste site | 3 | all | url | pastebin.com, mega.nz, transfer.sh, anonfiles, file.io |
| R-ANON | Anonymisation service | 2 | all | url, title | torproject.org, .onion, free vpn, proxy list |

Known limitation (documented in `docs/final/limitations-and-ethics.md`): substring matching can over-match (for example `.bat` inside `.batch`). Rules are triage aids, not verdicts.

## 3. Scoring and decision

- `score` is the sum of `weight` over the **distinct** active rules with at least one matching event. A rule counts once, however many events match it.
- `decision` is `flagged` if `score >= threshold`, otherwise `clear`. The threshold is read from `settings.score_threshold`, an integer from 1 to 50 that defaults to 5.
- Reasons have the form `"<name> v<version> matched <keywords> in <n> event(s) (+<weight>)"`. If nothing matches, the reason is `"No configured rules matched."`.
- Recommended action, shown in the UI and the report:
  - flagged: "Review the matched evidence below and record findings in case notes before drawing conclusions."
  - clear: "No rule reached the threshold. Spot-check the timeline; a clear result is not proof of benign activity."
- This disclaimer appears on the case page and in the report: "The triage score is an explainable review indicator based on keyword rules. It is not proof of malicious activity or user intent."

## 4. Stored result (D-22)

- `analysis_results`: `case_id`, `score`, `threshold`, `decision`, `engine_version` (the package version), `evaluated_rules_json` (`[{"code","version"}...]`, sorted by code), `evaluated_at` and `run_by`.
- `rule_matches`: `analysis_result_id`, `rule_id`, `rule_code`, `rule_name`, `rule_version`, `rule_weight`, `matched_keywords_json` (in catalogue keyword order), and `matched_event_ids_json` (DB event IDs in timeline order).
- Re-running creates a new result (D-23). The case page shows the latest result and a history table (evaluated_at, run by, threshold, score, decision).

## 5. Pipeline API (engine; pure, with no DB or HTTP)

```python
def run_pipeline(payload: bytes, rules: Sequence[Rule], *, threshold: int) -> PipelineResult
```

`PipelineResult` contains: `events` (kept, in timeline order), `skipped` (quarantined and duplicate records), `warnings` (field warnings) and `analysis` (an `AnalysisResult`). A file-level problem raises `ArtifactRejected(code, message)`. Hashing is **not** part of the pipeline; the intake service hashes before calling it.

## 6. Report (FR-7 and D-33)

`GET /cases/{case_number}/report` is available to the case-owning Analyst only. It returns `text/html; charset=utf-8` with `Content-Disposition: attachment; filename="<case_number>-report.html"`.

The content, in this order:

1. Title, case number, case title, examiner, and `report-format: 1`.
2. Evidence: stored filename, size, SHA-256, the manifest's expected digest, the verification result, and a one-line statement of what the hash check proves and does not prove.
3. Summary counts: events of each type, duplicates removed, quarantined records (by code) and field warnings.
4. Decision: score, threshold, decision, recommended action, the disclaimer, and the result's `evaluated_at`.
5. Matched rules: code, name, version, weight, keywords, and the matched events (UTC time, type, URL, title or filename).
6. Full timeline in D-16 order: UTC time, original time, type, URL, title/filename/folder.
7. Notes: author, `created_at` (UTC) and body, oldest first.
8. Skipped records: index, source record ID and reason.

Determinism rules:

- Use only stored data. Do not include any "generated at" time, request ID, username of the person exporting, random ID or absolute path.
- Every collection has an explicit sort. Use inline CSS only, with no external assets and no scripts. Line endings are `\n`. Jinja autoescape is on.
- The hash is `sha256(rendered.encode("utf-8"))`. Every export inserts a row into `reports` (`content_hash`, `generated_by`, `generated_at`, `content`) and writes a `report.export` audit entry carrying the hash.
- T6: export twice with no change in between, and the hashes must be equal. Adding a note or re-running the analysis *should* change the hash, and that is tested too.
