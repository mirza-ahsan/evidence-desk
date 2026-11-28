-- EvidenceDesk 0002: analysis contracts (docs/contracts/application.md §5).
-- 0001_initial.sql is never edited; every change here is additive.

-- Versioned rule catalogue (D-19): stable code, per-rule event types and fields.
ALTER TABLE rules ADD COLUMN code TEXT;
ALTER TABLE rules ADD COLUMN event_types_json TEXT NOT NULL
    DEFAULT '["visit","download","bookmark"]';
ALTER TABLE rules ADD COLUMN fields_json TEXT NOT NULL DEFAULT '["url","title"]';
ALTER TABLE rules ADD COLUMN description TEXT;
CREATE UNIQUE INDEX ux_rules_code_version ON rules(code, version);

-- Explainable matches (D-22).
ALTER TABLE rule_matches ADD COLUMN rule_code TEXT;
ALTER TABLE rule_matches ADD COLUMN matched_event_ids_json TEXT NOT NULL DEFAULT '[]';

-- Reproducible results (D-22, D-23).
ALTER TABLE analysis_results ADD COLUMN evaluated_rules_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE analysis_results ADD COLUMN run_by INTEGER REFERENCES users(id) ON DELETE SET NULL;

-- Event provenance and type-specific fields (D-15, D-16).
ALTER TABLE events ADD COLUMN evidence_id INTEGER REFERENCES evidence(id) ON DELETE CASCADE;
ALTER TABLE events ADD COLUMN record_index INTEGER NOT NULL DEFAULT 0;
ALTER TABLE events ADD COLUMN source_record_id TEXT;
ALTER TABLE events ADD COLUMN filename TEXT;
ALTER TABLE events ADD COLUMN folder TEXT;

-- Quarantined and duplicate records (D-09, D-15). Raw record content is never stored.
CREATE TABLE skipped_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    record_index INTEGER NOT NULL,
    source_record_id TEXT,
    reason_code TEXT NOT NULL,
    field TEXT,
    duplicate_of_record_index INTEGER,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_skipped_records_case_id ON skipped_records(case_id);

-- Optional fields that were present but invalid and set to null (D-09).
CREATE TABLE field_warnings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    record_index INTEGER NOT NULL,
    field TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- One verified artifact per case (D-17). Rejected uploads do not use the slot.
CREATE UNIQUE INDEX ux_evidence_one_verified ON evidence(case_id)
    WHERE verification_status = 'verified';

-- Notes stay at the 0001 CHECK of 10,000 characters; the 2,000 limit is enforced
-- by the application (D-32). The score_threshold row seeded by 0001 (5) is kept.
