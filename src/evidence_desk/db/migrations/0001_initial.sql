-- EvidenceDesk initial schema.
-- The application uses one normalized event table for all three artifact types.
-- Audit rows are append-only at the database layer as well as the repository layer.

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    ip_address TEXT,
    user_agent TEXT
);

CREATE INDEX idx_sessions_user_id ON sessions(user_id);
CREATE INDEX idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    examiner TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'synthetic',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'reviewing', 'closed')),
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_cases_status ON cases(status);
CREATE INDEX idx_cases_created_by ON cases(created_by);

CREATE TABLE manifests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    artifact_filename TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL CHECK (length(expected_sha256) = 64),
    schema_version TEXT NOT NULL,
    metadata_json TEXT,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    UNIQUE (case_id, artifact_filename)
);

CREATE INDEX idx_manifests_case_id ON manifests(case_id);

CREATE TABLE evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    manifest_id INTEGER REFERENCES manifests(id) ON DELETE SET NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    content_type TEXT,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    actual_sha256 TEXT CHECK (actual_sha256 IS NULL OR length(actual_sha256) = 64),
    expected_sha256 TEXT CHECK (expected_sha256 IS NULL OR length(expected_sha256) = 64),
    verification_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (verification_status IN ('pending', 'verified', 'rejected')),
    rejection_reason TEXT,
    uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_evidence_case_id ON evidence(case_id);

CREATE TABLE artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    source_format TEXT NOT NULL,
    artifact_kind TEXT NOT NULL CHECK (artifact_kind IN ('history', 'downloads', 'bookmarks')),
    parsed_at TEXT NOT NULL
);

CREATE INDEX idx_artifacts_evidence_id ON artifacts(evidence_id);

CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('visit', 'download', 'bookmark')),
    url TEXT NOT NULL,
    title TEXT,
    raw_time TEXT NOT NULL,
    event_time_utc TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    source_fields_json TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (case_id, dedupe_key)
);

CREATE INDEX idx_events_case_time ON events(case_id, event_time_utc);
CREATE INDEX idx_events_case_type ON events(case_id, event_type);

CREATE TABLE notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 10000),
    created_at TEXT NOT NULL
);

CREATE INDEX idx_notes_case_id ON notes(case_id);

CREATE TABLE rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    weight INTEGER NOT NULL CHECK (weight >= 0),
    keywords_json TEXT NOT NULL,
    is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (name, version)
);

CREATE TABLE analysis_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    score INTEGER NOT NULL CHECK (score >= 0),
    threshold INTEGER NOT NULL CHECK (threshold >= 0),
    decision TEXT NOT NULL CHECK (decision IN ('clear', 'flagged')),
    engine_version TEXT NOT NULL,
    evaluated_at TEXT NOT NULL
);

CREATE INDEX idx_analysis_results_case_id ON analysis_results(case_id);

CREATE TABLE rule_matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_result_id INTEGER NOT NULL REFERENCES analysis_results(id) ON DELETE CASCADE,
    rule_id INTEGER REFERENCES rules(id) ON DELETE SET NULL,
    rule_name TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    rule_weight INTEGER NOT NULL,
    matched_keywords_json TEXT NOT NULL
);

CREATE INDEX idx_rule_matches_analysis_id ON rule_matches(analysis_result_id);

CREATE TABLE reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    content_hash TEXT NOT NULL CHECK (length(content_hash) = 64),
    generated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    generated_at TEXT NOT NULL,
    content TEXT NOT NULL
);

CREATE INDEX idx_reports_case_id ON reports(case_id);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_username TEXT,
    role TEXT,
    action TEXT NOT NULL,
    target TEXT,
    result TEXT NOT NULL,
    reason TEXT,
    correlation_id TEXT,
    metadata_json TEXT
);

CREATE INDEX idx_audit_events_occurred_at ON audit_events(occurred_at);
CREATE INDEX idx_audit_events_actor ON audit_events(actor_user_id);
CREATE INDEX idx_audit_events_action ON audit_events(action);

CREATE TRIGGER audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

INSERT OR IGNORE INTO settings (key, value, updated_at, updated_by)
VALUES ('score_threshold', '5', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), NULL);
