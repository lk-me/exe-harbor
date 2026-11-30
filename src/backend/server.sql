CREATE TABLE IF NOT EXISTS artifacts (
    sha256 TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    arch TEXT NOT NULL,
    size INTEGER NOT NULL,
    trial INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY,
    sha256 TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    environment TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE(sha256, environment, plan_hash)
);
CREATE INDEX IF NOT EXISTS fingerprint_structure ON fingerprints(key_hash, environment);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    spec_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    report TEXT,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    token_hash TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    expires_at REAL NOT NULL
);
