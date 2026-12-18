CREATE TABLE IF NOT EXISTS binaries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sha256 TEXT NOT NULL UNIQUE,
  md5 TEXT,
  size INTEGER NOT NULL,
  file_type TEXT,
  pe_machine TEXT,
  pe_subsystem TEXT,
  pe_timestamp INTEGER,
  entry_point INTEGER,
  sections_json TEXT,
  imports_hash TEXT,
  resources_hash TEXT,
  overlay_json TEXT,
  authenticode INTEGER,
  compression_format TEXT,
  framework TEXT,
  installer TEXT,
  arch TEXT,
  key_hash TEXT,
  ai_rules_revision INTEGER,
  path TEXT,
  raw_json TEXT,
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_binaries_key_hash ON binaries(key_hash);

CREATE TABLE IF NOT EXISTS compatibility_hints (
  source_url TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  product_version TEXT NOT NULL,
  rating TEXT NOT NULL CHECK(rating IN ('bronze','silver','gold','platinum')),
  sha256 TEXT NOT NULL,
  arch TEXT NOT NULL,
  wine_version TEXT NOT NULL,
  win_version TEXT NOT NULL,
  runtime_verbs TEXT NOT NULL,
  notes TEXT NOT NULL,
  metadata_json TEXT NOT NULL,
  imported_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_compatibility_hints_match ON compatibility_hints(sha256,arch,wine_version);
CREATE INDEX IF NOT EXISTS idx_compatibility_hints_product ON compatibility_hints(product COLLATE NOCASE,product_version COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS appdb_sync_queue (
  kind TEXT NOT NULL CHECK(kind IN ('list','application','version','report')),
  object_id INTEGER NOT NULL,
  version_id INTEGER NOT NULL DEFAULT 0,
  product TEXT NOT NULL DEFAULT '',
  product_version TEXT NOT NULL DEFAULT '',
  expected_reports INTEGER NOT NULL DEFAULT -1,
  observed_reports INTEGER NOT NULL DEFAULT -1,
  done INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_at REAL NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(kind,object_id,version_id)
);
CREATE INDEX IF NOT EXISTS idx_appdb_sync_pending ON appdb_sync_queue(done,next_at);
CREATE TABLE IF NOT EXISTS appdb_sync_state (
  id INTEGER PRIMARY KEY CHECK(id=1),
  started_at REAL NOT NULL,
  completed_at REAL NOT NULL DEFAULT 0,
  not_before REAL NOT NULL DEFAULT 0,
  source_pages INTEGER NOT NULL DEFAULT 0,
  last_run REAL NOT NULL DEFAULT 0,
  last_run_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
  backend TEXT NOT NULL,
  model TEXT,
  prompt_version TEXT,
  result_json TEXT NOT NULL,
  confidence REAL,
  duration_ms INTEGER,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
  windows_version TEXT NOT NULL,
  arch TEXT NOT NULL,
  plan_json TEXT NOT NULL,
  source TEXT,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS preinstalls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
  container_id INTEGER,
  diff_json TEXT,
  runtime_dlls_json TEXT,
  exit_code INTEGER,
  duration_ms INTEGER,
  result TEXT,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS plan_signatures (
  signature TEXT PRIMARY KEY,
  plan_id INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS verified_installations (
  sha256 TEXT NOT NULL REFERENCES binaries(sha256) ON DELETE CASCADE,
  environment TEXT NOT NULL,
  result_json TEXT NOT NULL,
  created_at REAL NOT NULL,
  md5 TEXT,
  arch TEXT,
  framework TEXT,
  installer TEXT,
  win_version TEXT,
  recipe_json TEXT,
  ai_rules_revision INTEGER,
  analysis_json TEXT,
  verified_entry TEXT,
  profile_entry TEXT,
  app_type TEXT,
  has_main_window INTEGER,
  PRIMARY KEY (sha256, environment)
);

CREATE TABLE IF NOT EXISTS installation_failures (
  sha256 TEXT NOT NULL REFERENCES binaries(sha256) ON DELETE CASCADE,
  environment TEXT NOT NULL,
  task TEXT NOT NULL,
  stage TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (sha256, environment)
);

CREATE TABLE IF NOT EXISTS prototypes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  proto_key TEXT NOT NULL UNIQUE,
  taxonomy_json TEXT,
  signature_hash TEXT,
  plan_json TEXT,
  confidence REAL,
  sample_count INTEGER DEFAULT 0,
  success_count INTEGER DEFAULT 0,
  fail_count INTEGER DEFAULT 0,
  wine_range TEXT,
  status TEXT,
  version INTEGER DEFAULT 1,
  updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS prototype_members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  prototype_id INTEGER NOT NULL REFERENCES prototypes(id) ON DELETE CASCADE,
  binary_id INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
  similarity REAL,
  outcome TEXT,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS deps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  version TEXT,
  kind TEXT,
  source TEXT,
  origin TEXT DEFAULT 'ai',
  provider TEXT DEFAULT 'local',
  url TEXT,
  sha256 TEXT,
  size INTEGER,
  install_cmd TEXT,
  silent_args TEXT,
  remote_id TEXT,
  installed_at REAL
);

CREATE TABLE IF NOT EXISTS dep_artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sha256 TEXT NOT NULL UNIQUE,
  name TEXT,
  version TEXT,
  kind TEXT,
  arch TEXT,
  win_version TEXT,
  local_path TEXT,
  remote_artifact_id TEXT,
  analysis_id INTEGER,
  size INTEGER,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS containers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  appid TEXT NOT NULL,
  win_version TEXT NOT NULL,
  arch TEXT NOT NULL,
  path TEXT NOT NULL,
  wine_version TEXT,
  status TEXT NOT NULL DEFAULT 'creating',
  created_at REAL NOT NULL,
  reason TEXT,
  source_kind TEXT NOT NULL DEFAULT 'local',
  deb_package TEXT NOT NULL DEFAULT '',
  deb_manifest TEXT NOT NULL DEFAULT '',
  UNIQUE(appid, win_version, arch)
);

CREATE TABLE IF NOT EXISTS local_components (
  container_id INTEGER NOT NULL REFERENCES containers(id) ON DELETE CASCADE,
  product_code TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (container_id, product_code)
);

CREATE TABLE IF NOT EXISTS apps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  appid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  exe_sha256 TEXT,
  container_id INTEGER REFERENCES containers(id),
  install_dir TEXT,
  entry TEXT,
  desktop_file TEXT,
  installed_at REAL NOT NULL,
  source_exe TEXT,
  app_type TEXT,
  has_main_window INTEGER,
  autostart_with_container INTEGER NOT NULL DEFAULT 0,
  wine_runtime_override TEXT NOT NULL DEFAULT '',
  source_kind TEXT NOT NULL DEFAULT 'local',
  deb_package TEXT NOT NULL DEFAULT '',
  deb_version TEXT NOT NULL DEFAULT '',
  deb_manifest TEXT NOT NULL DEFAULT '',
  deb_launcher TEXT NOT NULL DEFAULT '',
  deb_icon TEXT NOT NULL DEFAULT '',
  launch_args TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  target TEXT,
  detail_json TEXT,
  result TEXT,
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_target_action ON audit(target,action);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS appdb_report_classifications (
  source_url TEXT PRIMARY KEY REFERENCES compatibility_hints(source_url) ON DELETE CASCADE,
  install_code TEXT NOT NULL,
  run_code TEXT NOT NULL,
  workaround_code TEXT NOT NULL,
  source_imported_at REAL NOT NULL,
  rules_digest TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS appdb_review_evidence (
  source_url TEXT NOT NULL,
  field TEXT NOT NULL,
  raw_value TEXT NOT NULL,
  kind TEXT NOT NULL,
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  active INTEGER NOT NULL,
  PRIMARY KEY(source_url,field,kind,raw_value)
);
CREATE INDEX IF NOT EXISTS idx_appdb_review_active ON appdb_review_evidence(active,kind);
