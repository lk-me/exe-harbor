CREATE TABLE compatibility_hints (
  source_url TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  product_version TEXT NOT NULL,
  rating TEXT NOT NULL CHECK(rating IN ('bronze','silver','gold','platinum')),
  sha256 TEXT NOT NULL,
  arch TEXT NOT NULL,
  wine_version TEXT NOT NULL,
  win_version TEXT NOT NULL,
  runtime_verbs TEXT NOT NULL CHECK(json_valid(runtime_verbs)),
  reported_wine_version TEXT,
  tested_at TEXT,
  installs TEXT,
  runs TEXT,
  used_workaround TEXT,
  artifact_url TEXT,
  runtime_candidates TEXT NOT NULL CHECK(json_valid(runtime_candidates)),
  windows_candidate TEXT
);

CREATE VIEW appdb_report_bundle AS
SELECT (position-1)/5000 AS batch,json_object('format','exeharbor-winehq-appdb','schema_version',1,'reports',json_group_array(
  json_object('source_url',source_url,'product',product,'product_version',product_version,
    'rating',rating,'sha256',sha256,'arch',arch,'wine_version',wine_version,'win_version',win_version,
    'runtime_verbs',json_extract(runtime_verbs,'$.verbs'),'reported_wine_version',reported_wine_version,
    'tested_at',tested_at,'installs',installs,'runs',runs,'used_workaround',used_workaround,
    'artifact_url',artifact_url,'runtime_candidates',json(runtime_candidates),'windows_candidate',windows_candidate))) AS bundle
FROM (SELECT *,row_number() OVER (ORDER BY source_url) AS position FROM compatibility_hints)
GROUP BY batch;
