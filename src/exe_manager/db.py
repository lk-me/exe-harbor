"""SQLite 存储层（schema v1）。"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS binaries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sha256 TEXT NOT NULL UNIQUE,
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
  path TEXT,
  raw_json TEXT,
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_binaries_key_hash ON binaries(key_hash);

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
  UNIQUE(appid, win_version, arch)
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
  source_exe TEXT
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  target TEXT,
  detail_json TEXT,
  result TEXT,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);
"""


def _now() -> float:
    return time.time()


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)
        self.conn.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ---------- 二进制与分析 ----------

    def upsert_binary(self, record: Dict[str, object]) -> int:
        fields = (
            "sha256", "size", "file_type", "pe_machine", "pe_subsystem",
            "pe_timestamp", "entry_point", "sections_json", "imports_hash",
            "resources_hash", "overlay_json", "authenticode",
            "compression_format", "framework", "installer", "arch",
            "key_hash", "path", "raw_json",
        )
        values = [record.get(name) for name in fields]
        values.append(_now())
        placeholders = ", ".join(["?"] * (len(fields) + 1))
        updates = ", ".join("%s=excluded.%s" % (name, name) for name in fields)
        with self.conn:
            self.conn.execute(
                "INSERT INTO binaries (%s, created_at) VALUES (%s) "
                "ON CONFLICT(sha256) DO UPDATE SET %s"
                % (", ".join(fields), placeholders, updates),
                values,
            )
        row = self.conn.execute(
            "SELECT id FROM binaries WHERE sha256 = ?", (record["sha256"],)
        ).fetchone()
        return int(row["id"])

    def get_binary(self, sha256: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM binaries WHERE sha256 = ?", (sha256,)
        ).fetchone()

    def save_analysis(self, binary_id: int, backend: str, result: Dict[str, object],
                      confidence: float = 0.0, model: str = "",
                      prompt_version: str = "v1", duration_ms: int = 0) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "INSERT INTO analyses (binary_id, backend, model, prompt_version, "
                "result_json, confidence, duration_ms, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (binary_id, backend, model, prompt_version,
                 json.dumps(result, ensure_ascii=False), confidence,
                 duration_ms, _now()),
            )
        return int(cursor.lastrowid)

    def latest_analysis(self, binary_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM analyses WHERE binary_id = ? ORDER BY id DESC LIMIT 1",
            (binary_id,),
        ).fetchone()

    # ---------- 依赖计划 ----------

    def save_plan(self, binary_id: int, windows_version: str, arch: str,
                  plan: Dict[str, object], source: str = "local") -> int:
        with self.conn:
            cursor = self.conn.execute(
                "INSERT INTO plans (binary_id, windows_version, arch, plan_json, "
                "source, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (binary_id, windows_version, arch,
                 json.dumps(plan, ensure_ascii=False), source, _now()),
            )
        return int(cursor.lastrowid)

    def latest_plan(self, binary_id: int, windows_version: Optional[str] = None,
                    arch: Optional[str] = None,
                    remote_source: Optional[str] = None) -> Optional[Dict[str, object]]:
        sql = "SELECT * FROM plans WHERE binary_id = ?"
        params: List[object] = [binary_id]
        if windows_version:
            sql += " AND windows_version = ?"
            params.append(windows_version)
        if arch:
            sql += " AND arch = ?"
            params.append(arch)
        if remote_source is None:
            sql += " AND COALESCE(source, '') NOT LIKE 'remote:%'"
        else:
            sql += " AND source = ?"
            params.append(remote_source)
        sql += " ORDER BY id DESC LIMIT 1"
        row = self.conn.execute(sql, params).fetchone()
        return self._read_plan(row) if row else None

    def reviewed_plan(self, plan_id: int, binary_id: int, windows_version: str
                      ) -> Optional[Dict[str, object]]:
        row = self.conn.execute(
            "SELECT * FROM plans WHERE id = ? AND binary_id = ? AND windows_version = ?",
            (plan_id, binary_id, windows_version),
        ).fetchone()
        return self._read_plan(row) if row else None

    def latest_similar_plan(self, binary_id: int, windows_version: str, arch: str
                            ) -> Optional[Tuple[int, Dict[str, object]]]:
        row = self.conn.execute(
            "SELECT p.* FROM binaries AS sample "
            "JOIN binaries AS previous ON previous.key_hash = sample.key_hash "
            "AND previous.id <> sample.id AND previous.file_type = sample.file_type "
            "AND previous.installer = sample.installer AND previous.framework = sample.framework "
            "JOIN plans AS p ON p.binary_id = previous.id "
            "WHERE sample.id = ? AND p.windows_version = ? AND p.arch = ? "
            "ORDER BY p.id DESC LIMIT 1",
            (binary_id, windows_version, arch),
        ).fetchone()
        if not row:
            return None
        return int(row["binary_id"]), self._read_plan(row)

    @staticmethod
    def _read_plan(row: sqlite3.Row) -> Dict[str, object]:
        plan = json.loads(row["plan_json"])
        plan["_plan_id"] = row["id"]
        plan["_created_at"] = row["created_at"]
        plan["_source"] = row["source"]
        return plan

    # ---------- 容器 ----------

    def get_container(self, appid: str, win_version: str,
                      arch: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM containers WHERE appid = ? AND win_version = ? "
            "AND arch = ?", (appid, win_version, arch),
        ).fetchone()

    def containers_for(self, appid: str) -> List[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM containers WHERE appid = ? ORDER BY id DESC", (appid,)
        ).fetchall()

    def upsert_container(self, appid: str, win_version: str, arch: str,
                         path: str, wine_version: str = "",
                         status: str = "ready", reason: str = "") -> int:
        with self.conn:
            self.conn.execute(
                "INSERT INTO containers (appid, win_version, arch, path, "
                "wine_version, status, created_at, reason) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(appid, win_version, arch) DO UPDATE SET "
                "path=excluded.path, wine_version=excluded.wine_version, "
                "status=excluded.status, reason=excluded.reason",
                (appid, win_version, arch, path, wine_version, status, _now(), reason),
            )
        row = self.get_container(appid, win_version, arch)
        return int(row["id"])

    def set_container_status(self, container_id: int, status: str) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE containers SET status = ? WHERE id = ?", (status, container_id)
            )

    def get_container_by_id(self, container_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM containers WHERE id = ?", (container_id,)
        ).fetchone()

    def list_containers(self) -> List[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM containers ORDER BY id").fetchall()

    def delete_container(self, container_id: int) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM containers WHERE id = ?", (container_id,))

    # ---------- 已安装程序 ----------

    def get_app(self, appid: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM apps WHERE appid = ?", (appid,)
        ).fetchone()

    def get_app_by_sha(self, sha256: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM apps WHERE exe_sha256 = ? ORDER BY id DESC LIMIT 1",
            (sha256,),
        ).fetchone()

    def find_app(self, key: str) -> Optional[sqlite3.Row]:
        row = self.get_app(key)
        if row:
            return row
        return self.conn.execute(
            "SELECT * FROM apps WHERE name = ? OR appid LIKE ? "
            "ORDER BY id DESC LIMIT 1", (key, "%" + key + "%"),
        ).fetchone()

    def list_apps(self, container_id: Optional[int] = None) -> List[sqlite3.Row]:
        if container_id is not None:
            return self.conn.execute("SELECT * FROM apps WHERE container_id = ? ORDER BY id DESC",
                                     (container_id,)).fetchall()
        return self.conn.execute("SELECT * FROM apps ORDER BY id DESC").fetchall()

    def add_app(self, appid: str, name: str, exe_sha256: str, container_id: int,
                install_dir: str = "", entry: str = "", desktop_file: str = "",
                source_exe: str = "") -> int:
        with self.conn:
            self.conn.execute(
                "INSERT INTO apps (appid, name, exe_sha256, container_id, "
                "install_dir, entry, desktop_file, installed_at, source_exe) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(appid) DO UPDATE SET name=excluded.name, "
                "exe_sha256=excluded.exe_sha256, container_id=excluded.container_id, "
                "install_dir=excluded.install_dir, entry=excluded.entry, "
                "desktop_file=excluded.desktop_file, source_exe=excluded.source_exe",
                (appid, name, exe_sha256, container_id, install_dir, entry,
                 desktop_file, _now(), source_exe),
            )
        return int(self.get_app(appid)["id"])

    def delete_app(self, appid: str, purge_container_id: Optional[int] = None) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM apps WHERE appid = ?", (appid,))
            if purge_container_id is not None:
                self.conn.execute("DELETE FROM containers WHERE id = ?", (purge_container_id,))

    # ---------- 指纹原型 ----------

    def upsert_prototype(self, key: str, taxonomy: Dict[str, object],
                         signature_hash: str, plan: Dict[str, object],
                         confidence: float) -> int:
        with self.conn:
            self.conn.execute(
                "INSERT INTO prototypes (proto_key, taxonomy_json, signature_hash, "
                "plan_json, confidence, sample_count, success_count, fail_count, "
                "status, version, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 1, 0, 0, 'provisional', 1, ?) "
                "ON CONFLICT(proto_key) DO UPDATE SET "
                "sample_count = prototypes.sample_count + 1, "
                "confidence = excluded.confidence, "
                "signature_hash = excluded.signature_hash, "
                "updated_at = excluded.updated_at",
                (key, json.dumps(taxonomy, ensure_ascii=False), signature_hash,
                 json.dumps(plan, ensure_ascii=False), confidence, _now()),
            )
        row = self.conn.execute(
            "SELECT id FROM prototypes WHERE proto_key = ?", (key,)
        ).fetchone()
        return int(row["id"])

    def add_prototype_member(self, prototype_id: int, binary_id: int,
                             similarity_value: float, outcome: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO prototype_members (prototype_id, binary_id, similarity, "
                "outcome, created_at) VALUES (?, ?, ?, ?, ?)",
                (prototype_id, binary_id, similarity_value, outcome, _now()),
            )

    def remember_dep_artifact(self, artifact: dict, local_path: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO dep_artifacts (sha256, name, kind, arch, local_path, size, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(sha256) DO UPDATE SET local_path=excluded.local_path",
                (artifact["sha256"], artifact["name"], artifact["kind"], artifact["arch"],
                 local_path, artifact["size"], _now()),
            )

    # ---------- 审计与设置 ----------

    def audit(self, action: str, target: str = "",
              detail: Optional[Dict[str, object]] = None,
              result: str = "ok") -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO audit (action, target, detail_json, result, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (action, target, json.dumps(detail or {}, ensure_ascii=False),
                 result, _now()),
            )

    def installed_plan_id(self, appid: str) -> Optional[int]:
        row = self.conn.execute(
            "SELECT detail_json FROM audit WHERE action='app.install' AND target=? AND result='ok' "
            "ORDER BY id DESC LIMIT 1", (appid,),
        ).fetchone()
        return json.loads(row[0]).get("plan_id") if row else None

    def set_setting(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self.conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row else default

    def get_preinstall(self, binary_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM preinstalls WHERE binary_id = ? ORDER BY id DESC LIMIT 1",
            (binary_id,),
        ).fetchone()

    def save_preinstall(self, binary_id: int, container_id: Optional[int],
                        diff: Dict[str, object], exit_code: int,
                        duration_ms: int, result: str,
                        runtime_dlls: Optional[List[str]] = None) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "INSERT INTO preinstalls (binary_id, container_id, diff_json, "
                "runtime_dlls_json, exit_code, duration_ms, result, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (binary_id, container_id,
                 json.dumps(diff, ensure_ascii=False),
                 json.dumps(runtime_dlls or [], ensure_ascii=False),
                 exit_code, duration_ms, result, _now()),
            )
        return int(cursor.lastrowid)
