"""Persistent, single-tenant artifacts and installation fingerprints."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from . import analyzer, fingerprint, local_deps
from .pe import sha256_file


ARTIFACT_CAPABILITY = "artifacts:download"
FINGERPRINT_CAPABILITY = "fingerprints:install"
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}")
SCHEMA = """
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
"""


class CatalogError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def require_sha(value) -> str:
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise CatalogError("invalid_digest")
    return value


def safe_name(name: str) -> bool:
    return (isinstance(name, str) and 0 < len(name) <= 160
            and Path(name).suffix.lower() in local_deps.EXTENSIONS
            and all(char.isprintable() and char not in '\\/:*?"<>|' for char in name)
            and not local_deps.RESERVED_NAMES.fullmatch(name.split(".", 1)[0].rstrip(" ")))


def fingerprint_key(data) -> tuple:
    if not isinstance(data, dict):
        raise CatalogError("invalid_fingerprint")
    environment = data.get("environment")
    if (not isinstance(environment, dict) or set(environment) != {"arch", "win_version", "wine"}
            or environment["arch"] not in ("x86", "x64")
            or environment["win_version"] not in ("win7", "win10", "win11")
            or not isinstance(environment["wine"], str) or not 0 < len(environment["wine"]) <= 100
            or not environment["wine"].isprintable()):
        raise CatalogError("invalid_environment")
    return require_sha(data.get("sha256")), require_sha(data.get("key_hash")), fingerprint.digest_json(environment)


def plan_summary(plan: dict) -> dict:
    return {
        "installer": plan["installer"], "framework": plan["framework"],
        "dependencies": sorted({dep["name"] for dep in plan["dependencies"]
                                if dep["name"] in analyzer.WINETRICKS_VERBS}),
    }


def validated_summary(value) -> dict:
    if (not isinstance(value, dict) or set(value) != {"installer", "framework", "dependencies"}
            or not all(isinstance(value[key], str) and len(value[key]) <= 80
                       and value[key].isprintable() for key in ("installer", "framework"))
            or not isinstance(value["dependencies"], list) or len(value["dependencies"]) > 32
            or not all(isinstance(item, str) and item in analyzer.WINETRICKS_VERBS
                       for item in value["dependencies"])):
        raise CatalogError("invalid_summary")
    return dict(value, dependencies=sorted(set(value["dependencies"])))


class Catalog:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.files = root / "published"
        self.files.mkdir(mode=0o700, exist_ok=True)
        self.database = root / "catalog.db"
        self.database.touch(mode=0o600, exist_ok=True)
        with closing(self.connect()) as db:
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(str(self.database), timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def audit(db, action: str, target: str, result: str) -> None:
        db.execute("INSERT INTO audit (action,target,result,created_at) VALUES (?,?,?,?)",
                   (action, target, result, time.time()))

    def publish(self, path: Path, *, trial: bool = False) -> dict:
        if not safe_name(path.name) or (trial and path.suffix.lower() not in (".exe", ".msi")):
            raise CatalogError("invalid_artifact_name")
        if not path.is_file() or not 0 < path.stat().st_size <= MAX_ARTIFACT_BYTES:
            raise CatalogError("artifact_size_limit", 413)
        with tempfile.TemporaryDirectory(prefix=".staging-", dir=self.files) as directory:
            stage = Path(directory) / "data"
            dep = local_deps.inspect(str(path), stage, max_bytes=MAX_ARTIFACT_BYTES)
            final = self.files / dep.sha256
            with closing(self.connect()) as db, db:
                db.execute(
                    "INSERT OR IGNORE INTO artifacts (sha256,name,kind,arch,size,trial) VALUES (?,?,?,?,?,?)",
                    (dep.sha256, path.name, dep.kind, dep.arch, dep.size, int(trial)),
                )
                record = db.execute("SELECT * FROM artifacts WHERE sha256=?", (dep.sha256,)).fetchone()
                if bool(record["trial"]) != trial or record["kind"] != dep.kind:
                    raise CatalogError("artifact_purpose_conflict", 409)
                if not final.is_file() or final.is_symlink() or sha256_file(str(final)) != dep.sha256:
                    stage.chmod(0o400)
                    os.replace(stage, final)
                self.audit(db, "artifact.publish", dep.sha256, "ok")
                return self._manifest(record)

    @staticmethod
    def _manifest(row) -> dict:
        return {key: row[key] for key in ("name", "sha256", "kind", "arch", "size")}

    def artifact(self, sha: str, *, trial: bool = False) -> tuple:
        require_sha(sha)
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM artifacts WHERE sha256=? AND trial=?", (sha, int(trial))).fetchone()
        if row is None:
            raise CatalogError("artifact_missing", 404)
        file = self.files / sha
        if file.is_symlink() or not file.is_file() or file.stat().st_size != row["size"]:
            raise CatalogError("artifact_unavailable", 503)
        return self._manifest(row), file

    def record_download(self, sha: str) -> None:
        with closing(self.connect()) as db, db:
            self.audit(db, "artifact.download", sha, "ok")

    def write_fingerprint(self, data: dict) -> dict:
        sha, structure, environment = fingerprint_key(data)
        plan = validated_summary(data.get("plan"))
        if data.get("installed") is not True:
            raise CatalogError("successful_install_required")
        digest = fingerprint.digest_json(plan)
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT OR IGNORE INTO fingerprints (sha256,key_hash,environment,plan_hash,plan_json,created_at) "
                "VALUES (?,?,?,?,?,?)", (sha, structure, environment, digest, json.dumps(plan), time.time()),
            )
            row = db.execute(
                "SELECT id,key_hash FROM fingerprints WHERE sha256=? AND environment=? AND plan_hash=?",
                (sha, environment, digest),
            ).fetchone()
            if row["key_hash"] != structure:
                raise CatalogError("fingerprint_conflict", 409)
            self.audit(db, "fingerprint.publish", sha, "ok")
            return {"fingerprint_id": row["id"]}

    def query_fingerprint(self, data: dict) -> dict:
        sha, structure, environment = fingerprint_key(data)
        with closing(self.connect()) as db, db:
            rows = db.execute(
                "SELECT * FROM fingerprints WHERE sha256=? AND environment=? ORDER BY id DESC LIMIT 2",
                (sha, environment),
            ).fetchall()
            hit = "sha256"
            if not rows:
                rows = db.execute(
                    "SELECT *, MAX(id) FROM fingerprints WHERE key_hash=? AND environment=? "
                    "GROUP BY plan_hash ORDER BY MAX(id) DESC LIMIT 2",
                    (structure, environment),
                ).fetchall()
                hit = "key_hash"
            if not rows:
                result = {"hit": "miss"}
            elif len(rows) > 1 and rows[0]["plan_hash"] != rows[1]["plan_hash"]:
                result = {"hit": "conflict"}
            else:
                row = rows[0]
                result = {"hit": hit, "fingerprint_id": row["id"], "plan": json.loads(row["plan_json"])}
            self.audit(db, "fingerprint.query", sha, result["hit"])
            return result
