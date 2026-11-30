"""Single-tenant, isolated trials of operator-approved installer artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from . import analyzer, deps, fingerprint, preinstall
from .config import Paths
from .container import ContainerManager
from .db import Database
from .pe import sha256_file
from .remote_catalog import CatalogError, fingerprint_key, require_sha


CAPABILITY = "trial:approved-installers"
SCHEMA = """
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
"""
IDENTIFIER = re.compile(r"[0-9a-f]{32}")
MAX_ACTIVE = 2
TRIAL_TIMEOUT = 95


def _spec(data) -> dict:
    if not isinstance(data, dict) or set(data) != {"sha256", "environment", "installer", "args"}:
        raise CatalogError("invalid_trial")
    sha = require_sha(data["sha256"])
    fingerprint_key({"sha256": sha, "key_hash": sha, "environment": data["environment"]})
    installer, args = data["installer"], data["args"]
    if (not isinstance(installer, str) or installer not in analyzer.INSTALLER_SILENT_ARGS
            or args != analyzer.INSTALLER_SILENT_ARGS[installer].split()):
        raise CatalogError("unsupported_silent_profile")
    return data


class Trials:
    def __init__(self, catalog):
        self.catalog = catalog
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.xvfb = shutil.which("Xvfb")
        with closing(catalog.connect()) as db, db:
            db.executescript(SCHEMA)
            db.execute("UPDATE jobs SET status='failed' WHERE status IN ('queued','running')")

    @property
    def enabled(self) -> bool:
        return bool(self.xvfb and all(shutil.which(name) for name in ("bwrap", "prlimit", "wine")))

    def close(self) -> None:
        self.pool.shutdown(wait=True)

    def enqueue(self, request) -> dict:
        if not self.enabled:
            raise CatalogError("trial_worker_unavailable", 503)
        spec = _spec(request)
        manifest, path = self.catalog.artifact(spec["sha256"], trial=True)
        if manifest["arch"] not in ("unknown", spec["environment"]["arch"]):
            raise CatalogError("installer_arch_mismatch")
        digest = fingerprint.digest_json(spec)
        with closing(self.catalog.connect()) as db, db:
            db.execute("DELETE FROM jobs WHERE created_at < ? AND status NOT IN ('queued','running')",
                       (time.time() - 86400,))
            prior = db.execute(
                "SELECT id FROM jobs WHERE spec_hash=? AND status IN ('queued','running','ok') "
                "ORDER BY created_at DESC LIMIT 1", (digest,),
            ).fetchone()
            if prior:
                return {"job_id": prior["id"]}
            active = db.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
            recent = db.execute("SELECT count(*) FROM jobs WHERE created_at >= ?", (time.time() - 3600,)).fetchone()[0]
            if active >= MAX_ACTIVE or recent >= 20:
                raise CatalogError("trial_quota", 429)
            job = uuid.uuid4().hex
            db.execute("INSERT INTO jobs VALUES (?,?,?,NULL,?)", (job, digest, "queued", time.time()))
            self.catalog.audit(db, "trial.enqueue", job, "ok")
        self.pool.submit(self._run, job, path, manifest["kind"], spec)
        return {"job_id": job}

    def _run(self, job, path, extension, spec):
        with closing(self.catalog.connect()) as db, db:
            db.execute("UPDATE jobs SET status='running' WHERE id=?", (job,))
        try:
            if sha256_file(str(path)) != spec["sha256"]:
                raise CatalogError("installer_hash_mismatch")
            report = sandbox(path, extension, spec, self.xvfb)
        except subprocess.CalledProcessError as exc:
            diagnostic = (exc.stderr or b"").decode("utf-8", errors="replace").strip().splitlines()
            if diagnostic:
                print("Isolated trial process: " + diagnostic[-1][:240], file=sys.stderr, flush=True)
            report = {"status": "failed", "reason": "isolated_trial_failed"}
        except (OSError, ValueError, subprocess.SubprocessError):
            report = {"status": "failed", "reason": "isolated_trial_failed"}
        status = "ok" if report.get("status") == "ok" else "failed"
        with closing(self.catalog.connect()) as db, db:
            db.execute("UPDATE jobs SET status=?,report=? WHERE id=?", (status, json.dumps(report), job))
            self.catalog.audit(db, "trial.finished", job, status)

    def job(self, job: str) -> dict:
        if not IDENTIFIER.fullmatch(job):
            raise CatalogError("invalid_job")
        with closing(self.catalog.connect()) as db:
            row = db.execute("SELECT status,report FROM jobs WHERE id=?", (job,)).fetchone()
        if not row:
            raise CatalogError("job_missing", 404)
        return {"job_id": job, "status": row["status"],
                "report": json.loads(row["report"]) if row["report"] else None}

    def approve(self, request: dict) -> dict:
        if not isinstance(request, dict):
            raise CatalogError("invalid_plan")
        subject = self._subject(request)
        if request.get("artifacts") != [] or request.get("verbs") != []:
            return {"decision": "need_review", "reason": "dependencies_not_trialed"}
        spec = _spec(request.get("trial"))
        with closing(self.catalog.connect()) as db, db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (request.get("job_id"),)).fetchone()
            if (not row or row["status"] != "ok" or row["created_at"] < time.time() - 86400
                    or row["spec_hash"] != fingerprint.digest_json(spec)):
                return {"decision": "deny", "reason": "matching_trial_required"}
            report = json.loads(row["report"])
            if report.get("risk_flags"):
                return {"decision": "need_review", "reason": "trial_risk_flags"}
            token = secrets.token_hex(32)
            expires = time.time() + 300
            db.execute("DELETE FROM approvals WHERE expires_at < ?", (time.time(),))
            db.execute("INSERT INTO approvals VALUES (?,?,?)", (self._token_hash(token), subject, expires))
            self.catalog.audit(db, "plan.approve", request["job_id"], "allow")
        return {"decision": "allow", "approval_token": token, "expires_at": expires}

    def consume(self, request: dict) -> dict:
        if not isinstance(request, dict):
            raise CatalogError("invalid_plan")
        token = require_sha(request.get("approval_token"))
        subject = self._subject(request)
        with closing(self.catalog.connect()) as db, db:
            consumed = db.execute(
                "DELETE FROM approvals WHERE token_hash=? AND subject=? AND expires_at>=?",
                (self._token_hash(token), subject, time.time()),
            ).rowcount == 1
            self.catalog.audit(db, "plan.consume", request["job_id"], "ok" if consumed else "deny")
        return {"consumed": consumed}

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    @staticmethod
    def _subject(request: dict) -> str:
        job = request.get("job_id")
        if not isinstance(job, str) or not IDENTIFIER.fullmatch(job):
            raise CatalogError("invalid_job")
        return fingerprint.digest_json({
            "job_id": job, "trial": _spec(request.get("trial")),
            "plan_hash": require_sha(request.get("plan_hash")),
            "verbs": request.get("verbs"), "artifacts": request.get("artifacts"),
        })


def sandbox(path: Path, extension: str, spec: dict, xvfb: str) -> dict:
    """Run with private namespaces, budgeted tmpfs, and no writable host mounts."""
    argv = [
        "prlimit", "--cpu=60", "--fsize=268435456", "--nofile=256", "--nproc=384", "--",
        "bwrap", "--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
        "--disable-userns", "--die-with-parent", "--new-session", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64", "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/fonts", "/etc/fonts",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives", "--dev", "/dev", "--proc", "/proc",
        "--size", str(64 * 1024 * 1024), "--tmpfs", "/tmp",
        "--size", str(1536 * 1024 * 1024), "--tmpfs", "/work",
        "--dir", "/work/home", "--dir", "/work/run", "--dir", "/dev/shm", "--chdir", "/work",
        "--ro-bind", str(Path(__file__).resolve().parent), "/opt/exe_manager",
        "--ro-bind", str(Path(xvfb).resolve()), "/opt/harbor-xvfb",
        "--ro-bind", str(path), "/input/setup." + extension,
        "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/work/home",
        "--setenv", "USER", "harbor", "--setenv", "LOGNAME", "harbor",
        "--setenv", "XDG_RUNTIME_DIR", "/work/run", "--setenv", "PYTHONPATH", "/opt",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1", "--setenv", "LANG", "C.UTF-8",
        "--setenv", "WINEDLLOVERRIDES", "mscoree,mshtml,winemenubuilder.exe=",
        "/usr/bin/python3", "-m", "exe_manager.remote_trial",
        "/input/setup." + extension, json.dumps(spec),
    ]
    completed = subprocess.run(argv, capture_output=True, check=True, timeout=TRIAL_TIMEOUT)
    report = json.loads(completed.stdout)
    if report.get("status") != "ok" and completed.stderr:
        print("Isolated trial process: " + completed.stderr.decode("utf-8", errors="replace")[-240:].strip(),
              file=sys.stderr, flush=True)
    return report


def _worker(file: str, spec: dict) -> dict:
    environment = spec["environment"]
    root = Path("/work")
    paths = Paths(root / "data", root / "cache", root / "config")
    paths.ensure()
    (root / "run").chmod(0o700)
    with closing(Database(paths.db_path)) as db:
        manager = ContainerManager(paths, db)
        analysis = analyzer.analyze(file, use_rea=False)
        if manager.wine_version != environment["wine"]:
            return {"status": "failed", "reason": "wine_version_mismatch"}
        if (analysis.sha256 != spec["sha256"] or analysis.installer != spec["installer"]
                or analysis.kind != "installer" or (analysis.arch not in ("unknown", environment["arch"]))
                or deps.runtime_command(analysis.plan(), file) != spec["args"]):
            return {"status": "failed", "reason": "installer_or_environment_mismatch"}
        with os.fdopen(_start_display(), "r") as display:
            number = display.readline().strip() if select.select([display], [], [], 10)[0] else ""
            if not number.isdigit():
                return {"status": "failed", "reason": "display_unavailable"}
        os.environ["DISPLAY"] = ":" + number
        outcome = preinstall.preinstall(file, analysis.installer, spec["args"], manager,
                                        environment["arch"], environment["win_version"], [], timeout=50)
        if outcome.status != "ok" and outcome.log_tail:
            print(outcome.log_tail[-240:], file=sys.stderr)
        changed = outcome.diff.get("added", []) + outcome.diff.get("modified", [])
        risk_flags = []
        if any("/startup/" in name.lower() or "/system32/drivers/" in name.lower() for name in changed):
            risk_flags.append("startup_or_driver_path")
        if any(len(files) >= 2000 for files in outcome.diff.values()):
            risk_flags.append("diff_limit")
        diff = {field: [name[:96] for name in files[:8]] for field, files in outcome.diff.items()}
        return {"status": outcome.status, "exit_code": outcome.exit_code, "duration_ms": outcome.duration_ms,
                "diff": diff, "risk_flags": risk_flags}


def _start_display() -> int:
    reader, writer = os.pipe()
    try:
        subprocess.Popen(["/opt/harbor-xvfb", "-displayfd", str(writer), "-screen", "0", "800x600x24",
                          "-nolisten", "tcp", "-ac"], pass_fds=(writer,),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        os.close(reader)
        raise
    finally:
        os.close(writer)
    return reader


if __name__ == "__main__":
    print(json.dumps(_worker(sys.argv[1], _spec(json.loads(sys.argv[2])))), flush=True)
