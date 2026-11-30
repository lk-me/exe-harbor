"""Read local audit records and export them with the manager's runtime logs."""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import stat
import tempfile
from contextlib import closing
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


RECENT_AUDIT_LIMIT = 200
LOG_NAMES = ("container.log", "launch.log", "open.log")


def audit_records(db_path: Path, limit: int = -1):
    """Yield a read-only SQLite snapshot with the newest records first."""
    try:
        db_path.stat()
    except FileNotFoundError:
        return
    uri = db_path.absolute().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, action, target, detail_json, result, created_at "
            "FROM audit ORDER BY id DESC LIMIT ?", (limit,),
        )
        for row in rows:
            entry = dict(row)
            detail = entry.pop("detail_json")
            try:
                entry["detail"] = json.loads(detail) if detail else {}
            except (TypeError, ValueError):
                entry["detail"] = detail
            yield entry


def _copy_logs(log_dir: Path, archive: ZipFile) -> None:
    try:
        directory = os.open(log_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        for name in LOG_NAMES:
            try:
                handle = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                                 dir_fd=directory)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ELOOP):
                    continue
                raise
            try:
                info = os.fstat(handle)
                if not stat.S_ISREG(info.st_mode):
                    continue
                with os.fdopen(handle, "rb", closefd=False) as source, \
                        archive.open("logs/" + name, "w", force_zip64=True) as target:
                    remaining = info.st_size
                    while remaining:
                        block = source.read(min(remaining, 64 * 1024))
                        if not block:
                            break
                        target.write(block)
                        remaining -= len(block)
            finally:
                os.close(handle)
    finally:
        os.close(directory)


def export_logs(paths, destination: Path, overwrite: bool = False) -> None:
    """Publish only a complete ZIP archive in the selected destination."""
    if destination.suffix.lower() != ".zip":
        raise ValueError("导出文件须使用 .zip 扩展名。")
    with tempfile.NamedTemporaryFile(prefix=".exeharbor-logs-", dir=destination.parent,
                                     delete=False) as output:
        temporary = output.name
        try:
            with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
                with archive.open("audit.json", "w", force_zip64=True) as target:
                    target.write(b"[")
                    separator = b"\n"
                    with closing(audit_records(paths.db_path)) as records:
                        for entry in records:
                            target.write(separator)
                            target.write(json.dumps(entry, ensure_ascii=False).encode("utf-8"))
                            separator = b",\n"
                    target.write(b"\n]\n")
                _copy_logs(paths.logs, archive)
            output.close()
            if overwrite:
                os.replace(temporary, destination)
            else:
                os.link(temporary, destination)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
