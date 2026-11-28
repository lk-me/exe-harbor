"""一次性容器预安装：快照 diff 采集真实文件变化（v0 可选步骤）。"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .pe import sha256_file


@dataclass
class PreinstallResult:
    status: str
    exit_code: int = -1
    duration_ms: int = 0
    diff: Dict[str, List[str]] = field(default_factory=dict)
    log_tail: str = ""


def _snapshot(prefix: Path, limit: int = 50000) -> List[str]:
    files: List[str] = []
    drive_c = prefix / "drive_c"
    if not drive_c.is_dir():
        return files
    for root, _dirs, names in os.walk(str(drive_c)):
        for name in names:
            path = os.path.join(root, name)
            files.append(os.path.relpath(path, str(prefix)))
            if len(files) >= limit:
                return files
    return files


def _diff(before: List[str], after: List[str], limit: int = 2000) -> Dict[str, List[str]]:
    before_set, after_set = set(before), set(after)
    added = sorted(after_set - before_set)[:limit]
    removed = sorted(before_set - after_set)[:limit]
    return {"added": added, "removed": removed}


def preinstall(exe_path: str, installer: str, silent_args: str,
               paths, timeout: int = 900, keep: bool = False,
               arch: str = "x64", win_version: str = "win10") -> PreinstallResult:
    if not silent_args:
        return PreinstallResult(status="skipped", log_tail="无静默参数，跳过自动预安装")
    if not shutil.which("wine"):
        return PreinstallResult(status="skipped", log_tail="未找到 wine")

    digest = sha256_file(exe_path)[:12]
    prefix = paths.cache / "preinstall" / ("%s-%d" % (digest, int(time.time())))
    prefix.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["WINEPREFIX"] = str(prefix)
    env["WINEDEBUG"] = "-all"
    if arch == "x86":
        env["WINEARCH"] = "win32"

    started = time.time()
    try:
        subprocess.run(["wineboot", "--init"], env=env, capture_output=True,
                       timeout=600)
        subprocess.run(
            ["wine", "reg", "add", r"HKCU\Software\Wine", "/v", "Version",
             "/d", win_version, "/f"],
            env=env, capture_output=True, timeout=120,
        )
        before = _snapshot(prefix)
        argv = ["wine"]
        if installer == "msi":
            argv += ["msiexec", "/i", exe_path]
        else:
            argv.append(exe_path)
        argv += silent_args.split()
        try:
            completed = subprocess.run(argv, env=env, capture_output=True,
                                       text=True, timeout=timeout)
            exit_code = completed.returncode
            output = (completed.stdout or "") + (completed.stderr or "")
            status = "ok" if exit_code == 0 else "failed"
        except subprocess.TimeoutExpired:
            subprocess.run(["wineserver", "-k"], env=env, capture_output=True,
                           timeout=60)
            exit_code = -1
            output = "timeout"
            status = "timeout"
        after = _snapshot(prefix)
        return PreinstallResult(
            status=status, exit_code=exit_code,
            duration_ms=int((time.time() - started) * 1000),
            diff=_diff(before, after), log_tail=output[-2000:],
        )
    finally:
        if not keep:
            subprocess.run(["wineserver", "-k"], env=env, capture_output=True,
                           timeout=60)
            shutil.rmtree(str(prefix), ignore_errors=True)
