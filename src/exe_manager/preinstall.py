"""在一次性 Wine 前缀中试装并记录行为证据。"""

from __future__ import annotations

import ntpath
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .container import ContainerError, ContainerInfo, ContainerManager
from .deps import DependencyError
from .pe import sha256_file

LOADED_DLL = re.compile(r':loaddll:[^ ]+ Loaded L"([^"]+\.dll)"', re.IGNORECASE)


@dataclass
class PreinstallResult:
    status: str
    exit_code: int = -1
    duration_ms: int = 0
    diff: Dict[str, List[str]] = field(default_factory=dict)
    runtime_dlls: List[str] = field(default_factory=list)
    log_tail: str = ""


def _snapshot(prefix: Path, limit: int = 50000) -> Dict[str, Tuple[int, int]]:
    files = {}
    for root, dirs, names in os.walk(str(prefix / "drive_c")):
        dirs.sort()
        for name in sorted(names):
            path = Path(root) / name
            if path.is_symlink():
                continue
            try:
                stat = path.stat()
            except FileNotFoundError:
                continue
            files[str(path.relative_to(prefix))] = (stat.st_size, stat.st_mtime_ns)
            if len(files) >= limit:
                return files
    return files


def _registry(prefix: Path) -> Dict[str, str]:
    return {name: sha256_file(str(prefix / name))
            for name in ("system.reg", "user.reg", "userdef.reg")
            if (prefix / name).is_file()}


def _diff(before, after, registry_before, registry_after, limit=2000):
    return {
        "added": sorted(after.keys() - before.keys())[:limit],
        "removed": sorted(before.keys() - after.keys())[:limit],
        "modified": sorted(key for key in before.keys() & after.keys()
                           if before[key] != after[key])[:limit],
        "registry_changed": sorted(key for key in registry_before.keys() | registry_after.keys()
                                   if registry_before.get(key) != registry_after.get(key)),
    }


def preinstall(exe_path: str, installer: str, args: Sequence[str],
               manager: ContainerManager, arch: str, win_version: str,
               verbs: Sequence[str], timeout: int = 900,
               run_install: Optional[Callable[[ContainerInfo], subprocess.CompletedProcess]] = None
               ) -> PreinstallResult:
    temp_root = manager.paths.cache / "preinstall"
    temp_root.mkdir(parents=True, exist_ok=True)
    prefix = Path(tempfile.mkdtemp(prefix="trial-", dir=str(temp_root)))
    container = ContainerInfo(0, "", win_version, arch, prefix, "temporary")
    started = time.monotonic()
    result = PreinstallResult(status="failed")
    try:
        manager.initialize_prefix(prefix, arch, win_version)
        manager.install_verbs(container, verbs, timeout=timeout)
        before = _snapshot(prefix)
        registry_before = _registry(prefix)
        completed = run_install(container) if run_install else manager.run_exe(
            container, exe_path, args=args, timeout=timeout, installer=installer, trace_dlls=True)
        manager.kill(container)
        result.exit_code = completed.returncode
        result.status = "ok" if completed.returncode == 0 else "failed"
        result.log_tail = (completed.stdout + completed.stderr)[-2000:]
        result.runtime_dlls = sorted({ntpath.basename(match).lower()
                                      for match in LOADED_DLL.findall(completed.stderr)})
        result.diff = _diff(before, _snapshot(prefix), registry_before, _registry(prefix))
    except subprocess.TimeoutExpired:
        result.status = "timeout"
        result.log_tail = "预安装超时（%s 秒）" % timeout
    except (ContainerError, DependencyError, OSError) as exc:
        result.log_tail = str(exc)
    finally:
        manager.kill(container)
        shutil.rmtree(str(prefix), ignore_errors=True)
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result
