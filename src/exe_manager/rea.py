"""REA（rea-agents）CLI 适配层。

REA 未安装或调用失败时返回 None，由 analyzer 的规则引擎兜底。
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Optional

from .config import Paths

RUNTIME_DIR = "analysis-runtime"
RUNTIME_CLI = "npm/node_modules/.bin/rea"


class REAError(RuntimeError):
    pass


def find_rea() -> Optional[str]:
    override = os.environ.get("EXE_MANAGER_REA")
    if override:
        return shutil.which(override)
    managed = Paths.default().root / RUNTIME_DIR / RUNTIME_CLI
    return shutil.which(str(managed)) or shutil.which("rea")


def available() -> bool:
    return find_rea() is not None


def version(timeout: int = 15) -> str:
    binary = find_rea()
    if not binary:
        return ""
    try:
        completed = subprocess.run(
            [binary, "--version"], capture_output=True, text=True,
            timeout=timeout, env=_env(binary),
        )
        return (completed.stdout or completed.stderr).strip().splitlines()[0]
    except Exception:
        return ""


def runtime_env(runtime: Path) -> Dict[str, str]:
    settings = json.loads((runtime / "runtime.json").read_text(encoding="utf-8"))
    env = dict(os.environ, NO_COLOR="1", JAVA_HOME=settings["java_home"],
               GHIDRA_INSTALL_DIR=str(runtime / settings["ghidra"]))
    env["PATH"] = settings["node_bin"] + os.pathsep + env.get("PATH", "")
    env.setdefault("REA_ANALYSIS_PROVIDER", "ghidra")
    return env


def _env(binary: str) -> Dict[str, str]:
    runtime = Paths.default().root / RUNTIME_DIR
    if binary == str(runtime / RUNTIME_CLI):
        return runtime_env(runtime)
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    if env.get("GHIDRA_INSTALL_DIR"):
        env.setdefault("REA_ANALYSIS_PROVIDER", "ghidra")
    return env


def analyze(path: str, timeout: int = 600) -> Optional[Dict[str, object]]:
    """调用 `rea analyze <file> --json`，解析失败即返回 None。"""
    template = os.environ.get("EXE_MANAGER_REA_ARGS", "analyze {file} --json")
    try:
        args = shlex.split(template)
    except ValueError:
        return None
    return _invoke([arg.replace("{file}", path) for arg in args], timeout)


def inspect_pe_imports(path: str, timeout: int = 30) -> Optional[Dict[str, object]]:
    return _invoke(["inspect-pe-imports", path, "--json"], timeout)


def _invoke(args, timeout: int) -> Optional[Dict[str, object]]:
    binary = find_rea()
    if not binary:
        return None
    try:
        completed = subprocess.run(
            [binary] + args, capture_output=True, text=True,
            timeout=timeout, env=_env(binary),
        )
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        return None
    if completed.returncode != 0:
        return None
    return _extract_json(completed.stdout)


def _extract_json(text: str) -> Optional[Dict[str, object]]:
    text = (text or "").strip()
    if not text:
        return None
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except ValueError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
        return data if isinstance(data, dict) else None
    except ValueError:
        return None
