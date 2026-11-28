"""REA（rea-agents）CLI 适配层。

REA 未安装或调用失败时返回 None，由 analyzer 的规则引擎兜底。
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from typing import Dict, Optional


class REAError(RuntimeError):
    pass


def find_rea() -> Optional[str]:
    return os.environ.get("EXE_MANAGER_REA") or shutil.which("rea")


def available() -> bool:
    return find_rea() is not None


def version(timeout: int = 15) -> str:
    binary = find_rea()
    if not binary:
        return ""
    try:
        completed = subprocess.run(
            [binary, "--version"], capture_output=True, text=True,
            timeout=timeout, env=_env(),
        )
        return (completed.stdout or completed.stderr).strip().splitlines()[0]
    except Exception:
        return ""


def _env() -> Dict[str, str]:
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    return env


def analyze(path: str, timeout: int = 600) -> Optional[Dict[str, object]]:
    """调用 `rea analyze <file> --json`，解析失败即返回 None。"""
    binary = find_rea()
    if not binary:
        return None
    try:
        template = os.environ.get("EXE_MANAGER_REA_ARGS", "analyze {file} --json")
        args = [arg.replace("{file}", path) for arg in shlex.split(template)]
        completed = subprocess.run(
            [binary] + args, capture_output=True, text=True,
            timeout=timeout, env=_env(),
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
