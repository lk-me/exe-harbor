"""Provision a pinned REA/Ghidra bundle in the current user's data directory."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.request import urlopen

from . import rea
from .pe import sha256_file

REA_VERSION = "6.10.1"
GHIDRA_NAME = "ghidra_12.2_PUBLIC"
GHIDRA_URL = (
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/"
    "Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
)
GHIDRA_SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
GHIDRA_SIZE = 569712708


class SetupError(RuntimeError):
    pass


def _command(argv, *, timeout, env=None):
    try:
        result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SetupError("%s 执行失败: %s" % (Path(argv[0]).name, exc)) from exc
    if result.returncode:
        output = (result.stderr + "\n" + result.stdout).strip()[-1800:]
        raise SetupError("%s 退出码 %d: %s" % (Path(argv[0]).name, result.returncode, output))
    return result.stdout.strip()


def _prerequisites():
    node = shutil.which("node")
    npm = shutil.which("npm")
    java_home = os.environ.get("JAVA_HOME")
    javac = Path(java_home) / "bin/javac" if java_home else shutil.which("javac")
    if not node or not npm or not javac:
        raise SetupError("请准备 Node.js、npm 和 64 位 JDK 25 或更新版本。")
    node_version = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", _command([node, "--version"], timeout=10))
    if not node_version:
        raise SetupError("无法识别 Node.js 版本。")
    version = tuple(int(part) for part in node_version.groups())
    if not ((22, 23, 4) <= version < (23, 0, 0)
            or (24, 22, 1) <= version < (25, 0, 0) or version >= (26, 12, 1)):
        raise SetupError("REA %s 需要兼容的 Node.js（22.23.4+、24.22.1+ 或 26.12.1+）。"
                         % REA_VERSION)
    java_version = re.match(r"javac (\d+)", _command([str(javac), "--version"], timeout=10))
    if not java_version or int(java_version[1]) < 25:
        raise SetupError("Ghidra 12.2 需要 64 位 JDK 25 或更新版本。")
    return npm, str(Path(node).absolute().parent), str(Path(javac).resolve().parents[1])


def _unpack_ghidra(stage: Path, supplied_archive: str = "") -> str:
    archive = Path(supplied_archive).expanduser().absolute() if supplied_archive else stage / "ghidra.zip"
    if not supplied_archive:
        try:
            with urlopen(GHIDRA_URL, timeout=40) as response, archive.open("wb") as handle:
                remaining = GHIDRA_SIZE
                while remaining:
                    chunk = response.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    handle.write(chunk)
                    remaining -= len(chunk)
                if remaining or response.read(1):
                    raise SetupError("Ghidra 发布包大小与预期不符。")
        except OSError as exc:
            raise SetupError("无法下载 Ghidra 发布包: %s" % exc) from exc
    if archive.stat().st_size != GHIDRA_SIZE or sha256_file(str(archive)) != GHIDRA_SHA256:
        raise SetupError("Ghidra 发布包的 SHA-256 或文件大小不符。")
    _command(["unzip", "-q", str(archive), "-d", str(stage)], timeout=600)
    if not supplied_archive:
        archive.unlink()
    return GHIDRA_NAME


def _doctor(runtime: Path):
    executable = runtime / rea.RUNTIME_CLI
    _command([str(executable), "doctor", "--provider", "ghidra", "--json"], timeout=180,
             env=rea.runtime_env(runtime))


def install(paths, ghidra_dir: str = "", ghidra_archive: str = "") -> Path:
    runtime = paths.root / rea.RUNTIME_DIR
    paths.root.mkdir(parents=True, exist_ok=True)
    with (paths.root / ".analysis-setup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _install_locked(runtime, ghidra_dir, ghidra_archive)


def _install_locked(runtime: Path, ghidra_dir: str, ghidra_archive: str) -> Path:
    if runtime.exists():
        _doctor(runtime)
        return runtime

    npm, node_bin, java_home = _prerequisites()
    with tempfile.TemporaryDirectory(prefix=".analysis-setup-", dir=str(runtime.parent)) as temp:
        temp_dir = Path(temp)
        stage = temp_dir / "bundle"
        stage.mkdir()
        if ghidra_dir:
            ghidra = str(Path(ghidra_dir).expanduser().resolve())
        else:
            ghidra = _unpack_ghidra(stage, ghidra_archive)
        if not (stage / ghidra / "support/analyzeHeadless").is_file():
            raise SetupError("找不到 Ghidra 的 support/analyzeHeadless。")
        (stage / "runtime.json").write_text(json.dumps({
            "node_bin": node_bin, "java_home": java_home, "ghidra": ghidra,
        }), encoding="utf-8")
        env = dict(rea.runtime_env(stage), npm_config_cache=str(temp_dir / "npm-cache"))
        _command([npm, "install", "--prefix", str(stage / "npm"), "--no-audit", "--no-fund",
                  "--engine-strict", "rea-agents@" + REA_VERSION], timeout=600, env=env)
        _doctor(stage)
        stage.rename(runtime)
    return runtime
