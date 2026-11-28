"""Wine 前缀生命周期：每 appid 一个 prefix，复用优先。"""

from __future__ import annotations

import csv
import io
import os
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

from .db import Database


SYSTEM_IMAGES = frozenset({
    "cmd.exe", "conhost.exe", "csrss.exe", "dllhost.exe", "dwm.exe", "explorer.exe",
    "lsass.exe", "plugplay.exe", "reg.exe", "rpcss.exe", "rundll32.exe", "services.exe",
    "smss.exe", "spoolsv.exe", "start.exe", "svchost.exe", "system", "taskhostw.exe",
    "taskkill.exe", "tasklist.exe", "wininit.exe", "winlogon.exe",
})


class ContainerError(RuntimeError):
    pass


@dataclass
class ContainerInfo:
    id: int
    appid: str
    win_version: str
    arch: str
    path: Path
    status: str
    created: bool = False


def wine_version() -> str:
    try:
        completed = subprocess.run(["wine", "--version"], capture_output=True,
                                   text=True, timeout=15)
        return completed.stdout.strip()
    except Exception:
        return ""


class ContainerManager:
    def __init__(self, paths, db: Database):
        self.paths = paths
        self.db = db
        self.wine_version = wine_version()

    # ---------- 路径与健康 ----------

    def prefix_path(self, appid: str, win_version: str, arch: str) -> Path:
        return self.paths.containers / appid / ("%s-%s" % (win_version, arch))

    def health(self, prefix: Path) -> bool:
        return (prefix / "system.reg").is_file() and (prefix / "drive_c").is_dir()

    def _env(self, prefix: Path, arch: str) -> dict:
        env = dict(os.environ)
        env["WINEPREFIX"] = str(prefix)
        env["WINEDEBUG"] = env.get("WINEDEBUG", "-all")
        if arch == "x86":
            env["WINEARCH"] = "win32"
        else:
            env.pop("WINEARCH", None)
        return env

    def _log(self, message: str) -> None:
        self.paths.logs.mkdir(parents=True, exist_ok=True)
        with open(self.paths.logs / "container.log", "a", encoding="utf-8") as handle:
            handle.write("[%s] %s\n" % (time.strftime("%F %T"), message))

    # ---------- 创建/复用 ----------

    def ensure(self, appid: str, win_version: str = "win10",
               arch: str = "x64", reason: str = "") -> ContainerInfo:
        if not shutil.which("wine"):
            raise ContainerError("未找到 wine，可执行 `exe-manager doctor` 查看环境")
        prefix = self.prefix_path(appid, win_version, arch)
        row = self.db.get_container(appid, win_version, arch)
        if (row and row["status"] == "ready" and Path(row["path"]) == prefix
                and self.health(prefix)):
            return ContainerInfo(int(row["id"]), appid, win_version, arch, prefix,
                                 row["status"], created=False)

        prefix_existed = prefix.exists()
        prefix.mkdir(parents=True, exist_ok=True)
        self._log("创建 prefix %s (%s/%s)" % (prefix, win_version, arch))
        try:
            self.initialize_prefix(prefix, arch, win_version)
        except Exception as exc:
            if not prefix_existed:
                self.kill(ContainerInfo(0, appid, win_version, arch, prefix, "error"))
                shutil.rmtree(str(prefix), ignore_errors=True)
            if prefix.exists():
                self.db.upsert_container(appid, win_version, arch, str(prefix),
                                         self.wine_version, "error", reason)
            raise ContainerError("容器创建失败: %s" % exc)

        container_id = self.db.upsert_container(
            appid, win_version, arch, str(prefix), self.wine_version, "ready", reason)
        return ContainerInfo(container_id, appid, win_version, arch, prefix,
                             "ready", created=True)

    def initialize_prefix(self, prefix: Path, arch: str, win_version: str) -> None:
        self._wineboot(prefix, arch)
        self._set_windows_version(prefix, arch, win_version)
        if not self.health(prefix):
            raise ContainerError("Wine 前缀初始化不完整: %s" % prefix)

    def _wineboot(self, prefix: Path, arch: str, init: bool = True,
                  timeout: int = 600) -> None:
        args = ["wineboot"]
        if init:
            args.append("--init")
        result = subprocess.run(args, env=self._env(prefix, arch),
                                capture_output=True, text=True, timeout=timeout)
        if result.returncode != 0:
            raise ContainerError((result.stderr or result.stdout or "").strip()[:500])

    def _set_windows_version(self, prefix: Path, arch: str, win_version: str) -> None:
        result = subprocess.run(
            ["wine", "reg", "add", r"HKCU\Software\Wine", "/v", "Version",
             "/d", win_version, "/f"],
            env=self._env(prefix, arch), capture_output=True, text=True, timeout=120,
        )
        if result.returncode:
            raise ContainerError("配置 Windows 版本失败: %s" %
                                 (result.stderr or result.stdout).strip()[-500:])

    # ---------- 依赖与执行 ----------

    def install_verbs(self, container: ContainerInfo, verbs: Sequence[str],
                      timeout: int = 1800) -> bool:
        verbs = [verb for verb in verbs if verb]
        if not verbs:
            return True
        if not shutil.which("winetricks"):
            raise ContainerError("未找到 winetricks，无法安装依赖: %s"
                                 % ", ".join(verbs))
        command = ["winetricks", "-q"] + list(verbs)
        self._log("winetricks: %s" % " ".join(verbs))
        result = subprocess.run(command, env=self._env(container.path, container.arch),
                                capture_output=True, text=True, timeout=timeout)
        if result.stdout:
            self._log(result.stdout[-4000:])
        if result.returncode != 0:
            self._log(result.stderr[-4000:])
            raise ContainerError("winetricks 失败(%d): %s"
                                 % (result.returncode, ", ".join(verbs)))
        return True

    def run_exe(self, container: ContainerInfo, exe_path: str,
                args: Optional[Sequence[str]] = None, timeout: Optional[int] = None,
                installer: str = "", trace_dlls: bool = False) -> subprocess.CompletedProcess:
        argv: List[str] = ["wine"]
        if installer == "msi":
            argv += ["msiexec", "/i", exe_path]
        else:
            argv.append(exe_path)
        argv += list(args or [])
        self._log("run: %s" % " ".join(shlex.quote(part) for part in argv))
        env = self._env(container.path, container.arch)
        if trace_dlls:
            env["WINEDEBUG"] = "-all,+loaddll"
        return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, encoding="utf-8", errors="replace",
                              timeout=timeout)

    def launch(self, prefix: Path, arch: str, entry: str,
               args: Optional[Sequence[str]] = None) -> subprocess.Popen:
        argv = ["wine", entry] + list(args or [])
        self.paths.logs.mkdir(parents=True, exist_ok=True)
        log = open(self.paths.logs / "launch.log", "ab")
        try:
            process = subprocess.Popen(
                argv, env=self._env(prefix, arch), stdout=log, stderr=log,
                stdin=subprocess.DEVNULL, start_new_session=True,
            )
        finally:
            log.close()
        try:
            exit_code = process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            return process
        if exit_code:
            raise ContainerError("Wine 启动退出码 %d，日志：%s" %
                                 (exit_code, self.paths.logs / "launch.log"))
        return process

    def kill(self, container: ContainerInfo) -> bool:
        try:
            result = subprocess.run(["wineserver", "-k"],
                                    env=self._env(container.path, container.arch),
                                    capture_output=True, timeout=60)
            return result.returncode == 0
        except Exception:
            return False

    def running(self, container: ContainerInfo) -> bool:
        if not self.health(container.path):
            return False
        try:
            self._control(container, ["wineserver", "-w"], timeout=0.25)
        except subprocess.TimeoutExpired:
            return True
        return False

    def stop(self, container: ContainerInfo) -> None:
        if not self.running(container):
            return
        try:
            self._control(container, ["wineserver", "-k"], timeout=15)
        except ContainerError:
            if self.running(container):
                raise
        self._control(container, ["wineserver", "-w"], timeout=15)

    def processes(self, container: ContainerInfo) -> List[dict]:
        if not self.running(container):
            return []
        output = self._control(container,
                               ["wine", r"C:\windows\system32\tasklist.exe", "/FO", "CSV", "/NH"], 15)
        return [
            {"name": row[0], "pid": int(row[1])}
            for row in csv.reader(io.StringIO(output))
            if len(row) >= 2 and row[1].isascii() and row[1].isdecimal() and int(row[1]) > 0
        ]

    def terminate(self, container: ContainerInfo, pid: int) -> None:
        self._control(container, ["wine", r"C:\windows\system32\taskkill.exe",
                                  "/PID", str(pid), "/F"], 15)

    def _control(self, container: ContainerInfo, argv: List[str], timeout: float) -> str:
        try:
            result = subprocess.run(argv, env=self._env(container.path, container.arch),
                                    capture_output=True, encoding="utf-8", errors="replace",
                                    timeout=timeout)
        except OSError as exc:
            raise ContainerError("%s 执行失败: %s" % (argv[0], exc)) from exc
        if result.returncode:
            detail = (result.stderr or result.stdout).strip()[-500:]
            raise ContainerError("%s 退出码 %d: %s" % (argv[0], result.returncode, detail))
        return result.stdout

    def open_path(self, path: Path) -> bool:
        try:
            with (self.paths.logs / "open.log").open("ab") as log:
                process = subprocess.Popen(["xdg-open", str(path)], start_new_session=True,
                                           stdout=log, stderr=log, stdin=subprocess.DEVNULL)
            code = process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            return True
        except OSError as exc:
            raise ContainerError("无法打开目录: %s" % exc) from exc
        if code:
            raise ContainerError("文件管理器打开失败（退出码 %d），请查看 open.log。" % code)
        return True
