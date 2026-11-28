"""安装编排：分析 → 计划 → 放行 → 容器 → 依赖 → 安装 → 指纹 → 图标 → 启动。"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import analyzer, deps, desktop, fingerprint, local_ai, preinstall, rea, security
from .config import Paths, default_win_version
from .container import ContainerError, ContainerInfo, ContainerManager
from .db import Database
from .pe import sha256_file


class InstallError(RuntimeError):
    pass


class ApprovalRequired(RuntimeError):
    def __init__(self, plan: Dict[str, object], token: str, plan_digest: str):
        super().__init__("需要用户授权")
        self.plan = plan
        self.token = token
        self.plan_digest = plan_digest


@dataclass
class Prepared:
    sha256: str
    appid: str
    name: str
    plan: Dict[str, object]
    binary_id: Optional[int]
    hit: str
    analysis: Optional[analyzer.AnalysisResult] = None
    installed_app: Optional[Dict[str, object]] = None


@dataclass
class InstallOutcome:
    status: str
    appid: str
    name: str
    plan: Dict[str, object]
    entry: str = ""
    desktop_file: str = ""
    container_path: str = ""
    launched: bool = False
    notes: List[str] = field(default_factory=list)
    preinstall_result: Optional[Dict[str, object]] = None
    deps_result: Optional[Dict[str, object]] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "status": self.status,
            "appid": self.appid,
            "name": self.name,
            "entry": self.entry,
            "desktop_file": self.desktop_file,
            "container_path": self.container_path,
            "launched": self.launched,
            "notes": self.notes,
            "plan": self.plan,
            "preinstall": self.preinstall_result,
            "deps": self.deps_result,
        }


def _safe_name(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in " ._-" else "_" for ch in value)
    return cleaned.strip() or "app"


def find_entry(prefix: Path, name: str) -> str:
    """在 prefix 中寻找最可能的程序主 exe。"""
    drive_c = prefix / "drive_c"
    if not drive_c.is_dir():
        return ""
    target = name.lower()
    blocked = ("unins", "uninstall", "setup.exe", "install.exe", "update.exe",
               "vc_redist", "msiexec", "helper.exe")
    candidates: List[tuple] = []
    for base, dirs, files in os.walk(str(drive_c)):
        if base == str(drive_c):
            dirs[:] = [part for part in dirs if part.lower() != "windows"]
        if base.count(os.sep) - str(drive_c).count(os.sep) >= 6:
            dirs[:] = []
        for filename in files:
            lower = filename.lower()
            if not lower.endswith(".exe") or any(b in lower for b in blocked):
                continue
            if lower.startswith("wine") or lower == "explorer.exe":
                continue
            full = os.path.join(base, filename)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            stem = os.path.splitext(lower)[0]
            score = 0
            if stem == target:
                score += 5
            elif target and target in stem:
                score += 3
            if target and target in base.lower():
                score += 2
            if "program files" in base.lower():
                score += 2
            candidates.append((score, full))
    if not candidates:
        return ""
    return min(candidates, key=lambda item: (-item[0], item[1]))[1]


def _entry_is_in_prefix(prefix: Path, entry: str) -> bool:
    if not entry:
        return False
    path = Path(entry)
    try:
        relative = path.resolve().relative_to((prefix / "drive_c").resolve())
    except (OSError, RuntimeError, ValueError):
        return False
    return (bool(relative.parts) and relative.parts[0].lower() != "windows"
            and path.is_file())


class InstallerService:
    def __init__(self, paths: Optional[Paths] = None, db: Optional[Database] = None):
        self.paths = paths or Paths.default()
        self.paths.ensure()
        self.db = db or Database(self.paths.db_path)
        self.containers = ContainerManager(self.paths, self.db)
        security.ensure_local_key(self.paths)

    # ---------- 分析/指纹 ----------

    def prepare(self, path: str, use_rea_flag: bool = True) -> Prepared:
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.isfile(path):
            raise InstallError("文件不存在: %s" % path)
        sha = sha256_file(path)

        app = self._installed_app(sha)
        if app:
            return Prepared(sha, app["appid"], app["name"], {}, None, "installed",
                            installed_app=dict(app))

        binary = self.db.get_binary(sha)
        if binary:
            windows_version = default_win_version(str(binary["arch"] or ""))
            cached_plan = self.db.latest_plan(int(binary["id"]), windows_version=windows_version)
            external_analysis = use_rea_flag and bool(binary["pe_machine"])
            model = local_ai.configured_model() if external_analysis else ""
            expect_rea = external_analysis and rea.available()
            cached_rea = bool(cached_plan and str(cached_plan.get("backend", "")).startswith("rea"))
            if (cached_plan and str(cached_plan.get("model") or "") == model
                    and cached_rea == expect_rea and (not cached_rea or cached_plan.get("evidence"))):
                plan = dict(cached_plan)
                plan["source_exe"] = path
                return Prepared(sha, str(plan.get("appid")), str(plan.get("name")),
                                plan, int(binary["id"]), "sha256")

        analysis = analyzer.analyze(path, use_rea=use_rea_flag)
        binary_id = self.db.upsert_binary(analysis.binary_record())
        self.db.save_analysis(binary_id, analysis.backend, analysis.to_dict(),
                              model=analysis.model,
                              confidence=analysis.confidence)
        self.db.audit("analyze", analysis.appid, {
            "sha256": analysis.sha256, "hit": "new",
            "installer": analysis.installer, "framework": analysis.framework,
        })

        plan = analysis.plan()
        similar = self.db.latest_similar_plan(binary_id, analysis.windows_version, analysis.arch)
        if similar:
            previous_id, previous_plan = similar
            previous_names = {dep["name"] for dep in previous_plan.get("dependencies", [])}
            current_names = {dep["name"] for dep in analysis.deps}
            notes = plan["notes"]
            notes.append("找到结构相同且目标配置一致的历史安装计划。")
            historical_names = sorted(previous_names - current_names)
            if historical_names:
                notes.append("历史计划中的其他依赖（仅供参考）：%s" % ", ".join(historical_names))
            self.db.audit("plan.similar", analysis.appid, {"previous_binary_id": previous_id})

        source = "key_hash" if similar else "local"
        self.db.save_plan(binary_id, analysis.windows_version, analysis.arch, plan, source=source)
        return Prepared(sha, analysis.appid, analysis.name, plan, binary_id,
                        "key_hash" if similar else "new", analysis=analysis)

    # ---------- 安装 ----------

    def install(self, path: str, assume_yes: bool = False,
                install_dependencies: bool = True, run_installer: bool = True,
                interactive: bool = False, do_preinstall: bool = False,
                launch: bool = True, timeout: int = 1800,
                expected_sha: Optional[str] = None) -> InstallOutcome:
        prepared = self.prepare(path)
        if expected_sha is not None and expected_sha != prepared.sha256:
            raise InstallError("安装文件在分析后已发生变化，请关闭向导并重新打开。")
        plan = prepared.plan
        plan_digest = fingerprint.plan_hash(plan)
        if not assume_yes and prepared.hit != "installed":
            token = security.issue_approval(self.paths, plan_digest)
            raise ApprovalRequired(plan, token, plan_digest)

        lock_dir = self.paths.root / "locks"
        lock_dir.mkdir(exist_ok=True)
        with (lock_dir / prepared.sha256).open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise InstallError("此安装文件正在另一个窗口中处理，请等待它完成。") from exc
            app = self._installed_app(prepared.sha256)
            if app:
                if launch:
                    self.run_app(str(app["appid"]))
                return InstallOutcome(
                    status="already-installed", appid=str(app["appid"]),
                    name=str(app["name"]), plan={}, entry=str(app["entry"]),
                    desktop_file=str(app["desktop_file"] or ""),
                    container_path=self._container_path_for(app), launched=launch,
                )
            if prepared.hit == "installed":
                raise InstallError("已安装状态发生变化，请重新打开安装向导。")
            return self._install_prepared(prepared, plan_digest, install_dependencies,
                                          run_installer, interactive, do_preinstall,
                                          launch, timeout)

    def _install_prepared(self, prepared, plan_digest, install_dependencies,
                          run_installer, interactive, do_preinstall, launch, timeout):
        plan = prepared.plan
        if plan.get("needs_extraction"):
            raise InstallError("请先解压压缩包，再打开其中的 Windows 安装程序。")

        path = str(plan["source_exe"])
        installer = str(plan.get("installer") or "none")
        kind = str(plan.get("kind") or "executable")
        arch = str(plan.get("arch") or "unknown")
        if arch == "unknown":
            arch = "x64"
        if arch not in ("x86", "x64"):
            raise InstallError("当前 Wine 安装流程尚未支持此架构: %s" % arch)
        win_version = str(plan.get("win_version") or "win10")
        args = deps.runtime_command(plan, path)
        portable = kind == "executable" and installer in ("none", "pyinstaller")
        if not portable and run_installer and not args and not interactive:
            raise InstallError("没有已知的静默安装参数，请使用 --interactive 运行安装界面。")

        token = security.issue_approval(self.paths, plan_digest)
        if not security.verify_approval(self.paths, token, plan_digest):
            raise InstallError("放行令牌校验失败")
        self.db.audit("approve", prepared.appid, {"plan_hash": plan_digest})

        notes: List[str] = []
        preinstall_result = None
        if do_preinstall and run_installer and not portable:
            if args:
                preinstall_result = self._preinstall(
                    prepared, path, installer, args, arch, win_version,
                    install_dependencies, min(timeout, 900))
            else:
                notes.append("此安装器没有已知的静默参数，已直接使用交互安装。")

        if sha256_file(path) != prepared.sha256:
            raise InstallError("安装文件在确认后已发生变化，请重新打开安装向导。")
        prefix_existed = self.containers.prefix_path(prepared.appid, win_version, arch).exists()
        try:
            container = self.containers.ensure(
                prepared.appid, win_version, arch, reason="install")
        except (ContainerError, OSError) as exc:
            raise InstallError(str(exc)) from exc
        self.db.audit("container.ensure", prepared.appid, {
            "container_id": container.id, "path": str(container.path),
            "created": container.created,
        })

        try:
            deps_result = self._install_dependencies(container, prepared, timeout) \
                if install_dependencies else None
            if portable:
                entry = self._install_portable(container, Path(path), prepared.name)
            elif run_installer:
                self._run_installer(container, path, args, timeout, installer)
                entry = find_entry(container.path, prepared.name)
            else:
                return InstallOutcome("prepared", prepared.appid, prepared.name, plan,
                                      container_path=str(container.path), deps_result=deps_result)

            if not _entry_is_in_prefix(container.path, entry):
                raise InstallError("未在 Wine 前缀中找到可启动的程序，请检查安装输出后重试。")
        except (InstallError, OSError) as exc:
            if not prefix_existed and container.created:
                self.containers.kill(container)
                try:
                    shutil.rmtree(str(container.path))
                except OSError as cleanup_error:
                    self.db.set_container_status(container.id, "error")
                    self.db.audit("container.cleanup", prepared.appid,
                                  {"error": str(cleanup_error)}, result="failed")
                else:
                    self.db.delete_container(container.id)
            if isinstance(exc, InstallError):
                raise
            raise InstallError(str(exc)) from exc

        desktop_file = str(desktop.create_app_entry(
            self.paths, prepared.appid, prepared.name))
        install_dir = os.path.dirname(entry)

        self.db.add_app(prepared.appid, prepared.name, prepared.sha256,
                        container.id, install_dir, entry, desktop_file, path)
        self.db.audit("app.install", prepared.appid, {
            "entry": entry, "desktop": desktop_file,
            "container": str(container.path), "hit": prepared.hit,
        })

        if prepared.analysis is not None and prepared.binary_id:
            self._record_prototype(prepared, plan, True)

        launched = False
        if launch:
            try:
                self._launch(container, entry)
                launched = True
            except InstallError as exc:
                notes.append(str(exc))
        return InstallOutcome(
            status="installed",
            appid=prepared.appid, name=prepared.name, plan=plan, entry=entry,
            desktop_file=desktop_file, container_path=str(container.path),
            launched=launched, notes=notes,
            preinstall_result=preinstall_result, deps_result=deps_result,
        )

    def _install_dependencies(self, container, prepared, timeout):
        try:
            result = deps.install(self.containers, container, prepared.plan, timeout=timeout)
        except (deps.DependencyError, ContainerError, OSError, subprocess.TimeoutExpired) as exc:
            self.db.audit("deps.install", prepared.appid, {"error": str(exc)}, result="failed")
            raise InstallError("依赖安装失败: %s" % exc) from exc
        self.db.audit("deps.install", prepared.appid, {"verbs": result["verbs"]})
        return result

    def _preinstall(self, prepared, path, installer, args, arch, win_version,
                    install_dependencies, timeout):
        try:
            verbs = deps.winetricks_verbs(prepared.plan) if install_dependencies else []
        except deps.DependencyError as exc:
            raise InstallError(str(exc)) from exc
        environment = fingerprint.digest_json({
            "version": 1, "wine": self.containers.wine_version,
            "win_version": win_version, "arch": arch, "verbs": verbs,
            "installer": installer, "args": args,
        })
        cached = self.db.get_preinstall(prepared.binary_id)
        if cached and cached["result"] == "ok":
            diff = json.loads(cached["diff_json"] or "{}")
            if self.containers.wine_version and diff.pop("environment", None) == environment:
                self.db.audit("preinstall.cache", prepared.appid)
                return {"status": "reused", "exit_code": cached["exit_code"], "diff": diff}

        result = preinstall.preinstall(path, installer, args, self.containers,
                                       arch, win_version, verbs, timeout=timeout)
        self.db.save_preinstall(prepared.binary_id, None, dict(result.diff, environment=environment),
                                result.exit_code, result.duration_ms, result.status,
                                result.runtime_dlls)
        report = {
            "status": result.status, "exit_code": result.exit_code,
            "duration_ms": result.duration_ms, "diff": result.diff,
            "runtime_dlls": result.runtime_dlls,
        }
        self.db.audit("preinstall", prepared.appid, report, result=result.status)
        if result.status != "ok":
            raise InstallError("预安装失败（%s，退出码 %s）。\n%s" %
                               (result.status, result.exit_code, result.log_tail.strip()))
        return report

    def _run_installer(self, container, path, args, timeout, installer):
        try:
            result = self.containers.run_exe(container, path, args=args,
                                             timeout=timeout, installer=installer)
        except subprocess.TimeoutExpired as exc:
            self.containers.kill(container)
            raise InstallError("安装程序超过 %s 秒未完成，请重试。" % timeout) from exc
        except OSError as exc:
            raise InstallError("无法运行安装程序: %s" % exc) from exc
        if result.returncode:
            raise InstallError("安装程序退出码 %d。\n%s" %
                               (result.returncode, (result.stderr or result.stdout).strip()[-1000:]))

    def _install_portable(self, container: ContainerInfo, source: Path,
                          name: str) -> str:
        target_dir = container.path / "drive_c" / "Program Files" / _safe_name(name)
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / source.name
        shutil.copy2(str(source), str(target))
        return str(target)

    def _record_prototype(self, prepared: Prepared,
                          plan: Dict[str, object], success: bool) -> None:
        analysis = prepared.analysis
        profile = "+".join(sorted(
            str(dep.get("name")) for dep in plan.get("dependencies", [])
            if dep.get("source") == "winetricks")) or "none"
        key = fingerprint.proto_key(analysis.framework, analysis.installer, profile)
        taxonomy = {
            "runtime": analysis.framework,
            "installer": analysis.installer,
            "dep_profile": profile,
        }
        try:
            prototype_id = self.db.upsert_prototype(
                key, taxonomy, analysis.key_hash, plan, analysis.confidence)
            self.db.add_prototype_member(
                prototype_id, prepared.binary_id or 0, 1.0,
                "success" if success else "unknown")
        except Exception:
            pass

    def _launch(self, container: ContainerInfo, entry: str) -> None:
        if not _entry_is_in_prefix(container.path, entry):
            raise InstallError("程序入口已丢失或无效，请重新安装。")
        try:
            self.containers.launch(container.path, container.arch, entry)
        except (ContainerError, OSError) as exc:
            self.db.audit("app.launch", entry, {"error": str(exc)}, result="failed")
            raise InstallError("启动失败: %s" % exc) from exc
        self.db.audit("app.launch", entry)

    def _container_path_for(self, app) -> str:
        if not app["container_id"]:
            return ""
        row = self.db.get_container_by_id(int(app["container_id"]))
        return str(row["path"]) if row else ""

    def _installed_app(self, sha: str):
        app = self.db.get_app_by_sha(sha)
        if not app or not app["entry"] or not app["container_id"]:
            return None
        container = self.db.get_container_by_id(int(app["container_id"]))
        if container and _entry_is_in_prefix(Path(container["path"]), str(app["entry"])):
            return app
        return None

    # ---------- 管理 ----------

    def list_apps(self) -> List[Dict[str, object]]:
        return [dict(row) for row in self.db.list_apps()]

    def run_app(self, key: str) -> Dict[str, object]:
        app = self.db.find_app(key)
        if not app:
            raise InstallError("未找到已安装程序: %s" % key)
        if not app["entry"]:
            raise InstallError("程序缺少启动入口，请重新安装或手动指定 exe")
        container = self.db.get_container_by_id(int(app["container_id"]))
        if not container:
            raise InstallError("容器记录缺失")
        info = ContainerInfo(int(container["id"]), container["appid"],
                             container["win_version"], container["arch"],
                             Path(container["path"]), container["status"])
        self._launch(info, str(app["entry"]))
        return dict(app)

    def uninstall(self, key: str, purge: bool = False) -> Dict[str, object]:
        app = self.db.find_app(key)
        if not app:
            raise InstallError("未找到已安装程序: %s" % key)
        appid = str(app["appid"])
        removed: List[str] = []
        container = self.db.get_container_by_id(int(app["container_id"])) \
            if app["container_id"] else None
        if container and app["install_dir"]:
            install_dir = Path(str(app["install_dir"]))
            prefix = Path(str(container["path"])) / "drive_c"
            try:
                if prefix in install_dir.parents and install_dir.is_dir():
                    shutil.rmtree(str(install_dir), ignore_errors=True)
                    removed.append(str(install_dir))
            except OSError:
                pass
        desktop.remove_app_entry(self.paths, app["desktop_file"], appid)
        self.db.delete_app(appid)
        if purge and container:
            info = ContainerInfo(int(container["id"]), appid,
                                 container["win_version"], container["arch"],
                                 Path(container["path"]), container["status"])
            self.containers.kill(info)
            shutil.rmtree(str(container["path"]), ignore_errors=True)
            self.db.delete_container(int(container["id"]))
            removed.append(str(container["path"]))
        self.db.audit("app.uninstall", appid, {"purge": purge, "removed": removed})
        return {"appid": appid, "removed": removed, "purged": purge}

    def open_container(self, appid: str, mode: str = "c") -> str:
        app = self.db.find_app(appid)
        if not app or not app["container_id"]:
            raise InstallError("未找到程序容器: %s" % appid)
        container = self.db.get_container_by_id(int(app["container_id"]))
        if not container:
            raise InstallError("容器记录缺失")
        prefix = Path(container["path"])
        target = prefix / "drive_c"
        if mode == "app" and app["install_dir"]:
            target = Path(str(app["install_dir"]))
        self.containers.open_path(target)
        return str(target)

    # ---------- 自检 ----------

    def doctor(self) -> Dict[str, object]:
        checks: Dict[str, object] = {}
        checks["wine"] = self.containers.wine_version or ""
        checks["winetricks"] = shutil.which("winetricks") or ""
        checks["node"] = shutil.which("node") or ""
        checks["npm"] = shutil.which("npm") or ""
        checks["rea"] = rea.find_rea() or ""
        checks["rea_version"] = rea.version() if checks["rea"] else ""
        checks["display"] = os.environ.get("DISPLAY", "")
        try:
            usage = shutil.disk_usage(str(self.paths.root))
            checks["disk_free_gb"] = round(usage.free / (1024 ** 3), 1)
        except OSError:
            checks["disk_free_gb"] = 0
        checks["paths"] = {
            "root": str(self.paths.root),
            "db": str(self.paths.db_path),
            "containers": str(self.paths.containers),
        }
        checks["ok"] = bool(checks["wine"])
        return checks
