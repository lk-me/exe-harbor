"""安装编排：分析 → 计划 → 放行 → 容器 → 依赖 → 安装 → 指纹 → 图标 → 启动。"""

from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import analyzer, deps, desktop, fingerprint, preinstall, rea, security
from .config import Paths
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
    roots = [drive_c / "Program Files", drive_c / "Program Files (x86)", drive_c]
    seen = set()
    for root in roots:
        if not root.is_dir():
            continue
        for base, dirs, files in os.walk(str(root)):
            if base.count(os.sep) - str(root).count(os.sep) > 4:
                dirs[:] = []
                continue
            for filename in files:
                lower = filename.lower()
                if not lower.endswith(".exe") or any(b in lower for b in blocked):
                    continue
                if lower.startswith("wine") or lower in ("explorer.exe",):
                    continue
                full = os.path.join(base, filename)
                if full in seen:
                    continue
                seen.add(full)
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
    candidates.sort(key=lambda item: item[0], reverse=True)
    if candidates[0][0] <= 0:
        return ""
    return candidates[0][1]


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

        app = self.db.get_app_by_sha(sha)
        if app:
            return Prepared(sha, app["appid"], app["name"], {}, None, "installed",
                            installed_app=dict(app))

        binary = self.db.get_binary(sha)
        if binary:
            cached_plan = self.db.latest_plan(int(binary["id"]))
            if cached_plan:
                plan = dict(cached_plan)
                plan["source_exe"] = path
                return Prepared(sha, str(plan.get("appid")), str(plan.get("name")),
                                plan, int(binary["id"]), "sha256")

        analysis = analyzer.analyze(path, use_rea=use_rea_flag)
        binary_id = self.db.upsert_binary(analysis.binary_record())
        self.db.save_analysis(binary_id, "rea" if analysis.backend.startswith("rea")
                              else "rules", analysis.to_dict(),
                              confidence=analysis.confidence)
        self.db.audit("analyze", analysis.appid, {
            "sha256": analysis.sha256, "hit": "new",
            "installer": analysis.installer, "framework": analysis.framework,
        })

        similar = self.db.find_binary_by_key_hash(analysis.key_hash)
        if similar and similar["sha256"] != sha:
            cached_plan = self.db.latest_plan(int(similar["id"]))
            if cached_plan:
                plan = dict(cached_plan)
                plan.update({
                    "appid": analysis.appid,
                    "name": analysis.name,
                    "sha256": analysis.sha256,
                    "size": analysis.size,
                    "source_exe": path,
                })
                return Prepared(sha, analysis.appid, analysis.name, plan,
                                binary_id, "key_hash", analysis=analysis)

        plan = analysis.plan()
        self.db.save_plan(binary_id, analysis.windows_version, analysis.arch, plan)
        return Prepared(sha, analysis.appid, analysis.name, plan, binary_id,
                        "new", analysis=analysis)

    # ---------- 安装 ----------

    def install(self, path: str, assume_yes: bool = False,
                install_dependencies: bool = True, run_installer: bool = True,
                interactive: bool = False, do_preinstall: bool = False,
                launch: bool = True, timeout: int = 1800) -> InstallOutcome:
        prepared = self.prepare(path)
        if prepared.hit == "installed" and prepared.installed_app:
            app = prepared.installed_app
            launched = self._launch_app(app) if launch else False
            return InstallOutcome(
                status="already-installed", appid=str(app["appid"]),
                name=str(app["name"]), plan={}, entry=str(app["entry"] or ""),
                desktop_file=str(app["desktop_file"] or ""),
                container_path=self._container_path_for(app),
                launched=launched,
            )

        plan = prepared.plan
        plan_digest = fingerprint.plan_hash(plan)
        token = security.issue_approval(self.paths, plan_digest)
        if not assume_yes:
            raise ApprovalRequired(plan, token, plan_digest)
        if not security.verify_approval(self.paths, token, plan_digest):
            raise InstallError("放行令牌校验失败")
        self.db.audit("approve", prepared.appid, {"plan_hash": plan_digest})

        notes: List[str] = []
        preinstall_result = None
        if do_preinstall and plan.get("kind") != "archive":
            result = preinstall.preinstall(
                path, str(plan.get("installer") or ""),
                str(plan.get("silent_args") or ""), self.paths,
                timeout=min(timeout, 900), arch=str(plan.get("arch") or "x64"),
                win_version=str(plan.get("win_version") or "win10"),
            )
            preinstall_result = {
                "status": result.status, "exit_code": result.exit_code,
                "duration_ms": result.duration_ms, "diff": result.diff,
            }
            self.db.save_preinstall(prepared.binary_id or 0, None, result.diff,
                                    result.exit_code, result.duration_ms,
                                    result.status)
            self.db.audit("preinstall", prepared.appid, preinstall_result)
            if result.status in ("failed", "timeout"):
                notes.append("预安装未成功（%s），继续按计划安装" % result.status)

        if plan.get("needs_extraction"):
            raise InstallError("压缩/自解压包在 v0 中未自动展开，请先解压后选择内部 exe")

        container = self.containers.ensure(
            prepared.appid, str(plan.get("win_version") or "win10"),
            str(plan.get("arch") or "x64"), reason="install")
        self.db.audit("container.ensure", prepared.appid, {
            "container_id": container.id, "path": str(container.path),
            "created": container.created,
        })

        deps_result = None
        if install_dependencies:
            try:
                deps_result = deps.install(self.containers, container, plan,
                                           timeout=timeout)
                self.db.audit("deps.install", prepared.appid,
                              {"verbs": deps_result.get("verbs", [])})
            except Exception as exc:
                self.db.audit("deps.install", prepared.appid,
                              {"error": str(exc)}, result="failed")
                raise InstallError("依赖安装失败: %s" % exc)

        entry = ""
        installer = str(plan.get("installer") or "none")
        kind = str(plan.get("kind") or "executable")
        silent_args = str(plan.get("silent_args") or "")

        if kind == "executable" and installer in ("none", "pyinstaller"):
            entry = self._install_portable(container, Path(path), prepared.name)
        elif run_installer and silent_args:
            argv = deps.runtime_command(plan, path)
            try:
                completed = self.containers.run_exe(
                    container, path, args=argv, timeout=timeout,
                    installer=installer)
                if completed.returncode != 0:
                    notes.append("安装程序退出码 %d" % completed.returncode)
            except Exception as exc:
                notes.append("安装程序执行异常: %s" % exc)
            entry = find_entry(container.path, prepared.name)
        elif run_installer and interactive:
            try:
                self.containers.run_exe(container, path, timeout=timeout,
                                        installer=installer)
            except Exception as exc:
                notes.append("交互安装结束异常: %s" % exc)
            entry = find_entry(container.path, prepared.name)
        else:
            notes.append("未检测到静默参数，安装程序未自动运行；稍后可手动运行")

        if not entry:
            entry = find_entry(container.path, prepared.name)
        if not entry and kind != "executable":
            notes.append("未定位到已安装程序的主 exe，可手动运行后补充")

        desktop_file = ""
        if entry:
            desktop_file = str(desktop.create_app_entry(
                self.paths, prepared.appid, prepared.name))
        install_dir = os.path.dirname(entry) if entry else ""

        self.db.add_app(prepared.appid, prepared.name, prepared.sha256,
                        container.id, install_dir, entry, desktop_file, path)
        self.db.audit("app.install", prepared.appid, {
            "entry": entry, "desktop": desktop_file,
            "container": str(container.path), "hit": prepared.hit,
        })

        if prepared.analysis is not None and prepared.binary_id:
            self._record_prototype(prepared, plan, bool(entry))

        launched = False
        if launch and entry:
            launched = self._launch(container, entry)
        return InstallOutcome(
            status="installed" if entry else "installed-needs-entry",
            appid=prepared.appid, name=prepared.name, plan=plan, entry=entry,
            desktop_file=desktop_file, container_path=str(container.path),
            launched=launched, notes=notes,
            preinstall_result=preinstall_result, deps_result=deps_result,
        )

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

    def _launch(self, container: ContainerInfo, entry: str) -> bool:
        try:
            self.containers.launch(container.path, container.arch, entry)
            self.db.audit("app.launch", entry)
            return True
        except Exception:
            return False

    def _container_path_for(self, app) -> str:
        if not app["container_id"]:
            return ""
        row = self.db.get_container_by_id(int(app["container_id"]))
        return str(row["path"]) if row else ""

    def _launch_app(self, app) -> bool:
        if not app["entry"] or not app["container_id"]:
            return False
        container = self.db.get_container_by_id(int(app["container_id"]))
        if not container:
            return False
        return self._launch(
            ContainerInfo(int(container["id"]), container["appid"],
                          container["win_version"], container["arch"],
                          Path(container["path"]), container["status"]),
            str(app["entry"]),
        )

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
            import PyQt5  # noqa: F401
            checks["pyqt5"] = True
        except Exception:
            checks["pyqt5"] = False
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
