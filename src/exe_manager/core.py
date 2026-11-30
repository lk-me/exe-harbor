"""安装编排：分析 → 计划 → 放行 → 容器 → 依赖 → 安装 → 指纹 → 图标 → 启动。"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import stat
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import analyzer, deps, desktop, fingerprint, local_ai, local_deps, preinstall, rea, remote_analysis, remote_catalog, security
from .config import Paths, default_win_version
from .container import SYSTEM_IMAGES, ContainerError, ContainerInfo, ContainerManager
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
    plan_id: Optional[int] = None
    remote_offer: Optional[dict] = None
    analysis_notice: str = ""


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


def _entry_candidates(prefix: Path, name: str):
    drive_c = prefix / "drive_c"
    if not drive_c.is_dir():
        return
    target = name.lower()
    blocked = ("unins", "uninstall", "setup.exe", "install.exe", "update.exe",
               "vc_redist", "msiexec", "helper.exe")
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
            if os.path.islink(full):
                continue
            try:
                info = os.stat(full)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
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
            stamp = (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            yield score, full, stamp


def _entry_snapshot(prefix: Path) -> dict:
    return {path: stamp for _score, path, stamp in _entry_candidates(prefix, "")}


def find_entry(prefix: Path, name: str, before: Optional[dict] = None) -> str:
    """选择最可能的主程序，可排除主安装器运行前已存在的入口。"""
    candidates = ((-score, path) for score, path, stamp in _entry_candidates(prefix, name)
                  if before is None or before.get(path) != stamp)
    return min(candidates, default=(0, ""))[1]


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

    def prepare(self, path: str, use_rea_flag: bool = True, *, offer_remote: bool = False,
                remote_url: str = "", expected_sha: str = "",
                reviewed_plan: Optional[int] = None) -> Prepared:
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.isfile(path):
            raise InstallError("文件不存在: %s" % path)
        sha = sha256_file(path)
        if expected_sha and expected_sha != sha:
            raise InstallError("安装文件在分析后已发生变化，请关闭向导并重新打开。")

        app = self._installed_app(sha)
        if app:
            return Prepared(sha, app["appid"], app["name"], {}, None, "installed",
                            installed_app=dict(app))

        binary = self.db.get_binary(sha)
        windows_version = default_win_version(str(binary["arch"] or "") if binary else "")
        if reviewed_plan is not None:
            cached = self.db.reviewed_plan(reviewed_plan, int(binary["id"]), windows_version) if binary else None
            if not cached:
                raise InstallError("已确认的安装计划不再可用，请重新打开向导。")
            return self._cached_prepared(path, sha, int(binary["id"]), cached)

        settings = remote_analysis.config(self.paths)
        offline = settings["provider"] == "offline"
        use_rea_flag = use_rea_flag and not offline
        enabled = settings.get("provider") == "remote"
        remote_source = remote_analysis.cache_source(settings["url"]) if enabled else None
        approved = bool(enabled and remote_url == settings["url"])
        if binary and not offline:
            binary_id = int(binary["id"])
            if remote_source and (offer_remote or approved):
                cached_remote = self.db.latest_plan(binary_id, windows_version, remote_source=remote_source)
                if cached_remote:
                    return self._cached_prepared(path, sha, binary_id, cached_remote)
            cached_plan = self.db.latest_plan(binary_id, windows_version=windows_version)
            external_analysis = use_rea_flag and bool(binary["pe_machine"])
            model = local_ai.configured_model() if external_analysis else ""
            expect_rea = external_analysis and rea.available()
            cached_rea = bool(cached_plan and str(cached_plan.get("backend", "")).startswith("rea"))
            if (cached_plan and str(cached_plan.get("model") or "") == model
                    and cached_rea == expect_rea and (not cached_rea or cached_plan.get("evidence"))):
                return self._cached_prepared(path, sha, binary_id, cached_plan)

        if offer_remote and enabled:
            offer = {"url": settings["url"], "size": os.stat(path).st_size,
                     "retention_seconds": settings.get("retention_seconds", 0)}
            return Prepared(sha, "", "", {}, None, "remote_offer", remote_offer=offer)

        analysis_id = ""
        shared_id = 0
        notice = ""
        if approved:
            analysis = analyzer.analyze(path, use_rea=False)
            if analysis.sha256 != sha:
                raise InstallError("安装文件在分析后已发生变化，请关闭向导并重新打开。")
            try:
                shared_id = remote_analysis.lookup_fingerprint(analysis, settings, self.containers.wine_version)
                if not shared_id:
                    analysis_id = remote_analysis.analyze(analysis, settings)
            except (remote_analysis.ProviderError, remote_catalog.CatalogError) as exc:
                try:
                    security.save_analysis_provider(
                        self.paths, {"provider": "local", "url": settings["url"]}, previous=settings,
                    )
                except OSError:
                    notice = "远程分析失败，本次已改用本地分析，设置保存失败。%s" % exc
                else:
                    notice = "远程分析失败，已改用本地分析。%s" % exc
        if not (analysis_id or shared_id):
            if remote_url and not approved:
                notice = "远程设置已更改，已改用本地分析。"
            analysis = analyzer.analyze(path, use_rea=use_rea_flag)
        if analysis.sha256 != sha:
            raise InstallError("安装文件在分析后已发生变化，请关闭向导并重新打开。")
        binary_id = self.db.upsert_binary(analysis.binary_record())
        plan = analysis.plan()
        if analysis_id:
            plan["analysis_id"] = analysis_id
        if shared_id:
            plan["fingerprint_id"] = shared_id
        self.db.save_analysis(binary_id, analysis.backend, plan, model=analysis.model,
                              confidence=analysis.confidence)
        self.db.audit("analyze", analysis.appid, {
            "sha256": analysis.sha256, "hit": "new",
            "installer": analysis.installer, "framework": analysis.framework,
            "backend": analysis.backend,
        })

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

        source = remote_source if (analysis_id or shared_id) else ("key_hash" if similar else "local")
        plan_id = self.db.save_plan(binary_id, analysis.windows_version, analysis.arch, plan, source=source)
        return Prepared(sha, analysis.appid, analysis.name, plan, binary_id,
                        "key_hash" if similar else "new", analysis=analysis, plan_id=plan_id,
                        analysis_notice=notice)

    @staticmethod
    def _cached_prepared(path: str, sha: str, binary_id: int, cached: dict) -> Prepared:
        plan_id = int(cached["_plan_id"])
        cached["source_exe"] = path
        return Prepared(sha, str(cached.get("appid")), str(cached.get("name")),
                        cached, binary_id, "sha256", plan_id=plan_id)

    def publish_fingerprint(self, path: str, plan_id: int, expected_url: str) -> dict:
        settings = remote_analysis.config(self.paths)
        if settings["provider"] != "remote" or settings["url"] != expected_url:
            raise InstallError("远程服务已切换，请重新确认共享目标。")
        sha = sha256_file(path)
        app = self._installed_app(sha)
        binary = self.db.get_binary(sha)
        container = self.db.get_container_by_id(app["container_id"]) if app and app["container_id"] else None
        if not binary or not container or not container["wine_version"]:
            raise InstallError("只能共享已有成功安装记录且运行环境完整的指纹。")
        plan = self.db.reviewed_plan(plan_id, binary["id"], container["win_version"])
        if not plan or self.db.installed_plan_id(app["appid"]) != plan_id:
            raise InstallError("找不到该应用已确认的计划。")
        return remote_analysis.fingerprint_request(settings, "publish", {
            "sha256": sha, "key_hash": binary["key_hash"], "installed": True,
            "environment": {"arch": container["arch"], "win_version": container["win_version"],
                            "wine": container["wine_version"]},
            "plan": remote_catalog.plan_summary(plan),
        })

    # ---------- 安装 ----------

    def install(self, path: str, assume_yes: bool = False,
                install_dependencies: bool = True, run_installer: bool = True,
                interactive: bool = False, do_preinstall: bool = False,
                launch: bool = True, timeout: int = 1800,
                expected_sha: Optional[str] = None,
                local_dependencies: Optional[list] = None,
                reviewed_plan: Optional[int] = None,
                remote_trial_url: str = "") -> InstallOutcome:
        if remote_analysis.config(self.paths)["provider"] == "offline":
            install_dependencies = False
        prepared = (self.prepare(path) if reviewed_plan is None
                    else self.prepare(path, reviewed_plan=reviewed_plan, expected_sha=expected_sha or ""))
        if expected_sha is not None and expected_sha != prepared.sha256:
            raise InstallError("安装文件在分析后已发生变化，请关闭向导并重新打开。")
        plan = prepared.plan
        target_arch = str(plan.get("arch") or "unknown")
        try:
            custom = local_deps.review(local_dependencies if local_dependencies is not None else [],
                                       "x64" if target_arch == "unknown" else target_arch)
        except deps.DependencyError as exc:
            raise InstallError(str(exc)) from exc
        if custom:
            if prepared.hit == "installed" or not run_installer:
                raise InstallError("本地依赖只能在安装应用时添加。")
            plan["local_dependencies"] = [dep.manifest() for dep in custom]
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
                if custom:
                    raise InstallError("此应用已安装，未执行本地依赖。请刷新安装状态。")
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
            with self._management_lock(prepared.appid):
                return self._install_prepared(prepared, plan_digest, install_dependencies,
                                              run_installer, interactive, do_preinstall,
                                              launch, timeout, custom, remote_trial_url)

    def _install_prepared(self, prepared, plan_digest, install_dependencies,
                          run_installer, interactive, do_preinstall, launch, timeout, custom,
                          remote_trial_url=""):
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

        preinstall_result = None
        if remote_trial_url:
            settings = remote_analysis.config(self.paths)
            if (settings["provider"] != "remote" or settings["url"] != remote_trial_url
                    or "trial:approved-installers" not in settings.get("capabilities", [])):
                raise InstallError("远程试装设置已变化，请重新确认安装方式。")
            if (kind != "installer" or not args or not run_installer or custom
                    or (install_dependencies and deps.winetricks_verbs(plan))
                    or not self.containers.wine_version):
                raise InstallError("远程试装要求已登记的静默安装器、匹配的 Wine 环境和无额外依赖的计划。")
            if sha256_file(path) != prepared.sha256:
                raise InstallError("安装文件发生变化，请重新打开向导。")
            spec = {"sha256": prepared.sha256, "installer": installer, "args": args,
                    "environment": {"arch": arch, "win_version": win_version,
                                    "wine": self.containers.wine_version}}
            try:
                preinstall_result = remote_analysis.approve_trial(settings, spec, plan_digest)
            except remote_analysis.ProviderError as exc:
                self.db.audit("preinstall.remote", prepared.appid, {"error": str(exc)}, "failed")
                raise InstallError("远程试装未放行。%s 可在向导中重新选择本地试装。" % exc) from exc
            self.db.audit("preinstall.remote", prepared.appid, preinstall_result)

        token = security.issue_approval(self.paths, plan_digest)
        if not security.verify_approval(self.paths, token, plan_digest):
            raise InstallError("放行令牌校验失败")
        self.db.audit("approve", prepared.appid, {"plan_hash": plan_digest})
        if custom:
            try:
                custom = local_deps.cache_artifacts(self.paths.root, self.db, custom)
            except (deps.DependencyError, OSError) as exc:
                self.db.audit("deps.custom.prepare", prepared.appid, {"error": str(exc)}, "failed")
                raise InstallError(str(exc)) from exc
            self.db.audit("deps.custom.approve", prepared.appid, {
                "win_version": win_version, "arch": arch, "items": plan["local_dependencies"],
            })

        notes: List[str] = []
        if preinstall_result:
            notes.append("已使用服务端隔离试装证据并消费一次性放行。")
        elif do_preinstall and run_installer and not portable:
            if any(dep.interactive for dep in custom):
                notes.append("本地运行库需要交互安装，此次直接进行正式安装。")
            elif args:
                preinstall_result = self._preinstall(
                    prepared, path, installer, args, arch, win_version,
                    install_dependencies, min(timeout, 900), custom)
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
            packages = [dep for dep in custom if dep.kind != "dll"]
            libraries = [dep for dep in custom if dep.kind == "dll"]
            custom_result = self._apply_custom(prepared, container, packages, "install", timeout)
            if portable:
                entry = self._install_portable(container, Path(path), prepared.name)
            elif run_installer:
                before = _entry_snapshot(container.path) if packages else None
                self._run_installer(container, path, args, timeout, installer)
                entry = find_entry(container.path, prepared.name, before)
            else:
                return InstallOutcome("prepared", prepared.appid, prepared.name, plan,
                                      container_path=str(container.path), deps_result=deps_result)

            if not _entry_is_in_prefix(container.path, entry):
                raise InstallError("未在 Wine 前缀中找到可启动的程序，请检查安装输出后重试。")
            custom_result += self._apply_custom(prepared, container, libraries, "install", timeout, entry)
            if custom:
                deps_result = dict(deps_result or {}, custom=custom_result)
        except (InstallError, deps.DependencyError, OSError) as exc:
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
            self.db.audit("app.install", prepared.appid, {"error": str(exc)}, result="failed")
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
            "container": str(container.path), "hit": prepared.hit, "plan_id": prepared.plan_id,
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

    def _apply_custom(self, prepared, container, items, phase, timeout, entry=""):
        results = []
        for dep in items:
            record = dict(dep.manifest(), origin="user", provider="local", phase=phase,
                          prefix=str(container.path), container_id=container.id or None)
            try:
                if dep.kind == "dll":
                    if not _entry_is_in_prefix(container.path, entry):
                        raise deps.DependencyError("没有可用于放置 DLL 的应用入口。")
                    record.update(local_deps.copy_dll(container.path, Path(entry), dep))
                else:
                    if dep.cached.is_symlink() or sha256_file(str(dep.cached)) != dep.sha256:
                        raise deps.DependencyError("缓存安装包摘要不符。")
                    completed = self.containers.run_exe(
                        container, str(dep.cached), args=dep.args, timeout=timeout, installer=dep.kind)
                    record["exit_code"] = completed.returncode
                    if completed.returncode:
                        detail = (completed.stderr or completed.stdout).strip()[-800:]
                        raise deps.DependencyError("退出码 %d%s" % (
                            completed.returncode, "\n" + detail if detail else ""))
                    record["status"] = "installed"
            except (deps.DependencyError, ContainerError, OSError, subprocess.TimeoutExpired) as exc:
                if isinstance(exc, subprocess.TimeoutExpired):
                    self.containers.kill(container)
                record.update(status="failed", error=str(exc))
                self.db.audit("deps.custom.install", prepared.appid, record, "failed")
                raise deps.DependencyError("本地依赖 %s 安装失败: %s" %
                                           (dep.path.name, exc)) from exc
            self.db.audit("deps.custom.install", prepared.appid, record)
            results.append(record)
        return results

    def _preinstall(self, prepared, path, installer, args, arch, win_version,
                    install_dependencies, timeout, custom):
        try:
            verbs = deps.winetricks_verbs(prepared.plan) if install_dependencies else []
        except deps.DependencyError as exc:
            raise InstallError(str(exc)) from exc
        settings = {
            "version": 1, "wine": self.containers.wine_version,
            "win_version": win_version, "arch": arch, "verbs": verbs,
            "installer": installer, "args": args,
        }
        if custom:
            settings["local_dependencies"] = [
                (item.kind, item.path.name, item.sha256, item.args) for item in custom
            ]
        environment = fingerprint.digest_json(settings)
        cached = self.db.get_preinstall(prepared.binary_id)
        if cached and cached["result"] == "ok":
            diff = json.loads(cached["diff_json"] or "{}")
            if self.containers.wine_version and diff.pop("environment", None) == environment:
                self.db.audit("preinstall.cache", prepared.appid)
                return {"status": "reused", "exit_code": cached["exit_code"], "diff": diff}

        run_install = None
        if custom:
            def run_install(container):
                packages = [dep for dep in custom if dep.kind != "dll"]
                libraries = [dep for dep in custom if dep.kind == "dll"]
                self._apply_custom(prepared, container, packages, "trial", timeout)
                before = _entry_snapshot(container.path) if packages else None
                completed = self.containers.run_exe(
                    container, path, args=args, timeout=timeout, installer=installer, trace_dlls=True)
                if libraries and completed.returncode == 0:
                    entry = find_entry(container.path, prepared.name, before)
                    self._apply_custom(prepared, container, libraries, "trial", timeout, entry)
                return completed

        result = preinstall.preinstall(path, installer, args, self.containers,
                                       arch, win_version, verbs, timeout=timeout,
                                       run_install=run_install)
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

    @contextmanager
    def _management_lock(self, owner: str):
        root = self.paths.root / "locks"
        root.mkdir(exist_ok=True)
        lock_name = "managed-" + fingerprint.digest_json(owner)
        with (root / lock_name).open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise InstallError("此程序或容器正在被其他操作使用，请稍后重试。") from exc
            yield

    def _container_info(self, row) -> ContainerInfo:
        owner, version, arch = row["appid"], row["win_version"], row["arch"]
        config = "%s-%s" % (version, arch)
        for part in (owner, config):
            if not part or part in (".", "..") or Path(part).name != part:
                raise InstallError("容器记录中的路径无效。")
        path = self.containers.prefix_path(owner, version, arch)
        try:
            if (Path(row["path"]).absolute() == path.absolute()
                    and path.resolve() == self.paths.containers.resolve() / owner / config):
                return ContainerInfo(row["id"], owner, version, arch, path, row["status"])
        except (OSError, RuntimeError, ValueError):
            pass
        raise InstallError("容器路径超出 ExeHarbor 管理范围: %s" % row["path"])

    @contextmanager
    def _managed_app(self, key: str, exact: bool = True):
        app = self.db.get_app(key) if exact else self.db.find_app(key)
        if not app:
            raise InstallError("未找到已安装程序: %s" % key)
        row = self.db.get_container_by_id(app["container_id"]) if app["container_id"] else None
        with self._management_lock(row["appid"] if row else app["appid"]):
            current = self.db.get_app(app["appid"])
            if not current or current["id"] != app["id"] or current["container_id"] != app["container_id"]:
                raise InstallError("程序记录发生变化，请刷新列表后重试。")
            yield current, self._container_info(row) if row else None

    @staticmethod
    def _drive_path(container: ContainerInfo, raw: str) -> Path:
        drive = container.path.absolute() / "drive_c"
        target = Path(raw).absolute() if raw else drive
        try:
            relative = target.relative_to(drive)
            if (drive.resolve() == container.path.resolve() / "drive_c"
                    and target.resolve() == drive.resolve() / relative
                    and (not relative.parts or relative.parts[0].casefold() != "windows")):
                return target
        except (OSError, RuntimeError, ValueError):
            pass
        raise InstallError("路径超出应用容器的可管理范围: %s" % target)

    def list_apps(self, include_status: bool = False) -> List[Dict[str, object]]:
        apps = [dict(row) for row in self.db.list_apps()]
        if not include_status:
            return apps
        states = {}
        for app in apps:
            container_id = app["container_id"]
            if container_id not in states:
                row = self.db.get_container_by_id(container_id) if container_id else None
                try:
                    info = self._container_info(row) if row else None
                except InstallError:
                    info = None
                states[container_id] = self._management_status(info)
            app.update(states[container_id])
        return apps

    def _management_status(self, container: Optional[ContainerInfo]) -> dict:
        if not container:
            return {"container_path": "", "container_running": None, "can_purge": False}
        running = None
        try:
            if self.containers.health(container.path):
                running = self.containers.running(container)
        except ContainerError:
            pass
        return {"container_path": str(container.path), "container_running": running,
                "win_version": container.win_version, "arch": container.arch,
                "can_purge": len(self.db.list_apps(container.id)) == 1}

    def run_app(self, key: str, exact: bool = False) -> Dict[str, object]:
        with self._managed_app(key, exact=exact) as (app, container):
            if not container or not app["entry"]:
                raise InstallError("程序缺少容器或启动入口，请重新安装。")
            self._launch(container, str(app["entry"]))
            return dict(app)

    @staticmethod
    def _terminable(app, image: str) -> bool:
        name = image.casefold()
        return (name == Path(app["entry"] or "").name.casefold()
                and name not in SYSTEM_IMAGES and not name.startswith("wine"))

    def _can_end(self, app, container: ContainerInfo, image: str) -> bool:
        return self._terminable(app, image) and not any(
            peer["appid"] != app["appid"] and Path(peer["entry"] or "").name.casefold() == image.casefold()
            for peer in self.db.list_apps(container.id))

    def app_processes(self, key: str) -> List[dict]:
        with self._managed_app(key) as (app, container):
            if not container:
                return []
            try:
                return [dict(process, terminable=self._can_end(app, container, process["name"]))
                        for process in self.containers.processes(container)]
            except (ContainerError, subprocess.TimeoutExpired) as exc:
                raise InstallError("无法读取容器进程: %s" % exc) from exc

    def terminate_app_process(self, key: str, pid: int, image: str) -> None:
        with self._managed_app(key) as (app, container):
            audit = {"pid": pid, "name": image}
            try:
                if not container or not self._can_end(app, container, image):
                    raise InstallError("只能结束所选应用的已登记程序进程。")
                if not any(process["pid"] == pid and process["name"].casefold() == image.casefold()
                           for process in self.containers.processes(container)):
                    raise InstallError("进程已退出或发生变化，请刷新。")
                self.containers.terminate(container, pid)
            except (ContainerError, subprocess.TimeoutExpired, InstallError) as exc:
                self.db.audit("process.terminate", key, dict(audit, error=str(exc)), "failed")
                raise InstallError(str(exc)) from exc
            self.db.audit("process.terminate", key, audit)

    def _stop_container(self, container: ContainerInfo) -> None:
        try:
            self.containers.stop(container)
        except (ContainerError, subprocess.TimeoutExpired) as exc:
            self.db.audit("container.stop", container.appid, {"error": str(exc)}, "failed")
            raise InstallError("关闭容器失败: %s" % exc) from exc
        self.db.audit("container.stop", container.appid, {"path": str(container.path)})

    def close_container(self, key: str) -> None:
        with self._managed_app(key) as (_app, container):
            if not container:
                raise InstallError("容器记录缺失")
            self._stop_container(container)

    def close_all_containers(self) -> None:
        errors = []
        for item in self.db.list_containers():
            try:
                with self._management_lock(item["appid"]):
                    row = self.db.get_container_by_id(item["id"])
                    if row:
                        self._stop_container(self._container_info(row))
            except InstallError as exc:
                errors.append("%s: %s" % (item["appid"], exc))
        self.db.audit("container.stop_all", detail={"errors": errors},
                      result="failed" if errors else "ok")
        if errors:
            raise InstallError("\n".join(errors))

    def uninstall(self, key: str, purge: bool = False) -> Dict[str, object]:
        report = {"appid": key, "purged": False, "removed": [], "missing": [], "retained": []}
        try:
            with self._managed_app(key) as (app, container):
                if Path(key).name != key or key in ("", ".", ".."):
                    raise InstallError("应用 ID 无效。")
                peers = [other for other in self.db.list_apps(container.id) if other["appid"] != key] \
                    if container else []
                if purge and peers:
                    raise InstallError("此容器还有其他已安装程序，不能删除整个容器。")
                targets = self._uninstall_targets(app, container, peers, purge, report)
                for target, directory in targets:
                    try:
                        if directory:
                            shutil.rmtree(target)
                        else:
                            target.unlink()
                    except FileNotFoundError:
                        report["missing"].append(str(target))
                        continue
                    report["removed"].append(str(target))
                purged = bool(container and purge)
                self.db.delete_app(key, container.id if purged else None)
                report["purged"] = purged
        except (ContainerError, InstallError, OSError, subprocess.TimeoutExpired) as exc:
            self.db.audit("app.uninstall", key, dict(report, error=str(exc)), "failed")
            raise InstallError("卸载未完成: %s" % exc) from exc
        self.db.audit("app.uninstall", key, report)
        return report

    def _uninstall_targets(self, app, container, peers, purge, report) -> List[tuple[Path, bool]]:
        shortcut_paths = dict.fromkeys(desktop.app_entry_paths(self.paths, app["appid"]))
        shortcuts = [(path, False) for path in shortcut_paths]
        registered = app["desktop_file"]
        if registered and Path(registered) not in shortcut_paths:
            report["retained"].append({"path": registered, "reason": "原快捷方式位于当前桌面目录之外"})
        if not container:
            return shortcuts
        if not peers:
            self._stop_container(container)
        elif any(self._terminable(app, process["name"])
                 for process in self.containers.processes(container)):
            raise InstallError("请先结束所选应用的进程，再从共享容器中卸载。")
        if purge:
            return [(container.path, True), *shortcuts]

        report["retained"].append({"path": str(container.path), "reason": "保留 Wine 前缀和注册表"})
        if not app["entry"]:
            return shortcuts
        drive = self._drive_path(container, "")
        entry = self._drive_path(container, app["entry"])
        folder = self._drive_path(container, app["install_dir"]) if app["install_dir"] else entry.parent
        peer_entries = [Path(item["entry"]).resolve() for item in peers if item["entry"]]
        peer_folders = [Path(item["install_dir"]).resolve() for item in peers if item["install_dir"]]
        if entry.resolve() in peer_entries:
            report["retained"].append({"path": str(entry), "reason": "其他应用引用同一程序入口"})
            return shortcuts
        relative = folder.relative_to(drive)
        broad = (not relative.parts or relative.parts[0].casefold() in ("users", "programdata")
                 or (len(relative.parts) == 1 and relative.parts[0].casefold() in
                     ("program files", "program files (x86)")))
        overlaps = any(path.is_relative_to(folder.resolve()) for path in peer_entries) or any(
            path.is_relative_to(folder.resolve()) or folder.resolve().is_relative_to(path)
            for path in peer_folders)
        if broad or overlaps or entry.parent != folder:
            report["retained"].append({"path": str(folder), "reason": "保留公共目录，仅移除该应用入口"})
            return [(entry, False), *shortcuts]
        return [(folder, True), *shortcuts]

    def open_container(self, appid: str, mode: str = "c", exact: bool = False) -> str:
        with self._managed_app(appid, exact=exact) as (app, container):
            if not container:
                raise InstallError("容器记录缺失")
            target = self._drive_path(container, app["install_dir"] if mode == "app" else "")
            if not target.is_dir():
                raise InstallError("目录不存在: %s" % target)
            try:
                self.containers.open_path(target)
            except ContainerError as exc:
                raise InstallError(str(exc)) from exc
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
