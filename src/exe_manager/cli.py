"""命令行入口：可脚本化，也是 GUI 之外的验收路径。"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, analyzer, desktop, diagnostics, local_deps, remote_analysis, remote_catalog
from .analysis_setup import SetupError, install as install_analysis
from .config import Paths
from .core import ApprovalRequired, InstallError, InstallerService
from .deps import DependencyError


def _print_plan(plan) -> None:
    print("应用    : %s (%s)" % (plan.get("name"), plan.get("appid")))
    print("文件    : %s" % plan.get("source_exe"))
    print("SHA256  : %s" % plan.get("sha256"))
    print("容器    : %s-%s" % (plan.get("win_version"), plan.get("arch")))
    print("安装器  : %s / 运行时: %s" % (plan.get("installer"), plan.get("framework")))
    print("静默参数: %s" % (plan.get("silent_args") or "无"))
    dep_lines = []
    for dep in plan.get("dependencies", []):
        dep_lines.append("%s[%s]" % (dep.get("name"), dep.get("source")))
    print("依赖    : %s" % (", ".join(dep_lines) or "无"))
    for item in plan.get("local_dependencies", []):
        print("本地依赖 %s (%s, %s) SHA-256 %s 参数 %s" %
              (item["path"], item["kind"], item["arch"], item["sha256"],
               json.dumps(item["args"], ensure_ascii=False)))
    for note in plan.get("notes", []):
        print("备注    : %s" % note)


def _confirm(prompt: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def cmd_analyze(args, service: InstallerService) -> int:
    try:
        offline = remote_analysis.config(service.paths)["provider"] == "offline"
        result = analyzer.analyze(args.file, use_rea=not (args.no_rea or offline))
    except Exception as exc:
        print("分析失败: %s" % exc, file=sys.stderr)
        return 1
    data = result.to_dict()
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        _print_plan(data)
        print("置信度  : %.2f (%s)" % (result.confidence, result.backend))
    return 0


def cmd_prepare(args, service: InstallerService) -> int:
    if args.remote_url and not args.expected_sha:
        print("远程分析须指定已确认的 SHA-256。", file=sys.stderr)
        return 1
    try:
        prepared = service.prepare(args.file, offer_remote=args.offer_remote,
                                   remote_url=args.remote_url or "", expected_sha=args.expected_sha or "")
    except (analyzer.AnalysisError, InstallError, OSError, ValueError) as exc:
        print("分析失败: %s" % exc, file=sys.stderr)
        return 1
    if args.json:
        settings = remote_analysis.config(service.paths)
        print(json.dumps({
            "sha256": prepared.sha256, "appid": prepared.appid, "name": prepared.name,
            "hit": prepared.hit, "plan": prepared.plan, "app": prepared.installed_app,
            "plan_id": prepared.plan_id, "remote_offer": prepared.remote_offer,
            "analysis_notice": prepared.analysis_notice,
            "analysis_provider": settings["provider"], "remote_url": settings["url"],
            "remote_capabilities": settings.get("capabilities", []),
        }, ensure_ascii=False, indent=2))
    elif prepared.installed_app:
        print("已安装: %s (%s)" % (prepared.name, prepared.appid))
    elif prepared.remote_offer:
        print("待确认远程特征分析。SHA-256 %s，服务 %s" %
              (prepared.sha256, prepared.remote_offer["url"]))
    else:
        _print_plan(prepared.plan)
        if prepared.analysis_notice:
            print(prepared.analysis_notice)
    return 0


def cmd_inspect_dependencies(args) -> int:
    try:
        items = [local_deps.inspect(path).manifest() for path in args.files]
    except DependencyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(items, ensure_ascii=False, indent=2))
    return 0


def cmd_install(args, service: InstallerService) -> int:
    options = {
        "install_dependencies": not args.no_deps,
        "run_installer": not args.no_run_installer,
        "interactive": args.interactive,
        "do_preinstall": args.preinstall,
        "launch": not args.no_launch,
        "timeout": args.timeout,
    }
    if args.reviewed_plan is not None:
        if not args.expected_sha:
            print("使用已确认计划时须指定 SHA-256。", file=sys.stderr)
            return 1
        options["reviewed_plan"] = args.reviewed_plan
    if args.remote_trial_url:
        if args.reviewed_plan is None or not args.yes:
            print("远程试装须指定已确认的计划和 --yes。", file=sys.stderr)
            return 1
        options["remote_trial_url"] = args.remote_trial_url
    if args.local_dependencies_stdin:
        try:
            limit = 256 * 1024
            data = sys.stdin.buffer.read(limit + 1)
            if len(data) > limit:
                raise ValueError("清单不能超过 256 KiB。")
            items = json.loads(data)
            if not isinstance(items, list):
                raise ValueError("清单必须是 JSON 数组。")
        except (OSError, ValueError) as exc:
            print("无法读取本地依赖清单: %s" % exc, file=sys.stderr)
            return 1
        options["local_dependencies"] = items
    try:
        outcome = service.install(args.file, assume_yes=args.yes,
                                  expected_sha=args.expected_sha, **options)
    except ApprovalRequired as exc:
        if args.json:
            print(json.dumps({
                "status": "approval_required", "plan": exc.plan,
                "plan_hash": exc.plan_digest,
            }, ensure_ascii=False, indent=2))
            return 3
        print("即将执行以下安装计划：")
        _print_plan(exc.plan)
        if not _confirm("确认安装? [y/N] "):
            print("已取消；非交互环境请加 --yes。")
            return 3
        try:
            outcome = service.install(args.file, assume_yes=True,
                                      expected_sha=exc.plan["sha256"], **options)
        except InstallError as exc:
            print("安装失败: %s" % exc, file=sys.stderr)
            return 1
    except InstallError as exc:
        print("安装失败: %s" % exc, file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
    else:
        if outcome.status == "already-installed":
            print("已安装: %s (%s)" % (outcome.name, outcome.appid))
        elif outcome.status == "prepared":
            print("已准备 Wine 前缀: %s" % outcome.container_path)
        else:
            print("完成: %s (%s)" % (outcome.name, outcome.appid))
            print("入口  : %s" % (outcome.entry or "未定位"))
            print("容器  : %s" % outcome.container_path)
            if outcome.desktop_file:
                print("快捷方式: %s" % outcome.desktop_file)
        print("启动  : %s" % ("已启动" if outcome.launched else "未启动"))
        for item in (outcome.deps_result or {}).get("custom", []):
            print("本地依赖 %s [%s]" % (item["name"], item["status"]))
        for note in outcome.notes:
            print("提示  : %s" % note)
    return 0


def cmd_list(args, service: InstallerService) -> int:
    apps = service.list_apps(include_status=args.status)
    if args.json:
        print(json.dumps(apps, ensure_ascii=False, indent=2))
        return 0
    if not apps:
        print("尚未安装任何程序。")
        return 0
    print("%-28s %-24s %s" % ("APPID", "名称", "入口"))
    for app in apps:
        print("%-28s %-24s %s" % (app["appid"], app["name"], app["entry"] or "-"))
    return 0


def cmd_run(args, service: InstallerService) -> int:
    try:
        app = service.run_app(args.appid, exact=args.exact)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print("已启动: %s" % app["name"])
    return 0


def cmd_uninstall(args, service: InstallerService) -> int:
    if not args.yes and not _confirm("确认卸载 %s? [y/N] " % args.appid):
        print("已取消；非交互环境请加 --yes。")
        return 3
    try:
        result = service.uninstall(args.appid, purge=args.purge)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("已卸载: %s" % result["appid"])
        if result["purged"]:
            print("容器已删除")
        for path in result["removed"]:
            print("已删除 %s" % path)
        for path in result["missing"]:
            print("不存在 %s" % path)
        for item in result["retained"]:
            print("已保留 %s（%s）" % (item["path"], item["reason"]))
    return 0


def cmd_processes(args, service: InstallerService) -> int:
    try:
        processes = service.app_processes(args.appid)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(processes, ensure_ascii=False))
    else:
        for process in processes:
            print("%s  %s%s" % (process["pid"], process["name"],
                                 "" if process["terminable"] else "（受保护）"))
    return 0


def cmd_terminate(args, service: InstallerService) -> int:
    if not args.yes and not _confirm("确认结束进程 %s（PID %s）? [y/N] " % (args.image, args.pid)):
        return 3
    try:
        service.terminate_app_process(args.appid, args.pid, args.image)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print("已结束进程 %s" % args.pid)
    return 0


def cmd_stop(args, service: InstallerService) -> int:
    target = "全部容器" if args.all else "容器 %s" % args.appid
    if not args.yes and not _confirm("确认关闭%s? [y/N] " % target):
        return 3
    try:
        if args.all:
            service.close_all_containers()
        else:
            service.close_container(args.appid)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print("已关闭%s" % target)
    return 0


def cmd_doctor(args, service: InstallerService) -> int:
    report = service.doctor()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for key in ("wine", "winetricks", "rea", "node", "npm", "display"):
            print("%-10s: %s" % (key, report.get(key) or "未检测到"))
        print("%-10s: %s" % ("GUI", _native_gui() or "未找到"))
        print("%-10s: %.1f GB" % ("磁盘剩余", report.get("disk_free_gb", 0)))
        print("%-10s: %s" % ("数据目录", report["paths"]["root"]))
    return 0 if report.get("ok") else 1


def cmd_key(args) -> int:
    from . import security

    paths = Paths.default()
    if args.action in ("verify", "rotate"):
        line = sys.stdin.readline(4098).rstrip("\n")
        key = line.strip() if len(line) <= 4096 else ""
        try:
            if args.action == "rotate":
                new_key = security.rotate_local_key(paths, key)
                valid = new_key is not None
                result = {"rotated": True, "key": new_key}
                message = "本机 API Key 已更换。可通过 key show 查看新 Key。"
            else:
                valid = security.verify_desktop_key(paths, key)
                result, message = {"verified": True}, "本机 API Key 已校验。"
        except OSError:
            print("无法保存本机 API Key，请检查配置目录。", file=sys.stderr)
            return 1
        if not valid:
            print("本机 API Key 校验失败。", file=sys.stderr)
            return 1
    elif args.action == "init":
        key, created = security.ensure_local_key(paths)
        result = {"key": key, "created": created}
        message = "本机 Key 已%s: %s" % ("生成" if created else "存在", key)
    else:
        data = security.load_credentials(paths)
        if args.action == "status":
            verified = bool(data.get("api_key") and data.get("desktop_verified") is True)
            result, message = {"verified": verified}, "已校验" if verified else "待校验"
        elif not data.get("api_key"):
            print("尚未初始化，请执行 exe-manager key init。", file=sys.stderr)
            return 1
        else:
            key = str(data["api_key"])
            result, message = {"key": key}, key
    print(json.dumps(result, ensure_ascii=False) if args.json else message)
    return 0


def cmd_audit(args) -> int:
    try:
        rows = list(diagnostics.audit_records(Paths.default().db_path, diagnostics.RECENT_AUDIT_LIMIT))
    except (OSError, sqlite3.Error) as exc:
        print("读取审计记录失败。%s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(rows, ensure_ascii=False, indent=None if args.json else 2))
    return 0


def cmd_export_logs(args) -> int:
    destination = Path(args.destination).absolute()
    try:
        diagnostics.export_logs(Paths.default(), destination, overwrite=args.overwrite)
    except FileExistsError:
        print("导出文件已存在。", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error, ValueError) as exc:
        print("导出审计与日志失败。%s" % exc, file=sys.stderr)
        return 1
    print(json.dumps({"path": str(destination)}, ensure_ascii=False) if args.json else destination)
    return 0


def cmd_analysis_provider(args) -> int:
    paths = Paths.default()
    try:
        if args.action == "set-remote":
            raw = sys.stdin.buffer.read(8193)
            if len(raw) > 8192:
                raise ValueError
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError
            remote_analysis.switch(paths, "remote", data.get("url"), data.get("token"))
        elif args.action == "set-local":
            remote_analysis.switch(paths, "local")
        elif args.action == "set-offline":
            remote_analysis.switch(paths, "offline")
    except remote_analysis.ProviderError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (ValueError, OSError, RecursionError):
        print("无法读取或保存分析后端设置。", file=sys.stderr)
        return 1
    settings = remote_analysis.config(paths)
    result = {key: settings[key] for key in ("provider", "url")}
    print(json.dumps(result, ensure_ascii=False) if args.json else result["provider"])
    return 0


def _server_paths(args) -> Paths:
    paths = Paths.default()
    if not args.home:
        root = paths.root / "server"
        paths = Paths(root, root / "cache", root / "config")
    return paths


def cmd_remote_artifact(args) -> int:
    try:
        if args.action == "publish":
            result = remote_catalog.Catalog(_server_paths(args).root).publish(
                Path(args.target).expanduser(), trial=args.for_trial,
            )
        else:
            result = remote_analysis.artifact_download(Paths.default(), args.target, args.expected_url or "")
    except (remote_analysis.ProviderError, remote_catalog.CatalogError, DependencyError, OSError, sqlite3.Error) as exc:
        print("远程制品操作失败。%s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_publish_fingerprint(args, service: InstallerService) -> int:
    try:
        result = service.publish_fingerprint(args.file, args.reviewed_plan, args.expected_url)
    except (remote_analysis.ProviderError, InstallError, OSError) as exc:
        print("共享安装指纹失败。%s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_serve_analysis(args) -> int:
    try:
        if not 0 <= args.port <= 65535:
            raise ValueError("端口须在 0 至 65535 之间。")
        remote_analysis.serve(_server_paths(args), args.port, lambda url: print(
            json.dumps({"url": url}) if args.json else "分析服务已监听 " + url, flush=True,
        ))
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError) as exc:
        print("无法启动分析服务。%s" % exc, file=sys.stderr)
        return 1
    return 0


def _native_gui() -> str:
    override = os.environ.get("EXEHARBOR_GUI")
    if override:
        return override
    source = Path(__file__).resolve().parents[2] / "build" / "exeharbor"
    return shutil.which("exeharbor") or (str(source) if source.is_file() else "")


def cmd_mime(args) -> int:
    gui = args.gui or _native_gui()
    if not gui or not os.access(gui, os.X_OK) or not Path(gui).is_file():
        print("找不到 ExeHarbor 桌面程序，请先用 CMake 构建。", file=sys.stderr)
        return 2
    path = desktop.register_mime(Paths.default(), str(Path(gui).resolve()))
    print("已注册 .exe 处理器: %s" % path)
    print("如未立即生效，注销重新登录或执行 update-desktop-database。")
    return 0


def cmd_open(args, service: InstallerService) -> int:
    try:
        target = service.open_container(args.appid, mode="app" if args.app else "c",
                                        exact=args.exact)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(target)
    return 0


def cmd_gui(args) -> int:
    gui = _native_gui()
    if not gui:
        print("找不到 ExeHarbor 桌面程序，请先用 CMake 构建。", file=sys.stderr)
        return 2
    env = dict(os.environ)
    entry = os.path.abspath(sys.argv[0])
    if os.access(entry, os.X_OK):
        env.setdefault("EXEHARBOR_BACKEND", entry)
    file = getattr(args, "file", None)
    try:
        return subprocess.call([gui] + (["--", file] if file else []), env=env)
    except OSError as exc:
        print("无法启动 ExeHarbor: %s" % exc, file=sys.stderr)
        return 2


def cmd_setup_analysis(args) -> int:
    try:
        runtime = install_analysis(Paths.default(), args.ghidra_dir, args.ghidra_archive)
    except (OSError, SetupError, ValueError) as exc:
        print("分析组件部署失败: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps({"ready": True, "path": str(runtime)}) if args.json
          else "本机 REA 和 Ghidra 已就绪: %s" % runtime)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exe-manager",
        description="Linux 上的 exe 一键安装与 Wine 容器管理器（本地优先）",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--home", help="数据目录覆盖（等同 EXE_MANAGER_HOME）")
    parser.add_argument("--json", action="store_true", help="JSON 输出")
    sub = parser.add_subparsers(dest="command")

    analyze = sub.add_parser("analyze", help="仅分析文件，不安装")
    analyze.add_argument("file")
    analyze.add_argument("--no-rea", action="store_true", help="跳过 REA，仅用本地规则")
    analyze.set_defaults(func=cmd_analyze)

    prepare = sub.add_parser("prepare", help="检查已安装记录并生成安装计划")
    prepare.add_argument("file")
    mode = prepare.add_mutually_exclusive_group()
    mode.add_argument("--offer-remote", action="store_true", help="先返回需要授权的远程分析提示")
    mode.add_argument("--remote-url", help="明确授权向指定地址发送当前文件的特征")
    prepare.add_argument("--expected-sha", help="指定用户已确认的安装文件 SHA-256")
    prepare.set_defaults(func=cmd_prepare)

    inspect = sub.add_parser("inspect-dependencies", help="读取本机 DLL、EXE 或 MSI 依赖元数据")
    inspect.add_argument("files", nargs="+")

    install = sub.add_parser("install", help="分析并安装 exe")
    install.add_argument("file")
    install.add_argument("-y", "--yes", action="store_true", help="跳过交互确认")
    install.add_argument("--expected-sha", help="指定用户已确认的安装文件 SHA-256")
    install.add_argument("--reviewed-plan", type=int, help="使用向导中已经确认的本地计划记录")
    install.add_argument("--no-deps", action="store_true", help="不安装 winetricks 依赖")
    install.add_argument("--local-dependencies-stdin", action="store_true",
                         help="从标准输入读取已确认的本地依赖 JSON 数组")
    install.add_argument("--no-run-installer", action="store_true",
                         help="只建容器与计划，不运行安装程序")
    install.add_argument("--interactive", action="store_true",
                         help="无静默参数时也运行安装程序（可能弹出窗口）")
    install.add_argument("--preinstall", action="store_true",
                         help="先做一次性容器预安装并记录 diff")
    install.add_argument("--remote-trial-url", help="请求该服务试装已登记的安装器")
    install.add_argument("--no-launch", action="store_true", help="安装后不自动启动")
    install.add_argument("--timeout", type=int, default=1800,
                         help="安装程序超时秒数（默认 1800）")
    install.set_defaults(func=cmd_install)

    list_cmd = sub.add_parser("list", help="列出已安装程序")
    list_cmd.add_argument("--status", action="store_true", help="读取容器状态")
    list_cmd.set_defaults(func=cmd_list)

    run = sub.add_parser("run", help="启动已安装程序")
    run.add_argument("appid")
    run.add_argument("--exact", action="store_true", help="只匹配完整应用 ID")
    run.set_defaults(func=cmd_run)

    uninstall = sub.add_parser("uninstall", help="卸载当前程序（不误删共享容器）")
    uninstall.add_argument("appid", help="完整应用 ID")
    uninstall.add_argument("-y", "--yes", action="store_true")
    uninstall.add_argument("--purge", action="store_true", help="同时删除该程序的容器")
    uninstall.set_defaults(func=cmd_uninstall)

    processes = sub.add_parser("processes", help="读取所选应用所在容器的进程")
    processes.add_argument("appid", help="完整应用 ID")
    processes.set_defaults(func=cmd_processes)

    terminate = sub.add_parser("terminate", help="结束所选应用的进程")
    terminate.add_argument("appid", help="完整应用 ID")
    terminate.add_argument("pid", type=int)
    terminate.add_argument("image", help="列表中的程序文件名")
    terminate.add_argument("-y", "--yes", action="store_true")
    terminate.set_defaults(func=cmd_terminate)

    stop = sub.add_parser("stop", help="关闭所选或全部已登记的 Wine 容器")
    stop_target = stop.add_mutually_exclusive_group(required=True)
    stop_target.add_argument("appid", nargs="?", help="完整应用 ID")
    stop_target.add_argument("--all", action="store_true")
    stop.add_argument("-y", "--yes", action="store_true")
    stop.set_defaults(func=cmd_stop)

    sub.add_parser("audit", help="查看最近 200 条本机审计记录")
    export = sub.add_parser("export-logs", help="导出本机审计记录和运行日志 ZIP")
    export.add_argument("destination", help="ZIP 保存路径")
    export.add_argument("--overwrite", action="store_true", help="覆盖已经存在的文件")
    provider = sub.add_parser("analysis-provider", help="读取或切换分析后端")
    provider.add_argument("action", choices=("status", "set-local", "set-remote", "set-offline"),
                          nargs="?", default="status",
                          help="set-remote 从标准输入读取包含 url 和 token 的 JSON 对象")
    serve = sub.add_parser("serve-analysis", help="启动回环 IPv4 特征分析服务")
    serve.add_argument("--port", type=int, default=8765, help="监听端口，0 表示自动分配")
    artifact = sub.add_parser("remote-artifact", help="服务器发布已授权制品，或客户端下载制品")
    artifact.add_argument("action", choices=("publish", "download"))
    artifact.add_argument("target", help="发布时为文件路径，下载时为 SHA-256")
    artifact.add_argument("--expected-url", help="校验下载来源")
    artifact.add_argument("--for-trial", action="store_true", help="仅登记为服务端试装的安装器")
    share = sub.add_parser("publish-fingerprint", help="共享已成功安装的指纹和依赖摘要")
    share.add_argument("file")
    share.add_argument("--reviewed-plan", type=int, required=True)
    share.add_argument("--expected-url", required=True)
    share.set_defaults(func=cmd_publish_fingerprint)

    doctor = sub.add_parser("doctor", help="检查 Wine、Winetricks 与 REA 环境")
    doctor.set_defaults(func=cmd_doctor)

    setup = sub.add_parser("setup-analysis", help="部署并验证本机 REA 和 Ghidra")
    ghidra = setup.add_mutually_exclusive_group()
    ghidra.add_argument("--ghidra-dir", default="", help="复用现有 Ghidra 目录")
    ghidra.add_argument("--ghidra-archive", default="", help="使用已下载的 Ghidra 发布包")

    key = sub.add_parser("key", help="本机 API Key")
    key.add_argument("action", choices=("init", "show", "status", "verify", "rotate"), nargs="?",
                     default="show")
    key.set_defaults(func=cmd_key)

    mime = sub.add_parser("mime", help="注册 .exe 双击处理器")
    mime.add_argument("action", choices=("install",), nargs="?", default="install")
    mime.add_argument("--gui", help="原生 ExeHarbor 桌面程序路径")
    mime.set_defaults(func=cmd_mime)

    open_cmd = sub.add_parser("open", help="打开程序容器目录")
    open_cmd.add_argument("appid")
    open_cmd.add_argument("--app", action="store_true", help="打开程序安装目录")
    open_cmd.add_argument("--exact", action="store_true", help="只匹配完整应用 ID")
    open_cmd.set_defaults(func=cmd_open)

    gui = sub.add_parser("gui", help="启动图形界面")
    gui.add_argument("file", nargs="?")
    gui.set_defaults(func=cmd_gui)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.home:
        os.environ["EXE_MANAGER_HOME"] = args.home
    if args.command == "gui":
        return cmd_gui(args)
    if args.command == "mime":
        return cmd_mime(args)
    if args.command == "key":
        return cmd_key(args)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "export-logs":
        return cmd_export_logs(args)
    if args.command == "analysis-provider":
        return cmd_analysis_provider(args)
    if args.command == "serve-analysis":
        return cmd_serve_analysis(args)
    if args.command == "remote-artifact":
        return cmd_remote_artifact(args)
    if args.command == "setup-analysis":
        return cmd_setup_analysis(args)
    if args.command == "inspect-dependencies":
        return cmd_inspect_dependencies(args)
    if not getattr(args, "command", None):
        if _native_gui():
            return cmd_gui(args)
        parser.print_help()
        return 0

    service = InstallerService(Paths.default())
    try:
        return int(args.func(args, service))
    finally:
        service.db.close()
