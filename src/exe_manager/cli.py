"""命令行入口：可脚本化，也是 GUI 之外的验收路径。"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__, desktop
from .config import Paths
from .core import ApprovalRequired, InstallError, InstallerService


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
    from . import analyzer

    try:
        result = analyzer.analyze(args.file, use_rea=not args.no_rea)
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


def cmd_install(args, service: InstallerService) -> int:
    try:
        outcome = service.install(
            args.file, assume_yes=args.yes,
            install_dependencies=not args.no_deps,
            run_installer=not args.no_run_installer,
            interactive=args.interactive, do_preinstall=args.preinstall,
            launch=not args.no_launch, timeout=args.timeout,
        )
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
        outcome = service.install(
            args.file, assume_yes=True,
            install_dependencies=not args.no_deps,
            run_installer=not args.no_run_installer,
            interactive=args.interactive, do_preinstall=args.preinstall,
            launch=not args.no_launch, timeout=args.timeout,
        )
    except InstallError as exc:
        print("安装失败: %s" % exc, file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
    else:
        if outcome.status == "already-installed":
            print("已安装: %s (%s)" % (outcome.name, outcome.appid))
        else:
            print("完成: %s (%s)" % (outcome.name, outcome.appid))
            print("入口  : %s" % (outcome.entry or "未定位"))
            print("容器  : %s" % outcome.container_path)
            if outcome.desktop_file:
                print("快捷方式: %s" % outcome.desktop_file)
        print("启动  : %s" % ("已启动" if outcome.launched else "未启动"))
        for note in outcome.notes:
            print("提示  : %s" % note)
    return 0


def cmd_list(args, service: InstallerService) -> int:
    apps = service.list_apps()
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
        app = service.run_app(args.appid)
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
    return 0


def cmd_doctor(args, service: InstallerService) -> int:
    report = service.doctor()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for key in ("wine", "winetricks", "rea", "node", "npm", "display"):
            print("%-10s: %s" % (key, report.get(key) or "未检测到"))
        print("%-10s: %s" % ("PyQt5", "可用" if report.get("pyqt5") else "未安装"))
        print("%-10s: %.1f GB" % ("磁盘剩余", report.get("disk_free_gb", 0)))
        print("%-10s: %s" % ("数据目录", report["paths"]["root"]))
    return 0 if report.get("ok") else 1


def cmd_key(args, service: InstallerService) -> int:
    from . import security

    if args.action == "init":
        key, created = security.ensure_local_key(service.paths)
        print("本机 Key 已%s: %s" % ("生成" if created else "存在", key))
    else:
        data = security.load_credentials(service.paths)
        if not data.get("api_key"):
            print("尚未初始化，执行 `exe-manager key init`。")
            return 1
        print(data["api_key"])
    return 0


def cmd_mime(args, service: InstallerService) -> int:
    path = desktop.register_mime(service.paths)
    print("已注册 .exe 处理器: %s" % path)
    print("如未立即生效，注销重新登录或执行 update-desktop-database。")
    return 0


def cmd_open(args, service: InstallerService) -> int:
    try:
        target = service.open_container(args.appid, mode="app" if args.app else "c")
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(target)
    return 0


def cmd_gui(args, service: InstallerService) -> int:
    try:
        from .gui.app import run_gui
    except Exception as exc:
        print("GUI 不可用: %s" % exc, file=sys.stderr)
        print("请安装 PyQt5（Debian/Ubuntu: sudo apt install python3-pyqt5），"
              "或使用命令行子命令。", file=sys.stderr)
        return 2
    return run_gui(install_path=args.file)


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

    install = sub.add_parser("install", help="分析并安装 exe")
    install.add_argument("file")
    install.add_argument("-y", "--yes", action="store_true", help="跳过交互确认")
    install.add_argument("--no-deps", action="store_true", help="不安装 winetricks 依赖")
    install.add_argument("--no-run-installer", action="store_true",
                         help="只建容器与计划，不运行安装程序")
    install.add_argument("--interactive", action="store_true",
                         help="无静默参数时也运行安装程序（可能弹出窗口）")
    install.add_argument("--preinstall", action="store_true",
                         help="先做一次性容器预安装并记录 diff")
    install.add_argument("--no-launch", action="store_true", help="安装后不自动启动")
    install.add_argument("--timeout", type=int, default=1800,
                         help="安装程序超时秒数（默认 1800）")
    install.set_defaults(func=cmd_install)

    list_cmd = sub.add_parser("list", help="列出已安装程序")
    list_cmd.set_defaults(func=cmd_list)

    run = sub.add_parser("run", help="启动已安装程序")
    run.add_argument("appid")
    run.set_defaults(func=cmd_run)

    uninstall = sub.add_parser("uninstall", help="卸载当前程序（不误删共享容器）")
    uninstall.add_argument("appid")
    uninstall.add_argument("-y", "--yes", action="store_true")
    uninstall.add_argument("--purge", action="store_true", help="同时删除该程序的容器")
    uninstall.set_defaults(func=cmd_uninstall)

    doctor = sub.add_parser("doctor", help="检查 wine/winetricks/REA/PyQt5 环境")
    doctor.set_defaults(func=cmd_doctor)

    key = sub.add_parser("key", help="本机 API Key")
    key.add_argument("action", choices=("init", "show"), nargs="?", default="show")
    key.set_defaults(func=cmd_key)

    mime = sub.add_parser("mime", help="注册 .exe 双击处理器")
    mime.add_argument("action", choices=("install",), nargs="?", default="install")
    mime.set_defaults(func=cmd_mime)

    open_cmd = sub.add_parser("open", help="打开程序容器目录")
    open_cmd.add_argument("appid")
    open_cmd.add_argument("--app", action="store_true", help="打开程序安装目录")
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
    if not getattr(args, "command", None):
        try:
            from .gui.app import run_gui
        except Exception:
            parser.print_help()
            return 0
        return run_gui()

    service = InstallerService(Paths.default())
    try:
        return int(args.func(args, service))
    finally:
        service.db.close()
