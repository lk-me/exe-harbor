"""桌面入口、图标与 .exe MIME 处理器注册。"""

from __future__ import annotations

import configparser
import os
import shlex
import shutil
from pathlib import Path
from typing import List, Optional

HANDLED_MIMES = (
    "application/vnd.microsoft.portable-executable",
    "application/x-ms-dos-executable",
    "application/x-msi",
    "application/x-msi-file",
)

EXEC_RESERVED = frozenset(" \t\n\"'\\><~|&;$*?#()`")


def manager_argv() -> List[str]:
    override = os.environ.get("EXE_MANAGER_CMD")
    if override:
        return shlex.split(override)
    found = shutil.which("exe-manager")
    if found:
        return [found]
    project_script = Path(__file__).resolve().parents[2] / "scripts" / "exe-manager"
    if project_script.is_file():
        return [str(project_script)]
    return ["exe-manager"]


def _string_value(value: str) -> str:
    return (value.replace("\\", "\\\\").replace("\n", "\\n")
            .replace("\r", "\\r").replace("\t", "\\t"))


def _exec_argument(arg: str) -> str:
    arg = arg.replace("%", "%%")
    if not arg or EXEC_RESERVED.intersection(arg):
        escaped = "".join("\\" + char if char in '\\"$`' else char for char in arg)
        arg = '"' + escaped + '"'
    return _string_value(arg)


def _exec_line(parts: List[str]) -> str:
    return " ".join(_exec_argument(part) for part in parts)


def _write_desktop(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass
    return path


def create_manager_entry(paths, gui: Optional[str] = None) -> Path:
    command = [gui] if gui else manager_argv() + ["gui"]
    content = "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        "Name=ExeHarbor",
        "Comment=双击 exe 一键安装与 Wine 容器管理",
        "Exec=%s %%f" % _exec_line(command),
        "Terminal=false",
        "Categories=Utility;",
        "MimeType=%s;" % ";".join(HANDLED_MIMES),
        "StartupNotify=true",
        "",
    ])
    return _write_desktop(paths.applications_dir / "exe-manager.desktop", content)


def create_app_entry(paths, appid: str, name: str) -> Path:
    filename = "exe-manager-%s.desktop" % appid
    content = "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        "Name=%s" % _string_value(name),
        "Comment=由 ExeHarbor 安装",
        "Exec=%s" % _exec_line(manager_argv() + ["run", appid]),
        "Terminal=false",
        "Icon=application-x-executable",
        "Categories=Utility;",
        "X-EXE-Manager-AppId=%s" % appid,
        "",
    ])
    entry = _write_desktop(paths.applications_dir / filename, content)
    desktop = paths.desktop_dir / filename
    try:
        desktop.parent.mkdir(parents=True, exist_ok=True)
        desktop.write_text(content, encoding="utf-8")
        os.chmod(desktop, 0o755)
    except OSError:
        pass
    return entry


def remove_app_entry(paths, desktop_file: Optional[str] = None,
                     appid: str = "") -> None:
    candidates = []
    if desktop_file:
        candidates.append(Path(desktop_file))
    if appid:
        candidates.append(paths.applications_dir / ("exe-manager-%s.desktop" % appid))
        candidates.append(paths.desktop_dir / ("exe-manager-%s.desktop" % appid))
    for path in candidates:
        try:
            if path.is_file():
                path.unlink()
        except OSError:
            pass


def register_mime(paths, gui: Optional[str] = None) -> Path:
    create_manager_entry(paths, gui)
    mime_file = paths.mimeapps
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    try:
        parser.read(mime_file, encoding="utf-8")
    except (OSError, configparser.Error):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
    entry = "exe-manager.desktop"
    for section in ("Default Applications", "Added Associations"):
        if not parser.has_section(section):
            parser.add_section(section)
        for mime in HANDLED_MIMES:
            previous = parser.get(section, mime, fallback="").split(";")
            entries = [entry] + [item for item in previous if item and item != entry]
            parser.set(section, mime, ";".join(entries) + ";")
    mime_file.parent.mkdir(parents=True, exist_ok=True)
    with open(mime_file, "w", encoding="utf-8") as handle:
        parser.write(handle)
    return mime_file
