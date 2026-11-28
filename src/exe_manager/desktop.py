"""桌面入口、图标与 .exe MIME 处理器注册。"""

from __future__ import annotations

import configparser
import os
import shlex
import shutil
from pathlib import Path
from typing import List, Optional

HANDLED_MIMES = (
    "application/x-ms-dos-executable",
    "application/x-msi",
    "application/x-msi-file",
)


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


def _exec_line(parts: List[str]) -> str:
    return " ".join(shlex.quote(part) for part in parts)


def _write_desktop(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass
    return path


def create_manager_entry(paths) -> Path:
    content = "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        "Name=EXE Manager",
        "Comment=双击 exe 一键安装与 Wine 容器管理",
        "Exec=%s gui %%f" % _exec_line(manager_argv()),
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
        "Name=%s" % name,
        "Comment=由 EXE Manager 安装",
        "Exec=%s run %s" % (_exec_line(manager_argv()), appid),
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


def register_mime(paths) -> Path:
    create_manager_entry(paths)
    mime_file = paths.config.parent / "mimeapps.list"
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    try:
        parser.read(mime_file, encoding="utf-8")
    except (OSError, configparser.Error):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
    section = "Default Applications"
    if not parser.has_section(section):
        parser.add_section(section)
    for mime in HANDLED_MIMES:
        parser.set(section, mime, "exe-manager.desktop")
    mime_file.parent.mkdir(parents=True, exist_ok=True)
    with open(mime_file, "w", encoding="utf-8") as handle:
        parser.write(handle)
    return mime_file
