"""路径与运行环境配置（全部用户态，无 root）。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_DIR_NAME = "exe-manager"


def _xdg(env_name: str, fallback: str) -> Path:
    return Path(os.environ.get(env_name, fallback)).expanduser()


@dataclass
class Paths:
    """所有可写目录。EXE_MANAGER_HOME 可整体重定向，便于测试。"""

    root: Path
    cache: Path
    config: Path

    @classmethod
    def default(cls) -> "Paths":
        override = os.environ.get("EXE_MANAGER_HOME")
        if override:
            root = Path(override).expanduser().resolve()
            return cls(root=root, cache=root / "cache", config=root / "config")
        root = _xdg("XDG_DATA_HOME", "~/.local/share") / APP_DIR_NAME
        cache = _xdg("XDG_CACHE_HOME", "~/.cache") / APP_DIR_NAME
        config = _xdg("XDG_CONFIG_HOME", "~/.config") / APP_DIR_NAME
        return cls(root=root, cache=cache, config=config)

    @property
    def db_path(self) -> Path:
        return self.root / "manager.db"

    @property
    def containers(self) -> Path:
        return self.root / "containers"

    @property
    def apps(self) -> Path:
        return self.root / "apps"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def credentials(self) -> Path:
        return self.config / "credentials.json"

    @property
    def applications_dir(self) -> Path:
        return _xdg("XDG_DATA_HOME", "~/.local/share") / "applications"

    @property
    def mimeapps(self) -> Path:
        return _xdg("XDG_CONFIG_HOME", "~/.config") / "mimeapps.list"

    @property
    def desktop_dir(self) -> Path:
        desktop = _xdg("XDG_DESKTOP_DIR", "~/Desktop")
        if desktop.is_dir():
            return desktop
        localized = Path.home() / "桌面"
        return localized if localized.is_dir() else desktop

    def ensure(self) -> None:
        for path in (self.root, self.cache, self.config, self.containers,
                     self.apps, self.logs):
            path.mkdir(parents=True, exist_ok=True)


def default_win_version(arch: str = "") -> str:
    if arch == "x86" and os.environ.get("EXE_MANAGER_WIN7_X86") == "1":
        return "win7"
    return os.environ.get("EXE_MANAGER_WIN_VERSION", "win10")
