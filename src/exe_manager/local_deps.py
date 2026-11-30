"""Inspect and install user-approved local Windows dependency files."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import struct
import tempfile
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Optional, Tuple

from .analyzer import OLE_MAGIC
from .deps import DependencyError
from .pe import MACHINES, sha256_file

EXTENSIONS = {".dll": "dll", ".exe": "exe", ".msi": "msi"}
RESERVED_NAMES = re.compile(r"con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]", re.IGNORECASE)
CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class LocalDependency:
    path: Path
    kind: str
    arch: str
    sha256: str
    size: int
    args: Tuple[str, ...]
    cached: Optional[Path] = None

    @property
    def interactive(self) -> bool:
        return self.kind != "dll" and not self.args

    def manifest(self) -> dict:
        return {"path": str(self.path), "name": self.path.name, "kind": self.kind,
                "sha256": self.sha256, "size": self.size, "arch": self.arch,
                "args": list(self.args), "interactive": self.interactive}


def _image_arch(stream, kind: str, size: int) -> str:
    if kind == "msi":
        if stream.read(8) != OLE_MAGIC:
            raise DependencyError("文件没有 Windows Installer 所需的复合文档头。")
        return "unknown"

    header = stream.read(64)
    if len(header) != 64 or header[:2] != b"MZ":
        raise DependencyError("文件不是有效的 PE 映像。")
    offset = struct.unpack_from("<I", header, 60)[0]
    if offset < 64:
        raise DependencyError("PE 头位置无效。")
    stream.seek(offset)
    pe = stream.read(26)
    if len(pe) != 26 or pe[:4] != b"PE\0\0":
        raise DependencyError("文件缺少有效的 PE 头。")
    machine = struct.unpack_from("<H", pe, 4)[0]
    optional_size, flags, magic = struct.unpack_from("<HHH", pe, 20)
    arch = MACHINES.get(machine, "unknown")
    if arch not in ("x86", "x64") or magic != (0x10B if arch == "x86" else 0x20B):
        raise DependencyError("依赖只支持架构明确的 x86 或 x64 PE 映像。")
    if (optional_size < (96 if arch == "x86" else 112) or offset + 24 + optional_size > size
            or not flags & 0x0002
            or bool(flags & 0x2000) != (kind == "dll")):
        raise DependencyError("PE 映像类型与文件扩展名不一致或可选头无效。")
    return arch


def inspect(path: str, copy_to: Optional[Path] = None, max_bytes: Optional[int] = None) -> LocalDependency:
    source = Path(os.path.abspath(os.path.expanduser(path)))
    kind = EXTENSIONS.get(source.suffix.lower())
    if not kind:
        raise DependencyError("请选择本地 DLL、EXE 或 MSI 文件: %s" % source)
    name = source.name
    if (any(ch in '\\/:*?"<>|' or ord(ch) < 32 or ord(ch) == 127 for ch in name)
            or RESERVED_NAMES.fullmatch(name.split(".", 1)[0].rstrip(" "))):
        raise DependencyError("Windows 文件名无效: %s" % name)

    try:
        # Open nonblocking so an accidentally selected FIFO cannot stall the wizard.
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise DependencyError("请提供普通文件。")
            if max_bytes is not None and before.st_size > max_bytes:
                raise DependencyError("依赖文件超过大小限制。")
            arch = _image_arch(stream, kind, before.st_size)
            stream.seek(0)
            digest = hashlib.sha256()
            size = 0
            with copy_to.open("xb") if copy_to else nullcontext() as output:
                for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
                    size += len(chunk)
                    if max_bytes is not None and size > max_bytes:
                        raise DependencyError("依赖文件超过大小限制。")
                    digest.update(chunk)
                    if output is not None:
                        output.write(chunk)
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise DependencyError("读取过程中依赖文件发生变化。")
    except (OSError, ValueError, DependencyError) as exc:
        raise DependencyError("%s: %s" % (source, exc)) from exc
    args = ("/qn", "/norestart") if kind == "msi" else ()
    return LocalDependency(source, kind, arch, digest.hexdigest(), before.st_size, args)


def review(items, target_arch: str) -> list:
    if not isinstance(items, list) or len(items) > 32:
        raise DependencyError("本地依赖清单必须是最多包含 32 个条目的数组。")
    reviewed = []
    seen = set()
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise DependencyError("本地依赖缺少文件路径。")
        expected = item.get("sha256")
        args = item.get("args", [])
        if (not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)
                or not isinstance(args, list) or len(args) > 64
                or any(not isinstance(arg, str) or not arg or len(arg) > 4096
                       or any(ord(ch) < 32 for ch in arg) for arg in args)):
            raise DependencyError("依赖摘要或安装参数格式无效。")
        dep = inspect(item["path"])
        if dep.sha256 != expected:
            raise DependencyError("依赖文件在选择后已发生变化，请重新选择: %s" % dep.path)
        if dep.kind == "dll":
            if args:
                raise DependencyError("DLL 不接受安装参数: %s" % dep.path.name)
            if dep.arch != target_arch:
                raise DependencyError("DLL 架构 %s 与目标容器 %s 不一致: %s" %
                                      (dep.arch, target_arch, dep.path.name))
            key = ("dll", dep.path.name.casefold())
        else:
            if dep.arch == "x64" and target_arch == "x86":
                raise DependencyError("x64 安装包不能安装到 x86 容器: %s" % dep.path.name)
            key = ("package", dep.sha256)
        if key in seen:
            raise DependencyError("本地依赖重复或 DLL 文件名冲突: %s" % dep.path.name)
        seen.add(key)
        reviewed.append(replace(dep, args=tuple(args)))
    return reviewed


def cache_artifacts(root: Path, db, reviewed: list) -> list:
    store = root / "dep_artifacts"
    if store.is_symlink():
        raise DependencyError("本地制品目录不能是符号链接。")
    store.mkdir(mode=0o700, exist_ok=True)
    cached = []
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=str(store)) as staging:
        files = []
        for index, dep in enumerate(reviewed):
            temporary = Path(staging) / str(index)
            current = inspect(str(dep.path), temporary)
            if current.sha256 != dep.sha256 or current.kind != dep.kind or current.arch != dep.arch:
                raise DependencyError("依赖文件在确认后已发生变化，请重新选择: %s" % dep.path)
            files.append((dep, temporary))
        for dep, temporary in files:
            target = store / (dep.sha256 + "." + dep.kind)
            if not target.is_symlink() and target.is_file() and sha256_file(str(target)) == dep.sha256:
                temporary.unlink()
            else:
                temporary.chmod(0o400)
                os.replace(temporary, target)
            artifact = replace(dep, cached=target)
            db.remember_dep_artifact(artifact.manifest(), str(target))
            cached.append(artifact)
    return cached


def copy_dll(prefix: Path, entry: Path, dep: LocalDependency) -> dict:
    drive = prefix.resolve() / "drive_c"
    folder = entry.parent
    try:
        relative = folder.resolve().relative_to(drive)
    except (OSError, RuntimeError, ValueError) as exc:
        raise DependencyError("DLL 的目标目录超出当前 Wine C 盘。") from exc
    if relative.parts and relative.parts[0].casefold() == "windows":
        raise DependencyError("DLL 的目标目录不能是 Windows 系统目录。")

    matches = [path for path in folder.iterdir() if path.name.casefold() == dep.path.name.casefold()]
    if matches:
        if (len(matches) == 1 and not matches[0].is_symlink() and matches[0].is_file()
                and sha256_file(str(matches[0])) == dep.sha256):
            return {"status": "reused", "destination": str(matches[0])}
        raise DependencyError("应用目录已有同名 DLL: %s" % dep.path.name)

    destination = folder / dep.path.name
    with tempfile.TemporaryDirectory(prefix=".dep-", dir=str(folder)) as staging:
        temporary = Path(staging) / "library"
        shutil.copyfile(dep.cached, temporary)
        if sha256_file(str(temporary)) != dep.sha256:
            raise DependencyError("缓存 DLL 摘要不符: %s" % dep.path.name)
        os.link(temporary, destination)
    return {"status": "copied", "destination": str(destination)}
