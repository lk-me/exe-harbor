"""纯 Python PE 解析（无第三方依赖，作为 REA 不可用时的降级路径）。"""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MACHINES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
}

SUBSYSTEMS = {
    1: "native",
    2: "gui",
    3: "console",
    9: "windows-ce",
    10: "efi-app",
}

DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_SECURITY = 4
DIR_CLR = 14


class PEFormatError(ValueError):
    """不是可解析的 PE 文件。"""


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_pointer: int
    characteristics: int
    entropy: float = 0.0

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "va": self.virtual_address,
            "vsize": self.virtual_size,
            "raw_size": self.raw_size,
            "raw_ptr": self.raw_pointer,
            "characteristics": self.characteristics,
            "entropy": round(self.entropy, 4),
        }


@dataclass
class PEInfo:
    path: str
    sha256: str
    size: int
    machine: str
    machine_raw: int
    subsystem: str
    subsystem_raw: int
    timestamp: int
    characteristics: int
    entry_point_rva: int
    image_base: int
    pe32_plus: bool
    sections: List[Section] = field(default_factory=list)
    imports: Dict[str, List[str]] = field(default_factory=dict)
    has_resources: bool = False
    has_signature: bool = False
    is_dotnet: bool = False
    overlay_offset: int = 0
    overlay_size: int = 0
    strings: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def arch(self) -> str:
        return self.machine

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta < section.raw_size:
                    return section.raw_pointer + delta
                return None
        return None

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "machine": self.machine,
            "subsystem": self.subsystem,
            "timestamp": self.timestamp,
            "characteristics": self.characteristics,
            "entry_point_rva": self.entry_point_rva,
            "image_base": self.image_base,
            "pe32_plus": self.pe32_plus,
            "sections": [s.to_dict() for s in self.sections],
            "imports": {k: sorted(v) for k, v in self.imports.items()},
            "has_resources": self.has_resources,
            "has_signature": self.has_signature,
            "is_dotnet": self.is_dotnet,
            "overlay_offset": self.overlay_offset,
            "overlay_size": self.overlay_size,
            "warnings": self.warnings,
        }


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        offset = struct.unpack_from("<I", data, 0x3C)[0]
    except struct.error:
        return False
    return offset + 4 <= len(data) and data[offset:offset + 4] == b"PE\x00\x00"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = float(len(data))
    result = 0.0
    for count in counts:
        if count:
            p = count / total
            result -= p * math.log2(p)
    return result


def _read_cstr(data: bytes, offset: int, limit: int = 256) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("latin-1", "replace")


def _extract_strings(data: bytes, limit: int = 20000) -> List[str]:
    view = data[: min(len(data), 4 * 1024 * 1024)]
    found = set()
    for match in re.finditer(rb"[ -~]{5,120}", view):
        found.add(match.group(0).decode("latin-1"))
        if len(found) >= limit:
            break
    utf16 = re.compile(rb"(?:[ -~]\x00){5,80}")
    for match in utf16.finditer(view):
        found.add(match.group(0).decode("utf-16-le", "replace"))
        if len(found) >= limit:
            break
    return sorted(found)


def _parse_sections(data: bytes, count: int, table_offset: int) -> List[Section]:
    sections: List[Section] = []
    for index in range(count):
        base = table_offset + index * 40
        if base + 40 > len(data):
            break
        raw_name = data[base:base + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("latin-1", "replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, base + 8)
        characteristics = struct.unpack_from("<I", data, base + 36)[0]
        blob = data[raw_ptr:raw_ptr + raw_size] if raw_size else b""
        sections.append(Section(
            name=name,
            virtual_address=va,
            virtual_size=vsize,
            raw_size=raw_size,
            raw_pointer=raw_ptr,
            characteristics=characteristics,
            entropy=entropy(blob),
        ))
    return sections


def _parse_imports(data: bytes, pe: PEInfo, import_rva: int, import_size: int) -> None:
    if not import_rva:
        return
    offset = pe.rva_to_offset(import_rva)
    if offset is None:
        return
    thunk_size = 8 if pe.pe32_plus else 4
    thunk_fmt = "<Q" if pe.pe32_plus else "<I"
    ordinal_flag = 1 << (63 if pe.pe32_plus else 31)
    cursor = offset
    for _ in range(4096):
        if cursor + 20 > len(data):
            break
        desc = struct.unpack_from("<IIIII", data, cursor)
        if not any(desc):
            break
        original_first_thunk, _stamp, _forwarder, name_rva, first_thunk = desc
        dll = _read_cstr(data, pe.rva_to_offset(name_rva) or 0).lower()
        functions: List[str] = []
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = pe.rva_to_offset(thunk_rva) if thunk_rva else None
        if dll and thunk_offset is not None:
            for _index in range(2048):
                if thunk_offset + thunk_size > len(data):
                    break
                value = struct.unpack_from(thunk_fmt, data, thunk_offset)[0]
                if value == 0:
                    break
                if value & ordinal_flag:
                    functions.append("#%d" % (value & 0xFFFF))
                else:
                    hint_name = pe.rva_to_offset(value & 0x7FFFFFFF)
                    if hint_name is not None and hint_name + 2 < len(data):
                        functions.append(_read_cstr(data, hint_name + 2))
                thunk_offset += thunk_size
            pe.imports.setdefault(dll, []).extend(functions)
        cursor += 20


def parse_pe(path: str) -> PEInfo:
    file_path = Path(path)
    data = file_path.read_bytes()
    if not is_pe(data):
        raise PEFormatError("不是 PE 文件: %s" % path)

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    machine_raw, section_count, timestamp = struct.unpack_from("<HHI", data, pe_offset + 4)
    opt_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
    opt_offset = pe_offset + 24
    if opt_offset + 2 > len(data):
        raise PEFormatError("可选头被截断")
    magic = struct.unpack_from("<H", data, opt_offset)[0]
    pe32_plus = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise PEFormatError("未知可选头 magic: 0x%x" % magic)

    entry_point = struct.unpack_from("<I", data, opt_offset + 16)[0]
    if pe32_plus:
        image_base = struct.unpack_from("<Q", data, opt_offset + 24)[0]
    else:
        image_base = struct.unpack_from("<I", data, opt_offset + 28)[0]
    subsystem_raw = struct.unpack_from("<H", data, opt_offset + 68)[0]
    dirs_offset = opt_offset + (112 if pe32_plus else 96)
    dirs_count = struct.unpack_from("<I", data, opt_offset + (108 if pe32_plus else 92))[0]

    directories: List[Tuple[int, int]] = []
    for index in range(min(dirs_count, 16)):
        base = dirs_offset + index * 8
        if base + 8 > len(data):
            break
        directories.append(struct.unpack_from("<II", data, base))

    def directory(index: int) -> Tuple[int, int]:
        if index < len(directories):
            return directories[index]
        return (0, 0)

    sections = _parse_sections(data, section_count, opt_offset + opt_size)
    info = PEInfo(
        path=str(file_path.resolve()),
        sha256=sha256_file(path),
        size=len(data),
        machine=MACHINES.get(machine_raw, "unknown"),
        machine_raw=machine_raw,
        subsystem=SUBSYSTEMS.get(subsystem_raw, "unknown"),
        subsystem_raw=subsystem_raw,
        timestamp=timestamp,
        characteristics=characteristics,
        entry_point_rva=entry_point,
        image_base=image_base,
        pe32_plus=pe32_plus,
        sections=sections,
        has_resources=bool(directory(DIR_RESOURCE)[0]),
        has_signature=bool(directory(DIR_SECURITY)[0]),
        is_dotnet=bool(directory(DIR_CLR)[0]),
    )

    import_rva, import_size = directory(DIR_IMPORT)
    try:
        _parse_imports(data, info, import_rva, import_size)
    except Exception as exc:  # 坏样本不应中断分析
        info.warnings.append("导入表解析失败: %s" % exc)

    section_end = 0
    for section in sections:
        section_end = max(section_end, section.raw_pointer + section.raw_size)
    if 0 < section_end < len(data):
        info.overlay_offset = section_end
        info.overlay_size = len(data) - section_end

    info.strings = _extract_strings(data)
    if not sections:
        info.warnings.append("无节表")
    return info
