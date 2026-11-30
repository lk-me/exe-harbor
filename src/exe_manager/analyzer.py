"""二进制分析：PE 结构 + 框架/安装器识别 + 依赖规则，可选叠加 REA。"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import fingerprint, local_ai, rea
from .config import default_win_version
from .pe import PEFormatError, PEInfo, is_pe, parse_pe, sha256_file

ARCHIVE_MAGIC = (
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
)
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

INSTALLER_SILENT_ARGS = {
    "nsis": "/S",
    "inno": "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-",
    "installshield": "/s /v\"/qn\"",
    "msi": "/qn /norestart",
    "wix": "/quiet",
    "squirrel": "--silent",
}

# (导入 DLL 特征, winetricks verb, 说明)
RUNTIME_RULES = (
    (("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "concrt140.dll",
      "mfc140.dll", "mfc140u.dll"), "vcrun2022", "Visual C++ 2015-2022 运行库"),
    (("msvcr120.dll", "msvcp120.dll", "mfc120.dll"),
     "vcrun2013", "Visual C++ 2013 运行库"),
    (("msvcr110.dll", "msvcp110.dll"), "vcrun2012", "Visual C++ 2012 运行库"),
    (("msvcr100.dll", "msvcp100.dll"), "vcrun2010", "Visual C++ 2010 运行库"),
    (("msvcr90.dll", "msvcp90.dll"), "vcrun2008", "Visual C++ 2008 运行库"),
    (("msvcr80.dll", "msvcp80.dll"), "vcrun2005", "Visual C++ 2005 运行库"),
    (("msvbvm60.dll",), "vb6run", "VB6 运行库"),
    (("d3dx9_24.dll", "d3dx9_43.dll", "d3dx9_31.dll"),
     "d3dx9", "DirectX 9 扩展"),
    (("d3dcompiler_43.dll",), "d3dcompiler_43", "DirectX 着色器编译库"),
    (("xinput1_3.dll",), "xinput", "XInput 手柄支持"),
    (("msxml3.dll", "msxml6.dll"), "msxml6", "MSXML 运行库"),
)
WINETRICKS_VERBS = frozenset({verb for _dlls, verb, _reason in RUNTIME_RULES} | {"dotnet48"})
DLL_NAME = re.compile(r"[a-z0-9_.+-]{1,76}\.dll")


class AnalysisError(RuntimeError):
    pass


def slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", value or "").strip("-._").lower()
    return cleaned or "app"


def detect_archive(path: str) -> Tuple[bool, str]:
    suffix = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as handle:
            head = handle.read(8)
    except OSError:
        head = b""
    for magic, label in ARCHIVE_MAGIC:
        if head.startswith(magic):
            return True, label
    if suffix in (".zip", ".7z", ".rar", ".gz", ".tar"):
        return True, suffix.lstrip(".")
    return False, ""


def detect_installer(path: str, pe: Optional[PEInfo], strings: List[str]) -> str:
    suffix = os.path.splitext(path)[1].lower()
    if suffix == ".msi":
        return "msi"
    blob = "\n".join(strings).lower()
    if "inno setup" in blob or "innosetup" in blob:
        return "inno"
    if "nullsoft" in blob or "nsis" in blob:
        return "nsis"
    if "installshield" in blob:
        return "installshield"
    if "wixbundle" in blob or "wix toolset" in blob:
        return "wix"
    if "squirrel" in blob:
        return "squirrel"
    if "pyinstaller" in blob:
        return "pyinstaller"
    if "7-zip sfx" in blob or "7z sfx" in blob:
        return "7z-sfx"
    if pe is not None and pe.subsystem == "gui" and pe.overlay_size > 0:
        if "nsis" in blob:
            return "nsis"
    return "none"


def detect_framework(pe: Optional[PEInfo], strings: List[str],
                     installer: str) -> Tuple[str, List[str], List[Dict[str, object]]]:
    """返回 (运行时, 备注, 附加依赖)。"""
    if pe is None:
        return "unknown", [], []
    blob = "\n".join(strings).lower()
    imports = set(pe.imports)
    notes: List[str] = []
    deps: List[Dict[str, object]] = []

    if pe.is_dotnet or "mscoree.dll" in imports:
        if "hostfxr.dll" in blob or "hostpolicy.dll" in blob or ".net core" in blob:
            notes.append("检测到 .NET Core/5+ 宿主；通常自带运行时，无需额外安装")
            return ".NET Core/5+", notes, deps
        version = "4.x"
        match = re.search(r"\.net framework ([0-9.]+)", blob)
        if match:
            version = match.group(1)
        deps.append(_dep("dotnet48", "winetricks", "dotnet48",
                         ".NET Framework 运行库", reason="CLR/mscoree"))
        return ".NET Framework %s" % version, notes, deps

    if ("libegl.dll" in imports and "libglesv2.dll" in imports) or \
            "app.asar" in blob or "electron" in blob:
        notes.append("Electron/CEF 应用，Chromium 运行时随程序分发")
        return "Electron/CEF", notes, deps

    if "qt5core.dll" in imports or "qt6core.dll" in imports:
        framework = "Qt5" if "qt5core.dll" in imports else "Qt6"
        notes.append("%s 应用，Qt 库随程序分发" % framework)
        return framework, notes, deps

    if "unityplayer.dll" in imports or "unityplayer.dll" in blob:
        notes.append("Unity 应用，运行时随程序分发")
        return "Unity", notes, deps

    if "jvm.dll" in imports:
        notes.append("Java 应用，需要目标容器内 JRE")
        return "Java", notes, deps

    if "msvbvm60.dll" in imports:
        return "VB6", notes, deps

    if any(name.startswith(("borlndmm", "rtl")) for name in imports):
        return "Delphi/C++Builder", notes, deps

    if any(name in imports for name in ("mfc140.dll", "mfc120.dll", "mfc100.dll")):
        return "MFC/C++", notes, deps

    if installer in ("nsis", "inno", "installshield", "msi", "wix") and not pe.imports:
        return "Win32 安装器", notes, deps

    return "Win32/C++", notes, deps


def _dep(name: str, source: str, install_cmd: str, reason: str,
         kind: str = "runtime", version: str = "",
         silent_args: str = "", required: bool = True) -> Dict[str, object]:
    return {
        "name": name,
        "version": version,
        "kind": kind,
        "source": source,
        "install_cmd": install_cmd,
        "silent_args": silent_args,
        "required": required,
        "reason": reason,
    }


def review_dependency(name: str, reason: str) -> Dict[str, object]:
    return _dep(name, "manual", "", reason, required=False)


def deps_from_imports(pe: Optional[PEInfo], strings: List[str],
                      installer: str) -> List[Dict[str, object]]:
    if pe is None:
        return []
    deps: List[Dict[str, object]] = []
    seen = set()
    imports = {name.lower() for name in pe.imports}
    for names, verb, label in RUNTIME_RULES:
        if any(name in imports for name in names) and verb not in seen:
            seen.add(verb)
            deps.append(_dep(verb, "winetricks", "winetricks -q " + verb, label,
                             silent_args="-q"))
    blob = "\n".join(strings).lower()
    if "webview2loader.dll" in imports or "webview2" in blob:
        deps.append(_dep("Microsoft Edge WebView2 Runtime", "manual", "",
                         "WebView2 运行时需手动/后续下载", kind="runtime",
                         required=False))
    if installer == "msi":
        deps.append(_dep("Windows Installer (msiexec)", "builtin", "msiexec",
                         "MSI 由容器内 msiexec 执行", kind="installer",
                         required=True))
    return deps


def silent_args_for(installer: str) -> str:
    return INSTALLER_SILENT_ARGS.get(installer, "")


@dataclass
class AnalysisResult:
    path: str
    sha256: str
    size: int
    kind: str
    installer: str
    framework: str
    arch: str
    windows_version: str
    key_hash: str
    appid: str
    name: str
    confidence: float
    deps: List[Dict[str, object]] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    needs_extraction: bool = False
    needs_manual: bool = False
    silent_args: str = ""
    backend: str = "rules"
    model: str = ""
    pe: Optional[PEInfo] = None
    rea_imports: List[str] = field(default_factory=list)

    def plan(self) -> Dict[str, object]:
        plan = {
            "schema_version": 1,
            "appid": self.appid,
            "name": self.name,
            "sha256": self.sha256,
            "size": self.size,
            "source_exe": self.path,
            "win_version": self.windows_version,
            "arch": self.arch,
            "kind": self.kind,
            "installer": self.installer,
            "framework": self.framework,
            "silent_args": self.silent_args,
            "needs_extraction": self.needs_extraction,
            "needs_manual": self.needs_manual,
            "dependencies": self.deps,
            "evidence": self.evidence,
            "notes": self.notes + self.warnings,
            "confidence": self.confidence,
            "backend": self.backend,
        }
        if self.model:
            plan["model"] = self.model
        return plan

    def binary_record(self) -> Dict[str, object]:
        pe = self.pe
        sections = json.dumps([s.to_dict() for s in pe.sections]) if pe else "[]"
        overlay = json.dumps({"offset": pe.overlay_offset, "size": pe.overlay_size}) \
            if pe else "{}"
        return {
            "sha256": self.sha256,
            "size": self.size,
            "file_type": self.kind,
            "pe_machine": pe.machine if pe else None,
            "pe_subsystem": pe.subsystem if pe else None,
            "pe_timestamp": pe.timestamp if pe else None,
            "entry_point": pe.entry_point_rva if pe else None,
            "sections_json": sections,
            "imports_hash": fingerprint.digest_json(pe.imports) if pe else None,
            "resources_hash": fingerprint.digest_json({
                "resources": pe.has_resources, "signature": pe.has_signature,
                "overlay": pe.overlay_size,
            }) if pe else None,
            "overlay_json": overlay,
            "authenticode": 1 if (pe and pe.has_signature) else 0,
            "compression_format": self.installer if self.kind == "archive" else "",
            "framework": self.framework,
            "installer": self.installer,
            "arch": self.arch,
            "key_hash": self.key_hash,
            "path": self.path,
            "raw_json": json.dumps(pe.to_dict(), ensure_ascii=False) if pe else "{}",
        }

    def to_dict(self) -> Dict[str, object]:
        return self.plan()


def _archive_result(path: str, label: str) -> AnalysisResult:
    sha = sha256_file(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    notes = ["检测到 %s 压缩/自解压包，v0 暂不自动展开" % label]
    return AnalysisResult(
        path=os.path.abspath(path), sha256=sha, size=os.path.getsize(path),
        kind="archive", installer=label, framework="unknown", arch="unknown",
        windows_version=default_win_version(),
        key_hash=fingerprint.digest_json({"sha256": sha, "archive": label}),
        appid="%s-%s" % (slugify(stem), sha[:8]), name=stem,
        confidence=0.3, notes=notes, needs_extraction=True, needs_manual=True,
        evidence=["magic:%s" % label],
    )


def _merge_rea(result: AnalysisResult, data: Optional[Dict[str, object]]) -> None:
    if not data:
        return
    result.backend = "rea+rules"
    result.evidence.append("rea:json")
    rea_deps = data.get("dependencies")
    if isinstance(rea_deps, list):
        existing = {dep["name"] for dep in result.deps}
        for item in rea_deps[:100]:
            name = item.get("name") if isinstance(item, dict) else item
            if isinstance(name, str):
                name = name.strip().lower()
                if (name in WINETRICKS_VERBS or DLL_NAME.fullmatch(name)) and name not in existing:
                    existing.add(name)
                    result.deps.append(_dep(name, "manual", "", "REA 提示，需确认",
                                            required=False))
                    result.needs_manual = True


def _merge_rea_imports(result: AnalysisResult, data: Optional[Dict[str, object]]) -> None:
    imports = (data or {}).get("normalized_result")
    if not isinstance(imports, dict):
        return
    normal = imports.get("imports")
    delayed = imports.get("delay_imports")
    if not isinstance(normal, list) or not isinstance(delayed, list):
        return
    result.backend = "rea+rules"
    result.evidence.append("rea:pe-imports")
    existing = {str(dep["name"]).lower() for dep in result.deps}
    for rows, delay_load in ((normal, False), (delayed, True)):
        for entry in rows[:256]:
            name = entry.get("name") if isinstance(entry, dict) else None
            if not isinstance(name, str) or not DLL_NAME.fullmatch(name.lower()):
                continue
            name = name.lower()
            result.rea_imports.append(name)
            if delay_load and name not in existing:
                existing.add(name)
                result.deps.append(_dep(name, "manual", "", "REA 检测到延迟加载，需确认",
                                        kind="dll", required=False))
                result.needs_manual = True


def _apply_local_ai(result: AnalysisResult, timeout: int) -> None:
    model = local_ai.configured_model()
    if not model:
        return
    observed = sorted({name.lower() for name in set(result.pe.imports).union(result.rea_imports)
                       if DLL_NAME.fullmatch(name.lower())})[:100]
    names = {str(dep["name"]).lower() for dep in result.deps}
    data = local_ai.suggest(model, {
        "architecture": result.arch, "installer": result.installer,
        "framework": result.framework, "imports": observed,
        "identified_dependencies": sorted(names),
        "known_runtimes": sorted(WINETRICKS_VERBS), "rea_used": result.backend.startswith("rea"),
    }, timeout)
    if data is None:
        result.notes.append("本机模型不可用，继续采用现有分析结果。")
        return
    result.model = model
    result.backend += "+ollama"
    result.evidence.append("ollama:dependency-suggestions")
    observed_names = set(observed)
    suggested = {
        name for name in data["dlls_to_confirm"][:100]
        if isinstance(name, str) and name in observed_names
    } | {
        name for name in data["runtime_hints"][:100]
        if isinstance(name, str) and name in WINETRICKS_VERBS
    }
    for name in sorted(suggested - names):
        result.deps.append(review_dependency(name, "本机模型建议检查，需确认"))
        result.needs_manual = True


def analyze(path: str, use_rea: bool = True, timeout: int = 600) -> AnalysisResult:
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path):
        raise AnalysisError("文件不存在: %s" % path)

    with open(path, "rb") as handle:
        head = handle.read(0x400)

    is_archive, archive_label = detect_archive(path)
    if is_archive:
        result = _archive_result(path, archive_label)
        return result

    suffix = os.path.splitext(path)[1].lower()
    is_ole = head.startswith(OLE_MAGIC)
    if not is_pe(head) and not (suffix == ".msi" and is_ole):
        raise AnalysisError("无法识别的文件类型（仅支持 PE / MSI / 常见压缩包）")

    pe: Optional[PEInfo] = None
    strings: List[str] = []
    if is_pe(head):
        try:
            pe = parse_pe(path)
            strings = pe.strings
        except PEFormatError as exc:
            raise AnalysisError(str(exc))

    installer = detect_installer(path, pe, strings)
    framework, notes, framework_deps = detect_framework(pe, strings, installer)
    deps = framework_deps + deps_from_imports(pe, strings, installer)

    kind = "installer" if installer not in ("none", "pyinstaller") else "executable"
    if installer in ("pyinstaller", "7z-sfx"):
        kind = "archive"

    arch = pe.arch if pe else "unknown"
    win_version = default_win_version(arch)

    sha = pe.sha256 if pe else sha256_file(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    key_hash = fingerprint.compute_key_hash(pe, framework, installer) if pe else \
        fingerprint.digest_json({"sha256": sha})

    confidence = 0.85 if pe and pe.imports else (0.6 if pe else 0.4)
    needs_manual = any(dep.get("source") == "manual" for dep in deps)
    result = AnalysisResult(
        path=path, sha256=sha, size=os.path.getsize(path), kind=kind,
        installer=installer, framework=framework, arch=arch,
        windows_version=win_version, key_hash=key_hash,
        appid="%s-%s" % (slugify(stem), sha[:8]), name=stem,
        confidence=confidence, deps=deps, notes=notes,
        needs_manual=needs_manual, silent_args=silent_args_for(installer),
        warnings=list(pe.warnings) if pe else [], pe=pe,
    )
    if pe:
        result.evidence.append("pe:machine=%s,subsystem=%s" % (pe.machine, pe.subsystem))
    if installer != "none":
        result.evidence.append("installer:%s" % installer)
    if framework:
        result.evidence.append("framework:%s" % framework)

    if use_rea and pe:
        _merge_rea(result, rea.analyze(path, timeout=timeout))
        _merge_rea_imports(result, rea.inspect_pe_imports(path, timeout=min(timeout, 30)))
        _apply_local_ai(result, timeout)
    return result
