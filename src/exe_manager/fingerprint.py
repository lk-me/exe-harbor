"""指纹：内容层 sha256、结构层 key_hash、原型 key 与相似度。"""

from __future__ import annotations

import hashlib
import json
from typing import Dict, Iterable, List, Set


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest_json(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def import_set(imports: Dict[str, List[str]]) -> Set[str]:
    return {"%s!%s" % (dll.lower(), func.lower())
            for dll, funcs in imports.items() for func in funcs}


def compute_key_hash(pe, framework: str, installer: str,
                     dep_profile: str = "") -> str:
    """结构层指纹：忽略时间戳/签名/overlay，识别重打包变体。"""
    imports = sorted(import_set(pe.imports))
    features = {
        "machine": pe.machine,
        "subsystem": pe.subsystem,
        "pe32_plus": pe.pe32_plus,
        "dotnet": pe.is_dotnet,
        "resources": pe.has_resources,
        "sections": sorted(section.name.lower() for section in pe.sections),
        "imports": imports,
        "framework": framework,
        "installer": installer,
        "dep_profile": dep_profile,
    }
    return digest_json(features)


def _jaccard(left: Iterable[str], right: Iterable[str]) -> float:
    left_set, right_set = set(left), set(right)
    if not left_set and not right_set:
        return 0.5
    union = left_set | right_set
    if not union:
        return 0.5
    return len(left_set & right_set) / float(len(union))


def similarity(left, right, left_meta: Dict[str, str] = None,
               right_meta: Dict[str, str] = None) -> float:
    """0..1 结构相似度，用于原型归类与人工复核阈值（默认 0.85）。"""
    left_meta = left_meta or {}
    right_meta = right_meta or {}
    imports = _jaccard(import_set(left.imports), import_set(right.imports))
    sections = _jaccard([s.name.lower() for s in left.sections],
                        [s.name.lower() for s in right.sections])
    flags = 0.0
    flags += 0.5 if left.machine == right.machine else 0.0
    flags += 0.5 if left.subsystem == right.subsystem else 0.0
    extra = 0.0
    for key in ("framework", "installer", "dep_profile"):
        if left_meta.get(key) and left_meta.get(key) == right_meta.get(key):
            extra += 1.0 / 3.0
    return round(0.5 * imports + 0.2 * sections + 0.15 * flags + 0.15 * extra, 4)


def proto_key(runtime: str, installer: str, dep_profile: str) -> str:
    def norm(value: str) -> str:
        return (value or "unknown").strip().lower().replace(" ", "-") or "unknown"
    return "%s|%s|%s" % (norm(runtime), norm(installer), norm(dep_profile))


def plan_hash(plan: Dict[str, object]) -> str:
    return digest_json(plan)
