"""依赖计划构建与安全执行（winetricks 白名单）。"""

from __future__ import annotations

from typing import Dict, List, Optional

from .analyzer import RUNTIME_RULES
from .container import ContainerError, ContainerInfo, ContainerManager

ALLOWED_VERBS = frozenset({verb for _dlls, verb, _reason in RUNTIME_RULES} | {"dotnet48"})


class DependencyError(RuntimeError):
    pass


def winetricks_verbs(plan: Dict[str, object]) -> List[str]:
    verbs: List[str] = []
    for dep in plan.get("dependencies", []):
        if dep.get("source") != "winetricks":
            continue
        name = str(dep.get("name") or "").strip()
        if not name:
            continue
        if name not in ALLOWED_VERBS:
            raise DependencyError("依赖名不在白名单内: %s" % name)
        if name not in verbs:
            verbs.append(name)
    return verbs


def manual_dependencies(plan: Dict[str, object]) -> List[Dict[str, object]]:
    return [dep for dep in plan.get("dependencies", [])
            if dep.get("source") in ("manual", "user")]


def install(manager: ContainerManager, container: ContainerInfo,
            plan: Dict[str, object], timeout: int = 1800
            ) -> Dict[str, object]:
    verbs = winetricks_verbs(plan)
    result = {"verbs": verbs, "manual": manual_dependencies(plan), "ok": True}
    if verbs:
        try:
            manager.install_verbs(container, verbs, timeout=timeout)
        except ContainerError as exc:
            result["ok"] = False
            result["error"] = str(exc)
            raise
    return result


def runtime_command(plan: Dict[str, object], source_exe: str) -> Optional[List[str]]:
    installer = plan.get("installer")
    silent_args = str(plan.get("silent_args") or "")
    if installer == "msi":
        return ["/qn", "/norestart"]
    if silent_args:
        return silent_args.split()
    return None
