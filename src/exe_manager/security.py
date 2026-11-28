"""本机凭证与一次性放行令牌（无 root、无外部服务）。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Dict, Optional, Tuple


def _read(path: Path) -> Dict[str, object]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path: Path, data: Dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_credentials(paths) -> Dict[str, object]:
    return _read(paths.credentials)


def ensure_local_key(paths) -> Tuple[str, bool]:
    """本地模式：首次运行生成并保存 Key；返回 (key, 是否新建)。"""
    data = load_credentials(paths)
    if data.get("api_key"):
        return str(data["api_key"]), False
    data["api_key"] = secrets.token_urlsafe(32)
    data["mode"] = data.get("mode") or "local"
    data["created_at"] = time.time()
    data.setdefault("approval_secret", secrets.token_hex(32))
    _write(paths.credentials, data)
    return str(data["api_key"]), True


def verify_key(paths, key: Optional[str] = None, base_url: str = "") -> bool:
    data = load_credentials(paths)
    if not data.get("api_key"):
        return False
    if base_url:
        import urllib.request

        payload = json.dumps({"api_key": key or data["api_key"]}).encode("utf-8")
        request = urllib.request.Request(
            base_url.rstrip("/") + "/v1/auth/verify", data=payload,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return 200 <= response.status < 300
        except Exception:
            return False
    return hmac.compare_digest(str(data["api_key"]), str(key or data["api_key"]))


def _secret(paths) -> bytes:
    data = load_credentials(paths)
    if not data.get("approval_secret"):
        data["approval_secret"] = secrets.token_hex(32)
        _write(paths.credentials, data)
    return str(data["approval_secret"]).encode("utf-8")


def issue_approval(paths, plan_hash: str, ttl: int = 600) -> str:
    issued = int(time.time())
    message = "%s.%d" % (plan_hash, issued)
    signature = hmac.new(_secret(paths), message.encode("utf-8"),
                         hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(
        ("%s.%d" % (plan_hash, issued)).encode("utf-8")
    ).decode("ascii")
    return "%s.%s" % (token, base64.urlsafe_b64encode(signature).decode("ascii"))


def verify_approval(paths, token: str, plan_hash: str, ttl: int = 600) -> bool:
    try:
        encoded, signature = token.rsplit(".", 1)
        message = base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8")
        expected = base64.urlsafe_b64encode(
            hmac.new(_secret(paths), message.encode("utf-8"),
                     hashlib.sha256).digest()
        ).decode("ascii")
        if not hmac.compare_digest(signature, expected):
            return False
        stored_hash, issued_text = message.rsplit(".", 1)
        issued = int(issued_text)
        return stored_hash == plan_hash and (time.time() - issued) <= ttl
    except Exception:
        return False
