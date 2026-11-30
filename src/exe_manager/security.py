"""本机凭证与一次性放行令牌（无 root、无外部服务）。"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
from contextlib import contextmanager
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
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".credentials-",
                                     dir=str(path.parent), delete=False) as handle:
        try:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.close()
            os.replace(handle.name, path)
        finally:
            if os.path.exists(handle.name):
                os.unlink(handle.name)


@contextmanager
def _credentials_lock(paths):
    path = paths.credentials.with_suffix(".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def load_credentials(paths) -> Dict[str, object]:
    return _read(paths.credentials)


def analysis_provider(paths) -> dict:
    config = load_credentials(paths).get("analysis_provider")
    return config if isinstance(config, dict) else {}


def save_analysis_provider(paths, config: dict, previous: Optional[dict] = None) -> None:
    with _credentials_lock(paths):
        data = load_credentials(paths)
        if previous is not None and data.get("analysis_provider") != previous:
            return
        data["analysis_provider"] = config
        _write(paths.credentials, data)


def ensure_local_key(paths) -> Tuple[str, bool]:
    """本地模式：首次运行生成并保存 Key；返回 (key, 是否新建)。"""
    with _credentials_lock(paths):
        data = load_credentials(paths)
        if data.get("api_key"):
            return str(data["api_key"]), False
        data["api_key"] = secrets.token_urlsafe(32)
        data["mode"] = data.get("mode") or "local"
        data["created_at"] = time.time()
        data.pop("desktop_verified", None)
        data.setdefault("approval_secret", secrets.token_hex(32))
        _write(paths.credentials, data)
        return str(data["api_key"]), True


def _key_matches(expected: object, key: str) -> bool:
    return bool(isinstance(expected, str) and key
                and hmac.compare_digest(expected.encode("utf-8"), key.encode("utf-8")))


def verify_desktop_key(paths, key: str) -> bool:
    with _credentials_lock(paths):
        data = load_credentials(paths)
        if not _key_matches(data.get("api_key"), key):
            return False
        data["desktop_verified"] = True
        _write(paths.credentials, data)
        return True


def rotate_local_key(paths, old_key: str) -> Optional[str]:
    """Replace the current Key only if the supplied Key still matches."""
    with _credentials_lock(paths):
        data = load_credentials(paths)
        if not _key_matches(data.get("api_key"), old_key):
            return None
        new_key = secrets.token_urlsafe(32)
        while new_key == old_key:
            new_key = secrets.token_urlsafe(32)
        data["api_key"] = new_key
        data["rotated_at"] = time.time()
        _write(paths.credentials, data)
        return new_key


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
    expected = data["api_key"]
    return _key_matches(expected, str(expected) if key is None else key)


def _secret(paths) -> bytes:
    with _credentials_lock(paths):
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
