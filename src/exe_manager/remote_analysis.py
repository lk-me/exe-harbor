"""Versioned HTTP client and feature-only self-hosted analysis service."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from . import __version__, analyzer, local_ai, security


CAPABILITY = "analyze:features"
MAX_BODY = 24 * 1024
HEX_256 = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[0-9a-f]{32}")
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,512}={0,2}")
FEATURE_LABELS = ("kind", "architecture", "windows_version", "installer", "framework")


class ProviderError(RuntimeError):
    pass


def endpoint(text: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ProviderError("请输入分析服务地址。")
    text = text.strip()
    if len(text) > 512 or any(ord(char) < 33 or ord(char) > 126 for char in text):
        raise ProviderError("分析服务地址格式无效。")
    try:
        url = urlsplit(text)
        port = url.port
    except ValueError as exc:
        raise ProviderError("分析服务地址格式无效。") from exc
    host = url.hostname
    if (not host or url.username is not None or url.path not in ("", "/")
            or "?" in text or "#" in text or port == 0
            or any(char in host for char in "%\\")
            or url.scheme not in ("http", "https")):
        raise ProviderError("请输入服务根地址，不含路径、参数或凭证。")
    if url.scheme == "http" and host not in ("127.0.0.1", "::1"):
        raise ProviderError("远程服务须使用 HTTPS。本机测试可使用回环 HTTP。")
    authority = "[%s]" % host if ":" in host else host
    if port is not None and port != (443 if url.scheme == "https" else 80):
        authority += ":%d" % port
    return "%s://%s" % (url.scheme, authority)


def _request(url: str, path: str, token: str = "", data=None, timeout: int = 5) -> dict:
    address = urlsplit(url)
    transport = http.client.HTTPSConnection if address.scheme == "https" else http.client.HTTPConnection
    connection = transport(address.hostname, address.port, timeout=timeout)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        if len(body) > MAX_BODY:
            raise ProviderError("分析特征包超过大小限制。")
    try:
        connection.request("GET" if data is None else "POST", "/v1/" + path, body, headers)
        response = connection.getresponse()
        if response.status in (401, 403):
            raise ProviderError("远程分析服务拒绝了 API Token。")
        if response.status != 200:
            raise ProviderError("远程分析服务返回 HTTP %d。" % response.status)
        raw = response.read(MAX_BODY + 1)
        envelope = json.loads(raw) if len(raw) <= MAX_BODY else None
        if (not isinstance(envelope, dict) or type(envelope.get("schema_version")) is not int
                or envelope["schema_version"] != 1
                or not isinstance(envelope.get("request_id"), str)):
            raise ProviderError("远程分析服务响应格式不受支持。")
        return envelope
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise ProviderError("无法连接远程分析服务或读取有效响应。") from exc
    finally:
        connection.close()


def switch(paths, provider: str, url: str = "", token: str = "") -> None:
    if provider == "local":
        previous = security.analysis_provider(paths)
        security.save_analysis_provider(paths, {"provider": "local", "url": previous.get("url", "")})
        return
    if provider != "remote":
        raise ProviderError("分析后端只能选择本地或远程。")
    url = endpoint(url)
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ProviderError("请输入有效的远程 API Token。")
    health = _request(url, "health")
    capabilities = health.get("capabilities")
    if not isinstance(capabilities, list) or CAPABILITY not in capabilities:
        raise ProviderError("服务不支持特征包分析。")
    retention = health.get("feature_retention_seconds")
    if type(retention) is not int or not 0 <= retention <= 2 ** 31 - 1:
        raise ProviderError("服务未声明有效的特征包保留期限。")
    verified = _request(url, "auth/verify", token, {})
    if verified.get("valid") is not True:
        raise ProviderError("远程 API Token 校验失败。")
    security.save_analysis_provider(paths, {"provider": "remote", "url": url, "token": token,
                                            "retention_seconds": retention})


def config(paths) -> dict:
    stored = security.analysis_provider(paths)
    if (stored.get("provider") == "remote" and isinstance(stored.get("token"), str)
            and TOKEN.fullmatch(stored["token"])):
        try:
            if endpoint(stored.get("url")) == stored["url"]:
                return stored
        except ProviderError:
            pass
    return {"provider": "local", "url": stored.get("url", "")}


def cache_source(url: str) -> str:
    return "remote:" + hashlib.sha256(url.encode("ascii")).hexdigest()


def analyze(result: analyzer.AnalysisResult, settings: dict) -> str:
    observed = sorted({name.lower() for name in (result.pe.imports if result.pe else ())
                       if analyzer.DLL_NAME.fullmatch(name.lower())})[:100]
    features = {
        "schema_version": 1, "sha256": result.sha256, "key_hash": result.key_hash,
        "size": result.size, "kind": result.kind, "architecture": result.arch,
        "windows_version": result.windows_version, "installer": result.installer,
        "framework": result.framework[:80], "imports": observed,
    }
    report = _request(settings["url"], "analyze", settings["token"], features, timeout=18)
    analysis_id = report.get("analysis_id")
    engine = report.get("engine")
    dlls, runtimes = report.get("dlls_to_confirm"), report.get("runtime_hints")
    if (report.get("sha256") != result.sha256 or not isinstance(analysis_id, str)
            or not IDENTIFIER.fullmatch(analysis_id) or engine not in ("rules", "rules+ollama")
            or not isinstance(dlls, list) or not isinstance(runtimes, list)):
        raise ProviderError("远程分析结果与当前文件或协议不匹配。")
    candidates = _suggestion_names(dlls, set(observed)) | _suggestion_names(runtimes, analyzer.WINETRICKS_VERBS)
    known = {str(dep["name"]).lower() for dep in result.deps}
    for name in sorted(candidates - known):
        result.deps.append(analyzer.review_dependency(name, "远程分析建议检查，需确认"))
        result.needs_manual = True
    result.backend = "remote+" + engine
    result.evidence.append("remote:features")
    return analysis_id


def _suggestion_names(items, allowed) -> set:
    return {name for name in items[:100] if isinstance(name, str) and name in allowed}


def _analyze_features(data: dict, paths) -> dict:
    allowed = set(FEATURE_LABELS) | {"schema_version", "sha256", "key_hash", "size", "imports"}
    if not isinstance(data, dict) or set(data) != allowed:
        raise ValueError
    imports = data["imports"]
    if (type(data["schema_version"]) is not int or data["schema_version"] != 1
            or type(data["size"]) is not int or not 0 <= data["size"] < 2 ** 63
            or not all(isinstance(data[key], str) and HEX_256.fullmatch(data[key])
                       for key in ("sha256", "key_hash"))
            or not all(isinstance(data[key], str) and len(data[key]) <= 80
                       and all(char.isprintable() for char in data[key]) for key in FEATURE_LABELS)
            or not isinstance(imports, list) or len(imports) > 100
            or not all(isinstance(name, str) and analyzer.DLL_NAME.fullmatch(name) for name in imports)):
        raise ValueError
    observed = set(imports)
    runtime_hints = {verb for names, verb, _label in analyzer.RUNTIME_RULES if observed.intersection(names)}
    engine = "rules"
    dlls = set()
    model = local_ai.configured_model(paths)
    if model:
        suggestions = local_ai.suggest(model, {
            "architecture": data["architecture"], "installer": data["installer"],
            "framework": data["framework"], "imports": sorted(observed),
            "identified_dependencies": sorted(runtime_hints),
            "known_runtimes": sorted(analyzer.WINETRICKS_VERBS), "rea_used": False,
        }, timeout=10, paths=paths)
        if suggestions is not None:
            engine = "rules+ollama"
            dlls = _suggestion_names(suggestions["dlls_to_confirm"], observed)
            runtime_hints |= _suggestion_names(suggestions["runtime_hints"], analyzer.WINETRICKS_VERBS)
    result = {key: data[key] for key in FEATURE_LABELS}
    result.update({
        "analysis_id": uuid.uuid4().hex, "sha256": data["sha256"], "engine": engine,
        "runtime_hints": sorted(runtime_hints), "dlls_to_confirm": sorted(dlls),
    })
    return result


def serve(paths, port: int, ready) -> None:
    """Serve trusted local clients or a TLS reverse proxy, with no file uploads."""
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, _format, *args):
            pass

        def reply(self, status, **result):
            data = json.dumps(dict(result, schema_version=1, request_id=uuid.uuid4().hex)).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/v1/health":
                self.reply(200, version=__version__, capabilities=[CAPABILITY], backend="remote",
                           max_feature_bytes=MAX_BODY, feature_retention_seconds=0)
            else:
                self.reply(404, error="not_found")

        def do_POST(self):
            if self.path not in ("/v1/auth/verify", "/v1/analyze"):
                self.reply(404, error="not_found")
                return
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            if scheme != "Bearer" or not TOKEN.fullmatch(token) or not security.verify_key(paths, token):
                self.reply(401, error="unauthorized")
                return
            if self.path == "/v1/auth/verify":
                self.reply(200, valid=True, backend="remote", capabilities=[CAPABILITY])
                return
            length = self.headers.get("Content-Length", "")
            if (len(self.headers.get_all("Content-Length", [])) != 1
                    or self.headers.get("Transfer-Encoding") is not None
                    or not re.fullmatch(r"[0-9]{1,10}", length)
                    or self.headers.get_content_type() != "application/json"):
                self.reply(400, error="invalid_request")
                return
            if int(length) > MAX_BODY:
                self.reply(413, error="payload_too_large")
                return
            try:
                result = _analyze_features(json.loads(self.rfile.read(int(length))), paths)
            except (ValueError, RecursionError):
                self.reply(400, error="invalid_features")
                return
            self.reply(200, **result)

    security.ensure_local_key(paths)
    with HTTPServer(("127.0.0.1", port), Handler) as server:
        ready("http://127.0.0.1:%d" % server.server_port)
        server.serve_forever()
