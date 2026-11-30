"""Versioned HTTP client and feature-only self-hosted analysis service."""

from __future__ import annotations

import hashlib
import http.client
import fcntl
import json
import os
import re
import tempfile
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, analyzer, local_ai, local_deps, remote_catalog, remote_trial, security
from .deps import DependencyError


CAPABILITY = "analyze:features"
MAX_BODY = 24 * 1024
HEX_256 = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[0-9a-f]{32}")
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,512}={0,2}")
FEATURE_LABELS = ("kind", "architecture", "windows_version", "installer", "framework")
CAPABILITIES = [CAPABILITY, remote_catalog.ARTIFACT_CAPABILITY, remote_catalog.FINGERPRINT_CAPABILITY,
                remote_trial.CAPABILITY]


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
    if provider in ("local", "offline"):
        previous = security.analysis_provider(paths)
        security.save_analysis_provider(paths, {"provider": provider, "url": previous.get("url", "")})
        return
    if provider != "remote":
        raise ProviderError("分析后端只能选择本地、远程或离线。")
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
                                            "retention_seconds": retention,
                                            "capabilities": [item for item in CAPABILITIES if item in capabilities]})


def config(paths) -> dict:
    stored = security.analysis_provider(paths)
    if stored.get("provider") == "offline":
        return {"provider": "offline", "url": stored.get("url", "")}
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


def fingerprint_request(settings: dict, action: str, data: dict) -> dict:
    route = "fingerprints/query" if action == "query" else "fingerprints"
    return _request(settings["url"], route, settings["token"], data)


def artifact_download(paths, sha: str, expected_url: str = "") -> dict:
    settings = config(paths)
    if settings["provider"] != "remote":
        raise ProviderError("请先启用远程分析服务。")
    if expected_url and settings["url"] != expected_url:
        raise ProviderError("远程服务已切换，请重新确认下载来源。")
    remote_catalog.require_sha(sha)
    route = "artifacts/" + sha
    data = _request(settings["url"], route, settings["token"])
    name, size = data.get("name"), data.get("size")
    if (data.get("sha256") != sha or not remote_catalog.safe_name(name)
            or type(size) is not int or not 0 < size <= remote_catalog.MAX_ARTIFACT_BYTES):
        raise ProviderError("远程制品元数据无效。")
    directory = paths.cache / "remote-deps" / sha
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / name
    partial = directory / ".partial"
    with (directory / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not target.is_symlink() and target.is_file():
            try:
                existing = local_deps.inspect(str(target), max_bytes=remote_catalog.MAX_ARTIFACT_BYTES)
            except DependencyError:
                pass
            else:
                if (existing.sha256 == sha and existing.size == size and existing.kind == data.get("kind")
                        and existing.arch == data.get("arch")):
                    return existing.manifest()
        try:
            if partial.is_symlink() or (partial.exists() and partial.stat().st_size > size):
                partial.unlink()
            offset = partial.stat().st_size if partial.exists() else 0
            if offset != size:
                _fetch_artifact(settings, route, partial, offset, size)
            digest = hashlib.sha256()
            with partial.open("rb") as stream:
                for block in iter(lambda: stream.read(64 * 1024), b""):
                    digest.update(block)
            if partial.stat().st_size != size or digest.hexdigest() != sha:
                partial.unlink()
                raise ProviderError("远程制品 SHA-256 或大小与清单不符。")
            with tempfile.TemporaryDirectory(prefix="verify-", dir=directory) as staging:
                staged = Path(staging) / name
                os.replace(partial, staged)
                dep = local_deps.inspect(str(staged), max_bytes=remote_catalog.MAX_ARTIFACT_BYTES)
                if dep.sha256 != sha or dep.kind != data.get("kind") or dep.arch != data.get("arch"):
                    raise ProviderError("远程制品类型或架构与清单不符。")
                staged.chmod(0o400)
                os.replace(staged, target)
            return local_deps.inspect(str(target), max_bytes=remote_catalog.MAX_ARTIFACT_BYTES).manifest()
        except (OSError, http.client.HTTPException) as exc:
            raise ProviderError("未能完成远程制品下载，可重试续传。") from exc


def _fetch_artifact(settings, route, partial: Path, offset: int, size: int) -> None:
    address = urlsplit(settings["url"])
    transport = http.client.HTTPSConnection if address.scheme == "https" else http.client.HTTPConnection
    connection = transport(address.hostname, address.port, timeout=12)
    headers = {"Authorization": "Bearer " + settings["token"]}
    if offset:
        headers["Range"] = "bytes=%d-" % offset
    try:
        connection.request("GET", "/v1/" + route + "/download", headers=headers)
        response = connection.getresponse()
        if (response.status != (206 if offset else 200)
                or response.getheader("Content-Length") != str(size - offset)
                or (offset and response.getheader("Content-Range") != "bytes %d-%d/%d" % (offset, size - 1, size))):
            raise ProviderError("远程制品服务返回无效的下载范围。")
        with partial.open("ab") as output:
            remaining = size - offset
            while remaining:
                block = response.read(min(64 * 1024, remaining))
                if not block:
                    raise OSError("incomplete download")
                output.write(block)
                remaining -= len(block)
    finally:
        connection.close()


def lookup_fingerprint(result, settings: dict, wine: str) -> int:
    if remote_catalog.FINGERPRINT_CAPABILITY not in settings.get("capabilities", ()) or not wine:
        return 0
    report = fingerprint_request(settings, "query", {
        "sha256": result.sha256, "key_hash": result.key_hash,
        "environment": {"arch": result.arch if result.arch in ("x86", "x64") else "x64",
                        "win_version": result.windows_version, "wine": wine},
    })
    if report.get("hit") not in ("sha256", "key_hash"):
        if report.get("hit") == "conflict":
            result.notes.append("服务存在多个历史计划，继续分析当前文件。")
        return 0
    plan = remote_catalog.validated_summary(report.get("plan"))
    existing = {dep["name"] for dep in result.deps}
    for name in sorted(set(plan["dependencies"]) - existing):
        result.deps.append(analyzer.review_dependency(name, "共享安装记录中的依赖，需确认"))
        result.needs_manual = True
    if (report["hit"] == "sha256" and plan["installer"] == result.installer
            and plan["framework"] == result.framework
            and type(report.get("fingerprint_id")) is int and report["fingerprint_id"] > 0):
        result.backend = "remote+fingerprint"
        result.evidence.append("remote:sha256-fingerprint")
        return report["fingerprint_id"]
    result.notes.append("已附上服务端历史依赖建议，当前文件仍单独分析。")
    return 0


def approve_trial(settings: dict, spec: dict, digest: str) -> dict:
    url, token = settings["url"], settings["token"]
    job = _request(url, "preinstall", token, spec).get("job_id")
    if not isinstance(job, str) or not IDENTIFIER.fullmatch(job):
        raise ProviderError("服务端未返回有效试装编号。")
    deadline = time.monotonic() + 205
    while time.monotonic() < deadline:
        status = _request(url, "jobs/" + job, token)
        if status.get("job_id") != job:
            raise ProviderError("服务端返回了其他试装任务。")
        if status.get("status") == "ok":
            break
        if status.get("status") not in ("queued", "running"):
            raise ProviderError("服务端隔离试装未成功。")
        time.sleep(1)
    else:
        raise ProviderError("等待服务端隔离试装超时。")
    evidence = status.get("report")
    if (not isinstance(evidence, dict) or evidence.get("status") != "ok"
            or evidence.get("exit_code") != 0 or evidence.get("risk_flags") != []):
        raise ProviderError("服务端试装证据需要人工复核。")
    request = {"job_id": job, "trial": spec, "plan_hash": digest, "verbs": [], "artifacts": []}
    approval = _request(url, "plans/approve", token, request)
    issued = approval.get("approval_token")
    if (approval.get("decision") != "allow" or not isinstance(issued, str) or not HEX_256.fullmatch(issued)):
        raise ProviderError("服务端未放行当前安装计划。")
    used = _request(url, "plans/consume", token, dict(request, approval_token=issued))
    if used.get("consumed") is not True:
        raise ProviderError("服务端放行已失效，请重新试装。")
    return {"status": "remote", "job_id": job, "exit_code": 0}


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
    """Serve authenticated local clients or a TLS reverse proxy."""
    catalog = remote_catalog.Catalog(paths.root)
    with (paths.root / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _serve_catalog(paths, port, ready, catalog)


def _serve_catalog(paths, port, ready, catalog):
    trials = remote_trial.Trials(catalog)
    capabilities = [item for item in CAPABILITIES if item != remote_trial.CAPABILITY or trials.enabled]

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, _format, *args):
            pass

        def reply(self, code, **result):
            data = json.dumps(dict(result, schema_version=1, request_id=uuid.uuid4().hex)).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def authorized(self):
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            if scheme == "Bearer" and TOKEN.fullmatch(token) and security.verify_key(paths, token):
                return True
            self.reply(401, error="unauthorized")
            return False

        def do_GET(self):
            if self.path == "/v1/health":
                self.reply(200, version=__version__, capabilities=capabilities, backend="remote",
                           max_feature_bytes=MAX_BODY, feature_retention_seconds=0)
                return
            artifact = re.fullmatch(r"/v1/artifacts/([0-9a-f]{64})(/download)?", self.path)
            job = re.fullmatch(r"/v1/jobs/([0-9a-f]{32})", self.path)
            if artifact is None and job is None:
                self.reply(404, error="not_found")
                return
            if not self.authorized():
                return
            try:
                if job:
                    self.reply(200, **trials.job(job[1]))
                    return
                manifest, path = catalog.artifact(artifact[1])
                if artifact[2]:
                    self.send_artifact(manifest, path)
                else:
                    self.reply(200, **manifest)
            except remote_catalog.CatalogError as exc:
                self.reply(exc.status, error=str(exc))

        def send_artifact(self, manifest, path):
            size = manifest["size"]
            offset = 0
            requested = self.headers.get("Range")
            if requested is not None:
                match = re.fullmatch(r"bytes=([0-9]{1,10})-", requested)
                if not match or int(match[1]) >= size:
                    raise remote_catalog.CatalogError("invalid_range", 416)
                offset = int(match[1])
            with path.open("rb") as source:
                source.seek(offset)
                self.send_response(206 if requested else 200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size - offset))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Cache-Control", "no-store")
                if requested:
                    self.send_header("Content-Range", "bytes %d-%d/%d" % (offset, size - 1, size))
                self.end_headers()
                remaining = size - offset
                while remaining:
                    block = source.read(min(64 * 1024, remaining))
                    if not block:
                        return
                    self.wfile.write(block)
                    remaining -= len(block)
            catalog.record_download(manifest["sha256"])

        def do_POST(self):
            if self.path not in ("/v1/auth/verify", "/v1/analyze", "/v1/fingerprints", "/v1/fingerprints/query",
                                 "/v1/preinstall", "/v1/plans/approve", "/v1/plans/consume"):
                self.reply(404, error="not_found")
                return
            if not self.authorized():
                return
            if self.path == "/v1/auth/verify":
                self.reply(200, valid=True, backend="remote", capabilities=capabilities)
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
                data = json.loads(self.rfile.read(int(length)))
                if self.path == "/v1/fingerprints":
                    result = catalog.write_fingerprint(data)
                elif self.path == "/v1/fingerprints/query":
                    result = catalog.query_fingerprint(data)
                elif self.path == "/v1/preinstall":
                    result = trials.enqueue(data)
                elif self.path == "/v1/plans/approve":
                    result = trials.approve(data)
                elif self.path == "/v1/plans/consume":
                    result = trials.consume(data)
                else:
                    result = _analyze_features(data, paths)
            except remote_catalog.CatalogError as exc:
                self.reply(exc.status, error=str(exc))
                return
            except (ValueError, RecursionError):
                self.reply(400, error="invalid_features")
                return
            self.reply(200, **result)

    security.ensure_local_key(paths)
    try:
        with HTTPServer(("127.0.0.1", port), Handler) as server:
            ready("http://127.0.0.1:%d" % server.server_port)
            server.serve_forever()
    finally:
        trials.close()
