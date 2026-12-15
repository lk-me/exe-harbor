"""Use the installed Qt application with an actual self-hosted analysis process."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import subprocess
import sys
from urllib.parse import urlsplit

from desktop_p0 import Atspi, accessible
from gui_p0 import desktop, find_window, wait_window
from management_p1 import manager_focus, press, ui


def type_text(text):
    subprocess.run(["xdotool", "-"], input="type -- " + text + "\n", text=True, check=True)


def settings():
    manager_focus()
    press("  分析后端设置…")


def http_request(url, route, body=None, token=""):
    address = urlsplit(url)
    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        data = json.dumps(body) if body is not None else None
        connection.request("POST" if data is not None else "GET", "/v1/" + route, data, headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        assert payload["schema_version"] == 1 and payload["request_id"]
        return response.status, payload
    finally:
        connection.close()


def main(work, deployment):
    backend = deployment / "libexec/exeharbor/scripts/exe-manager"
    app = deployment / "bin/exeharbor"
    server_home = work / "server"

    def command(*args):
        return json.loads(subprocess.check_output([backend, "--json", *args], timeout=120))

    def open_plan(file, decision=None):
        with desktop(app, str(file)) as process:
            if decision:
                wait_window("^授权远程特征分析$", process)
                press(decision)
            press_ready = ui("开始安装", Atspi.Role.PUSH_BUTTON)
            assert press_ready and not find_window("^授权远程特征分析$")
            notice = accessible(
                {"远程分析失败，已改用本地分析。无法连接远程分析服务或读取有效响应。"},
                app_name="exeharbor",
            )
            press("查看详细分析计划 ▸")
            return Atspi.Text.get_text(ui("安装计划"), 0, -1), bool(notice)

    fixture = Path(__file__).parent / "fixtures/p0/program.c"
    compiled = work / "sample.exe"
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", "-mwindows", fixture, "-o", compiled], check=True)
    samples = {}
    for name in ("declined", "remote", "disconnected", "after"):
        sample = work / (name + ".exe")
        sample.write_bytes(compiled.read_bytes() + name.encode("ascii"))
        samples[name] = sample

    client_key = command("key", "init")["key"]
    subprocess.run([backend, "key", "verify"], input=client_key + "\n", text=True, check=True)
    token = command("--home", server_home, "key", "init")["key"]
    assert token != client_key
    server = subprocess.Popen(
        [backend, "--home", server_home, "--json", "serve-analysis", "--port", "0"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert select.select([server.stdout], [], [], 10)[0], "analysis server did not bind"
        url = json.loads(server.stdout.readline())["url"]
        status, health = http_request(url, "health")
        assert status == 200 and "analyze:features" in health["capabilities"]
        assert health["feature_retention_seconds"] == 0
        features = {"schema_version": 1, "sha256": "a" * 64, "key_hash": "b" * 64,
                    "size": 2000, "kind": "executable", "architecture": "x86", "windows_version": "win10",
                    "installer": "none", "framework": "Win32/C++", "imports": ["d3dx9_43.dll"]}
        assert http_request(url, "analyze", features)[0] == 401
        assert http_request(url, "analyze", dict(features, source_exe="/private/file.exe"), token)[0] == 400
        status, data = http_request(url, "analyze", features, token)
        assert status == 200 and data["runtime_hints"] == ["d3dx9"] and data["analysis_id"]

        Atspi.init()
        with desktop(app) as process:
            wait_window("^ExeHarbor$", process)
            settings()
            ui("当前使用本地分析。")
            window = wait_window("^分析后端$", process)
            subprocess.run(["xdotool", "windowactivate", "--sync", window, "key", "Down", "Tab"], check=True)
            type_text(url)
            subprocess.run(["xdotool", "key", "Tab"], check=True)
            type_text("wrong-test-token")
            press("应用设置")
            ui("远程分析服务拒绝了 API Token。")
            assert command("analysis-provider")["provider"] == "local"
            type_text(token)
            press("应用设置")
            ui("当前使用远程分析。")
            assert command("analysis-provider") == {"provider": "remote", "url": url}
            press("关闭")

        detail, notice = open_plan(samples["declined"], "仅本地分析")
        assert "分析：rules /" in detail and not notice, detail
        assert command("analysis-provider")["provider"] == "remote"

        detail, notice = open_plan(samples["remote"], "发送特征")
        match = re.search(r"远程分析编号：([0-9a-f]{32})", detail)
        assert match and "分析：remote+rules /" in detail and not notice, detail
        cached = command("prepare", "--offer-remote", "--", samples["remote"])
        assert cached["hit"] == "sha256" and cached["remote_offer"] is None
        assert cached["plan"]["analysis_id"] == match[1]
        assert cached["sha256"] == hashlib.sha256(samples["remote"].read_bytes()).hexdigest()
        # No fingerprint lookup for declined metadata, or for the repeat cache hit.
        with sqlite3.connect((server_home / "catalog.db").as_uri() + "?mode=ro", uri=True) as db:
            queries = db.execute("SELECT target,result FROM audit WHERE action='fingerprint.query'").fetchall()
        assert queries == [(cached["sha256"], "miss")], queries
    finally:
        if server.poll() is None:
            server.terminate()
        server.wait(timeout=10)
        server.stdout.close()

    installed = command(
        "install", "--yes", "--no-deps", "--no-launch", "--reviewed-plan", str(cached["plan_id"]),
        "--expected-sha", cached["sha256"], "--", samples["remote"],
    )
    assert installed["status"] == "installed" and Path(installed["entry"]).is_file()
    assert installed["plan"]["analysis_id"] == match[1]

    detail, notice = open_plan(samples["disconnected"], "发送特征")
    assert notice and "分析：rules /" in detail and "远程分析编号" not in detail, detail
    assert command("analysis-provider")["provider"] == "local"
    detail, notice = open_plan(samples["after"])
    # Different bytes, same imports: the local service can reuse dependencies.
    assert "分析：rules+signature / signature" in detail and "远程分析编号" not in detail and not notice, detail
    with desktop(app) as process:
        wait_window("^ExeHarbor$", process)
        settings()
        ui("当前使用本地分析。")
    assert Path(os.environ["EXE_MANAGER_HOME"]).joinpath("config/credentials.json").stat().st_mode & 0o777 == 0o600
    print("Remote analysis passed: HTTP auth, feature consent, real result, cached plan installed while offline, "
          "and local fallback persisted across Qt restarts.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
