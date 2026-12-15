"""Exercise the real catalog, isolated Wine worker, and two client profiles."""

import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import sqlite3
import subprocess
import sys

from desktop_p0 import Atspi, click, wait_for
from gui_p0 import desktop, find_window, wait_window
from management_p1 import confirm, dismiss_dialog, press, ui
from remote_analysis_p2 import http_request, settings, type_text


def main(work, deployment):
    backend = deployment / "libexec/exeharbor/scripts/exe-manager"
    app = deployment / "bin/exeharbor"
    server_home = work / "server"
    client_home = Path(os.environ["EXE_MANAGER_HOME"])
    second_home = work / "another-client"
    source = Path(__file__).parent / "fixtures/p0"
    boot = work / "build-fixture"
    boot.mkdir()
    sample = boot / "Harbor-Trial.exe"
    payload = boot / "payload.exe"
    dll = boot / "Harbor Extra.dll"
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", "-mwindows", source / "program.c", "-o", payload], check=True)
    shutil.copyfile(source / "setup.nsi", boot / "setup.nsi")
    subprocess.run(["makensis", "-V2", "-DOUTPUT=" + str(sample), "setup.nsi"], cwd=boot, check=True)
    dll_source = boot / "runtime.c"
    dll_source.write_text("__declspec(dllexport) int test_marker(void) { return 42; }\n")
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", "-shared", dll_source, "-o", dll], check=True)
    portable = boot / "Portable.exe"
    portable.write_bytes(payload.read_bytes())

    def command(home, *args, data=None):
        result = subprocess.run([backend, "--home", home, "--json", *args], input=data,
                                capture_output=True, text=True, timeout=150)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def verify_install(process, description):
        # A newly provisioned Wine prefix can take longer than the GUI startup timeout.
        wait_for(description, lambda: process.poll() is not None or find_window("^(完成|失败)( — ExeHarbor)?$"),
                 timeout=140)
        assert process.poll() is None, "Qt closed before reporting " + description
        if find_window("^失败( — ExeHarbor)?$"):
            with sqlite3.connect(str(server_home / "catalog.db")) as db:
                jobs = db.execute("SELECT status,report FROM jobs").fetchall()
            raise AssertionError(description + " failed: " + str(jobs))

    server_key = command(server_home, "key", "init")["key"]
    published = command(server_home, "remote-artifact", "publish", str(dll))
    assert command(server_home, "remote-artifact", "publish", str(dll)) == published
    registered = command(server_home, "remote-artifact", "publish", "--for-trial", sample)
    key = command(client_home, "key", "init")["key"]
    command(client_home, "key", "verify", data=key + "\n")
    server = subprocess.Popen([backend, "--home", server_home, "--json", "serve-analysis", "--port", "0"],
                              stdout=subprocess.PIPE, text=True)
    try:
        assert select.select([server.stdout], [], [], 10)[0], "catalog service did not bind"
        url = json.loads(server.stdout.readline())["url"]
        auth = json.dumps({"url": url, "token": server_key})
        for home in (client_home, second_home):
            command(home, "analysis-provider", "set-remote", data=auth)

        digest = published["sha256"]
        assert http_request(url, "artifacts/" + digest)[0] == 401
        assert http_request(url, "artifacts/" + registered["sha256"], token=server_key)[0] == 404
        cache = second_home / "cache/remote-deps" / digest
        cache.mkdir(parents=True)
        (cache / ".partial").write_bytes(dll.read_bytes()[:123])
        fetched = command(second_home, "remote-artifact", "download", digest)
        assert Path(fetched["path"]).read_bytes() == dll.read_bytes()
        assert not (cache / ".partial").exists()

        Atspi.init()
        with desktop(app, str(sample)) as process:
            wait_window("^授权远程特征分析$", process)
            press("发送特征")
            click(ui("使用服务端试装并申请放行", Atspi.Role.CHECK_BOX))
            click(ui("安装完成后自动启动", Atspi.Role.CHECK_BOX))
            press("开始安装")
            confirm()
            verify_install(process, "installation after isolated trial")
            press("共享安装指纹")
            wait_for("fingerprint publication", lambda: find_window("^(已共享|共享失败)( — ExeHarbor)?$"))
            assert not find_window("^共享失败( — ExeHarbor)?$"), "Qt could not publish the installation fingerprint"
            dismiss_dialog("已共享", "Return")

        rows = command(client_home, "list")
        assert any(Path(row["entry"]).is_file() for row in rows)
        sha = hashlib.sha256(sample.read_bytes()).hexdigest()
        shared = command(second_home, "prepare", "--remote-url", url, "--expected-sha", sha, "--", sample)
        assert shared["plan"]["backend"] == "remote+fingerprint" and shared["plan"]["fingerprint_id"], shared
        assert not shared.get("skip_trial"), "remote advice must not replace local validation"
        with sqlite3.connect(str(client_home / "manager.db")) as db:
            proof = json.loads(db.execute(
                "SELECT detail_json FROM audit WHERE action='preinstall.remote' AND result='ok'"
            ).fetchone()[0])
        status, trial = http_request(url, "jobs/" + proof["job_id"], token=server_key)
        assert status == 200 and trial["status"] == "ok" and "HarborSample.exe" in json.dumps(trial["report"])
        assert trial["report"]["risk_flags"] == []
        wine = subprocess.check_output(["wine", "--version"], text=True).strip()
        plan = {"job_id": proof["job_id"], "plan_hash": "a" * 64, "artifacts": [], "verbs": [],
                "trial": {"sha256": sha, "installer": "nsis", "args": ["/S"],
                          "environment": {"arch": "x86", "win_version": "win10", "wine": wine}}}
        other_env = dict(plan["trial"]["environment"], win_version="win7")
        other_plan = dict(plan, trial=dict(plan["trial"], environment=other_env))
        denied = http_request(url, "plans/approve", other_plan, server_key)[1]
        assert denied["decision"] == "deny" and denied["reason"] == "matching_trial_required"
        assert http_request(url, "plans/approve", dict(plan, artifacts=[digest]), server_key)[1]["decision"] == "need_review"
        issued = http_request(url, "plans/approve", plan, server_key)[1]
        assert issued["decision"] == "allow"
        consume = dict(plan, approval_token=issued["approval_token"])
        assert not http_request(url, "plans/consume", dict(consume, plan_hash="b" * 64), server_key)[1]["consumed"]
        assert http_request(url, "plans/consume", consume, server_key)[1]["consumed"]
        assert not http_request(url, "plans/consume", consume, server_key)[1]["consumed"]

        with desktop(app, str(portable)) as process:
            wait_window("^授权远程特征分析$", process)
            press("仅本地分析")
            press("从服务下载依赖…")
            wait_window("^下载远程依赖$", process)
            type_text(digest)
            subprocess.run(["xdotool", "key", "Return"], check=True)
            ui("本地依赖清单")
            click(ui("安装完成后自动启动", Atspi.Role.CHECK_BOX))
            press("开始安装")
            press("确认安装")
            verify_install(process, "installation with downloaded dependency")
        added = next(row for row in command(client_home, "list") if row["name"] == portable.stem)
        assert (Path(added["entry"]).parent / dll.name).read_bytes() == dll.read_bytes()

        with desktop(app) as process:
            wait_window("^ExeHarbor$", process)
            settings()
            ui("当前使用远程分析。")
            window = wait_window("^分析后端$", process)
            subprocess.run(["xdotool", "windowactivate", "--sync", window, "key", "End"], check=True)
            press("应用设置")
            ui("当前使用离线分析。")
        assert command(client_home, "analysis-provider")["provider"] == "offline"
        # The original payload is byte-identical to the installed portable app.
        # A fresh digest exercises offline preparation instead of an installed hit.
        fresh = boot / "offline.exe"
        fresh.write_bytes(payload.read_bytes() + b"offline")
        offline = command(client_home, "prepare", "--offer-remote", "--", fresh)
        assert offline["analysis_provider"] == "offline" and offline["remote_offer"] is None
        assert offline["hit"] == "signature" and offline["plan"]["backend"] == "rules+signature"
    finally:
        if server.poll() is None:
            server.terminate()
        server.wait(timeout=10)
        server.stdout.close()
    print("Remote install passed: operator-approved artifacts, resumed download, isolated Wine, "
          "one-use approval, cross-client fingerprint, and offline mode.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
