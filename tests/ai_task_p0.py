"""Drive the native task stream with a model protocol fixture and a real Wine installer."""

from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
from threading import Event, Thread
import time
from unittest.mock import patch

from desktop_p0 import Atspi, build_fixture, click, wait_for
from gui_p0 import desktop, find_window, wait_window
from management_p1 import press, ui


class Model(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/api/chat"
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        history = request["messages"]
        message = json.loads(history[-1]["content"])
        assert message["acceptance_target"] in {"login", "automatic", "named_window", "service", "component"}
        if message["stage"] in {"diagnose_trial", "diagnose_formal"}:
            assert message["case_policy"]["category"] and message["case_policy"]["handling"]
        self.server.requests.append((request["model"], history))
        if request["model"] == "held-cancellation":
            self.server.cancellation_waiting.set()
            self.server.cancellation_release.wait(15)
            return
        invalid = request["model"] == "invalid-tool" or (
            request["model"] == "invalid-diagnosis" and message["stage"] == "diagnose_trial"
            and message["evidence"]["installer_exit_code"] == 2
        )
        choice = "run_command" if invalid else message["allowed_actions"][0]
        if request["model"] in {"inspect-trial-plan", "inspect-compatibility-leads"} and message["stage"] == "trial":
            choice = "cancel"
        reply = {"action": choice}
        if request["model"] == "inspect-compatibility-leads" and message["stage"] == "review_dependencies":
            lead, = message["evidence"]["compatibility_evidence"]["appdb_leads"]
            reply["appdb_review_sources"] = [lead["source_url"], lead["source_url"], "https://example.invalid"]
        response = json.dumps({"message": {"content": json.dumps(reply)}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_):
        pass


@contextmanager
def task(cli, source, home, model="task-model", title="", env=None, require_login=False):
    with subprocess.Popen([cli, "--home", home, "task-stream"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=env) as process:
        events = []
        job = ""
        pending = b""

        def request(kind, **payload):
            message = {"schema_version": 1, "type": kind, "payload": payload}
            if kind == "start":
                message["operation"] = "install"
            else:
                message["task_id"] = job
            process.stdin.write(json.dumps(message).encode() + b"\n")

        def until(kind):
            nonlocal job, pending
            deadline = time.monotonic() + 140
            while True:
                while b"\n" not in pending:
                    left = deadline - time.monotonic()
                    assert left > 0 and select.select([process.stdout], [], [], left)[0], events
                    chunk = os.read(process.stdout.fileno(), 65536)
                    assert chunk, (events, process.stderr.read().decode(errors="replace"))
                    pending += chunk
                line, pending = pending.split(b"\n", 1)
                event = json.loads(line)
                if event["type"] == "accepted":
                    job = event["task_id"]
                events.append(event)
                assert event["schema_version"] == 1 and event["seq"] == len(events), event
                assert not job or event["task_id"] == job, event
                if event["type"] == kind:
                    return event["payload"]
                assert event["type"] != "error", event

        request("start", file=str(source), model={"provider": "ollama", "model": model},
                ready_window=title, require_login=require_login)
        try:
            yield request, until, events, process
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)


def verify_trial_source(work, cli, sample):
    home = work / "trial-source"
    cache = work / "source-choice-cache"
    (cache / "tahoma").mkdir(parents=True)
    (cache / "tahoma" / "fixture").write_bytes(b"plan-selection-only")
    env = dict(os.environ, EXEHARBOR_RUNTIME_CACHE=str(cache))

    def cli_json(*args):
        return json.loads(subprocess.check_output([cli, "--home", home, *args], timeout=20))

    plan = cli_json("--json", "prepare", "--", sample)["plan"]
    wine = cli_json("wine-runtime", "status")["version"]
    assert plan["win_version"] == "win7" and wine
    url = "https://appdb.winehq.org/objectManager.php?sClass=version&iId=11&iTestingId=12"
    report = dict(source_url=url, product="Source choice fixture", rating="silver",
                  artifact_url="https://example.org/installer.exe", sha256=plan["sha256"],
                  arch=plan["arch"], wine_version=wine, win_version="win10", runtime_verbs=["tahoma"])
    bundle = work / "fixture-report.json"
    for selection in (None, "cancel", "builtin", "appdb", "invalid"):
        if selection == "cancel":
            bundle.write_text(json.dumps(dict(format="exeharbor-winehq-appdb", schema_version=1, reports=[report])))
            assert cli_json("import-appdb", bundle)["total"] == 1
        with task(cli, sample, home, model="inspect-trial-plan", env=env) as (send, until, events, process):
            if selection:
                offer = until("input_required")
                assert offer["field"] == "plan_source" and offer["appdb"]["source_url"] == url
                assert offer["builtin"]["wine_version"] == offer["appdb"]["wine_version"] == wine
                assert offer["appdb"]["runtime_verbs"] == ["tahoma"]
                assert not any(e["stage"] == "trial" for e in events)
                if selection == "cancel":
                    send("cancel")
                else:
                    send("input", plan_source=selection, win_version="forged")
            if selection == "invalid":
                assert until("error")["reason"] == "task_reply_mismatch"
                assert process.wait(timeout=5) == 1
                continue
            assert until("result")["status"] == "cancelled" and process.wait(timeout=5) == 0
            trials = [json.loads(e["payload"]["content"])["evidence"] for e in events
                      if e["stage"] == "trial" and e["type"] == "dialogue" and e["payload"]["role"] == "user"]
            if selection == "cancel":
                assert not trials
            else:
                assert len(trials) == 1
                assert trials[0]["plan_source"] == (selection or "builtin")
                assert ("tahoma" in trials[0]["runtime_verbs"]) == (selection == "appdb")
                assert trials[0]["windows_target"] == ("win10" if selection == "appdb" else "win7")
            if selection is None:
                assert not any(e["type"] == "input_required" for e in events)
    with sqlite3.connect(home / "manager.db") as db:
        assert db.execute("SELECT count(*) FROM verified_installations").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM installation_failures").fetchone()[0] == 0


def verify_cancellation(work, cli, sample, server):
    home = work / "cancelled-model-request"
    env = dict(os.environ, EXEHARBOR_CANCELLABLE="1")
    with task(cli, sample, home, model="held-cancellation", env=env) as (_, until, events, process):
        try:
            assert until("progress")["status"] == "awaiting_model"
            assert server.cancellation_waiting.wait(10)
            process.terminate()
            assert process.wait(timeout=5) == 0
            assert until("result") == {"status": "cancelled", "reason": "user_cancelled"}
            assert not any(event["stage"] == "trial" for event in events)
        finally:
            server.cancellation_release.set()
    with sqlite3.connect(home / "manager.db") as db:
        assert db.execute("SELECT count(*) FROM installation_failures").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM apps").fetchone() == (0,)


def verify_compatibility_leads(work, cli, original):
    home = work / "compatibility-leads"
    sample = work / "Example Editor-2.1-x86.exe"
    sample.write_bytes(original.read_bytes())
    url = "https://appdb.winehq.org/objectManager.php?sClass=version&iId=80&iTestingId=81"
    bundle = work / "compatibility-report.json"
    bundle.write_text(json.dumps(dict(format="exeharbor-winehq-appdb", schema_version=1, reports=[
        dict(source_url=url, product="Example Editor", product_version="2.1", rating="silver",
             runtime_candidates=["dotnet48"], windows_candidate="win10",
             source_workaround="Fixture raw report text stays local.")
    ])))
    subprocess.run([cli, "--home", home, "import-appdb", bundle], check=True, capture_output=True, timeout=20)
    with task(cli, sample, home, model="inspect-compatibility-leads") as (_, until, events, process):
        assert until("result")["status"] == "cancelled" and process.wait(timeout=5) == 0
        assert not any(e["type"] == "input_required" for e in events)
        reviews = [e["payload"] for e in events if e["stage"] == "review_dependencies" and e["type"] == "evidence"]
        assert [review["appdb_review_sources"] for review in reviews] == [[url]]
        turns = [json.loads(e["payload"]["content"])["evidence"] for e in events
                 if e["stage"] == "trial" and e["type"] == "dialogue" and e["payload"]["role"] == "user"]
        trial, = turns
        assert trial["plan_source"] == "builtin" and trial["windows_target"] == "win7"
        assert "dotnet48" not in trial["runtime_verbs"]
        assert "Fixture raw report text" not in json.dumps(events)
    with sqlite3.connect(home / "manager.db") as db:
        assert db.execute("SELECT count(*) FROM verified_installations").fetchone()[0] == 0


def verify_cached_trial_results(home, cli, sample):
    prepared = json.loads(subprocess.check_output([cli, "--home", home, "--json", "prepare", "--", sample], timeout=15))
    wine = json.loads(subprocess.check_output([cli, "--home", home, "wine-runtime", "status"], timeout=15))
    proof = {"status": "ok", "formal_launch_verified": True, "window_observed": True, "mode": "main",
             "window": {"stable_samples": 3, "stable_ms": 3200},
             "verified_entry": "drive_c/Program Files/Fixture.exe", "entry_sha256": "1" * 64}
    def expect_fresh_trial(env=None):
        with task(cli, sample, home, model="invalid-tool", env=env) as (_, until, events, process):
            assert "不可用" in until("error")["message"]
            assert any(event["stage"] == "trial" and event["type"] == "progress" for event in events)
            assert not any(event["stage"] == "reuse_trial" for event in events)
            task_id = events[0]["task_id"]
            assert process.wait(timeout=5) == 1
        with sqlite3.connect(home / "manager.db") as db:
            key, = db.execute("SELECT environment FROM installation_failures WHERE task=?", (task_id,)).fetchone()
            db.execute("DELETE FROM installation_failures WHERE task=?", (task_id,))
            db.execute("DELETE FROM audit WHERE target=?", (task_id,))
            return key

    def cache(environment, report):
        with sqlite3.connect(home / "manager.db") as db:
            db.execute("INSERT OR REPLACE INTO verified_installations(sha256,environment,result_json,created_at) "
                       "VALUES (?,?,?,?)", (prepared["sha256"], environment, json.dumps(report), time.time()))

    # The static plan may come from an imported corpus. Its seed cannot prove a local trial.
    cache("f" * 64, {**proof, "seed_verified": True})
    key = expect_fresh_trial()
    cache(key, {**proof, "seed_verified": True})
    assert expect_fresh_trial() == key
    cache(key, {**proof, "formal_verification_skipped": True})
    assert expect_fresh_trial() == key
    cache(key, proof)
    changed_environment = {**os.environ, "WINEDLLOVERRIDES": "version=b"}
    assert expect_fresh_trial(changed_environment) != key
    with task(cli, sample, home, model="invalid-tool") as (send, until, events, process):
        until("approval_required")
        assert any(event["type"] == "evidence" and event["payload"].get("report") == proof for event in events)
        assert not any(event["type"] == "progress" and event["payload"].get("status") == "awaiting_model" for event in events)
        send("cancel")
        assert until("result")["status"] == "cancelled"
        assert process.wait(timeout=5) == 0

    return prepared, wine


def verify_cached_results(work, cli, app, sample):
    home = work / "reuse-results"
    prepared, wine = verify_cached_trial_results(home, cli, sample)
    plan = prepared["plan"]
    previous = "1" * 32
    with sqlite3.connect(home / "manager.db") as db:
        db.execute("DELETE FROM verified_installations")
        for sequence, (action, stage, payload) in enumerate([
            ("accepted", "start", {"require_login": False}),
            ("evidence", "fingerprint", {"sha256": prepared["sha256"]}),
            ("evidence", "analyze", {"plan": plan}),
            ("error", "diagnose_trial", {"message": "Fixture failure"}),
        ], 1):
            detail = json.dumps({"seq": sequence, "stage": stage, "payload": payload})
            db.execute("INSERT INTO audit(action,target,detail_json,result,created_at) VALUES(?,?,?,?,?)",
                       ("ai.task."+action, previous, detail, "failed" if action == "error" else "ok", time.time()))
    with task(cli, sample, home, model="invalid-tool") as (send, until, events, process):
        retry = until("input_required")
        assert retry["field"] == "retry" and retry["previous"]["task"] == previous, retry
        send("input", retry=True)
        assert "不可用" in until("error")["message"]
        assert any(event["stage"] == "trial" and event["type"] == "progress" for event in events)
        assert process.wait(timeout=5) == 1

    (home / "config/ai-profile.json").write_text(json.dumps({
        "provider": "ollama", "models": {"ollama": "invalid-tool"},
    }))
    with patch.dict(os.environ, EXE_MANAGER_HOME=str(home)), desktop(app, str(sample)) as process:
        wait_window("^AI 安装", process)
        press("开始 AI 分析")
        modal = wait_window("^是否重试安装$", process)
        subprocess.run(["xdotool", "windowactivate", "--sync", modal, "key", "Return"], check=True)
        def cancelled():
            with sqlite3.connect(home / "manager.db") as db:
                return db.execute("SELECT 1 FROM audit WHERE action='ai.task.input_received' "
                    "AND json_extract(detail_json,'$.stage')='retry' AND json_extract(detail_json,'$.payload.retry')=0").fetchone()
        wait_for("Qt decline retry", cancelled)

    appid = plan["appid"]
    prefix = home / "containers" / appid / (plan["win_version"]+"-"+plan["arch"])
    entry = prefix / "drive_c/Program Files/Fixture.exe"
    entry.parent.mkdir(parents=True)
    entry.write_bytes(b"previously verified entry")
    with sqlite3.connect(home / "manager.db") as db:
        container = db.execute("INSERT INTO containers(appid,win_version,arch,path,wine_version,created_at) VALUES(?,?,?,?,?,?)",
            (appid,plan["win_version"],plan["arch"],str(prefix),wine["version"],time.time())).lastrowid
        db.execute("INSERT INTO apps(appid,name,exe_sha256,container_id,entry,installed_at) VALUES(?,?,?,?,?,?)",
                   (appid,plan["name"],prepared["sha256"],container,str(entry),time.time()))
        detail = {"entry":str(entry),"readiness":{"mode":"main","window":{"stable_samples":3,"stable_ms":3200}},"wine_runtime":wine.get("directory", ""),
                  "entry_sha256":sha256(entry.read_bytes()).hexdigest()}
        db.execute("INSERT INTO audit(action,target,detail_json,result,created_at) VALUES('app.window',?,?,'ok',?)",
                   (appid,json.dumps(detail),time.time()))
    with task(cli, sample, home, model="invalid-tool") as (_, until, events, process):
        assert until("error")["reason"] == "model_invalid_action"
        assert any(event["type"] == "progress" and event["stage"] == "reuse_installed" for event in events)
        assert process.wait(timeout=5) == 1
    print("AI cached results passed: trial proof, installed result, historic retry, and Qt decline.", flush=True)


def verify_failure_recovery(work, cli, slow, aborted):
    slow_home = work / "slow-startup-state"
    subprocess.run([cli, "--home", slow_home, "--json", "prepare", "--", slow],
                   check=True, capture_output=True, timeout=15)
    with task(cli, slow, slow_home, require_login=True) as (send, until, events, process):
        until("approval_required")
        reports = [e["payload"]["report"] for e in events if e["type"] == "evidence" and e["stage"] == "trial"]
        assert len(reports) == 2 and reports[0]["reason"] == "window_timeout", reports
        assert reports[0]["failure_stage"] == "startup" and reports[0]["installer_execution"] == "exited_zero", reports
        assert [item["startup_timeout_seconds"] for item in reports] == [18, 30], reports
        assert [item["installer_timeout_seconds"] for item in reports] == [50, 50], reports
        assert reports[1]["window_observed"] is True and reports[1]["mode"] == "login", reports
        send("cancel")
        assert until("result")["status"] == "cancelled" and process.wait(timeout=5) == 0

    abort_home = work / "silent-abort-state"
    prepared = json.loads(subprocess.check_output([cli, "--home", abort_home, "--json", "prepare", "--", aborted], timeout=15))
    with task(cli, aborted, abort_home, model="invalid-diagnosis", require_login=True) as (_, until, events, process):
        if prepared["plan"]["win_version"] == "win7":
            first_diagnosis = until("diagnosis")
            assert first_diagnosis["action"] == "retry_win10", first_diagnosis
        diagnosis = until("diagnosis")
        assert diagnosis["reason"] == "installer_failed" and diagnosis["failure_stage"] == "installer", diagnosis
        assert diagnosis["case_category"] == "installer_execution"
        assert any(json.loads(e["payload"]["content"]).get("decision_source") == "local_evidence"
                   for e in events if e["type"] == "dialogue" and e["payload"]["role"] == "user")
        assert diagnosis["action"] == "open_interactive" and diagnosis["decision_source"] == "local_evidence", diagnosis
        handoff = until("result")
        assert handoff["status"] == "interactive-required" and handoff["require_login"] is True, handoff
        assert handoff["win_version"] == "win10" and handoff["arch"] == prepared["plan"]["arch"], handoff
        assert not any(event["type"] == "approval_required" for event in events)
        job = events[0]["task_id"]
        assert process.wait(timeout=5) == 0

    install = [cli, "--home", abort_home, "--json", "install", "--yes", "--interactive", "--force-installer",
               "--expected-sha", prepared["sha256"], "--recovery-task", job]
    refused = subprocess.run([*install, "--", aborted],
                             capture_output=True, timeout=15)
    assert refused.returncode != 0 and "登录验收" in (refused.stdout + refused.stderr).decode(), refused
    with sqlite3.connect(abort_home / "manager.db") as db:
        assert db.execute("SELECT count(*) FROM apps").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM verified_installations").fetchone() == (0,)

    installed = subprocess.run([*install, "--require-login", "--auto-wizard", "--timeout", "90", "--", aborted],
                               capture_output=True, timeout=190)
    assert installed.returncode == 0, (installed.stdout, installed.stderr)
    assert json.loads(installed.stdout)["launch_verified"] is True, installed.stdout
    with sqlite3.connect(abort_home / "manager.db") as db:
        assert db.execute("SELECT c.win_version FROM containers c JOIN apps a ON a.container_id=c.id").fetchone() == ("win10",)
        assert db.execute("SELECT 1 FROM audit WHERE action='app.window' "
                          "AND json_extract(detail_json,'$.recovery_task')=? "
                          "AND json_extract(detail_json,'$.readiness.mode')='login'", (job,)).fetchone() == (1,)
    subprocess.run([cli, "--home", abort_home, "stop", "--all", "--yes"], check=True, capture_output=True, timeout=30)
    print(f"AI failure recovery passed: delayed startup, reviewed NSIS handoff {job} and Win10 login.", flush=True)


def main(work, deployment, handoff_only=False):
    sample = build_fixture(work)
    rea = work / "rea-fixture"
    rea.write_text("""#!/bin/sh
case "$1" in
    analyze) printf '%s\\n' '{"dependencies":[]}' ;;
    inspect-pe-imports) printf '%s\\n' '{"normalized_result":{"imports":[],"delay_imports":[]}}' ;;
    *) exit 2 ;;
esac
""")
    rea.chmod(0o700)
    os.environ["EXE_MANAGER_REA"] = str(rea)
    os.environ["QT_QPA_PLATFORMTHEME"] = "generic"
    title = "ExeHarbor P0 Windows fixture"
    cli = deployment / "bin/exe-manager"
    app = deployment / "bin/exeharbor"
    with desktop(app, str(sample)) as process:
        wait_window("^AI 安装", process)
        assert not find_window("^首次启动")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    server.requests = []
    server.cancellation_waiting = Event()
    server.cancellation_release = Event()
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    os.environ["EXEHARBOR_OLLAMA_PORT"] = str(server.server_port)
    home = work / "task-profile"
    try:
        verify_cancellation(work, cli, sample, server)
        verify_trial_source(work, cli, sample)
        verify_compatibility_leads(work, cli, sample)
        no_rea = dict(os.environ, EXE_MANAGER_REA=str(work / "absent"))
        with task(cli, sample, work / "missing-rea", "missing-rea", title, no_rea) as (_, until, events, process):
            error = until("error")
            assert "部署 REA 和 Ghidra" in error["message"] and error["case_category"] == "analysis"
            assert all(event["stage"] != "trial" for event in events)
            assert process.wait(timeout=5) == 1
        with task(cli, sample, work / "invalid-model", "invalid-tool", title) as (_, until, events, process):
            error = until("error")
            assert "不可用" in error["message"] and error["case_category"] == "workflow"
            assert error["reason"] == "model_invalid_action"
            assert all(event["type"] != "tool" for event in events)
            assert process.wait(timeout=5) == 1
        handoff = work / "interactive-handoff"
        subprocess.run([cli, "--home", handoff, "--json", "prepare", "--", sample],
                       check=True, capture_output=True, timeout=15)
        with sqlite3.connect(handoff / "manager.db") as altered:
            [(plan_id, data)] = altered.execute("SELECT id, plan_json FROM plans").fetchall()
            plan = json.loads(data)
            plan["silent_args"] = ""
            altered.execute("UPDATE plans SET plan_json=? WHERE id=?", (json.dumps(plan), plan_id))
        with task(cli, sample, handoff, model="handoff-model", require_login=True) as (_, until, events, process):
            result = until("result")
            assert result["status"] == "interactive-required" and result["require_login"] is True, result
            assert result["reason"] == "no_silent_arguments" and result["ready_window"] == "", result
            assert all(event["stage"] != "trial" for event in events)
            assert process.wait(timeout=5) == 0

        (handoff / "config/ai-profile.json").write_text(json.dumps({
            "provider": "ollama", "models": {"ollama": "handoff-model"},
        }))
        Atspi.init()
        with patch.dict(os.environ, EXE_MANAGER_HOME=str(handoff)), desktop(app, str(sample)) as process:
            wait_window("^AI 安装", process)
            click(ui("必须验证登录输入框", Atspi.Role.CHECK_BOX))
            press("开始 AI 分析")
            modal = wait_window("^交互安装$", process)
            subprocess.run(["xdotool", "windowactivate", "--sync", modal, "key", "Return"], check=True)
            wait_window("^安装 ", process)
            automatic = ui("自动操作安装向导（协议和安装选项由你确认）", Atspi.Role.CHECK_BOX)
            assert automatic.get_state_set().contains(Atspi.StateType.CHECKED)
            controls = [automatic.get_parent()]
            while controls:
                item = controls.pop()
                if item.get_name() == "安装后启动并验证登录输入框":
                    state = item.get_state_set()
                    assert state.contains(Atspi.StateType.CHECKED) and not state.contains(Atspi.StateType.SENSITIVE)
                    break
                controls.extend(child for i in range(item.get_child_count())
                                if (child := item.get_child_at_index(i)) is not None)
            else:
                raise AssertionError("Interactive wizard lost the login requirement")
        print("Interactive AI handoff passed: task result and Qt wizard preserve the login requirement.", flush=True)
        verify_cached_results(work, cli, app, sample)
        if handoff_only:
            return

        slow_work = work / "slow-startup"
        slow_work.mkdir()
        slow = build_fixture(slow_work, (), ("-DLOGIN_FIELDS", "-DSTART_DELAY_MS=22000"))
        abort_work = work / "silent-abort"
        abort_work.mkdir()
        aborted = build_fixture(abort_work, ("-DWIZARD", "-DSILENT_ABORT", "-DONLY_WIN10"), ("-DLOGIN_FIELDS",))
        verify_failure_recovery(work, cli, slow, aborted)

        with task(cli, sample, home) as (send, until, events, process):
            approval = until("approval_required")
            trial = next(item["payload"] for item in events if item["type"] == "evidence" and item["stage"] == "trial")
            assert trial["report"]["window_observed"] and not trial["reused"], trial
            assert trial["report"]["mode"] == "main" and not any(e["type"] == "input_required" for e in events)
            assert approval["plan"]["installer"] == "nsis"
            assert {"rea:json", "rea:pe-imports"}.intersection(approval["plan"]["evidence"])
            send("cancel")
            assert until("result")["status"] == "cancelled"
            assert process.wait(timeout=5) == 0
            first_id = events[0]["task_id"]
        cancelled_export = work / "cancelled AI task.json"
        subprocess.run([cli, "--home", home, "export-task", first_id, cancelled_export], check=True, timeout=10)
        transcript = json.loads(cancelled_export.read_text())
        assert transcript["rules_version"] == events[0]["payload"]["rules_version"] and transcript["task_id"] == first_id
        assert transcript["messages"][0]["role"] == "system"
        assert transcript["events"][-1]["payload"]["status"] == "cancelled"
        assert approval["plan_token"] not in cancelled_export.read_text()
        with sqlite3.connect(home / "manager.db") as db:
            assert db.execute("SELECT count(*) FROM verified_installations").fetchone() == (0,)
            assert db.execute("SELECT count(*) FROM apps").fetchone() == (0,)
            assert trial["report"]["verified_entry"].endswith("/HarborSample.exe")
            log = db.execute("SELECT detail_json FROM audit WHERE action='ai.task.approval_required'").fetchone()[0]
            assert "plan_token" not in json.loads(log)["payload"]
        first = [history for model, history in server.requests if model == "task-model"]
        assert [len(history) for history in first] == [2, 4, 6, 8, 10, 12], first
        assert all(json.loads(history[-1]["content"])["acceptance_target"] == "automatic" for history in first)
        for earlier, later in zip(first, first[1:]):
            assert later[:len(earlier)] == earlier
        assert all(str(work) not in json.dumps(history) for history in first)

        with task(cli, sample, home) as (send, until, events, process):
            until("approval_required")
            assert not any(item["stage"] == "reuse_trial" and item["type"] == "tool" for item in events)
            send("approve", plan_token="wrong-token")
            assert "不匹配" in until("error")["message"]
            assert process.wait(timeout=5) == 1

        wrong_entry = work / "wrong-formal-entry"
        wrong_entry.mkdir()
        with sqlite3.connect(home / "manager.db") as original, sqlite3.connect(wrong_entry / "manager.db") as altered:
            original.backup(altered)
        os.environ["EXE_MANAGER_HOME"] = str(home)
        os.environ["EXEHARBOR_OLLAMA_MODEL"] = "task-model"
        def formal_result():
            with sqlite3.connect(home / "manager.db") as db:
                failure = db.execute("SELECT detail_json FROM audit WHERE action='app.install' AND result='failed'").fetchone()
                if failure:
                    raise AssertionError(json.loads(failure[0]))
                for (detail,) in db.execute("SELECT detail_json FROM audit WHERE action='ai.task.result'"):
                    if json.loads(detail)["payload"].get("window_verified") is True:
                        return True
            return False

        Atspi.init()
        with desktop(app, str(sample)) as process:
            window = wait_window("^AI 安装", process)
            subprocess.run(["xdotool", "windowactivate", "--sync", window, "key", "End"], check=True)
            press("开始 AI 分析")
            press("确认正式安装")
            wait_for("installed Windows window", lambda: find_window("^ExeHarbor P0 Windows fixture$"), timeout=140)
            wait_for("durable formal launch result", formal_result, timeout=55)
            subprocess.run(["xdotool", "windowactivate", "--sync", window], check=True)
            press("导出 AI 对话…")
            chooser = wait_window("^保存 AI 对话$", process)
            destination = work / "exported AI task.json"
            subprocess.run(["xdotool", "windowactivate", "--sync", chooser, "key", "ctrl+a"], check=True)
            subprocess.run(["xdotool", "type", "--clearmodifiers", str(destination)], check=True)
            subprocess.run(["xdotool", "key", "Return"], check=True)
            wait_window("^AI 对话已导出$", process)
            exported = json.loads(destination.read_text())
            assert exported["task_id"] != first_id and exported["rules_version"] == transcript["rules_version"]
            assert exported["messages"][0]["content"] == transcript["messages"][0]["content"]
            assert exported["events"][-1]["payload"]["window_verified"] is True
            assert not exported["events"][-1]["payload"].get("formal_verification_skipped")

        profile = json.loads(subprocess.check_output([cli, "--home", home, "ai-profile", "status"], timeout=10))
        assert profile == {"provider": "ollama", "models": {"ollama": "task-model"}, "has_key": False}, profile
        with sqlite3.connect(home / "manager.db") as db:
            [(entry, shortcut)] = db.execute("SELECT entry,desktop_file FROM apps").fetchall()
            assert Path(entry).is_file() and Path(shortcut).is_file(), (entry, shortcut)
            assert db.execute("SELECT count(*) FROM audit WHERE action='app.window' AND result='ok'").fetchone() == (1,)
            results = db.execute("SELECT detail_json FROM audit WHERE action='ai.task.result'").fetchall()
            assert any(json.loads(result[0])["payload"].get("window_verified") is True for result in results)
        subprocess.run([cli, "--home", home, "stop", "--all", "--yes"], check=True, timeout=30)

        with task(cli, sample, home, model="invalid-tool") as (_, until, events, process):
            result = until("result")
            assert result["status"] == "already-installed" and result["launch_verified"] is True, result
            assert not any(event["type"] == "progress" for event in events)
            assert process.wait(timeout=5) == 0

        with sqlite3.connect(home / "manager.db") as original, sqlite3.connect(wrong_entry / "manager.db") as altered:
            [(sha, environment, raw, created)] = original.execute("SELECT sha256,environment,result_json,created_at FROM verified_installations")
            evidence = json.loads(raw)
            assert evidence["formal_launch_verified"] is True
            evidence["entry_sha256"] = "0" * 64
            altered.execute("INSERT INTO verified_installations(sha256,environment,result_json,created_at) VALUES(?,?,?,?)",
                            (sha, environment, json.dumps(evidence), created))
        with task(cli, sample, wrong_entry) as (send, until, events, process):
            approval = until("approval_required")
            send("approve", plan_token=approval["plan_token"])
            assert "程序入口与试装" in until("error")["message"]
            assert events[-1]["stage"] == "formal_entry"
            assert process.wait(timeout=5) == 1
        with sqlite3.connect(wrong_entry / "manager.db") as db:
            assert db.execute("SELECT count(*) FROM apps").fetchone() == (0,)
            assert db.execute("SELECT count(*) FROM containers").fetchone() == (0,)
            [failure] = db.execute("SELECT detail_json FROM audit WHERE action='app.install' AND result='failed'")
            assert json.loads(failure[0])["stage"] == "formal_entry"

        login_work = work / "login-evidence"
        login_work.mkdir()
        login = build_fixture(login_work, ("-DREGISTER_APP",), ("-DLOGIN_FIELDS",))
        with task(cli, login, work / "login-state") as (send, until, events, process):
            proof = until("readiness")
            assert proof["mode"] == "login" and proof["account"] and proof["password"]
            assert proof["editable"] == 2 and proof["uninstall_registry_records"] == 1
            until("approval_required")
            send("cancel")
            assert until("result")["status"] == "cancelled"
            assert process.wait(timeout=5) == 0

        for name, extra in (("combo-login", ()), ("combo-unrelated", ("-DUNRELATED_CAPTION",))):
            fixture_work = work / name
            fixture_work.mkdir()
            form = build_fixture(fixture_work, (), ("-DLOGIN_FIELDS", "-DLOGIN_COMBO_FIELDS", *extra))
            with task(cli, form, work / (name+"-state"), require_login=True) as (send, until, events, process):
                if extra:
                    assert until("diagnosis")["reason"] == "login_controls_unverified"
                    assert not any(e["type"] == "approval_required" for e in events)
                else:
                    receipt = until("readiness")
                    assert receipt["mode"] == "login" and receipt["account"] and receipt["password"]
                    until("approval_required")
                    send("cancel")
                    assert until("result")["status"] == "cancelled"

        title_work = work / "login-title-only"
        title_work.mkdir()
        title_only = build_fixture(title_work, (), ("-DLOGIN_TITLE_ONLY",))
        with task(cli, title_only, work / "title-only-state") as (_, until, events, process):
            assert "输入框" in until("error")["message"]
            assert not any(event["type"] == "approval_required" for event in events)
            assert process.wait(timeout=5) == 1

        mixed_work = work / "mixed-architecture"
        mixed_work.mkdir()
        mixed = build_fixture(mixed_work, ("-DWOW64",))
        other_home = work / "recover-trial"
        with task(cli, mixed, other_home, title="Missing Login Window") as (send, until, events, process):
            missing_entry = until("diagnosis")
            assert missing_entry["reason"] == "no_program_entry" and missing_entry["action"] == "retry_x64"
            mismatch = until("diagnosis")
            assert mismatch["reason"] == "window_title_mismatch" and mismatch["action"] == "confirm_window_title"
            assert until("input_required")["observed_window_titles"] == [title]
            assert not any(event["type"] == "approval_required" for event in events)
            send("input", ready_window=title)
            approval = until("approval_required")
            assert approval["plan"]["arch"] == "x64"
            send("approve", plan_token=approval["plan_token"])
            assert until("result")["window_verified"] is True
            assert process.wait(timeout=5) == 0
        with sqlite3.connect(other_home / "manager.db") as db:
            [(proof,)] = db.execute("SELECT result_json FROM verified_installations").fetchall()
            assert json.loads(proof)["profile_entry"].endswith("/HarborSample.exe")
            [(entry, arch)] = db.execute("SELECT entry,arch FROM apps JOIN containers ON containers.id=apps.container_id")
            assert arch == "x64" and "/AppData/Local/" in entry and Path(entry).is_file()
        subprocess.run([cli, "--home", other_home, "stop", "--all", "--yes"], check=True, timeout=30)
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
    print("AI task passed: saved model settings, required REA, uniform per-task dialogue, Qt export, "
          "trial and formal Wine windows, mismatch rollback and durable redacted audit.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), "--handoff-only" in sys.argv[3:])
