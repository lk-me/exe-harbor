"""Trusted guest-side coordinator. Each phase gets one input and a fresh writable directory."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
from copy import copy
import fcntl
import hashlib
import json
from pathlib import Path
import sqlite3
import shutil
import subprocess
import tempfile
import time
import uuid


HOME = Path.home()
CACHE = HOME/".cache"
DATABASE = HOME/".local/share/exe-manager/manager.db"


def sandbox(args, row, login, folder, repair=None):
    stage = args.stage
    src = args.samples / row["name"]
    cmd = ["bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc",
           "--unshare-uts", "--disable-userns", "--die-with-parent", "--new-session", "--clearenv",
           "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
           "--symlink", "usr/lib64", "/lib64", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    for kind in ("cpu", "node"):
        topology = "/sys/devices/system/"+kind
        cmd.extend(["--ro-bind-try",topology,topology])
    for filename in ("fonts", "alternatives", "ld.so.cache", "localtime", "passwd", "group"):
        cmd.extend(["--ro-bind-try", "/etc/"+filename, "/etc/"+filename])
    cmd.extend(["--bind", str(folder), "/work", "--ro-bind", str(stage), "/stage",
                "--ro-bind", str(args.wine), "/opt/wine", "--ro-bind", str(src), "/input/"+src.name,
                "--ro-bind-try", str(CACHE/"wine"), "/addons",
                "--ro-bind-try", str(CACHE/"winetricks"), "/wincache",
                "--ro-bind-try", str(CACHE/"exe-manager/offline-installers"), "/offline", "--chdir", "/work"])
    for key, value in dict(PATH="/usr/bin:/bin", HOME="/work/home", LANG="C.UTF-8",
                           USER="harbor", LOGNAME="harbor", XDG_RUNTIME_DIR="/work/run",
                           EXEHARBOR_WINE_ADDON_CACHE="/addons", W_CACHE="/wincache",
                           EXEHARBOR_RUNTIME_CACHE="/wincache", EXEHARBOR_OFFLINE_INSTALLERS="/offline",
                           WINEDLLOVERRIDES="winemenubuilder.exe=", WINEDEBUG="-all").items():
        cmd.extend(["--setenv", key, value])
    cmd.extend(["xvfb-run", "-a", "python3", "/stage/corpus_phase.py", "/input/"+src.name,
                row["sha"], str(int(login)), json.dumps(repair or {})])
    if repair and repair.get("isolated_low_ports"):
        cmd.remove("--unshare-net")
        cmd[1:1] = ["--cap-drop","ALL"]
        setup = ("ip link set lo up; echo 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; "
                 'exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- "$@"')
        cmd = ["unshare","--user","--map-current-user","--keep-caps","--net","/bin/sh","-ec",
               setup,"exeharbor-loopback",*cmd]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=1300)
    except subprocess.TimeoutExpired:
        return dict(ok=False, reason="phase deadline 1300 seconds")
    if p.returncode:
        raise RuntimeError(f"sandbox exit {p.returncode}: {p.stderr.decode(errors='replace')[-1200:]}")
    result = json.loads(p.stdout)
    if result.get("infrastructure"):
        raise RuntimeError(result["reason"])
    return result


def observed_framework_repair(failure):
    log = failure.get("installer_log_evidence", {})
    version = log.get("framework_version")
    if (failure.get("reason") != "installer_framework_missing"
            or version not in ("4.5", "4.5.1", "4.5.2", "4.6", "4.6.1", "4.6.2", "4.7", "4.7.1", "4.7.2", "4.8")):
        return None
    if log.get("framework_download_dialog") is True:
        provenance = {"framework_download_dialog": True}
    elif log.get("framework_extraction_observed") is True and log.get("framework_unregistered_at_timeout") is True:
        provenance = {"framework_extraction_observed": True, "framework_unregistered_at_timeout": True}
    else:
        return None
    return {"reason": "installer_framework_missing", "installer_log_evidence": {
        "framework_version": version, **provenance}}


def can_retry_silent_framework(row, detail, failure):
    previous = detail.get("before_wizard") or {}
    return (row.get("installer") == "inno" and previous.get("reason") == "安装程序执行超时。"
            and bool(observed_framework_repair(failure)))


def repair_dependencies(args, row, login, scratch, result, repair, detail):
    history = list(repair.get("repair_history", []))
    for _ in range(2-len(history)):
        failure = {}
        for audit in result.get("audit", []):
            record = json.loads(audit["detail"])
            candidate = record.get("startup_evidence", {}) if audit["action"]=="app.install" else record
            if audit["action"] in ("app.install","app.launch_verify") and candidate.get("reason") in (
                    "shader_compiler_resource_array","first_run_executable_required","managed_pipe_enumeration_failed","local_packages_directory_missing","windows_developer_mode_required","webview2_runtime_candidate","webview2_runtime_missing","missing_runtime","windows_java_runtime_missing","missing_font_family","dotnet_host_missing","managed_entry_framework_required","installer_framework_missing",
                    "installer_dotnet_download_failed","installer_msi_framework_required","installer_msi_windows_required","installer_windows_version_rejected","installer_msi_dependency_required"):
                failure = {k:candidate[k] for k in ("reason","missing_dlls","required_executable","wine_mono_missing","font_runtime_hints","dotnet_host",
                                                     "installer_log_evidence") if k in candidate}
                break
        if not failure or failure in history:
            break
        previous_failure = result
        history.append(failure)
        repair["repair_history"] = list(history)
        detail.setdefault("initial_trial", result)
        detail["repair_evidence"] = dict(repair)
        if repair.get("wizard") and can_retry_silent_framework(row, detail, failure):
            silent = {key: value for key, value in repair.items() if key != "wizard"}
            with tempfile.TemporaryDirectory(prefix="silent-framework-", dir=scratch) as folder:
                result = sandbox(args, row, login, folder, silent)
            if result["ok"]:
                repair.pop("wizard")
                detail["repair_evidence"] = dict(repair)
                break
            if "未找到与本次启动错误匹配" in result.get("reason", ""):
                detail["unavailable_repair"] = result
                result = previous_failure
                break
            detail.setdefault("repair_failures", []).append(result)
        with tempfile.TemporaryDirectory(prefix="repair-",dir=scratch) as folder:
            result = sandbox(args,row,login,folder,repair)
        if not result["ok"] and "未找到与本次启动错误匹配" in result.get("reason",""):
            detail["unavailable_repair"] = result
            result = previous_failure
            break
        if result["ok"]:
            break
        detail.setdefault("repair_failures", []).append(result)
    return result


def pin_stage(args, scratch):
    pinned = copy(args)
    pinned.stage = Path(scratch)/"stage"
    shutil.copytree(args.stage, pinned.stage)
    digest = hashlib.sha256()
    for file in sorted(pinned.stage.rglob("*")):
        if file.is_file():
            digest.update(file.relative_to(pinned.stage).as_posix().encode()+b"\0")
            with file.open("rb") as stream:
                digest.update(hashlib.file_digest(stream, "sha256").digest())
    pinned.stage_sha256 = digest.hexdigest()
    return pinned


def measure(args, row, scratch, prior_repair=None):
    name = row["name"]
    if Path(name).name != name:
        raise ValueError("invalid sample basename")
    src = args.samples/name
    with src.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != row["sha"]:
            raise ValueError("input differs from manifest: "+name)
    detail = dict(wine="wine-11.16", wow64=True, required_login=row["login"], attempts={})
    if getattr(args, "stage_sha256", None):
        detail["stage_sha256"] = args.stage_sha256
    login = row["login"]
    repair = {}
    if prior_repair:
        repair["repair_history"] = [prior_repair]
        detail["repair_evidence"] = dict(repair)
    for stage in ("trial", "formal"):
        with tempfile.TemporaryDirectory(prefix=stage+"-", dir=scratch) as folder:
            result = sandbox(args, row, login, folder, repair)
        if stage=="trial" and prior_repair and not result["ok"] and "未找到与本次启动错误匹配" in result.get("reason",""):
            repair.clear()
            detail.pop("repair_evidence",None)
            with tempfile.TemporaryDirectory(prefix="without-cache-",dir=scratch) as folder:
                result=sandbox(args,row,login,folder)
        if stage=="trial" and not result["ok"]:
            result=repair_dependencies(args,row,login,scratch,result,repair,detail)
        if stage=="trial" and not result["ok"]:
            reasons = {result["reason"]}
            for item in result.get("audit",[]):
                record=json.loads(item["detail"])
                reasons.add(record.get("reason",""))
                reasons.add(record.get("startup_evidence",{}).get("reason",""))
            if "wine_unimplemented_api" not in reasons and reasons.intersection({
                    "interactive_installer_window","installer_timeout","installer_payload_unverified","安装程序执行超时。",
                    "无已知的静默安装参数，请使用交互安装。"}):
                detail["before_wizard"]=result
                repair["wizard"]=True
                with tempfile.TemporaryDirectory(prefix="wizard-",dir=scratch) as folder:
                    result=sandbox(args,row,login,folder,repair)
                if not result["ok"]:
                    result=repair_dependencies(args,row,login,scratch,result,repair,detail)
                log=result.get("logs",{}).get("container.log","")
                pause=log.rfind("wizard paused=manual_input")
                if pause>=0 and pause>log.rfind("wizard resumed"):
                    result["reason"]="安装向导等待许可确认" if log[pause:].startswith("wizard paused=manual_input reason=license") else "安装向导需要人工确认或输入"
        if stage=="trial" and not result["ok"]:
            records=[json.loads(audit["detail"]) for audit in result.get("audit",[])]
            if any((r.get("startup_evidence") or r).get("reason")=="service_not_running" for r in records):
                detail["before_network_repair"]=result
                repair["isolated_low_ports"]=True
                with tempfile.TemporaryDirectory(prefix="service-network-",dir=scratch) as folder:
                    result=sandbox(args,row,login,folder,repair)
                detail["network_profile"]="isolated_loopback_low_ports"
        if result.get("ok") and result["evidence"].get("mode")=="background" and result["evidence"].get("registered_process") is not True:
            raise RuntimeError("background verification omitted its registry and process evidence")
        detail["attempts"][stage] = result
        if not result["ok"]:
            return "failed", stage, result["reason"], detail
        evidence = result["evidence"]
        if stage == "trial":
            login = login or evidence["mode"]=="login"
            previous = evidence
        else:
            for key in ("mode", "application_windows", "native_messaging", "device_enumeration", "loader_api_version", "shell_fixture", "shell_handlers", "host_profile", "host_sha256", "unpacked_markers", "baseline_has_markers", "plugin_loaded", "package_sha256", "activated_handlers", "lossless_bgr24", "decoded_bytes", "installer_payload", "bootstrap_environment", "entry_sha256", "java_jar_sha256", "console", "browser_route", "registration", "service", "products", "architecture_exclusions", "product_code", "product_name", "declared_entry_scan", "installed_files", "runtime_verbs", "reviewed_visual_install", "selected_startup_data", "reviewed_startup_guide_steps",
                        "verified_key_files", "verified_registry_files", "verified_payload_files", "framework_sdk", "msbuild_tools", "runtime_file_repair", "win_version"):
                if previous.get(key) != evidence.get(key):
                    return "failed", stage, f"trial/formal {key} mismatch", detail
    return "passed", "formal", "", detail


def classify(result, stage, reason, detail):
    if result == "passed":
        return "verified"
    # Only the guest coordinator can attach this independently measured control.
    control=detail.get("platform_control", {})
    if (control.get("kind")=="missing_wine_system_com_class"
            and control.get("wine")==detail.get("wine") and control.get("source_factory_absent") is True
            and control.get("product_hresult")=="0x80040154"
            and control.get("class_hresult")=={"x86":"0x80040154","x64":"0x80040154"}
            and control.get("control_hresult")=={"x86":"0x00000000","x64":"0x00000000"}):
        return "wine_system_com_unavailable"
    if detail.get("disposition")=="license_blocked_user_confirmed":
        return "application_license_expired"
    if reason=="安装向导等待许可确认":
        return "installer_license_required"
    if reason=="安装向导需要人工确认或输入":
        return "manual_input"
    attempt = detail["attempts"][stage]
    for record in attempt.get("audit", []):
        try:
            item = json.loads(record["detail"])
        except ValueError:
            continue
        evidence = item.get("startup_evidence") or item
        cause = evidence.get("reason")
        if cause=="native_windows_host_required" and record["action"]=="analysis.native_windows_host":
            return cause
        if cause in ("first_run_executable_required","managed_assembly_binding_failed","managed_field_missing","managed_pipe_enumeration_failed"):
            return cause
        if cause=="wine_unimplemented_api" and evidence.get("wine_missing_api"):
            return "wine_unimplemented_api"
        if cause in ("local_packages_directory_missing","webview2_runtime_candidate","startup_access_violation","windows_developer_mode_required","introductory_window_only","product_activation_required","first_run_vault_creation","first_run_review_required"):
            return cause
        if cause in ("shader_compiler_resource_array","webview2_runtime_missing","missing_runtime","dotnet_host_missing","missing_font_family","managed_entry_framework_required","installer_framework_missing",
                     "installer_msi_framework_required","installer_msi_dependency_required"):
            return "container_dependency"
        if cause in ("installer_archive_tool_unavailable","installer_prerequisite_unidentified"):
            return cause
        if cause in ("installer_msi_windows_required","installer_windows_version_rejected"):
            return "container_windows_version"
        if cause in ("application_windows_version_conflict","application_windows_entry_unverified"):
            return cause
        if cause in ("installer_license_required","installer_host_application_required","plugin_host_unavailable","plugin_function_unverified","shell_handler_unverified","vulkan_runtime_unverified"):
            return cause
        if cause=="installer_msi_summary_invalid":
            return "installer_package_metadata"
        if cause in ("blank_window","login_controls_unverified","application_error_window","launch_error_log","application_state_uninitialized"):
            return cause
        if cause in ("startup_download_dns_failed","application_license_expired","service_not_running","powershell_engine_unavailable"):
            return cause
        if cause=="installer_timeout":
            return "installer_timeout"
        if cause=="installer_user_input_required":
            return "manual_input"
        if cause=="window_timeout":
            return "launch_window_timeout"
        if cause=="installer_failed" and "could not resolve host" in reason.casefold():
            return "network_name_resolution"
        if cause in ("interactive_installer_window","installer_failed"):
            return cause
        if cause in ("installer_network_unresolved","installer_dotnet_download_failed","network_name_unresolved"):
            return "network_name_resolution"
    if detail.get("review_of") or "installer_payload_unverified" in reason:
        return "installer_payload_unverified"
    if "未在 Wine 前缀中找到可启动的程序" in reason:
        return "no_installed_entry"
    if "超过" in reason and "运行库" in reason:
        return "dependency_timeout"
    if "安装程序执行超时" in reason:
        return "installer_timeout"
    if "安装程序退出码" in reason or "MSI native exit" in reason or reason.startswith("wine exit "):
        return "network_name_resolution" if "exit=12007" in reason else "installer_exit_nonzero"
    if "installer exit=12007" in reason:
        return "network_name_resolution"
    if "timed out" in reason or "deadline" in reason:
        return "timeout_unattributed"
    return "needs_diagnosis"


def attribution(category):
    if category in ("wine_unimplemented_api","wine_system_com_unavailable"):
        return "wine"
    if category in ("installer_license_required","application_license_expired","product_activation_required"):
        return "licensing"
    if category=="installer_package_metadata":
        return "vendor_package"
    if category=="native_windows_host_required":
        return "external_host"
    if category in ("container_windows_version","application_windows_version_conflict","windows_developer_mode_required","local_packages_directory_missing","installer_archive_tool_unavailable"):
        return "container_configuration"
    if category=="application_windows_entry_unverified":
        return "acceptance"
    if category in ("first_run_executable_required","managed_assembly_binding_failed","powershell_engine_unavailable","installer_host_application_required","plugin_host_unavailable","container_dependency"):
        return "dependency"
    if category in ("network_name_resolution","startup_download_dns_failed"):
        return "network"
    if category=="first_run_vault_creation":
        return "user_configuration"
    if category=="manual_input":
        return "installer_input"
    return "verified" if category=="verified" else "undetermined"


def record_classification(outcome,stage,reason,detail):
    category=classify(outcome,stage,reason,detail)
    owner=attribution(category)
    changed=(detail.get("classification"),detail.get("failure_owner"))!=(category,owner)
    detail.update(classification=category,failure_owner=owner)
    return changed


def refresh_classifications(db, run):
    # Read and update the same transaction so a concurrent retest keeps its new evidence.
    with db:
        db.execute("begin immediate")
        rows=db.execute("select task_id,outcome,stage,reason,detail_json from batch_test_results where run_id=?",(run,)).fetchall()
        changed=0
        for task,outcome,stage,reason,raw in rows:
            detail=json.loads(raw)
            if record_classification(outcome,stage,reason,detail):
                db.execute("update batch_test_results set detail_json=? where run_id=? and task_id=?",
                           (json.dumps(detail,ensure_ascii=False),run,task))
                changed+=1
    print(f"{changed} classifications updated across {len(rows)} measured samples",flush=True)


def retest(db, args, rows):
    targets = {}
    for key in args.retest:
        matches = [r for r in rows if key in (r["sha"],r["name"],r["name"].split("_",1)[0])]
        if len(matches)!=1:
            raise ValueError("ambiguous sample: "+key)
        row=matches[0]
        previous=db.execute("select task_id,outcome,stage,reason,detail_json,created_at from batch_test_results "
                            "where run_id=? and path=? and sha256=?",(args.run,row["name"],row["sha"])).fetchone()
        if not previous or (previous[1]!="failed" and not args.recheck):
            continue
        if json.loads(previous[4]).get("disposition")=="license_blocked_user_confirmed" and not args.recheck:
            continue
        detail=json.loads(previous[4])
        history=(detail.get("repair_evidence") or {}).get("repair_history",[])
        prior_repair=None
        phase=detail.get("attempts",{}).get(previous[2],{})
        if (args.reuse_webview and detail.get("wine")=="wine-11.16" and detail.get("wow64") is True
                and phase.get("launch_context",{}).get("installed_payload") and len(history)==1
                and history[0].get("reason") in ("webview2_runtime_missing","webview2_runtime_candidate")
                and not detail.get("unavailable_repair")):
            prior_repair={"reason":history[0]["reason"]}
            minimum=history[0].get("installer_log_evidence",{}).get("burn_min_webview2_major")
            if type(minimum) is int and minimum>0:
                prior_repair["installer_log_evidence"]={"burn_min_webview2_major":minimum}
        if (args.reuse_framework and detail.get("wine")=="wine-11.16" and detail.get("wow64") is True
                and len(history) == 1 and not detail.get("unavailable_repair")
                and (phase.get("launch_context", {}).get("installed_payload")
                     or (detail.get("repair_evidence", {}).get("wizard")
                         and can_retry_silent_framework(row, detail, history[0])))):
            prior_repair = observed_framework_repair(history[0])
        targets[row["name"]]=(row,previous,prior_repair)
    with tempfile.TemporaryDirectory(prefix="exeharbor-retest-",dir=CACHE) as scratch, ThreadPoolExecutor(args.jobs) as pool:
        args=pin_stage(args,scratch)
        jobs={pool.submit(measure,args,row,scratch,prior):(row,previous) for row,previous,prior in targets.values()}
        try:
            for future in as_completed(jobs):
                row,previous=jobs[future]
                outcome,stage,reason,detail=future.result()
                record_classification(outcome,stage,reason,detail)
                archived=json.loads(previous[4])
                detail["history"]=archived.pop("history",[])
                detail["history"].append(dict(task_id=previous[0],outcome=previous[1],stage=previous[2],
                                              reason=previous[3],detail=archived,created_at=previous[5]))
                task=uuid.uuid4().hex
                with db:
                    cursor=db.execute("update batch_test_results set task_id=?,outcome=?,stage=?,reason=?,detail_json=?,created_at=? "
                                      "where run_id=? and path=? and task_id=?",
                                      (task,outcome,stage,reason,json.dumps(detail,ensure_ascii=False),time.time(),
                                       args.run,row["name"],previous[0]))
                    if cursor.rowcount!=1:
                        raise RuntimeError("concurrent retest for "+row["name"])
                print(row["name"],task,outcome,stage,reason[:120],flush=True)
        finally:
            for job in jobs:
                job.cancel()


def batch(args):
    rows = json.loads(args.manifest.read_text())
    if len(rows)!=545 or len({r["sha"] for r in rows})!=545 or len({r["name"] for r in rows})!=545:
        raise ValueError("expected exactly 545 distinct packages")
    with contextlib.closing(sqlite3.connect(DATABASE.as_uri()+"?mode=rw", uri=True, timeout=60)) as db:
        db.executescript("""
          CREATE TABLE IF NOT EXISTS batch_test_runs(run_id TEXT PRIMARY KEY, total INTEGER NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0, started_at REAL NOT NULL, ended_at REAL, status TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS batch_test_results(run_id TEXT NOT NULL REFERENCES batch_test_runs(run_id),
            path TEXT NOT NULL, sha256 TEXT NOT NULL, task_id TEXT NOT NULL, outcome TEXT NOT NULL, installer TEXT,
            arch TEXT, framework TEXT, stage TEXT, reason TEXT, detail_json TEXT NOT NULL, created_at REAL NOT NULL,
            PRIMARY KEY(run_id,path));
          CREATE TABLE IF NOT EXISTS batch_run_inputs(run_id TEXT NOT NULL REFERENCES batch_test_runs(run_id),
            sample TEXT NOT NULL, sha256 TEXT NOT NULL, arch TEXT NOT NULL, installer TEXT NOT NULL,
            require_login INTEGER NOT NULL, PRIMARY KEY(run_id,sample),UNIQUE(run_id,sha256));
        """)
        if args.classify_existing:
            refresh_classifications(db,args.run)
            return
        if args.retest:
            retest(db,args,rows)
            return
        with db:
            db.execute("insert or ignore into batch_test_runs values(?,?,0,?,NULL,'running')",
                       (args.run, len(rows), time.time()))
            db.executemany("insert or ignore into batch_run_inputs values(?,?,?,?,?,?)",
                           [(args.run,r["name"],r["sha"],r["arch"],r["installer"],int(r["login"])) for r in rows])
            stored = dict(db.execute("select sample,sha256 from batch_run_inputs where run_id=?", (args.run,)))
            if stored!={r["name"]:r["sha"] for r in rows}:
                raise ValueError("run manifest differs from database inventory")
            db.execute("update batch_test_runs set status='running',ended_at=NULL where run_id=?",(args.run,))
        done = dict(db.execute("select path,sha256 from batch_test_results where run_id=?", (args.run,)))
        if any(done.get(r["name"],r["sha"])!=r["sha"] for r in rows):
            raise ValueError("manifest changed for this run")
        pending = [r for r in rows if r["name"] not in done]
        root = CACHE / args.run
        root.mkdir(mode=0o700, exist_ok=True)
        # The batch lock excludes active workers from this run before cleaning crash leftovers.
        for stale in root.glob("session-*"):
            if stale.is_dir() and not stale.is_symlink():
                shutil.rmtree(stale)
        with tempfile.TemporaryDirectory(prefix="session-",dir=root) as scratch, ThreadPoolExecutor(args.jobs) as pool:
            args=pin_stage(args,scratch)
            jobs = {pool.submit(measure, args, r, scratch): r for r in pending}
            try:
                for future in as_completed(jobs):
                    row = jobs[future]
                    outcome, stage, reason, detail = future.result()
                    record_classification(outcome,stage,reason,detail)
                    task = uuid.uuid5(uuid.NAMESPACE_URL, args.run+"/"+row["sha"]).hex
                    with db:
                        db.execute("insert into batch_test_results(run_id,path,sha256,task_id,outcome,installer,arch,"
                                   "framework,stage,reason,detail_json,created_at) values(?,?,?,?,?,?,?,?,?,?,?,?)",
                                   (args.run,row["name"],row["sha"],task,outcome,row["installer"],row["arch"],"",
                                    stage,reason,json.dumps(detail,ensure_ascii=False),time.time()))
                        db.execute("update batch_test_runs set completed=completed+1 where run_id=?", (args.run,))
                    print(row["name"],task,stage,outcome,reason[:160],flush=True)
            except BaseException:
                for job in jobs:
                    job.cancel()
                with db:
                    db.execute("update batch_test_runs set status='interrupted' where run_id=?", (args.run,))
                raise
        root.rmdir()
        with db:
            db.execute("update batch_test_runs set status='completed', ended_at=? where run_id=?", (time.time(),args.run))


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("manifest","samples","stage","wine"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--jobs", type=int, choices=range(1,5), default=2)
    operation=parser.add_mutually_exclusive_group()
    operation.add_argument("--retest", nargs="+", metavar="SAMPLE_ID")
    operation.add_argument("--classify-existing",action="store_true",help="refresh classifications using stored evidence")
    parser.add_argument("--recheck", action="store_true", help="also reverify explicitly named successful samples")
    parser.add_argument("--reuse-webview",action="store_true",help="replay same-input offline runtime evidence in fresh prefixes")
    parser.add_argument("--reuse-framework",action="store_true",help="replay the same verified installer dialog requirement in a fresh prefix")
    args = parser.parse_args()
    if args.recheck and not args.retest:
        parser.error("--recheck requires explicit sample IDs in --retest")
    if not args.run.startswith("exeharbor-") or Path(args.run).name!=args.run:
        parser.error("invalid batch name")
    if args.classify_existing:
        batch(args)
        raise SystemExit(0)
    with open(args.manifest.parent/("retest.lock" if args.retest else "batch.lock"),"a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if args.retest else fcntl.LOCK_EX|fcntl.LOCK_NB)
        batch(args)
