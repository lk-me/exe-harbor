"""Prepare an evidence-only review of a fixed cohort from the guest's batch_test_results exports."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3


LABELS = {
    "wine_system_com_unavailable": "Wine 缺少已独立复现的系统 COM 类",
    "wine_unimplemented_api": "Wine 未实现接口", "launch_window_timeout": "产品窗口未验证",
    "installer_timeout": "安装进程超时", "no_installed_entry": "未找到可启动的产品入口",
    "installer_failed": "安装器报错", "installer_exit_nonzero": "安装器非零退出",
    "application_error_window": "产品错误窗口", "blank_window": "产品持续白屏",
    "startup_access_violation": "启动访问异常", "needs_diagnosis": "现有日志不足",
    "installer_package_metadata": "原包 MSI 元数据无效", "installer_host_application_required": "缺少宿主应用",
    "native_windows_host_required": "操作需要原生 Windows 宿主",
    "application_windows_version_conflict": "应用级 Windows 版本设置冲突",
    "application_windows_entry_unverified": "已装入口与应用级 Windows 设置不匹配",
    "powershell_engine_unavailable": "缺少可执行的 Windows PowerShell 引擎",
    "network_name_resolution": "安装时域名解析失败", "startup_download_dns_failed": "启动时域名解析失败",
    "container_dependency": "前缀依赖不足", "windows_developer_mode_required": "程序要求开发者模式",
    "login_controls_unverified": "未验证登录控件", "introductory_window_only": "只观察到欢迎、声明或等待页",
    "first_run_vault_creation": "首次运行等待用户创建密码库",
    "product_activation_required": "产品注册或激活页", "manual_input": "向导等待输入",
    "application_license_expired": "许可证过期", "launch_error_log": "产品启动输出报错",
    "application_state_uninitialized": "产品主线程读取了尚未注册的应用状态",
    "first_run_executable_required":"首次配置要求外部可执行文件", "managed_assembly_binding_failed": "CLR 程序集加载失败", "managed_pipe_enumeration_failed": "托管运行库枚举命名管道失败",
    "service_not_running": "已注册服务未运行", "dependency_timeout": "运行库安装超时",
    "installer_payload_unverified": "目标产品载荷未验证", "installer_license_required": "安装器等待许可确认",
    "installer_archive_tool_unavailable": "缺少已审阅安装包的解包工具",
    "installer_prerequisite_unidentified": "安装器等待未识别的前置组件",
}

SCHEMA = """CREATE TABLE IF NOT EXISTS batch_failure_reviews(
 run_id TEXT NOT NULL, sha256 TEXT NOT NULL, sample TEXT NOT NULL,
 baseline_task TEXT NOT NULL, baseline_installed INTEGER NOT NULL, baseline_unknown INTEGER NOT NULL,
 task_id TEXT NOT NULL, outcome TEXT NOT NULL, stage TEXT NOT NULL, owner TEXT NOT NULL,
 finding TEXT NOT NULL, evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
 PRIMARY KEY(run_id,sha256))"""


def identifier(value, limit=160):
    return value if isinstance(value,str) and len(value)<=limit and re.fullmatch(r"[\w. +@{}()#:/\\-]+",value) else ""


def receipts(attempt):
    for item in attempt.get("audit", []):
        data=json.loads(item["detail"])
        yield data.get("startup_evidence") or data


def select(obj, keys):
    return {key: obj[key] for key in keys.split() if obj.get(key) is not None}


def public_detail(detail):
    """Keep acceptance receipts and typed diagnostics. Window text and raw logs stay on the guest."""
    result = select(detail, "wine wow64 required_login classification failure_owner disposition stage_sha256")
    if detail.get("platform_control"):
        result["platform_control"]=select(detail["platform_control"], "kind wine clsid product_hresult class_hresult control_hresult source_revision source_factory_absent audit_id")
    result["attempts"] = {}
    for stage, attempt in detail["attempts"].items():
        phase = select(attempt, "ok installer_license_authorized")
        result["attempts"][stage] = phase
        if attempt.get("ok"):
            receipt = attempt["evidence"]
            fields = ("mode application_windows native_messaging entry entry_sha256 java_jar_sha256 installer installer_exit win_version runtime_verbs reviewed_visual_install declared_entry_scan product_code product_name "
                      "loader_api_version device_enumeration shell_handlers shell_fixture host_profile host_sha256 unpacked_markers baseline_has_markers plugin_loaded package_sha256 activated_handlers lossless_bgr24 decoded_bytes products architecture_exclusions installed_files verified_key_files verified_registry_files verified_payload_files registry_view restart_completed registered_process registration service registrations")
            phase["evidence"] = public = select(receipt, fields)
            if receipt.get("installer_payload"):
                public["installer_payload"]=select(receipt["installer_payload"],"profile sha256 arch cabinet_sha256")
            if receipt.get("selected_startup_data"):
                public["selected_startup_data"]=select(receipt["selected_startup_data"],"filename sha256 entry_sha256")
            if receipt.get("runtime_file_repair"):
                public["runtime_file_repair"]=select(receipt["runtime_file_repair"],"reason file previous_sha256 installed_sha256 product_code")
            if receipt.get("window"):
                public["controls"] = select(receipt["window"], "account password server editable blank compact_render_verified stable_samples stable_ms label_source editor_surface credential_scope")
            if receipt.get("console"):
                public["console"] = select(receipt["console"], "argument evidence exit_code registry_matches_entry")
                bootstrap=receipt["console"].get("offline_bootstrap") or {}
                if (re.fullmatch(r"[a-z0-9.-]{1,100}",bootstrap.get("profile",""))
                        and re.fullmatch(r"[a-f0-9]{128}",bootstrap.get("sha512",""))
                        and bootstrap.get("entry_sha256")==receipt.get("entry_sha256")):
                    public["console"]["offline_bootstrap"]=select(bootstrap,"profile sha512 entry_sha256")
            route=receipt.get("browser_route") or {}
            if (route.get("kind")=="publisher_setup"
                    and re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/",route.get("url",""))):
                public["browser_route"]=select(route,"kind url package_sha256 entry_sha256 service_sha256")
        else:
            context = select(attempt.get("launch_context", {}), "installed_payload entry entry_sha256 fault_module fault_offset fault_symbol")
            if context:
                phase["installation"] = context
            phase["diagnostics"] = []
            for record in receipts(attempt):
                facts = select(record, "reason native_windows_operation required_host_application module_interface plugin_sha256 host_files_present probe_arch exception_code exception_kind network_evidence font_evidence missing_dlls wine_mono_missing assembly assembly_version assembly_public_key_token wine_missing_api window_observations startup_connection_dialog")
                if record.get("selected_startup_data"):
                    facts["selected_startup_data"]=select(record["selected_startup_data"],"filename sha256 entry_sha256")
                state = record.get("state_type", "")
                if (record.get("reason") == "application_state_uninitialized" and isinstance(state, str)
                        and len(state) <= 512 and re.fullmatch(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*){1,12}", state, re.ASCII)):
                    facts["state_type"] = state
                msi = select(record.get("installer_log_evidence") or {}, "msi_failed_action msi_last_action msi_action_result msi_custom_action msi_custom_action_hresult msi_mono_certificate_store_unimplemented msi_failed_service msi_service_result required_host_application installer_host_minimum_version msi_required_framework msi_required_windows framework_version framework_download_dialog framework_extraction_observed framework_unregistered_at_timeout framework_installer_missing installer_prerequisite_dialog installshield_prerequisite_result msi_webview2_bootstrap webview2_bootstrap_dns_failure burn_min_windows burn_apply_hresult burn_failed_package inno_windows_rejected installer_required_windows burn_min_webview2_major inno_framework_wait framework_client_profile inno_prerequisite_abort inno_desktop_payload")
                if msi:
                    facts["installer_log_evidence"] = msi
                if facts and facts not in phase["diagnostics"]:
                    phase["diagnostics"].append(facts)
    history = (detail.get("repair_evidence") or {}).get("repair_history", [])
    if history:
        result["repairs"] = [select(item, "reason missing_dlls wine_mono_missing font_runtime_hints") for item in history]
        for source, repair in zip(history, result["repairs"]):
            evidence = select(source.get("installer_log_evidence") or {}, "msi_webview2_bootstrap msi_failed_action msi_action_result msi_custom_action msi_custom_action_hresult msi_failed_service msi_service_result msi_required_framework msi_required_windows msi_mono_certificate_store_unimplemented burn_min_windows burn_apply_hresult burn_failed_package inno_windows_rejected installer_required_windows burn_min_webview2_major inno_framework_wait framework_client_profile inno_prerequisite_abort framework_version framework_download_dialog framework_extraction_observed framework_unregistered_at_timeout framework_installer_missing installer_prerequisite_dialog installshield_prerequisite_result inno_desktop_payload")
            if evidence:
                repair["installer_log_evidence"] = evidence
    return result


def sync_result(db, row):
    key = row["run_id"], row["path"], row["sha256"]
    previous = db.execute("SELECT task_id,outcome,stage,reason,detail_json,created_at FROM batch_test_results "
                          "WHERE run_id=? AND sample=? AND sha256=?", key).fetchone()
    if not previous:
        raise ValueError("snapshot identity mismatch for "+row["path"])
    if previous[0] == row["task_id"]:
        return
    raw = json.loads(row["detail_json"])
    previous_detail = json.loads(previous[4])
    history = previous_detail.pop("history", [])
    history.append(dict(task_id=previous[0], outcome=previous[1], stage=previous[2],
                        reason=previous[3], detail=previous_detail, created_at=previous[5]))
    chain = raw.get("history", [])
    index = next(i for i, item in enumerate(chain) if item["task_id"] == previous[0])
    for item in chain[index+1:]:
        archive = select(item, "task_id outcome stage created_at")
        archive["detail"] = public_detail(item["detail"])
        history.append(archive)
    detail = public_detail(raw)
    detail["history"] = history
    db.execute("UPDATE batch_test_results SET task_id=?,outcome=?,stage=?,reason=?,detail_json=?,created_at=? "
               "WHERE run_id=? AND sample=? AND sha256=?",
               (row["task_id"],row["outcome"],row["stage"],"" if row["outcome"]=="passed" else raw["classification"],
                json.dumps(detail,ensure_ascii=False,separators=(",",":")),row["created_at"],*key))


def previous_findings(db):
    known = dict(db.execute("SELECT task_id,sha256 FROM batch_test_results"))
    by_hash = {}
    for task, raw in db.execute("SELECT task_id,detail_json FROM batch_findings ORDER BY created_at"):
        item = json.loads(raw)
        sha = item.get("sha256") or known.get(task) or known.get(item.get("previous_task_id"))
        reason = item.get("reason")
        if sha and identifier(reason) and re.fullmatch("[0-9a-f]{32}",task or ""):
            by_hash.setdefault(sha,{})[reason] = task
    return by_hash


def inspect(row, initial, metadata, prior):
    detail=json.loads(row["detail_json"])
    original=json.loads(initial["detail_json"])
    first=original["attempts"][initial["stage"]]
    attempt=detail["attempts"][row["stage"]]
    context=attempt.get("launch_context", {})
    owner=detail.get("failure_owner","undetermined")
    category=detail.get("classification","needs_diagnosis")
    evidence={}
    finding=LABELS.get(category,category)
    if row["outcome"]=="passed":
        phases=detail["attempts"]
        assert phases["trial"]["ok"] and phases["formal"]["ok"]
        t,f=(phases[k]["evidence"] for k in ("trial","formal"))
        assert all(t.get(k)==f.get(k) for k in ("entry_sha256","installer_payload","mode","product_code","installed_files","console","service","browser_route"))
        if f["mode"]=="vulkan_runtime":
            assert f["package_sha256"]==row["sha256"] and f["device_enumeration"]==["x86","x64"]
            assert all(t.get(k)==f.get(k) for k in ("package_sha256","device_enumeration","loader_api_version"))
            assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",f["loader_api_version"])
        elif f["mode"]=="shell_extension":
            assert f["package_sha256"]==row["sha256"] and all(t.get(k)==f.get(k) for k in ("package_sha256","shell_handlers","shell_fixture"))
            assert f["shell_handlers"]["thumbnail"] and f["shell_handlers"]["properties"] and f["shell_fixture"]["sha256"]
            assert [entry["arch"] for entry in f["installed_files"]]==["x86","x64"]
        elif f["mode"]=="winmerge_plugin":
            assert all(t.get(k)==f.get(k) for k in ("package_sha256","host_profile","host_sha256","unpacked_markers","baseline_has_markers","plugin_loaded"))
            assert f["package_sha256"]==row["sha256"] and f["plugin_loaded"] and f["baseline_has_markers"] is False and f["unpacked_markers"]
        elif f["mode"]=="vfw_codec":
            assert all(t.get(k)==f.get(k) for k in ("package_sha256","activated_handlers","lossless_bgr24","decoded_bytes"))
            assert f["package_sha256"]==row["sha256"] and f["lossless_bgr24"] in f["activated_handlers"]
            assert f["decoded_bytes"]==1536 and [i["arch"] for i in f["installed_files"]]==["x86","x64"]
        elif f["mode"]=="component_registry":
            assert f["product_code"] and f["installed_files"]
        else:
            assert re.fullmatch(r"[a-f0-9]{64}",f["entry_sha256"])
        evidence.update(mode=f["mode"],entry=f.get("entry",f.get("product_name","")),verified_both=True)
        finding="双阶段已验收"
        owner="verified"
    else:
        if context.get("installed_payload"):
            evidence.update(entry=context.get("entry",""),entry_sha256=context.get("entry_sha256",""))
        windows=context.get("windows",[])
        webview=any('("msedgewebview2.exe"' in w.lower() for w in windows)
        debugger=any('"program error": ("winedbg.exe"' in w.lower() for w in windows)
        log=attempt.get("logs",{})
        launch=log.get("launch.log","")
        setup=log.get("container.log","")
        if module:=identifier(context.get("fault_module")):
            evidence["fault_module"]=module
            if symbol:=identifier(context.get("fault_symbol")):
                evidence["fault_symbol"]=symbol
            if re.fullmatch(r"0x[0-9a-f]{1,12}",context.get("fault_offset","")):
                evidence["fault_offset"]=context["fault_offset"]
        if webview: evidence["webview_process_observed"]=True
        if debugger: evidence["wine_debugger_error_window"]=True
        if category in ("startup_access_violation","blank_window") and webview:
            finding="WebView2 进程出现后"+("访问异常" if category=="startup_access_violation" else "持续白屏")
        elif category=="launch_window_timeout" and debugger:
            finding="等待窗口时 Wine 调试器已报告程序错误"
        for record in receipts(attempt):
            facts=record.get("installer_log_evidence") or {}
            for key in ("msi_failed_action","msi_last_action","msi_last_action_completed","msi_action_result",
                        "msi_failed_service","msi_service_result","msi_custom_action","msi_custom_action_hresult",
                        "required_host_application","framework_version","msi_required_framework",
                        "msi_platform","msi_minimum_installer","msi_required_windows"):
                if facts.get(key) is not None: evidence.setdefault(key,facts[key])
            for key in ("assembly","assembly_version","assembly_public_key_token","required_executable","native_windows_operation","wine_missing_api","input_type","missing_dlls","wine_mono_missing"):
                if record.get(key): evidence.setdefault(key,record[key])
            if record.get("module_interface")=="obs_module":
                evidence.update(select(record,"required_host_application module_interface host_files_present probe_arch plugin_sha256"))
            if record.get("reason")=="wine_unimplemented_api" and record.get("wine_missing_api"):
                owner="wine";finding=LABELS["wine_unimplemented_api"]
        native=re.findall(r"(?m)^exeharbor (?:msiexec|installer) exit=(\d+)\s*$",log.get("container.log",""))
        if native:evidence["native_exit"]=int(native[-1])
        imports=re.findall(r"(?im):err:module:import_dll Library ([\w.+-]+\.dll) [^\n]{0,300}not found",log.get("container.log",""))
        if imports:
            evidence["installer_missing_dlls"]=sorted(set(v.lower() for v in imports))
        stub=re.search(r"(?i)unimplemented function ([\w.@]+)(?:, aborting| called at address)",log.get("container.log",""))
        if stub:evidence["installer_aborted_api"]=stub.group(1)
        managed=re.search(r"(?mi)^\s*(System\.[\w.]+Exception):",log.get("launch.log",""))
        if managed:evidence["exception_type"]=managed.group(1)
        if category in ("installer_failed","installer_exit_nonzero") and evidence.get("msi_failed_action"):
            finding="MSI 自定义操作失败" if evidence.get("msi_custom_action") else "MSI 操作失败"
        if category=="no_installed_entry" and metadata:
            evidence["declared_exes"]=metadata["exe"][:6]
            if metadata["service"]: evidence["declared_services"]=metadata["service"]
            if not metadata["exe"]:
                extensions=dict(metadata["extensions"])
                if ".bat" in extensions or ".cmd" in extensions:
                    finding="MSI 声明脚本入口，未验证启动"
                else:
                    finding="MSI 文件表无 EXE，组件或宿主验收不足"
        if category=="installer_failed" and evidence.get("msi_failed_action")=="LaunchConditions":
            if any("IISW3SVCINSTALLED" in c for c in metadata.get("conditions",[])):
                evidence["declared_host"]="IIS W3SVC"
            if metadata.get("conditions"):
                evidence["conditions"]=metadata["conditions"]
        if "Failed to read native message size!" in launch and "ConnectorInformation" in launch:
            finding="浏览器原生消息连接器启动后等待宿主输入"
            owner="acceptance"
        elif "Cannot create WebViewEnvironment: File not found." in launch or ("CreateWebview(WebView2Error(" in launch and "0x80070002" in launch):
            finding="产品创建 WebView2 环境失败，报告找不到文件"
        elif "is not supported on this Windows version" in setup:
            finding="安装器明确拒绝当前 Windows 版本"
            owner="container_configuration"
        elif "failed to bind" in launch and "os error 10047" in launch:
            finding="产品绑定本地通信端点失败，套接字错误 10047"
        elif "Bad device type" in launch and ("NamedPipes" in launch or "FileSystemEnumerator" in launch):
            finding="托管程序枚举命名管道时报 Bad device type"
        elif "failed to evaluate constant expression" in launch.lower():
            finding="启动时着色器编译失败"
        elif "The following options were not specified and are required:" in setup and "--install_for" in setup:
            finding="无人值守安装须指定安装范围"
            owner="installer_input"
        elif "Expected option but got" in setup and "leading \"--\" prefix" in setup:
            finding="安装器拒绝计划中的静默参数"
            owner="installer_policy"
        elif evidence.get("installer_missing_dlls") and "__wine_msi_call_dll_function failed to load dll" in setup:
            finding="MSI 自定义操作缺少导入的 DLL"
            owner="dependency"
        elif category=="no_installed_entry" and metadata and not metadata["exe"]:
            ext=dict(metadata["extensions"])
            if ".addin" in ext or "host_component" in prior:
                finding="宿主扩展，无独立 EXE；需验证宿主加载"
                owner="acceptance"
            elif ".bat" in ext or ".cmd" in ext:
                owner="acceptance"
        if owner=="undetermined" and prior:
            evidence["historical_findings"]=prior
        if detail.get("disposition"):evidence["disposition"]=detail["disposition"]
    if category=="wine_system_com_unavailable" and detail.get("platform_control"):
        evidence["platform_control"]=public_detail(detail)["platform_control"]
    repairs=(detail.get("repair_evidence") or {}).get("repair_history",[])
    if repairs:evidence["attempted_repairs"]=[r["reason"] for r in repairs]
    return (row["run_id"],row["sha256"],row["path"],initial["task_id"],int(bool(first.get("launch_context",{}).get("installed_payload"))),
            int(original.get("failure_owner")=="undetermined"),row["task_id"],row["outcome"],row["stage"],owner,
            finding,json.dumps(evidence,ensure_ascii=False,separators=(",",":")))


def describe(e):
    parts=[str(e[k]) for k in ("entry","mode","wine_missing_api","required_executable","assembly","exception_type","msi_failed_action","msi_failed_service","msi_custom_action","msi_custom_action_hresult","msi_last_action","required_host_application","declared_host") if e.get(k)]
    for key,label in (("native_exit","Windows 退出码"),("msi_service_result","服务错误"),("msi_required_framework","要求 .NET"),("fault_module","故障记录模块"),("fault_offset","模块偏移"),("fault_symbol","现场函数"),("installer_aborted_api","安装时调用未实现接口")):
        if key in e:parts.append(f"{label} {e[key]}")
    for k in ("missing_dlls","installer_missing_dlls"):
        parts.extend(e.get(k,[]))
    if e.get("attempted_repairs"):parts.append("修复尝试 "+" → ".join(e["attempted_repairs"]))
    if e.get("historical_findings"):parts.append("同 SHA 历史线索 "+"、".join(e["historical_findings"]))
    return "，".join(dict.fromkeys(parts)).replace("|","｜").replace("\n"," ")


def save_trial_baseline(db, baseline, latest, metadata, prior):
    """Record each initially failed trial once. Join the latest receipt by run and digest."""
    db.execute("""CREATE TABLE IF NOT EXISTS batch_trial_baselines(
        run_id TEXT NOT NULL, sha256 TEXT NOT NULL, baseline_task TEXT NOT NULL,
        reason_code TEXT NOT NULL, finding TEXT NOT NULL, owner TEXT NOT NULL, evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
        PRIMARY KEY(run_id,sha256,baseline_task))""")
    assessments = {}
    for task, raw in db.execute("SELECT task_id,detail_json FROM batch_findings WHERE json_type(detail_json,'$.category')='text' ORDER BY task_id"):
        item = json.loads(raw)
        environment = item.get("test_environment") or {}
        if environment.get("wine") == "11.16 WoW64" and re.fullmatch("[0-9a-f]{32}", task):
            assessments.setdefault(item.get("sha256"), []).append(dict(task_id=task, category=item["category"],
                windows_target=environment.get("windows_target")))
    seen = set()
    for row in baseline:
        if (row["outcome"], row["stage"]) != ("failed", "trial"):
            continue
        sha = row["sha256"]
        if sha in seen or latest[sha]["run_id"] != row["run_id"] or latest[sha]["path"] != row["path"]:
            raise ValueError("trial baseline identity mismatch")
        seen.add(sha)
        review = inspect(row, row, metadata.get(sha, {}), prior.get(sha, {}))
        evidence = json.loads(review[11])
        detail = json.loads(row["detail_json"])
        first = detail.get("before_wizard", {})
        if first.get("reason") == "installer_payload_unverified":
            evidence["before_wizard"] = "installer_payload_unverified"
        elif first.get("reason") == "安装程序执行超时。":
            evidence["before_wizard"] = "installer_timeout"
        if assessments.get(sha):
            evidence["prior_wine_1116_assessments"] = assessments[sha]
        phase = detail["attempts"]["trial"]
        if phase.get("launch_context", {}).get("entry_sha256") == sha:
            evidence["observed_entry_equals_installer"] = True
        db.execute("INSERT OR IGNORE INTO batch_trial_baselines VALUES(?,?,?,?,?,?,?)",
                   (row["run_id"], sha, row["task_id"], detail["classification"], review[10], review[9],
                    json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))))
    if not seen:
        raise ValueError("trial baseline contained no failed trials")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("baseline","current","inventory","database"):
        parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--trial-baseline",type=Path,help="also retain the baseline receipts for a trial-only cohort")
    parser.add_argument("--markdown",type=Path)
    parser.add_argument("--sync-results",action="store_true",help="also publish sanitized receipts into the repository snapshot")
    parser.add_argument("--historical-database",type=Path,help="read previous findings tied to the same SHA-256")
    args=parser.parse_args()
    before=[r for r in json.loads(args.baseline.read_text()) if r["outcome"]=="failed"]
    current = json.loads(args.current.read_text())
    after = {row["sha256"]: row for row in current}
    if len(after) != len(current):
        raise ValueError("duplicate SHA-256 in current batch")
    metadata=json.loads(args.inventory.read_text())
    prior={}
    if args.historical_database:
        with sqlite3.connect(args.historical_database.resolve().as_uri()+"?mode=ro",uri=True) as source:
            prior=previous_findings(source)
    rows=[inspect(after[b["sha256"]],b,metadata.get(b["sha256"],{}),prior.get(b["sha256"],{})) for b in before]
    if not rows or len({r[0] for r in rows})!=1 or len({r[1] for r in rows})!=len(rows):
        raise ValueError("baseline must identify one batch of distinct failed inputs")
    with sqlite3.connect(args.database) as db:
        db.execute(SCHEMA)
        db.executemany("insert or replace into batch_failure_reviews values(?,?,?,?,?,?,?,?,?,?,?,?)",rows)
        if args.trial_baseline:
            save_trial_baseline(db, json.loads(args.trial_baseline.read_text()), after, metadata, prior)
        if args.sync_results:
            for item in after.values():
                if item["run_id"] != rows[0][0]:
                    raise ValueError("expected one current batch")
                sync_result(db, item)
            stamp=datetime.fromtimestamp(max(item["created_at"] for item in after.values()), timezone.utc)
            db.executemany("INSERT OR REPLACE INTO snapshot_metadata(key,value) VALUES(?,?)",
                           [("failure_review_run",rows[0][0]),("failure_review_as_of_utc",stamp.isoformat())])
    if args.markdown:
        rows.sort(key=lambda r:(-r[4],r[2]))
        counts=Counter(r[7] for r in rows)
        body=["### 9.18 未通过样本逐项复核","",
              f"起点为 §9.17 的 {len(rows)} 个未通过样本。优先核对已记录安装入口的 {sum(r[4] for r in rows)} 个。原先根因未定的 {sum(r[5] for r in rows)} 个中，{sum(r[4]*r[5] for r in rows)} 个也在优先组。两组按 SHA-256 去重。","",
              f"本次复核后，原失败组中 {counts['passed']} 个双阶段通过，{counts['failed']} 个未通过。{sum(r[3]!=r[6] for r in rows)} 个已有新任务实测，其余沿用来宾已有任务的证据。表中“待定”指责任归属仍待验证；窗口超时、出现 WebView2 进程、某个 MSI 操作失败均可定位阶段，单独一项不足以判为 Wine 缺陷。","",
              "| 样本 | 启动优先组 | 结果或失败阶段 | 现象与证据 | 归属 | 最新任务编号 |","|---|---|---|---|---|---|"]
        owners={"undetermined":"待定","wine":"Wine 接口","verified":"已通过","dependency":"依赖","network":"网络","container_configuration":"容器配置","vendor_package":"原包","licensing":"许可","installer_input":"向导输入","acceptance":"产品类型与验收","installer_policy":"安装策略"}
        for r in rows:
            evidence=describe(json.loads(r[11]))
            body.append(f"| {r[2].replace('|','｜')} | {'是' if r[4] else '否'} | {('通过' if r[7]=='passed' else '试装失败' if r[8]=='trial' else '正式失败')} | {r[10]}{(' · '+evidence) if evidence else ''} | {owners.get(r[9],r[9])} | `{r[6]}` |")
        p=args.markdown;start="<!-- BEGIN CORPUS FAILURE REVIEW -->";end="<!-- END CORPUS FAILURE REVIEW -->";section=start+"\n"+"\n".join(body)+"\n"+end
        old=p.read_text()
        if start in old:
            left,tail=old.split(start,1);_,right=tail.split(end,1);new=left+section+right
        else:new=old.rstrip()+"\n\n"+section+"\n"
        p.write_text(new)
    print("reviews",len(rows),"installed",sum(r[4] for r in rows),"initially unknown",sum(r[5] for r in rows),"current",dict(Counter(r[7] for r in rows)))


if __name__=="__main__":
    main()
