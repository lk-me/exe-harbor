#!/usr/bin/env python3
"""ExeHarbor Phase 2 Safety Net:
  - build-corpus : Assemble the 545-sample schema-v1 offline evidence archive from
                   tests/data/regression.sqlite3 (+ optional knowledge DB metadata),
                   honestly marking raw untouched vs synthesized summaries (zero silent padding).
  - replay       : Run pure C++ offline replay via `exe-manager --json replay` (zero Wine).
  - gate         : Compare a candidate replay against a locked baseline replay (archive SHA-256
                   bound, authentic pass regression guard, action/recipe parity & fail->pass ratchet).
  - rebaseline   : Diff current replay against existing baseline and atomically update baseline
                   (requires --accept-regressions / --allow-action-changes on regressions/drift).
  - report       : Query `attempts` table via `exe-manager report-attempts` (Markdown / JSON).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGRESSION_DB = ROOT / "tests" / "data" / "regression.sqlite3"
DEFAULT_KNOWLEDGE_DB = ROOT / "tests" / "data" / "knowledge-manager.sqlite3"
DEFAULT_ARCHIVE = ROOT / "tests" / "data" / "corpus-evidence-v1.json"
DEFAULT_BASELINE = ROOT / "tests" / "data" / "corpus-replay-baseline.json"

PASS_OUTCOMES = {
    "passed", "reused", "passed_formal", "passed_runtime_host",
    "passed_offline_sandbox", "passed_functional", "passed_shell_launch",
    "passed_interactive_sandbox",
}

LEGACY_OWNER_MAP = {
    "wine": "wine_code",
    "wine_code": "wine_code",
    "exeharbor": "exeharbor",
    "dependency": "exeharbor",
    "network": "external_artifact",
    "external_artifact": "external_artifact",
    "external_host": "external_host",
    "host": "external_host",
    "driver": "external_host",
    "package": "package",
    "vendor_package": "package",
    "application": "application",
    "user": "user_configuration",
    "user_configuration": "user_configuration",
    "undetermined": "unresolved",
    "unresolved": "unresolved",
}

SENSITIVE_PATH_RE = re.compile(r"/(?:home|Users)/[^/\s\"']+")
WIN_USER_BACK_RE = re.compile(r"([A-Za-z]:\\+users\\+)([^\\\s\"']+)", re.IGNORECASE)
WIN_USER_FWD_RE = re.compile(r"([A-Za-z]:/+users/+)([^/\s\"']+)", re.IGNORECASE)


def sanitize_value(obj):
    if isinstance(obj, str):
        s = SENSITIVE_PATH_RE.sub("/home/user", obj)
        s = WIN_USER_BACK_RE.sub(r"\1user", s)
        s = WIN_USER_FWD_RE.sub(r"\1user", s)
        return s
    if isinstance(obj, list):
        return [sanitize_value(v) for v in obj]
    if isinstance(obj, dict):
        return {k: sanitize_value(v) for k, v in obj.items() if k.lower() != "wine_runtime"}
    return obj


def atomic_write_text(path: Path, content: str) -> None:
    """G9: Atomically write files via same-directory temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def find_exe_manager(explicit: str | None) -> str:
    """G9: Never look up executables under world-writable /tmp."""
    if explicit:
        return explicit
    env = os.environ.get("EXEHARBOR_BACKEND")
    if env and os.access(env, os.X_OK):
        return env
    for cand in [
        str(ROOT / "build" / "exe-manager"),
        "/usr/bin/exe-manager",
    ]:
        if os.access(cand, os.X_OK):
            return cand
    raise SystemExit("找不到可执行文件 exe-manager，请使用 --exe-manager 指定路径。")


def load_json_safe(raw):
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except Exception:
            return {}
    return {}


def normalize_legacy_trial_report(result_row: dict, detail: dict, baseline: dict | None,
                                  expected_outcome: str, expected_code: str) -> tuple[dict, list[str]]:
    """Build a clearly tagged synthesized summary report ONLY when no untouched raw trial
    evidence exists in task_diagnostics/trial_evidence, recording every synthesized field."""
    attempts = detail.get("attempts") if isinstance(detail.get("attempts"), dict) else {}
    trial = attempts.get("trial") if isinstance(attempts.get("trial"), dict) else {}
    ev = trial.get("evidence") if isinstance(trial.get("evidence"), dict) else {}
    inst = trial.get("installation") if isinstance(trial.get("installation"), dict) else {}
    diags = trial.get("diagnostics") if isinstance(trial.get("diagnostics"), list) else []
    btb_ev = load_json_safe(baseline.get("evidence_json")) if baseline else {}
    padded: list[str] = ["synthesized_from_batch_summary"]

    if expected_outcome == "passed":
        mode = ev.get("mode") or "main"
        entry = ev.get("entry") or inst.get("entry") or ""
        entry_sha = ev.get("entry_sha256") or inst.get("entry_sha256") or ""
        controls = ev.get("controls") if isinstance(ev.get("controls"), dict) else {}
        report = {
            "status": "ok",
            "mode": mode,
            "verified_entry": entry,
            "entry_sha256": entry_sha,
            "exit_code": ev.get("installer_exit", 0),
            "installer_error_log": False,
            "risk_flags": [],
        }
        if mode in ("main", "login"):
            report["window_observed"] = True
            report["window"] = {
                "title": ev.get("title") or "",
                "blank": bool(controls.get("blank", False)),
                "editable": int(controls.get("editable", 0)),
                "account": bool(controls.get("account", False)),
                "password": bool(controls.get("password", False)),
                "server": bool(controls.get("server", False)),
                "accessible": True,
            }
            padded.append("window_summary_without_raw_probe")
        elif mode == "console":
            report["console_probe"] = {"evidence": ev.get("evidence") or "summary", "exit_code": 0}
            padded.append("console_summary_without_raw_probe")
        elif mode == "service":
            report["registration"] = "service"
            report["service"] = entry
            padded.append("service_summary_without_raw_probe")
        elif mode == "component":
            report["installed_files"] = [entry] if entry else []
            padded.append("component_summary_without_raw_probe")
        return report, padded

    # Failing summary sample: preserve only fields actually recorded (no heuristic webview2 injection).
    reason = expected_code
    if not reason and diags and isinstance(diags[0], dict):
        reason = str(diags[0].get("reason") or "")
    if not reason and baseline:
        reason = str(baseline.get("reason_code") or "")
    if not reason:
        reason = str(detail.get("classification") or result_row.get("reason") or "unverified")

    report = {
        "status": "failed",
        "reason": reason,
        "risk_flags": [],
        "installer_error_log": False,
    }
    if isinstance(btb_ev, dict):
        for k, v in btb_ev.items():
            if k not in report:
                report[k] = v
    if isinstance(ev, dict):
        for k, v in ev.items():
            if k not in report and k != "status":
                report[k] = v
    if inst.get("entry") and "verified_entry" not in report:
        report["attempted_entry"] = inst["entry"]
    if diags and isinstance(diags[0], dict):
        for k, v in diags[0].items():
            if k not in report and k != "status":
                report[k] = v
    raw_owner = str((baseline or {}).get("owner") or detail.get("failure_owner") or "")
    mapped_owner = LEGACY_OWNER_MAP.get(raw_owner, "")
    if mapped_owner == "wine_code":
        report["failure_owner"] = "wine_code"
    return report, padded


def cmd_build_corpus(args):
    out_path = Path(args.output)
    if out_path.resolve() == DEFAULT_ARCHIVE.resolve() and not args.in_place:
        raise SystemExit(
            f"为防止误覆盖仓库中已提交的归档，请显式指定 --output <其他路径> 或加 --in-place 覆盖 {DEFAULT_ARCHIVE}。"
        )

    reg = sqlite3.connect(str(args.regression_db))
    reg.row_factory = sqlite3.Row
    know = None
    if args.knowledge_db and Path(args.knowledge_db).is_file():
        know = sqlite3.connect(str(args.knowledge_db))
        know.row_factory = sqlite3.Row

    inputs = [dict(r) for r in reg.execute("SELECT * FROM batch_run_inputs ORDER BY sample ASC")]

    plans_by_sha = {}
    for r in reg.execute("SELECT sha256, win_version, arch, plan_json FROM installation_plans ORDER BY created_at ASC"):
        p = load_json_safe(r["plan_json"])
        if isinstance(p, dict):
            plans_by_sha[r["sha256"]] = p

    know_by_sha = {}
    if know:
        for r in know.execute(
            "SELECT sha256, arch, framework, installer, win_version, app_type, recipe_json FROM verified_installations"
        ):
            know_by_sha[r["sha256"]] = dict(r)
        for r in know.execute(
            "SELECT b.sha256, p.plan_json FROM plans p JOIN binaries b ON b.id=p.binary_id ORDER BY p.id ASC"
        ):
            if r["sha256"] not in plans_by_sha:
                p = load_json_safe(r["plan_json"])
                if isinstance(p, dict):
                    plans_by_sha[r["sha256"]] = p

    # G1: Keep untouched raw trial reports strictly verbatim — ZERO silent schema padding!
    def is_raw_passing_report(rep: dict) -> bool:
        if rep.get("status") != "ok" or rep.get("reason") or rep.get("risk_flags") or rep.get("installer_error_log"):
            return False
        return bool(
            rep.get("window_observed")
            or rep.get("console_probe")
            or rep.get("registration")
            or rep.get("installed_files")
        )

    raw_td_by_sha = {}
    raw_td_pass_by_sha = {}
    for r in reg.execute("""
        SELECT r.sha256, r.task_id, r.outcome, d.detail_json
        FROM task_diagnostics d
        JOIN batch_test_results r ON r.task_id = d.task_id
        WHERE d.action='ai.task.evidence' AND d.stage='trial'
        ORDER BY d.audit_id ASC
    """):
        rep = load_json_safe(r["detail_json"])
        if isinstance(rep, dict) and rep:
            raw_td_by_sha[r["sha256"]] = (r["task_id"], rep)
            if is_raw_passing_report(rep):
                raw_td_pass_by_sha[r["sha256"]] = (r["task_id"], rep)

    raw_te_by_sha = {}
    for r in reg.execute("SELECT sha256, result_json FROM trial_evidence ORDER BY created_at ASC"):
        rep = load_json_safe(r["result_json"])
        if isinstance(rep, dict) and rep:
            raw_te_by_sha[r["sha256"]] = rep

    btb_by_sha = {r["sha256"]: dict(r) for r in reg.execute("SELECT * FROM batch_trial_baselines")}
    latest_res_by_sha = {}
    best_pass_res_by_sha = {}
    for r in reg.execute("SELECT * FROM batch_test_results ORDER BY created_at ASC"):
        d = dict(r)
        latest_res_by_sha[d["sha256"]] = d
        if d["outcome"] in PASS_OUTCOMES:
            best_pass_res_by_sha[d["sha256"]] = d

    bundles = []
    source_counts = {"raw_task_diagnostics": 0, "raw_trial_evidence": 0, "normalized_batch_result": 0}
    authentic_count = 0
    synthesized_count = 0
    wine1123_verified_mismatch = 0

    for inp in inputs:
        sha = inp["sha256"]
        sample = inp["sample"]
        plan = plans_by_sha.get(sha, {})
        kmeta = know_by_sha.get(sha, {})
        btb = btb_by_sha.get(sha)
        res = best_pass_res_by_sha.get(sha) or latest_res_by_sha.get(sha) or {
            "sha256": sha, "sample": sample, "task_id": "", "outcome": "failed",
            "installer": inp["installer"], "arch": inp["arch"], "framework": "unknown",
            "reason": "", "detail_json": "{}",
        }
        detail = load_json_safe(res.get("detail_json"))
        is_pass = res["outcome"] in PASS_OUTCOMES
        expected_outcome = "passed" if is_pass else "failed"
        wine1123_verified = sha in know_by_sha
        if wine1123_verified and not is_pass:
            wine1123_verified_mismatch += 1

        expected_code = ""
        if not is_pass:
            expected_code = str(
                (btb or {}).get("reason_code")
                or detail.get("classification")
                or res.get("reason")
                or ""
            ).strip()
            if not re.fullmatch(r"[a-z0-9_]+", expected_code):
                expected_code = ""

        task_id = res.get("task_id") or ""
        trial_report = None
        evidence_source = ""
        synthesized = False
        padded_fields: list[str] = []

        if is_pass:
            if sha in raw_te_by_sha and is_raw_passing_report(raw_te_by_sha[sha]):
                trial_report = raw_te_by_sha[sha]
                evidence_source = "raw_trial_evidence"
            elif sha in raw_td_pass_by_sha:
                task_id, trial_report = raw_td_pass_by_sha[sha]
                evidence_source = "raw_task_diagnostics"
            else:
                trial_report, padded_fields = normalize_legacy_trial_report(res, detail, btb, "passed", "")
                evidence_source = "normalized_batch_result"
                synthesized = True
        else:
            if sha in raw_td_by_sha and not is_raw_passing_report(raw_td_by_sha[sha][1]):
                task_id, trial_report = raw_td_by_sha[sha]
                evidence_source = "raw_task_diagnostics"
            else:
                trial_report, padded_fields = normalize_legacy_trial_report(res, detail, btb, "failed", expected_code)
                evidence_source = "normalized_batch_result"
                synthesized = True

        source_counts[evidence_source] += 1
        if not synthesized and not padded_fields:
            authentic_count += 1
        else:
            synthesized_count += 1

        arch = kmeta.get("arch") or plan.get("arch") or res.get("arch") or inp.get("arch") or "unknown"
        installer = kmeta.get("installer") or plan.get("installer") or res.get("installer") or inp.get("installer") or "unknown"
        framework = kmeta.get("framework") or plan.get("framework") or res.get("framework") or "unknown"
        win_version = kmeta.get("win_version") or plan.get("win_version") or "win7"
        wine_ver = str(detail.get("wine") or "unknown")
        product_name = plan.get("name") or Path(sample).stem
        expected_window = "login" if inp.get("require_login") else ""

        raw_owner = str((btb or {}).get("owner") or detail.get("failure_owner") or "")
        expected_owner = "" if is_pass else LEGACY_OWNER_MAP.get(raw_owner, "")

        bundle = {
            "schema_version": 1,
            "format": "exeharbor.evidence_bundle.v1",
            "bundle_id": f"corpus-{sha[:16]}",
            "source": evidence_source,
            "stage": "trial",
            "synthesized": synthesized,
            "padded_fields": padded_fields,
            "wine1123_verified": wine1123_verified,
            "sample": sample,
            "sha256": sha,
            "task_id": task_id,
            "plan": {
                "name": product_name,
                "arch": arch,
                "win_version": win_version,
                "installer": installer,
                "framework": framework,
                "kind": plan.get("kind") or "installer",
                "runtime_verbs": [],
                "recipe": load_json_safe(kmeta.get("recipe_json")) if kmeta.get("recipe_json") else {},
            },
            "environment": {
                "wine_version": wine_ver,
                "rules_version": 100,
                "expected_window": expected_window,
            },
            "trial_report": sanitize_value(trial_report),
            "expected": {
                "outcome": expected_outcome,
                "failure_code": expected_code,
                "failure_owner": expected_owner,
            },
            "tried_recipes": [],
        }
        bundles.append(bundle)

    archive = {
        "schema_version": 1,
        "format": "exeharbor.evidence_bundle.v1",
        "corpus": "545-historical-regression",
        "generated_at": int(time.time()),
        "count": len(bundles),
        "authentic_count": authentic_count,
        "synthesized_count": synthesized_count,
        "wine1123_verified_mismatch": wine1123_verified_mismatch,
        "evidence_sources": source_counts,
        "bundles": bundles,
    }
    atomic_write_text(out_path, json.dumps(archive, ensure_ascii=False, separators=(",", ":")))
    print(f"已生成 {len(bundles)} 份离线证据包 -> {out_path} ({out_path.stat().st_size / 1024:.1f} KiB)")
    print(f"原始未修补证据: {authentic_count} | 合成摘要证据: {synthesized_count} | Wine 11.23 已通过但旧证据仍为失败: {wine1123_verified_mismatch}")
    print(f"证据来源分布: {json.dumps(source_counts, ensure_ascii=False)}")


def run_replay(exe_manager: str, archive_path: Path, cache: str | None = None) -> dict:
    cmd = [exe_manager, "--json", "replay", str(archive_path)]
    if cache is not None:
        cmd += ["--cache", cache]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode)
    return json.loads(proc.stdout)


def run_gate_compare(exe_manager: str, baseline_path: Path, candidate_report: dict,
                     no_ratchet: bool = False, allow_action_changes: bool = False,
                     include_synthesized: bool = False, as_json: bool = False) -> tuple[int, str]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(candidate_report, tf, ensure_ascii=False)
        cand_path = tf.name
    try:
        cmd = [exe_manager, "replay-gate", str(baseline_path), cand_path]
        if as_json:
            cmd.insert(1, "--json")
        if no_ratchet:
            cmd.append("--no-ratchet")
        if allow_action_changes:
            cmd.append("--allow-action-changes")
        if include_synthesized:
            cmd.append("--include-synthesized")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return proc.returncode, (proc.stdout + proc.stderr)
    finally:
        try:
            os.unlink(cand_path)
        except OSError:
            pass


def print_replay_markdown(rep: dict):
    total = rep["total"]
    passed = rep["passed"]
    failed = rep["failed"]
    auth_tot = rep.get("authentic_total", 0)
    auth_pass = rep.get("authentic_passed", 0)
    synth_tot = rep.get("synthesized_total", 0)
    recls = rep.get("reclassified_failures", 0)
    passthr = rep.get("passthrough_failures", 0)
    print(f"### 离线回放结果（rules v{rep['rules_version']} · taxonomy r{rep['taxonomy_revision']} · {rep['duration_ms']:.0f} ms）")
    print(f"- 总计：`{total}` 样本（跳过 `{rep.get('skipped', 0)}`）| 原始未修补：`{auth_tot}`（通过 `{auth_pass}`）| 合成摘要：`{synth_tot}`")
    print(f"- 失败拆解：重算判定 `{recls}` | 原样透传旧 reason `{passthr}`")
    print(f"- 总通过：`{passed}/{total}`（**{rep['overall_pass_rate']*100:.1f}%**）| 外部阻塞 `{rep['external_blocked']}`")
    print("\n#### 按归属 (`replayed_owner`)")
    for item in rep.get("by_owner", []):
        print(f"- `{item['owner']}`: {item['count']}")
    print("\n#### 高频故障码 Top 10")
    for item in rep.get("by_failure_code", [])[:10]:
        print(f"- `{item['code']}`: {item['count']}")


def cmd_replay(args):
    exe_manager = find_exe_manager(args.exe_manager)
    rep = run_replay(exe_manager, Path(args.archive), args.cache)
    if args.save:
        out = Path(args.save)
        if out.exists() and not args.overwrite:
            raise SystemExit(f"目标文件已存在：{out}（若要更新门禁基线，请使用 rebaseline 子命令，或显式加 --overwrite）。")
        atomic_write_text(out, json.dumps(rep, ensure_ascii=False, indent=2))
        print(f"回放报告已写入 -> {out}")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print_replay_markdown(rep)


def cmd_gate(args):
    exe_manager = find_exe_manager(args.exe_manager)
    baseline = Path(args.baseline)
    if not baseline.is_file():
        raise SystemExit(f"找不到基线回放文件：{baseline}（可先运行 rebaseline 生成）。")
    rep = run_replay(exe_manager, Path(args.archive), args.cache)
    rc, output = run_gate_compare(
        exe_manager, baseline, rep,
        no_ratchet=args.no_ratchet,
        allow_action_changes=args.allow_action_changes,
        include_synthesized=args.include_synthesized,
        as_json=args.json,
    )
    sys.stdout.write(output)
    sys.exit(rc)


def cmd_rebaseline(args):
    """G5: Explicit, diff-audited baseline update with regression protection & atomic write."""
    exe_manager = find_exe_manager(args.exe_manager)
    archive = Path(args.archive)
    baseline = Path(args.baseline)
    rep = run_replay(exe_manager, archive, args.cache)

    if baseline.is_file():
        _, diff_json = run_gate_compare(
            exe_manager, baseline, rep,
            no_ratchet=True, allow_action_changes=False, include_synthesized=False, as_json=True
        )
        gate = json.loads(diff_json)
        print(f"=== 基线差异预览（{baseline}） ===")
        print(f"archive_sha256: {gate.get('baseline_archive_sha256', '')[:16]} -> {gate.get('candidate_archive_sha256', '')[:16]}")
        print(f"原始未修补通过: {gate.get('baseline_authentic_passed', 0)} -> {gate.get('candidate_authentic_passed', 0)}")
        print(f"总通过: {gate.get('baseline_passed', 0)} -> {gate.get('candidate_passed', 0)}")
        print(f"pass->fail(原始/总): {gate.get('authentic_pass_to_fail_count', 0)}/{gate.get('pass_to_fail_count', 0)} | fail->pass: {gate.get('fail_to_pass_count', 0)}")
        print(f"动作变化: {gate.get('action_changed_count', 0)} | 回退动作变化: {gate.get('fallback_action_changed_count', 0)} | 配方变化: {gate.get('recipe_changed_count', 0)} | 修复变化: {gate.get('repair_changed_count', 0)}")

        has_pass_reg = (gate.get("authentic_pass_to_fail_count", 0) > 0
                        or gate.get("authentic_missing_passed_count", 0) > 0)
        has_action_drift = (gate.get("action_changed_count", 0) > 0
                            or gate.get("fallback_action_changed_count", 0) > 0
                            or gate.get("recipe_changed_count", 0) > 0
                            or gate.get("repair_changed_count", 0) > 0)
        if has_pass_reg and not args.accept_regressions:
            raise SystemExit("拒绝更新基线：检测到原始已通过样本回退（如确认接受请显式加 --accept-regressions）。")
        if has_action_drift and not (args.accept_regressions or args.allow_action_changes):
            raise SystemExit("拒绝更新基线：检测到动作/配方/修复选择漂移（如确认预期变更请加 --allow-action-changes 或 --accept-regressions）。")

    atomic_write_text(baseline, json.dumps(rep, ensure_ascii=False, indent=2))
    print(f"已原子更新基线 -> {baseline}（archive_sha256={rep.get('archive_sha256', '')[:16]}）")


def cmd_report(args):
    exe_manager = find_exe_manager(args.exe_manager)
    cmd = [exe_manager, "report-attempts"]
    if args.json:
        cmd.insert(1, "--json")
    if args.db:
        cmd += ["--db", str(args.db)]
    if args.stage:
        cmd += ["--stage", args.stage]
    if args.source:
        cmd += ["--source", args.source]
    if args.wine_version:
        cmd += ["--wine-version", args.wine_version]
    if args.rules_version is not None:
        cmd += ["--rules-version", str(args.rules_version)]
    proc = subprocess.run(cmd, text=True, check=False)
    sys.exit(proc.returncode)


def cmd_build_from_attempts(args):
    """Export 100% authentic trial evidence bundles from a real Wine attempts SQLite DB."""
    exe_manager = find_exe_manager(args.exe_manager)
    attempts_db = Path(args.attempts_db)
    if not attempts_db.is_file():
        raise SystemExit(f"找不到 attempts 数据库：{attempts_db}")
    output = Path(args.output)
    if output.resolve() == DEFAULT_ARCHIVE.resolve() and not args.in_place:
        raise SystemExit(
            f"拒绝覆盖仓库默认证据归档 {output}（请加 --in-place 显式确认，或通过 --output 输出到其他路径）。"
        )

    fd, tmp_export = tempfile.mkstemp(prefix="eh-export-attempts-", suffix=".json")
    os.close(fd)
    try:
        cmd = [exe_manager, "--json", "export-evidence", tmp_export,
               "--db", str(attempts_db), "--stage", "trial", "--overwrite"]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise SystemExit(f"export-evidence 失败：{proc.stderr or proc.stdout}")
        exported = json.loads(Path(tmp_export).read_text(encoding="utf-8"))
    finally:
        try:
            os.unlink(tmp_export)
        except OSError:
            pass

    raw_bundles = exported.get("bundles") or []
    kept = []
    skipped_truncated = 0
    skipped_non_terminal = 0
    for b in raw_bundles:
        exp_out = (b.get("expected") or {}).get("outcome", "")
        if exp_out in ("cancelled", "interrupted", "reused"):
            skipped_non_terminal += 1
            continue
        if b.get("evidence_truncated") or (b.get("trial_report") or {}).get("evidence_truncated"):
            skipped_truncated += 1
            continue
        kept.append(sanitize_value(b))

    kept.sort(key=lambda b: (b.get("sha256", ""), int(b.get("attempt", 0)), b.get("bundle_id", "")))
    per_sha_idx: dict[str, int] = {}
    wine_versions: dict[str, int] = {}
    final_bundles = []
    for b in kept:
        sha = b.get("sha256", "")
        idx = per_sha_idx.get(sha, 0) + 1
        per_sha_idx[sha] = idx
        b["bundle_id"] = f"corpus-{sha[:16]}-a{idx}"
        b["synthesized"] = False
        b["padded_fields"] = []
        wv = (b.get("environment") or {}).get("wine_version", "unknown") or "unknown"
        wine_versions[wv] = wine_versions.get(wv, 0) + 1
        final_bundles.append(b)

    archive = {
        "schema_version": 1,
        "format": "exeharbor.evidence_bundle.v1",
        "corpus": args.corpus_name,
        "generated_at": int(time.time()),
        "rules_version": exported.get("rules_version", 0),
        "taxonomy_revision": exported.get("taxonomy_revision", 0),
        "count": len(final_bundles),
        "unique_samples": len(per_sha_idx),
        "authentic_count": len(final_bundles),
        "synthesized_count": 0,
        "skipped_truncated": skipped_truncated,
        "skipped_non_terminal": skipped_non_terminal,
        "wine_versions": wine_versions,
        "evidence_sources": {"attempts": len(final_bundles)},
        "bundles": final_bundles,
    }
    encoded = json.dumps(archive, ensure_ascii=False, separators=(",", ":"))
    for forbidden in ("/home/mecry", "/home/loongson", "\"wine_runtime\"", "\"api_key\""):
        if forbidden in encoded:
            raise SystemExit(f"脱敏校验失败：输出中包含敏感字段 {forbidden}")
    atomic_write_text(output, encoded)
    print(
        f"已导出真实 Wine 证据归档 -> {output}："
        f"{len(final_bundles)} 份原始试装记录（覆盖 {len(per_sha_idx)} 个唯一样本，合成=0，截断跳过={skipped_truncated}，Wine={wine_versions}）"
    )


def main():
    p = argparse.ArgumentParser(description="ExeHarbor Phase 2 离线回放、回归门禁与成功率报表工具")
    p.add_argument("--exe-manager", help="指定 exe-manager 可执行文件路径")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build-corpus", help="从 regression.sqlite3 构建 545 样本离线证据归档（诚实标注原始/合成）")
    p_build.add_argument("--regression-db", default=str(DEFAULT_REGRESSION_DB))
    p_build.add_argument("--knowledge-db", default=str(DEFAULT_KNOWLEDGE_DB))
    p_build.add_argument("--output", default=str(DEFAULT_ARCHIVE))
    p_build.add_argument("--in-place", action="store_true", help="显式允许覆盖仓库默认归档文件")
    p_build.set_defaults(func=cmd_build_corpus)

    p_from_att = sub.add_parser("build-from-attempts", help="从真实批测 attempts SQLite 库导出 100%% 原始脱敏证据归档")
    p_from_att.add_argument("--attempts-db", required=True, help="包含真实 stage='trial' attempts 行的 SQLite 数据库")
    p_from_att.add_argument("--corpus-name", default="545-wine11.23-authentic")
    p_from_att.add_argument("--output", default=str(DEFAULT_ARCHIVE))
    p_from_att.add_argument("--in-place", action="store_true", help="显式允许覆盖仓库默认归档文件")
    p_from_att.set_defaults(func=cmd_build_from_attempts)

    p_rep = sub.add_parser("replay", help="离线回放证据归档（不启动 Wine）")
    p_rep.add_argument("--archive", default=str(DEFAULT_ARCHIVE))
    p_rep.add_argument("--cache", default=None, help="模拟离线缓存清单，逗号分隔，默认 *")
    p_rep.add_argument("--save", default=None, help="将回放结果保存到新文件（已有文件须加 --overwrite）")
    p_rep.add_argument("--overwrite", action="store_true")
    p_rep.add_argument("--json", action="store_true")
    p_rep.set_defaults(func=cmd_replay)

    p_gate = sub.add_parser("gate", help="执行全量回归门禁（原始已通过零回退 + 动作/配方一致 + 棘轮）")
    p_gate.add_argument("--archive", default=str(DEFAULT_ARCHIVE))
    p_gate.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    p_gate.add_argument("--cache", default=None)
    p_gate.add_argument("--no-ratchet", action="store_true")
    p_gate.add_argument("--allow-action-changes", action="store_true")
    p_gate.add_argument("--include-synthesized", action="store_true")
    p_gate.add_argument("--json", action="store_true")
    p_gate.set_defaults(func=cmd_gate)

    p_re = sub.add_parser("rebaseline", help="审查差异后原子更新门禁基线")
    p_re.add_argument("--archive", default=str(DEFAULT_ARCHIVE))
    p_re.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    p_re.add_argument("--cache", default=None)
    p_re.add_argument("--accept-regressions", action="store_true", help="显式接受已通过样本回退")
    p_re.add_argument("--allow-action-changes", action="store_true", help="显式接受动作/配方/修复变更")
    p_re.set_defaults(func=cmd_rebaseline)

    p_rpt = sub.add_parser("report", help="从 manager.db attempts 表生成成功率与故障报表")
    p_rpt.add_argument("--db", default=None)
    p_rpt.add_argument("--stage", default=None)
    p_rpt.add_argument("--source", default=None)
    p_rpt.add_argument("--wine-version", default=None)
    p_rpt.add_argument("--rules-version", type=int, default=None)
    p_rpt.add_argument("--json", action="store_true")
    p_rpt.set_defaults(func=cmd_report)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
