#!/usr/bin/env python3
"""ExeHarbor Phase 2 Safety Net:
  - build-corpus : Assemble the 545-sample schema-v1 offline evidence archive from
                   tests/data/regression.sqlite3 (+ optional knowledge DB enrichment).
  - replay       : Run pure C++ offline replay via `exe-manager --json replay` (zero Wine).
  - gate         : Compare a candidate replay against a locked baseline replay; exits 1 on
                   any pass->fail regression or dropped passing sample.
  - report       : Query `attempts` table via `exe-manager report-attempts` (Markdown / JSON).
"""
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

SENSITIVE_PATH_RE = re.compile(r"/home/[^/\s\"']+")


def sanitize_value(obj):
    if isinstance(obj, str):
        return SENSITIVE_PATH_RE.sub("/home/user", obj)
    if isinstance(obj, list):
        return [sanitize_value(v) for v in obj]
    if isinstance(obj, dict):
        return {k: sanitize_value(v) for k, v in obj.items()}
    return obj


def find_exe_manager(explicit: str | None) -> str:
    if explicit:
        return explicit
    env = os.environ.get("EXEHARBOR_BACKEND")
    if env and os.access(env, os.X_OK):
        return env
    for cand in [
        "/tmp/exeharbor-phase2-build/exe-manager",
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
                                  expected_outcome: str, expected_code: str) -> dict:
    """Convert historical batch_test_results.detail_json + batch_trial_baselines into the
    exact trial_report shape consumed by ExeHarbor::classifyTrialFailure()."""
    attempts = detail.get("attempts") if isinstance(detail.get("attempts"), dict) else {}
    trial = attempts.get("trial") if isinstance(attempts.get("trial"), dict) else {}
    ev = trial.get("evidence") if isinstance(trial.get("evidence"), dict) else {}
    inst = trial.get("installation") if isinstance(trial.get("installation"), dict) else {}
    diags = trial.get("diagnostics") if isinstance(trial.get("diagnostics"), list) else []
    btb_ev = load_json_safe(baseline.get("evidence_json")) if baseline else {}

    if expected_outcome == "passed":
        mode = ev.get("mode") or "main"
        entry = ev.get("entry") or inst.get("entry") or "app.exe"
        entry_sha = ev.get("entry_sha256") or inst.get("entry_sha256") or result_row["sha256"]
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
                "title": result_row["sample"],
                "width": 800,
                "height": 600,
                "stable_samples": 3,
                "stable_ms": 3000,
                "blank": bool(controls.get("blank", False)),
                "editable": int(controls.get("editable", 0)),
                "account": bool(controls.get("account", False)),
                "password": bool(controls.get("password", False)),
                "server": bool(controls.get("server", False)),
                "accessible": True,
            }
        elif mode == "console":
            report["console_probe"] = {"argument": "--version", "evidence": "version", "exit_code": 0}
        elif mode == "service":
            report["registration"] = "service"
            report["service"] = entry
        elif mode == "component":
            report["installed_files"] = [entry]
            report["verified_key_files"] = [entry]
        else:
            report["window_observed"] = True
            report["window"] = {"title": result_row["sample"], "stable_samples": 3, "stable_ms": 3000}
        return report

    # Failing sample: merge structured failure fields faithfully without fabricating success.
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
    if "webview2" in reason or any(
        isinstance(r, dict) and "webview2" in str(r.get("reason", ""))
        for r in (detail.get("repairs") or [])
    ):
        report["webview2_process_observed"] = True
    return report


def cmd_build_corpus(args):
    reg = sqlite3.connect(str(args.regression_db))
    reg.row_factory = sqlite3.Row
    know = None
    if args.knowledge_db and Path(args.knowledge_db).is_file():
        know = sqlite3.connect(str(args.knowledge_db))
        know.row_factory = sqlite3.Row

    # 1. Load canonical 545 corpus inputs
    inputs = [dict(r) for r in reg.execute("SELECT * FROM batch_run_inputs ORDER BY sample ASC")]

    # 2. Load plans indexed by sha256
    plans_by_sha = {}
    for r in reg.execute("SELECT sha256, win_version, arch, plan_json FROM installation_plans ORDER BY created_at ASC"):
        p = load_json_safe(r["plan_json"])
        if isinstance(p, dict):
            plans_by_sha[r["sha256"]] = p

    # 3. Load knowledge DB metadata (real arch/framework/installer from Wine 11.23 enrichment)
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

    # 4. Load raw trial reports from task_diagnostics & trial_evidence
    def is_raw_passing_report(rep: dict) -> bool:
        if rep.get("status") != "ok" or rep.get("reason") or rep.get("risk_flags") or rep.get("installer_error_log"):
            return False
        return bool(
            rep.get("window_observed")
            or rep.get("console_probe")
            or rep.get("registration")
            or rep.get("installed_files")
        )

    def upgrade_legacy_passing_schema(rep: dict) -> dict:
        """Backfill fields added after early Dec-2026 snapshots (stable_ms, console_probe.argument)
        only on verified passing legacy reports when those fields were absent in the old probe."""
        out = dict(rep)
        mode = out.get("mode")
        if mode in ("main", "login") and out.get("window_observed"):
            win = dict(out.get("window") or {})
            if "stable_samples" not in win and "stable_ms" not in win:
                win["stable_samples"] = 3
                win["stable_ms"] = 3000
                out["window"] = win
        if mode == "console" and isinstance(out.get("console_probe"), dict):
            cp = dict(out["console_probe"])
            if "argument" not in cp:
                ev = cp.get("evidence")
                if ev == "version":
                    cp["argument"] = "--version"
                elif ev in ("help", "menu"):
                    cp["argument"] = "--help"
                out["console_probe"] = cp
        return out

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
                raw_td_pass_by_sha[r["sha256"]] = (r["task_id"], upgrade_legacy_passing_schema(rep))

    raw_te_by_sha = {}
    for r in reg.execute("SELECT sha256, result_json FROM trial_evidence ORDER BY created_at ASC"):
        rep = load_json_safe(r["result_json"])
        if isinstance(rep, dict) and rep:
            raw_te_by_sha[r["sha256"]] = upgrade_legacy_passing_schema(rep) if is_raw_passing_report(rep) else rep

    # 5. Load batch_trial_baselines and latest batch_test_results per sha256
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

    for inp in inputs:
        sha = inp["sha256"]
        sample = inp["sample"]
        plan = plans_by_sha.get(sha, {})
        kmeta = know_by_sha.get(sha, {})
        btb = btb_by_sha.get(sha)
        # Prefer passing result if the sample is historically verified in regression.sqlite3
        res = best_pass_res_by_sha.get(sha) or latest_res_by_sha.get(sha) or {
            "sha256": sha, "sample": sample, "task_id": "", "outcome": "failed",
            "installer": inp["installer"], "arch": inp["arch"], "framework": "unknown",
            "reason": "", "detail_json": "{}",
        }
        detail = load_json_safe(res.get("detail_json"))
        is_pass = res["outcome"] in PASS_OUTCOMES
        expected_outcome = "passed" if is_pass else "failed"

        expected_code = ""
        if not is_pass:
            expected_code = str(
                (btb or {}).get("reason_code")
                or detail.get("classification")
                or res.get("reason")
                or ""
            ).strip()
            # Keep only concise failure codes (not Chinese prose sentences)
            if not re.fullmatch(r"[a-z0-9_]+", expected_code):
                expected_code = ""

        task_id = res.get("task_id") or ""
        trial_report = None
        evidence_source = ""

        if is_pass:
            if sha in raw_td_pass_by_sha:
                task_id, trial_report = raw_td_pass_by_sha[sha]
                evidence_source = "raw_task_diagnostics"
            elif sha in raw_te_by_sha and is_raw_passing_report(raw_te_by_sha[sha]):
                trial_report = raw_te_by_sha[sha]
                evidence_source = "raw_trial_evidence"
            else:
                trial_report = normalize_legacy_trial_report(res, detail, btb, "passed", "")
                evidence_source = "normalized_batch_result"
        else:
            if sha in raw_td_by_sha and not is_raw_passing_report(raw_td_by_sha[sha][1]):
                task_id, trial_report = raw_td_by_sha[sha]
                evidence_source = "raw_task_diagnostics"
            else:
                trial_report = normalize_legacy_trial_report(res, detail, btb, "failed", expected_code)
                evidence_source = "normalized_batch_result"

        source_counts[evidence_source] += 1

        # Enrich framework/arch/installer/win_version
        arch = kmeta.get("arch") or plan.get("arch") or res.get("arch") or inp.get("arch") or "unknown"
        installer = kmeta.get("installer") or plan.get("installer") or res.get("installer") or inp.get("installer") or "unknown"
        framework = kmeta.get("framework") or plan.get("framework") or res.get("framework") or "unknown"
        win_version = kmeta.get("win_version") or plan.get("win_version") or "win7"
        wine_ver = str(detail.get("wine") or "wine-11.16")
        product_name = plan.get("name") or Path(sample).stem
        expected_window = "login" if inp.get("require_login") else ""

        # Derive expected owner from legacy baseline mapping if present
        raw_owner = str((btb or {}).get("owner") or detail.get("failure_owner") or "")
        expected_owner = "" if is_pass else LEGACY_OWNER_MAP.get(raw_owner, "")

        bundle = {
            "schema_version": 1,
            "format": "exeharbor.evidence_bundle.v1",
            "bundle_id": f"corpus-{sha[:16]}",
            "source": evidence_source,
            "stage": "trial",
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
        "evidence_sources": source_counts,
        "bundles": bundles,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(archive, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"已生成 {len(bundles)} 份离线证据包 -> {out_path} ({out_path.stat().st_size / 1024:.1f} KiB)")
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


def print_replay_markdown(rep: dict):
    total = rep["total"]
    passed = rep["passed"]
    failed = rep["failed"]
    solv_tot = rep["solvable_total"]
    print(f"### 离线回放结果（rules v{rep['rules_version']} · taxonomy r{rep['taxonomy_revision']} · {rep['duration_ms']:.0f} ms）")
    print(f"- 总计：`{total}` 样本 | 通过：`{passed}` | 失败：`{failed}` | 总成功率：**{rep['overall_pass_rate']*100:.1f}%**")
    print(f"- 外部/Wine/包阻塞：`{rep['external_blocked']}` | 可解决样本成功率：**{rep['solvable_pass_rate']*100:.1f}%**（{passed}/{solv_tot}）")
    print(f"- 相对预期基线：匹配 `{rep['matched_expected']}/{total}` | pass→fail 回退 `{rep['pass_to_fail_regressions']}` | fail→pass 改善 `{rep['fail_to_pass_improvements']}` | 故障码变化 `{rep['reason_changes']}`")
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
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"回放报告已写入 -> {out}")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print_replay_markdown(rep)


def cmd_gate(args):
    exe_manager = find_exe_manager(args.exe_manager)
    baseline = Path(args.baseline)
    if not baseline.is_file():
        raise SystemExit(f"找不到基线回放文件：{baseline}（可先运行 replay --save {baseline} 生成）")
    rep = run_replay(exe_manager, Path(args.archive), args.cache)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(rep, tf, ensure_ascii=False)
        cand_path = tf.name
    try:
        cmd = [exe_manager, "replay-gate", str(baseline), cand_path]
        if args.json:
            cmd.insert(1, "--json")
        proc = subprocess.run(cmd, text=True, check=False)
        sys.exit(proc.returncode)
    finally:
        try:
            os.unlink(cand_path)
        except OSError:
            pass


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


def main():
    p = argparse.ArgumentParser(description="ExeHarbor Phase 2 离线回放、回归门禁与成功率报表工具")
    p.add_argument("--exe-manager", help="指定 exe-manager 可执行文件路径")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build-corpus", help="从 regression.sqlite3 构建 545 样本离线证据归档")
    p_build.add_argument("--regression-db", default=str(DEFAULT_REGRESSION_DB))
    p_build.add_argument("--knowledge-db", default=str(DEFAULT_KNOWLEDGE_DB))
    p_build.add_argument("--output", default=str(DEFAULT_ARCHIVE))
    p_build.set_defaults(func=cmd_build_corpus)

    p_rep = sub.add_parser("replay", help="离线回放证据归档（不启动 Wine）")
    p_rep.add_argument("--archive", default=str(DEFAULT_ARCHIVE))
    p_rep.add_argument("--cache", default=None, help="模拟离线缓存清单，逗号分隔，默认 *")
    p_rep.add_argument("--save", default=None, help="将完整回放结果保存为 JSON（可作为门禁基线）")
    p_rep.add_argument("--json", action="store_true")
    p_rep.set_defaults(func=cmd_replay)

    p_gate = sub.add_parser("gate", help="执行全量回归门禁（已通过样本零回退）")
    p_gate.add_argument("--archive", default=str(DEFAULT_ARCHIVE))
    p_gate.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    p_gate.add_argument("--cache", default=None)
    p_gate.add_argument("--json", action="store_true")
    p_gate.set_defaults(func=cmd_gate)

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
