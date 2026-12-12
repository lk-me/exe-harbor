#!/usr/bin/env python3
"""Sync verified regression results (with MD5, arch/framework, recipes, AI rules)
and WineHQ AppDB catalog rules into ExeHarbor's main manager.db.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import time

KNOWN_VERBS = [
    "vcrun2022", "vcrun2019", "vcrun2017", "vcrun2015", "vcrun2013", "vcrun2012",
    "vcrun2010", "vcrun2008", "vcrun2005", "vcrun6sp6", "vcrun6",
    "dotnet48", "dotnet472", "dotnet462", "dotnet452", "dotnet45", "dotnet40", "dotnet35", "dotnet20",
    "corefonts", "cjkfonts", "consolas", "tahoma",
    "d3dcompiler_47", "d3dcompiler_43", "d3dx9", "d3dx10", "d3dx11_43", "dxvk", "vkd3d",
    "gdiplus", "mfc42", "vb6run", "riched20", "riched30", "msxml3", "msxml6",
    "quartz", "wmp10", "xact", "physx", "openal", "mdac28", "jet40", "ie8",
]
VERB_RE = re.compile(r"\b(" + "|".join(re.escape(v) for v in KNOWN_VERBS) + r")\b", re.I)
WIN_VER_PATTERNS = [
    (re.compile(r"\bwindows\s*11\b|\bwin11\b", re.I), "win11"),
    (re.compile(r"\bwindows\s*10\b|\bwin10\b", re.I), "win10"),
    (re.compile(r"\bwindows\s*7\b|\bwin7\b", re.I), "win7"),
    (re.compile(r"\bwindows\s*xp\b|\bwinxp\b", re.I), "winxp"),
]


def file_md5(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def detect_inner_payload(path: str, cur_arch: str, cur_fw: str, cur_inst: str) -> tuple[str, str, list[str]]:
    arch = cur_arch or "unknown"
    fw = cur_fw or "unknown"
    markers: list[str] = []
    if not path or not os.path.isfile(path):
        return arch, fw, markers
    try:
        p = subprocess.run(["7z", "l", "-ba", path], capture_output=True, text=True, timeout=8)
        listing = p.stdout.lower() if p.returncode == 0 else ""
    except Exception:
        listing = ""
    raw_head = b""
    try:
        with open(path, "rb") as f:
            raw_head = f.read(2 * 1024 * 1024)
    except Exception:
        pass
    full = listing + "\n" + raw_head.decode("latin1", errors="ignore").lower() + "\n" + raw_head[::2].decode("latin1", errors="ignore").lower()
    if cur_inst in ("msi", "wix") or path.lower().endswith(".msi"):
        if "x64;" in full or "amd64;" in full or "_x64.msi" in path.lower():
            arch = "x64"
        elif "intel;" in full or "_x86.msi" in path.lower():
            arch = "x86"
    elif arch in ("", "unknown") or (cur_inst in ("nsis", "inno", "burn") and "_x64." in path.lower()):
        if "_x64." in path.lower():
            arch = "x64"
        elif "_x86." in path.lower():
            arch = "x86"

    if "webview2loader.dll" in full or "msedgewebview2.exe" in full:
        fw, markers = "WebView2/Tauri", ["webview2loader.dll"]
    elif "app.asar" in listing or "electron.exe" in full or "libcef.dll" in full or "chrome_elf.dll" in full:
        fw, markers = "Electron/CEF", ["electron/cef"]
    elif "qt6core.dll" in full or "qt6widgets.dll" in full:
        fw, markers = "Qt6", ["qt6core.dll"]
    elif "qt5core.dll" in full or "qt5widgets.dll" in full:
        fw, markers = "Qt5", ["qt5core.dll"]
    elif "coreclr.dll" in full or ".runtimeconfig.json" in full or "hostfxr.dll" in full:
        fw, markers = ".NET (Core/5+)", ["coreclr/hostfxr"]
    elif "mscoree.dll" in full or "system.windows.forms" in full or "presentationframework" in full:
        fw, markers = ".NET Framework", ["mscoree/netfx"]
    elif "jvm.dll" in full or "javaw.exe" in full or ".jar" in listing:
        fw, markers = "Java", ["java"]
    elif "python3" in listing and ".pyd" in listing:
        fw, markers = "Python", ["python"]
    elif "wxmsw" in listing or "wxbase" in listing:
        fw, markers = "wxWidgets", ["wxwidgets"]
    elif "libgtk-3" in full or "libgtk-4" in full:
        fw, markers = "GTK", ["gtk"]
    elif "msvbvm60.dll" in full:
        fw, markers = "VB6", ["msvbvm60.dll"]
    elif fw in ("", "unknown"):
        fw = "Win32/C++"
    return arch, fw, markers


def ensure_schema(con: sqlite3.Connection) -> None:
    def ensure_col(table: str, col: str, coldef: str) -> None:
        cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        if col not in cols:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {coldef}")

    ensure_col("binaries", "md5", "TEXT")
    ensure_col("binaries", "ai_rules_revision", "INTEGER")
    ensure_col("verified_installations", "md5", "TEXT")
    ensure_col("verified_installations", "arch", "TEXT")
    ensure_col("verified_installations", "framework", "TEXT")
    ensure_col("verified_installations", "installer", "TEXT")
    ensure_col("verified_installations", "win_version", "TEXT")
    ensure_col("verified_installations", "recipe_json", "TEXT")
    ensure_col("verified_installations", "ai_rules_revision", "INTEGER")
    ensure_col("verified_installations", "analysis_json", "TEXT")
    ensure_col("verified_installations", "verified_entry", "TEXT")
    ensure_col("verified_installations", "profile_entry", "TEXT")
    ensure_col("verified_installations", "app_type", "TEXT")
    ensure_col("verified_installations", "has_main_window", "INTEGER")
    ensure_col("apps", "app_type", "TEXT")
    ensure_col("apps", "has_main_window", "INTEGER")
    con.execute("CREATE INDEX IF NOT EXISTS idx_binaries_md5 ON binaries(md5)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_verified_md5 ON verified_installations(md5)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_verified_arch_fw ON verified_installations(arch, framework, installer)")
    cur_ver = con.execute("PRAGMA user_version").fetchone()[0] or 0
    if cur_ver < 3:
        con.execute("PRAGMA user_version = 3")


def classify_app_type(mode: str, detail: dict) -> tuple[str, int]:
    m = (mode or "").lower()
    if m in ("component_registry", "vulkan_runtime", "vfw_codec", "winmerge_plugin", "shell_extension", "native_messaging_host") or detail.get("formal_component_verified"):
        return ("component", 0)
    if m == "background" or detail.get("expected_state") == "service":
        return ("service", 0)
    if m == "console":
        return ("console", 0)
    return ("gui", 1)


def index_corpus(corpus_dir: str) -> dict[str, str]:
    by_name: dict[str, str] = {}
    if not corpus_dir or not os.path.isdir(corpus_dir):
        return by_name
    for fname in os.listdir(corpus_dir):
        full = os.path.join(corpus_dir, fname)
        if os.path.isfile(full):
            by_name[fname] = full
    return by_name


def sync_regression(dst: sqlite3.Connection, reg_path: str, corpus_dir: str) -> tuple[int, int]:
    if not os.path.isfile(reg_path):
        return 0, 0
    src = sqlite3.connect(reg_path)
    src.row_factory = sqlite3.Row
    corpus = index_corpus(corpus_dir)

    plans_by_sha = {}
    for row in src.execute("SELECT sha256, win_version, arch, key_hash, plan_json FROM installation_plans ORDER BY created_at DESC"):
        if row["sha256"] not in plans_by_sha:
            plans_by_sha[row["sha256"]] = dict(row)

    passed_rows = list(src.execute("""
        SELECT r.sample, r.sha256, r.installer, r.arch, r.framework, r.detail_json, r.created_at
        FROM batch_test_results r
        INNER JOIN (
            SELECT sha256, MAX(rowid) AS mr
            FROM batch_test_results
            WHERE outcome = 'passed'
            GROUP BY sha256
        ) m ON r.rowid = m.mr
    """))

    # Add newly verified individual flips (EndiciaConnect recipe + GMetrixSMSe win10)
    extra_verified = [
        ("0460_Endicia.EndiciaConnect_3.1.0.403_x86.exe", "win7", {"renderer": "gdi", "virtual_desktop": True}),
        ("0049_GMetrix.GMetrixSMSe_7.1.17_x86.exe", "win10", {}),
    ]

    imported = 0
    md5_computed = 0
    now_ts = time.time()

    with dst:
        for row in passed_rows:
            sha = row["sha256"]
            sample = row["sample"] or ""
            detail = json.loads(row["detail_json"] or "{}")
            pinfo = plans_by_sha.get(sha, {})
            plan = json.loads(pinfo.get("plan_json") or "{}")

            arch = plan.get("arch") or row["arch"] or "unknown"
            framework = plan.get("framework") or row["framework"] or "unknown"
            installer = plan.get("installer") or row["installer"] or "unknown"
            win_version = pinfo.get("win_version") or plan.get("win_version") or "win7"
            key_hash = pinfo.get("key_hash") or ""
            size = int(plan.get("size") or 0)

            local_path = corpus.get(sample, "")
            md5_hex = ""
            payload_markers: list[str] = []
            if local_path and os.path.isfile(local_path):
                md5_hex = file_md5(local_path)
                md5_computed += 1
                if size <= 0:
                    size = os.path.getsize(local_path)
                arch, framework, payload_markers = detect_inner_payload(local_path, arch, framework, installer)
                sig_obj = {"arch": arch, "framework": framework, "installer": installer, "markers": payload_markers}
                key_hash = hashlib.sha256(json.dumps(sig_obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

            plan["sha256"] = sha
            if md5_hex:
                plan["md5"] = md5_hex
            plan["arch"] = arch
            plan["framework"] = framework
            plan["installer"] = installer
            plan["win_version"] = win_version
            plan["ai_rules_revision"] = 102
            plan.setdefault("schema_version", 1)
            plan.setdefault("kind", detail.get("kind") or "installer")
            plan.setdefault("name", os.path.splitext(sample)[0])
            plan.setdefault("dependencies", [])

            dst.execute("""
                INSERT INTO binaries(sha256, md5, size, file_type, framework, installer, arch, key_hash, ai_rules_revision, path, created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(sha256) DO UPDATE SET
                    md5=COALESCE(NULLIF(excluded.md5,''), binaries.md5),
                    framework=COALESCE(NULLIF(excluded.framework,''), binaries.framework),
                    installer=COALESCE(NULLIF(excluded.installer,''), binaries.installer),
                    arch=COALESCE(NULLIF(excluded.arch,''), binaries.arch),
                    key_hash=COALESCE(NULLIF(excluded.key_hash,''), binaries.key_hash),
                    ai_rules_revision=excluded.ai_rules_revision
            """, (sha, md5_hex, size, plan["kind"], framework, installer, arch, key_hash, 102, local_path or sample, now_ts))

            bin_id = dst.execute("SELECT id FROM binaries WHERE sha256=?", (sha,)).fetchone()[0]
            existing_plan = dst.execute("SELECT id FROM plans WHERE binary_id=? AND source='regression_verified' LIMIT 1", (bin_id,)).fetchone()
            if existing_plan:
                dst.execute("UPDATE plans SET windows_version=?, arch=?, plan_json=?, created_at=? WHERE id=?",
                            (win_version, arch, json.dumps(plan, ensure_ascii=False, separators=(",", ":")), now_ts, existing_plan[0]))
            else:
                dst.execute("INSERT INTO plans(binary_id, windows_version, arch, plan_json, source, created_at) VALUES(?,?,?,?,?,?)",
                            (bin_id, win_version, arch, json.dumps(plan, ensure_ascii=False, separators=(",", ":")), "regression_verified", now_ts))

            env_key = hashlib.sha256(f"seed:{sha}:{win_version}:{arch}:{installer}".encode()).hexdigest()
            mode_val = detail.get("mode") or "main"
            verified_entry = detail.get("verified_entry") or ""
            profile_entry = detail.get("profile_entry") or ""
            app_type, has_main_window = classify_app_type(mode_val, detail)
            result_obj = {
                "mode": mode_val,
                "formal_launch_verified": app_type != "component",
                "formal_component_verified": app_type == "component",
                "seed_verified": True,
                "verified_arch": arch,
                "verified_windows": win_version,
                "verified_entry": verified_entry,
                "profile_entry": profile_entry,
                "app_type": app_type,
                "has_main_window": bool(has_main_window),
                "runtime_repairs": [d["name"] for d in plan.get("dependencies", []) if isinstance(d, dict) and d.get("name")],
            }
            analysis_obj = {
                "arch": arch,
                "framework": framework,
                "installer": installer,
                "win_version": win_version,
                "dependencies": plan.get("dependencies", []),
                "imports": plan.get("imports", []),
                "verified_entry": verified_entry,
                "profile_entry": profile_entry,
                "app_type": app_type,
                "has_main_window": bool(has_main_window),
                "ai_rules_revision": 103,
            }
            dst.execute("""
                INSERT INTO verified_installations(
                    sha256, environment, result_json, created_at,
                    md5, arch, framework, installer, win_version, recipe_json, ai_rules_revision, analysis_json,
                    verified_entry, profile_entry, app_type, has_main_window
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(sha256, environment) DO UPDATE SET
                    result_json=excluded.result_json,
                    md5=COALESCE(NULLIF(excluded.md5,''), verified_installations.md5),
                    arch=excluded.arch,
                    framework=excluded.framework,
                    installer=excluded.installer,
                    win_version=excluded.win_version,
                    recipe_json=COALESCE(NULLIF(excluded.recipe_json,''), verified_installations.recipe_json),
                    ai_rules_revision=excluded.ai_rules_revision,
                    analysis_json=excluded.analysis_json,
                    verified_entry=COALESCE(NULLIF(excluded.verified_entry,''), verified_installations.verified_entry),
                    profile_entry=COALESCE(NULLIF(excluded.profile_entry,''), verified_installations.profile_entry),
                    app_type=COALESCE(NULLIF(excluded.app_type,''), verified_installations.app_type),
                    has_main_window=COALESCE(excluded.has_main_window, verified_installations.has_main_window)
            """, (
                sha, env_key, json.dumps(result_obj, ensure_ascii=False, separators=(",", ":")), now_ts,
                md5_hex, arch, framework, installer, win_version, "{}", 103,
                json.dumps(analysis_obj, ensure_ascii=False, separators=(",", ":")),
                verified_entry, profile_entry, app_type, has_main_window
            ))
            imported += 1

        # Add extra individually verified apps
        for sample_name, win_v, recipe in extra_verified:
            local_path = corpus.get(sample_name, "")
            if not local_path or not os.path.isfile(local_path):
                continue
            sha = hashlib.sha256(open(local_path, "rb").read()).hexdigest()
            md5_hex = file_md5(local_path)
            size = os.path.getsize(local_path)
            arch = "x86" if "_x86." in sample_name else "x64"
            installer = "nsis" if "GMetrix" in sample_name else "exe"
            framework = "Win32/C++"
            plan = {
                "schema_version": 1, "sha256": sha, "md5": md5_hex, "size": size,
                "name": os.path.splitext(sample_name)[0], "kind": "installer",
                "arch": arch, "framework": framework, "installer": installer,
                "win_version": win_v, "dependencies": [], "ai_rules_revision": 102,
            }
            if recipe:
                plan["recipe"] = recipe
            dst.execute("""
                INSERT INTO binaries(sha256, md5, size, file_type, framework, installer, arch, ai_rules_revision, path, created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(sha256) DO UPDATE SET md5=excluded.md5, ai_rules_revision=102
            """, (sha, md5_hex, size, "installer", framework, installer, arch, 102, local_path, now_ts))
            bin_id = dst.execute("SELECT id FROM binaries WHERE sha256=?", (sha,)).fetchone()[0]
            if not dst.execute("SELECT id FROM plans WHERE binary_id=? AND source='regression_verified' LIMIT 1", (bin_id,)).fetchone():
                dst.execute("INSERT INTO plans(binary_id, windows_version, arch, plan_json, source, created_at) VALUES(?,?,?,?,?,?)",
                            (bin_id, win_v, arch, json.dumps(plan, ensure_ascii=False, separators=(",", ":")), "regression_verified", now_ts))
            env_key = hashlib.sha256(f"seed:{sha}:{win_v}:{arch}:{installer}".encode()).hexdigest()
            res_obj = {"mode": "main", "formal_launch_verified": True, "seed_verified": True, "verified_arch": arch, "verified_windows": win_v, "app_type": "gui", "has_main_window": True}
            dst.execute("""
                INSERT OR REPLACE INTO verified_installations(
                    sha256, environment, result_json, created_at,
                    md5, arch, framework, installer, win_version, recipe_json, ai_rules_revision, analysis_json,
                    verified_entry, profile_entry, app_type, has_main_window
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                sha, env_key, json.dumps(res_obj, separators=(",", ":")), now_ts,
                md5_hex, arch, framework, installer, win_v,
                json.dumps(recipe, separators=(",", ":")) if recipe else "{}",
                103, json.dumps({"arch": arch, "framework": framework, "installer": installer, "win_version": win_v, "app_type": "gui", "has_main_window": True, "ai_rules_revision": 103}, separators=(",", ":")),
                "", "", "gui", 1
            ))
            imported += 1
            md5_computed += 1

    src.close()
    return imported, md5_computed


def sync_appdb(dst: sqlite3.Connection, appdb_path: str) -> tuple[int, int, int]:
    if not os.path.isfile(appdb_path):
        return 0, 0, 0
    src = sqlite3.connect(appdb_path)
    src.row_factory = sqlite3.Row

    # Map source_url -> extra raw evidence text from appdb_review_evidence
    ev_by_url: dict[str, list[str]] = {}
    for row in src.execute("SELECT source_url, raw_value FROM appdb_review_evidence WHERE raw_value IS NOT NULL AND raw_value<>''"):
        ev_by_url.setdefault(row["source_url"], []).append(row["raw_value"])

    hints_copied = 0
    verbs_extracted = 0
    winver_extracted = 0

    with dst:
        for row in src.execute("SELECT * FROM compatibility_hints"):
            url = row["source_url"]
            notes = row["notes"] or ""
            meta = row["metadata_json"] or ""
            blob = " ".join([notes, meta] + ev_by_url.get(url, []))

            # Extract winetricks verbs if not already populated
            rv_raw = row["runtime_verbs"] or '{"verbs":[]}'
            try:
                rv_obj = json.loads(rv_raw)
                verbs = list(rv_obj.get("verbs", [])) if isinstance(rv_obj, dict) else []
            except Exception:
                verbs = []
            if not verbs and blob:
                found = sorted({m.lower() for m in VERB_RE.findall(blob)})
                if found:
                    verbs = found
                    rv_raw = json.dumps({"verbs": verbs}, separators=(",", ":"))
                    verbs_extracted += 1

            win_v = row["win_version"] or ""
            if not win_v and blob:
                for pat, label in WIN_VER_PATTERNS:
                    if pat.search(blob):
                        win_v = label
                        winver_extracted += 1
                        break

            dst.execute("""
                INSERT INTO compatibility_hints(
                    source_url, product, product_version, rating, sha256, arch,
                    wine_version, win_version, runtime_verbs, notes, metadata_json, imported_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(source_url) DO UPDATE SET
                    rating=excluded.rating,
                    win_version=COALESCE(NULLIF(excluded.win_version,''), compatibility_hints.win_version),
                    runtime_verbs=CASE WHEN excluded.runtime_verbs<>'{"verbs":[]}' THEN excluded.runtime_verbs ELSE compatibility_hints.runtime_verbs END,
                    notes=excluded.notes,
                    metadata_json=excluded.metadata_json,
                    imported_at=excluded.imported_at
            """, (
                url, row["product"], row["product_version"], row["rating"], row["sha256"], row["arch"],
                row["wine_version"], win_v, rv_raw, notes, meta, row["imported_at"]
            ))
            hints_copied += 1

        # Copy classifications & review evidence too
        dst.execute("ATTACH DATABASE ? AS appdb_src", (appdb_path,))
        dst.execute("INSERT OR REPLACE INTO appdb_report_classifications SELECT * FROM appdb_src.appdb_report_classifications")
        dst.execute("INSERT OR REPLACE INTO appdb_review_evidence SELECT * FROM appdb_src.appdb_review_evidence")
    dst.execute("DETACH DATABASE appdb_src")
    src.close()
    return hints_copied, verbs_extracted, winver_extracted


def backfill_verified_metadata(dst: sqlite3.Connection) -> int:
    updated = 0
    rows = list(dst.execute("""
        SELECT sha256, environment, result_json, verified_entry, profile_entry, app_type, has_main_window
        FROM verified_installations
        WHERE app_type IS NULL OR app_type='' OR has_main_window IS NULL
           OR ((verified_entry IS NULL OR verified_entry='') AND json_extract(result_json, '$.verified_entry') IS NOT NULL)
    """))
    with dst:
        for sha, env_key, res_raw, cur_entry, cur_prof, cur_type, cur_win in rows:
            try:
                res = json.loads(res_raw or "{}")
            except Exception:
                res = {}
            entry = cur_entry or res.get("verified_entry") or ""
            prof = cur_prof or res.get("profile_entry") or ""
            inferred_type, inferred_win = classify_app_type(res.get("mode") or "", res)
            app_type = cur_type or res.get("app_type") or inferred_type
            has_win = cur_win if cur_win is not None else (
                (1 if res["has_main_window"] else 0) if "has_main_window" in res else inferred_win
            )
            dst.execute("""
                UPDATE verified_installations
                SET verified_entry=?, profile_entry=?, app_type=?, has_main_window=?
                WHERE sha256=? AND environment=?
            """, (entry, prof, app_type, has_win, sha, env_key))
            updated += 1
    return updated


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=os.path.expanduser("~/.local/share/exe-manager/manager.db"))
    ap.add_argument("--regression", default="tests/data/regression.sqlite3")
    ap.add_argument("--corpus", default=os.path.expanduser("~/下载/测试软件/files"))
    ap.add_argument("--appdb", default=os.path.expanduser("~/.local/share/exeharbor-appdb/manager.db"))
    args = ap.parse_args()

    con = sqlite3.connect(args.target)
    ensure_schema(con)
    reg_cnt, md5_cnt = sync_regression(con, args.regression, args.corpus)
    appdb_cnt, verbs_cnt, win_cnt = sync_appdb(con, args.appdb)
    backfilled = backfill_verified_metadata(con)
    chk = con.execute("PRAGMA integrity_check").fetchone()[0]
    ver_total = con.execute("SELECT count(DISTINCT sha256) FROM verified_installations").fetchone()[0]
    bin_md5 = con.execute("SELECT count(*) FROM binaries WHERE md5 IS NOT NULL AND md5<>''").fetchone()[0]
    con.close()

    print(f"INTEGRITY_CHECK : {chk}")
    print(f"REGRESSION_SYNC : imported={reg_cnt}, md5_computed={md5_cnt}, backfilled_metadata={backfilled}")
    print(f"APPDB_SYNC      : hints={appdb_cnt}, verbs_extracted={verbs_cnt}, win_version_extracted={win_cnt}")
    print(f"TARGET_TOTALS   : verified_apps={ver_total}, binaries_with_md5={bin_md5}")


if __name__ == "__main__":
    main()
