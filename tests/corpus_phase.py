"""Run one disposable installation inside the corpus runner's isolated Wine guest."""
import hashlib
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import sys
import time


def execute(args, timeout, data=None):
    result = subprocess.run(args, timeout=timeout, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.returncode, result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")


def cli(*args, data=None):
    status, output, error = execute(["/stage/scripts/exe-manager", "--home", "/work/state",
                                    "--json", *args], 1200 if args[0]=="install" else 600, data=data)
    if status:
        raise ValueError(error.strip()[-2200:] or output.strip()[-2200:] or f"backend exit {status}")
    return json.loads(output)


def license_authorized(expected_hash):
    # This read-only file belongs to the run coordinator; installers cannot add an approval.
    approval=Path("/stage/installer-license-consent.json")
    return approval.is_file() and expected_hash in json.loads(approval.read_text())["approved_sha256"]


def wine_crash_location(prefix):
    # WineDbg creates its crash report under the prefix's Temp directory.
    # Retain the module and image-relative offset for symbol lookup in this Wine build.
    drive = prefix / "drive_c"
    folders = [drive / "windows/temp", drive / "users/harbor/Temp", drive / "users/harbor/AppData/Local/Temp"]
    for folder in folders:
        if not folder.resolve().is_relative_to(drive):
            continue
        for report in sorted(folder.glob("wdb*.tmp"))[:12]:
            if report.is_symlink() or not report.is_file():
                continue
            try:
                with report.open("rb") as stream:
                    raw = stream.read(128 * 1024)
            except OSError:
                continue
            text = raw.decode("utf-8", errors="replace")
            match = re.search(r"(?im)^\s*=>\s*0\s+[^\r\n]{0,320}?\bin ([a-z0-9_.+-]{1,90})(?:\s|$)", text)
            if match:
                location={"fault_module":match.group(1).lower()}
                symbol=re.match(r"\s*=>\s*0\s+(?:0x)?[0-9a-f]+\s+([A-Za-z_][\w:.$@-]{0,100})(?:\+0x[0-9a-f]+)?\(",match.group(0),re.I)
                if symbol:
                    location["fault_symbol"]=symbol.group(1)
                offset=re.match(r"\(\+0x([0-9a-f]{1,12})\)",text[match.end():],re.I)
                if offset:
                    location["fault_offset"]="0x"+offset.group(1).lower()
                return location
    return None


def phase(source, expected_hash, login, repair):
    os.makedirs("/work/home", exist_ok=True)
    os.makedirs("/work/run", mode=0o700, exist_ok=True)
    with source.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != expected_hash:
            raise ValueError("installer SHA-256 mismatch")
    cli("wine-runtime", "set", "/opt/wine")
    selected = cli("wine-runtime", "status")
    if selected.get("version") != "wine-11.16" or not selected.get("wow64"):
        raise RuntimeError("unexpected Wine runtime: "+str(selected))
    # Make the same optional 11.16 addons visible at Wine's own lookup path.
    # appwiz.cpl verifies its embedded digest before installing a cached MSI.
    cache = Path("/work/home/.cache/wine")
    for arch in ("x86", "x86_64"):
        addon = Path("/addons") / f"wine-gecko-2.47.4-{arch}.msi"
        if addon.is_file() and not addon.is_symlink():
            cache.mkdir(parents=True, exist_ok=True)
            (cache / addon.name).symlink_to(addon)
    info = cli("prepare", str(source))
    history = repair.get("repair_history") or ([repair] if repair.get("reason") else [])
    repair_args = ["--retry-offline-stdin"] if history else []
    payload = json.dumps({"sha256":expected_hash, "repair_history":history}).encode() if history else None
    if license_authorized(expected_hash):
        repair_args.append("--accept-installer-license")
    wizard = bool(repair.get("wizard"))
    if wizard:
        repair_args.extend(["--interactive","--force-installer","--auto-wizard"])
    timeout = 90 if wizard else 300
    result = cli("install", "--yes", "--expected-sha", expected_hash, "--timeout", str(timeout), "--runtime-timeout", "720",
                 "--no-launch", *repair_args, str(source), data=payload)
    if result.get("status")=="installed-component":
        evidence=result.get("readiness",{})
        if evidence.get("mode")=="native_messaging_host":
            receipt=evidence.get("native_messaging",{})
            files=evidence.get("installed_files",[])
            if (login or result.get("component_verified") is not True or evidence.get("package_sha256")!=expected_hash
                    or receipt.get("transport")!="stdio" or receipt.get("response")!="json_parse_error"
                    or receipt.get("registry_view")!=32
                    or not re.fullmatch(r"chrome-extension://[a-p]{32}/",receipt.get("origin",""))
                    or len(files)!=1 or not re.fullmatch(r"[0-9a-f]{64}",files[0].get("sha256",""))):
                raise ValueError("native messaging registration or protocol evidence incomplete")
            return {**evidence,"win_version":result["plan"]["win_version"],"installer_path":"exeharbor"}
        if evidence.get("mode")=="vulkan_runtime":
            files=evidence.get("installed_files",[])
            if (login or result.get("component_verified") is not True or evidence.get("package_sha256")!=expected_hash
                    or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",evidence.get("loader_api_version",""))
                    or evidence.get("device_enumeration")!=["x86","x64"]
                    or {item.get("arch") for item in files}!={"x86","x64"}
                    or not all(re.fullmatch(r"[0-9a-f]{64}",item.get("sha256","")) for item in files)):
                raise ValueError("Vulkan loader or physical device verification incomplete")
            return {**evidence,"win_version":result["plan"]["win_version"],"installer_path":"exeharbor"}
        if evidence.get("mode")=="shell_extension":
            fixture=evidence.get("shell_fixture",{}); handlers=evidence.get("shell_handlers",{})
            legacy=handlers.get("thumbnail_interface")=="iextractimage"
            colors=("d72825","21af47") if legacy else ("c92a25","21af47")
            if (login or result.get("component_verified") is not True or evidence.get("package_sha256")!=expected_hash
                    or not handlers.get("thumbnail") or (not legacy and not handlers.get("properties"))
                    or not re.fullmatch(r"[0-9a-f]{64}",fixture.get("sha256",""))
                    or (fixture.get("width"),fixture.get("height"))!=(32,16)
                    or (fixture.get("left_rgb"),fixture.get("right_rgb"))!=colors
                    or [f.get("arch") for f in evidence.get("installed_files",[])]!=["x86","x64"]):
                raise ValueError("shell handler registration or fixture evidence incomplete")
            return {**evidence,"win_version":result["plan"]["win_version"],"installer_path":"exeharbor"}
        if evidence.get("mode")=="winmerge_plugin":
            if (login or result.get("component_verified") is not True or evidence.get("package_sha256")!=expected_hash
                    or evidence.get("plugin_loaded") is not True or evidence.get("baseline_has_markers") is not False
                    or not evidence.get("unpacked_markers") or not evidence.get("installed_files")
                    or not re.fullmatch(r"[a-f0-9]{64}",evidence.get("host_sha256",""))):
                raise ValueError("plug-in host or conversion evidence incomplete")
            return {**evidence,"win_version":result["plan"]["win_version"],"installer_path":"exeharbor"}
        if evidence.get("mode")=="vfw_codec":
            files=evidence.get("installed_files",[])
            handlers=evidence.get("activated_handlers",[])
            if (login or result.get("component_verified") is not True or evidence.get("package_sha256")!=expected_hash
                    or [f.get("arch") for f in files]!=["x86","x64"]
                    or not all(re.fullmatch(r"[0-9a-f]{64}", f.get("sha256","")) for f in files)
                    or evidence.get("lossless_bgr24") not in handlers or evidence.get("decoded_bytes")!=1536):
                raise ValueError("codec host verification incomplete")
            return {**evidence,"win_version":result["plan"]["win_version"],"installer_path":"exeharbor"}
        if (login or result.get("component_verified") is not True or evidence.get("mode")!="component_registry"
                or not evidence.get("product_code") or not evidence.get("installed_files")):
            raise ValueError("component evidence does not satisfy this acceptance target")
        return dict(mode="component_registry",installer_payload=(result.get("deps") or {}).get("installer_payload"),
                    declared_entry_scan=evidence.get("declared_entry_scan"),product_code=evidence["product_code"],product_name=evidence["product_name"],
                    framework_sdk=evidence.get("framework_sdk"),msbuild_tools=evidence.get("msbuild_tools"),
                    products=evidence.get("products"),architecture_exclusions=evidence.get("architecture_exclusions"),
                    installed_files=evidence["installed_files"],runtime_file_repair=evidence.get("runtime_file_repair"),
                    verified_key_files=evidence.get("verified_key_files"),verified_registry_files=evidence.get("verified_registry_files"),
                    verified_payload_files=evidence.get("verified_payload_files"),installer_exit=evidence.get("installer_native_exit_code"),
                    restart_completed=evidence.get("installer_execution")=="restart_completed",
                    installer_path="exeharbor",win_version=result["plan"]["win_version"])
    if result.get("status") != "installed":
        raise ValueError("fresh install returned "+str(result.get("status")))
    entry = Path(result["entry"])
    with entry.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    application_windows = (result.get("deps") or {}).get("application_windows")
    planned_application_windows = result["plan"].get("application_windows")
    if planned_application_windows and (application_windows != planned_application_windows
            or digest != planned_application_windows.get("entry_sha256")):
        raise ValueError("application_windows_configuration_unverified")
    installer = info.get("plan", {}).get("installer")
    matched_input = digest == expected_hash and installer == "none"
    # The corpus inventory consists of installers. A copied input running from the
    # portable directory only proves that the bootstrapper itself can be launched.
    if matched_input:
        raise ValueError("installer_payload_unverified")
    # A real installer may place an identical copy of itself in the prefix.
    # The backend only returns that entry after discovering an installed file.
    installed_payload = digest != expected_hash or installer not in (None, "", "none", "pyinstaller")
    flags = ["--require-login"] if login else []
    try:
        ready = cli("run", "--exact", "--verify-window", *flags, result["appid"])
    except ValueError:
        # Discover delegated GUI processes without accepting unrelated windows in the prefix.
        _, tree, _ = execute(["xwininfo", "-root", "-tree"], 5)
        info=dict(entry=entry.name,entry_sha256=digest,installed_payload=installed_payload,
                  windows=[line.strip()[:250] for line in tree.splitlines() if '"' in line][:24])
        prefix=Path(result["container_path"])
        location = wine_crash_location(prefix)
        if not location and '"winedbg.exe"' in tree.lower():
            env=dict(os.environ,WINEPREFIX=str(prefix))
            probe="/stage/probes/window-probe-x64.exe" if result["plan"].get("arch")!="x86" else "/stage/probes/window-probe-x86.exe"
            try:
                debugger=subprocess.run(["/opt/wine/bin/wine",probe,"--wine-crash-details"],
                                        env=env,capture_output=True,timeout=10)
                if debugger.returncode==0:
                    for _ in range(12):
                        time.sleep(.5)
                        location=wine_crash_location(prefix)
                        if location:
                            break
            except subprocess.TimeoutExpired:
                pass
        if location:
            info.update(location)
        (Path("/work")/"failure-context.json").write_text(json.dumps(info))
        raise
    mode = ready.get("mode")
    if mode=="login":
        controls=ready.get("window") or {}
        if not controls.get("editable") or not (controls.get("server") or controls.get("account") and controls.get("password")):
            raise ValueError("login_controls_unverified")
    if mode not in (("login",) if login else ("main", "login", "console", "background")):
        raise ValueError("unexpected readiness evidence "+str(ready)[:1200])
    visual_action = False
    container_log = Path("/work/state/logs/container.log")
    if wizard and container_log.is_file() and not container_log.is_symlink():
        with container_log.open("rb") as log:
            log.seek(max(0, container_log.stat().st_size - 65536))
            visual_action = b"wizard action=reviewed_visual_install" in log.read().splitlines()
    return dict(mode=mode, application_windows=application_windows, reviewed_visual_install=True if visual_action else None,
                selected_startup_data=ready.get("selected_startup_data"),
                reviewed_startup_guide_steps=ready.get("reviewed_startup_guide_steps"),
                installer_payload=(result.get("deps") or {}).get("installer_payload"),
                runtime_verbs=(result.get("deps") or {}).get("verbs",[]),
                bootstrap_environment=(result.get("deps") or {}).get("bootstrap_environment"), entry=entry.name, entry_sha256=digest, java_jar_sha256=ready.get("java_jar_sha256"), window=ready.get("window"),
                registered_process=ready.get("registered_process"), registration=ready.get("registration"), service=ready.get("service"), browser_route=ready.get("browser_route"), registrations=ready.get("installed_records", []), installer=info.get("plan", {}).get("installer"),
                console=ready.get("console_probe"), installer_exit=0, win_version=result["plan"].get("win_version"))


if __name__ == "__main__":
    try:
        result = dict(ok=True, evidence=phase(Path(sys.argv[1]), sys.argv[2], sys.argv[3]=="1",
                                              json.loads(sys.argv[4]) if len(sys.argv)>4 else {}))
    except Exception as err:
        result = dict(ok=False, reason=str(err), infrastructure=isinstance(err, (RuntimeError, FileNotFoundError)))
        db = Path("/work/state/manager.db")
        if db.is_file():
            try:
                with sqlite3.connect(db.as_uri()+"?mode=ro", uri=True) as conn:
                    result["audit"] = [dict(action=a, detail=d) for a,d in conn.execute(
                        "select action,detail_json from audit where result='failed' order by id desc limit 5")]
            except sqlite3.Error:
                pass
        context = Path("/work/failure-context.json")
        if context.is_file() and not context.is_symlink() and context.stat().st_size < 16384:
            result["launch_context"] = json.loads(context.read_text())
        logs = {}
        for name in ("launch.log", "install.log", "container.log"):
            path = Path("/work/state/logs")/name
            if path.is_file() and not path.is_symlink():
                with path.open("rb") as f:
                    size = path.stat().st_size
                    head = f.read(2200)
                    if size > 4400:
                        f.seek(-2200, os.SEEK_END)
                        head += b"\n[... truncated ...]\n"
                    logs[name] = (head + f.read(2200)).decode(errors="replace")
        if logs:
            result["logs"] = logs
    result["installer_license_authorized"]=license_authorized(sys.argv[2])
    print(json.dumps(result, ensure_ascii=True))
