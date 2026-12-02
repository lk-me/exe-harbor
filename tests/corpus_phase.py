"""Run one disposable installation inside the corpus runner's isolated Wine guest."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile


def execute(args, timeout, data=None):
    result = subprocess.run(args, timeout=timeout, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.returncode, result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")


def cli(*args, data=None):
    status, output, error = execute(["/stage/scripts/exe-manager", "--home", "/work/state",
                                    "--json", *args], 600, data=data)
    if status:
        raise ValueError(error.strip()[-2200:] or output.strip()[-2200:] or f"backend exit {status}")
    return json.loads(output)


def msi_properties(source):
    if source.suffix.lower() != ".msi":
        return {}
    status, table, _ = execute(["msiinfo", "export", str(source), "Property"], 30)
    if status:
        return {}
    return dict(line.split("\t", 1) for line in table.splitlines()[3:] if "\t" in line)


def component(source):
    props = msi_properties(source)
    guid = props.get("ProductCode", "")
    if not re.fullmatch(r"\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}", guid) or not props.get("ProductName"):
        return None
    status, files, _ = execute(["msiinfo", "export", str(source), "File"], 30)
    rows = files.splitlines()[3:]
    if status or not rows or any(re.search(r"\.(exe|com|bat|cmd|lnk)(?:\t|\||$)", line, re.I) for line in rows):
        return None
    status, tables, _ = execute(["msiinfo", "tables", str(source)], 30)
    if status:
        return None
    if "Shortcut" in tables.splitlines():
        status, links, _ = execute(["msiinfo", "export", str(source), "Shortcut"], 30)
        if status or links.splitlines()[3:]:
            return None
    filenames = {fields[2].split("|")[-1].casefold() for line in rows
                 if len(fields := line.split("\t")) >= 3}
    if not filenames:
        return None
    return guid, props["ProductName"], filenames


def verify_component(source, identity):
    prefix = Path("/work/component")
    env = dict(os.environ, WINEPREFIX=str(prefix), PATH="/opt/wine/bin:"+os.environ["PATH"])
    def wine(*args, boot=False, msi=False):
        environment = env.copy()
        if boot:
            environment["WINEDLLOVERRIDES"] += ";mscoree,mshtml="
        # Wine children may inherit stderr after wineboot exits. Do not wait for pipe EOF.
        with tempfile.TemporaryFile() as log:
            p = subprocess.run(args, env=environment, stdout=log, stderr=log, timeout=360)
            log.seek(max(0, log.tell()-1600))
            tail = log.read().decode(errors="replace")
            if msi:
                native = re.search(r"exeharbor msiexec exit=(\d+)",tail)
                if not native:
                    raise ValueError("MSI wrapper did not report native exit status: "+tail)
                code = int(native.group(1))
                if code in (0,1641,3010):
                    return code
                raise ValueError(f"MSI native exit {code}: {tail}")
            if p.returncode:
                raise ValueError(f"{Path(args[0]).name} exit {p.returncode}: {tail}")
    wine("/opt/wine/bin/wineboot", "--init", boot=True)
    wine("/opt/wine/bin/wineserver", "-w")
    wine("/opt/wine/bin/wine", "winecfg", "-v", "win7")
    guid, name, filenames = identity
    drive = prefix/"drive_c"
    def inventory():
        installed = {}
        executables = set()
        for folder, _, items in os.walk(drive, followlinks=False):
            for item in items:
                path = Path(folder)/item
                if path.is_symlink():
                    continue
                if path.suffix.casefold()==".exe":
                    executables.add(path)
                if item.casefold() in filenames:
                    installed[path] = path.stat().st_size
        return installed, executables
    before, existing_exes = inventory()
    native = wine("/opt/wine/bin/wine", "/stage/probes/window-probe-x64.exe", "--run-msi", "Z:"+str(source).replace("/", "\\"), "/qn",
         "/norestart", "/L*v", r"Z:\work\msi.log", msi=True)
    if native in (1641,3010):
        wine("/opt/wine/bin/wineboot", "--restart")
    wine("/opt/wine/bin/wineserver", "-w")
    installed, exes = inventory()
    if exes-existing_exes:
        raise ValueError("component installed executable payload; startup verification required")
    changed = sorted(str(p.relative_to(drive)) for p,size in installed.items()
                     if size and before.get(p)!=size and not str(p.relative_to(drive)).casefold().startswith("windows/installer/"))
    if not changed:
        raise ValueError("no installed file from original MSI File table found")
    for view in ("32", "64"):
        p = subprocess.run(["/opt/wine/bin/wine", "reg", "query",
                            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall"+"\\"+guid,
                            "/v", "DisplayName", "/reg:"+view], env=env, capture_output=True, timeout=25)
        for encoding in ("utf-8", "utf-16le", "cp1252"):
            output = p.stdout.decode(encoding, errors="replace")
            matches = re.findall(r"DisplayName\s+REG_SZ\s+([^\r\n]+)", output, re.I)
            if p.returncode == 0 and any(item.strip().casefold() == name.casefold() for item in matches):
                return dict(mode="component_registry", product_code=guid.upper(), product_name=name,
                            registry_view=view, installed_files=changed[:12], installer_exit=native,
                            restart_completed=native in (1641,3010))
    raise ValueError("MSI ProductCode and DisplayName were not registered")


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
    info = cli("prepare", str(source))
    headless = None if login else component(source)
    if headless:
        evidence = verify_component(source, headless)
        evidence["installer_path"] = "native_msiexec_component"
        return evidence
    repair_args = ["--retry-offline-stdin"] if repair else []
    payload = json.dumps({"sha256": expected_hash, "startup_evidence": repair}).encode() if repair else None
    result = cli("install", "--yes", "--expected-sha", expected_hash, "--timeout", "300",
                 "--no-launch", *repair_args, str(source), data=payload)
    if result.get("status") != "installed":
        raise ValueError("fresh install returned "+str(result.get("status")))
    flags = ["--require-login"] if login else []
    try:
        ready = cli("run", "--exact", "--verify-window", *flags, result["appid"])
    except ValueError:
        # Discover delegated GUI processes without accepting unrelated windows in the prefix.
        _, tree, _ = execute(["xwininfo", "-root", "-tree"], 5)
        info=dict(entry=Path(result["entry"]).name,
                  windows=[line.strip()[:250] for line in tree.splitlines() if '"' in line][:24])
        (Path("/work")/"failure-context.json").write_text(json.dumps(info))
        raise
    mode = ready.get("mode")
    if mode not in (("login",) if login else ("main", "login", "console", "background")):
        raise ValueError("unexpected readiness evidence "+str(ready)[:1200])
    entry = Path(result["entry"])
    with entry.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return dict(mode=mode, entry=entry.name, entry_sha256=digest, window=ready.get("window"),
                registered_process=ready.get("registered_process"), registrations=ready.get("installed_records", []), installer=info.get("plan", {}).get("installer"),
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
                    result["audit"] = [dict(action=a, detail=d[:4000]) for a,d in conn.execute(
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
                    f.seek(max(0, path.stat().st_size-2200))
                    logs[name] = f.read(2200).decode(errors="replace")
        if logs:
            result["logs"] = logs
    print(json.dumps(result, ensure_ascii=True))
