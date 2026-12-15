"""Install and load two user-selected local dependencies through the native wizard."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from desktop_p0 import Atspi, accessible, click, wait_for
from management_p1 import titled_windows


def compile_c(folder, name, source, args=()):
    source_path = folder / (name + ".c")
    source_path.write_text(source)
    path = folder / name
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", *args, str(source_path), "-o", str(path)],
                   check=True)
    return path


def build_fixtures(folder):
    folder.mkdir()
    fixture = Path(__file__).parent / "fixtures/p0"
    program = (fixture / "program.c").read_text().replace("int main(void) {", r'''
int main(void) {
    typedef int (*marker_fn)(void);
    HMODULE dependency = LoadLibraryW(L"Harbor Widget.dll");
    if (!dependency || GetFileAttributesW(L"C:\\ExeHarbor Runtime.ready") == INVALID_FILE_ATTRIBUTES)
        return 20;
    marker_fn marker = (marker_fn)GetProcAddress(dependency, "marker");
    if (!marker || marker() != 49)
        return 21;
''')
    compile_c(folder, "payload.exe", program, ("-mwindows",))
    library = compile_c(folder, "Harbor Widget.dll",
                        "__declspec(dllexport) int marker(void) { return 49; }",
                        ("-shared",))
    compile_c(folder, "runtime-helper.exe", "int main(void) { return 0; }", ("-mwindows",))
    failed = compile_c(folder, "Bad Runtime.exe", "int main(void) { return 17; }", ("-mwindows",))
    (folder / "setup.nsi").write_text((fixture / "setup.nsi").read_text())
    (folder / "runtime.nsi").write_text(r'''
Unicode true
Name "Harbor Runtime"
OutFile "Harbor Runtime Setup.exe"
RequestExecutionLevel user
Section
    SetOutPath "$PROGRAMFILES\AAA Runtime Helper"
    File /oname=HarborSample.exe "runtime-helper.exe"
    FileOpen $0 "C:\ExeHarbor Runtime.ready" w
    FileWrite $0 "ready"
    FileClose $0
SectionEnd
''')
    for script in ("setup.nsi", "runtime.nsi"):
        subprocess.run(["makensis", "-V2", script], cwd=folder, check=True)
    return folder / "安装 P0 Setup.exe", library, folder / "Harbor Runtime Setup.exe", failed


def press(names):
    if isinstance(names, str):
        names = {names}
    item = wait_for(", ".join(sorted(names)), lambda: accessible(
        names, app_name="exeharbor", role=Atspi.Role.PUSH_BUTTON), timeout=25)
    click(item)


def window(title):
    return wait_for(title, lambda: titled_windows(r"^exeharbor$", title), timeout=20)[0]


def close_dialog(title):
    subprocess.run(["xdotool", "windowactivate", "--sync", window(title), "key", "Escape"], check=True)
    wait_for(title + " closed", lambda: not titled_windows(r"^exeharbor$", title))


def select_file(path):
    title = "选择本地 DLL 或运行库安装包"
    press("添加本地依赖…")
    subprocess.run(["xdotool", "windowactivate", "--sync", window(title)], check=True)
    item = wait_for(path.name, lambda: accessible({path.name}, app_name="exeharbor"))
    click(item)
    press({"Open", "打开", "打开(O)"})
    wait_for("file chooser closed", lambda: not titled_windows(r"^exeharbor$", title))


def main(work, deployment):
    sample, library, runtime, failure = build_fixtures(work / "samples")
    backend = deployment / "libexec/exeharbor/scripts/exe-manager"
    app = deployment / "bin/exeharbor"
    state = Path(os.environ["EXE_MANAGER_HOME"])

    def command(*args):
        return json.loads(subprocess.check_output([backend, "--json", *args], timeout=45))

    def audited(action):
        with sqlite3.connect((state / "manager.db").as_uri() + "?mode=ro", uri=True) as db:
            rows = db.execute("SELECT result, detail_json FROM audit WHERE action=? ORDER BY id",
                              (action,)).fetchall()
        return [(status, json.loads(payload)) for status, payload in rows]

    rejected = command("inspect-dependencies", "--", str(failure))[0]
    rejected["args"] = ["/S"]
    result = subprocess.run([backend, "--json", "install", "--yes", "--no-deps", "--no-launch",
                             "--local-dependencies-stdin", "--", str(sample)],
                            input=json.dumps([rejected]), text=True, capture_output=True, timeout=140)
    assert result.returncode == 1 and "退出码 17" in result.stderr, result
    assert command("list") == [] and not list((state / "containers").rglob("system.reg"))
    [(status, failed)] = audited("deps.custom.install")
    assert status == "failed" and failed["phase"] == "install" and failed["exit_code"] == 17, failed
    [(install_status, install_failure)] = audited("app.install")
    assert install_status == "failed" and "退出码 17" in install_failure["error"], install_failure
    print("Local dependencies passed: a real failing runtime rolled back its new Wine prefix.", flush=True)

    key = command("key", "init")["key"]
    subprocess.run([backend, "key", "verify"], input=key + "\n", text=True, check=True)
    Atspi.init()
    subprocess.Popen([app, sample], env=dict(os.environ, QT_QPA_PLATFORMTHEME="generic"))
    # Removing an unapproved interactive runtime must restore the trial option.
    trial_label = "先在独立 Wine 沙箱中试装验证（推荐）"

    def trial_checkbox():
        return accessible({trial_label}, app_name="exeharbor", role=Atspi.Role.CHECK_BOX)

    def interactive_runtime():
        return accessible({"交互运行库将在正式安装时运行，跳过试装"},
                          app_name="exeharbor", role=Atspi.Role.CHECK_BOX,
                          require_sensitive=False)

    approvals = len(audited("deps.custom.approve"))
    select_file(runtime)
    interactive = wait_for("interactive runtime suspends trial", interactive_runtime)
    assert not interactive.get_state_set().contains(Atspi.StateType.SENSITIVE)
    press("移除依赖")
    wait_for("trial restored after removal", trial_checkbox)
    assert len(audited("deps.custom.approve")) == approvals
    assert not accessible({"设置安装参数…"}, app_name="exeharbor", role=Atspi.Role.PUSH_BUTTON)
    select_file(runtime)
    press("设置安装参数…")
    window("运行库安装参数")
    subprocess.run(["xdotool", "type", "--clearmodifiers", "/discard"], check=True)
    close_dialog("运行库安装参数")
    wait_for("canceled edit keeps interactive runtime", interactive_runtime)
    press("设置安装参数…")
    parameters = window("运行库安装参数")
    subprocess.run(["xdotool", "windowactivate", "--sync", parameters], check=True)
    subprocess.run(["xdotool", "type", "--clearmodifiers", "/S"], check=True)
    press({"OK", "确定", "确定(O)"})
    wait_for("parameter editor closed", lambda: not titled_windows(r"^exeharbor$", "运行库安装参数"))
    select_file(library)
    trial = wait_for("silent trial available", trial_checkbox)
    assert trial.get_state_set().contains(Atspi.StateType.CHECKED)
    assert not accessible({"设置安装参数…"}, app_name="exeharbor", role=Atspi.Role.PUSH_BUTTON)
    press("开始安装")
    close_dialog("确认本地依赖")
    assert len(audited("deps.custom.approve")) == approvals
    assert command("list") == []
    assert wait_for("trial preserved after cancel", trial_checkbox).get_state_set().contains(Atspi.StateType.CHECKED)

    press("开始安装")
    press("确认安装")
    wait_for("Windows fixture loaded the DLL and read the runtime marker",
             lambda: titled_windows(r"^harborsample\.exe$", "ExeHarbor P0 Windows fixture"), timeout=220)
    window("完成")
    [installed] = command("list")
    entry = Path(installed["entry"])
    assert entry.parent.name == "ExeHarbor P0", entry
    drive = next(path for path in entry.parents if path.name == "drive_c")
    assert (drive / "ExeHarbor Runtime.ready").read_text() == "ready"
    assert (drive / "ExeHarbor P0 launches.txt").read_text().splitlines() == ["started"]
    assert (entry.parent / library.name).read_bytes() == library.read_bytes()
    # A 32-bit installer in WoW64 writes to Program Files (x86).
    [helper] = drive.glob("Program Files*/AAA Runtime Helper/HarborSample.exe")
    assert helper.is_file() and not (helper.parent / library.name).exists()

    successes = [detail for status, detail in audited("deps.custom.install") if status == "ok"]
    assert [(item["phase"], item["name"], item["status"]) for item in successes] == [
        ("trial", runtime.name, "installed"), ("trial", library.name, "copied"),
        ("install", runtime.name, "installed"), ("install", library.name, "copied"),
    ], successes
    assert successes[2]["exit_code"] == 0 and successes[2]["args"] == ["/S"]
    assert successes[3]["destination"] == str(entry.parent / library.name)
    assert not Path(successes[0]["prefix"]).exists()
    with sqlite3.connect((state / "manager.db").as_uri() + "?mode=ro", uri=True) as db:
        artifacts = {sha: Path(path) for sha, path in db.execute("SELECT sha256, local_path FROM dep_artifacts")}
        assert db.execute("SELECT result FROM preinstalls").fetchall() == [("ok",)]
    for source in (library, runtime, failure):
        sha = hashlib.sha256(source.read_bytes()).hexdigest()
        assert artifacts[sha].read_bytes() == source.read_bytes()
    assert len(artifacts) == 3
    print("Local dependencies passed: Qt remove/re-add, cancel edit and approval, trial, install, DLL load and audit.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
