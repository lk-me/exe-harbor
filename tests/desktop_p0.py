"""Drive Dolphin and ExeHarbor on a private X11 session."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib

from gui_p0 import find_window


def wait_for(description, check, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = check()
        except GLib.Error:
            value = None
        if value:
            return value
        time.sleep(0.25)
    raise AssertionError("Timed out waiting for " + description)


def accessible(names, *, app_name, role=None, require_sensitive=True):
    desktop = Atspi.get_desktop(0)
    nodes = [desktop.get_child_at_index(i) for i in range(desktop.get_child_count())]
    nodes = [node for node in nodes if node and node.get_name().lower() == app_name]
    while nodes:
        node = nodes.pop()
        state = node.get_state_set()
        if (node.get_name() in names and (role is None or node.get_role() == role)
                and state.contains(Atspi.StateType.SHOWING)
                and (not require_sensitive or state.contains(Atspi.StateType.SENSITIVE))):
            return node
        nodes.extend(child for index in range(node.get_child_count())
                     if (child := node.get_child_at_index(index)) is not None)
    return None


def click(item, repeat=1):
    rect = item.get_component_iface().get_extents(Atspi.CoordType.SCREEN)
    assert rect.width > 0 and rect.height > 0, item.get_name()
    subprocess.run(["xdotool", "mousemove", str(rect.x + rect.width // 2),
                    str(rect.y + rect.height // 2), "click", "--repeat", str(repeat),
                    "--delay", "85", "1"], check=True)


def build_fixture(run_directory, nsis_options=(), compiler_options=()):
    sources = Path(__file__).parent / "fixtures/p0"
    work = run_directory / "fixture-build"
    work.mkdir()
    folder = run_directory / "安装 测试"
    folder.mkdir()
    shutil.copyfile(sources / "setup.nsi", work / "setup.nsi")
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", "-mwindows", *compiler_options, str(sources / "program.c"),
                    "-o", str(work / "payload.exe")], check=True)
    subprocess.run(["makensis", "-V2", *nsis_options, "setup.nsi"], cwd=work, check=True)
    sample = folder / "安装 P0 Setup.exe"
    shutil.move(work / sample.name, sample)
    return sample


def verify_installation(db_path, digest, model, run_directory):
    with sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True) as db:
        analyses = db.execute(
            "SELECT backend, model, result_json FROM analyses JOIN binaries "
            "ON analyses.binary_id = binaries.id WHERE binaries.sha256 = ?", (digest,)
        ).fetchall()
        trials = db.execute(
            "SELECT result, diff_json FROM preinstalls JOIN binaries "
            "ON preinstalls.binary_id = binaries.id WHERE binaries.sha256 = ?", (digest,)
        ).fetchall()
        installed = db.execute(
            "SELECT entry, desktop_file FROM apps WHERE exe_sha256 = ?", (digest,)
        ).fetchall()
    assert len(analyses) == len(trials) == len(installed) == 1, (analyses, trials, installed)
    engine, stored_model, result = analyses[0]
    if model:
        assert engine == "rea+rules+ollama" and stored_model == model, analyses
        expected_evidence = {"rea:json", "rea:pe-imports", "ollama:dependency-suggestions"}
        assert expected_evidence.issubset(json.loads(result)["evidence"]), result
    else:
        assert engine == "rules" and not stored_model, analyses
    assert trials[0][0] == "ok" and "HarborSample.exe" in trials[0][1], trials
    entry, shortcut = map(Path, installed[0])
    assert entry.is_relative_to(run_directory) and entry.is_file(), entry
    assert shortcut.is_relative_to(run_directory) and shortcut.is_file(), shortcut
    from_drive = next(path for path in entry.parents if path.name == "drive_c")
    marker = from_drive / "ExeHarbor P0 launches.txt"
    return marker


def main(run_directory, prefix, model):
    backend = prefix / "libexec/exeharbor/scripts/exe-manager"
    sample = build_fixture(run_directory)
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    db_path = Path(os.environ["EXE_MANAGER_HOME"]) / "manager.db"
    subprocess.run([str(prefix / "bin/exeharbor"), "--register-mime"], check=True)
    mime = subprocess.check_output(["xdg-mime", "query", "filetype", str(sample)], text=True).strip()
    handler = subprocess.check_output(["xdg-mime", "query", "default", mime], text=True).strip()
    assert handler == "exe-manager.desktop", (mime, handler)
    key = json.loads(subprocess.check_output([str(backend), "--json", "key", "init"]))["key"]

    Atspi.init()
    subprocess.Popen(["dolphin", "--new-window", str(sample.parent)])
    dolphin = wait_for("Dolphin", lambda: subprocess.run(
        ["xdotool", "search", "--onlyvisible", "--class", "^dolphin$"],
        capture_output=True, text=True
    ).stdout.split())
    subprocess.run(["xdotool", "windowactivate", "--sync", dolphin[0]], check=True)
    item = wait_for("the EXE in Dolphin", lambda: accessible({sample.name}, app_name="dolphin"))
    click(item, repeat=2)
    print("Double-clicked the EXE in Dolphin.", flush=True)

    def open_prompt():
        first_run = find_window("^首次启动")
        if first_run:
            return first_run[0]
        question = accessible({"Execute", "Run", "执行"}, app_name="dolphin",
                              role=Atspi.Role.PUSH_BUTTON)
        if question:
            click(question)
        return None

    first_run = wait_for("ExeHarbor first launch", open_prompt)
    subprocess.run(["xdotool", "windowfocus", first_run], check=True)
    subprocess.run(["xdotool", "-"], input="type -- " + key + "\n", text=True, check=True)
    subprocess.run(["xdotool", "key", "Return"], check=True)

    button = wait_for("the analyzed install plan",
                      lambda: accessible({"开始安装"}, app_name="exeharbor",
                                         role=Atspi.Role.PUSH_BUTTON), timeout=420)

    def control(label, role=None):
        return wait_for(label, lambda: accessible({label}, app_name="exeharbor", role=role))

    click(control("查看详细分析计划 ▸", Atspi.Role.PUSH_BUTTON))
    detail = Atspi.Text.get_text(control("安装计划"), 0, -1)
    assert str(sample) in detail and digest in detail
    assert "nsis" in detail.lower()
    click(control("收起详细分析计划 ▾", Atspi.Role.PUSH_BUTTON))
    wait_for("details collapsed", lambda: not accessible({"安装计划"}, app_name="exeharbor"))
    for label in ("先在独立 Wine 沙箱中试装验证（推荐）", "安装完成后自动启动"):
        option = control(label, Atspi.Role.CHECK_BOX)
        assert option.get_state_set().contains(Atspi.StateType.CHECKED), label
    click(button)
    print("Verified the plan and confirmed installation with trial and launch enabled.", flush=True)

    def installed_window():
        if find_window("^失败$"):
            raise AssertionError("The installation wizard showed an error dialog.")
        return find_window("^ExeHarbor P0 Windows fixture$")

    wait_for("the installed Windows window", installed_window, timeout=240)
    marker = verify_installation(db_path, digest, model, run_directory)
    assert marker.read_text().splitlines() == ["started"], marker
    analysis = "REA/Ghidra and Ollama" if model else "native local rules"
    print(f"Desktop passed: Dolphin double-click, {analysis}, Wine trial, install and launched window.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "")
