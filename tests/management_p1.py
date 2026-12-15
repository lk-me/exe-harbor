"""Exercise native Qt app management with two installed Windows programs."""

import configparser
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from zipfile import ZipFile

from desktop_p0 import Atspi, accessible, click, wait_for


def install_sample(run_directory, name, backend):
    sources = Path(__file__).parent / "fixtures/p0"
    work = run_directory / name
    work.mkdir()
    program = (sources / "program.c").read_text().replace("ExeHarbor P0 Windows fixture", name)
    (work / "program.c").write_text(program)
    installer = (sources / "setup.nsi").read_text().replace("ExeHarbor P0", name)
    installer = installer.replace("HarborSample.exe", name.replace(" ", "") + ".exe")
    (work / "setup.nsi").write_text(installer)
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", "-mwindows", "program.c", "-o", "payload.exe"],
                   cwd=work, check=True)
    filename = name + " Setup.exe"
    subprocess.run(["makensis", "-V2", "-DOUTPUT=" + filename, "setup.nsi"], cwd=work, check=True)
    outcome = json.loads(subprocess.check_output([
        backend, "--json", "install", "--yes", "--no-launch", "--no-deps", "--", str(work / filename),
    ], timeout=180))
    assert outcome["status"] == "installed", outcome
    return outcome


def ui(names, role=None):
    if isinstance(names, str):
        names = {names}
    return wait_for(", ".join(sorted(names)),
                    lambda: accessible(names, app_name="exeharbor", role=role), timeout=35)


def press(name):
    click(ui(name, Atspi.Role.PUSH_BUTTON))


def confirm():
    press({"Yes", "是"})


def manager_focus():
    windows = wait_for("ExeHarbor", lambda: titled_windows(r"^exeharbor$", "ExeHarbor"))
    subprocess.run(["xdotool", "windowactivate", "--sync", windows[0]], check=True)


def select_app(name):
    manager_focus()
    click(ui(name))

    def selected():
        item = accessible({name}, app_name="exeharbor")
        return item and item.get_state_set().contains(Atspi.StateType.SELECTED)

    wait_for(name + " selection", selected)


def open_and_check(button, folder):
    press(button)
    wait_for("Dolphin opened " + folder, lambda: accessible(
        {folder + " — Dolphin", folder}, app_name="dolphin", role=Atspi.Role.FRAME
    ))
    manager_focus()


def wait_started(title):
    wait_for(title + " window", lambda: windows_app(title), timeout=80)


def wait_closed(title):
    wait_for(title + " closed", lambda: not windows_app(title), timeout=35)


def windows_app(title):
    return titled_windows("^" + title.replace(" ", "") + r"\.exe$", title)


def titled_windows(window_class, title):
    result = subprocess.run(["xdotool", "search", "--onlyvisible", "--class", window_class],
                            capture_output=True, text=True)
    # Qt 5 appends the application name to dialog titles on some desktops.
    titles = {title, title + " — ExeHarbor"}
    return [window for window in result.stdout.split()
            if subprocess.run(["xdotool", "getwindowname", window], capture_output=True,
                              text=True).stdout.strip() in titles]


def dismiss_dialog(title, key):
    windows = wait_for(title, lambda: titled_windows(r"^exeharbor$", title))
    subprocess.run(["xdotool", "windowactivate", "--sync", windows[0], "key", key], check=True)
    wait_for(title + " closed", lambda: not titled_windows(r"^exeharbor$", title))


def check_log_export(run_directory, state, expected_actions):
    manager_focus()
    subprocess.run(["xdotool", "key", "alt+t"], check=True)
    click(ui("审计与日志…"))
    click(ui("app.uninstall"))
    detail = Atspi.Text.get_text(ui("所选记录详情"), 0, -1)
    assert json.loads(detail)["action"] == "app.uninstall", detail
    press("刷新记录")
    ui("app.uninstall")

    chooser = "保存审计与日志 ZIP"
    press("导出日志 ZIP…")
    dismiss_dialog(chooser, "Escape")
    assert not (Path.home() / "exeharbor-logs.zip").exists()
    destination = run_directory / "harbor test logs.zip"
    press("导出日志 ZIP…")
    window = wait_for(chooser, lambda: titled_windows(r"^exeharbor$", chooser))[0]
    subprocess.run(["xdotool", "windowactivate", "--sync", window, "key", "ctrl+a"], check=True)
    subprocess.run(["xdotool", "type", "--clearmodifiers", str(destination.with_suffix(""))], check=True)
    subprocess.run(["xdotool", "key", "Return"], check=True)
    ui("已导出到 " + str(destination))
    with ZipFile(destination) as archive:
        assert set(archive.namelist()) == {"audit.json", "logs/container.log",
                                          "logs/launch.log", "logs/open.log"}
        records = json.loads(archive.read("audit.json"))
        assert [row["action"] for row in reversed(records) if row["result"] == "ok"] == expected_actions
        for name in ("container.log", "launch.log", "open.log"):
            assert archive.read("logs/" + name) == (state / "logs" / name).read_bytes()
    press("关闭")
    print("Management passed: Qt audit details, canceled export, and verified the ZIP against SQLite and Wine logs.")


def main(run_directory, deployment):
    backend = deployment / "libexec/exeharbor/scripts/exe-manager"
    app = deployment / "bin/exeharbor"

    def command(*args):
        return json.loads(subprocess.check_output([backend, "--json", *args], timeout=45))

    def rows():
        return {row["appid"]: row for row in command("list", "--status")}

    alpha = "Harbor Alpha"
    bravo = "Harbor Bravo"
    first = install_sample(run_directory, alpha, backend)
    # The next installer snapshots the shared prefix, so stop the first wineserver.
    command("stop", "--yes", first["appid"])
    second = install_sample(run_directory, bravo, backend)
    assert first["container_path"] == second["container_path"]
    first_id, second_id = first["appid"], second["appid"]
    key = command("key", "init")["key"]
    subprocess.run([backend, "key", "verify"], input=key + "\n", text=True, check=True)
    subprocess.run([app, "--register-mime"], check=True)
    associations = Path(os.environ["XDG_CONFIG_HOME"]) / "mimeapps.list"
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(associations, encoding="utf-8")
    parser["Default Applications"]["inode/directory"] = "org.kde.dolphin.desktop;"
    with associations.open("w", encoding="utf-8") as handle:
        parser.write(handle)

    Atspi.init()
    subprocess.Popen([app], env=dict(os.environ, QT_QPA_PLATFORMTHEME="generic"))
    select_app(first["name"])
    shortcut = Path(os.environ["XDG_DESKTOP_DIR"]) / Path(first["desktop_file"]).name
    assert shortcut.is_file()
    shortcut.unlink()
    press("发送到桌面")
    wait_for("desktop shortcut restored", shortcut.is_file)
    assert shortcut.read_bytes() == Path(first["desktop_file"]).read_bytes()
    open_and_check("程序目录", alpha)
    select_app(second["name"])
    open_and_check("程序目录", bravo)
    select_app(first["name"])

    press("启动")
    wait_started(alpha)
    select_app(second["name"])
    press("启动")
    wait_started(bravo)
    assert rows()[first_id]["container_running"] and rows()[second_id]["container_running"]

    select_app(first["name"])
    press("进程")
    system = ui("services.exe", Atspi.Role.TABLE_CELL)
    click(system)
    wait_for("system process selected", lambda: system.get_state_set().contains(Atspi.StateType.SELECTED))
    assert not accessible({"结束进程"}, app_name="exeharbor", role=Atspi.Role.PUSH_BUTTON)
    # Wine's process list can exceed the viewport. Keyboard selection scrolls
    # the table, unlike a mouse click on a row outside the dialog.
    target = ui("HarborAlpha.exe", Atspi.Role.TABLE_CELL)
    table = target.get_parent().get_table_iface()
    row = table.get_row_at_index(target.get_index_in_parent())
    assert row >= 0
    subprocess.run(["xdotool", "key", "ctrl+Home", *(["Down"] * row)], check=True)
    wait_for("app process selected", lambda: target.get_state_set().contains(Atspi.StateType.SELECTED))
    press("结束进程")
    confirm()
    wait_closed(alpha)
    assert windows_app(bravo)
    ui("刷新进程", Atspi.Role.PUSH_BUTTON)
    subprocess.run(["xdotool", "key", "Escape"], check=True)
    print("Management passed: opened both real folders and ended only the selected application.", flush=True)

    select_app(first["name"])
    press("启动")
    wait_started(alpha)
    manager_focus()
    press("关闭应用")
    wait_closed(alpha)
    assert windows_app(bravo)
    assert rows()[second_id]["container_running"]

    select_app(first["name"])
    press("启动")
    wait_started(alpha)
    manager_focus()
    press("关闭容器")
    confirm()
    wait_closed(alpha)
    wait_closed(bravo)
    wait_for("the shared container to stop", lambda: not rows()[first_id]["container_running"])

    select_app(second["name"])
    press("启动")
    wait_started(bravo)
    select_app(first["name"])
    press("启动")
    wait_started(alpha)
    manager_focus()
    subprocess.run(["xdotool", "key", "alt+t"], check=True)
    click(ui("关闭全部容器"))
    confirm()
    wait_closed(alpha)
    wait_closed(bravo)
    wait_for("all containers stopped", lambda: all(row["container_running"] is False for row in rows().values()))

    select_app(first["name"])
    press("卸载")
    dismiss_dialog("确认卸载 · " + first["name"], "Escape")
    assert set(rows()) == {first_id, second_id}
    assert Path(first["entry"]).is_file() and shortcut.is_file()
    press("卸载")

    def purge_checkbox(appid):
        row = rows()[appid]
        label = f"同时彻底删除所属 Wine 容器（{row['win_version']}-{row['arch']}）及其中的全部数据"
        checkbox = wait_for("Wine container deletion option", lambda: accessible(
            {label}, app_name="exeharbor", role=Atspi.Role.CHECK_BOX, require_sensitive=False))
        assert not checkbox.get_state_set().contains(Atspi.StateType.CHECKED)
        return checkbox

    assert not purge_checkbox(first_id).get_state_set().contains(Atspi.StateType.SENSITIVE)
    press("确认卸载")
    dismiss_dialog("卸载完成", "Escape")
    assert first_id not in rows() and second_id in rows()
    assert not Path(first["entry"]).parent.exists() and Path(first["container_path"]).is_dir()
    assert Path(second["entry"]).is_file() and Path(second["desktop_file"]).is_file()

    select_app(second["name"])
    press("卸载")
    purge = purge_checkbox(second_id)
    assert purge.get_state_set().contains(Atspi.StateType.SENSITIVE)
    click(purge)
    press("确认卸载")
    dismiss_dialog("卸载完成", "Escape")
    assert not rows() and not Path(second["container_path"]).exists()
    for item in (first, second):
        shortcut = Path(item["desktop_file"])
        assert not shortcut.exists() and not (Path(os.environ["XDG_DESKTOP_DIR"]) / shortcut.name).exists()
    assert (Path(os.environ["XDG_DATA_HOME"]) / "applications/exe-manager.desktop").is_file()
    for name in (alpha, bravo):
        assert (run_directory / name / (name + " Setup.exe")).is_file()
    state = Path(os.environ["EXE_MANAGER_HOME"])
    database = state / "manager.db"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as connection:
        audited = connection.execute("SELECT action FROM audit WHERE result='ok' ORDER BY id").fetchall()
    actions = [row[0] for row in audited]
    assert actions.count("app.uninstall") == 2 and "container.stop_all" in actions
    assert actions.count("container.stop") >= 2 and "process.terminate" in actions
    assert "app.stop" in actions and "app.send_desktop" in actions
    print("Management passed: stopped one/all, canceled uninstall, kept/deleted the intended prefix, and verified audit.")
    check_log_export(run_directory, state, actions)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
