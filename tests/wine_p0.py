"""Run the NSIS reinstall and target configuration checks inside the given test directory."""

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys


def verify_interactive_wizard(run_directory: Path, backend: str, fixture: Path, env: dict) -> None:
    work = run_directory / "wizard-fixture"
    work.mkdir()
    shutil.copyfile(fixture / "setup.nsi", work / "setup.nsi")
    state = run_directory / "state" / "wizard"
    env = dict(env, EXE_MANAGER_HOME=str(state), XDG_DESKTOP_DIR=str(work / "desktop"))
    Path(env["XDG_DESKTOP_DIR"]).mkdir()

    def run_install(login: bool, has_options: bool = False):
        sample = "确认选项 Setup.exe" if has_options else f"{'Login' if login else 'Main'} Setup.exe"
        gcc = ["i686-w64-mingw32-gcc", "-Os", "-mwindows"]
        if login:
            gcc.append("-DLOGIN_FIELDS")
        subprocess.run([*gcc, str(fixture / "program.c"), "-o", str(work / "payload.exe")], check=True)
        nsis = ["makensis", "-V2", "-DWIZARD", "-DREGISTER_APP", f"-DOUTPUT={sample}"]
        if has_options:
            nsis.append("-DWIZARD_OPTIONS")
        subprocess.run([*nsis, "setup.nsi"], cwd=work, check=True)
        return subprocess.run([backend, "--json", "install", "--yes", "--no-deps", "--interactive",
                               "--force-installer", "--auto-wizard", "--require-login", "--timeout",
                               "10" if has_options else "35",
                               "--", str(work / sample)], env=env, capture_output=True, text=True, timeout=210)

    main_only = run_install(False)
    assert main_only.returncode == 1 and "未验证登录所需的输入控件" in main_only.stderr, main_only
    assert not list(Path(env["XDG_DESKTOP_DIR"]).glob("*.desktop"))
    with sqlite3.connect(state / "manager.db") as db:
        assert db.execute("SELECT count(*) FROM apps").fetchone() == (0,)

    login = run_install(True)
    assert login.returncode == 0, login
    result = json.loads(login.stdout)
    assert result["window_verified"] and Path(result["desktop_file"]).is_file(), result
    with sqlite3.connect(state / "manager.db") as db:
        [(proof,)] = db.execute("SELECT detail_json FROM audit WHERE action='app.window'").fetchall()
        assert json.loads(proof)["readiness"]["mode"] == "login", proof
    logs = state / "logs" / "container.log"
    log = logs.read_text()
    for action in ("next", "install", "finish"):
        assert log.count(f"wizard action={action}") >= 2, log[-2400:]
    # The successful login leaves its application running. Use an independent
    # prefix so the options case exercises the wizard, not the shared-app lock.
    state = run_directory / "state" / "wizard-options"
    env["EXE_MANAGER_HOME"] = str(state)
    options = run_install(False, has_options=True)
    paused = (state / "logs" / "container.log").read_text()
    assert options.returncode == 1 and "等待确认安装选项" in options.stderr, options
    assert "wizard paused=manual_input" in paused and "wizard action=install" not in paused, paused
    print("Interactive wizard passed: automated navigation, manual options, and strict login verification.")


def main(run_directory: Path, backend: str) -> None:
    fixture = Path(__file__).parent / "fixtures/p0"
    work = run_directory / "fixture"
    work.mkdir()
    shutil.copyfile(fixture / "setup.nsi", work / "setup.nsi")
    subprocess.run(["i686-w64-mingw32-gcc", "-Os", "-mwindows", str(fixture / "program.c"),
                    "-o", str(work / "payload.exe")], check=True)
    subprocess.run(["makensis", "-V2", "setup.nsi"], cwd=work, check=True)
    sample = work / "安装 P0 Setup.exe"
    env = dict(os.environ, EXE_MANAGER_WIN_VERSION="win10",
               EXE_MANAGER_WIN7_X86="0", EXE_MANAGER_REA=str(work / "rea-disabled"))

    def execute(*args: str):
        return json.loads(subprocess.check_output([backend, "--json", *args], env=env))

    install_options = ("install", "--yes", "--preinstall", "--no-launch", "--no-deps",
                       "--", str(sample))
    first = execute(*install_options)
    assert first["status"] == "installed", first
    assert first["preinstall"]["status"] == "ok", first
    assert first["plan"]["win_version"] == "win10", first
    assert Path(first["entry"]).is_file(), first
    execute("uninstall", "--yes", "--purge", first["appid"])

    repeated = execute(*install_options)
    assert repeated["preinstall"]["status"] == "reused", repeated
    assert Path(repeated["entry"]).is_file(), repeated
    execute("uninstall", "--yes", "--purge", repeated["appid"])

    alternate = env.get("EXEHARBOR_TEST_ALT_WINE_BIN")
    if alternate:
        original_version = subprocess.check_output(["wine", "--version"], env=env, text=True).strip()
        original_path = env["PATH"]
        original_bundle = env.get("EXEHARBOR_BUNDLED_WINE")
        env["PATH"] = alternate + os.pathsep + original_path
        env["EXEHARBOR_BUNDLED_WINE"] = str(Path(alternate).resolve().parent)
        alternate_version = subprocess.check_output(["wine", "--version"], env=env, text=True).strip()
        assert alternate_version != original_version, alternate_version
        assert execute("wine-runtime", "status")["version"] == alternate_version
        upgraded = execute(*install_options)
        assert upgraded["status"] == "installed" and upgraded["appid"] == first["appid"], upgraded
        assert upgraded["plan"]["win_version"] == "win10", upgraded
        assert upgraded["preinstall"]["status"] == "ok", upgraded
        assert Path(upgraded["entry"]).is_file(), upgraded
        execute("uninstall", "--yes", "--purge", upgraded["appid"])
        repeated_upgrade = execute(*install_options)
        assert repeated_upgrade["preinstall"]["status"] == "reused", repeated_upgrade
        execute("uninstall", "--yes", "--purge", repeated_upgrade["appid"])
        env["PATH"] = original_path
        if original_bundle is None:
            del env["EXEHARBOR_BUNDLED_WINE"]
        else:
            env["EXEHARBOR_BUNDLED_WINE"] = original_bundle
        print("Wine version change passed: %s -> %s." % (original_version, alternate_version))

    env["EXE_MANAGER_WIN_VERSION"] = "win7"
    changed = execute(*install_options)
    assert changed["preinstall"]["status"] == "ok", changed
    assert changed["plan"]["win_version"] == "win7", changed
    assert changed["appid"] == first["appid"], changed
    assert changed["container_path"] != first["container_path"], changed
    assert Path(changed["entry"]).is_file(), changed
    print("Wine passed: fresh trial, reusable trial, and fresh trial for a changed Windows target.")
    verify_interactive_wizard(run_directory, backend, fixture, env)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
