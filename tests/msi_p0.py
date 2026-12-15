"""Build two x64 MSI packages and test trial and formal login acceptance in Wine."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys


def main(work, backend):
    fixtures = Path(__file__).parent / "fixtures/p0"
    shutil.copyfile(fixtures / "restart.wxs", work / "restart.wxs")
    subprocess.run(["x86_64-w64-mingw32-gcc", "-Os", "-DLOGIN_FIELDS", "-mwindows",
                    fixtures / "program.c", "-o", work / "RestartLogin.exe"], check=True)
    normal = work / "normal.msi"
    restart = work / "Restart Login with spaces.msi"
    subprocess.run(["wixl", "-a", "x64", "-o", normal, "restart.wxs"], cwd=work, check=True)
    shutil.copyfile(normal, restart)
    subprocess.run(["msibuild", restart, "-q", "INSERT INTO InstallExecuteSequence "
                    "(Action, `Condition`, Sequence) VALUES ('ScheduleReboot', 'NOT Installed', 6600)"],
                   check=True)
    for package, code in ((normal, 0), (restart, 3010)):
        state = work / f"state-{code}"
        desktop = work / f"desktop-{code}"
        desktop.mkdir()
        env = dict(os.environ, EXE_MANAGER_HOME=str(state), XDG_DESKTOP_DIR=str(desktop))
        completed = subprocess.run([backend, "--json", "install", "--yes", "--no-deps", "--preinstall",
                                    "--require-login", "--no-rea", "--timeout", "90", "--", package],
                                   capture_output=True, text=True, env=env, timeout=300)
        assert completed.returncode == 0, completed.stderr
        result = json.loads(completed.stdout)
        assert result["status"] == "installed" and result["preinstall"]["status"] == "ok"
        assert result["preinstall"]["installer_native_exit_code"] == code
        assert result["launch_verified"] and result["window_verified"]
        entry = Path(result["entry"])
        assert entry.is_file() and entry.name == "RestartLogin.exe"
        assert Path(result["desktop_file"]).is_file()
        task = result["install_task_id"]
        assert task
        with sqlite3.connect(state / "manager.db") as db:
            stages = db.execute("SELECT stage,outcome FROM attempts WHERE task_id=? ORDER BY id", (task,))
            assert stages.fetchall() == [("trial", "passed"), ("formal", "passed")]
            [(proof,)] = db.execute("SELECT detail_json FROM audit WHERE action='app.window' AND result='ok'")
            readiness = json.loads(proof)["readiness"]
            assert readiness["mode"] == "login" and readiness["installed_records"]
            assert readiness["installer_native_exit_code"] == code
        restarts = (state / "logs/container.log").read_text().count("Windows Installer exit=3010, completing prefix restart")
        assert restarts == (2 if code else 0), restarts
        print(f"MSI passed: {code}, trial + formal + login, task {task}", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
