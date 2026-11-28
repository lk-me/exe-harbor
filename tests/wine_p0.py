"""Run the NSIS reinstall and target configuration checks inside the given test directory."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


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

    env["EXE_MANAGER_WIN_VERSION"] = "win7"
    changed = execute(*install_options)
    assert changed["preinstall"]["status"] == "ok", changed
    assert changed["plan"]["win_version"] == "win7", changed
    assert changed["appid"] == first["appid"], changed
    assert changed["container_path"] != first["container_path"], changed
    assert Path(changed["entry"]).is_file(), changed
    print("Wine passed: fresh trial, reusable trial, and fresh trial for a changed Windows target.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
