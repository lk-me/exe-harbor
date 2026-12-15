"""Observe real, locally built Win32 controls and MSI metadata in private prefixes."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def check_windows(work, probe, fixtures):
    prefix = work / "prefix"
    env = dict(os.environ, WINEPREFIX=str(prefix), WINEDEBUG="-all")
    subprocess.run(["wineboot", "--init"], check=True, timeout=90, env=env)
    for feature, expected in (("LOGIN_SERVER_FIELD", "server"), ("WHITE_VIEW", "blank"),
                              ("WIZARD_ONLY", "setup"), ("LOGIN_FIELDS", "password")):
        target = prefix / "drive_c" / (feature + ".exe")
        subprocess.run(["x86_64-w64-mingw32-gcc", "-Os", "-mwindows", "-D" + feature,
                        fixtures / "program.c", "-o", target], check=True)
        with subprocess.Popen(["wine", target], env=env) as application:
            try:
                deadline = time.monotonic() + 25
                while True:
                    assert application.poll() is None, feature
                    output = subprocess.check_output(["wine", probe, "C:\\" + target.name, "--native"],
                                                     env=env, timeout=10)
                    windows = json.loads(output)["windows"]
                    if windows and windows[0][expected]:
                        break
                    assert time.monotonic() < deadline, (feature, windows)
                    time.sleep(0.3)
                window = windows[0]
                assert sum(window[key] for key in ("server", "blank", "setup", "password")) == 1, window
                if expected == "password":
                    assert window["account"] and window["editable"] >= 2, window
                elif expected == "server":
                    assert window["editable"] > 0, window
                else:
                    assert not window["editable"], window
            finally:
                if application.poll() is None:
                    application.kill()
    subprocess.run(["wineserver", "-k"], env=env, timeout=15, check=False)
    print("Windows passed: server field, blank client, setup wizard and account/password controls.")


def check_msi(work, probe, fixtures):
    shutil.copyfile(fixtures / "restart.wxs", work / "restart.wxs")
    shutil.copyfile(probe, work / "RestartLogin.exe")
    package = work / "host.msi"
    subprocess.run(["wixl", "-a", "x64", "-o", package, "restart.wxs"], cwd=work, check=True)
    for name, value in (("HostName", "Fixture Host"), ("MinimumVersion", "4.2"), ("TARGETEXE", "Host.exe")):
        subprocess.run(["msibuild", package, "-q", "INSERT INTO `Property` (`Property`, `Value`) "
                        f"VALUES ('{name}', '{value}')"], check=True)
    subprocess.run([sys.executable, Path(__file__).with_name("msi_host_candidate.py"),
                    "--sample", package, "--wine", shutil.which("wine"), "--wineboot", shutil.which("wineboot"),
                    "--probe", probe, "--host", "Fixture Host", "--minimum", "4.2", "--target", "Host.exe"],
                   check=True, timeout=210)
    print("MSI passed: host declaration, missing host and invalid target.")


if __name__ == "__main__":
    root = Path(sys.argv[1])
    helper = Path(sys.argv[2]) / "libexec/exeharbor/probes/window-probe-x64.exe"
    sources = Path(__file__).parent / "fixtures/p0"
    check_windows(root, helper, sources)
    check_msi(root, helper, sources)
