"""Exercise the installed C++ frontend under the isolated Xvfb display."""

from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import time


def find_window(title):
    result = subprocess.run(["xdotool", "search", "--onlyvisible", "--name", title],
                            capture_output=True, text=True)
    return result.stdout.strip().splitlines()


def wait_window(title, process):
    for _ in range(100):
        if process.poll() is not None:
            raise AssertionError("Desktop process exited before opening " + title)
        windows = find_window(title)
        if windows:
            return windows[0]
        time.sleep(0.1)
    raise AssertionError("Window did not open: " + title)


@contextmanager
def desktop(program, *arguments):
    process = subprocess.Popen([str(program), *arguments])
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main(prefix: Path) -> None:
    backend = prefix / "libexec/exeharbor/scripts/exe-manager"
    app = prefix / "bin/exeharbor"
    startup = "^首次启动"
    main_window = "^ExeHarbor$"

    def key(action):
        return json.loads(subprocess.check_output([str(backend), "--json", "key", action]))

    with desktop(app) as process:
        window = wait_window(startup, process)
        assert not find_window(main_window)
        subprocess.run(["xdotool", "windowfocus", window, "key", "Escape"], check=True)
        assert process.wait(timeout=10) == 1
        assert not key("status")["verified"]

    with desktop(app) as process:
        window = wait_window(startup, process)
        assert not find_window(main_window)
        key_value = key("init")["key"]
        subprocess.run(["xdotool", "windowfocus", window, "type", "wrong-key"], check=True)
        subprocess.run(["xdotool", "key", "Return"], check=True)
        time.sleep(0.5)
        assert find_window(startup) and not find_window(main_window)
        assert not key("status")["verified"]
        subprocess.run(["xdotool", "windowfocus", window, "key", "ctrl+a"], check=True)
        subprocess.run(["xdotool", "-"], input="type -- " + key_value + "\n",
                       text=True, check=True)
        subprocess.run(["xdotool", "key", "Return"], check=True)
        wait_window(main_window, process)
        assert key("status")["verified"]

    with desktop(app) as process:
        wait_window(main_window, process)
        assert not find_window(startup)
    print("Qt passed: first-run cancel, rejected key, verified key, and restart with verification preserved.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
