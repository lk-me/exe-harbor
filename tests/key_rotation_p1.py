"""Exercise local Key rotation from the installed Qt settings dialog."""

import json
from pathlib import Path
import subprocess
import sys

from desktop_p0 import Atspi, click, wait_for
from gui_p0 import desktop, find_window, wait_window
from management_p1 import manager_focus, press, ui


def main(deployment):
    backend = deployment / "libexec/exeharbor/scripts/exe-manager"
    app = deployment / "bin/exeharbor"
    settings_title = "^更换本机 API Key$"

    def key(action):
        return json.loads(subprocess.check_output([backend, "--json", "key", action], timeout=10))

    def verify(candidate):
        result = subprocess.run([backend, "key", "verify"], input=candidate + "\n",
                                capture_output=True, text=True, timeout=10)
        return result.returncode == 0

    def open_settings(process):
        manager_focus()
        subprocess.run(["xdotool", "key", "alt+s"], check=True)
        click(ui("更换本机 API Key…"))
        return wait_window(settings_title, process)

    def enter(window, candidate):
        subprocess.run(["xdotool", "windowactivate", "--sync", window, "key", "ctrl+a"], check=True)
        subprocess.run(["xdotool", "-"], input="type -- " + candidate + "\n", text=True, check=True)
        press("校验并更换")

    def clipboard():
        return subprocess.check_output(["xclip", "-selection", "clipboard", "-o"],
                                       text=True, timeout=5)

    old_key = key("init")["key"]
    assert verify(old_key)
    Atspi.init()
    with desktop(app) as process:
        window = open_settings(process)
        enter(window, "incorrect-key")
        ui("本机 API Key 校验失败。")
        assert key("show")["key"] == old_key, "Rejected rotation modified the credential"

        press("关闭")
        wait_for("rejected rotation dialog to close", lambda: not find_window(settings_title))
        assert verify(old_key), "Cancel after rejection invalidated original Key"
        window = open_settings(process)
        assert key("show")["key"] == old_key
        clipboard_marker = "untouched clipboard"
        subprocess.run(["xclip", "-selection", "clipboard"], input=clipboard_marker,
                       text=True, check=True)
        enter(window, old_key)
        ui("本机 API Key 已更换。请复制并保存新 Key。")
        assert clipboard() == clipboard_marker, "Rotation copied the new Key without a click"
        press("复制新 Key")
        ui("已复制新 Key。")
        new_key = clipboard()
        assert new_key and new_key != old_key, "The clipboard did not contain a replacement Key"
        assert key("show")["key"] == new_key, "Copied Key differed from the saved Key"
        assert key("status")["verified"], "Rotation discarded desktop verification"
        assert not verify(old_key), "The previous Key still authenticated"
        assert verify(new_key), "The replacement Key could not authenticate"
        press("关闭")
        wait_for("rotation dialog to close", lambda: not find_window(settings_title))

    with desktop(app) as process:
        wait_window("^ExeHarbor$", process)
        assert not find_window("^首次启动")
        assert key("status")["verified"]
        assert not verify(old_key), "The previous Key authenticated after restart"
        assert verify(new_key), "The replacement Key could not authenticate after restart"
    print("Key rotation passed: wrong Key rejected, new Key copied, old Key invalid, "
          "and Qt restart preserved verification.")


if __name__ == "__main__":
    main(Path(sys.argv[2]))
