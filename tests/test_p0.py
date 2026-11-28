import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from exe_manager import analyzer, desktop, preinstall
from exe_manager.config import Paths
from exe_manager.container import ContainerInfo
from exe_manager.core import InstallError, InstallerService
from exe_manager.pe import sha256_file


class P0Tests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="exeharbor-p0-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.paths = Paths(self.root / "manager", self.root / "cache", self.root / "config")
        self.sample = self.root / "安装 Test.exe"
        self.sample.write_bytes(b"fixture")
        self.analysis = analyzer.AnalysisResult(
            path=str(self.sample), sha256=sha256_file(str(self.sample)), size=7,
            kind="installer", installer="nsis", arch="x86", framework="Win32/C++",
            windows_version="win10", key_hash="fixture", appid="test-app",
            name="Test", confidence=1, silent_args="/S",
        )
        patch = mock.patch("exe_manager.container.wine_version", return_value="wine-10.0")
        patch.start()
        self.addCleanup(patch.stop)
        self.service = InstallerService(self.paths)
        self.addCleanup(self.service.db.close)

    def test_desktop_registration_uses_xdg_path_and_quotes_exec(self):
        command = str(self.root / "中文 目录" / "launch ExeHarbor")
        env = {
            "XDG_DATA_HOME": str(self.root / "share"),
            "XDG_CONFIG_HOME": str(self.root / "xdg-config"),
        }
        with mock.patch.dict(os.environ, env):
            mimeapps = desktop.register_mime(self.paths, command)
            entry = self.paths.applications_dir / "exe-manager.desktop"
            self.assertEqual(mimeapps.parent, self.root / "xdg-config")
            self.assertIn('Exec="%s" %%f' % command, entry.read_text())
            self.assertIn("application/vnd.microsoft.portable-executable = exe-manager.desktop;",
                          mimeapps.read_text())
            validator = shutil.which("desktop-file-validate")
            if validator:
                subprocess.run([validator, entry], check=True)

    def test_installer_error_leaves_no_app_record_and_allows_retry(self):
        prefix = self.paths.containers / "test-app" / "win10-x86"
        entry = prefix / "drive_c" / "Program Files" / "Example" / "Application.exe"
        entry.parent.mkdir(parents=True)
        entry.write_bytes(b"partial")
        container_id = self.service.db.upsert_container("test-app", "win10", "x86", str(prefix))
        container = ContainerInfo(container_id, "test-app", "win10", "x86", prefix, "ready")
        install = mock.Mock(side_effect=[
            subprocess.CompletedProcess(["wine"], 17, "", ""),
            subprocess.CompletedProcess(["wine"], 0, "", ""),
        ])
        with mock.patch.object(analyzer, "analyze", return_value=self.analysis) as analyze:
            with mock.patch.object(self.service.containers, "ensure", return_value=container):
                with mock.patch.object(self.service.containers, "run_exe", install):
                    with mock.patch.object(desktop, "create_app_entry", return_value=entry) as shortcut:
                        with self.assertRaisesRegex(InstallError, "17"):
                            self.service.install(str(self.sample), assume_yes=True, launch=False)
                        self.assertEqual(self.service.list_apps(), [])
                        shortcut.assert_not_called()
                        result = self.service.install(str(self.sample), assume_yes=True, launch=False)
                        self.assertEqual(result.entry, str(entry))
                        self.assertEqual(self.service.prepare(str(self.sample)).hit, "installed")
                        shortcut.assert_called_once()
            analyze.assert_called_once()

    def test_preinstall_failure_stops_before_creating_final_prefix(self):
        failure = preinstall.PreinstallResult(status="failed", exit_code=17)
        with mock.patch.object(analyzer, "analyze", return_value=self.analysis):
            with mock.patch.object(preinstall, "preinstall", return_value=failure):
                with mock.patch.object(self.service.containers, "ensure") as ensure:
                    with self.assertRaisesRegex(InstallError, "预安装失败"):
                        self.service.install(str(self.sample), assume_yes=True, do_preinstall=True)
                    ensure.assert_not_called()
        self.assertEqual(self.service.list_apps(), [])

if __name__ == "__main__":
    unittest.main()
