import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from exe_manager import desktop
from exe_manager.config import Paths
from exe_manager.core import InstallError, InstallerService


class ManagementTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="exeharbor-p1-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "desktop").mkdir()
        environment = mock.patch.dict(os.environ, {
            "XDG_DESKTOP_DIR": str(self.root / "desktop"),
            "XDG_DATA_HOME": str(self.root / "share"),
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.paths = Paths(self.root / "manager", self.root / "cache", self.root / "config")
        with mock.patch("exe_manager.container.wine_version", return_value="wine-10"):
            self.service = InstallerService(self.paths)
        self.addCleanup(self.service.db.close)
        self.db = self.service.db
        self.prefix = self.paths.containers / "first-app" / "win10-x86"
        self.folder = self.prefix / "drive_c/Program Files/Suite"
        self.folder.mkdir(parents=True)
        self.container = self.db.upsert_container("first-app", "win10", "x86", str(self.prefix))
        self.entry = self.add_app("first-app", "First.exe")

    def add_app(self, appid, executable):
        entry = self.folder / executable
        entry.write_text("fixture")
        shortcut = desktop.create_app_entry(self.paths, appid, appid)
        self.db.add_app(appid, appid, appid, self.container, str(self.folder),
                        str(entry), str(shortcut))
        return entry

    def test_shared_container_and_peers_survive_uninstall(self):
        peer = self.add_app("second-app", "Second.exe")
        with self.assertRaisesRegex(InstallError, "不能删除整个容器"):
            self.service.uninstall("first-app", purge=True)
        self.assertTrue(self.entry.is_file())

        result = self.service.uninstall("first-app")
        self.assertFalse(result["purged"])
        self.assertFalse(self.entry.exists())
        self.assertTrue(peer.is_file())
        self.assertIsNotNone(self.db.get_app("second-app"))
        self.assertIsNotNone(self.db.get_container_by_id(self.container))
        self.assertTrue(all(path.is_file() for path in desktop.app_entry_paths(self.paths, "second-app")))

    def test_failed_cleanup_preserves_record_and_allows_retry(self):
        shortcut, _desktop = desktop.app_entry_paths(self.paths, "first-app")
        shortcut.unlink()
        shortcut.mkdir()
        with self.assertRaisesRegex(InstallError, "卸载未完成"):
            self.service.uninstall("first-app")
        self.assertIsNotNone(self.db.get_app("first-app"))
        self.assertFalse(self.folder.exists())
        self.assertEqual(self.db.conn.execute(
            "SELECT result FROM audit WHERE action='app.uninstall'").fetchone()[0], "failed")
        shortcut.rmdir()
        result = self.service.uninstall("first-app")
        self.assertIn(str(self.folder), result["missing"])
        self.assertIsNone(self.db.get_app("first-app"))

    def test_exact_id_and_symlinked_program_folder_are_guarded(self):
        with self.assertRaisesRegex(InstallError, "未找到"):
            self.service.uninstall("first")
        outside = self.root / "external"
        self.folder.rename(outside)
        self.folder.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(InstallError, "可管理范围"):
            self.service.uninstall("first-app")
        self.assertTrue((outside / self.entry.name).is_file())
        self.assertIsNotNone(self.db.get_app("first-app"))

    def test_system_and_mismatched_processes_cannot_be_terminated(self):
        with mock.patch.object(self.service.containers, "processes", return_value=[
            {"name": "services.exe", "pid": 48}, {"name": self.entry.name, "pid": 130},
        ]), mock.patch.object(self.service.containers, "terminate") as terminate:
            with self.assertRaisesRegex(InstallError, "只能结束"):
                self.service.terminate_app_process("first-app", 48, "services.exe")
            with self.assertRaisesRegex(InstallError, "发生变化"):
                self.service.terminate_app_process("first-app", 48, self.entry.name)
            terminate.assert_not_called()
            self.service.terminate_app_process("first-app", 130, self.entry.name)
            self.assertEqual(terminate.call_args.args[-1], 130)
