import os
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from exe_manager import analyzer, desktop, fingerprint, preinstall, security
from exe_manager.config import Paths
from exe_manager.container import ContainerError, ContainerInfo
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

    def test_structure_lookup_uses_compatible_history_without_copying_execution(self):
        db = self.service.db
        old = replace(self.analysis, sha256="a" * 64, appid="old-app", silent_args="/OLD",
                      deps=[{"name": "dotnet48", "source": "winetricks"}])
        wrong_os = replace(old, sha256="b" * 64, windows_version="win7",
                           deps=[{"name": "vb6run", "source": "winetricks"}])
        for previous in (old, wrong_os):
            binary_id = db.upsert_binary(previous.binary_record())
            db.save_plan(binary_id, previous.windows_version, previous.arch, previous.plan())
        analysis = replace(self.analysis, deps=[{"name": "vcrun2022", "source": "winetricks"}])

        with mock.patch.object(analyzer, "analyze", return_value=analysis) as analyze:
            prepared = self.service.prepare(str(self.sample))
            again = self.service.prepare(str(self.sample))

        self.assertEqual(prepared.hit, "key_hash")
        self.assertEqual(prepared.plan["source_exe"], str(self.sample))
        self.assertEqual(prepared.plan["appid"], analysis.appid)
        self.assertEqual(prepared.plan["silent_args"], "/S")
        self.assertEqual(prepared.plan["dependencies"], analysis.deps)
        self.assertIn("dotnet48", "\n".join(prepared.plan["notes"]))
        self.assertNotIn("vb6run", "\n".join(prepared.plan["notes"]))
        self.assertEqual(again.hit, "sha256")
        self.assertEqual(again.plan["_source"], "key_hash")
        analyze.assert_called_once()

    def test_preinstall_cache_is_scoped_to_the_binary_and_wine_environment(self):
        db = self.service.db
        old = replace(self.analysis, sha256="a" * 64, appid="old-app")
        previous_id = db.upsert_binary(old.binary_record())
        db.save_plan(previous_id, old.windows_version, old.arch, old.plan())
        environment = fingerprint.digest_json({
            "version": 1, "wine": "wine-10.0", "win_version": "win10", "arch": "x86",
            "verbs": [], "installer": "nsis", "args": ["/S"],
        })
        db.save_preinstall(previous_id, None, {"environment": environment}, 0, 1, "ok")
        install_options = dict(assume_yes=True, do_preinstall=True, launch=False)
        failed_trial = preinstall.PreinstallResult(status="failed", exit_code=17)

        with mock.patch.object(analyzer, "analyze", return_value=self.analysis), \
                mock.patch.object(preinstall, "preinstall", return_value=failed_trial) as trial, \
                mock.patch.object(self.service.containers, "ensure",
                                  side_effect=ContainerError("未进入正式安装")) as ensure:
            with self.assertRaisesRegex(InstallError, "预安装失败"):
                self.service.install(str(self.sample), **install_options)
            trial.assert_called_once()
            ensure.assert_not_called()

            current_id = db.get_binary(self.analysis.sha256)["id"]
            self.assertEqual(db.get_preinstall(current_id)["result"], "failed")
            db.save_preinstall(current_id, None, {"environment": environment}, 0, 1, "ok")
            with self.assertRaisesRegex(InstallError, "未进入正式安装"):
                self.service.install(str(self.sample), **install_options)
            trial.assert_called_once()
            ensure.assert_called_once()

            self.service.containers.wine_version = "wine-10.1"
            with self.assertRaisesRegex(InstallError, "预安装失败"):
                self.service.install(str(self.sample), **install_options)
            self.assertEqual(trial.call_count, 2)
            ensure.assert_called_once()

    def test_desktop_key_verification_persists_without_replacing_the_approval_secret(self):
        before = security.load_credentials(self.paths)
        self.assertNotIn("desktop_verified", before)
        self.assertFalse(security.verify_desktop_key(self.paths, "错误的 Key"))
        self.assertEqual(security.load_credentials(self.paths), before)
        self.assertTrue(security.verify_desktop_key(self.paths, before["api_key"]))
        self.assertEqual(security.load_credentials(self.paths), dict(before, desktop_verified=True))
        self.assertEqual(self.paths.credentials.stat().st_mode & 0o777, 0o600)

if __name__ == "__main__":
    unittest.main()
