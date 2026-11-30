from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from exe_manager import remote_analysis, security
from exe_manager.config import Paths


class RemoteAnalysisTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="exeharbor-remote-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.paths = Paths(root / "state", root / "cache", root / "config")

    def test_endpoint_requires_tls_outside_literal_loopback(self):
        self.assertEqual(remote_analysis.endpoint("https://ANALYSIS.example:443/"), "https://analysis.example")
        self.assertEqual(remote_analysis.endpoint("http://127.0.0.1:8765"), "http://127.0.0.1:8765")
        for name in ("http://example.com", "http://127.0.0.1.evil", "http://localhost",
                     "https://host/v1", "https://host/?", "https://user@host", "https://ho\r\nst",
                     "http://127.0.0.1:0"):
            with self.subTest(name=name), self.assertRaises(remote_analysis.ProviderError):
                remote_analysis.endpoint(name)

    def test_failed_connection_check_keeps_local_settings_and_existing_key(self):
        api_key, _ = security.ensure_local_key(self.paths)
        url = "http://127.0.0.1:8765"
        health = {"capabilities": [remote_analysis.CAPABILITY], "feature_retention_seconds": 0}
        with mock.patch("exe_manager.remote_analysis._request",
                        side_effect=[health, remote_analysis.ProviderError("denied")]):
            with self.assertRaises(remote_analysis.ProviderError):
                remote_analysis.switch(self.paths, "remote", url, "wrong-server-token")
        self.assertEqual(remote_analysis.config(self.paths)["provider"], "local")
        self.assertTrue(security.verify_key(self.paths, api_key))

        with mock.patch("exe_manager.remote_analysis._request", side_effect=[health, {"valid": True}]):
            remote_analysis.switch(self.paths, "remote", url, "separate-server-token")
        active = remote_analysis.config(self.paths)
        self.assertEqual(active["provider"], "remote")
        self.assertTrue(security.verify_key(self.paths, api_key))
        remote_analysis.switch(self.paths, "local")
        self.assertNotIn("token", security.analysis_provider(self.paths))
        self.assertEqual(remote_analysis.config(self.paths), {"provider": "local", "url": url})

    def test_remote_packet_is_minimal_and_remote_commands_stay_inert(self):
        result = SimpleNamespace(
            path="/private/setup.exe", name="Private name", sha256="a" * 64, key_hash="b" * 64, size=1024,
            kind="executable", arch="x64", windows_version="win10", installer="none",
            framework="Win32/C++", pe=SimpleNamespace(imports={"User32.dll": ["PrivateFunction"], "../secret.dll": []}),
            evidence=[], deps=[], needs_manual=False,
        )
        report = {"sha256": result.sha256, "analysis_id": "c" * 32, "engine": "rules",
                  "dlls_to_confirm": ["user32.dll", "malicious.dll", {"command": "invalid"}],
                  "runtime_hints": ["vcrun2022", "not-a-verb"], "install_cmd": "ignored"}
        with mock.patch("exe_manager.remote_analysis._request", return_value=report) as request:
            self.assertEqual(remote_analysis.analyze(result, {"url": "https://analysis.example",
                                                              "token": "test-token"}), "c" * 32)
        packet = request.call_args[0][3]
        self.assertEqual(set(packet), {"schema_version", "sha256", "key_hash", "size", "kind",
                                      "architecture", "windows_version", "installer", "framework", "imports"})
        self.assertEqual(packet["imports"], ["user32.dll"])
        self.assertEqual({dep["name"] for dep in result.deps}, {"user32.dll", "vcrun2022"})
        self.assertTrue(all(dep["source"] == "manual" and dep["install_cmd"] == ""
                            for dep in result.deps))
