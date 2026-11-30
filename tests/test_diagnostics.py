import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from zipfile import ZipFile

from exe_manager import diagnostics
from exe_manager.config import Paths
from exe_manager.db import Database


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="exeharbor-logs-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.paths = Paths(self.root / "data", self.root / "cache", self.root / "config")
        self.archive = self.root / "诊断.zip"

    def test_missing_history_exports_an_empty_archive_without_creating_state(self):
        self.assertEqual(list(diagnostics.audit_records(self.paths.db_path)), [])
        diagnostics.export_logs(self.paths, self.archive)
        with ZipFile(self.archive) as archive:
            self.assertEqual(archive.namelist(), ["audit.json"])
            self.assertEqual(json.loads(archive.read("audit.json")), [])
        self.assertFalse(self.paths.root.exists())
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)

    def test_recent_preview_and_full_export_preserve_structured_and_older_records(self):
        database = Database(self.paths.db_path)
        self.addCleanup(database.close)
        with database.conn:
            database.conn.executemany(
                "INSERT INTO audit (action, detail_json, created_at) VALUES (?, ?, ?)",
                [("older", "legacy text", stamp) for stamp in range(diagnostics.RECENT_AUDIT_LIMIT)],
            )
        database.audit("app.install", "样例", {"error": "退出码 17"}, result="failed")
        count = diagnostics.RECENT_AUDIT_LIMIT
        self.assertEqual(len(list(diagnostics.audit_records(self.paths.db_path, count))), count)
        diagnostics.export_logs(self.paths, self.archive)
        with ZipFile(self.archive) as archive:
            records = json.loads(archive.read("audit.json"))
        self.assertEqual(len(records), count + 1)
        self.assertEqual(records[0]["detail"], {"error": "退出码 17"})
        self.assertEqual(records[0]["target"], "样例")
        self.assertEqual(records[0]["result"], "failed")
        self.assertEqual(records[-1]["id"], 1)
        self.assertEqual(records[-1]["detail"], "legacy text")

    def test_export_only_includes_known_regular_logs(self):
        self.paths.ensure()
        self.paths.credentials.write_text("private key")
        (self.paths.logs / "launch.log").symlink_to(self.paths.credentials)
        os.mkfifo(self.paths.logs / "open.log")
        (self.paths.logs / "unrelated.log").write_text("unrelated file")
        (self.paths.logs / "container.log").write_bytes(b"container output\x00\n")
        diagnostics.export_logs(self.paths, self.archive)
        with ZipFile(self.archive) as archive:
            self.assertEqual(archive.namelist(), ["audit.json", "logs/container.log"])
            self.assertEqual(archive.read("logs/container.log"), b"container output\x00\n")

    def test_failed_export_keeps_existing_file_until_a_complete_overwrite(self):
        self.archive.write_bytes(b"previous archive")
        with self.assertRaises(FileExistsError):
            diagnostics.export_logs(self.paths, self.archive)
        with mock.patch("exe_manager.diagnostics._copy_logs", side_effect=OSError("failed")):
            with self.assertRaises(OSError):
                diagnostics.export_logs(self.paths, self.archive, overwrite=True)
        self.assertEqual(self.archive.read_bytes(), b"previous archive")
        self.assertEqual(list(self.root.glob(".exeharbor-logs-*")), [])

        diagnostics.export_logs(self.paths, self.archive, overwrite=True)
        with ZipFile(self.archive) as archive:
            self.assertEqual(archive.testzip(), None)
