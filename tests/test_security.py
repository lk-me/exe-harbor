from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
from threading import Barrier
import unittest
from unittest import mock

from exe_manager import security
from exe_manager.config import Paths


class KeyRotationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="exeharbor-key-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.paths = Paths(root / "data", root / "cache", root / "config")

    def test_missing_or_incorrect_key_does_not_change_credentials(self):
        self.assertIsNone(security.rotate_local_key(self.paths, "missing"))
        self.assertFalse(self.paths.credentials.exists())
        old_key, _ = security.ensure_local_key(self.paths)
        original = self.paths.credentials.read_bytes()
        for candidate in ("", "wrong-key", "错误的密钥"):
            with self.subTest(candidate=candidate):
                self.assertIsNone(security.rotate_local_key(self.paths, candidate))
                self.assertFalse(security.verify_key(self.paths, candidate))
        self.assertTrue(self.paths.credentials.read_bytes() == original)
        self.assertTrue(security.verify_key(self.paths, old_key))

    def test_rotated_key_preserves_desktop_verification_and_install_approval(self):
        old_key, _ = security.ensure_local_key(self.paths)
        self.assertTrue(security.verify_desktop_key(self.paths, old_key))
        approval = security.issue_approval(self.paths, "existing-plan")
        original = security.load_credentials(self.paths)

        new_key = security.rotate_local_key(self.paths, old_key)
        self.assertTrue(new_key and new_key != old_key)
        self.assertFalse(security.verify_desktop_key(self.paths, old_key))
        updated = security.load_credentials(self.paths)
        self.assertIs(updated["desktop_verified"], True)
        self.assertEqual(updated["created_at"], original["created_at"])
        self.assertGreaterEqual(updated["rotated_at"], updated["created_at"])
        self.assertEqual(self.paths.credentials.stat().st_mode & 0o777, 0o600)
        self.assertTrue(security.verify_approval(self.paths, approval, "existing-plan"))
        self.assertTrue(security.verify_desktop_key(self.paths, new_key))

    def test_only_one_concurrent_rotation_can_use_the_same_key(self):
        old_key, _ = security.ensure_local_key(self.paths)
        barrier = Barrier(2)

        def rotate():
            barrier.wait(timeout=5)
            return security.rotate_local_key(self.paths, old_key)

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(rotate) for _ in range(2)]
            rotated = [attempt.result(timeout=5) for attempt in attempts]
        self.assertEqual(rotated.count(None), 1)
        self.assertTrue(security.verify_key(self.paths, next(key for key in rotated if key)))
        self.assertFalse(security.verify_key(self.paths, old_key))
        self.assertFalse(security.load_credentials(self.paths).get("desktop_verified"))

    def test_failed_replace_keeps_the_old_key(self):
        old_key, _ = security.ensure_local_key(self.paths)
        with mock.patch("exe_manager.security.os.replace", side_effect=OSError("failed")):
            with self.assertRaises(OSError):
                security.rotate_local_key(self.paths, old_key)
        self.assertTrue(security.verify_key(self.paths, old_key))
        self.assertEqual(list(self.paths.config.glob(".credentials-*")), [])
