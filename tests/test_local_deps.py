import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from exe_manager import local_deps
from exe_manager.config import Paths
from exe_manager.core import ApprovalRequired, InstallError, InstallerService, Prepared, find_entry, _entry_snapshot
from exe_manager.deps import DependencyError
from exe_manager.pe import sha256_file


class LocalDependencyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="exeharbor-local-deps-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        paths = Paths(self.root / "data", self.root / "cache", self.root / "config")
        with mock.patch("exe_manager.container.wine_version", return_value="wine-10"):
            self.service = InstallerService(paths)
        self.addCleanup(self.service.db.close)

    def image(self, name, machine=0x14c, dll=False):
        source = self.root / name
        image = bytearray(256)
        image[:2] = b"MZ"
        struct.pack_into("<I", image, 60, 64)
        image[64:68] = b"PE\0\0"
        struct.pack_into("<H", image, 68, machine)
        struct.pack_into("<HHH", image, 84, 112, 0x2002 if dll else 2,
                         0x10b if machine == 0x14c else 0x20b)
        source.write_bytes(image)
        return source

    def test_architecture_extension_and_msi_header_validation(self):
        dll = self.image("Harbor Core.DLL", dll=True)
        item = local_deps.inspect(str(dll)).manifest()
        self.assertEqual(item["arch"], "x86")
        self.assertEqual(item["sha256"], sha256_file(str(dll)))
        with self.assertRaisesRegex(DependencyError, "不一致"):
            local_deps.review([item], "x64")
        disguised = self.image("program.dll")
        with self.assertRaisesRegex(DependencyError, "扩展名"):
            local_deps.inspect(str(disguised))
        x64 = self.image("runtime.exe", machine=0x8664)
        with self.assertRaisesRegex(DependencyError, "x64 安装包"):
            local_deps.review([local_deps.inspect(str(x64)).manifest()], "x86")

        msi = self.root / "runtime.msi"
        msi.write_bytes(b"invalid")
        with self.assertRaisesRegex(DependencyError, "复合文档头"):
            local_deps.inspect(str(msi))
        msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        self.assertEqual(local_deps.inspect(str(msi)).args, ("/qn", "/norestart"))

    def test_approval_covers_literals_and_mutation_is_rejected_before_wine(self):
        runtime = self.image("runtime tool.exe")
        item = local_deps.inspect(str(runtime)).manifest()
        item["args"] = ["/S", r"Dir=C:\Program Files\Example", ";literal"]
        main = self.image("main.exe")
        plan = {"appid": "sample", "name": "Sample", "arch": "x86", "sha256": sha256_file(str(main))}
        prepared = Prepared(plan["sha256"], "sample", "Sample", plan, 1, "new")
        with mock.patch.object(self.service, "prepare", return_value=prepared), \
                mock.patch.object(self.service.containers, "ensure") as ensure:
            with self.assertRaises(ApprovalRequired) as pending:
                self.service.install(str(main), local_dependencies=[item])
            self.assertEqual(pending.exception.plan["local_dependencies"][0]["args"], item["args"])
            self.assertFalse((self.service.paths.root / "dep_artifacts").exists())
            runtime.write_bytes(runtime.read_bytes() + b"changed")
            with self.assertRaisesRegex(InstallError, "发生变化"):
                self.service.install(str(main), assume_yes=True, local_dependencies=[item])
            ensure.assert_not_called()

    def test_cached_dll_uses_content_address_and_never_overwrites_conflicts(self):
        source = self.image("Mini Library.dll", dll=True)
        item = local_deps.inspect(str(source)).manifest()
        reviewed = local_deps.review([item], "x86")
        one = local_deps.cache_artifacts(self.service.paths.root, self.service.db, reviewed)[0]
        two = local_deps.cache_artifacts(self.service.paths.root, self.service.db, reviewed)[0]
        self.assertEqual(one.cached, two.cached)
        self.assertEqual(self.service.db.conn.execute("SELECT count(*) FROM dep_artifacts").fetchone()[0], 1)
        prefix = self.root / "prefix"
        target = prefix / "drive_c/Example/Program.exe"
        target.parent.mkdir(parents=True)
        target.touch()
        existing = target.parent / source.name.upper()
        existing.write_bytes(b"original")
        with self.assertRaisesRegex(DependencyError, "同名"):
            local_deps.copy_dll(prefix, target, one)
        self.assertEqual(existing.read_bytes(), b"original")
        existing.unlink()
        self.assertEqual(local_deps.copy_dll(prefix, target, one)["status"], "copied")
        self.assertEqual(local_deps.copy_dll(prefix, target, one)["status"], "reused")

    def test_entry_discovery_excludes_runtime_executables(self):
        prefix = self.root / "prefix"
        helper = prefix / "drive_c/Program Files/AAA Runtime/Sample.exe"
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b"runtime")
        before = _entry_snapshot(prefix)
        entry = prefix / "drive_c/Program Files/Z App/Program.exe"
        entry.parent.mkdir(parents=True)
        entry.write_bytes(b"program")
        self.assertEqual(find_entry(prefix, "Sample", before), str(entry))
