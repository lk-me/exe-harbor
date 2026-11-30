import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from exe_manager.fingerprint import digest_json
from exe_manager.remote_catalog import Catalog, CatalogError
from exe_manager.remote_trial import Trials


class RemoteCatalogTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="exeharbor-catalog-")
        self.addCleanup(directory.cleanup)
        self.catalog = Catalog(Path(directory.name))
        self.environment = {"arch": "x86", "win_version": "win10", "wine": "wine-10.0"}

    def test_fingerprint_candidates_stay_in_their_environment_and_conflicts_are_reported(self):
        request = {"sha256": "a" * 64, "key_hash": "b" * 64, "environment": self.environment}
        plan = {"installer": "nsis", "framework": "Win32/C++", "dependencies": []}
        with self.assertRaises(CatalogError):
            self.catalog.write_fingerprint(dict(request, plan=plan))
        published = dict(request, plan=plan, installed=True)
        result = self.catalog.write_fingerprint(published)
        self.assertEqual(self.catalog.write_fingerprint(published), result)
        self.assertEqual(self.catalog.query_fingerprint(request)["hit"], "sha256")
        self.assertEqual(self.catalog.query_fingerprint(dict(request, sha256="c" * 64))["hit"], "key_hash")
        self.assertEqual(self.catalog.query_fingerprint(dict(request, environment=dict(
            self.environment, wine="wine-11",
        )))["hit"], "miss")
        self.catalog.write_fingerprint(dict(published, sha256="d" * 64,
                                            plan=dict(plan, dependencies=["d3dx9"])))
        self.catalog.write_fingerprint(dict(published, sha256="e" * 64))
        self.catalog.write_fingerprint(dict(published, sha256="f" * 64))
        self.assertEqual(self.catalog.query_fingerprint(dict(request, sha256="c" * 64))["hit"], "conflict")
        self.assertEqual(self.catalog.query_fingerprint(request)["fingerprint_id"], result["fingerprint_id"])

    def test_approval_expires_and_requires_matching_trial_evidence(self):
        trials = Trials(self.catalog)
        self.addCleanup(trials.close)
        spec = {"sha256": "a" * 64, "environment": self.environment, "installer": "nsis", "args": ["/S"]}
        request = {"job_id": "b" * 32, "plan_hash": "c" * 64, "trial": spec, "verbs": [], "artifacts": []}
        self.assertEqual(trials.approve(request)["decision"], "deny")
        self.assertEqual(trials.approve(dict(request, verbs=["d3dx9"]))["decision"], "need_review")
        with self.assertRaises(CatalogError):
            trials.approve(dict(request, trial=dict(spec, args=["/arbitrary"])))
        with closing(self.catalog.connect()) as db, db:
            db.execute("INSERT INTO jobs VALUES (?,?,?,?,?)",
                       (request["job_id"], digest_json(spec), "ok", json.dumps({"risk_flags": []}), time.time()))
        token = trials.approve(request)["approval_token"]
        self.assertFalse(trials.consume(dict(request, approval_token=token, plan_hash="d" * 64))["consumed"])
        with closing(self.catalog.connect()) as db, db:
            db.execute("UPDATE approvals SET expires_at=0")
        self.assertFalse(trials.consume(dict(request, approval_token=token))["consumed"])
