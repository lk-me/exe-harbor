"""Check every public SQLite snapshot and replay the archived evidence through the CLI."""
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys


def main(work, backend):
    tests = Path(__file__).resolve().parent
    data = tests / "data"
    for name in ("winehq-appdb", "knowledge-manager", "regression"):
        with sqlite3.connect((data / (name + ".sqlite3")).as_uri() + "?mode=ro&immutable=1", uri=True) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], name
            if name == "regression":
                inputs = dict(db.execute("SELECT sha256,sample FROM batch_run_inputs"))
            else:
                counts = dict(db.execute("SELECT rating,count(*) FROM compatibility_hints GROUP BY rating"))
                assert set(counts) == {"bronze", "silver", "gold", "platinum"}, counts
                print(f"{name}: {sum(counts.values())} reports")

    shutil.copyfile(data / "knowledge-manager.sqlite3", work / "manager.db")
    subprocess.run([sys.executable, tests / "verified_appdb_export.py", "--home", work,
                    "--cli", backend, work / "public.sqlite3"], check=True)

    archive = json.loads((data / "corpus-evidence-v1.json").read_text())
    hashes = {row["sha256"] for row in archive["bundles"]}
    assert archive["unique_samples"] == len(hashes) and hashes <= inputs.keys()
    assert archive["count"] == len(archive["bundles"]) and archive["synthesized_count"] == 0
    # Keep the three known gaps visible. A new gap, even with the same
    # total count, must break the gate. Filling an existing gap is fine.
    known_gaps = {
        "6638b0008567b503ecf23ad3a7b0fca2753943f45b8137b27197b5a74a308f34",  # 0082
        "473d25f2416bf6b01b1ba9ba8853f15dd2f2f3480f576bcef35480414119d68a",  # 0118
        "a54d847bc7da71e7e291ba321c80cf6e2f0345b20e399f11670378912d0db14a",  # 0166
    }
    assert len(inputs) >= 545 and len(hashes) >= 542
    assert inputs.keys() - hashes <= known_gaps, "Missing evidence for a previously covered SHA-256"
    missing = sorted(inputs[h][:4] for h in inputs.keys() - hashes)
    print(f"Replay coverage: {len(hashes)}/{len(inputs)} SHA-256, absent from archive: {missing}")
    gate = json.loads(subprocess.check_output([sys.executable, tests.parent / "scripts/regression-gate.py",
                                               "--exe-manager", backend, "gate", "--json"]))
    assert gate["gate_passed"] and gate["candidate_total"] == archive["count"], gate
    assert not gate["pass_to_fail_count"] and not gate["archive_hash_mismatch"]
    print(f"Replay passed: {gate['candidate_total']} archived outcomes, zero pass-to-fail transitions.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
