"""Export a completed host collection round and check every public report and code."""

import argparse
from pathlib import Path
import os
import sqlite3
import subprocess
from tempfile import TemporaryDirectory


def verify_export(manager, public):
    with sqlite3.connect(public.as_uri() + "?mode=ro", uri=True) as db:
        db.execute("ATTACH DATABASE ? AS host", (manager.as_uri() + "?mode=ro",))
        if db.execute("PRAGMA main.integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Public snapshot failed SQLite integrity checking")
        published = set(db.execute("SELECT type,name FROM main.sqlite_schema WHERE type IN ('table','view')"))
        if published != {("table", "compatibility_hints"), ("view", "appdb_report_codes"), ("view", "appdb_report_bundle")}:
            raise ValueError("Unexpected public snapshot schema")
        fields = {row[1] for row in db.execute("PRAGMA main.table_info(compatibility_hints)")}
        if fields != set("source_url product product_version rating sha256 arch wine_version win_version runtime_verbs "
                         "reported_wine_version tested_at installs runs used_workaround artifact_url "
                         "runtime_candidates windows_candidate".split()):
            raise ValueError("Unexpected columns in the public report table")
        for columns, public_table, host_table in (
            ("source_url,product,product_version,rating,sha256,arch,wine_version,win_version,runtime_verbs",
             "compatibility_hints", "compatibility_hints"),
            ("source_url,install_code,run_code,workaround_code", "appdb_report_codes", "appdb_report_classifications"),
        ):
            actual = f"SELECT {columns} FROM main.{public_table}"
            expected = f"SELECT {columns} FROM host.{host_table}"
            if any(db.execute(f"{a} EXCEPT {b} LIMIT 1").fetchone() for a, b in ((actual, expected), (expected, actual))):
                raise ValueError(f"Host and snapshot differ in {public_table}")
        return db.execute("SELECT count(*) FROM main.compatibility_hints").fetchone()[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    source = (args.home / "manager.db").resolve()
    if output == source:
        parser.error("Choose a separate path for the public snapshot")
    with TemporaryDirectory(dir=output.parent, prefix=".appdb-export-") as tmp:
        work = Path(tmp)
        frozen = work / "manager.db"
        with sqlite3.connect(source.as_uri() + "?mode=ro", uri=True) as db, sqlite3.connect(frozen) as backup:
            db.backup(backup)
            pending = backup.execute(
                "SELECT count(*) FROM compatibility_hints h LEFT JOIN appdb_report_classifications c USING(source_url) "
                "WHERE c.source_url IS NULL OR h.imported_at<>c.source_imported_at"
            ).fetchone()[0]
            if pending:
                raise SystemExit("Classification pending. Retry after the collection round commits.")
        snapshot = work / "public.sqlite3"
        subprocess.run([str(args.cli.resolve()), "--home", str(work), "export-appdb", str(snapshot)], check=True)
        total = verify_export(frozen, snapshot)
        os.replace(snapshot, output)
        print(f"Verified {total} public reports and classifications.")


if __name__ == "__main__":
    main()
