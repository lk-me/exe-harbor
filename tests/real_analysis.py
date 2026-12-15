"""Check the deployed REA/Ghidra backend against a locally built, known PE."""
import json
import os
from pathlib import Path
import subprocess
import sys


def main(work, backend):
    runtime = Path(os.environ.get("EXEHARBOR_TEST_ANALYSIS_RUNTIME", "/usr/lib/exeharbor/analysis-runtime"))
    config = json.loads((runtime / "runtime.json").read_text())
    rea = runtime / "npm/node_modules/.bin/rea"
    java = runtime / config["java_home"]
    env = dict(os.environ, EXE_MANAGER_REA=str(rea), JAVA_HOME=str(java),
               GHIDRA_INSTALL_DIR=str(runtime / config["ghidra"]), REA_ANALYSIS_PROVIDER="ghidra",
               EXEHARBOR_OLLAMA_MODEL="", JAVA_TOOL_OPTIONS=f"-Duser.home={work}",
               PATH=os.pathsep.join((str(runtime / config["node_bin"]), str(java / "bin"), os.environ["PATH"])))
    sample = work / "Login fixture.exe"
    subprocess.run(["x86_64-w64-mingw32-gcc", "-Os", "-DLOGIN_FIELDS", "-mwindows",
                    Path(__file__).parent / "fixtures/p0/program.c", "-o", sample], check=True)

    def prepare():
        return json.loads(subprocess.check_output([backend, "--json", "prepare", "--", sample],
                                                  env=env, timeout=180))

    first = prepare()
    plan = first["plan"]
    assert first["hit"] == "new" and plan["backend"] == "rea+rules", plan["backend"]
    assert {"rea:structure", "rea:pe-imports"} <= set(plan["evidence"]), plan["evidence"]
    assert plan["structure_facts"]["procedure_count"] > 0 and "user32.dll" in plan["imports"]
    second = prepare()
    assert second["hit"] == "sha256" and second["plan_id"] == first["plan_id"]
    print("REA/Ghidra passed: PE imports, structure, and exact plan reuse.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
