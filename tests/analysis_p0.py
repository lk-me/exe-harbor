"""Exercise the installed CLI against a loopback Ollama protocol test server."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Thread


def verify_managed_runtime(run_directory, backend, sample):
    tools = run_directory / "runtime-fixture"
    tools.mkdir()

    def make_executable(path, script):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(0o700)

    make_executable(tools / "node", "printf '%s\\n' v22.23.4\n")
    make_executable(tools / "jdk/bin/javac", "printf '%s\\n' 'javac 25.0.5'\n")
    make_executable(tools / "ghidra/support/analyzeHeadless", "exit 0\n")
    make_executable(tools / "npm", """\
test "$1" = install && test "$2" = --prefix || exit 2
mkdir -p "$3/node_modules/.bin"
cat > "$3/node_modules/.bin/rea" <<'REA'
#!/bin/sh
test -x "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" || exit 2
test -x "$JAVA_HOME/bin/javac" || exit 2
if test "$1" = doctor; then
    if test -n "$EXEHARBOR_TEST_BAD_DOCTOR"; then
        printf '%s\\n' 'fixture doctor failed' >&2
        exit 3
    fi
    printf '%s\\n' '{"ready":true}'
elif test "$1" = analyze && test -f "$2"; then
    printf '%s\\n' '{"normalized_result":{"procedure_count":10,"string_count":4}}'
elif test "$1" = inspect-pe-imports && test -f "$2"; then
    printf '%s\\n' '{"normalized_result":{"imports":[{"name":"USER32.dll"}],"delay_imports":[{"name":"D3DX9_43.dll"},{"name":"/invalid/path.dll"}]}}'
else
    exit 2
fi
REA
chmod 700 "$3/node_modules/.bin/rea"
""")
    state = run_directory / "provider-state"
    env = dict(os.environ, EXE_MANAGER_HOME=str(state), JAVA_HOME=str(tools / "jdk"),
               PATH=str(tools) + os.pathsep + os.environ["PATH"])
    env.pop("EXE_MANAGER_REA", None)
    env.pop("EXEHARBOR_OLLAMA_MODEL", None)
    prepare = [backend, "--json", "prepare", "--", str(sample)]
    command = [backend, "--json", "setup-analysis", "--ghidra-dir", str(tools / "ghidra")]
    disabled_env = dict(env, EXE_MANAGER_HOME=str(run_directory / "rea-disabled-state"),
                        EXE_MANAGER_REA=str(run_directory / "rea-unavailable"))
    first = json.loads(subprocess.check_output(prepare, env=disabled_env))
    assert first["plan"]["backend"] == "rules", first
    failed = subprocess.run(command, env=dict(env, EXEHARBOR_TEST_BAD_DOCTOR="1"),
                            capture_output=True)
    assert failed.returncode == 1 and b"fixture doctor failed" in failed.stderr, failed.stderr
    assert not (state / "analysis-runtime").exists() and not list(state.glob(".analysis-setup-*"))
    deployed = json.loads(subprocess.check_output(command, env=env))
    assert deployed["ready"] and Path(deployed["path"]).is_dir(), deployed
    repeated = json.loads(subprocess.check_output(command, env=env))
    assert repeated == deployed
    available = dict(disabled_env, EXE_MANAGER_REA=str(Path(deployed["path"]) / "npm/node_modules/.bin/rea"),
                     GHIDRA_INSTALL_DIR=str(tools / "ghidra"))
    prepared = json.loads(subprocess.check_output(prepare, env=available))
    assert prepared["hit"] == "sha256" and prepared["plan"]["backend"] == "rules", prepared
    prepared = json.loads(subprocess.check_output(prepare, env=env))
    assert prepared["hit"] == "new", prepared
    report = prepared["plan"]
    assert report["backend"] == "rea+rules", report
    assert report["arch"] == "x64" and report["kind"] == "executable", report
    assert "rea:pe-imports" in report["evidence"], report
    manual = {dep["name"] for dep in report["dependencies"] if dep["source"] == "manual"}
    assert manual == {"d3dx9_43.dll"}, report
    assert json.loads(subprocess.check_output(prepare, env=env))["hit"] == "sha256"
    modified = run_directory / "different analysis fixture.exe"
    modified.write_bytes(sample.read_bytes() + b"\0")
    from_cache = json.loads(subprocess.check_output(
        [*prepare[:-1], str(modified)], env=dict(env, EXE_MANAGER_REA=disabled_env["EXE_MANAGER_REA"])))
    assert from_cache["hit"] == "signature" and from_cache["sha256"] != prepared["sha256"], from_cache
    assert from_cache["plan"]["dependencies"] == report["dependencies"], from_cache
    assert "rea:pe-imports" not in from_cache["plan"]["evidence"], from_cache
    print("Managed provider fixture passed: rollback, discovery, digest reuse and PE evidence.")


def main(run_directory: Path, backend: str) -> None:
    sample = run_directory / "analysis fixture.exe"
    program = Path(__file__).parent / "fixtures/p0/program.c"
    subprocess.run(["x86_64-w64-mingw32-gcc", "-Os", "-mwindows", str(program),
                    "-o", str(sample)], check=True)
    verify_managed_runtime(run_directory, backend, sample)
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, payload))
            body = json.dumps({"message": {"content": json.dumps({
                "dlls_to_confirm": ["user32.dll", "unobserved.dll", "/etc/passwd"],
                "runtime_hints": ["vcrun2022", "--force"],
            })}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        env = dict(os.environ, EXE_MANAGER_REA=str(run_directory / "rea-disabled"))
        env.pop("EXEHARBOR_OLLAMA_MODEL", None)
        env.pop("EXEHARBOR_OLLAMA_PORT", None)
        config = Path(env["EXE_MANAGER_HOME"]) / "config"
        config.mkdir(parents=True, exist_ok=True)
        (config / "ollama.json").write_text(json.dumps({
            "model": "fixture-model", "port": server.server_address[1],
        }), encoding="utf-8")
        try:
            command = [backend, "--json", "prepare", "--", str(sample)]
            first = json.loads(subprocess.check_output(command, env=env))
            repeated = json.loads(subprocess.check_output(command, env=env))
        finally:
            server.shutdown()
            thread.join()

    assert first["plan"]["backend"] == "rules+ollama", first
    assert sorted(dep["name"] for dep in first["plan"]["dependencies"]
                  if dep["source"] == "manual") == ["user32.dll", "vcrun2022"], first
    assert all(dep["source"] != "winetricks" for dep in first["plan"]["dependencies"]), first
    assert repeated["hit"] == "sha256", repeated
    assert len(requests) == 1
    path, payload = requests[0]
    assert path == "/api/chat" and payload["model"] == "fixture-model"
    assert payload["format"]["required"] == ["dlls_to_confirm", "runtime_hints"]
    evidence = json.loads(payload["messages"][-1]["content"])
    for field, source in (("dlls_to_confirm", "imports"),
                          ("runtime_hints", "known_runtimes")):
        schema = payload["format"]["properties"][field]
        assert schema["items"]["enum"] == evidence[source]
        assert schema["maxItems"] == min(8, len(evidence[source]))
    assert payload["options"]["num_predict"] == 256
    assert str(sample) not in json.dumps(payload, ensure_ascii=False)
    env["EXEHARBOR_OLLAMA_MODEL"] = "another-model"
    assert json.loads(subprocess.check_output(command, env=env))["hit"] == "sha256"
    env["EXEHARBOR_OLLAMA_PORT"] = str(server.server_address[1])
    env["EXE_MANAGER_HOME"] = str(run_directory / "model-fallback-state")
    fallback = json.loads(subprocess.check_output(command, env=env))
    assert fallback["hit"] == "new"
    assert fallback["plan"]["backend"] == "rules"
    assert any("本机模型不可用" in note for note in fallback["plan"]["notes"]), fallback
    print("Analysis passed: stored model settings, loopback request, filtered suggestions, cache and fallback.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
