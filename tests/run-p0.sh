#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
run_wine=false
run_gui=false
run_desktop=false
run_analysis=false
run_management=false
run_dependencies=false
run_key_rotation=false
run_remote_analysis=false
run_remote_install=false
run_ai_task=false
run_ai_handoff=false
while [[ ${1:-} == --wine || ${1:-} == --gui || ${1:-} == --desktop || ${1:-} == --analysis ||
         ${1:-} == --management || ${1:-} == --dependencies || ${1:-} == --key-rotation ||
         ${1:-} == --remote-analysis || ${1:-} == --remote-install || ${1:-} == --ai-task ||
         ${1:-} == --ai-handoff ]]; do
    case $1 in
        --wine) run_wine=true ;;
        --gui) run_gui=true ;;
        --desktop) run_desktop=true ;;
        --analysis) run_analysis=true ;;
        --management) run_management=true ;;
        --dependencies) run_dependencies=true ;;
        --key-rotation) run_key_rotation=true ;;
        --remote-analysis) run_remote_analysis=true ;;
        --remote-install) run_remote_install=true ;;
        --ai-task) run_ai_task=true ;;
        --ai-handoff) run_ai_handoff=true ;;
    esac
    shift
done

run_dir=$(mktemp -d "${EXEHARBOR_TEST_PARENT:-/tmp}/exeharbor-p0.XXXXXXXX")
xvfb_pid=
cleanup() {
    local status=$?
    if $run_wine && [[ -d $run_dir/state ]]; then
        while IFS= read -r -d '' registry; do
            if [[ -n ${EXEHARBOR_TEST_ALT_WINE_BIN:-} ]]; then
                WINEPREFIX="${registry%/system.reg}" timeout 10 \
                    "$EXEHARBOR_TEST_ALT_WINE_BIN/wineserver" -k >/dev/null 2>&1 || true
            fi
            WINEPREFIX="${registry%/system.reg}" timeout 10 wineserver -k >/dev/null 2>&1 || true
        done < <(find "$run_dir/state" -type f -name system.reg -print0)
    fi
    if [[ -n $xvfb_pid ]]; then
        kill "$xvfb_pid" 2>/dev/null || true
        wait "$xvfb_pid" 2>/dev/null || true
    fi
    if ! rm -rf -- "$run_dir"; then
        printf 'Failed to remove test directory: %s\n' "$run_dir" >&2
        exit 1
    fi
    printf 'Removed test directory: %s\n' "$run_dir"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'P0 test directory: %s\n' "$run_dir"
export EXE_MANAGER_HOME="$run_dir/state"
export XDG_DATA_HOME="$run_dir/share" XDG_CONFIG_HOME="$run_dir/config"
export XDG_CACHE_HOME="$run_dir/cache" XDG_DESKTOP_DIR="$run_dir/desktop"
export XDG_RUNTIME_DIR="$run_dir/runtime" TMPDIR="$run_dir/tmp"
export PYTHONDONTWRITEBYTECODE=1
mkdir -m 700 -- "$XDG_RUNTIME_DIR" "$TMPDIR" "$XDG_DESKTOP_DIR"
cd -- "$run_dir"

cmake -S "$project_dir" -B "$run_dir/build" "$@"
cmake --build "$run_dir/build" --parallel 2
cmake --install "$run_dir/build" --prefix "$run_dir/deployment"
ctest --test-dir "$run_dir/build" --output-on-failure

native_backend="$run_dir/deployment/bin/exe-manager"
if [[ $(head -c 4 "$native_backend") != $'\177ELF' ||
      -n $(find "$run_dir/deployment" -name '*.py' -print -quit) ]]; then
    printf 'Deployment must contain the native backend and no Python modules.\n' >&2
    exit 1
fi
mkdir -- "$run_dir/native-only-path"
for interpreter in python python3; do
    printf '#!/bin/sh\nexit 97\n' >"$run_dir/native-only-path/$interpreter"
    chmod +x "$run_dir/native-only-path/$interpreter"
done
(
    export PATH="$run_dir/native-only-path:$PATH"
    export EXE_MANAGER_HOME="$run_dir/native-smoke"
    "$native_backend" --json key init >/dev/null
    "$native_backend" --json key status >/dev/null
    test "$("$native_backend" --json list | tr -d '[:space:]')" = '[]'
)

if $run_analysis; then
    python3 "$project_dir/tests/analysis_p0.py" "$run_dir" \
        "$run_dir/deployment/libexec/exeharbor/scripts/exe-manager"
fi
if $run_desktop; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" desktop_mime
fi
if $run_management; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" management
fi
if $run_dependencies; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" dependencies
fi
if $run_key_rotation; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" key_rotation
fi
if $run_remote_analysis; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" remote_analysis
fi
if $run_remote_install; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" remote_install
fi
if $run_ai_task; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" ai_task
elif $run_ai_handoff; then
    bash "$project_dir/tests/run-desktop-session.sh" "$run_dir" ai_task --handoff-only
fi
if $run_wine || $run_gui; then
    Xvfb -displayfd 3 -screen 0 1024x768x24 -nolisten tcp -ac \
        3>"$run_dir/display" >"$run_dir/xvfb.log" 2>&1 &
    xvfb_pid=$!
    for attempt in {1..50}; do
        [[ ! -s $run_dir/display ]] || break
        sleep 0.1
    done
    if [[ ! -s $run_dir/display ]]; then
        cat "$run_dir/xvfb.log" >&2
        exit 1
    fi
    export DISPLAY=":$(cat "$run_dir/display")"
fi
if $run_gui; then
    python3 "$project_dir/tests/gui_p0.py" "$run_dir/deployment"
fi
if $run_wine; then
    export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe='
    python3 "$project_dir/tests/wine_p0.py" "$run_dir" \
        "$run_dir/deployment/libexec/exeharbor/scripts/exe-manager"
fi
