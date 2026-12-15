#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
suites=(native)
while [[ ${1:-} == --* ]]; do
    case $1 in
        --all|--analysis|--rea|--snapshots|--ai-protocol|--ai-task|--ai-handoff|--ai-recovery|--ai-formal|--ai-readiness|--ai-profile|--wine|--msi|--probes|--wizard|--gui|--desktop|--management|--dependencies|--key-rotation|--remote-analysis|--remote-install)
            suites+=("${1#--}") ;;
        --) shift; break ;;
        *) break ;; # Remaining arguments belong to CMake.
    esac
    shift
done
run_dir=$(mktemp -d "${EXEHARBOR_TEST_PARENT:-/tmp}/exeharbor-p0.XXXXXXXX")
run_dir=$(realpath -- "$run_dir")
cleanup() {
    local status=$?
    cd /
    rm -r -- "$run_dir" || exit 1
    printf 'Removed test directory: %s\n' "$run_dir"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'ExeHarbor test directory: %s\n' "$run_dir"
export EXE_MANAGER_HOME="$run_dir/state" XDG_DATA_HOME="$run_dir/share"
export XDG_CONFIG_HOME="$run_dir/config" XDG_CACHE_HOME="$run_dir/cache"
export XDG_DESKTOP_DIR="$run_dir/desktop" XDG_STATE_HOME="$run_dir/xdg-state"
export XDG_RUNTIME_DIR="$run_dir/runtime" TMPDIR="$run_dir/tmp"
export PYTHONDONTWRITEBYTECODE=1
unset PYTHONOPTIMIZE WINEPREFIX WINEARCH WINESERVER WINELOADER EXEHARBOR_OLLAMA_MODEL EXEHARBOR_OLLAMA_PORT
mkdir -m 700 -- "$XDG_RUNTIME_DIR" "$TMPDIR" "$XDG_DESKTOP_DIR" "$run_dir/home"
cd -- "$run_dir"
cmake -S "$project_dir" -B build "$@" -DBUILD_TESTING=ON \
    "-DEXEHARBOR_TEST_SUITES=$(IFS=';'; echo "${suites[*]}")"
cmake --build build --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
cmake --install build --prefix "$run_dir/build/test-install"

# Resolve CTest before isolating HOME (user-local CMake launchers may use it).
cd build
ctest_bin=$(sed -n 's/^CMAKE_CTEST_COMMAND:INTERNAL=//p' CMakeCache.txt)
# Require a registered native smoke test even on CTest versions that treat
# an empty test set as success.
grep -q 'add_test(.*installed_native' CTestTestfile.cmake
source "$project_dir/tests/test-environment.sh"
export HOME="$run_dir/home" QT_QPA_PLATFORM=offscreen
unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
options=(--output-on-failure --parallel "${EXEHARBOR_TEST_JOBS:-1}" --timeout 1200)
if [[ ${EXEHARBOR_TEST_VERBOSE:-0} == 1 ]]; then
    options+=(--verbose)
fi
"${ctest_bin:-ctest}" "${options[@]}"
