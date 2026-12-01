#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [[ $1 != --session ]]; then
    root=$1
    scenario=$2
    session="$root/$scenario"
    mkdir -m 700 -- "$session" "$session/home" "$session/user-run" "$session/shm"
    bounds=()
    if [[ -n ${EXEHARBOR_TEST_TOOL_ROOT:-} ]]; then
        tool_root=$(realpath -- "$EXEHARBOR_TEST_TOOL_ROOT")
        bounds+=(--ro-bind "$tool_root" "$tool_root")
    fi
    unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS DBUS_SESSION_BUS_PID SESSION_MANAGER
    isolated=/tmp/exeharbor-test
    if ! bwrap --die-with-parent --unshare-pid --ro-bind / / --dev-bind /dev /dev --proc /proc \
        --bind "$session/home" "$HOME" --bind "$root/tmp" /tmp \
        --ro-bind "$project_dir" "$project_dir" --bind "$root" "$isolated" \
        --bind "$session/shm" /dev/shm --bind "$session/user-run" "/run/user/$(id -u)" \
        "${bounds[@]}" --chdir "$isolated" --setenv TMPDIR /tmp \
        --setenv XDG_RUNTIME_DIR "/run/user/$(id -u)" \
        dbus-run-session -- bash "$project_dir/tests/run-desktop-session.sh" --session "$isolated" "$scenario" "${@:3}" \
        > "$session/session.log" 2>&1; then
        tail -n 50 "$session/session.log" >&2
        exit 1
    fi
    grep -E '^(Desktop|Management|Local dependencies|Key rotation|Remote analysis|Remote install|AI task|Interactive AI handoff|AI cached results|AI failure recovery) passed:' "$session/session.log"
    exit 0
fi

root=$2
scenario=$3
session="$root/$scenario"
export EXE_MANAGER_HOME="$session/state" XDG_DATA_HOME="$session/share"
export XDG_CONFIG_HOME="$session/config" XDG_CACHE_HOME="$session/cache"
export XDG_STATE_HOME="$session/xdg-state" XDG_DESKTOP_DIR="$session/desktop"
export XDG_RUNTIME_DIR="/run/user/$(id -u)" QT_QPA_PLATFORM=xcb
export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 QT_ACCESSIBILITY=1
export EXE_MANAGER_REA="$session/rea-disabled" LANG=C.UTF-8 LC_ALL=C.UTF-8
export EXEHARBOR_AI_TASKS=0
export EXEHARBOR_OLLAMA_MODEL= EXE_MANAGER_WIN_VERSION=win10 EXE_MANAGER_WIN7_X86=0
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe='
mkdir -p -- "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME/thumbnails/normal" \
    "$XDG_STATE_HOME" "$XDG_DESKTOP_DIR"
ulimit -c 0
Xvfb -displayfd 3 -screen 0 1280x800x24 -nolisten tcp -ac \
    3>"$session/display" >"$session/xvfb.log" 2>&1 &
xvfb_pid=$!
wm_pid=
cleanup() {
    if [[ -d $EXE_MANAGER_HOME ]]; then
        while IFS= read -r -d '' registry; do
            WINEPREFIX="${registry%/system.reg}" timeout 10 wineserver -k >/dev/null 2>&1 || true
        done < <(find "$EXE_MANAGER_HOME" -type f -name system.reg -print0)
    fi
    if [[ -n $wm_pid ]]; then
        kill "$wm_pid" 2>/dev/null || true
    fi
    kill "$xvfb_pid" 2>/dev/null || true
}
trap cleanup EXIT
for attempt in {1..50}; do
    [[ ! -s $session/display ]] || break
    sleep 0.1
done
if [[ ! -s $session/display ]]; then
    cat "$session/xvfb.log" >&2
    exit 1
fi
export DISPLAY=":$(cat "$session/display")"
dbus-update-activation-environment DISPLAY QT_QPA_PLATFORM XDG_RUNTIME_DIR \
    XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME
openbox > "$session/openbox.log" 2>&1 &
wm_pid=$!
phase=p1
if [[ $scenario == desktop_mime ]]; then
    python3 "$project_dir/tests/desktop_p0.py" "$session" "$root/deployment"
    exit 0
elif [[ $scenario == remote_analysis || $scenario == remote_install ]]; then
    phase=p2
elif [[ $scenario == ai_task ]]; then
    unset EXEHARBOR_AI_TASKS
    phase=p0
fi
python3 "$project_dir/tests/${scenario}_${phase}.py" "$session" "$root/deployment" "${@:4}"
