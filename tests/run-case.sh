#!/usr/bin/env bash
set -euo pipefail

tests=$(cd -- "$(dirname -- "$0")" && pwd)
suite=$1
deployment=$2
root=$(mktemp -d "${TMPDIR:-/tmp}/suite-$suite.XXXXXXXX")
trap 'rm -r -- "$root"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -m 700 "$root/tmp" "$root/home" "$root/runtime" "$root/desktop"
export HOME="$root/home" EXE_MANAGER_HOME="$root/state" TMPDIR="$root/tmp"
export XDG_DATA_HOME="$root/share" XDG_CONFIG_HOME="$root/config" XDG_CACHE_HOME="$root/cache"
export XDG_RUNTIME_DIR="$root/runtime" XDG_STATE_HOME="$root/xdg-state" XDG_DESKTOP_DIR="$root/desktop"
export PYTHONDONTWRITEBYTECODE=1 EXEHARBOR_LANG=zh
unset PYTHONOPTIMIZE EXEHARBOR_OLLAMA_MODEL EXEHARBOR_OLLAMA_PORT EXE_MANAGER_REA
cd "$root"
backend="$deployment/bin/exe-manager"
case "$suite" in
    native)
        if [[ $(head -c 4 "$backend") != $'\177ELF' ||
              -n $(find "$deployment" -name '*.py' -print -quit) ]]; then
            echo 'Deployment must contain the native backend and no Python modules.' >&2
            exit 1
        fi
        mkdir native-only-path
        for interpreter in python python3; do
            printf '#!/bin/sh\nexit 97\n' >"native-only-path/$interpreter"
            chmod +x "native-only-path/$interpreter"
        done
        export PATH="$root/native-only-path:$PATH"
        "$backend" --json key init >/dev/null
        "$backend" --json key status >/dev/null
        test "$("$backend" --json list | tr -d '[:space:]')" = '[]'
        ;;
    snapshots) python3 "$tests/snapshots.py" "$root" "$backend" ;;
    analysis) python3 "$tests/analysis_p0.py" "$root" "$backend" ;;
    rea) python3 "$tests/real_analysis.py" "$root" "$backend" ;;
    ai-protocol) python3 "$tests/ai_task_p0.py" "$root" "$deployment" --protocol-only ;;
    *)
        cp -a -- "$deployment" "$root/deployment"
        args=()
        case $suite in
            desktop) scenario=desktop_mime ;;
            ai-handoff) scenario=ai_task; args=(--handoff-only) ;;
            ai-*) scenario=ai_task; args=(--wine-phase "${suite#ai-}") ;;
            *) scenario=${suite//-/_} ;;
        esac
        bash "$tests/run-desktop-session.sh" "$root" "$scenario" "${args[@]}"
        ;;
esac
