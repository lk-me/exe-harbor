#!/usr/bin/env bash
# Run only inside run-desktop-session.sh with a fresh, disposable Wine prefix.
set -euo pipefail
tests=$(cd -- "$(dirname -- "$0")" && pwd)
export WINEPREFIX="$1/prefix" WINEDEBUG=-all
probe="$2/libexec/exeharbor/probes/window-probe-x64.exe"
wine=$(command -v wine)
timeout 60 "$wine" wineboot -u
fixtures="$WINEPREFIX/drive_c/fixtures"
mkdir -p "$fixtures"
for group in scope completed_page windows_requirement; do
    case $group in
        scope) name=scope; count=8 ;;
        completed_page) name=fixture; count=4 ;;
        windows_requirement) name=requirement; count=4 ;;
    esac
    for ((i=0; i<count; i++)); do
        x86_64-w64-mingw32-g++ -std=c++17 -Os -static -mwindows -DCASE_ID="$i" \
            "$tests/wizard_${group}_fixture.cpp" -o "$fixtures/$name$i.exe"
    done
    python3 "$tests/wizard_${group}.py" --wine "$wine" --probe "$probe" --fixtures 'C:\fixtures'
    echo "Wizard passed: $group ($count cases)"
done
