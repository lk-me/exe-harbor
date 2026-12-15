# Optional unpacked Debian test dependencies. Do not install anything on the host.
if [[ -n ${EXEHARBOR_TEST_TOOL_ROOT:-} ]]; then
    tool_root=$(realpath -- "$EXEHARBOR_TEST_TOOL_ROOT")
    export PATH="$tool_root/usr/bin:$PATH"
    for lib in "$tool_root"/usr/lib/*-linux-gnu*; do
        [[ -d $lib ]] || continue
        export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        if [[ -d $lib/qt5/plugins ]]; then
            export QT_PLUGIN_PATH="$lib/qt5/plugins${QT_PLUGIN_PATH:+:$QT_PLUGIN_PATH}"
        fi
    done
    if [[ -d $tool_root/usr/share/nsis ]]; then
        export NSISDIR="$tool_root/usr/share/nsis"
    fi
fi
if [[ -x ${EXEHARBOR_BUNDLED_WINE:-/usr/lib/exeharbor/wine}/bin/wine ]]; then
    export PATH="${EXEHARBOR_BUNDLED_WINE:-/usr/lib/exeharbor/wine}/bin:$PATH"
fi
unset PYTHONOPTIMIZE
export PYTHONDONTWRITEBYTECODE=1 EXEHARBOR_LANG=zh
