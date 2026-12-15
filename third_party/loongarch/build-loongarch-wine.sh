#!/usr/bin/env bash
# Extracted & generalized from loongarch-wine-kit/scripts/{02-install-crt.sh,04-build-wine.sh}
# Configures and builds LoongArch64 native Wine (+ i386 WoW64 PE modules) from user-provided Wine source.
set -euo pipefail

: "${WINE_SRC:?Set WINE_SRC to the LoongArch Wine source directory}"
: "${WINE_BUILD:?Set WINE_BUILD to the Wine out-of-tree build directory}"
: "${WINE_INSTALL:?Set WINE_INSTALL to the Wine install prefix}"

helper_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
jobs="${JOBS:-$(nproc)}"

# Auto-discover LoongArch PE toolchain
if [[ -z "${TOOLCHAIN:-}" ]]; then
    for cand in "$HOME/loongarch-wine/toolchain-new" "$HOME/loongarch-wine/toolchain" "/opt/winebuild/toolchain" "/data/opt/winebuild/toolchain"; do
        if [[ -x "$cand/bin/loongarch64-w64-mingw32-clang" ]]; then
            TOOLCHAIN="$cand"
            break
        fi
    done
fi
if [[ -n "${TOOLCHAIN:-}" && -d "$TOOLCHAIN/bin" ]]; then
    export PATH="$TOOLCHAIN/bin:$PATH"
fi

# Include user-space dev deps when present (e.g. Loongnix non-root build env)
if [[ -d "$HOME/deps/usr/bin" ]]; then
    export PATH="$HOME/deps/usr/bin:$PATH"
fi
if [[ -d "$HOME/deps/usr/lib/loongarch64-linux-gnu" ]]; then
    export PKG_CONFIG_PATH="$HOME/deps/usr/lib/loongarch64-linux-gnu/pkgconfig:$HOME/deps/usr/share/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    export CPPFLAGS="-I$HOME/deps/usr/include -I$HOME/deps/usr/include/freetype2 ${CPPFLAGS:-}"
    export LDFLAGS="-L$HOME/deps/usr/lib/loongarch64-linux-gnu -Wl,-rpath-link,$HOME/deps/usr/lib/loongarch64-linux-gnu ${LDFLAGS:-}"
    export LD_LIBRARY_PATH="$HOME/deps/usr/lib/loongarch64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    [[ -d "$HOME/deps/usr/share/bison" ]] && export BISON_PKGDATADIR="$HOME/deps/usr/share/bison"
    [[ -x "$HOME/deps/usr/bin/m4" ]] && export M4="$HOME/deps/usr/bin/m4"
fi

# Auto-discover i386 PE compiler if not explicitly provided
if [[ -z "${i386_CC:-}" ]]; then
    if command -v i686-w64-mingw32-gcc >/dev/null 2>&1; then
        export i386_CC="i686-w64-mingw32-gcc"
    elif [[ -x "$HOME/loongarch-wine/bin/clang-i386" ]]; then
        export i386_CC="$HOME/loongarch-wine/bin/clang-i386"
    fi
fi

# Ensure minimal LoongArch64 PE CRT sysroot objects exist if TOOLCHAIN sysroot is missing crt2.o
if [[ -n "${TOOLCHAIN:-}" && -x "$TOOLCHAIN/bin/loongarch64-w64-mingw32-clang" ]]; then
    sysroot="$TOOLCHAIN/sysroot/loongarch64-w64-mingw32"
    if [[ ! -f "$sysroot/lib/crt2.o" && -f "$helper_dir/crt/crt0.S" ]]; then
        mkdir -p "$sysroot/include" "$sysroot/lib"
        "$TOOLCHAIN/bin/loongarch64-w64-mingw32-clang" -c "$helper_dir/crt/crt0.S" -o "$sysroot/lib/crt2.o"
        "$TOOLCHAIN/bin/loongarch64-w64-mingw32-clang" -c "$helper_dir/crt/empty.S" -o "$sysroot/lib/crtbegin.o"
        "$TOOLCHAIN/bin/loongarch64-w64-mingw32-clang" -c "$helper_dir/crt/empty.S" -o "$sysroot/lib/crtend.o"
        ar_bin="${TOOLCHAIN}/bin/loongarch64-w64-mingw32-ar"
        [[ -x "$ar_bin" ]] || ar_bin="${TOOLCHAIN}/bin/llvm-ar"
        if [[ -x "$ar_bin" ]]; then
            for lib in advapi32 gcc gcc_eh kernel32 mingw32 mingwex moldname msvcrt shell32 user32; do
                [[ -f "$sysroot/lib/lib$lib.a" ]] || "$ar_bin" rcs "$sysroot/lib/lib$lib.a"
            done
        fi
    fi
fi

mkdir -p "$WINE_BUILD"

if (( $# > 0 )) || [[ ! -f "$WINE_BUILD/Makefile" ]]; then
    if (( $# == 0 )); then
        if [[ -n "${i386_CC:-}" ]]; then
            set -- --enable-archs=i386,loongarch64 --without-oss
        else
            set -- --enable-archs=loongarch64 --without-oss
        fi
    fi
    ( cd "$WINE_BUILD" && "$WINE_SRC/configure" --prefix="$WINE_INSTALL" --disable-tests "$@" )
fi

# Apply known LoongArch64 Wine Makefile fix: ensure COMPILER_RT_PE_LIBS is populated
if grep -q '^COMPILER_RT_PE_LIBS *= *$' "$WINE_BUILD/Makefile"; then
    crt_lib="$WINE_BUILD/libs/compiler-rt/loongarch64-windows/libcompiler-rt.a"
    if [[ -f "$crt_lib" ]]; then
        sed -i "s|^COMPILER_RT_PE_LIBS *= *\$|COMPILER_RT_PE_LIBS = $crt_lib|" "$WINE_BUILD/Makefile"
    fi
fi

make -C "$WINE_BUILD" -j"$jobs"
if [[ "${DO_INSTALL:-0}" == "1" ]]; then
    make -C "$WINE_BUILD" install "prefix=$WINE_INSTALL"
fi
