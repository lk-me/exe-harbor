#!/usr/bin/env bash
# Extracted & generalized from loongarch-wine-kit/patches/box64/build-wowbox64.sh
# Builds wowbox64.dll (LoongArch64 WoW64 x86 translation backend -> wow64cpu.dll)
# from user-supplied Box64/WowBox64 source and Wine headers.
set -euo pipefail

if [[ ${1:-} == --help ]]; then
    cat <<'EOF'
Usage: build-wowbox64.sh [--install-wine WINE_INSTALL_DIR]
Required env:
  BOX64_SRC          Path to Box64 / WowBox64 source tree (contains wine/wow64/CMakeLists.txt)
  WINE_SRC           Path to patched LoongArch Wine source tree (contains include/ntdef.h)
  WINE_BUILD_INCLUDE Path to configured Wine build include dir (contains config.h)
Optional env:
  WOWBOX64_BUILD     Build output directory (default: $BOX64_SRC/build-wowbox64)
  TOOLCHAIN          LoongArch PE toolchain dir containing bin/loongarch64-w64-mingw32-clang
  CMAKE              CMake binary path (auto-detects cmake or ~/cmake-boot/install/bin/cmake)
  JOBS               Parallel jobs (default: nproc)
  LLVM_BIN_DIR       LLVM bin dir for lld/llvm-ar (default: dirname of loongarch64-w64-mingw32-clang)
EOF
    exit 0
fi

install_wine=""
while (( $# > 0 )); do
    case "$1" in
        --install-wine)
            [[ $# -ge 2 ]] || { echo "Missing argument for --install-wine" >&2; exit 2; }
            install_wine="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

: "${BOX64_SRC:?Set BOX64_SRC to the Box64/WowBox64 source tree}"
: "${WINE_SRC:?Set WINE_SRC to the LoongArch Wine source tree}"
: "${WINE_BUILD_INCLUDE:?Set WINE_BUILD_INCLUDE to the configured Wine build include directory}"

box64_src=$(realpath -e -- "$BOX64_SRC")
wine_src=$(realpath -e -- "$WINE_SRC")
wine_include=$(realpath -e -- "$WINE_BUILD_INCLUDE")
source_dir="$box64_src/wine/wow64"
output_dir=$(realpath -m -- "${WOWBOX64_BUILD:-$box64_src/build-wowbox64}")
recipe_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# Auto-discover LoongArch PE toolchain and CMake if not already on PATH
if [[ -n "${TOOLCHAIN:-}" && -d "$TOOLCHAIN/bin" ]]; then
    export PATH="$TOOLCHAIN/bin:$PATH"
else
    for cand in "$HOME/loongarch-wine/toolchain-new" "$HOME/loongarch-wine/toolchain" "/opt/winebuild/toolchain" "/data/opt/winebuild/toolchain"; do
        if [[ -x "$cand/bin/loongarch64-w64-mingw32-clang" ]]; then
            export PATH="$cand/bin:$PATH"
            break
        fi
    done
fi
if [[ -d "$HOME/deps/usr/bin" ]]; then
    export PATH="$HOME/deps/usr/bin:$PATH"
fi
if [[ -d "$HOME/deps/usr/lib/loongarch64-linux-gnu" ]]; then
    export LD_LIBRARY_PATH="$HOME/deps/usr/lib/loongarch64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

cmake_bin="${CMAKE:-}"
if [[ -z "$cmake_bin" ]]; then
    if [[ -x "$HOME/cmake-boot/install/bin/cmake" ]]; then
        cmake_bin="$HOME/cmake-boot/install/bin/cmake"
    else
        cmake_bin="$(command -v cmake || true)"
    fi
fi

test -x "$cmake_bin" || { echo "cmake not found (set CMAKE=...)" >&2; exit 1; }
test -f "$source_dir/CMakeLists.txt" || { echo "Missing $source_dir/CMakeLists.txt" >&2; exit 1; }
test -f "$wine_src/include/ntdef.h" || { echo "Missing $wine_src/include/ntdef.h" >&2; exit 1; }
test -f "$wine_include/config.h" || { echo "Missing $wine_include/config.h" >&2; exit 1; }

pe_cc="$(command -v loongarch64-w64-mingw32-clang || true)"
test -x "$pe_cc" || { echo "loongarch64-w64-mingw32-clang not found in PATH or TOOLCHAIN" >&2; exit 1; }
export LLVM_BIN_DIR="${LLVM_BIN_DIR:-$(dirname "$pe_cc")}"

# Generate git_head.h expected by Box64 standalone WoW64 CMake project
git_revision="local"
if git -C "$box64_src" rev-parse --short HEAD >/dev/null 2>&1; then
    git_revision=$(git -C "$box64_src" rev-parse --short HEAD)
fi
git_header="$box64_src/src/git_head.h"
definition="#define GITREV \"$git_revision\""
if ! grep -Fxq -- "$definition" "$git_header" 2>/dev/null; then
    printf '%s\n' "$definition" > "$git_header"
fi

args=()
while IFS= read -r argument; do
    [[ -z "$argument" || "$argument" == @CMAKE@ ]] && continue
    argument="${argument//@BOX64@/"$box64_src"}"
    argument="${argument//@WINE@/"$wine_src"}"
    argument="${argument//@WINEINC@/"$wine_include"}"
    argument="${argument//@SRC@/"$source_dir"}"
    args+=("${argument//@BUILD@/"$output_dir"}")
done < "$recipe_dir/wowbox64.cmake-args"

# Fallback to Unix Makefiles if ninja is unavailable
if ! command -v ninja >/dev/null 2>&1; then
    filtered=()
    for a in "${args[@]}"; do
        [[ "$a" == "-GNinja" ]] && continue
        filtered+=("$a")
    done
    args=("${filtered[@]}")
fi

"$cmake_bin" "${args[@]}"
"$cmake_bin" --build "$output_dir" --target wowbox64 --parallel "${JOBS:-$(nproc)}"
test -s "$output_dir/wowbox64.dll"

if [[ -n "$install_wine" ]]; then
    install_dir=$(realpath -e -- "$install_wine")
    target_dir=""
    for sub in "lib/wine/loongarch64-windows" "lib64/wine/loongarch64-windows" "lib/loongarch64-linux-gnu/wine/loongarch64-windows"; do
        if [[ -d "$install_dir/$sub" ]]; then
            target_dir="$install_dir/$sub"
            break
        fi
    done
    test -n "$target_dir" || { echo "No loongarch64-windows directory under $install_dir" >&2; exit 1; }
    install -m 0644 "$output_dir/wowbox64.dll" "$target_dir/wow64cpu.dll"
fi

printf '%s\n' "$output_dir/wowbox64.dll"
