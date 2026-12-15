#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
用法：./start-wine.sh [--prefix 目录] [--soft-count N] [--hw-count N] [--] EXE或Wine命令 [参数...]
例如：./start-wine.sh --prefix "$HOME/wine-myapp" "/路径/程序.exe"
      ./start-wine.sh --prefix "$HOME/wine-myapp" --soft-count 1 "/路径/程序.exe"
      ./start-wine.sh --prefix "$HOME/wine-myapp" --hw-count 2 "/路径/程序.exe"
      ./start-wine.sh --prefix "$HOME/wine-myapp" winecfg
      ./start-wine.sh --version
前缀优先级：--prefix、WINEPREFIX、$HOME/.wine-loongarch64。
DXVA2 解码控制（默认不传为全硬解）：
  --soft-count N  为前缀内前 N 个视频进程分配软解名额（等价于 WINE_DXVA2_SOFT_COUNT=N）
  --hw-count N    限制前缀内最多 N 路并发 DXVA2 硬解，超出自动回退软解（等价于 WINE_DXVA2_MAX_HW=N）
EOF
}

prefix=${WINEPREFIX-"$HOME/.wine-loongarch64"}
soft_count=""
hw_count=""
while (( $# > 0 )); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --prefix)
            if (( $# < 2 )) || [[ -z $2 ]]; then usage >&2; exit 2; fi
            prefix=$2
            shift 2
            ;;
        --soft-count)
            if (( $# < 2 )) || [[ ! $2 =~ ^[0-9]+$ ]]; then usage >&2; exit 2; fi
            soft_count=$2
            shift 2
            ;;
        --hw-count)
            if (( $# < 2 )) || [[ ! $2 =~ ^[0-9]+$ ]]; then usage >&2; exit 2; fi
            hw_count=$2
            shift 2
            ;;
        --)
            shift
            break
            ;;
        *)
            break
            ;;
    esac
done
if (( $# == 0 )) || [[ -z $prefix ]]; then usage >&2; exit 2; fi

launcher=$(realpath -e -- "${BASH_SOURCE[0]}")
bindir="${launcher%/*}/install11/bin"
if [[ ! -x $bindir/wine || ! -x $bindir/wineserver ]]; then
    printf '请将脚本放在解压目录中，与 install11 相邻。\n' >&2
    exit 1
fi
export WINEPREFIX
WINEPREFIX=$(realpath -m -- "$prefix")
if [[ -n $soft_count ]]; then
    export WINE_DXVA2_SOFT_COUNT=$soft_count
fi
if [[ -n $hw_count ]]; then
    export WINE_DXVA2_MAX_HW=$hw_count
fi
export WINELOADER="$bindir/wine" WINESERVER="$bindir/wineserver"
exec "$WINELOADER" "$@"
