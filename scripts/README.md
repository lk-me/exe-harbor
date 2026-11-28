# scripts

[`exe-manager`](exe-manager) 是源码运行入口。从仓库根目录执行 `./scripts/exe-manager --help` 即可查看命令。

构建与打包脚本仍处于规划阶段。

| 文件 | 职责 |
| --- | --- |
| `build-prefix.sh` | 构建机生成前缀模板：wineboot、winetricks、清理、打 tar.zst |
| `gen-manifest.sh` | 生成并校验 `manifest.json`，计算 sha256 |
| `build-installer.sh` | 组装 `build/stage/` 并调用 `makensis` |
| `verify.sh` | 产物检查：`file`、sha256、载荷清单 |

早期构建方案见 [构建与打包流程](../docs/04-构建与打包流程.md)。
