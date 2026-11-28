# scripts

[`exe-manager`](exe-manager) 是源码运行入口。从仓库根目录执行 `./scripts/exe-manager --help` 即可查看命令。

[`deploy`](deploy) 是包含本机分析组件的部署入口。从仓库根目录执行 `./scripts/deploy "$HOME/.local"`。它将 CMake 构建放在退出即清理的临时目录，先通过 `setup-analysis` 部署并校验组件，再执行 CMake 安装。可在安装前缀之后追加 CMake 配置参数。

当前固定 REA 6.10.1 和 Ghidra 12.2。部署前需已有兼容的 Node.js 与 npm、64 位 JDK 25 或更新版本，以及用于自动解包的 `unzip`。现有 Ghidra 目录可以通过 `GHIDRA_INSTALL_DIR` 复用。设置 `EXEHARBOR_GHIDRA_ARCHIVE` 可使用已下载的 Ghidra 官方发布包。部署后，在当前用户的数据目录下自动发现已安装的分析组件。 [REA 安装要求](https://github.com/morluto/rea/blob/main/docs/getting-started/installation.md) · [Ghidra 12.2 发布页](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build)

以下打包脚本处于规划阶段。

| 文件 | 职责 |
| --- | --- |
| `build-prefix.sh` | 构建机生成前缀模板：wineboot、winetricks、清理、打 tar.zst |
| `gen-manifest.sh` | 生成并校验 `manifest.json`，计算 sha256 |
| `build-installer.sh` | 组装 `build/stage/` 并调用 `makensis` |
| `verify.sh` | 产物检查：`file`、sha256、载荷清单 |

早期构建方案见 [构建与打包流程](../docs/04-构建与打包流程.md)。
