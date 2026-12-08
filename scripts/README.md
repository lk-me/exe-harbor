# scripts

[`package-debian`](package-debian) 生成面向 Debian 10 及更新版本的 amd64 安装包。界面使用系统 Qt 5 Widgets，后端使用随包提供的 Qt 运行库。安装、关联和构建参数见 [Debian 打包说明](debian-package.md)。

在仓库根目录执行 `cmake -S . -B build` 和 `cmake --build build`，再用 `./build/exe-manager --help` 查看原生命令。[`scripts/exe-manager`](exe-manager) 为既有源码树快捷方式提供兼容入口，直接转交给编译后的程序。

[`deploy-debian`](deploy-debian) 为 Debian 13 amd64 提供一键部署。从仓库根目录使用桌面账号执行 `./scripts/deploy-debian`。缺少依赖时，脚本通过 `sudo` 安装 Qt 构建组件、32/64 位 Wine、桌面集成和隔离试装工具。APT 已有 Winetricks 候选版本时一并安装。程序安装到 `~/.local/bin`，当前用户的 EXE/MSI 默认打开方式会设为 ExeHarbor。脚本会刷新桌面缓存并检查关联结果。

基本部署包含内置分析规则、模型任务入口和隔离试装工具。现有 Node.js、npm 和 JDK 满足下文要求时，可运行 `./scripts/deploy-debian --with-analysis` 一并部署 REA 和 Ghidra。

[`deploy`](deploy) 是包含本机分析组件的部署入口。从仓库根目录执行 `./scripts/deploy "$HOME/.local"`。它将 CMake 构建放在退出即清理的临时目录，先通过 `setup-analysis` 部署并校验组件，再执行 CMake 安装。可在安装前缀之后追加 CMake 配置参数。

当前固定 REA 6.10.1 和 Ghidra 12.2。部署前需已有兼容的 Node.js 与 npm、64 位 JDK 25 或更新版本，以及用于自动下载和解包的 `curl`、`unzip`。现有 Ghidra 目录可以通过 `GHIDRA_INSTALL_DIR` 复用。设置 `EXEHARBOR_GHIDRA_ARCHIVE` 可使用已下载的 Ghidra 官方发布包。部署后，原生后端在当前用户的数据目录下自动发现已安装的分析组件。 [REA 安装要求](https://github.com/morluto/rea/blob/main/docs/getting-started/installation.md) · [Ghidra 12.2 发布页](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build)

以下打包脚本处于规划阶段。

| 文件 | 职责 |
| --- | --- |
| `build-prefix.sh` | 构建机生成前缀模板：wineboot、winetricks、清理、打 tar.zst |
| `gen-manifest.sh` | 生成并校验 `manifest.json`，计算 sha256 |
| `build-installer.sh` | 组装 `build/stage/` 并调用 `makensis` |
| `verify.sh` | 产物检查：`file`、sha256、载荷清单 |

早期构建方案见 [构建与打包流程](../docs/04-构建与打包流程.md)。

### 构建引导程序的离线缓存

Rye 0.44.0 x64 的离线清单固定了上游 uv 0.6.3、CPython 3.12.9 Windows 发行包和 37 个 wheel 的 SHA-256。在源目录将两个原始归档命名为 `rye-uv.zip`、`rye-python.tar.zst`，将清单中的 wheel 按原文件名放在 `rye-wheels/`。从仓库根目录运行以下命令。构建器逐文件核验摘要，输出路径须尚未存在。 [上游 uv 归档](https://github.com/astral-sh/uv/releases/tag/0.6.3) · [上游 CPython 归档](https://github.com/astral-sh/python-build-standalone/releases/tag/20250212) · [锁定文件](offline/rye-0.44.0.sha256)

```sh
mkdir -p "$HOME/.cache/exe-manager/offline-installers"
scripts/offline/build-rye-cache "$source_directory" "$HOME/.cache/exe-manager/offline-installers/rye-cache-0.44.0.tar"
```

后端按原安装器 SHA-256 选择引导缓存，核对整包 SHA-512，再交给原安装器使用。安装结束由产品实际使用的解释器核对 17 个内部依赖版本，随后验收已安装的命令行入口。

### 构建已审阅的命令行离线缓存

`scripts/offline/build-console-bootstrap-cache` 读取发行方资产和 SHA-256 清单，构建归档并校验最终 SHA-512。以下命令准备 dda 0.40.1 的 Windows x64 缓存。

```bash
scripts/offline/build-console-bootstrap-cache \
  scripts/offline/dda-pyapp-0.40.1-x64-sources.json \
  "${XDG_CACHE_HOME:-$HOME/.cache}/exe-manager/offline-installers"
```

构建工具使用 Bash、jq、curl、unzip、GNU tar 和 gzip。缓存可复制到其他运行 ExeHarbor 的机器共用。
