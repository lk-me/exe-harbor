# ExeHarbor

**简体中文** · [English](README.en.md)

面向 Debian 的 Windows 程序安装与管理工具。ExeHarbor 分析 `.exe` 和 `.msi`，生成依赖计划，通过 Wine 试装、启动验收并管理已安装应用。

当前版本为 **v0.1.0（开发原型）**，已提供命令行和原生 C++ Qt Widgets 界面。当前优先验证从双击 `.exe` 到安装可启动的流程，实际兼容性取决于目标程序、Wine 和运行库。

## 当前功能

- 用本地规则识别 PE、MSI 和常见压缩包，推断安装器类型和运行库依赖。检测到 [REA](https://github.com/morluto/rea) 时尝试调用它，失败时回退到本地规则。
- 用 SQLite 保存分析结果和安装计划。同一文件按 SHA-256 复用已有计划。不同 PE 可以按导入库签名复用依赖清单，并分别验收启动。
- 新建 Wine 前缀统一使用 `win64`，安装包架构仍用于分析、依赖选择和匹配。WoW64 本地正式安装按目标 Windows 版本共用前缀。
- 从命令行或图形界面安装、启动、打开应用目录和卸载。可按安装包 SHA-256 选择已核对的 WinGet 静默参数。优先按厂商的 MSI 桌面入口或本次安装创建的 Windows 快捷方式识别主程序。
- 试装和正式安装分别核对目标产品。桌面应用需持续显示可用窗口，要求登录时还需识别账号和密码或服务器地址输入框。命令行、服务及无窗口 MSI 组件分别核对命令输出、进程注册或产品注册与文件。随包解压工具和激活页不能通过主程序验收。每个原包的阶段、原因和任务编号见[回归样本清单](docs/08-回归测试样本清单.md)。
- 图形向导会为有静默参数的安装器默认启用预安装，记录文件变更、发生变化的注册表文件和实际加载的 DLL。
- 交互安装可自动点击可识别的「下一步」「安装」「完成」。协议和安装选项由用户确认。AI 安装要求验证登录输入框时，交互向导沿用该要求。
- WineHQ AppDB 将 Bronze 及以上报告保存到独立表并断点续跑。AI 安装向导在报告精确匹配且方案可执行时，展示报告原文地址、Wine 版本、Windows 配置和依赖，由用户选择 ExeHarbor 或 AppDB 方案。只有内置数据时直接验证。

压缩包需要先手动解压，再选择内部安装器。部署脚本可准备 REA 与 Ghidra，本机模型通过 Ollama 提供。单租户远程分析与受控试装可自托管，deb 打包仍在路线图中。

已在 Debian 13、Dolphin、Qt 6.8 和 Wine 10.0 上验证 32 位 NSIS 安装器。启用 REA/Ghidra 和 Ollama 本机模型时，双击进入向导，试装和正式安装成功，Windows 程序自动启动。本机规则模式也通过了再次启动和快捷方式回归。 [复现步骤与测试样例](tests/README.md)

## 架构

```mermaid
flowchart LR
    File["双击 .exe / .msi"] --> MIME["用户级 MIME 关联"]
    MIME --> Qt["C++ Qt Widgets 安装向导"]
    Qt -->|QProcess / JSON Lines| Service["exe-manager（C++ / Qt）"]
    CLI["exe-manager CLI"] --> Service
    Service --> Analysis["PE 分析与依赖计划"]
    Analysis -.-> REA["本机 REA / Ghidra"]
    Service -.-> Model["AI 对话模板 / Ollama 或 DeepSeek"]
    Service --> DB[("SQLite<br/>指纹、计划、验收、应用、审计")]
    Service -.-> Remote["Qt Network /v1 自托管服务"]
    Timer["systemd 用户定时器"] --> AppDB["WineHQ AppDB 同步"]
    AppDB --> DB
    Service --> Trial["独立 Wine 前缀试装"]
    Trial -->|用户确认| Prefix["正式安装到受管 Wine 前缀"]
    Prefix --> Wine["本机启动验收"]
    Wine --> Shortcut["应用菜单和桌面快捷方式"]
    Shortcut --> Service
```

| 模块 | 职责 |
| --- | --- |
| 桌面入口与 CLI | 用户级 MIME 关联将文件交给 Qt Widgets 向导。向导通过 QProcess 调用同一套 C++/Qt 后端的 JSON 接口。 |
| 安装服务与分析 | 依次查询已装记录、SHA-256 计划和导入库依赖清单，缓存未命中时运行完整分析。用户确认后才执行安装。 |
| Wine 执行与证据 | 试装使用独立临时 `win64` 前缀。WoW64 本地正式安装优先使用对应 Windows 版本的共用前缀，其他模式按应用管理。 |
| AppDB 同步 | 使用独立 SQLite 表保存 Bronze 及以上公开报告和采集断点。原包摘要、架构与 Wine 版本均匹配时才提供试装建议。 |
| SQLite 与快捷方式 | 保存分析和安装状态，已安装程序可从同一安装文件或快捷方式再次启动。 |

安装包架构、Wine 前缀位宽和 Windows 版本分别记录。Wine 进程以当前用户权限运行。

自托管后端通过 `/v1` 提供特征分析、受控试装、指纹查询和依赖制品分发。计划中的 deb 打包将使用所选应用的前缀快照。 [架构文档](docs/00-框架架构.md) · [远程服务端设计](docs/06-远程服务端设计.md)

## 快速开始

桌面、CLI 和自托管服务均由 C++17、Qt 6 和 CMake 构建。运行时需要 Qt Core、Widgets、Network、Sql 的 SQLite 驱动和 zlib。可选桌面集成测试使用 Python 驱动。安装和启动 Windows 程序需要 Wine 及匹配的位数支持。依赖安装按需使用 Winetricks。

### Debian 13 一键部署

从仓库根目录以桌面账号运行以下命令。脚本按需通过 `sudo` 安装 Qt 构建依赖和 32/64 位 Wine，将原生程序安装到 `~/.local/bin`，并为当前用户注册 `.exe` 和 `.msi` 的默认打开方式。

```bash
./scripts/deploy-debian
```

部署后可从应用菜单打开 ExeHarbor，或在文件管理器双击 EXE/MSI。从应用菜单首次启动时可复制并校验本机 Key。已有 REA/Ghidra 的部署前置条件时可加 `--with-analysis`。 [部署选项](scripts/README.md)

### 选择 Wine 运行时

打开「设置 → Wine 运行时…」，输入完整 Wine 安装目录或其中的 `bin/wine`，保存时会检查版本。留空后保存可切回系统 Wine。新前缀统一使用 `win64`，运行 32 位程序时需要所选 Wine 提供 32 位支持。

```bash
exe-manager wine-runtime set /opt/wine/bin/wine
exe-manager wine-runtime status
exe-manager wine-runtime reset
```

### 使用本机 AI 安装

默认本地模式下双击 EXE/MSI，选择 DeepSeek 或本机 Ollama。使用 DeepSeek 时输入模型服务的 API Key 并确认发送分析摘要。勾选「记住模型设置和 API Key」后下次可以复用。首次分析 EXE 前请准备 REA/Ghidra。

向导自动检查安装日志、卸载注册项和程序窗口。可选「必须验证登录输入框」要求看到账号密码或可编辑的服务器地址输入框。持续白屏和明确的启动错误会阻止成功登记。普通 EXE 可按便携应用试跑，需要人工操作的安装器可进入交互向导。WoW64 的新应用共用 Windows 7 前缀，Windows 7 试装遇到兼容性问题时可在 Windows 10 隔离复验，通过后使用单独的 Windows 10 共用前缀。当前对话和「工具 → 审计与日志」均可导出 AI 对话。[本机 AI 与统一消息流](docs/07-本机AI安装任务设计.md)

无人值守测试已获得安装许可授权时，可在 `exe-manager install` 上同时传入 `--yes --expected-sha <SHA-256> --accept-installer-license`。授权仅用于本次命令对应的原包。执行器能操作可识别的许可按钮，以及 MSI 执行序列中声明的许可属性。产品激活仍需有效许可证。


### 从源码运行

```bash
git clone git@github.com:lk-me/exe-harbor.git
cd exe-harbor
cmake -S . -B build
cmake --build build
./build/exe-manager --help
./build/exe-manager doctor
```

将下面的示例路径替换为自己的安装文件。第一条命令只做规则分析，第二条命令会展示安装计划并在终端中请求确认。

```bash
./build/exe-manager analyze --no-rea "/path/to/setup.exe"
./build/exe-manager install --preinstall "/path/to/setup.exe"
./build/exe-manager list
```

若安装器没有已识别的静默参数，可以去掉 `--preinstall`，改用 `--interactive` 打开其安装界面。

### 使用图形界面

在 Debian 13 上安装构建依赖并用 CMake 构建。启动管理器后可选择安装文件，也可以直接传入路径。

```bash
sudo apt install build-essential cmake qt6-base-dev libqt6sql6-sqlite zlib1g-dev libxml2-dev g++-mingw-w64-i686-posix g++-mingw-w64-x86-64-posix msitools
cmake -S . -B build
cmake --build build
./build/exeharbor
./build/exeharbor "/path/to/setup.exe"
```

桌面上的双击关联由用户主动注册。可在管理器的**工具 → 注册 .exe 双击处理器**中启用，或执行 `./build/exeharbor --register-mime`。注册会修改当前用户对相关文件类型的默认打开方式。

如果 KDE Dolphin 显示「执行」确认，点击后会进入 ExeHarbor 向导，再由你确认安装。也可以右键选择「打开方式 → ExeHarbor」。

界面位于 [`src/gui/`](src/gui/)，C++/Qt 后端库、CLI 和 HTTP 服务位于 [`src/backend/`](src/backend/)。用 `cmake --install build --prefix "$HOME/.local"` 可安装 `exeharbor` 和 `exe-manager`。升级沿用 SQLite、凭证和快捷方式调用路径。 [模块与调用接口](docs/00-框架架构.md#9-源码布局与桌面调用接口)

### 添加本地依赖

在安装向导点击「添加本地依赖」，选择 DLL 或 EXE、MSI 运行库安装包。可以移除选中的文件，或为安装包逐行设置参数。确认页列出文件路径、SHA-256、架构和参数。

运行库先在当前应用的 Wine 前缀中安装，DLL 随后复制到主程序目录。带参数的安装包可参与试装，交互安装包在正式安装时运行。向导显示结果，SQLite 保存授权和每个依赖的安装记录。 [本地依赖验收](tests/README.md#p1-本地自定义依赖)

### 管理已安装应用

在 Qt 管理窗口选择应用后，可以启动、打开程序目录或 C 盘、查看进程和关闭该容器。「工具」菜单可以关闭全部已登记的容器。进程窗口允许在确认后结束所选应用的已登记进程，系统和 Wine 进程以只读方式显示。

卸载前会显示选中的应用名。默认删除应用文件和快捷方式，保留 Wine 前缀及其中的注册表。可以勾选删除专用前缀及其数据。共享前缀及其他应用会保留，卸载结果可查看删除、缺失及保留的路径。

### 更换本机 API Key

打开「设置 → 更换本机 API Key…」，输入当前 Key 并点击「校验并更换」。校验通过后，程序生成并保存新 Key，旧 Key 立即失效。点击「复制新 Key」保存凭证。已通过首次校验的桌面重启后可直接进入管理器。 [Key 更换验收](tests/README.md#p1-本机-api-key-更换)

### 查看审计与导出日志

打开「工具 → 审计与日志…」，查看最近 200 条操作记录，选中一行可查看详情。点击「导出日志 ZIP…」，选择保存位置。ZIP 包含完整的 `audit.json` 和已有的容器、启动与目录打开日志。终端也可使用 `exe-manager export-logs ./exeharbor-logs.zip`。分享前请检查日志中的本机路径和应用输出。 [导出验收](tests/README.md#p1-应用管理和卸载)

### 部署本机分析组件

已有兼容 Node.js、npm 和 64 位 JDK 25 时，`./scripts/deploy "$HOME/.local"` 会构建程序、部署和验证固定版本的 REA 与 Ghidra，再安装应用。已有 Ghidra 可以通过 `GHIDRA_INSTALL_DIR` 复用。也可以通过 `EXEHARBOR_GHIDRA_ARCHIVE` 指定已下载的官方发布包，脚本会核验 SHA-256。 [部署说明](scripts/README.md)

如已运行本机 Ollama，可在 `~/.config/exe-manager/ollama.json` 写入 `{"model":"本机已安装的模型名","port":11434}`。从文件管理器双击 EXE 时也会读取此配置。默认端口为 `11434`，环境变量 `EXEHARBOR_OLLAMA_MODEL` 和 `EXEHARBOR_OLLAMA_PORT` 可以覆盖文件设置。首次打开 Qt 界面可在校验页生成并复制本机 API Key，粘贴校验后进入管理器。

### 自托管远程分析

在仓库根目录执行以下命令，生成服务专用 Token 并启动本机分析服务。

```bash
server_home="${XDG_DATA_HOME:-$HOME/.local/share}/exe-manager/server"
./build/exe-manager --home "$server_home" key init
./build/exe-manager --home "$server_home" serve-analysis --port 8765
```

在 Qt 中打开「设置 → 分析后端…」，选择「远程分析」，填入 `http://127.0.0.1:8765` 和服务 Token，点击「应用设置」。打开新的 EXE 时，确认后才发送文件指纹和静态特征。服务断线时，向导提示并完成本地分析，后续保持本地模式。 [HTTP 契约和部署](docs/06-远程服务端设计.md#31-本机自托管)

管理员可发布已获分发授权的 DLL、EXE 或 MSI，也可登记供服务器试装的静默安装器。命令返回的 SHA-256 可在向导中使用。

```bash
./build/exe-manager --home "$server_home" remote-artifact publish ./Runtime.dll
./build/exe-manager --home "$server_home" remote-artifact publish --for-trial ./Setup.exe
```

在向导中选择「从服务下载依赖…」可按摘要下载制品，下载后仍需确认安装。选择「使用服务端试装并申请放行」可验证已登记的安装器，适用于同一 Wine 环境且无额外安装依赖的静默计划。成功安装后可共享指纹供其他客户端查询。「离线分析」使用内置规则，关闭 ExeHarbor 的远程请求、模型调用和自动 Winetricks 安装。 [自托管说明](docs/06-远程服务端设计.md#31-本机自托管)

## 开发进度

| 阶段 | 进度 |
| --- | --- |
| P0 | 双击、REA/Ghidra、Ollama、隔离试装和正式启动已通过核心样例。不同安装器的兼容性仍在回归。 |
| P1 | 应用管理、卸载、本地依赖、API Key 更换、审计和日志导出已实现并通过定向验收。 |
| P2 | 单租户自托管已验证特征分析、共享指纹、隔离试装与单次放行、制品续传、Qt 断线回退和离线切换。 |
| P3 | deb 打包、前缀快照裁剪、升级与回滚仍在设计阶段。 |

2026-12-02 的系统 Wine 10.0 批测中，302 个样本完成，236 个通过安装阶段，66 个失败。该批关闭了启动检查，单独的启动验收见测试清单。AppDB 实时进度可用 `exe-manager appdb-status` 查询。 [回归记录](docs/08-回归测试样本清单.md) · [测试与验收](docs/05-测试与验收清单.md)

这 66 项在 Debian 13 与 Wine 11.16 WoW64 上的逐包复验见样本清单 9.16。表中分别记录正式启动、预置运行库、组件功能验证和仍在安装阶段的阻塞。 [逐项复测记录](docs/08-回归测试样本清单.md#916-原-66-个安装失败样本的通用修复与复验)

Wine 11.16 WoW64 全量复测覆盖清单中的 545 个不同 SHA-256。每个样本先在新前缀试装，通过后在另一个新前缀正式安装。要求登录的应用，两次都要检测到登录输入控件。普通应用验证实际入口，无界面的 MSI 组件核对产品注册和已落盘载荷。清单逐项列出本轮已测结果和任务编号。 [双阶段复测记录](docs/08-回归测试样本清单.md#917-debian-13-全部有效包的-wine-1116-wow64-双阶段复测)

未通过样本按安装器 SHA-256 关联原任务与最新复测。可在回归数据库的 `batch_failure_reviews` 表查询失败阶段、归属和证据。 [逐项复核](docs/08-回归测试样本清单.md#918-未通过样本逐项复核)

遇到向导下载前置组件，后端可用已校验的离线包重试。对于按 SHA-256 匹配的 Rye 引导程序，安装后还需核对其内部依赖。 [离线缓存构建](scripts/README.md#构建引导程序的离线缓存)

## 项目文档

| 文档 | 内容 |
| --- | --- |
| [框架架构](docs/00-框架架构.md) | 当前总纲、需求、组件、安装流程和容器策略 |
| [本机 AI 安装任务](docs/07-本机AI安装任务设计.md) | 模型工具、隔离窗口验证和统一消息流 |
| [远程服务端设计](docs/06-远程服务端设计.md) | 单租户服务端、`/v1` 接口和部署约束 |
| [测试与验收清单](docs/05-测试与验收清单.md) | 环境矩阵、安装与管理回归、P0 验收门槛 |
| [回归测试样本清单](docs/08-回归测试样本清单.md) | winget 语料 545 个安装包的来源、命名对应与覆盖分布 |
| [变更记录](docs/变更记录.md) | 设计和实施记录 |
| [AppDB 快照](tests/data/winehq-appdb.sqlite3) · [回归 SQLite](tests/data/regression.sqlite3) · [AI 安装模板](src/backend/prompts/installer-system.en.txt) | 可复用的数据库快照和后端运行时使用的对话规则 |

早期 v1 参考设计包括[总体架构](docs/01-需求与总体架构.md)、[自安装 exe](docs/02-exe安装器设计.md)、[Wine 前缀规范](docs/03-Wine前缀容器规范.md)和[构建打包](docs/04-构建与打包流程.md)。

部署脚本位于 [`scripts/`](scripts/)，Qt Test 与桌面验收资料位于 [`tests/`](tests/)。

## 反馈

可在 GitHub Issues 提交问题，附上 Debian 版本、Wine 版本、复现步骤和脱敏后的报错。 [项目 Issues](https://github.com/lk-me/exe-harbor/issues)
