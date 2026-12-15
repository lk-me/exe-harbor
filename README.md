<div align="center">

<img src="assets/exeharbor.png" alt="ExeHarbor Logo" width="84" height="84" />

# ExeHarbor

**在 Linux 上借助 Wine 与本机 AI，自动分析、隔离试装、自修复并打包 Windows 应用**

[English](README.en.md) · [架构设计](docs/00-框架架构.md) · [架构演进计划](docs/09-架构演进计划.md) · [AI 安装任务](docs/07-本机AI安装任务设计.md) · [变更记录](docs/变更记录.md)

</div>

---

ExeHarbor 面向 Debian 10 及以上的 amd64 Linux 系统（100% Qt 5 前后端，兼容 glibc ≤ 2.28），随包内置 **Wine 11.23 WoW64、Wine Mono、中文字体与常用打印字体、Bubblewrap 隔离沙箱、Winetricks 以及 REA/Ghidra 逆向分析工具链**。双击 `.exe` 或 `.msi` 即可完成依赖分析、沙箱预安装验收与正式容器部署，并可将已安装应用一键导出为自带 Wine 运行时的独立 `.deb` 软件包。

## 运行界面预览

### 主界面与应用库管理（中 / 英文随系统自动切换）

支持独立追踪共享容器内每个应用的运行状态、单应用非阻塞双击启动与独立关闭、桌面快捷方式发送、服务类应用随容器自启动、实时搜索筛选与多选打包。

![ExeHarbor 主界面（中文）](docs/images/screenshot-main-zh.png)

<details>
<summary>查看英文界面与空状态欢迎页截图</summary>

#### 英文界面（自动随系统语言切换，零中文残留）

![ExeHarbor Main Window (English)](docs/images/screenshot-main-en.png)

#### 拖放安装欢迎页

![ExeHarbor 空状态拖放欢迎界面](docs/images/screenshot-welcome-zh.png)

</details>

### AI 智能安装进度与预安装 Wine 代码自修复

融合式 5 步平滑进度指示（分析文件 → 准备环境 → 隔离试装 → 正式安装 → 完成就绪）。常规试装失败且开启代码自修复时，AI 可调用受控逆向与源码工具定位 Wine 缺陷、修改源码并增量编译 WoW64 DLL 叠加验证；通过主窗口或登录界面验收后，支持一键查看并导出标准 `.patch` 补丁文件。

![AI 智能安装进度与 Wine 源码自修复补丁验证](docs/images/screenshot-ai-selfheal-zh.png)

### Wine 代码自修复设置（支持本地源码与远程源码仓库）

在 **设置 → Wine 代码自修复…** 中按需启用，支持指定本地 Wine 源码目录或预留远程服务器源码地址（Git / 归档 URL），内置工具链检测、增量构建缓存目录、编译线程配置及历史已验证 `.patch` 补丁管理。

![Wine 代码自修复设置与已验证 Patch 列表](docs/images/screenshot-selfheal-settings-zh.png)

### 单 / 多应用独立 DEB 打包

支持自由勾选单个或多个已安装应用，自动从 PE `RT_VERSION` 与 Wine 注册表提取 `Package`/`Version`/`Publisher`/`Homepage` 等默认控制信息并允许编辑，自动裁剪共享容器中的无关应用目录，支持自定义容器释放路径（默认 `/opt/exeharbor-apps`）。

![单/多应用独立 DEB 打包弹窗](docs/images/screenshot-package-deb-zh.png)

---

## 核心特性

- **开箱即用的全量运行环境**：随包集成 Wine 11.23 WoW64、Wine Mono、开源与兼容中文字体/打印字体（防中文方框）、Bubblewrap 沙箱、Winetricks 及 REA/Ghidra/JDK 25；支持「使用自带 Wine」一键切换。
- **三级指纹快速匹配与断点续跑**：
  - **L1 同文件命中**：历史验证成功直接跳过逆向分析与隔离试装，直达安装并复用启动路径/应用类型；历史失败提供重试确认卡。
  - **L2 同框架命中**：跳过逆向分析，直走隔离预安装验证。
  - **L3 完整流程与 8 阶段状态机**：`Resolve → Plan → Approve → Trial → Provision → Formal → Verify → Register` 全阶段检查点落库，支持 `--resume` / `--resume-latest` 安全续跑与回滚保护。
- **声明式规则表与胜率驱动排序**：故障分类（[failure-taxonomy.json](src/core/resources/failure-taxonomy.json)）与重试配方（[trial-rules.json](src/core/resources/trial-rules.json)）完全数据驱动，结合 `attempts` 历史成功率自动提升高胜率配方优先级，并配套 545 样本零 Wine 毫秒级离线回归门禁（[regression-gate.py](scripts/regression-gate.py)）。
- **AI 对话无限网络重试**：网络波动、连接中断、HTTP 429/5xx 与响应截断自动封顶指数退避无限重试（仅对 400/401/403 永久错误快速失败），随时毫秒级响应取消。
- **预安装 Wine 代码自修复（可选）**：向 AI 提供白名单逆向与源码工具（`re_analyze_binary`、`re_inspect_pe`、`wine_trace_probe`、`wine_source_search`、`wine_source_read`、`apply_and_verify_patch`），在独立镜像树打补丁并增量编译，通过 5 文件 overlay loader 隔离验收后导出 `.patch` 并绑定正式应用运行环境。
- **WebView2 / Tauri 通用渲染优化**：内置 SwiftShader ANGLE + `--disable-direct-composition` 64/32 位 HKLM Policy 自动注入，结合 `ole32!RevokeDragDrop` 自修复补丁消除常见白屏与崩溃。

## 实测表现（Debian 12 · Wine 11.23）

全部数据均来自 `debian12` 实机 Bubblewrap + Xvfb 隔离试装（严格要求非白屏主窗口稳定保持 ≥ 2.5 s 或有效登录/控制台/服务验证，零放宽判定）：

### 60 款热门 Windows 软件实测

| 阶段 / 配置 | 全部安装包（`/ 60`） | 离线桌面/CLI 常用软件（`/ 54`，剔除 6 个在线引导器/壳层钩子/硬件驱动） |
| --- | :---: | :---: |
| 原生 Wine 11.23 初始基线（`0.1.0-33`） | 34 / 60（56.7%） | 34 / 54（63.0%） |
| 通用修复后（原生 Wine 11.23，`0.1.0-34`） | **44 / 60（73.3%）** | **44 / 54（81.5%）** |
| **开启 Wine 源码自修复 + `0.1.0-34`** | **49 / 60（81.7%）** | **49 / 54（90.7%）** |

> 通过样本涵盖 VS Code、Firefox、Python 3.13、Node.js 22、Go 1.24、CMake、Neovim、7-Zip、WinRAR、Bandizip、PeaZip、Notepad++、Sublime Text 4、Geany、PotPlayer、MPC-HC、HandBrake、SubtitleEdit（.NET 10）、Flow Launcher（.NET 4.8）、qBittorrent、Transmission、LocalSend、RustDesk、AnyDesk、SumatraPDF、HeidiSQL、DB Browser、Flameshot、CopyQ、BleachBit、yt-dlp 等 49 款。

### 545 样本库实测

| 阶段 / 配置 | 总通过（`/ 545`） | 已试装通过（`/ 542`） | 可解决口径（`/ 479`，剔除策略/外因/损坏包） |
| --- | :---: | :---: | :---: |
| 原生 Wine 11.23 初始基线（`0.1.0-30`） | 236 / 545（43.3%） | 236 / 542（43.5%） | 236 / 479（49.3%） |
| 离线缓存与沙箱修复（原生 Wine 11.23，`0.1.0-32`） | **291 / 545（53.4%）** | **291 / 542（53.7%）** | **291 / 479（60.8%）** |
| **开启 Wine 源码自修复 + WebView2 策略** | **349 / 545（64.0%）** | **349 / 542（64.4%）** | **349 / 479（72.9%）** |

> 另有 **22 个 `risk_review` 样本**已实测启动 `status=ok`，按安全策略保留人工风险确认；仓库中 [corpus-evidence-v1.json](tests/data/corpus-evidence-v1.json) 保持 100% 纯净原生 Wine 11.23 原始记录（922 条，291 通过）用于零回退离线门禁。详见 [09-架构演进计划](docs/09-架构演进计划.md)。

## 总体架构

![ExeHarbor 总体架构：Qt 桌面、命令行和可选 HTTP 接口共用 C++ 后端，后端连接二进制分析工具、模型服务、Wine 和 SQLite。](docs/images/architecture.svg)

默认部署在本机。Qt 5 桌面端（`exeharbor`）通过 JSON Lines 协议调用 C++ 后端（`exe-manager`），源码按职责拆分为八大独立引擎模块（辅以共享基础层 `src/core` 与命令行入口 `src/cli`）：

```text
ExeHarbor (src/)
├── desktop_ui/           Desktop UI           Qt 5 桌面交互（主窗口、弹窗、向导、托盘、单例）
├── ai_agent/             AI Agent             多轮对话状态机、决策、配方 DSL、预算、离线回放
├── knowledge_engine/     Knowledge Engine     本地指纹、WineHQ AppDB、历史尝试、远程共享服务
├── analysis_engine/      Analysis Engine      PE 静态检查、安装器画像、REA 与 Ghidra 编排
├── installation_engine/  Installation Engine  预装试装、8 阶段正式安装、断点续跑、回滚、DEB 打包
├── verification_engine/  Verification Engine  窗口/登录/控制台/服务/注册表/文件验收与 MinGW 探针
├── repair_engine/        Repair Engine        离线运行库依赖修复、Wine 源码自修复与补丁构建
└── runtime_manager/      Runtime Manager      Wine 运行时、容器前缀、快照、字体与进程管理
```

## 安装 Debian 包

```bash
sudo apt install ./exeharbor_0.1.0-34_amd64.deb
```

安装完成后，直接双击 `.exe` 或 `.msi` 即可打开安装向导，或从应用菜单启动 **ExeHarbor**。如桌面已存在其他默认处理器，以当前桌面用户运行：

```bash
exeharbor --register-mime
```

安装包已随包提供 Wine 11.23 WoW64、Wine Mono、中文字体、Bubblewrap、Winetricks 及 REA/Ghidra/JDK 25。可在 **设置 → Wine 运行时** 切换自带或自定义 Wine，或在 **设置 → Wine 代码自修复…** 启用源码自修复。[Debian 安装包说明](scripts/debian-package.md)

## 从源码部署

一键部署脚本支持 Debian amd64，以桌面用户运行并按需通过 `sudo` 安装 Qt 5、Wine 与构建依赖。[部署说明](scripts/README.md)

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

如需集成 REA / Ghidra 逆向分析运行时，使用：

```bash
./scripts/deploy-debian --with-analysis
```

运行 `./tests/run-p0.sh --all` 可在临时目录验证 Qt 5 连续点击、AI 对话协议、C++ 后端、Wine 安装和启动。详见[测试环境与用例](tests/README.md)。

## 常用命令行速查

```bash
# 查看已安装应用及独立运行状态
exe-manager --json list --status

# 预安装试装并正式安装（支持中断续跑）
exe-manager install --preinstall ./setup.exe
exe-manager install --resume-latest ./setup.exe

# 管理单个应用 / 容器与独立 DEB 打包
exe-manager stop-app <appid> --yes
exe-manager send-to-desktop <appid>
exe-manager package-deb inspect <appid>

# 配置与导出 Wine 源码自修复补丁
exe-manager wine-self-heal status
exe-manager wine-self-heal patches
exe-manager wine-self-heal export-patch <patch_id> --output ./fix.patch

# 零 Wine 545 样本离线回归门禁
python3 scripts/regression-gate.py gate
```

## 文档与反馈

- [00-框架架构](docs/00-框架架构.md) · [01-需求与总体架构](docs/01-需求与总体架构.md) · [04-构建与打包流程](docs/04-构建与打包流程.md)
- [06-远程服务端设计](docs/06-远程服务端设计.md) · [07-本机AI安装任务设计](docs/07-本机AI安装任务设计.md)
- [08-回归测试样本清单](docs/08-回归测试样本清单.md) · [09-架构演进计划与记录](docs/09-架构演进计划.md) · [变更记录](docs/变更记录.md)
- [提交 Issue / 问题反馈](https://github.com/lk-me/exe-harbor/issues)
