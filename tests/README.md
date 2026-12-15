# ExeHarbor 自动化测试

## 自动回归

在仓库根目录运行。默认构建并部署 Qt 5 客户端、C++ 后端和 Windows 探针，再运行 Qt Test、版本检查和原生 CLI 冒烟测试。全量模式会把安装后的集成场景逐项注册到 CTest。

```bash
./tests/run-p0.sh
./tests/run-p0.sh --all
./tests/run-p0.sh --ai-protocol --ai-task
./tests/run-p0.sh --gui --desktop --management --dependencies --key-rotation
./tests/run-p0.sh --analysis --rea --snapshots --wine --msi --probes --wizard
./tests/run-p0.sh --remote-analysis --remote-install
```

## 环境和运行方式

- 编译需要 CMake、C++17 编译器、Qt 5 Core/Widgets/Network/SQL/Test 开发文件、Qt SQLite 驱动、zlib、Binutils 和 MinGW-w64。Windows 夹具使用 i686 和 x86_64 C 编译器及 x86_64 C++ 编译器。构建参数可以跟在测试选项后，例如 `--all -G Ninja`。
- 测试驱动使用 Python 3.10+ 和 PyGObject。正式安装目录只部署原生程序和资源。桌面测试需要 Bubblewrap、Xvfb、Openbox、D-Bus、AT-SPI 2、Dolphin、xdotool、xclip、xdg-utils、x11-utils、prlimit，以及可用的非特权用户命名空间。
- 安装测试需要支持 x86 和 x64 的 Wine、NSIS、wixl 和 msibuild。默认使用系统中已部署的 ExeHarbor Wine 或系统 Wine。可用 `EXEHARBOR_BUNDLED_WINE` 指定含 `bin/wine` 的完整目录。可选的跨版本复测再设置 `EXEHARBOR_TEST_ALT_WINE_BIN` 为另一套 Wine 的 `bin` 目录。
- `--rea` 使用带有 `runtime.json`、Node.js、JDK、REA 和 Ghidra 的运行时。默认位置为 `/usr/lib/exeharbor/analysis-runtime`，可用 `EXEHARBOR_TEST_ANALYSIS_RUNTIME` 覆盖。缺少必需组件会使对应测试失败。
- AI 自动测试只向回环地址的 Ollama 协议测试服务发送夹具数据，无需个人 API Key。真实 REA/Ghidra 分析独立验收。真实大模型的推理效果需按下文单独联调。
- 每轮的构建、部署、桌面、前缀、数据库和模型测试数据均位于独立的 `exeharbor-p0.*` 目录，正常完成、失败或收到常规中断信号后清理。每个桌面场景还拥有私有 X11、D-Bus 和进程命名空间。只运行仓库夹具。
- `EXEHARBOR_TEST_PARENT` 指定临时目录的父目录。编译并行度由 `CMAKE_BUILD_PARALLEL_LEVEL` 控制，默认 2。测试默认串行。多组 Wine 并发时先确认临时盘空间充足。若用解包的 Debian 测试工具，可指定 `EXEHARBOR_TEST_TOOL_ROOT` 指向含 `usr/bin` 的目录。补充系统缺失的 Qt SQL 库时需 Bubblewrap 支持只读 overlay。
- 单个场景失败后 CTest 继续执行其余场景，最终返回非零状态。用 `EXEHARBOR_TEST_VERBOSE=1` 查看成功用例的检查点、任务号和 Qt Test 明细。

```bash
CMAKE_BUILD_PARALLEL_LEVEL=6 EXEHARBOR_TEST_JOBS=4 EXEHARBOR_TEST_VERBOSE=1 ./tests/run-p0.sh --all
```

## 用例索引

默认 Qt 测试和版本检查共 4 个入口。`--all` 增加以下 21 个集成入口，其中 `native` 默认也执行。表中名称对应 CTest 的 `installed_<名称>`。使用 `--ai-task` 可一次运行 5 个桌面与 Wine 任务场景，协议异常另用 `--ai-protocol`。

| 入口 | 关键断言 |
| --- | --- |
| native | 部署 ELF 后端，禁止调用 Python 时仍能初始化本机凭证和查询空应用列表 |
| snapshots | 校验三份 SQLite 完整性，逐条比对 AppDB 公开导出及原因码，离线回放历史证据，阻止新增缺失、动作漂移和通过转失败 |
| analysis | 组件部署失败回滚、导入表、建议过滤、断线降级、SHA-256 和依赖签名复用 |
| rea | 真实 Ghidra 分析本地编译的 PE，核对函数数目、导入库和二次命中同一计划 |
| ai-protocol | 同一对话的阶段、无效模型动作、HTTP 401/503、错误 JSON、退避与取消、审批令牌、AppDB 来源选择、失败重试及复用边界 |
| ai-handoff | 切换脱敏授权、展开和折叠日志、修改验收目标、请求中取消、拒绝重试、转人工后锁定登录要求 |
| ai-recovery | 延迟启动后重试，静默中止且模型建议无效时转人工，核对恢复任务和登录输入框 |
| ai-formal | 试装后取消、错误确认令牌、Qt 确认后正式启动、对话导出与脱敏、入口不一致回滚 |
| ai-readiness | 登录控件、可编辑组合框、无关标签和只有登录标题的窗口 |
| ai-profile | 更正窗口标题、WoW64 的计划与前缀架构、用户目录内的程序入口 |
| wine | NSIS 初次试装、重复利用、目标 Windows 切换、自动向导与人工选项等待 |
| msi | 普通包与请求重启的 MSI，分别核对试装和正式阶段、原生码 0/3010、重启、入口、快捷方式和登录证据 |
| probes | 真实 Win32 账号密码、服务器地址、白屏、安装向导，以及有效、缺失和无效的 MSI 宿主声明 |
| wizard | 8 个用户范围、4 个完成页和 4 个 Windows 版本提示变体，分别断言点击动作和退出码 |
| gui | 取消首次启动，先输入错误 Key，再正确验证，重启后保持状态 |
| desktop | Dolphin 双击中文路径 EXE，展开和收起方案，核对摘要、试装和正式启动标记 |
| management | 共享容器、终止单个应用、恢复快捷方式、取消与确认卸载、最后一个应用清理、审计 ZIP |
| dependencies | 添加、删除、重选、编辑和取消，拒绝确认时不写批准记录，批准后验证 DLL 实际加载 |
| key-rotation | 错误旧 Key、关闭重开、轮换与复制，新旧 Key 立即验证和重启验证 |
| remote-analysis | 同意前不上传、回环服务、拒绝、断线回退、重启和本地缓存 |
| remote-install | 远程试装、不同环境拒绝、一次性放行、断点续传、共享指纹和离线复用 |

Qt Test 的复杂点击用例还覆盖 Ctrl 多选、输入搜索、切换侧栏、清空搜索、打开打包对话框、清空再全选、立即取消。逐步核对可见行、实际应用 ID、卸载按钮状态和后端调用。测试双击时会在隔离桌面注册临时 MIME 关联。

### P1 应用管理和卸载

`--management` 在私有 X11、D-Bus 和 Wine 运行目录内安装两个 NSIS 样例，再操作原生 Qt 管理窗口。需要 Bubblewrap、Openbox、Dolphin、Python GObject 和 AT-SPI 2，以及 `--gui`、`--wine` 所需的工具。如果测试工具从 `/tmp` 下的外部前缀运行，可通过 `EXEHARBOR_TEST_TOOL_ROOT` 将该前缀按原路径只读挂载。

测试检查目录打开、应用启动、受保护进程、关闭单个应用、所属容器和全部容器、取消卸载、保留共享前缀或在卸载最后一个应用时删除前缀，以及后续应用、快捷方式和审计记录。窗口会话、Wine 套接字和生成文件都在本轮临时目录内，并随测试退出清理。

测试还会在原生审计窗口查看卸载详情、取消导出和保存 ZIP。解包核对完整审计记录与 SQLite 一致，运行日志与实际文件逐字节一致。

### P1 本地自定义依赖

`--dependencies` 使用同一套私有 X11 和 Wine 测试环境。从 Qt 向导选择本地 DLL 和 NSIS 运行库安装包，编辑参数，取消后再确认。真实 Windows 程序启动时会加载该 DLL 并检查运行库写入的标记。测试还核对 SHA-256 制品缓存、试装与正式安装的审计记录，以及真实非零退出码触发的新前缀回收。

### P1 本机 API Key 更换

`--key-rotation` 使用 Bubblewrap、Xvfb、Openbox、xdotool、xclip、Python GObject 和 AT-SPI 2，在私有桌面会话里操作实际部署的 Qt 设置窗口。测试先提交错误的旧 Key，再更换并复制新 Key。通过真实后端检查旧 Key 立即失效，新 Key 可以通过校验，关闭并重启 Qt 后重复检查。凭证、剪贴板会话和日志随临时目录一同清理。

### P2 自托管远程分析

`--remote-analysis` 在私有桌面会话启动 CMake 部署的服务和 Qt 客户端。服务使用独立凭证目录和系统分配的回环端口。测试直接验证 HTTP 契约、鉴权和特征校验，再操作 Qt 设置和安装向导。停止服务后，用 Wine 安装已确认的计划，并用新 EXE 验证向导回退及重启后的本地模式。需要 Bubblewrap、Xvfb、Openbox、xdotool、Python GObject、AT-SPI 2、Wine 及 MinGW-w64 i686 编译器。

`--remote-install` 另外需要 NSIS 和 prlimit。使用两个客户端资料目录和一个自托管服务，验证管理员登记的安装器在私有 Wine 中试装、令牌校验及单次消费、Qt 共享和命中指纹、制品续传和实际安装、Qt 离线切换。测试会话支持创建无网络的 Bubblewrap 命名空间。

## 真实分析组件联调

[`desktop_p0.py`](desktop_p0.py) 在独立的 X11 和 D-Bus 会话中操作 Dolphin、ExeHarbor 和测试程序。需要 Xvfb、窗口管理器、xdotool、Dolphin、Python GObject 和 AT-SPI 2，以及 `--wine` 所需的 Wine 和编译工具。

在一次性测试目录中构建并部署应用，用 `setup-analysis` 准备 REA/Ghidra，在回环地址启动 Ollama 并加载真实模型。把模型名和端口写入该测试用户的 `ollama.json`。为桌面会话设置独立的 XDG 目录和 `EXE_MANAGER_HOME`，启用 `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`，在测试显示上运行以下驱动。

```bash
python3 tests/desktop_p0.py "$test_root/desktop" "$test_root/deployment" 'smollm:135m'
```

`$test_root/desktop` 是已创建的桌面测试目录。驱动会双击样例并确认安装，检查分析记录、试装记录、快捷方式、Windows 窗口和程序写出的启动记录。把模型缓存、运行日志、Wine 前缀和套接字都留在 `$test_root` 内。如果使用只读挂载隔离宿主文件系统，为 Wine 的 `/run/user/$(id -u)` 提供位于该测试目录内的可写挂载。会话退出后停止测试进程并删除整个目录。

## 桌面验收样例

样例源文件位于 [fixtures/p0](fixtures/p0)。独立桌面验收使用对应回归步骤，样例、部署和用户数据都归入同一个临时目录，关闭测试进程后清理。既有桌面实测结果见验收清单 §6.6。

1. 在测试桌面注册 ExeHarbor 的 MIME 关联，双击 `安装 P0 Setup.exe`。若文件管理器提示「执行」，确认后应打开安装向导。
2. 保持预安装和自动启动勾选，点击「开始安装」。应出现标题为 `ExeHarbor P0 Windows fixture` 的 Windows 窗口。
3. 关闭测试程序后再次双击同一安装器，点击「再次启动」。再从应用菜单或生成的快捷方式启动一次。应用前缀 `drive_c/ExeHarbor P0 launches.txt` 应有三行 `started`，同一个安装器应只有一次分析、一次试装和一条已装记录。
4. 使用 `Fails.exe` 验证失败分支。该安装器复制文件后以 17 退出。启用试装时应在创建正式前缀前中止。关闭试装时，正式安装应报告失败并回收本次新建的前缀。程序列表和快捷方式应保持原状。

完整环境矩阵和验收范围见 [测试与验收清单](../docs/05-测试与验收清单.md)。
