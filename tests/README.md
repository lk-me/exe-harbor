# 测试

## 自动回归

在仓库根目录使用统一入口。每轮会建立独有的 `exeharbor-p0.*` 临时目录，把构建、部署、运行数据、样例和临时文件都放在该目录。成功、失败或常规中断退出时自动清理。可以用 `EXEHARBOR_TEST_PARENT` 指定临时目录的父目录。

```bash
./tests/run-p0.sh
./tests/run-p0.sh --gui
./tests/run-p0.sh --desktop
./tests/run-p0.sh --ai-task
./tests/run-p0.sh --wine
./tests/run-p0.sh --analysis
./tests/run-p0.sh --management
./tests/run-p0.sh --dependencies
./tests/run-p0.sh --key-rotation
./tests/run-p0.sh --remote-analysis
./tests/run-p0.sh --remote-install
```

默认运行 CMake 构建与隔离安装、Qt Test/CTest，以及原生 CLI 的部署检查。正式程序与默认回归仅需 C++/Qt 构建依赖。可选桌面和协议驱动在 `tests/` 内使用 Python 进行外部操作。`--gui` 使用 Xvfb 和 xdotool 验证首次 Key 校验与重启。`--wine` 使用 Xvfb、Wine（含 32 位支持）、MinGW-w64 i686 编译器和 NSIS 验证同配置缓存复用以及切换 Windows 目标后的重新试装。`--analysis` 使用 MinGW-w64 x86_64 样例、模拟 REA/Ghidra 和回环 Ollama 协议服务，验证组件部署回滚与发现、建议过滤和降级。选项可合并使用，也可在末尾追加 CMake 参数。

为 `--wine` 设置 `EXEHARBOR_TEST_ALT_WINE_BIN` 可以额外验收 Wine 版本变化。将其设为包含另一个版本的 `wine`、`wineboot` 和 `wineserver` 的绝对目录。

`--desktop` 使用本地规则回归 Dolphin 双击 EXE、Qt 首次校验、临时试装、正式安装和实际启动。它使用下文桌面驱动和相同的隔离目录，仅省去分析组件的预部署与模型配置。

`--ai-handoff` 用回环模型桩和 Qt 桌面检查 AI 任务转交交互安装时保留登录验收。`--wine` 还使用真实 NSIS 样例验证自动推进下一步、安装和完成，遇到安装选项时暂停，以及登录验收失败时回滚。

`--ai-task` 使用模拟 Ollama 策略服务和真实 NSIS、Wine 窗口执行统一任务流。它需要 `--desktop` 的隔离会话工具、`prlimit` 和 `x11-utils`，并检查同一模型对话、Qt 补充输入和正式确认、缓存命中及验证失败。AppDB 回归同时检查精确绑定的方案选择，以及文件名线索仅进入现有模型请求，模型返回的重复或未提供的来源会被过滤，当前 Windows 目标与运行库配置保持内置方案。

MSI 重启回归使用 `wixl`、`msibuild` 和 x86_64 MinGW。在一次性构建目录内，先用 `-DLOGIN_FIELDS -mwindows` 将 `fixtures/p0/program.c` 编译为 `RestartLogin.exe`，再用 `wixl -a x64 -o normal.msi restart.wxs` 构建普通对照包。复制为 `Restart Login with spaces.msi`，执行以下命令加入 Windows Installer 的重启动作。

```bash
msibuild 'Restart Login with spaces.msi' -q "INSERT INTO InstallExecuteSequence (Action, \`Condition\`, Sequence) VALUES ('ScheduleReboot', 'NOT Installed', 6600)"
```

对两个样本使用独立测试资料，勾选登录验收后分别完成试装和正式安装。普通包应返回 0 并直接验收。重启包应记录原生码 3010，当前 Wine 前缀完成重启后再验证账号和密码控件，两次验收都通过后才登记应用。

### P1 应用管理和卸载

`--management` 在私有 X11、D-Bus 和 Wine 运行目录内安装两个 NSIS 样例，再操作原生 Qt 管理窗口。需要 Bubblewrap、Openbox、Dolphin、Python GObject 和 AT-SPI 2，以及 `--gui`、`--wine` 所需的工具。如果测试工具从 `/tmp` 下的外部前缀运行，可通过 `EXEHARBOR_TEST_TOOL_ROOT` 将该前缀按原路径只读挂载。

测试检查目录打开、应用启动、受保护进程、关闭单个和全部容器、取消卸载、保留或删除专用前缀，以及后续应用、快捷方式和审计记录。窗口会话、Wine 套接字和生成文件都在本轮临时目录内，并随测试退出清理。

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


安装范围向导控件的隔离复验使用 `wizard_scope_fixture.cpp` 编译 8 个 `CASE_ID` 变体，再以 `wizard_scope.py --wine <wine> --probe <probe.exe> --fixtures <Windows路径>` 运行；测试需独立临时 Wine 前缀和虚拟显示。该夹具只验证控件行为，不代表真实程序安装通过。
