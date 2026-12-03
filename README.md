# ExeHarbor

**简体中文** · [English](README.en.md)

在 Debian 桌面双击 Windows 的 `.exe` 或 `.msi`，让 ExeHarbor 在 Wine 中试装，检查应用能否使用，再决定是否正式安装。首次安装和失败诊断由同一个 AI 安装对话跟踪；已安装的应用可从桌面快捷方式或管理器启动。

## 快速开始

在 **Debian 13 amd64** 上，用日常登录桌面的账号运行：

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

脚本按需通过 `sudo` 安装依赖，并为当前用户注册 EXE/MSI 双击关联。需要完整的 REA/Ghidra 分析时，先准备 Node.js、npm 和 JDK 25，再使用 `./scripts/deploy-debian --with-analysis`。[部署与前置条件](scripts/README.md)

双击安装包，选择本机 Ollama 或填写 DeepSeek API Key。需要验证登录界面时，勾选「必须验证登录输入框」。试装通过后，查看计划并确认正式安装。要使用自己的 Wine，可在「设置 → Wine 运行时」指定 `bin/wine`。

## 分层架构

默认由本机 C++/Qt 后端执行。Qt 向导显示进度、收集选择，模型在同一任务中选择受支持的动作；后端执行工具并核对证据。桌面、CLI 和可选的自托管服务由 CMake 构建。

```mermaid
flowchart TB
    subgraph UI["桌面入口"]
        gui["双击 EXE / MSI → Qt Widgets 向导"]
    end
    subgraph Task["任务编排"]
        agent["exe-manager · 任务与工具调用"]
        model["Ollama / DeepSeek"]
    end
    subgraph Tools["分析与执行"]
        scan["指纹、分析与方案<br/>PE / MSI · REA + Ghidra"]
        wine["Wine 执行器<br/>试装、正式安装、启动探针"]
    end
    subgraph Data["持久化"]
        db[("SQLite · 指纹、计划与验收<br/>对话与审计")]
        reports[("WineHQ AppDB · 独立报告表")]
    end
    gui <-->|JSON Lines| agent
    agent <--> model
    agent --> scan
    agent --> wine
    scan <--> db
    wine --> db
    scan -.->|查询候选方案| reports
```

## 一次安装如何判定成功

```mermaid
flowchart TD
    plan["查指纹并取得依赖计划"] --> proof{"有适用的双阶段成功记录？"}
    proof -->|有| confirm["用户确认正式安装"]
    proof -->|无| source{"AppDB 精确命中且有可执行方案？"}
    source -->|有| choice["展示来源与配置<br/>用户选择内置或 AppDB 方案"]
    source -->|无| trial["隔离前缀试装并验收"]
    choice --> trial
    trial -->|通过| confirm
    trial -->|失败| diagnosis["按日志、控件和原因码诊断"]
    diagnosis -->|有可验证的修复| trial
    diagnosis -->|需操作或无法继续| handoff["交互向导或记录阻塞"]
    confirm --> formal["在本机受管前缀安装，再次验收"]
    formal -->|通过| saved["登记可复用结果；可启动应用生成快捷方式"]
    formal -->|失败| failed["记录阶段、原因和任务编号"]
```

- **指纹复用**　同一 SHA-256 可复用分析计划；不同文件只有导入库签名及对应环境特征匹配时才能借用依赖清单。跳过试装还需匹配安装包、运行环境和验收要求。已安装的应用优先查已有记录；有历史失败时，向导会询问是否重试。
- **AppDB 来源**　后台同步 Bronze 及以上的公开报告。符合条件时，向导显示报告链接、Wine 版本、目标 Windows 与依赖；只有内置方案时直接进入验证。
- **验收依据**　桌面应用检查实际产品窗口。勾选登录要求后，试装、交互回退和正式验收都要求看到账号与密码框或可编辑的服务器地址。CLI、服务及无窗口 MSI 组件分别用命令输出、运行服务或产品注册与文件验收。持续白屏会记为失败。

## 文档

[架构与容器策略](docs/00-框架架构.md) · [AI 工具与对话协议](docs/07-本机AI安装任务设计.md) · [自托管服务](docs/06-远程服务端设计.md)
[样本与验收结果](docs/08-回归测试样本清单.md) · [构建与测试](tests/README.md) · [变更记录](docs/变更记录.md) · [反馈问题](https://github.com/lk-me/exe-harbor/issues)
