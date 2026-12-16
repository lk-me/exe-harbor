<div align="center">

<img src="assets/exeharbor.png" alt="ExeHarbor Logo" width="80" height="80" />

# ExeHarbor

**Linux 下基于 Wine 与本机 AI 的 Windows 应用自动安装、修复、管理与打包工具**

[English](README.en.md) · [下载 Releases](https://github.com/lk-me/exe-harbor/releases) · [架构文档](docs/00-框架架构.md) · [变更记录](docs/变更记录.md)

</div>

---

## 核心特性

- **开箱即用**：内置 **Wine 11.23 WoW64、Wine Mono、中文字体与 Windows 标题栏图标字体、Bubblewrap 沙箱、Winetricks 及 REA/Ghidra 分析链**，支持 Debian 10+（x86_64）与龙芯 LoongArch64。
- **AI 预安装 + 零失败正式部署**：双击 `.exe`/`.msi` 自动完成指纹匹配、依赖分析与隔离试装；预安装通过后直接晋升容器快照并复用已提取的图标、产品名与 `-wine.desktop` 启动项，共用容器异常自动回滚并切换独立容器。
- **多主流大模型支持**：设置页统一管理 **DeepSeek、智谱 GLM、通义千问、腾讯混元、OpenAI (GPT)、Google Gemini、Kimi、自定义接口与本机 Ollama** 的 API Key，支持网络异常自动无限重试。
- **Wine 源码自修复（可选）**：试装遇到 Wine 缺陷时，可由 AI 逆向分析、修改源码并增量编译叠加验证，一键导出 `.patch` 补丁。
- **应用管理与独立 DEB 打包**：独立追踪共享容器内每个应用的运行状态（单应用启动/关闭、发送桌面快捷方式、服务自启动），支持单选/多选一键导出自带 Wine 的独立 `.deb`。

## 界面预览

![ExeHarbor 主界面](docs/images/screenshot-main-zh.png)

<details>
<summary>查看更多截图（英文界面 / AI 安装与源码自修复 / 独立 DEB 打包）</summary>

![English UI](docs/images/screenshot-main-en.png)
![AI 安装与 Wine 自修复](docs/images/screenshot-ai-selfheal-zh.png)
![Wine 自修复设置](docs/images/screenshot-selfheal-settings-zh.png)
![独立 DEB 打包](docs/images/screenshot-package-deb-zh.png)

</details>

## 快速安装

### Debian / Ubuntu（x86_64）

从 [GitHub Releases](https://github.com/lk-me/exe-harbor/releases) 下载最新 `.deb` 安装包：

```bash
sudo apt install ./exeharbor_0.1.0-38_amd64.deb
```

安装后直接双击 `.exe` / `.msi` 即可使用（若系统被其他程序接管关联，可执行 `exeharbor --register-mime`）。

### 从源码部署

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian            # 基础部署（加 --with-analysis 可集成 REA/Ghidra）
```

## 常用命令

```bash
exe-manager --json list --status             # 查看已安装应用及运行状态
exe-manager install --preinstall ./setup.exe # 隔离预安装并正式部署
exe-manager stop-app <appid> --yes           # 独立关闭单个应用
exe-manager package-deb inspect <appid>      # 检查并导出独立 DEB 包
exe-manager repair-shortcuts                 # 修复桌面快捷方式与字体
```

## 文档与反馈

- [框架架构](docs/00-框架架构.md) · [构建与打包](docs/04-构建与打包流程.md) · [AI 安装任务](docs/07-本机AI安装任务设计.md) · [演进计划](docs/09-架构演进计划.md) · [测试指南](tests/README.md)
- [提交 Issue](https://github.com/lk-me/exe-harbor/issues)
