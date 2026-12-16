<div align="center">

<img src="assets/exeharbor.png" alt="ExeHarbor" width="80" height="80" />

# ExeHarbor

**在 Linux 上双击 EXE 或 MSI 安装 Windows 应用，还能导出独立的 DEB 包。**

ExeHarbor 用 AI 分析依赖，在隔离的 Wine 环境中试装并检查应用能否启动。

Install Windows apps on Linux with Wine and AI. Export them as standalone Debian packages.

[**下载最新版 .deb（Debian / Ubuntu · amd64）**](https://github.com/lk-me/exe-harbor/releases/latest) · [English](README.en.md) · [架构](docs/00-框架架构.md) · [变更记录](docs/变更记录.md)

</div>

## 快速安装

下载 `.deb` 后，在下载目录中运行以下命令。若下载的版本不同，请替换文件名。

```bash
sudo apt install ./exeharbor_0.1.0-38_amd64.deb
```

双击 `.exe` 或 `.msi` 打开安装向导。若文件仍由其他程序打开，以桌面用户身份运行 `exeharbor --register-mime`。

当前发布包面向 x86_64，目标系统为 Debian 10 及以上版本。龙芯 LoongArch64 需要单独构建并配置适配的 Wine。

## 核心特性

- **复用安装结果** — 按安装包指纹查找已有的分析方案。试装验证通过后，正式安装可复用容器快照、图标和桌面启动项。
- **应用管理与打包** — 在共享容器内单独启动或停止应用，创建桌面快捷方式，设置服务自启动。可将一个或多个应用连同 Wine 导出为独立的 `.deb`。
- **AI 辅助诊断** — 在设置中选择本机 Ollama 或 DeepSeek、智谱 GLM、通义千问、腾讯混元、OpenAI、Gemini、Kimi 等服务，也可使用自定义接口。
- **内置工具** — 发布包包含 Wine 11.23 WoW64、Wine Mono、中文和图标字体、Bubblewrap、Winetricks、REA 与 Ghidra。可在设置中指定其他 Wine 路径。
- **可选的 Wine 源码修复** — 让 AI 辅助分析试装失败的原因，修改 Wine 源码，增量编译并隔离验证，导出 `.patch` 补丁。

## 界面预览

![ExeHarbor 主界面](docs/images/screenshot-main-zh.png)

<details>
<summary>查看更多截图（英文界面 / AI 安装与源码自修复 / 独立 DEB 打包）</summary>

![English UI](docs/images/screenshot-main-en.png)
![AI 安装与 Wine 自修复](docs/images/screenshot-ai-selfheal-zh.png)
![Wine 自修复设置](docs/images/screenshot-selfheal-settings-zh.png)
![独立 DEB 打包](docs/images/screenshot-package-deb-zh.png)

</details>

## 从源码部署（Debian 13 amd64）

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian            # 加 --with-analysis 可集成 REA/Ghidra
```

## 常用命令

将 `APP_ID` 替换为第一条命令返回的应用 ID。

```bash
exe-manager --json list --status             # 查看已安装应用及运行状态
exe-manager install --preinstall ./setup.exe # 隔离试装并正式安装
exe-manager stop-app APP_ID --yes            # 停止指定应用
exe-manager package-deb inspect APP_ID       # 查看打包信息
exe-manager repair-shortcuts                 # 修复桌面快捷方式与字体
```

## 文档与反馈

- [框架架构](docs/00-框架架构.md) · [构建与打包](docs/04-构建与打包流程.md) · [AI 安装任务](docs/07-本机AI安装任务设计.md) · [演进计划](docs/09-架构演进计划.md) · [测试指南](tests/README.md)
- [提交 Issue](https://github.com/lk-me/exe-harbor/issues)
