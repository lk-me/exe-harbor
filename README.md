# ExeHarbor

[English](README.en.md)

在 Linux 上借助 Wine 分析、安装并验证 Windows 应用。Debian 安装包面向 Debian 10 及以上的 amd64 系统，桌面界面使用 Qt 5。双击 EXE 或 MSI 可打开安装向导，分析依赖、隔离试装并验证正式启动。通过验收的方案可按安装包指纹和运行环境复用。

## 总体架构

![ExeHarbor 总体架构：Qt 桌面、命令行和可选 HTTP 接口共用 C++ 后端，后端连接二进制分析工具、模型服务、Wine 和 SQLite。](docs/images/architecture.svg)

默认部署在本机。Qt 桌面通过 `exe-manager` 调用后端。后端负责指纹匹配、依赖分析、AI 任务和 Wine 环境管理。SQLite 分开存储本机验收记录和 WineHQ AppDB 报告，安装对话统一查询两类证据。按文件名匹配的报告供 AI 复核，精确绑定的报告可由用户选入试装。完成试装和正式验收后才登记可复用的成功结果。

## 安装 Debian 包

使用 `sudo apt install ./exeharbor_0.1.0-4_amd64.deb` 安装。双击 EXE 或 MSI 打开安装向导。如果桌面已有其他默认处理器，以桌面用户运行 `exeharbor --register-mime` 切换关联。

安装包提供 REA、Ghidra、Node.js 和 JDK 25。在向导中配置 AI 模型即可开始本机逆向分析。缺少 Wine 时仍可分析，向导会在试装前提示安装系统 Wine，或在「设置 → Wine 运行时」指定已有路径。[Debian 安装包说明](scripts/debian-package.md)

## 从源码部署

一键部署支持 Debian 13 amd64。使用桌面账号运行脚本，脚本按需通过 `sudo` 安装 Qt、Wine 和构建依赖。[部署说明](scripts/README.md)

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

如需 REA/Ghidra，将部署命令改为 `./scripts/deploy-debian --with-analysis`，并准备 Node.js、npm 和 64 位 JDK 25 或更高版本。

## 文档与反馈

[架构设计](docs/00-框架架构.md) · [AI 安装任务](docs/07-本机AI安装任务设计.md) · [自托管服务](docs/06-远程服务端设计.md) · [兼容性测试记录](docs/08-回归测试样本清单.md) · [问题反馈](https://github.com/lk-me/exe-harbor/issues)
