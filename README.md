# ExeHarbor

[English](README.en.md)

在 Linux 上借助 Wine 分析、安装并验证 Windows 应用，目前支持 Debian 13 amd64。双击 EXE 或 MSI 即可打开安装向导。ExeHarbor 分析依赖，在隔离前缀中试装，并在正式安装后验证启动。通过验收的方案可按安装包指纹和运行环境复用。

## 总体架构

![ExeHarbor 总体架构：Qt 桌面、命令行和可选 HTTP 接口共用 C++ 后端，后端连接二进制分析工具、模型服务、Wine 和 SQLite。](docs/images/architecture.svg)

默认部署在本机。Qt 桌面通过 `exe-manager` 调用后端。后端负责指纹匹配、依赖分析、AI 任务和 Wine 环境管理。SQLite 保存本机验收记录，并单独存储 WineHQ AppDB 报告。精确匹配的报告可作为试装建议，正式安装通过验收后才登记为可复用的成功结果。

## 使用前提

一键部署支持 Debian 13 amd64。使用桌面账号运行脚本，脚本按需通过 `sudo` 安装 Qt、Wine 和构建依赖。若要启用 REA/Ghidra 分析，还需准备 Node.js、npm 和 64 位 JDK 25 或更高版本。[部署说明](scripts/README.md)

## 快速开始

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

部署后，双击 EXE 或 MSI 打开安装向导。在应用菜单中打开 ExeHarbor，可启动或卸载已安装的程序。启用 REA/Ghidra 时，将部署命令改为 `./scripts/deploy-debian --with-analysis`。

## 文档与反馈

[架构设计](docs/00-框架架构.md) · [AI 安装任务](docs/07-本机AI安装任务设计.md) · [自托管服务](docs/06-远程服务端设计.md) · [兼容性测试记录](docs/08-回归测试样本清单.md) · [问题反馈](https://github.com/lk-me/exe-harbor/issues)
