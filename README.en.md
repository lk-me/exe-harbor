# ExeHarbor

[简体中文](README.md)

Analyze, install, and verify Windows applications on Linux with Wine. ExeHarbor currently supports Debian 13 amd64. Open an EXE or MSI to analyze its dependencies, test it in an isolated prefix, and verify the application after installation. Verified plans can be reused for matching package fingerprints and runtime environments.

## Architecture

![ExeHarbor architecture. The Qt desktop, CLI and optional HTTP API share a C++ backend that integrates binary analysis tools, model providers, Wine and SQLite.](docs/images/architecture.svg)

ExeHarbor runs locally by default. The Qt desktop calls the backend through `exe-manager`. The backend handles fingerprint matching, dependency analysis, AI tasks and Wine environments. The installation dialogue queries local fingerprint evidence and separately stored WineHQ AppDB reports. Filename matches provide leads for AI review. Users can select an exactly matched report for a trial. Reusable success requires both trial and formal installation verification.

## Prerequisites

The deployment script supports Debian 13 amd64. Run it as your desktop user. It uses `sudo` to install Qt, Wine and build dependencies as needed. REA/Ghidra analysis also requires Node.js, npm and a 64-bit JDK 25 or later. [Deployment guide](scripts/README.md)

## Quick start

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

Double-click an EXE or MSI to open the installation wizard. Open ExeHarbor from the application menu to launch or uninstall an installed program. To include REA/Ghidra, use `./scripts/deploy-debian --with-analysis` as the deployment command.

## Documentation and feedback

[Architecture](docs/00-框架架构.md) · [AI installation tasks](docs/07-本机AI安装任务设计.md) · [Self-hosted service](docs/06-远程服务端设计.md) · [Compatibility test results](docs/08-回归测试样本清单.md) · [Report an issue](https://github.com/lk-me/exe-harbor/issues)
