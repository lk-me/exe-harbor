# ExeHarbor

[简体中文](README.md)

Analyze, install, and verify Windows applications on Linux with Wine. The amd64 package targets Debian 10 and newer and uses a Qt 5 desktop interface. Open an EXE or MSI to analyze its dependencies, test it in an isolated prefix, and verify the application after installation. Verified plans can be reused for matching package fingerprints and runtime environments.

## Architecture

![ExeHarbor architecture. The Qt desktop, CLI and optional HTTP API share a C++ backend that integrates binary analysis tools, model providers, Wine and SQLite.](docs/images/architecture.svg)

ExeHarbor runs locally by default. The Qt desktop calls the backend through `exe-manager`. The backend handles fingerprint matching, dependency analysis, AI tasks and Wine environments. The installation dialogue queries local fingerprint evidence and separately stored WineHQ AppDB reports. Filename matches provide leads for AI review. Users can select an exactly matched report for a trial. Reusable success requires both trial and formal installation verification.

## Install the Debian package

Run `sudo apt install ./exeharbor_0.1.0-4_amd64.deb`, then double-click an EXE or MSI to open the installation wizard. If your desktop already has another default handler, run `exeharbor --register-mime` as your desktop user.

The package includes REA, Ghidra, Node.js and JDK 25. Configure an AI model in the wizard to start local reverse engineering. When Wine is missing, the wizard can still analyze the file and asks you to install Wine or select an existing path in **Settings → Wine runtime** before a trial. [Debian package guide](scripts/debian-package.md)

## Deploy from source

The deployment script supports Debian 13 amd64. Run it as your desktop user. It uses `sudo` to install Qt, Wine and build dependencies as needed. [Deployment guide](scripts/README.md)

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

For REA/Ghidra support, run `./scripts/deploy-debian --with-analysis` with Node.js, npm and a 64-bit JDK 25 or later available.

## Documentation and feedback

[Architecture](docs/00-框架架构.md) · [AI installation tasks](docs/07-本机AI安装任务设计.md) · [Self-hosted service](docs/06-远程服务端设计.md) · [Compatibility test results](docs/08-回归测试样本清单.md) · [Report an issue](https://github.com/lk-me/exe-harbor/issues)
