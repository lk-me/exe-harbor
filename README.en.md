<div align="center">

<img src="assets/exeharbor.png" alt="ExeHarbor Logo" width="80" height="80" />

# ExeHarbor

**Install, verify, self-heal, manage, and package Windows applications on Linux with Wine and AI**

[简体中文](README.md) · [Releases](https://github.com/lk-me/exe-harbor/releases) · [Architecture](docs/00-框架架构.md) · [Changelog](docs/变更记录.md)

</div>

---

## Highlights

- **All-in-One Bundle**: Ships with **Wine 11.23 WoW64, Wine Mono, CJK & Windows titlebar icon fonts, Bubblewrap sandbox, Winetricks, and REA/Ghidra**, supporting Debian 10+ (`amd64`) and LoongArch64.
- **AI Sandbox Trial → Reliable Formal Deploy**: Double-click any `.exe` or `.msi` to analyze dependencies and trial-verify in an isolated sandbox; verified snapshots, icons, display names, and `-wine.desktop` launchers are promoted directly with automatic dedicated-container fallback.
- **Multi-Provider AI Management**: Unified API Key management for **DeepSeek, GLM, Qwen, Hunyuan, OpenAI (GPT), Google Gemini, Kimi, Custom OpenAI-compatible endpoints, and local Ollama**, with automatic network retry.
- **Opt-In Wine Source Self-Healing**: Lets AI inspect binaries and Wine source, patch & incrementally build WoW64 DLLs, verify in sandbox, and export standard `.patch` files.
- **Per-App Management & Standalone DEB Packager**: Independent per-app run/stop tracking inside shared containers, desktop shortcuts, service autostart, and single/multi-app standalone `.deb` export.

## Screenshots

![ExeHarbor Main Window](docs/images/screenshot-main-en.png)

<details>
<summary>More screenshots (Chinese UI / AI Self-Healing / DEB Packager)</summary>

![Chinese UI](docs/images/screenshot-main-zh.png)
![AI Install & Wine Self-Healing](docs/images/screenshot-ai-selfheal-zh.png)
![Wine Self-Healing Settings](docs/images/screenshot-selfheal-settings-zh.png)
![Standalone DEB Packager](docs/images/screenshot-package-deb-zh.png)

</details>

## Quick Install

### Debian / Ubuntu (`amd64`)

Download the latest `.deb` from [GitHub Releases](https://github.com/lk-me/exe-harbor/releases):

```bash
sudo apt install ./exeharbor_0.1.0-38_amd64.deb
```

Double-click any `.exe` or `.msi` to launch the wizard (run `exeharbor --register-mime` if another handler owns the MIME type).

### Deploy from Source

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian            # Add --with-analysis to bundle REA/Ghidra
```

## CLI Quick Reference

```bash
exe-manager --json list --status             # List apps and per-app status
exe-manager install --preinstall ./setup.exe # Isolated trial + formal install
exe-manager stop-app <appid> --yes           # Stop a single app
exe-manager package-deb inspect <appid>      # Inspect & build standalone DEB
exe-manager repair-shortcuts                 # Repair desktop shortcuts & fonts
```

## Documentation & Feedback

- [Architecture](docs/00-框架架构.md) · [Build & Packaging](docs/04-构建与打包流程.md) · [AI Install Tasks](docs/07-本机AI安装任务设计.md) · [Evolution Plan](docs/09-架构演进计划.md) · [Testing](tests/README.md)
- [Report an Issue](https://github.com/lk-me/exe-harbor/issues)
