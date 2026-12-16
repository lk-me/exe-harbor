<div align="center">

<img src="assets/exeharbor.png" alt="ExeHarbor" width="80" height="80" />

# ExeHarbor

**Double-click an EXE or MSI to install Windows apps on Linux. Export installed apps as standalone Debian packages.**

ExeHarbor uses AI to identify dependencies and checks that the app starts in an isolated Wine environment.

[**Download the latest .deb (Debian / Ubuntu · amd64)**](https://github.com/lk-me/exe-harbor/releases/latest) · [简体中文](README.md) · [Architecture](docs/00-框架架构.md) · [Changelog](docs/变更记录.md)

</div>

## Quick install

Run this command in your download directory. Replace the example filename with the version you downloaded.

```bash
sudo apt install ./exeharbor_0.1.0-38_amd64.deb
```

Double-click an `.exe` or `.msi` file to open the wizard. If another application opens the file, run `exeharbor --register-mime` as your desktop user.

The current package targets Debian 10 and later on x86_64. LoongArch64 requires a separate build and a compatible Wine runtime.

## Highlights

- **Reuse verified installations** — Look up previous analysis plans by installer fingerprint. After a successful trial, reuse the Wine prefix snapshot, application icon, and desktop launcher.
- **App management and packaging** — Start or stop individual apps in a shared Wine prefix, create desktop shortcuts, and configure services to start automatically. Export one or more apps with Wine as a standalone `.deb`.
- **AI diagnostics** — Select local Ollama, DeepSeek, GLM, Qwen, Hunyuan, OpenAI, Gemini, Kimi, or a custom endpoint in Settings.
- **Bundled tools** — The release includes Wine 11.23 WoW64, Wine Mono, Chinese and icon fonts, Bubblewrap, Winetricks, REA, and Ghidra. You can also select a custom Wine path.
- **Optional Wine source fixes** — Use AI to diagnose failed trials and propose changes to Wine. Build the affected components, test them in isolation, and export a `.patch` file.

## Screenshots

![ExeHarbor main window](docs/images/screenshot-main-en.png)

<details>
<summary>More screenshots (Chinese UI / AI installation and Wine fixes / DEB packaging)</summary>

![Chinese UI](docs/images/screenshot-main-zh.png)
![AI installation and Wine fixes](docs/images/screenshot-ai-selfheal-zh.png)
![Wine repair settings](docs/images/screenshot-selfheal-settings-zh.png)
![Standalone DEB packager](docs/images/screenshot-package-deb-zh.png)

</details>

## Deploy from source (Debian 13 amd64)

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian            # Add --with-analysis to bundle REA/Ghidra
```

## CLI quick reference

Replace `APP_ID` with an application ID returned by the first command.

```bash
exe-manager --json list --status             # List apps and their status
exe-manager install --preinstall ./setup.exe # Run a trial and install the app
exe-manager stop-app APP_ID --yes            # Stop one app
exe-manager package-deb inspect APP_ID       # Inspect packaging details
exe-manager repair-shortcuts                 # Repair desktop shortcuts and fonts
```

## Documentation and feedback

- [Architecture](docs/00-框架架构.md) · [Build and packaging](docs/04-构建与打包流程.md) · [AI installation tasks](docs/07-本机AI安装任务设计.md) · [Roadmap](docs/09-架构演进计划.md) · [Testing](tests/README.md)
- [Report an issue](https://github.com/lk-me/exe-harbor/issues)
