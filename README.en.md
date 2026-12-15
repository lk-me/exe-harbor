<div align="center">

<img src="assets/exeharbor.png" alt="ExeHarbor Logo" width="84" height="84" />

# ExeHarbor

**Analyze, trial-verify, self-heal, manage, and package Windows applications on Linux with Wine and local AI**

[简体中文](README.md) · [Architecture](docs/00-框架架构.md) · [Evolution Plan](docs/09-架构演进计划.md) · [AI Install Tasks](docs/07-本机AI安装任务设计.md) · [Changelog](docs/变更记录.md)

</div>

---

ExeHarbor targets Debian 10+ amd64 systems with a 100% Qt 5 frontend and backend (`glibc <= 2.28`), bundling **Wine 11.23 WoW64, Wine Mono, CJK & metric-compatible printing fonts, Bubblewrap sandbox isolation, Winetricks, and the REA/Ghidra binary analysis toolchain**. Double-click any `.exe` or `.msi` to analyze dependencies, run isolated sandbox preinstall trials, verify startup readiness, manage shared containers per app, and export standalone `.deb` packages with their matched Wine runtime.

## Screenshots

### Main Window & App Library (Automatic English / Chinese Localization)

Tracks running state independently per app even inside shared containers, with non-blocking double-click launch, single-app stop, desktop shortcut creation, per-container service auto-start, live search filtering, and multi-select DEB packaging.

![ExeHarbor Main Window (English)](docs/images/screenshot-main-en.png)

<details>
<summary>View Chinese UI and Drag-and-Drop Welcome Screen</summary>

#### Chinese UI (Auto-switched with System Locale)

![ExeHarbor Main Window (Chinese)](docs/images/screenshot-main-zh.png)

#### Drag-and-Drop Welcome View

![ExeHarbor Empty Welcome View](docs/images/screenshot-welcome-zh.png)

</details>

### AI Smart Install Progress & Preinstall Wine Source Self-Healing

Features a smooth 5-stage progress tracker (Analyze → Prepare → Sandbox Trial → Formal Install → Ready). When standard trial retries fail and Wine source self-healing is enabled, the AI invokes sandboxed reverse-engineering and source-inspection tools, patches Wine source in an isolated mirror, incrementally builds WoW64 DLLs, overlays them via a 5-file loader copy, verifies the main or login window, and lets you inspect or export the verified `.patch` file.

![AI Smart Install & Verified Wine Self-Heal Patch](docs/images/screenshot-ai-selfheal-zh.png)

### Wine Source Self-Healing Settings (Local & Remote Source Modes)

Opt-in via **Settings → Wine Source Self-Healing…**, supporting both a local Wine source directory and a reserved remote server mode (Git / archive URL + ref + local sync cache), toolchain inspection, pre-warmed build cache directory, job tuning, and verified `.patch` management.

![Wine Self-Healing Settings & Verified Patches](docs/images/screenshot-selfheal-settings-zh.png)

### Standalone Single / Multi-App DEB Packager

Select one or multiple installed Windows apps to export a self-contained `.deb` package. Automatically extracts default Debian metadata (`Package`, `Version`, `Publisher`, `Homepage`) from PE `RT_VERSION` resources and the Wine registry, prunes unrelated sibling apps from shared containers, and supports configurable container release paths (default `/opt/exeharbor-apps`).

![Standalone DEB Packager Dialog](docs/images/screenshot-package-deb-zh.png)

---

## Key Features

- **All-in-One Bundled Runtime**: Ships with Wine 11.23 WoW64, Wine Mono, CJK & printing fonts, Bubblewrap, Winetricks, and REA/Ghidra/JDK 25; one-click **Use Bundled Wine** in settings.
- **3-Tier Fingerprint Reuse & Resumable 8-Stage Pipeline**:
  - **L1 Exact File Hit**: Skips reverse engineering and preinstall trial for previously verified packages (and surfaces a one-click retry card for previously failed packages).
  - **L2 Same-Framework Hit**: Skips reverse engineering and runs isolated preinstall verification directly.
  - **L3 Full Pipeline (`Resolve → Plan → Approve → Trial → Provision → Formal → Verify → Register`)**: Checkpointed in SQLite with `--resume` / `--resume-latest` and rollback safety guards.
- **Declarative Rules, Empirical Ranking & Zero-Wine Regression Gate**: Failure taxonomy ([failure-taxonomy.json](src/core/resources/failure-taxonomy.json)) and retry recipes ([trial-rules.json](src/core/resources/trial-rules.json)) are pure data, ranked empirically by historical `attempts` win rates and guarded by an offline 545-sample replay gate ([regression-gate.py](scripts/regression-gate.py)).
- **Unlimited AI Network Retry**: Automatically retries transient network drops, timeouts, HTTP 429/5xx, and truncated JSON with capped exponential backoff while failing fast on permanent auth errors (HTTP 400/401/403) and honoring Cancel within `<100 ms`.
- **Preinstall Wine Source Self-Healing (Opt-In)**: Whitelisted reverse-engineering and Wine source tools (`re_analyze_binary`, `re_inspect_pe`, `wine_trace_probe`, `wine_source_search`, `wine_source_read`, `apply_and_verify_patch`), incremental WoW64 builds, `.patch` export, and automatic per-app runtime overlay binding.
- **WebView2 / Tauri Rendering Fix**: Injects SwiftShader ANGLE + `--disable-direct-composition` into both 64-bit and 32-bit HKLM WebView2 policies and pairs cleanly with the `ole32!RevokeDragDrop` self-heal patch to eliminate blank windows and GPU crashes.

## Authentic Benchmark Results (Debian 12 · Wine 11.23)

All results are strictly measured on `debian12` under Bubblewrap + Xvfb (requiring a non-blank main window stable for ≥ 2.5 s or verified login/console/service readiness, with zero relaxed checks):

### 60 Popular Windows Installers

| Stage / Configuration | All Packages (`/ 60`) | Offline Desktop / CLI Apps (`/ 54`, excl. 6 online stubs / shell hooks / HW drivers) |
| --- | :---: | :---: |
| Stock Wine 11.23 initial baseline (`0.1.0-33`) | 34 / 60 (56.7%) | 34 / 54 (63.0%) |
| General ExeHarbor fixes (Stock Wine 11.23, `0.1.0-34`) | **44 / 60 (73.3%)** | **44 / 54 (81.5%)** |
| **With Wine self-heal patches + `0.1.0-34`** | **49 / 60 (81.7%)** | **49 / 54 (90.7%)** |

> Verified passing apps include VS Code, Firefox, Python 3.13, Node.js 22, Go 1.24, CMake, Neovim, 7-Zip, WinRAR, Bandizip, PeaZip, Notepad++, Sublime Text 4, Geany, PotPlayer, MPC-HC, HandBrake, SubtitleEdit (.NET 10), Flow Launcher (.NET 4.8), qBittorrent, Transmission, LocalSend, RustDesk, AnyDesk, SumatraPDF, HeidiSQL, DB Browser, Flameshot, CopyQ, BleachBit, yt-dlp, and more (49 total).

### 545-Sample Corpus

| Stage / Configuration | Total Passed (`/ 545`) | Tried Passed (`/ 542`) | Solvable Corpus (`/ 479`, excl. policy/external/corrupt) |
| --- | :---: | :---: | :---: |
| Stock Wine 11.23 initial baseline (`0.1.0-30`) | 236 / 545 (43.3%) | 236 / 542 (43.5%) | 236 / 479 (49.3%) |
| Offline cache & sandbox fixes (Stock Wine 11.23, `0.1.0-32`) | **291 / 545 (53.4%)** | **291 / 542 (53.7%)** | **291 / 479 (60.8%)** |
| **With Wine self-heal patches + WebView2 policy** | **349 / 545 (64.0%)** | **349 / 542 (64.4%)** | **349 / 479 (72.9%)** |

> An additional **22 `risk_review` apps** booted cleanly (`status=ok`) and are intentionally held for user risk approval. The committed offline archive ([corpus-evidence-v1.json](tests/data/corpus-evidence-v1.json)) stays 100% pure unpatched Stock Wine 11.23 (922 authentic records, 291 passed) for zero-regression gating.

## Architecture

![ExeHarbor architecture. The Qt desktop, CLI and optional HTTP API share a C++ backend that integrates binary analysis tools, model providers, Wine and SQLite.](docs/images/architecture.svg)

ExeHarbor runs locally by default. The Qt 5 desktop (`exeharbor`) communicates with the C++ backend (`exe-manager`) via JSON Lines. The codebase is organized into 8 focused engine modules (plus shared primitives in `src/core` and the thin CLI entrypoint in `src/cli`):

```text
ExeHarbor (src/)
├── desktop_ui/           Desktop UI           Qt 5 desktop UI (main window, dialogs, wizard, tray, single-instance)
├── ai_agent/             AI Agent             Dialogue session, decision rules, recipes, budgets, offline replay
├── knowledge_engine/     Knowledge Engine     Fingerprints, WineHQ AppDB, attempt history, remote knowledge service
├── analysis_engine/      Analysis Engine      PE inspection, installer profiles, REA & Ghidra orchestration
├── installation_engine/  Installation Engine  Preinstall trial, 8-stage formal install, resume/rollback, DEB packager
├── verification_engine/  Verification Engine  Window/login/console/service/registry/file checks & MinGW probes
├── repair_engine/        Repair Engine        Offline runtime dependency repair & Wine source self-healing
└── runtime_manager/      Runtime Manager      Wine runtimes, prefixes, snapshots, fonts, and prefix processes
```

## Install the Debian Package

```bash
sudo apt install ./exeharbor_0.1.0-34_amd64.deb
```

Double-click any `.exe` or `.msi` to open the installation wizard, or launch **ExeHarbor** from your desktop menu. If another handler is currently registered, run as your desktop user:

```bash
exeharbor --register-mime
```

The package bundles Wine 11.23 WoW64, Wine Mono, CJK/printing fonts, Bubblewrap, Winetricks, and REA/Ghidra/JDK 25. Switch runtimes under **Settings → Wine Runtime…** or enable source patching under **Settings → Wine Source Self-Healing…**. [Debian package guide](scripts/debian-package.md)

## Deploy from Source

The deployment script supports Debian amd64. Run it as your desktop user; it uses `sudo` as needed to install Qt 5, Wine, and build dependencies. [Deployment guide](scripts/README.md)

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

To include the REA/Ghidra reverse-engineering runtime:

```bash
./scripts/deploy-debian --with-analysis
```

Run `./tests/run-p0.sh --all` to exercise Qt 5 interactions, the AI dialogue protocol, the C++ backend, and installation and launch under Wine. See the [test setup and cases](tests/README.md).

## CLI Quick Reference

```bash
# List installed apps with per-app running status
exe-manager --json list --status

# Preinstall trial + formal install (with safe checkpoint resume)
exe-manager install --preinstall ./setup.exe
exe-manager install --resume-latest ./setup.exe

# Per-app lifecycle & standalone DEB packaging
exe-manager stop-app <appid> --yes
exe-manager send-to-desktop <appid>
exe-manager package-deb inspect <appid>

# Wine source self-healing status & patch export
exe-manager wine-self-heal status
exe-manager wine-self-heal patches
exe-manager wine-self-heal export-patch <patch_id> --output ./fix.patch

# Offline 545-sample zero-Wine regression gate
python3 scripts/regression-gate.py gate
```

## Documentation & Feedback

- [Architecture](docs/00-框架架构.md) · [Requirements](docs/01-需求与总体架构.md) · [Build & Packaging](docs/04-构建与打包流程.md)
- [Self-Hosted Service](docs/06-远程服务端设计.md) · [AI Installation Tasks](docs/07-本机AI安装任务设计.md)
- [Compatibility Test Corpus](docs/08-回归测试样本清单.md) · [Architecture Evolution Plan](docs/09-架构演进计划.md) · [Changelog](docs/变更记录.md)
- [Report an Issue](https://github.com/lk-me/exe-harbor/issues)
