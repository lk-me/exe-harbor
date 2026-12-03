# ExeHarbor

[简体中文](README.md) · **English**

ExeHarbor helps you install and manage Windows programs on Debian. It analyzes `.exe` and `.msi` files, builds a dependency plan, and uses Wine to test installers, verify startup, and manage installed applications.

**v0.1.0 is a development prototype** with a command-line interface and a native C++ Qt Widgets desktop application. The current milestone is to install and launch a Windows program from a double-click. Compatibility depends on the target program, Wine, and its runtime libraries.

## Current features

- The trial and final installation verify the product independently. GUI applications must sustain a usable window. Login checks require account and password fields or an editable server address. Command-line tools, services and windowless MSI components use command output, process registration, or product registration and files. Bundled utilities and activation pages cannot satisfy a main-window check. The [regression ledger](docs/08-回归测试样本清单.md) lists each package, phase, outcome and task ID.
- Classifies PE files, MSI packages, and common archives. Local rules infer installer types and runtime dependencies. ExeHarbor can call [REA](https://github.com/morluto/rea) when available and falls back to local rules if it fails.
- Stores analysis and installation plans in SQLite. SHA-256 matches reuse cached plans. Different PE files can share a dependency list when their import fingerprints match, with launch checks for each file.
- Creates new Wine prefixes in `win64` mode and retains the installer architecture for analysis, dependency selection, and matching. Local installations with WoW64 share a prefix for each target Windows version.
- Installs and launches programs, opens application directories, and removes installed programs from the GUI or CLI. It creates desktop entries when it locates the installed executable.
- Enables trial installation by default in the GUI for installers with known silent arguments. It records file changes, changed registry files, and DLLs loaded during the trial.
- Guides recognized installer steps and asks the user to confirm licenses and installation options. The interactive wizard preserves any login-field requirement from the AI task.
- Synchronizes WineHQ AppDB reports rated Bronze or higher into a separate SQLite table and resumes from saved progress. When a verified report matches the package and Wine runtime, the AI wizard shows the report URL, Wine version, Windows target and dependencies. The user chooses the ExeHarbor or AppDB trial plan. Built-in plans proceed directly when no eligible report is available. Reuse requires verified startup after final installation.

Extract archives before opening the enclosed installer. The deployment script can set up REA and Ghidra, and a local Ollama instance can provide model suggestions. Single-tenant analysis and controlled trials can be self-hosted. deb packaging remains on the roadmap.

On Debian 13 with Dolphin, Qt 6.8, and Wine 10.0, double-clicking a 32-bit NSIS fixture opened the wizard, ran the trial and final installations, and launched the Windows program with REA/Ghidra and a local Ollama model enabled. Relaunch and desktop shortcut checks also passed in rule-based mode. [Reproduction steps and test fixtures](tests/README.md)

## Architecture

```mermaid
flowchart LR
    File["Double-click .exe / .msi"] --> MIME["User-level MIME association"]
    MIME --> Qt["C++ Qt Widgets installation wizard"]
    Qt -->|QProcess / JSON Lines| Service["exe-manager (C++ / Qt)"]
    CLI["exe-manager CLI"] --> Service
    Service --> Analysis["PE analysis and dependency plan"]
    Analysis -.-> REA["Local REA / Ghidra"]
    Service -.-> Model["AI dialogue template / Ollama or DeepSeek"]
    Service --> DB[("SQLite<br/>Fingerprints, plans, verification, apps, audit")]
    Service -.-> Remote["Qt Network /v1 self-hosted service"]
    Timer["systemd user timer"] --> AppDB["WineHQ AppDB synchronization"]
    AppDB --> DB
    Service --> Trial["Trial in an isolated Wine prefix"]
    Trial -->|User approval| Prefix["Final install in a managed Wine prefix"]
    Prefix --> Wine["Local startup verification"]
    Wine --> Shortcut["Application menu and desktop entries"]
    Shortcut --> Service
```

| Component | Responsibility |
| --- | --- |
| Desktop entry and CLI | The MIME handler passes the file to the Qt Widgets wizard. The wizard uses QProcess and JSON to call the C++/Qt backend. |
| Installation service and analysis | Checks installed records, SHA-256 plans, and import dependency lists before running full analysis on a cache miss. Execution starts after confirmation. |
| Wine execution and trial evidence | Trials run in separate temporary `win64` prefixes. Local WoW64 installations share a prefix per target Windows version. Other modes manage prefixes per application. |
| AppDB synchronization | Stores public reports rated Bronze or higher and synchronization progress in separate SQLite tables. A trial recommendation requires a matching installer digest, architecture, and Wine version. |
| SQLite and shortcuts | Store analysis and installation state. The original installer or a shortcut can launch an installed app again. |

ExeHarbor records installer architecture, Wine prefix bitness, and target Windows version separately. Wine processes run with the current user's permissions.

The self-hosted backend provides feature analysis, controlled trials, fingerprint lookup, and dependency delivery through `/v1`. The planned deb packaging will use a snapshot of the selected application's prefix. [Architecture design](docs/00-框架架构.md) · [Remote backend design](docs/06-远程服务端设计.md)

## Quick start

Build the desktop app, CLI, and self-hosted service with C++17, Qt 6, and CMake. They use Qt Core, Widgets, Network, the Qt SQLite driver, and zlib. The optional desktop integration tests use Python drivers. Installing or launching Windows programs needs Wine and architecture support for the target. Winetricks runs when a plan requests a supported dependency.

### One-command setup on Debian 13

Run the following from the repository root as your desktop user. The script uses `sudo` when Debian packages need to be installed. It builds the native binaries, installs them under `~/.local/bin`, and registers ExeHarbor as the current user's default handler for `.exe` and `.msi`.

```bash
./scripts/deploy-debian
```

Open ExeHarbor from the app menu or double-click an EXE or MSI in your file manager. On the first launch from the app menu, copy the local key from the dialog, paste it into the field, and verify it. Add `--with-analysis` if the REA and Ghidra prerequisites are available. [Deployment options](scripts/README.md)

### Select a Wine runtime

Open **Settings → Wine Runtime**, enter a complete Wine installation directory or its `bin/wine`, and save to validate the version. Save an empty field to switch back to system Wine. New prefixes use `win64`. The selected Wine runtime needs 32-bit support to run 32-bit Windows programs.

```bash
exe-manager wine-runtime set /opt/wine/bin/wine
exe-manager wine-runtime status
exe-manager wine-runtime reset
```

### Install with the local AI workflow

In the default local mode, double-click an EXE or MSI and choose DeepSeek or a local Ollama model. DeepSeek uses the model provider's API key and asks for permission to send an analysis summary. You can remember the model settings and key for later tasks. Set up REA and Ghidra before the first analysis of an EXE.

The wizard checks installation logs, uninstall registry entries, and the application window. Select **Require login fields** to require account and password fields or an editable server address. A persistent white window or a clear startup error blocks successful registration. Portable EXEs can run in a trial prefix. Installers that need user interaction open a guided workflow. With WoW64, new apps share a Windows 7 prefix. A successful Windows 10 compatibility trial can select a separate shared prefix. Export the AI dialogue from the task window or from Audit and Logs. [Local AI tasks and the message stream](docs/07-本机AI安装任务设计.md)

### Run from source

```bash
git clone git@github.com:lk-me/exe-harbor.git
cd exe-harbor
cmake -S . -B build
cmake --build build
./build/exe-manager --help
./build/exe-manager doctor
```

Replace the sample path with your installer. The `analyze` command inspects the file. The `install` command shows the plan and asks for confirmation.

```bash
./build/exe-manager analyze --no-rea "/path/to/setup.exe"
./build/exe-manager install --preinstall "/path/to/setup.exe"
./build/exe-manager list
```

If the installer has no known silent arguments, use `--interactive` in place of `--preinstall` to open its installation window.

For interactive installs, the Qt wizard can click recognized Next, Install, and Finish buttons. The wizard pauses for agreements and installation choices by default. The interactive fallback also preserves the AI task’s login verification requirement.

For a test with prior license consent, pass `--yes --expected-sha <SHA-256> --accept-installer-license` to `exe-manager install`. This authorizes recognized agreement controls and declared MSI license properties for that installer invocation. Products that require activation still need a valid license.


### Use the GUI

On Debian 13, install the build tools and compile the application with CMake. Select a file in ExeHarbor or pass its path directly.

```bash
sudo apt install build-essential cmake qt6-base-dev libqt6sql6-sqlite zlib1g-dev libxml2-dev g++-mingw-w64-i686-posix g++-mingw-w64-x86-64-posix msitools
cmake -S . -B build
cmake --build build
./build/exeharbor
./build/exeharbor "/path/to/setup.exe"
```

To use double-click, enable the file handler from the Tools menu or run `./build/exeharbor --register-mime`. This changes the current user's default application for the registered file types.

If KDE Dolphin shows an **Execute** confirmation, accepting it opens the ExeHarbor wizard, where you can confirm installation. You can also use **Open With → ExeHarbor**.

The UI lives in [`src/gui/`](src/gui/). The C++/Qt backend library, CLI, and HTTP service live in [`src/backend/`](src/backend/). Run `cmake --install build --prefix "$HOME/.local"` to install `exeharbor` and `exe-manager`. Upgrades use the existing SQLite database, credentials, and shortcut paths. [Module and process interface map](docs/00-框架架构.md#9-源码布局与桌面调用接口)

### Add local dependencies

Choose **Add local dependencies** in the install wizard to select DLL files or EXE and MSI runtime packages. You can remove a selection or enter one installer argument per line. The confirmation screen shows each file path, SHA-256, architecture, and arguments.

Runtime packages run in the selected app’s Wine prefix before the main application installs. DLLs are copied beside the app executable. Packages with arguments can run during the trial, and interactive packages run during the final installation. The wizard shows each result, and SQLite records approval and installation outcomes. [Local dependency tests](tests/README.md#p1-本地自定义依赖)

### Manage installed applications

Select an app in the Qt manager to launch it, open its program folder or C drive, view processes, or stop its container. Use the Tools menu to stop all registered containers. The process dialog allows you to end a registered process for the selected app after confirmation. It displays protected system and Wine processes as read-only.

The uninstall dialog shows the selected app. By default, it removes the app files and shortcuts and keeps the Wine prefix and registry. You can also delete a dedicated prefix and its data. Shared prefixes and other apps are preserved. The uninstall report lists removed, missing, and retained paths.

### Rotate the local API key

Open **Settings → Rotate local API key**, enter your current key, and select **Verify and rotate**. ExeHarbor generates and saves a new key and immediately invalidates the previous one. Select **Copy new key** to save a copy. A verified desktop opens the manager directly after restart. [Key rotation tests](tests/README.md#p1-本机-api-key-更换)

### View audit records and export logs

Open **Tools → Audit and logs** to view the 200 most recent records. Select a row for details or select **Export logs ZIP** to save the full `audit.json` and any available container, launch, and folder-opening logs. From a terminal, run `exe-manager export-logs ./exeharbor-logs.zip`. Review local paths and application output before sharing the archive. [Export tests](tests/README.md#p1-应用管理和卸载)

### Deploy local analysis components

With compatible Node.js, npm, and a 64-bit JDK 25 available, `./scripts/deploy "$HOME/.local"` builds the app, provisions and verifies pinned REA and Ghidra versions, then installs ExeHarbor. Set `GHIDRA_INSTALL_DIR` to reuse an existing Ghidra installation, or set `EXEHARBOR_GHIDRA_ARCHIVE` to use a downloaded official archive. The deployment verifies its SHA-256 digest. [Deployment details](scripts/README.md)

For an existing local Ollama installation, save `{"model":"your-installed-model","port":11434}` in `~/.config/exe-manager/ollama.json`. The file manager’s double-click handler reads this configuration. Port `11434` is the default. `EXEHARBOR_OLLAMA_MODEL` and `EXEHARBOR_OLLAMA_PORT` override the file settings. On first launch, the Qt dialog can generate and copy a local API key for verification.

### Self-host remote analysis

From the repository root, generate a dedicated server token and start the analysis service on the loopback interface.

```bash
server_home="${XDG_DATA_HOME:-$HOME/.local/share}/exe-manager/server"
./build/exe-manager --home "$server_home" key init
./build/exe-manager --home "$server_home" serve-analysis --port 8765
```

Open **Settings → Analysis backend** in Qt, select **Remote analysis**, then apply `http://127.0.0.1:8765` and the server token. The wizard sends hashes and static features for a new EXE after you confirm. If the service disconnects, the wizard continues with local analysis and keeps local mode for subsequent files. [HTTP contract and deployment](docs/06-远程服务端设计.md#31-本机自托管)

Administrators can publish DLL, EXE, or MSI files they are authorized to distribute and register silent installers for server-side trials. Both commands return the artifact's SHA-256.

```bash
./build/exe-manager --home "$server_home" remote-artifact publish ./Runtime.dll
./build/exe-manager --home "$server_home" remote-artifact publish --for-trial ./Setup.exe
```

Use **Download dependency from server** in the wizard to fetch an artifact by hash and review it before installation. **Run server trial and request approval** is available for registered silent installers with a matching Wine environment and no additional dependencies to install. After a successful install, you can share its fingerprint with other clients. **Offline analysis** uses built-in rules and disables ExeHarbor’s remote requests, model calls, and automatic Winetricks installation. [Self-hosting details](docs/06-远程服务端设计.md#31-本机自托管)

## Development status

| Milestone | Status |
| --- | --- |
| P0 | Core fixtures passed double-click handling, REA/Ghidra and Ollama analysis, isolated trials, and final launch. Installer compatibility testing continues. |
| P1 | Targeted tests passed for application management, uninstall, local dependencies, API key rotation, audit, and log export. |
| P2 | Single-tenant tests passed for feature analysis, shared fingerprints, isolated trials and one-time approval, resumable artifact delivery, connection-loss fallback, and Qt offline mode. |
| P3 | deb packaging, prefix snapshot trimming, upgrades, and rollback are in design. |

On 2026-12-02, a system Wine 10.0 batch completed 302 samples. The installation stage passed for 236 and failed for 66. That batch ran with launch checks disabled. Separate startup acceptance results are documented in the test plan. Use `exe-manager appdb-status` for live AppDB progress. [Regression records](docs/08-回归测试样本清单.md) · [Testing and acceptance](docs/05-测试与验收清单.md)

The 66 original installation failures were reviewed on Debian 13 with Wine 11.16 WoW64. The per-package records distinguish normal launches, launches with a preinstalled runtime, component probes, and remaining installation blockers. ExeHarbor can select reviewed WinGet switches by installer SHA-256 and identify the main executable from the vendor’s MSI desktop entry or shortcuts created during installation. [Per-package results, section 9.16](docs/08-回归测试样本清单.md#916-原-66-个安装失败样本的通用修复与复验)

The Wine 11.16 WoW64 regression run has 545 distinct installer hashes. Each sample gets a fresh trial prefix and, after passing, a second fresh prefix for the local installation. Applications requiring login must expose login controls twice. Desktop applications must launch their installed entry. MSI components without an application entry require product registration and a matching installed payload. The ledger lists measured outcomes and task IDs. [Two-stage regression results](docs/08-回归测试样本清单.md#917-debian-13-全部有效包的-wine-1116-wow64-双阶段复测)

Each reviewed installer links its original and latest task by SHA-256. The regression database stores its failure stage, attribution, and evidence in `batch_failure_reviews`. [Per-sample review](docs/08-回归测试样本清单.md#918-未通过样本逐项复核)

The backend can retry a wizard with a verified offline prerequisite. For the SHA-256-matched Rye bootstrapper it also verifies the installed internal dependencies before accepting the CLI. [Offline cache build](scripts/README.md#构建引导程序的离线缓存)

## Project documentation

The detailed design documents are in Chinese.

| Document | Contents |
| --- | --- |
| [Architecture](docs/00-框架架构.md) | Current design, requirements, components, and installation flow |
| [Local AI installation](docs/07-本机AI安装任务设计.md) | Unified task stream, startup verification, and AppDB matching |
| [Remote backend](docs/06-远程服务端设计.md) | Single-tenant service, `/v1` interfaces, and deployment constraints |
| [Testing and acceptance](docs/05-测试与验收清单.md) | Environment matrix, regression cases, and P0 acceptance criteria |
| [Regression samples](docs/08-回归测试样本清单.md) | Inventory, test coverage, and batch results |
| [Change log](docs/变更记录.md) | Design and implementation history |
| [AppDB snapshot](tests/data/winehq-appdb.sqlite3) · [Regression SQLite](tests/data/regression.sqlite3) · [AI installer template](src/backend/prompts/installer-system.en.txt) | Portable data snapshots and the prompt loaded by the backend |

The v1 reference designs cover [requirements](docs/01-需求与总体架构.md), the [self-installing EXE](docs/02-exe安装器设计.md), [Wine prefixes](docs/03-Wine前缀容器规范.md), and [build and packaging](docs/04-构建与打包流程.md).

See [`scripts/`](scripts/) for deployment and [`tests/`](tests/) for Qt Test and desktop integration tests.

## Feedback

Report issues with your Debian and Wine versions, reproduction steps, and an error log with sensitive information removed. [GitHub Issues](https://github.com/lk-me/exe-harbor/issues)
