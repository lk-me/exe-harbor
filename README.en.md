# ExeHarbor

[简体中文](README.md) · **English**

Double-click a Windows `.exe` or `.msi` on Debian to try it in Wine and check that the application works before committing to a local installation. One AI conversation follows the installation and any failure diagnosis. Installed applications can be launched from the desktop or the ExeHarbor manager.

## Quick start

On **Debian 13 amd64**, run these commands as your desktop user:

```bash
git clone https://github.com/lk-me/exe-harbor.git
cd exe-harbor
./scripts/deploy-debian
```

The script uses `sudo` to install missing dependencies and registers ExeHarbor as your EXE/MSI file handler. For full REA/Ghidra analysis, prepare Node.js, npm and JDK 25, then use `./scripts/deploy-debian --with-analysis`. [Deployment and prerequisites](scripts/README.md)

Double-click an installer and select local Ollama or enter a DeepSeek API key. Enable login-field verification if the application must reach a login screen. After the trial passes, review the plan and approve the local installation. To use your own Wine build, select its `bin/wine` in the Wine runtime settings.

## Architecture

The C++/Qt backend runs locally by default. The Qt wizard shows progress and collects user choices. The model selects supported actions within one task, while the backend runs tools and checks their evidence. CMake builds the desktop application, CLI and optional self-hosted service.

```mermaid
flowchart TB
    subgraph UI["Desktop entry"]
        gui["Double-click EXE / MSI → Qt Widgets wizard"]
    end
    subgraph Task["Task orchestration"]
        agent["exe-manager · tasks and tool calls"]
        model["Ollama / DeepSeek"]
    end
    subgraph Tools["Analysis and execution"]
        scan["Fingerprinting and planning<br/>PE / MSI · REA + Ghidra"]
        wine["Wine executor<br/>Trial, final install and startup probes"]
    end
    subgraph Data["Storage"]
        db[("SQLite · fingerprints, plans and receipts<br/>Dialogue and audit")]
        reports[("WineHQ AppDB · separate report table")]
    end
    gui <-->|JSON Lines| agent
    agent <--> model
    agent --> scan
    agent --> wine
    scan <--> db
    wine --> db
    scan -.->|Query candidate plans| reports
```

## How an installation passes

```mermaid
flowchart TD
    plan["Look up fingerprints and prepare dependencies"] --> proof{"Matching two-stage success record?"}
    proof -->|Yes| confirm["User approves the final installation"]
    proof -->|No| source{"Exact AppDB match with an actionable plan?"}
    source -->|Yes| choice["Show source and settings<br/>User chooses built-in or AppDB plan"]
    source -->|No| trial["Install and verify in an isolated prefix"]
    choice --> trial
    trial -->|Pass| confirm
    trial -->|Fail| diagnosis["Diagnose from logs, controls and reason codes"]
    diagnosis -->|Testable repair| trial
    diagnosis -->|Input needed or blocked| handoff["Open interactive wizard or record blocker"]
    confirm --> formal["Install in the managed local prefix and verify again"]
    formal -->|Pass| saved["Save reusable result and create shortcuts for launchable apps"]
    formal -->|Fail| failed["Record stage, reason and task ID"]
```

- **Fingerprint reuse.** An identical SHA-256 can reuse an analysis plan. Different files can share a dependency list when their import signatures and associated environment characteristics match. Skipping a trial also requires matching package, runtime environment and acceptance criteria. ExeHarbor checks for an existing installation first and asks before retrying a recorded failure.
- **AppDB provenance.** A background job collects public reports rated Bronze or higher. For an eligible match, the wizard shows the report link, Wine version, target Windows version and dependencies. A built-in-only plan proceeds directly to verification.
- **Acceptance evidence.** Desktop applications must show the product window. If login is required, the trial, interactive fallback and final check all require account and password fields or an editable server address. CLI tools, services and windowless MSI components are checked through command output, a running service, or product registration and installed files, respectively. A persistently blank white window fails verification.

## Documentation

[Architecture and prefix policy](docs/00-框架架构.md) · [AI tools and dialogue protocol](docs/07-本机AI安装任务设计.md) · [Self-hosted service](docs/06-远程服务端设计.md)
[Samples and verification results](docs/08-回归测试样本清单.md) · [Build and tests](tests/README.md) · [Changelog](docs/变更记录.md) · [Report an issue](https://github.com/lk-me/exe-harbor/issues)
