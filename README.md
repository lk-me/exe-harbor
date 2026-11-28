# ExeHarbor

面向 Debian 的 Windows 程序安装与管理工具。ExeHarbor 分析 `.exe` 和 `.msi`，生成依赖计划，并通过每个应用独立的 Wine 前缀安装和启动程序。

当前版本为 **v0.1.0（开发原型）**，已提供命令行和 PyQt5 界面。当前优先验证从双击 `.exe` 到安装可启动的流程，实际兼容性取决于目标程序、Wine 和运行库。

## 当前功能

- 用本地规则识别 PE、MSI 和常见压缩包，推断安装器类型和运行库依赖。检测到 [REA](https://github.com/morluto/rea) 时尝试调用它，失败时回退到本地规则。
- 用 SQLite 保存分析结果和安装计划。同一文件可以按 SHA-256 查找已安装记录或复用已有计划。
- 按 `(appid, Windows 版本, 架构)` 创建或复用 Wine 前缀，支持通过 Winetricks 安装检测到的依赖。
- 从命令行或图形界面安装、启动、打开应用目录和卸载。定位到主程序后生成桌面入口。
- 可选用临时 Wine 前缀进行预安装，记录 `drive_c` 中新增、删除的文件路径。当前需要安装器有静默参数。

压缩包需要先手动解压，再选择内部安装器。REA 与本地 AI 的自动部署、完整的预安装验证、远程后端和 deb 打包仍在路线图中。

## 快速开始

纯规则分析需要 Python 3.7 或更新版本。安装和启动 Windows 程序需要 Wine，以及与目标程序位数匹配的运行环境。依赖安装按需使用 Winetricks。图形界面需要可导入 PyQt5 的 Python 和桌面会话。

### 从源码运行

```bash
git clone git@github.com:lk-me/exe-harbor.git
cd exe-harbor
./scripts/exe-manager --help
./scripts/exe-manager doctor
```

将下面的示例路径替换为自己的安装文件。第一条命令只做规则分析，第二条命令会展示安装计划并在终端中请求确认。

```bash
./scripts/exe-manager analyze --no-rea "/path/to/setup.exe"
./scripts/exe-manager install "/path/to/setup.exe"
./scripts/exe-manager list
```

若安装器没有已识别的静默参数，可以在首次安装时加上 `--interactive` 运行其安装界面。试装选项为 `--preinstall`。

### 使用图形界面

在 Debian 上可以通过系统包 `python3-pyqt5` 安装 PyQt5。启动管理器后可选择文件，或直接把文件路径传给 `gui`。

```bash
./scripts/exe-manager gui
./scripts/exe-manager gui "/path/to/setup.exe"
```

桌面上的双击关联由用户主动注册。可在管理器的**工具 → 注册 .exe 双击处理器**中启用，或执行 `./scripts/exe-manager mime install`。注册会修改当前用户对相关文件类型的默认打开方式。

项目对外名称为 ExeHarbor，Python 包和命令仍使用现有的 `exe_manager` 和 `exe-manager`。想将命令装入 Python 环境，也可在仓库根目录运行 `python3 -m pip install .`。

## 路线图

| 阶段 | 范围 |
| --- | --- |
| P0 | 打通双击安装、REA 与本地 AI、首次试装、指纹复用和启动 |
| P1 | 完善应用管理、卸载、用户自定义依赖和审计 |
| P2 | 提供远程分析、指纹查询、预装和依赖制品下发 |
| P3 | 增加 deb 打包、快照裁剪与诊断 |

## 项目文档

| 文档 | 内容 |
| --- | --- |
| [框架架构](docs/00-框架架构.md) | 当前 v2.7 总纲、需求、组件、安装流程和容器策略 |
| [远程服务端设计](docs/06-远程服务端设计.md) | 后续服务端和 `/v1` 接口设计 |
| [测试与验收清单](docs/05-测试与验收清单.md) | 环境矩阵、安装与管理回归、P0 验收门槛 |
| [变更记录](docs/变更记录.md) | 设计和实施记录 |

早期 v1 参考设计包括[总体架构](docs/01-需求与总体架构.md)、[自安装 exe](docs/02-exe安装器设计.md)、[Wine 前缀规范](docs/03-Wine前缀容器规范.md)和[构建打包](docs/04-构建与打包流程.md)。

源码位于 [`src/exe_manager/`](src/exe_manager/)，本地入口和构建规划位于 [`scripts/`](scripts/)，验收资料位于 [`tests/`](tests/)。

## 反馈

可在 GitHub Issues 提交问题，附上 Debian 版本、Wine 版本、触发问题的命令或操作步骤，以及脱敏后的报错。 [项目 Issues](https://github.com/lk-me/exe-harbor/issues)
