# 02 exe 安装器设计

> 版本说明：本文为 v1 设计（PE 自安装器方案）。v2 改为「系统 MIME 处理器 + 原生管理器」入口，本文的载荷、`start.exe /unix`、失败处理细节保留为离线兜底参考，总纲见 [00-框架架构](00-框架架构.md)。

## 1. 形态选择

采用 **NSIS 生成的 PE32 安装器**（`makensis` 在 Debian 上可直接交叉产出），理由：

- 生成的 exe 在任意架构的宿主 Wine 下运行，与 x86_64 / loongarch64 无关；
- Unicode、MUI2 界面、`File /r` 打包、`ExecWait` 调外部命令均为内置能力；
- 不需要额外运行时（对比 .NET 自写安装器需要 Mono）。

关键设置：

```
Unicode true
RequestExecutionLevel user      ; 默认不请求管理员
SetCompressor /SOLID zlib
```

不建议用 Windows 侧解压库展开前缀模板：`dosdevices/c:` 是符号链接、目录权限也需要保留，必须交给 Linux 侧 `tar`。

## 2. 载荷清单

```
payload/
├── manifest.json              # appid、版本、模板 Wine 版本、校验和、入口、图标、locale
├── wineprefix.tar.zst         # 前缀模板（含 drive_c、hives、dosdevices 基线）
├── app/                       # 待安装的应用文件（也可直接预置进模板）
├── bootstrap.sh               # Linux 引导脚本（LF 换行）
└── uninstall.sh               # 卸载脚本模板
```

`manifest.json` 最小字段：

```json
{
  "appid": "yggz",
  "appname": "机关事业人事工资管理系统",
  "version": "2026.11",
  "arch": "win32",
  "entry": "C:\\yggz\\yggz.exe",
  "icon": "yggz.ico",
  "locale": "zh_CN.UTF-8",
  "template_wine_version": "wine-10.0",
  "payload_sha256": "<tar.zst 的 sha256>"
}
```

## 3. 安装路径策略

| 级别 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| 用户级（默认） | `${XDG_DATA_HOME:-~/.local/share}/exe-containers/<appid>` | 当前用户 | 无需 root，推荐 |
| 系统级（可选） | `/opt/<appid>` | pkexec 提权 | 参照 yggz-pkg postinst，安装后 `chown` 给实际用户 |

启动项：

- 应用菜单：`~/.local/share/applications/<appid>.desktop`
- 桌面快捷方式：`~/Desktop/<appname>.desktop`（存在 `~/桌面` 时优先使用后者/`xdg-user-dir DESKTOP`）

## 4. PE 侧安装步骤

1. **预检**：确认 `$SYSDIR\start.exe` 存在；确认 `Z:` 可访问；读取 `%TEMP%`。
2. **释放载荷**到 `Z:\tmp\exe-installer-<appid>-<pid>\`，即 `/tmp/exe-installer-<appid>-<pid>/`。
   - 统一使用 `Z:\tmp` 而不是 `$TEMP`，这样同一个字符串既是 Windows 路径又能直接作为 Linux 路径传给引导脚本。
   - 如 `Z:` 被禁用，回退到 `$TEMP`，并改为调用 `winepath -u` 获取 Unix 路径（见 §5.3）。
3. **校验** `wineprefix.tar.zst` 的 sha256 与 manifest 一致。
4. **调用引导脚本**（见 §5），`ExecWait` 等待完成并拿到退出码。
5. **结果处理**：退出码 0 显示完成页；非 0 显示日志路径与错误摘要，提供「重试」。
6. 可选：安装成功后询问「是否将 .exe 默认用 Wine 打开」，是则调用引导脚本的 `--register-mime` 子命令。

NSIS 片段：

```nsis
Section "Install"
  SetOutPath "Z:\tmp\exe-installer-${APPID}"
  File /r "..\..\payload\*.*"

  DetailPrint "正在生成 Wine 容器..."
  ExecWait '"$SYSDIR\start.exe" /unix /bin/sh /tmp/exe-installer-${APPID}/bootstrap.sh' $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "安装失败，日志见 /tmp/exe-installer-${APPID}/install.log"
    Abort
  ${EndIf}
SectionEnd
```

## 5. 从 PE 调用 Linux 引导脚本

### 5.1 机制

`start.exe /unix <unix-path>` 的设计依赖 Wine 对 Unix 路径的映射和 ShellExecute 的处理。原方案在定制 Wine 源码中核对了无文件关联时的 Unix 程序执行分支。其他 Wine 构建应按 [测试与验收清单](05-测试与验收清单.md)验证这条路径。 [Wine 10.0 的 start.c](https://github.com/wine-mirror/wine/blob/wine-10.0/programs/start/start.c)

### 5.2 为什么用 `/bin/sh script` 而不是直接执行脚本

- 脚本不需要可执行位，规避用户把 `/tmp` 挂成 `noexec` 的情况；
- 避免 CRLF 导致的 `bad interpreter`：写成 `/bin/sh /path/bootstrap.sh`，由 sh 读取文件；
- `bootstrap.sh` 仍必须用 LF 换行，并在脚本首行做 `set -e`。

### 5.3 Z: 不可用时的回退

1. 先在 PE 侧 `CreateProcess` 运行 `Z:\...\winepath.exe -u <路径>` 取得 Unix 路径，再调 `start.exe /unix /bin/sh <unix路径>`；
2. 若仍失败，写出 `finish-install.sh` 并在完成页提示用户「在终端执行 `sh <路径>`」。

## 6. 引导脚本接口

```
bootstrap.sh [--appid <id>] [--target <dir>] [--keep-data] [--register-mime]
```

约定：

- 从脚本同目录读取 `manifest.json` 与 `wineprefix.tar.zst`；
- 所有日志写入同目录 `install.log`，同时聚合到 `<target>/install.log`；
- 退出码：0 成功，2 环境不满足，3 校验失败，4 磁盘/权限失败，5 wineboot 失败；
- 任何失败都要弹窗（优先 `zenity`，其次 `kdialog`，都没有则 `xmessage`）。

引导脚本的详细职责见 [03-Wine前缀容器规范](03-Wine前缀容器规范.md)，构建与打包见 [04-构建与打包流程](04-构建与打包流程.md)。

## 7. 幂等、升级与回滚

- **幂等**：目标目录已存在且 `install-manifest.txt` 的 appid 一致时进入升级流程，不覆盖 `drive_c/users/<user>`。
- **升级**：替换 `drive_c/<appdir>` 与运行库目录，更新 hives 时先备份为 `system.reg.bak.<时间戳>`。
- **回滚**：安装前把旧容器重命名为 `<appid>.bak.<时间戳>`，成功后再删；失败则还原。
- **卸载记录**：`<target>/install-manifest.txt` 记录 appid、版本、创建的启动项与桌面文件绝对路径，供 uninstall.sh 精确删除。

## 8. 安全与最小权限

- 默认只写用户目录；系统级安装必须显式选择并走 pkexec。
- 载荷 sha256 校验失败即中止，不执行任何脚本。
- 不安装 setuid 程序，不修改系统级 MIME 数据库（用户级 `mimeapps.list` 即可）。
- 临时目录使用随机后缀并在成功后清理；失败时保留以便取证。

## 9. 错误提示与日志

| 场景 | 处理 |
| --- | --- |
| Wine 未安装 / start.exe 缺失 | 安装器直接提示「请先安装 Wine」，不释放载荷 |
| `Z:` 不可用 | 走 winepath 回退；仍失败则提示手动执行 |
| 模板 Wine 版本不匹配 | 引导脚本 `wineboot -u` 并记录警告，不中断 |
| 磁盘空间不足 | 预检剩余空间 < 模板大小 × 2 时提前报错 |
| 中文路径 | 全链路 UTF-8；PE 侧使用 Unicode NSIS；引导脚本避免 `eval` |
