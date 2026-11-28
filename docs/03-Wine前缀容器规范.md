# 03 Wine 前缀容器规范

> 本文记录 v1 的前缀模板与离线启动器方案。v2 的当前路径和复用键以 [架构总纲 §5.5](00-框架架构.md#55-容器模型r3d15) 为准，前缀按应用、Windows 版本和架构管理。

## 1. 容器目录结构

```
<target>/                       # 默认 ~/.local/share/exe-containers/<appid>
├── drive_c/
│   ├── <appdir>/               # 应用主体
│   ├── windows/system32/       # 模板自带运行库（MDAC、VC6、VB6 等）
│   └── users/<user>/           # 用户数据（升级时保留）
├── dosdevices/
│   ├── c: -> ../drive_c        # 相对符号链接，保证可搬迁
│   └── z: -> /                 # 需要访问宿主文件时保留
├── system.reg
├── user.reg
├── userdef.reg
├── .update-timestamp
├── winetricks.log              # 模板构建记录，便于追溯
├── install-manifest.txt        # 本项目的安装/卸载记录
└── install.log
```

## 2. 可搬迁性要求（模板制作的红线）

模板在构建机生成、在目标机解压，必须满足：

- `dosdevices` 只保留 **相对** 符号链接：`c: -> ../drive_c`、`z: -> /`；禁止出现指向构建机 `/home/xxx` 的绝对链接。
- hive 中不得留下构建机的 Unix 路径。常见泄漏点：`HKCU\Software\Wine\Drives` 自定义盘符、`Shell Folders` 中的 `Z:\...` 绝对路径。
- 用户数据目录在模板里保持空壳：清理 `drive_c/users/*/Temp/*`、最近文档、浏览器缓存等。
- 用 `tar --zstd` 打包，保留符号链接与权限；校验解包后 `dosdevices/c:` 仍是链接而非普通目录。

## 3. 注册表基线

| 位置 | 值 | 目的 |
| --- | --- | --- |
| `HKLM\System\CurrentControlSet\Control\Nls\CodePage` | `ACP=936`、`OEMCP=936`、`MACCP=10008` | 中文应用按 GBK 读写文件与路径；经验：ANSI 代码页为 1252 时中文默认保存路径会失败 |
| `HKCU\Software\Wine\DllOverrides` | 按应用需要，例如 `msado15=builtin` | ADO/MDAC 走 Wine 内置实现，避免 VB6 430 |
| `HKCU\Software\Wine\X11 Driver` | 按需 `UseEGL=N` | 特定显卡/驱动下回退 GLX |
| `HKLM\Software\Microsoft\MSSQLServer\Client\ConnectTo` | 按应用的数据库配置 | 强制 TCP，避免命名管道 |

代码页与 DllOverrides 属于「按应用定制」项，写在模板里，不做全局默认。

## 4. 运行库基线

模板里按应用需求预装，**离线**完成，不依赖现场 winetricks 联网：

- VB6 类：`vcrun6sp6`、`vb6run`、VB6 控件注册；
- 数据库类：原生 MDAC 2.8（`sqlsrv32`/`oledb32`/`dbnetlib`），必要时整套替换为 Win7 版本以保持版本一致；
- .NET 类：wine-mono（版本号与宿主 Wine 的 `dlls/appwiz.cpl/addons.c` 中 `MONO_VERSION` 对齐）。

安装完成后在 `winetricks.log` 末尾追加模板版本与构建日期。

## 5. 启动器规范

`~/.local/share/applications/<appid>.desktop`：

```ini
[Desktop Entry]
Type=Application
Name=<应用名>
Comment=由 exe 安装器生成的 Wine 容器
Exec=env WINEPREFIX=<target> LANG=zh_CN.UTF-8 WINEARCH=win32 <wine> "C:\\<appdir>\\<entry>.exe"
Path=<target>/drive_c/<appdir>
Icon=<target>/drive_c/<appdir>/<icon>
Terminal=false
Categories=Office;
StartupWMClass=<窗口类名>
```

要点：

- `Exec` 里显式带 `WINEPREFIX`、`LANG`，不依赖用户全局环境；
- `<wine>` 选择顺序：`$WINE_BIN` → `/opt/wine/bin/wine` → `command -v wine`；loongarch64 定制 Wine 可能额外需要 `LATX_SOFTFPU=1`；
- 路径含空格或中文时，`Exec` 中对路径整体加双引号；
- 桌面副本：`$(xdg-user-dir DESKTOP)/<应用名>.desktop`，GNOME 下尝试 `gio set ... metadata::trusted true`，失败则提示用户「允许启动」。

## 6. 版本兼容与升级

- manifest 记录 `template_wine_version`；引导脚本用 `wine --version` 比对。
- 大版本不一致：执行 `WINEPREFIX=<target> wineboot -u`，Wine 会更新前缀内系统目录，可能在首次启动时弹更新窗口，安装阶段应完成。
- 小版本差异：允许继续，记录警告。
- 升级应用时只替换 `drive_c/<appdir>` 与运行库；`users/<user>` 与 `*.reg` 先备份再改动。

## 7. 卸载

`<target>/uninstall.sh` 职责：

1. 读取 `install-manifest.txt`，确认 appid；
2. 删除 `~/.local/share/applications/<appid>.desktop` 与桌面副本；
3. 删除 `<target>`（`--keep-data` 时保留 `drive_c/users`）；
4. `update-desktop-database ~/.local/share/applications`，清理图标缓存；
5. 若曾注册 `.exe` 关联，按记录恢复或提示。

## 8. 命名规则

- `appid`：小写字母、数字、连字符，例如 `yggz`、`keda-cu`；
- 容器目录：`exe-containers/<appid>`；
- 桌面文件：`<appid>.desktop`；
- 安装器产物：`<App>_<version>_setup.exe`。
