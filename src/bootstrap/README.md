# src/bootstrap

Linux 侧引导脚本。当前为占位目录，尚未实现。

规划文件：

| 文件 | 职责 |
| --- | --- |
| `bootstrap.sh` | 展开前缀模板、修 `dosdevices`、按需 `wineboot -u`、写 `.desktop`、写卸载记录、失败弹窗 |
| `lib/detect-wine.sh` | 按 `WINE_BIN` → `/opt/wine/bin/wine` → `PATH` 解析 Wine，处理 loongarch64 参数 |
| `lib/desktop-entry.sh` | 生成应用菜单与桌面快捷方式，尝试设置 trusted |
| `lib/space-check.sh` | 安装前磁盘空间预检 |

接口与退出码见 [../../docs/02-exe安装器设计.md](../../docs/02-exe安装器设计.md) §6，容器规范见 [../../docs/03-Wine前缀容器规范.md](../../docs/03-Wine前缀容器规范.md)。

必须遵守：POSIX sh、LF 换行、全链路 UTF-8、默认不请求 root。
