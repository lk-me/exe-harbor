# payload

安装器载荷暂存区。当前为占位目录，构建时由 `scripts/` 填充，不手工提交产物。

规划内容：

| 路径 | 说明 |
| --- | --- |
| `manifest.json` | appid、版本、入口、图标、locale、模板 Wine 版本、载荷 sha256 |
| `wineprefix.tar.zst` | 前缀模板，`tar --zstd` 打包，保留符号链接与权限 |
| `app/` | 应用文件（或预置进模板） |
| `bootstrap.sh` | 来自 `src/bootstrap/` 的引导脚本 |
| `uninstall.sh` | 来自 `src/installer/` 的卸载脚本 |

模板红线与校验项见 [../docs/03-Wine前缀容器规范.md](../docs/03-Wine前缀容器规范.md) 与 [../docs/04-构建与打包流程.md](../docs/04-构建与打包流程.md)。
