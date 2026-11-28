# src/installer

PE 安装器工程（NSIS）。当前为占位目录，尚未实现。

规划文件：

| 文件 | 职责 |
| --- | --- |
| `setup.nsi` | 主安装器脚本：Unicode、`RequestExecutionLevel user`、释放载荷、`start.exe /unix` 调引导脚本 |
| `uninstall.sh` | 写入容器的卸载脚本模板 |
| `tuning.reg` | 按应用定制的注册表片段（代码页、DllOverrides 等） |
| `app.ico` | 安装器与启动项图标 |

约束见 [../../docs/02-exe安装器设计.md](../../docs/02-exe安装器设计.md)。
