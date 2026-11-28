# 测试

## 自动回归

在仓库根目录使用统一入口。每轮会建立独有的 `exeharbor-p0.*` 临时目录，把构建、部署、运行数据、样例和临时文件都放在该目录。成功、失败或常规中断退出时自动清理。可以用 `EXEHARBOR_TEST_PARENT` 指定临时目录的父目录。

```bash
./tests/run-p0.sh
./tests/run-p0.sh --gui
./tests/run-p0.sh --wine
```

默认运行 CMake、安装、Python 回归及 CTest。 `--gui` 额外使用 Xvfb 和 xdotool 验证首次 Key 校验与重启。 `--wine` 额外用 Xvfb、Wine（含 32 位支持）、MinGW-w64 i686 编译器和 NSIS 验证同配置缓存复用以及 Windows 10 切换到 Windows 7 后的重新试装。两个选项可合并使用，也可在末尾追加 CMake 参数。

## 桌面验收样例

需要 CMake 构建的 ExeHarbor、Wine（含 32 位支持）、MinGW-w64 i686 编译器和 NSIS。从仓库根目录生成测试样例，构建产物保留在临时目录。

```bash
fixture_dir=$(mktemp -d)
cp tests/fixtures/p0/{program.c,setup.nsi} "$fixture_dir/"
(
  cd "$fixture_dir"
  i686-w64-mingw32-gcc -Os -mwindows program.c -o payload.exe
  makensis -V2 setup.nsi
  makensis -V2 -DFAIL=1 -DOUTPUT=Fails.exe setup.nsi
)
printf '%s\n' "$fixture_dir"
```

1. 在测试桌面注册 ExeHarbor 的 MIME 关联，双击 `安装 P0 Setup.exe`。若文件管理器提示「执行」，确认后应打开安装向导。
2. 保持预安装和自动启动勾选，点击「开始安装」。应出现标题为 `ExeHarbor P0 Windows fixture` 的 Windows 窗口。
3. 关闭测试程序后再次双击同一安装器，点击「再次启动」。再从应用菜单或生成的快捷方式启动一次。应用前缀 `drive_c/ExeHarbor P0 launches.txt` 应有三行 `started`，同一个安装器应只有一次分析、一次试装和一条已装记录。
4. 使用 `Fails.exe` 验证失败分支。该安装器复制文件后以 17 退出。启用试装时应在创建正式前缀前中止。关闭试装时，正式安装应报告失败并回收本次新建的前缀。程序列表和快捷方式应保持原状。

完整环境矩阵和验收范围见 [测试与验收清单](../docs/05-测试与验收清单.md)。
