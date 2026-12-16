# ExeHarbor 自带字体目录 (`third_party/fonts`)

ExeHarbor 会在每次创建 Wine 容器时，自动将自带字体注入到 `<prefix>/drive_c/windows/Fonts/`，并配置 `Fonts`、`FontSubstitutes` 与 `FontLink\SystemLink` 注册表项，防止中文界面与打印文档出现方框（`□□□`）。

## 默认开源字体（自动打包与系统兜底）

打包脚本 [`scripts/package-debian`](../../scripts/package-debian) 会自动收集宿主机上的以下开源字体随包分发到 `/usr/share/exeharbor/fonts/`（开发态运行时如无自带目录也会自动从系统字体目录兜底）：

- **中文无衬线（替代 微软雅黑 / 黑体 / 等线）**：`NotoSansCJK-Regular.ttc`、`NotoSansCJK-Bold.ttc`（或 `wqy-zenhei.ttc`）
- **中文衬线（替代 宋体 / 新宋体 / 仿宋 / 楷体 / 华文宋体）**：`NotoSerifCJK-Regular.ttc`、`NotoSerifCJK-Bold.ttc`
- **西文与打印度量兼容字体（替代 Arial / Times New Roman / Courier New / Calibri / Cambria / Consolas / Tahoma）**：
  - `LiberationSans-*.ttf`（Arial 度量兼容）
  - `LiberationSerif-*.ttf`（Times New Roman 度量兼容）
  - `LiberationMono-*.ttf`（Courier New / Consolas 度量兼容）
  - `DejaVuSans.ttf`、`DejaVuSans-Bold.ttf`、`DejaVuSerif.ttf`、`DejaVuSansMono.ttf`
- **Windows 10/11 标题栏与界面图标字体（MIT 开源原创矢量轮廓，由 [`scripts/generate-mdl2-fonts.py`](../../scripts/generate-mdl2-fonts.py) 生成）**：
  - `exeharbor-segoe-mdl2.ttf`（`Segoe MDL2 Assets`）
  - `exeharbor-segoe-fluent.ttf`（`Segoe Fluent Icons`）
  - 覆盖火狐浏览器（Firefox）、Chrome/Edge、Electron、WinUI 等现代 Windows 应用在自定义标题栏（CSD）中使用的最小化（`U+E921`）、最大化（`U+E922`）、还原（`U+E923`）、关闭（`U+E8BB`）及常用工具栏图标，彻底解决右上角窗口按钮显示十六进制方框的问题。

## 内部/私有构建嵌入微软正版字体

由于微软 Windows 字体受版权保护，本公开仓库不包含微软二进制 `.ttf`/`.ttc` 文件（已通过 `.gitignore` 排除）。

如果你拥有 Windows 正版授权，希望在内部 `.deb` 安装包中直接自带微软热门字体，只需将以下文件放入本目录（`third_party/fonts/`）或在执行 `scripts/package-debian` 时设置环境变量 `EXEHARBOR_EXTRA_FONTS_DIR=/path/to/windows-fonts`：

- 中文核心与公文打印：`simsun.ttc`（宋体/新宋体）、`msyh.ttc` / `msyhbd.ttc`（微软雅黑）、`simhei.ttf`（黑体）、`simkai.ttf`（楷体）、`simfang.ttf`（仿宋）、`Deng.ttf`（等线）
- 西文与打印办公：`arial.ttf`、`arialbd.ttf`、`times.ttf`、`timesbd.ttf`、`cour.ttf`、`courbd.ttf`、`calibri.ttf`、`cambria.ttc`、`consola.ttf`、`segoeui.ttf`、`tahoma.ttf`、`verdana.ttf`、`wingding.ttf`、`symbol.ttf`

容器初始化时，`seedPrefixFonts()` 会**自动检测**这些正版微软字体是否已注入 `drive_c/windows/Fonts/`：
- 存在正版微软字体时，优先注册正版字体并建立原生 `FontLink`；
- 不存在时，自动将对应 Windows 字体名通过 `FontSubstitutes` 和 `FontLink\SystemLink` 映射到随包开源字体，确保不显示方框且打印排版对齐。
