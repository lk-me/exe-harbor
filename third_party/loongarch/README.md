# LoongArch64 Wine & Translation Layer Assets (extracted from `loongarch-wine-kit`)

Minimal essential build & runtime assets extracted from `/home/mecry/文档/问题记录/loongarch-wine-kit`
for native LoongArch64 Wine (`loongarch64-unix` / `loongarch64-windows` + `i386-windows` WoW64)
and the WowBox64 (`wow64cpu.dll`) x86 translation layer:

- `crt/crt0.S`, `crt/empty.S`: Minimal LoongArch64 PE CRT startup object (`mainCRTStartup` preserving `$ra` with `.seh_*` unwind metadata) and placeholder objects for `loongarch64-w64-mingw32` sysroot initialization.
- `wowbox64.cmake-args`: CMake recipe for compiling `wowbox64.dll` (`wow64cpu.dll`) from user-provided Box64/WowBox64 source + configured LoongArch Wine headers.
- `build-wowbox64.sh`: Standalone translation-layer build & optional Wine installation helper (`exe-manager translation-layer build`).
- `build-loongarch-wine.sh`: Out-of-tree LoongArch64 Wine configure/build helper with automatic PE toolchain (`loongarch64-w64-mingw32-clang`, `i386_CC`), minimal CRT sysroot setup, and `COMPILER_RT_PE_LIBS` Makefile fix.
- `start-wine.sh`: Portable LoongArch64 Wine launcher supporting `--prefix`, `--soft-count` (`WINE_DXVA2_SOFT_COUNT`), and `--hw-count` (`WINE_DXVA2_MAX_HW`).
