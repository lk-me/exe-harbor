# Bundled Winetricks

- **Upstream**: https://github.com/Winetricks/winetricks
- **Version**: `20250102`
- **License**: LGPL-2.1-or-later
- **SHA-256**: `9df4af038f04c753f3b0b02817cf60a51d8eac32357d070c45dfd139b93bd3f5`

ExeHarbor ships this self-contained POSIX shell script under `${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/tools/winetricks` (and copies it to `<build>/tools/winetricks` at build time) so Wine runtime dependency installation works out of the box without requiring a separate system `winetricks` package.
