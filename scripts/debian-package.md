# ExeHarbor Debian package

The amd64 package targets Debian 10 and newer. The desktop application uses
the distribution's Qt 5 Widgets. The separate native C++ backend uses a private
Qt 6 Core, Network and SQLite runtime. The package also contains Windows
window probes, private Bubblewrap, REA 6.10.1, Ghidra 12.2, Node.js 22.23.4
and Temurin JDK 25. The package includes Wine 11.23 WoW64 in
`/usr/lib/exeharbor/wine` for 32-bit and 64-bit Windows applications. The
analysis tools run locally from the installed package.
Select an AI provider and its model in the wizard. A DeepSeek account and API
key, or a running local Ollama model, supplies the model decisions.

Install from a Debian desktop account:

```sh
sha256sum -c exeharbor_0.1.0-8_amd64.deb.sha256
sudo apt install ./exeharbor_0.1.0-8_amd64.deb
```

Keep the checksum file and deb in the same directory. APT installs the required
Debian desktop libraries and a font for the Chinese interface. Double-click
an EXE or MSI in an X11 or XWayland
session to open the wizard. To change an existing desktop default, run
`exeharbor --register-mime` as the desktop user.

Use `exe-manager --json setup-analysis` to check the installed analysis tools.
A ready package reports the private directory `/usr/lib/exeharbor/analysis-runtime`.

The packaged Wine is used by default. Existing custom paths stay selected.
In **Settings → Wine Runtime**, enter a path to override the bundled runtime,
click **Use Bundled Wine** to switch back to the packaged Wine runtime, or
leave it blank and save to restore the default. The CLI equivalents are
`wine-runtime set /absolute/path/to/bin/wine`, `wine-runtime bundled`, and
`wine-runtime reset`. Use `exe-manager wine-runtime status` to check the
selected source, path and version.

The installation dialog accepts cancellation during analysis, trial and formal
installation. It reports when it is stopping the active task and lets the
backend release resources and roll back unfinished changes before closing.
Closing a managed container also requests cancellation of its current
installation or launch check, then stops the selected Wine prefix. Applications
that share the selected prefix stop together.

Shortcuts use the icon embedded in the installed program's runnable EXE.
Use **Tools → Rebuild application desktop icons** to refresh existing shortcuts.

For a separately selected Debian multiarch Wine, enable and install the 32-bit runtime if needed:

```sh
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install wine32:i386
```

On Debian 10, use the official `buster` archive and the `buster/updates`
security archive. A minimal installation can need both repositories to resolve
dependencies at the versions used by its base system. The isolated Wine trial
needs unprivileged user namespaces enabled.
The package's compatibility target describes ExeHarbor itself. Windows applications
remain subject to the selected Wine version, architecture and dependencies.

## Build

Use an amd64 C++17 toolchain targeting glibc 2.28 with Debian 10's Qt 5.11 Widgets,
and a separate SDK with Qt 6.8, OpenSSL 3, LibXml2 and Zlib for the backend.
Build the Windows probes with the project's normal MinGW
and Vulkan headers. Set the following CMake options in addition to the SDK
and compiler paths:

```sh
-DCMAKE_INSTALL_PREFIX=/usr
-DEXEHARBOR_PRIVATE_QT_PLUGINS=/usr/lib/exeharbor/plugins
-DEXEHARBOR_BUBBLEWRAP=/usr/lib/exeharbor/bwrap
-DEXEHARBOR_BUNDLED_WINETRICKS=/usr/libexec/exeharbor/tools/winetricks
-DEXEHARBOR_BUNDLED_FONTS=/usr/share/exeharbor/fonts
```

Build Bubblewrap for the same glibc baseline with user namespaces enabled.
Place the pinned Node.js, Ghidra and Temurin release archives listed in
[SHA256SUMS](analysis-runtime/SHA256SUMS) in one directory. The preparation
script verifies the archives and uses npm's committed lockfile to stage REA.
This requires npm registry access on the build machine.

```sh
./scripts/prepare-debian-analysis ARCHIVES ANALYSIS_RUNTIME
./scripts/package-debian BUILD SDK BUBBLEWRAP BUBBLEWRAP_SOURCE_ARCHIVE ANALYSIS_RUNTIME WINE_RUNTIME dist
```

Configure the CMake build with
`-DEXEHARBOR_BUNDLED_ANALYSIS=/usr/lib/exeharbor/analysis-runtime`.
The preparation command runs on the build machine. The resulting analysis
toolchain is available on the target after APT installs the deb.
`WINE_RUNTIME` is the extracted Wine 11.23 WoW64 installation directory. It
must include `bin` and the 32-bit and 64-bit Windows libraries under `lib/wine`.
The package records the runtime entry-point hashes and the upstream source URL.
[Wine 11.23 release](https://www.winehq.org/news/2026112701)

The packaging script uses `patchelf` in the SDK, GNU `readelf`, `ldd`,
`strip`, `jq` and `dpkg-deb`. It expects the SDK to provide Qt 6 backend libraries
and the SQLite and OpenSSL plugins. It checks that the desktop executable
links Qt 5 Widgets and refuses a native
binary or bundled library requiring a glibc symbol newer than 2.28. The package
includes the exact SDK package manifest and available upstream notices when the
SDK was installed through conda-forge, plus the Bubblewrap source archive.
When reusing a verified runtime from a previous package, keep its provenance
and notices in `SDK/share/exeharbor/runtime-packages.tsv` and
`SDK/share/exeharbor/runtime-licenses/`. The packaging script carries them
into the new package and checks the glibc baseline again.
