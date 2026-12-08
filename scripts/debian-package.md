# ExeHarbor Debian package

The amd64 package targets Debian 10 and newer. The desktop application uses
the distribution's Qt 5 Widgets. The separate native C++ backend uses a private
Qt 6 Core, Network and SQLite runtime. The package also contains Windows
window probes, and a private, non-setuid Bubblewrap. It uses Debian's Wine
packages by default. A compatible custom Wine installation can be selected in
ExeHarbor. The optional REA/Ghidra and model services are configured separately.

Install from a Debian desktop account:

```sh
sudo apt install ./exeharbor_0.1.0-1_amd64.deb
exeharbor --register-mime
```

The second command makes ExeHarbor the current user's default for EXE and MSI.
An installation also appears in the system application menu. Start an X11
session or enable XWayland when using a Wayland desktop.

On Debian releases using multiarch Wine, install 32-bit Wine to run 32-bit programs
and installers:

```sh
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install wine32:i386
```

Debian 10 uses the official archive. Configure the archive before installing system
dependencies there. The isolated trial needs unprivileged user namespaces enabled.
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
```

Build Bubblewrap for the same glibc baseline with user namespaces enabled.
Stage the native binaries and the private shared libraries into a deb with:

```sh
./scripts/package-debian BUILD SDK BUBBLEWRAP BUBBLEWRAP_SOURCE_ARCHIVE dist
```

The packaging script uses `patchelf` in the SDK, GNU `readelf`, `ldd`,
`strip`, `jq` and `dpkg-deb`. It expects the SDK to provide Qt 6 backend libraries
and the SQLite and OpenSSL plugins. It checks that the desktop executable
links Qt 5 Widgets and refuses a native
binary or bundled library requiring a glibc symbol newer than 2.28. The package
includes the exact SDK package manifest and available upstream notices when the
SDK was installed through conda-forge, plus the Bubblewrap source archive.
