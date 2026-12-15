#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject wineRuntimeStatus(const Paths &paths);
QString bundledWineDirectory();
void useBundledWineRuntime(const Paths &paths);
void saveWineRuntime(const Paths &paths, const QString &directory, bool system = false);
void loadWineRuntime(const Paths &paths);
void loadTrialWineRuntime();

class ScopedWineRuntimeOverride {
public:
    explicit ScopedWineRuntimeOverride(const QString &directory);
    ~ScopedWineRuntimeOverride();
    ScopedWineRuntimeOverride(const ScopedWineRuntimeOverride &) = delete;
    ScopedWineRuntimeOverride &operator=(const ScopedWineRuntimeOverride &) = delete;
    bool active() const { return applied; }
private:
    QString previousDirectory;
    QString previousLibrary;
    QString previousNativeArch;
    bool previousWow64 = false;
    bool previousSupportsX64Pe = false;
    QString previousError;
    bool applied = false;
};
QString winePrefixArchitecture(const QString &prefix);
QString wineRuntimeDirectory(const QString &prefix = {});
QString wineRuntimeLibrary();
QString wineRuntimeNativeArch();
bool wineRuntimeSupportsX64Pe();
// Empty when this host and its Wine execution environment cannot be identified for proof reuse.
QString wineProofRuntimeIdentity(const QString &prefix = {});
bool wineRuntimeWow64(const QString &prefix = {});
QString wineTool(const QString &name, const QString &prefix = {});
QString winetricksPath();
QString bundledFontsDirectory();
QStringList collectSeedFontFiles();
QString winetricksCache();
QString cachedWineMono(const QString &wine);
QStringList cachedWineGecko(const QString &wine);
bool cachedShaderCompiler47();
bool cachedConsolas();
bool cachedDotnet40();
bool cachedDotnet48();
QString cachedDotnetDesktop(int major, const QString &arch = QStringLiteral("x64"));
const QJsonObject &offlineRuntimeCatalog();
bool hasOfflineDotnet(const QStringList &verbs);
// 只有确认真实 PowerShell 能执行命令后，才能登记其发现路径。
inline constexpr auto DeveloperMode = "windows-developer-mode";
inline constexpr auto LocalPackagesFolder = "windows-local-packages";
inline constexpr auto WebView2Runtime = "webview2-evergreen-x64";
inline constexpr auto PowerShellRuntime = "powershell";
QString installerCacheFor(const QString &installerSha, const QString &kind, const QString &arch = {});
QString cachedOfflineRuntime(const QString &verb);
void prepareVendorPayload(const QString &key,const QString &installer);

}
