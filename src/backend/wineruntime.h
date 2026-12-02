#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject wineRuntimeStatus(const Paths &paths);
void saveWineRuntime(const Paths &paths, const QString &directory);
void loadWineRuntime(const Paths &paths);
void loadTrialWineRuntime();
QString wineRuntimeDirectory(const QString &prefix = {});
QString wineRuntimeLibrary();
bool wineRuntimeWow64(const QString &prefix = {});
QString wineTool(const QString &name, const QString &prefix = {});
QString winetricksCache();
QString cachedWineMono(const QString &wine);
bool cachedDotnet48();
const QJsonObject &dotnetRuntimeCatalog();
bool hasOfflineDotnet(const QStringList &verbs);
// Wine 自带 PowerShell 存根，需在前缀注册 Windows PowerShell 的 ShellIds 路径才能满足 MSI 前置检查。
inline constexpr auto PowerShellRuntime = "powershell";
QString cachedDotnetRuntime(const QString &verb);

}
