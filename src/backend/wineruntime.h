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
inline constexpr auto Dotnet8X64Runtime = "dotnet8-x64";
inline constexpr auto Dotnet8X64Filename = "dotnet-runtime-8.0.34-win-x64.exe";
inline constexpr auto Dotnet10DesktopX86Runtime = "dotnet10-desktop-x86";
inline constexpr auto Dotnet10DesktopX86Filename = "windowsdesktop-runtime-10.0.15-win-x86.exe";
// Wine 自带 PowerShell 存根，需在前缀注册 Windows PowerShell 的 ShellIds 路径才能满足 MSI 前置检查。
inline constexpr auto PowerShellRuntime = "powershell";
QString cachedDotnetRuntime(const QString &verb);

}
