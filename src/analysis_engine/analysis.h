#pragma once

#include "common.h"
#include <QSet>

namespace ExeHarbor {

constexpr int InstallerRulesRevision = 13;

struct Analysis {
    QJsonObject plan;
    QJsonObject binary;
    QStringList imports;
};

Analysis analyze(const Paths &paths, const QString &path, bool enriched = true, bool useModel = true);
bool isSupportedPackageArchive(const QString &path);
QString resolveArchivePackageSource(const Paths &paths, const QString &inputPath, QString *archiveLabel = nullptr);
bool isInstallBuilderInstaller(const QString &path);
bool isSevenZipInstaller(const QString &path);
bool isSquirrelSetup(const QString &path);
bool isTaggedOmahaInstaller(const QString &path);
bool detectNsisCrcMismatch(const QString &path);
bool detectPeChecksumMismatch(const QString &path);
bool declaresWow64Entry(const QString &launcher,const QString &candidate);
QString squirrelProductEntry(const QString &launcher);
bool isConsoleExecutable(const QString &path);
bool isManagedExecutable(const QString &path);
QStringList executableImportLibraries(const QString &path);
QString findRea(const Paths &paths);
QProcessEnvironment reaCommandEnvironment(const Paths &paths, const QString &rea);
QString modelName(const Paths &paths);
QJsonObject modelSuggestions(const Paths &paths, const QString &model, const QJsonObject &evidence,
                             int timeoutMs = 45000);
QSet<QString> allowedRuntimes();
QStringList offlineStartupRepairs(const QJsonObject &failure,const QString &arch,const QString &sha256={},
                                  const QString &wine={});
// Pure deterministic variant for offline evidence replay: checks runtime availability
// against `availableCache` (or treats all catalog/allowed runtimes as available when it
// contains "*") without touching the host filesystem or live Wine runtime.
QStringList offlineStartupRepairsForCache(const QJsonObject &failure,const QString &arch,const QString &sha256,
                                          const QString &wine,const QSet<QString> &availableCache,bool wow64=true);
QStringList runtimeHints(const QStringList &imports);
QStringList declaredFontFileRepairs(const QString &path);
QStringList fontRuntimeHints(const QString &path);
QJsonObject detectRequiredFonts(const QString &path, const QString &installer = {}, const QStringList &imports = {});
bool referencesDirectWrite(const QString &path);
QString runtimeCacheSubdirectory(const QString &verb);
QStringList runtimeVerbs(const QJsonObject &plan);
QStringList offlineAvailableRuntimeVerbs(const QJsonObject &plan);
void addRuntimeRepairs(QJsonObject &plan, const QStringList &verbs);
QJsonObject cabinetTool(const QString &sha256);
QJsonObject reviewedVisualWizard(const QString &sha256);
QJsonObject reviewedStartupData(const QString &sha256);
QJsonObject reviewedStartupGuide(const QString &sha256);
QJsonObject reviewedManagedInstaller(const QString &sha256);
QJsonObject embeddedInstaller(const QString &sha256, const QString &arch);
QJsonObject bundledRuntimeFile(const QString &sha256);
QString installerUserLog(const QString &digest);
QString reviewedObsDirectory(const QString &digest);
QJsonObject vulkanContract(const QString &sha256);
QJsonObject bundledComponentMsi(const QString &sha256);
QString installerLogFamily(const QString &installer, const QString &sha256);
QString installerTargetArchitecture(const QString &sha256, const QString &bootstrapArch);
QString installerWindowsVersion(const QString &sha256, const QString &arch);
bool installerRequiresStartupLogin(const QString &sha256);
QJsonObject installerApplicationWindows(const QString &sha256);
QJsonObject nativeMessagingContract(const QString &sha256);
QJsonObject nativeWindowsHostRequirement(const QString &sha256);
QString installerFrameworkPrerequisite(const QString &sha256);
QStringList installerArguments(const QJsonObject &plan);
QString silentArguments(const QString &installer, const QString &sha256 = {});
void addHint(QJsonObject &plan, const QString &name, const QString &reason, const QString &kind = "runtime");
QJsonObject inspectDependency(const QString &path, qint64 maximum = -1);
QJsonObject setupAnalysis(const Paths &paths, const QString &ghidra, const QString &archive);

}
