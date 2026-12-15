#pragma once

#include "wineselfheal.h"

namespace ExeHarbor {

constexpr int MaxPatchFiles = 12;
constexpr int MaxPatchDiffBytes = 256 * 1024;
constexpr int MaxReadLines = 200;
constexpr int MaxSearchOutputBytes = 16 * 1024;
constexpr int MinIterations = 1;
constexpr int MaxIterations = 8;

QString configFilePath(const Paths &paths);
QString patchesDirectory(const Paths &paths);
QString overlaysDirectory(const Paths &paths);
QString defaultRemoteCacheDir(const Paths &paths);
QString defaultBuildRootDir(const Paths &paths);
QString defaultMirrorRootDir(const Paths &paths);
QString defaultSourceRuntimeRootDir(const Paths &paths);
QString defaultSourceRuntimeDir(const Paths &paths, const QString &sourceCanon);
QString parseBuildDirPrefix(const QString &buildDir);
QString probeWineRuntimeVersion(const QString &runtimeDir);
int defaultBuildJobs();
QJsonObject defaultSelfHealConfig(const Paths &paths);
bool isValidRemoteSourceUrl(const QString &urlText);
bool isValidGitRef(const QString &ref);
QString resolvedSourceDirFromConfig(const Paths &paths, const QJsonObject &config);
QJsonObject inspectToolchain();
QString parseBuildDirSrcdir(const QString &buildDir);
bool createSymlinkOverlayTree(const QString &baseDir, const QString &targetDir);
bool replaceOverlayFile(const QString &overlayRoot, const QString &relativePath, const QString &srcFile);
QString ensureManagedMirror(const Paths &paths, const QString &sourceRoot, QString &errorOut);
QString formatPatchHeader(const QJsonObject &record);
QString selfHealSystemPrompt();
QString resolveTargetBinaryPath(const WineSelfHealRequest &request, const QString &target,
                                const QString &dllName, const QString &preferredArch = {});
QStringList discoverWineMakeTargets(const QString &buildDir, const QStringList &modules);
QJsonObject summarizeTrialEvidenceForAi(const QJsonObject &ev);
QString resolveSourceBaselineRuntime(const Paths &paths, const QJsonObject &config,
                                     const QString &sourceCanon, const QString &sourceVersion,
                                     QString *detectedVersionOut = nullptr);
QString detectLibDirName(const QString &runtimeDir);

} // namespace ExeHarbor
