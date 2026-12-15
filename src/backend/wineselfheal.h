#pragma once

#include "common.h"

#include <functional>

namespace ExeHarbor {

struct WineBuildResult {
    bool ok = false;
    QString diffText;
    QStringList changedFiles;
    QStringList compiledModules;
    QStringList builtArtifacts;
    QString overlayDir;
    QString buildOutput;
    QString error;
};

struct WineSelfHealCallbacks {
    // Sends conversation to the AI model (inherits infinite network retry in taskstream).
    std::function<QJsonObject(const QJsonArray &conversation)> askModel;
    // Runs isolated preinstall trial with optional Wine overlay dir and extra WINEDEBUG channels.
    std::function<QJsonObject(const QString &overlayDir, const QString &extraWineDebug)> runTrial;
    // Returns empty string when trial passes strict readiness (including login verification if required);
    // otherwise returns failure reason/message.
    std::function<QString(const QJsonObject &report)> verifyReadiness;
    // Optional override for incremental module compilation (defaults to real Wine make build).
    std::function<WineBuildResult(const QString &sourceRoot, const QJsonArray &edits,
                                  const QStringList &modules, const QString &overlayOutputDir)> buildPatch;
    // Progress and dialogue hooks for task-stream / GUI.
    std::function<void(const QString &step, const QString &detail, const QJsonObject &extra)> onProgress;
    std::function<void(const QString &role, const QString &content)> onDialogue;
};

struct WineSelfHealRequest {
    QString taskId;
    QString installerPath;
    QString sha256;
    QString appName;
    QString wineVersion;
    QString acceptanceTarget;
    bool requireLogin = false;
    QString snapshotDir;
    QString originalFailureCode;
    QString originalFailureOwner;
    QJsonObject plan;
    QJsonObject initialEvidence;
};

struct WineSelfHealOutcome {
    bool verified = false;
    int iterations = 0;
    int toolCalls = 0;
    QJsonObject verifiedReport;
    QJsonObject patchRecord;
    QString runtimeOverlayDir;
    QString failureSummary;
};

// Configuration & source tree management (supports local source dir and reserved remote server source mode).
QJsonObject loadWineSelfHealConfig(const Paths &paths);
QJsonObject saveWineSelfHealConfig(const Paths &paths, const QJsonObject &config);
QJsonObject inspectWineSourceTree(const QString &sourceDir);
QJsonObject inspectWineBuildEnvironment();
QJsonObject installWineBuildDependencies(const Paths &paths);
QJsonObject prepareWineSourceRuntime(const Paths &paths, const QJsonObject &configOverride = {});
QJsonObject syncRemoteWineSource(const Paths &paths, const QJsonObject &configOverride = {});
QJsonObject wineSelfHealStatus(const Paths &paths);
QString parseWineMajorMinor(const QString &versionText);
bool wineVersionsMatch(const QString &a, const QString &b);
QString boundWineSelfHealRuntimeDirectory(const Paths &paths);

// Safety validators and helpers.
bool validateWinePatchPath(const QString &relativePath);
bool validateWineDebugChannels(const QString &channels);
QStringList inferWineModulesFromPaths(const QStringList &relativeFiles);
bool isWineSelfHealEligibleFailure(const QString &reason, const QString &failureOwner);

// Whitelisted read-only reverse-engineering & Wine source inspection tools.
QJsonObject toolSearchWineSource(const QString &sourceRoot, const QString &query,
                                 const QString &subdir = {}, int maxResults = 40);
QJsonObject toolReadWineSource(const QString &sourceRoot, const QString &relativePath,
                               int startLine, int lineCount = 120);
QJsonObject toolInspectBinaryPe(const QString &binaryPath, const QString &faultRvaHex = {},
                                const QString &symbolFilter = {});
QJsonObject toolAnalyzeBinaryRea(const Paths &paths, const QString &binaryPath);
QJsonObject toolInspectSnapshotPath(const QString &snapshotDir, const QString &relativePath = {});

// Isolated incremental patch build & Wine runtime overlay builder.
WineBuildResult applyAndBuildWinePatch(const Paths &paths, const QJsonObject &config,
                                       const QString &sourceRoot, const QJsonArray &edits,
                                       const QStringList &requestedModules,
                                       const QString &overlayOutputDir);

// Patch persistence and user export.
QJsonObject recordWineSelfHealPatch(Database *db, const Paths &paths, const QJsonObject &record);
QJsonArray listWineSelfHealPatches(const Paths &paths, const QString &sha256Filter = {});
QJsonObject exportWineSelfHealPatch(const Paths &paths, const QString &patchIdOrTask,
                                    const QString &destination, bool overwrite = false);

// Full preinstall AI + reverse-engineering + compile + verify self-heal orchestrator.
WineSelfHealOutcome runPreinstallWineSelfHeal(const Paths &paths, Database *db,
                                              const WineSelfHealRequest &request,
                                              const WineSelfHealCallbacks &callbacks);

} // namespace ExeHarbor
