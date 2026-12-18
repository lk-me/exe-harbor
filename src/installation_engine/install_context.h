#pragma once

#include "install_internal.h"
#include "attempts.h"
#include "installpipeline.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QMap>
#include <QProcessEnvironment>
#include <QTemporaryDir>
#include <memory>
#include <optional>

namespace ExeHarbor {

AttemptRecord cliTrialAttempt(const QString &sha, const QJsonObject &plan, const QString &wine,
                              const QString &winVersion, const QString &arch, const QString &installer,
                              const QStringList &verbs, const QString &environment, int attempt,
                              const QString &outcome, const QString &failureCode, double startedAt,
                              const QJsonObject &evidence);

struct Lifecycle::InstallContext {
    QString source;
    InstallOptions options;
    AttemptRecord &formal;
    InstallCheckpoint checkpoint;
    InstallCheckpoint loadedCheckpoint;
    InstallStage resumeFrom = InstallStage::Resolve;
    bool resumed = false;
    QString resumedFromStage;
    QString origin;
    QString optionsFingerprint;
    QString runtimeIdentity;
    QJsonObject earlyResult;
    bool earlyDone = false;

    // Resolve state
    QJsonObject info;
    QString hash;
    QString appid;
    std::optional<FileLock> fileLock;
    QJsonObject handoff;
    QStringList repairs;
    QString expectedTitle;
    QString recordedState;
    QString requestedState;
    bool serviceOnly = false;
    bool componentOnly = false;
    QString strictTarget;

    // Plan state
    std::optional<FileLock> applicationLock;
    std::optional<FileLock> sharedLock;
    QJsonObject plan;
    QString path;
    QString arch;
    QString version;
    QString installer;
    QStringList args;
    QJsonObject applicationWindows;
    bool shared = false;
    QString owner;
    QString prefixArch;
    QString prefixWinVersion;
    QString prefix;
    QJsonArray custom;
    QStringList verbs;
    bool portable = false;
    QString initialPlanHash;
    QString hashPlan;
    int timeout = 1800;
    int runtimeTimeout = 1800;

    // Trial state
    QJsonObject trial;
    bool trialPerformed = false;
    bool preinstallSucceeded = false;
    bool dbVerifiedHit = false;
    bool promotedFromSnapshot = false;
    QString trialEnvSig;
    std::unique_ptr<QTemporaryDir> trialSnapshotDir;
    QString preinstallSnapshotPath;
    QString preinstallResolvedName;
    QByteArray preinstallIconPng;
    QJsonArray notes;

    // Formal / Provision / Verify / Register state
    bool existed = false;
    bool prefixCreatedByTask = false;
    bool formalExecuted = false;
    bool requiresVerifyBaseline = false;
    bool requiresWindow = false;
    bool skipFormalVerify = false;
    QString readinessMode;
    bool console = false;
    QString appType;
    bool hasMainWindow = true;
    QString name;
    QString entry;
    QString entrySha256;
    QString desktop;
    QString stage;
    QJsonArray customResult;
    QJsonObject dependencyResult;
    QJsonObject installerState;
    QStringList beforeInstallRecords;
    QSet<QString> beforeInstallRegistryKeys;
    QMap<QString,QString> beforeInstallRegistry;
    QMap<QString,QString> beforeInstallFiles;
    std::unique_ptr<QTemporaryDir> rollback;
    bool backupReady = false;
    bool protectExisting = false;
    QJsonObject previousContainer;
    qint64 containerId = 0;

    InstallContext(QString src, InstallOptions opts, AttemptRecord &formalRec)
        : source(std::move(src)), options(std::move(opts)), formal(formalRec)
    {
        checkpoint.taskId = formal.taskId;
        checkpoint.sourceExe = source;
        checkpoint.status = QStringLiteral("running");
        checkpoint.rulesVersion = RulesVersion;
        checkpoint.createdAt = now();
        checkpoint.updatedAt = checkpoint.createdAt;
    }

    void reportStage(const QString &current)
    {
        taskCancellationPoint();
        stage = current;
        if (options.reportStage)
            options.reportStage(current);
    }

    void markStageRunning(Database &database, InstallStage s)
    {
        checkpoint.currentStage = s;
        checkpoint.status = QStringLiteral("running");
        checkpoint.updatedAt = now();
        if (checkpoint.isValid())
            saveInstallCheckpointQuietly(&database, checkpoint);
    }

    void markStageCompleted(Database &database, const Paths &paths, const QString &wineVer, InstallStage s)
    {
        try {
            const QString sName = installStageName(s);
            if (!checkpoint.completedStages.contains(sName))
                checkpoint.completedStages.append(sName);
            if (installStageOrder(s) > installStageOrder(checkpoint.lastCompletedStage))
                checkpoint.lastCompletedStage = s;
            checkpoint.currentStage = s;
            checkpoint.updatedAt = now();

            // Snapshot resumable state fields
            QJsonObject snap = checkpoint.state;
            if (!origin.isEmpty()) snap.insert(QStringLiteral("origin"), origin);
            if (!optionsFingerprint.isEmpty()) snap.insert(QStringLiteral("options_fingerprint"), optionsFingerprint);
            if (!wineVer.isEmpty()) snap.insert(QStringLiteral("wine_version"), wineVer);
            if (!plan.isEmpty()) snap.insert(QStringLiteral("plan"), plan);
            if (!version.isEmpty()) snap.insert(QStringLiteral("win_version"), version);
            if (!prefixWinVersion.isEmpty()) snap.insert(QStringLiteral("prefix_win_version"), prefixWinVersion);
            if (!arch.isEmpty()) snap.insert(QStringLiteral("arch"), arch);
            if (!prefix.isEmpty()) snap.insert(QStringLiteral("prefix"), prefix);
            if (!initialPlanHash.isEmpty()) snap.insert(QStringLiteral("initial_plan_hash"), initialPlanHash);
            if (!hashPlan.isEmpty()) snap.insert(QStringLiteral("hash_plan"), hashPlan);
            snap.insert(QStringLiteral("verbs"), jsonArray(verbs));
            snap.insert(QStringLiteral("trial_performed"), trialPerformed);
            if (promotedFromSnapshot)
                snap.insert(QStringLiteral("promoted_from_preinstall"), true);
            if (!trialEnvSig.isEmpty()) snap.insert(QStringLiteral("trial_env_sig"), trialEnvSig);
            if (!trial.isEmpty()) snap.insert(QStringLiteral("trial"), trial);
            if (!notes.isEmpty()) snap.insert(QStringLiteral("notes"), notes);
            if (containerId > 0) snap.insert(QStringLiteral("container_id"), double(containerId));
            if (!dependencyResult.isEmpty()) snap.insert(QStringLiteral("dependency_result"), dependencyResult);
            if (!installerState.isEmpty()) snap.insert(QStringLiteral("installer_state"), installerState);
            if (!appType.isEmpty()) snap.insert(QStringLiteral("app_type"), appType);
            snap.insert(QStringLiteral("has_main_window"), hasMainWindow);
            snap.insert(QStringLiteral("requires_verify_baseline"), requiresVerifyBaseline);
            if (s == InstallStage::Provision) {
                snap.insert(QStringLiteral("prefix_created_by_task"), prefixCreatedByTask);
                snap.insert(QStringLiteral("rolled_back"), false);
            }
            if (!entry.isEmpty()) {
                snap.insert(QStringLiteral("entry"), entry);
                if ((entrySha256.isEmpty() || s == InstallStage::Formal) && QFileInfo(entry).isFile())
                    entrySha256 = sha256(entry);
                if (!entrySha256.isEmpty())
                    snap.insert(QStringLiteral("entry_sha256"), entrySha256);
            }
            if (!name.isEmpty()) snap.insert(QStringLiteral("name"), name);
            if (!desktop.isEmpty()) snap.insert(QStringLiteral("desktop"), desktop);
            checkpoint.state = snap;

            if (checkpoint.isValid())
                saveInstallCheckpointQuietly(&database, checkpoint);
        } catch (const std::exception &e) {
            appendLog(paths, QStringLiteral("container.log"),
                      QStringLiteral("checkpoint save skipped (%1): %2\n").arg(installStageName(s), QString::fromUtf8(e.what())).toUtf8());
        } catch (...) {
        }
    }

    bool shouldStopAfter(Database &database, InstallStage completed)
    {
        if (options.stopAfterStage.isEmpty())
            return false;
        if (parseInstallStage(options.stopAfterStage) != completed)
            return false;
        checkpoint.status = QStringLiteral("interrupted");
        checkpoint.updatedAt = now();
        saveInstallCheckpointQuietly(&database, checkpoint);
        const int nextOrd = installStageOrder(completed) + 1;
        const InstallStage nextStage = nextOrd <= installStageOrder(InstallStage::Register)
            ? static_cast<InstallStage>(nextOrd) : InstallStage::None;
        earlyResult = QJsonObject{
            {QStringLiteral("status"), QStringLiteral("interrupted")},
            {QStringLiteral("install_task_id"), checkpoint.taskId},
            {QStringLiteral("appid"), appid},
            {QStringLiteral("sha256"), hash},
            {QStringLiteral("last_completed_stage"), installStageName(completed)},
            {QStringLiteral("next_stage"), installStageName(nextStage)},
            {QStringLiteral("completed_stages"), jsonArray(checkpoint.completedStages)},
            {QStringLiteral("container_path"), prefix}
        };
        if (resumed)
            earlyResult.insert(QStringLiteral("resumed_from"), resumedFromStage);
        earlyDone = true;
        return true;
    }

    bool performRollback(Database &database)
    {
        const PauseTaskCancellation cleanup;
        bool didRollback = false;
        if (backupReady) {
            command(wineTool("wineserver",prefix),{"-k"},15000,wineEnv(prefix,arch));
            command(wineTool("wineserver",prefix),{"-w"},15000,wineEnv(prefix,arch));
            const auto failed=rollback->filePath("failed");
            if (QDir().rename(prefix,failed) && QDir().rename(rollback->filePath("saved"),prefix)) {
                didRollback = true;
                if (containerId && !previousContainer.isEmpty())
                    database.query("UPDATE containers SET wine_version=?,status=? WHERE id=?",
                             {field(previousContainer,"wine_version"),field(previousContainer,"status"),containerId});
                else if (containerId)
                    database.query("DELETE FROM containers WHERE id=?",{containerId});
            } else {
                if (!QFileInfo::exists(prefix))
                    QDir().rename(failed,prefix);
                rollback->setAutoRemove(false);
                database.audit("container.rollback",owner,{{"backup",rollback->path()}},"failed");
            }
        }
        if (!existed && QFileInfo(prefix).isDir() && !QFileInfo(prefix).isSymLink()) {
            command(wineTool("wineserver",prefix),{"-k"},15000,wineEnv(prefix,arch));
            command(wineTool("wineserver",prefix),{"-w"},15000,wineEnv(prefix,arch));
            const bool removed=QDir(prefix).removeRecursively();
            if (removed)
                didRollback = true;
            if (containerId && removed)
                database.query("DELETE FROM containers WHERE id=?",{containerId});
            else if (containerId)
                database.query("UPDATE containers SET status='error' WHERE id=?",{containerId});
        }
        return didRollback;
    }
};

} // namespace ExeHarbor
