#pragma once

#include "analysis.h"

#include <functional>

namespace ExeHarbor {

struct AttemptRecord;

struct PrepareOptions {
    bool offerRemote = false;
    QString remoteUrl;
    QString expectedSha;
    qint64 reviewedPlan = 0;
    bool cacheOnly = false;
    bool modelOperated = false;
    bool noRea = false;
    bool forceRetry = false;
};

struct InstallOptions {
    PrepareOptions reviewed;
    bool dependencies = true;
    bool trial = false;
    bool interactive = false;
    bool forceInstaller = false;
    bool autoWizard = false;
    bool acceptInstallerLicense = false;
    bool requireLogin = false;
    bool launch = true;
    bool runInstaller = true;
    int timeout = 1800;
    int runtimeTimeout = 0;
    QJsonArray custom;
    QString remoteTrialUrl;
    QString recoveryTask;
    QString expectedState;
    QJsonArray offlineRetry;
    QJsonObject verifiedWindow;
    QJsonObject recipe;
    bool trustPreinstalledVerification = false;
    QString preinstallSnapshotPath;
    QString resumeTaskId;
    bool resumeLatest = false;
    QString stopAfterStage;
    QString wineRuntimeOverride;
    std::function<void(const QString &)> reportStage;
    std::function<void(const QJsonObject &)> verifyFormal;
};

class Lifecycle
{
public:
    explicit Lifecycle(const Paths &paths);
    QJsonObject prepare(const QString &source, const PrepareOptions &options = {});
    QJsonObject install(const QString &source, const InstallOptions &options);
    QJsonArray list(bool status);
    int syncDebManagedApps();
    QJsonObject inspectSuite(const QString &appid, bool registerMissing = false);
    QJsonObject verifyLaunch(const QString &appid,bool requireLogin=false,bool serviceOnly=false,bool presentBrowser=false);
    int runConsole(const QString &appid, const QStringList &arguments);
    QJsonObject installedProof(const QString &appid,bool requireLogin);
    int repairShortcuts();
    QJsonObject manage(const QString &operation, const QString &key, bool option = false,
                       int pid = 0, const QString &image = {});
    QJsonObject publishFingerprint(const QString &source, qint64 planId, const QString &url);
    QJsonObject doctor() const;

private:
    struct InstallContext;

    // Runs every install stage; sets formal.startedAt once the formal stage begins so that
    // install() can record the formal attempt for callers without their own attempt log.
    QJsonObject installStages(const QString &source, const InstallOptions &options, AttemptRecord &formal);
    void stageResolve(InstallContext &ctx);
    void stagePlan(InstallContext &ctx);
    void stageApprove(InstallContext &ctx);
    void stageTrial(InstallContext &ctx);
    void stageProvision(InstallContext &ctx);
    void stageFormal(InstallContext &ctx);
    void stageVerify(InstallContext &ctx);
    QJsonObject stageRegister(InstallContext &ctx);

    Paths paths;
    Database db;
    QString wine;
};

QString wineVersion();
QString requirementSignature(const QJsonObject &plan);
QPair<QString, bool> classifyAppType(const QString &mode, const QString &expectedState = {},
                                     bool isConsole = false, bool isService = false, bool isComponent = false);
QString buildPrefixFontsRegistry(const QString &fontsDir);
QJsonObject seedPrefixFonts(const QString &prefix, const QString &arch, bool applyRegistry = true);
struct TrialTimeouts {
    int runtimeSeconds;
    int installerSeconds;
    int startupMilliseconds=18000;
    QJsonObject recipe;
    QString snapshotPath;
    bool reuseSnapshot=false;
};

QJsonObject performTrial(const Paths &paths, const QString &source, const QJsonObject &plan,
                         const QStringList &verbs, const TrialTimeouts &limits, Database *db = nullptr,
                         const QJsonArray &custom = {}, const QString &expectedWindow = {}, bool acceptInstallerLicense = false);
QString registerMime(const Paths &paths, const QString &gui);
bool isInstallerLikeAppName(const QString &name);
QString sanitizeAppDisplayName(const QString &raw, bool stripInstallerNoise = false);
QString resolveInstalledAppDisplayName(const QString &prefix, const QString &installDir,
                                       const QString &entry, const QString &fallbackName = {});
QString desktopShortcutFilename(const Paths &paths, const QString &id,
                                const QString &name, const QString &entry = {});
QByteArray extractExecutableIconPng(const QString &entry);
QString cachedInstallerIconPath(const Paths &paths, const QString &sha);
bool cacheInstallerIconPng(const Paths &paths, const QString &sha, const QByteArray &png);
QByteArray loadCachedInstallerIconPng(const Paths &paths, const QString &sha);
QString sendAppToDesktop(const Paths &paths, const QString &id, const QString &name, const QString &entry, bool terminal,
                         const QString &installerSha = {}, const QByteArray &preloadedIconPng = {});
QJsonObject latestFileFailure(Database &db, const QString &sha);
QJsonArray readAudit(const Paths &paths, int limit);
void exportLogs(const Paths &paths, const QString &destination, bool overwrite);
void exportAiTask(const Paths &paths, const QString &task, const QString &destination, bool overwrite);
QJsonObject exportLocalData(const Paths &paths,const QString &destination,bool overwrite);
QJsonObject importLocalData(const Paths &paths,const QString &source);
QJsonValue redactLocalData(const QJsonValue &input);

}
