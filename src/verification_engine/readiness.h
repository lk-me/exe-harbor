#pragma once

#include "common.h"
#include <QSet>

namespace ExeHarbor {

inline constexpr auto DetectWindow = "<detect-window>";
inline constexpr auto DetectLogin = "<detect-login>";
inline constexpr auto DetectService = "<detect-service>";
inline constexpr auto DetectComponent = "<detect-component>";
inline bool detectsWindow(const QString &mode) { return mode==DetectWindow || mode==DetectLogin || mode==DetectService || mode==DetectComponent; }

QString windowProbePath(const QString &arch);
QString windowsEntry(const QString &prefix, const QString &entry);
QString javaGuiJar(const QString &entry);
bool javaConsoleLauncher(const QString &entry);
QStringList entryArguments(const QString &prefix,const QString &entry,const QStringList &arguments={});
struct ReadinessActions {
    QString installerSha;
    QSet<QString> attemptedPages;
    QJsonObject selectedData;
    QString guideWindow;
    int guideSteps=0;
    bool guideComplete=false;
    QSet<QString> acknowledgedTrialNotices;
};
QJsonObject inspectReadiness(const QString &entry, const QString &arch, const QProcessEnvironment &environment,
                             ReadinessActions *actions = nullptr);
QString blockingWindowReason(const QJsonObject &window,const QString &entry = {});
QString squirrelMachineRun(const QString &value);
bool installerWindow(const QJsonObject &window);
QString startupSetupReason(const QString &reason,const QString &packageSha,const QString &entrySha);
bool informationWindow(const QJsonObject &window);
bool bundledHelperEntry(const QString &path,const QString &product);
bool installerCachePath(const QString &relative);
QJsonObject shellExtensionContract(const QString &digest);
QJsonObject codecContract(const QString &digest);
bool componentProof(const QJsonObject &proof);
QJsonObject burnComponentChain(QIODevice &manifest,const QString &processor,const QByteArray &bundleLog);
QJsonObject burnDevelopmentBundle(QIODevice &manifest);
QJsonObject developmentBundleInstaller(const QString &source);
QJsonObject repairBundledRuntimeFile(const QString &installerSha,const QString &prefix,const QString &arch,const QProcessEnvironment &env);
QJsonObject inspectInstallerComponent(const QString &source,const QString &installer,const QString &arch,const QProcessEnvironment &environment,const QString &sourceSha,const QByteArray &bundleLog);
bool targetProof(const QString &target,const QJsonObject &proof);
bool backgroundProof(const QJsonObject &proof);
QJsonObject inspectBackground(const QString &entry,const QString &arch,const QProcessEnvironment &environment,bool serviceOnly=false);
const QJsonObject &consoleContracts();
bool stableWindowProof(const QJsonObject &proof);
bool loginProof(const QJsonObject &proof);
bool consoleProof(const QJsonObject &proof);
QString consoleProbeOutput(const QString &argument,const QByteArray &output);
QJsonObject burnApplyFailure(const QByteArray &log);
QJsonObject installShieldPrerequisiteFailure(const QByteArray &log);
QJsonObject installerLogEvidence(const QByteArray &log,const QByteArray &diagnostics = {},bool timedOut=false,
                                const QString &installerSha = {});
bool installerRejectedWin7(const QByteArray &previous,const QByteArray &current);
bool webViewBootstrapDnsFailure(const QByteArray &log);
qint64 nativeInstallerExit(const CommandResult &result);
QString requiredMsiFramework(const QJsonArray &conditions,const QJsonObject &observedReleases = {},const QString &vsdVersion = {});
QStringList requiredMsiComponents(const QJsonArray &conditions);
bool requiresNewerMsiWindows(const QJsonArray &conditions);
QString classicFrameworkVersion(const QJsonObject &installerLog);
QString declaredClassicFramework(const QByteArray &configuration);
bool declaresDesktopDotnet(const QString &entry,const QString &prefix);
bool supportsDotnet48Repair(const QString &version);
QByteArray redactPowerShellArguments(const QByteArray &log);
QStringList startupExceptionCodes(const QByteArray &log);
QJsonObject launchFailure(const QByteArray &log, const QString &entry = {}, const QString &prefix = {});
void enrichFaultFromWineDbg(QJsonObject &failure, const QString &prefix);
QJsonObject directWriteFontFailure(const QString &text);
bool wineMonoLoadedForEntry(const QByteArray &log, const QString &entry);
QJsonObject installerExecutionFailure(bool timedOut,int exitCode,const QJsonObject &installerLog,
                                      const QByteArray &diagnostics);
bool startupError(const QByteArray &log);
QStringList installationRecords(const QString &prefix,QMap<QString,QString> *productIcons=nullptr);
QString controlPanelProgram(QString command);

}
