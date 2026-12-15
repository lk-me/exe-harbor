#pragma once

#include "common.h"

#include <QFile>
#include <QMap>
#include <QProcessEnvironment>

namespace ExeHarbor {

void verifyMsiStartupServices(QJsonObject &readiness, const QString &entry, const QString &prefix,
                              const QJsonObject &plan, const QMap<QString, QString> &before);
bool visibleApplicationWindow(const QString &entry, const QString &title, const QProcessEnvironment &env,
                              bool verifyPrefix, QStringList *observed = nullptr);
QByteArray startupLogSample(QFile &file, qint64 limit = 16 * 1024);
QByteArray extractFocusedSelfHealTrace(QFile &errors, QFile &output, int maxBytes = 14000);
void refineDirectWriteFailure(QJsonObject &failure, QFile &log, bool traced);
bool missingJavaGuiRuntime(const QString &entry, const QString &arch, const QProcessEnvironment &env);
QJsonObject observeTrialWindow(const QString &entry, const QString &title, const QString &arch,
                               const QProcessEnvironment &env, int deadline, const QString &installerSha,
                               bool traceMono, const QJsonObject &plan, const QMap<QString, QString> &before);
QJsonObject observeRegisteredPythonLauncher(const QString &entry, QProcessEnvironment env);
QJsonObject observeOfflineSdk(const QString &entry, QProcessEnvironment env, const QString &key,
                              const QJsonObject &profile, const QString &verifiedArgument);
QJsonObject observeConsole(const QString &entry, QProcessEnvironment env,
                           const QString &verifiedArgument = {}, QByteArray *diagnostics = nullptr,
                           const QString &installerSha = {});
void verifyInstalledWindow(const Paths &paths, const QString &entry, const QString &title,
                           const QString &prefix, const QString &arch);
QJsonObject publisherBrowser(const Paths &paths, const QString &package, const QString &entry,
                             const QString &prefix, const QString &arch, int timeoutMs, bool render = true);
QJsonObject verifyDetectedWindow(const Paths &paths, const QString &entry, const QString &prefix,
                                 const QString &arch, const QString &mode, bool reuseRunning = false,
                                 const QString &expectedTitle = {}, const QString &packageSha = {},
                                 const QJsonObject &recipe = {}, int timeoutMs = 45000);

} // namespace ExeHarbor
