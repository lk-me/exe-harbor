#pragma once

#include "common.h"

#include <QTemporaryDir>

namespace ExeHarbor {

struct InstallerRun {
    CommandResult process;
    qint64 nativeExit = -1;
    QJsonObject bootstrapEvidence;
    QJsonObject runtimeFile;
    QJsonObject installerPayload;

    bool webViewDnsFailure = false;
    bool windowsRejected = false;

    QJsonObject burnFailure;
    QJsonObject childMsiFailure;

    bool needsRestart() const { return burnFailure.isEmpty() && (nativeExit == 3010 || nativeExit == 1641); }
};

QByteArray boundedInstallerLog(const QString &path);
QByteArray readInstallerLog(const QString &logPath, const QString &installer);
void addWebViewInstallerEvidence(QJsonObject &evidence, const QString &path, const QString &installer,
                                 const QString &prefix, int exitCode);
void addMsiFailureEvidence(QJsonObject &installerEvidence, const QString &file, const QString &prefix,
                           const QString &arch, const QString &version, qint64 nativeExit, int unixExit);
bool matchesCabinetTool(const QString &root, const QJsonObject &tool);
QString cabinetToolDirectory(const QString &prefix, const QString &digest);
QString installerRunLogFamily(const QString &installer, const QString &hash, const QString &prefix,
                              const QString &arch, bool autoWizard = false);
QString portableSfxDirectory(const QString &prefix, const QString &hash);
QString portableSfxEntry(const QString &prefix, const QString &root, const QJsonObject &distribution);
InstallerRun runInstaller(const Paths &paths, const QString &prefix, const QString &arch,
                          const QString &file, const QString &installer, const QStringList &args,
                          int timeout, bool trace = false, bool autoWizard = false,
                          const QString &diagnosticLog = {}, bool acceptLicense = false,
                          const QString &installerSha = {}, const QJsonObject &expectedPayload = {},
                          const QString &version = {}, const QJsonObject &recipe = {});
void finishInstallerRestart(const Paths &paths, const QString &prefix, const QString &arch,
                            const InstallerRun &run);
void failInstaller(const CommandResult &result, qint64 nativeExit);

} // namespace ExeHarbor
