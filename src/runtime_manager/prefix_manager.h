#pragma once

#include "common.h"

#include <QMap>
#include <QProcessEnvironment>
#include <QVariant>

namespace ExeHarbor {

QVariant field(const QJsonObject &object, const char *name);
qint64 identifier(const QJsonObject &object, const char *name = "id");
bool safeComponent(const QString &value);
QString prefixPath(const Paths &paths, const QString &id, const QString &version, const QString &arch);
QString applicationLockPath(const Paths &paths, const QString &id);
QString validatedPrefix(const Paths &paths, const QJsonObject &record);
QString relocateDriveSubpath(const QString &prefix, const QString &input);
QString drivePath(const QString &prefix, const QString &input = {});
QString archFor(const QJsonObject &plan);
QProcessEnvironment wineEnv(const QString &prefix, const QString &arch, bool trace = false);
void appendLog(const Paths &paths, const QString &filename, const QByteArray &data);
bool healthy(const QString &prefix);
bool savePrefixSnapshot(const QString &prefix, const QString &snapshotPath,
                        const QString &installerSha, const QMap<QString, QString> &before,
                        const QMap<QString, QString> &beforeRegistry, const QStringList &beforeRecords,
                        const QJsonObject &extraMeta = {});
QJsonObject readPrefixSnapshotMeta(const QString &snapshotPath);
bool promotePreinstallSnapshot(const QString &snapshotPath, const QString &targetPrefix,
                               const QString &installerSha, const QString &arch,
                               const QString &expectedWinVersion, const QString &expectedWineVersion,
                               const QStringList &requiredVerbs, QString *failureReason = nullptr);
bool restorePrefixSnapshot(const QString &snapshotPath, const QString &prefix,
                           const QString &installerSha, const QString &portableEntry,
                           QMap<QString, QString> &before, QMap<QString, QString> &beforeRegistry,
                           QStringList &beforeRecords);
void initialize(const QString &prefix, const QString &arch, const QString &version);
QString userProfilePath(const QString &prefix, const QProcessEnvironment &env, const QString &relative);
void applyRecipeWebView2Policy(const QString &prefix, const QString &entry,
                               const QProcessEnvironment &env, const QJsonObject &recipe);
QString validatedWineOverlayDir(const Paths &paths, const QString &overrideDir);
QString validatedAppWineRuntimeDir(const Paths &paths, const QJsonObject &appRecord);
QString validatedContainerWineRuntimeDir(const QJsonObject &containerRecord);
bool matchesApplicationWindows(const QString &entry, const QJsonObject &profile);
void applyApplicationWindows(const QString &prefix, const QString &arch, const QJsonObject &profile);
QString appShortcut(const Paths &paths, const QString &id, const QString &name,
                    const QString &entry, bool terminal,
                    const QString &installerSha = {}, const QByteArray &preloadedIconPng = {});

void prepareBootstrapCache(const QString &prefix, const QString &package, const QString &work,
                           const QString &root, QProcessEnvironment &env);
void verifyBootstrap(const QString &prefix, const QString &root, const QJsonObject &profile,
                     const QProcessEnvironment &env);

} // namespace ExeHarbor
