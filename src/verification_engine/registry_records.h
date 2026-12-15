#pragma once

#include "common.h"

#include <QMap>
#include <QPair>
#include <QProcessEnvironment>
#include <QSet>
#include <optional>

namespace ExeHarbor {

struct DeclaredMsiEntry {
    int priority = 0;
    QSet<QString> startupServices;
};

QMap<QString, QString> snapshot(const QString &root, int limit = 50000);
QJsonObject obsModuleEvidence(const Paths &paths, const QString &prefix, const QMap<QString, QString> &before,
                              const QString &packageSha, const QProcessEnvironment &environment);
QMap<QString, QString> registry(const QString &prefix);
QMap<QPair<QString, qint64>, DeclaredMsiEntry> msiDesktopEntries(const QString &prefix, const QJsonObject &plan);
bool installerMaintenanceEntry(const QString &base, const QString &target = {});
QSet<QString> changedShortcutTargets(const QString &prefix, const QJsonObject &plan,
                                     const QMap<QString, QString> &files, const QMap<QString, QString> *previous);
QSet<QString> registeredControlPanelEntries(const QString &prefix, const QString &arch);
QStringList entryCandidates(const QString &prefix, const QJsonObject &plan,
                            const QMap<QString, QString> *previous, bool servicesFirst = false);
std::optional<QString> installRegisteredUserPayload(const QString &prefix, const QJsonObject &plan,
                                                    const QMap<QString, QString> &before);
QStringList waitForInstalledEntries(const QString &prefix, const QJsonObject &plan,
                                    const QMap<QString, QString> *previous, bool servicesFirst = false);
QString findEntry(const QString &prefix, const QJsonObject &plan,
                  const QMap<QString, QString> *previous = nullptr);
QString portableDestination(const QString &prefix, const QJsonObject &plan,
                            const QString &source, bool unique);

} // namespace ExeHarbor
