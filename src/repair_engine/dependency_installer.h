#pragma once

#include "common.h"

#include <QProcessEnvironment>

namespace ExeHarbor {

void installCompanion(const QString &prefix, const QString &package, const QJsonObject &profile,
                      const QString &sha256, const QProcessEnvironment &environment);
void installVerbGroup(const Paths &paths, const QString &prefix, const QString &arch,
                      const QStringList &verbs, int timeout, const QString &targetWindows,
                      const QString &inputHash);
void installVerbs(const Paths &paths, const QString &prefix, const QString &arch,
                  const QStringList &verbs, int timeout, const QString &targetWindows,
                  const QString &inputHash = {});
QJsonArray reviewDependencies(const QJsonArray &items, const QString &arch);
void verifiedCopy(const QString &source, const QString &target, const QString &hash);
void stagePortableExecutable(const QString &source, const QString &target, const QString &hash, bool copyBundleDir);
QString cachedDependency(const Paths &paths, const QString &depSha, const QString &depKind);
QString cachedDependency(const Paths &paths, const QJsonObject &dep);
void cacheDependencies(Database &db, const Paths &paths, const QJsonArray &items);
QJsonArray applyDependencies(Database &db, const Paths &paths, const QString &prefix,
                             const QJsonObject &plan, const QJsonArray &items, const QString &phase,
                             int timeout, const QString &entry = {}, qint64 containerId = 0);

} // namespace ExeHarbor
