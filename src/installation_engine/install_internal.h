#pragma once

#include "lifecycle.h"

namespace ExeHarbor {

QJsonObject cachedPlan(QJsonObject stored, const QString &path);
QJsonObject outcome(const QString &status, const QJsonObject &app, const QJsonObject &plan,
                    const QString &prefix, bool launched, const QJsonArray &notes = {},
                    const QJsonObject &trial = {}, const QJsonObject &deps = {});
QJsonObject findApp(Database &db, const QString &key, bool exact = false);
bool isGenericInstallerShell(const QString &installer);

} // namespace ExeHarbor
