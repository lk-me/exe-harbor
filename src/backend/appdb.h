#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject classifyAppDbReports(Database &db);
QJsonObject importAppDb(const Paths &paths, const QString &file);
QJsonObject exportAppDb(const Paths &paths, const QString &file, bool overwrite);
QJsonObject matchAppDb(const Paths &paths, const QString &sample, const QString &wine);
QJsonObject bindAppDb(const Paths &paths, const QString &sample, const QString &wine,
                     const QString &review);
enum class AppDbReportOrigin { Import, Catalog };
QJsonObject storeAppDbReports(Database &db, const QJsonArray &reports, AppDbReportOrigin origin);
QJsonObject appDbTrialOption(Database &db, const QJsonObject &plan, const QString &wine);
QJsonObject compatibilityEvidence(Database &db, const QJsonObject &plan, const QString &planHit,
                                  const QString &wine);

}
