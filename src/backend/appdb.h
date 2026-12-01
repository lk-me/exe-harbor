#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject importAppDb(const Paths &paths, const QString &file);
enum class AppDbReportOrigin { Import, Catalog };
QJsonObject storeAppDbReports(Database &db, const QJsonArray &reports, AppDbReportOrigin origin);
QJsonObject appDbRepair(Database &db, const QJsonObject &plan, const QString &wine,
                       const QString &reason);

}
