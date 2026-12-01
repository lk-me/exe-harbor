#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject importAppDb(const Paths &paths, const QString &file);
QJsonObject appDbRepair(Database &db, const QJsonObject &plan, const QString &wine,
                       const QString &reason);

}
