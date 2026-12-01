#pragma once

#include "network.h"
#include <functional>

namespace ExeHarbor {

using AppDbFetcher = std::function<HttpReply(const QUrl &)>;
QJsonObject syncAppDb(const Paths &paths,int limit,const AppDbFetcher &fetch = {});
QJsonObject appDbSyncStatus(const Paths &paths);

}
