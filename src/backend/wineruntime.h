#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject wineRuntimeStatus(const Paths &paths);
void saveWineRuntime(const Paths &paths, const QString &directory);
void loadWineRuntime(const Paths &paths);
void loadTrialWineRuntime();
QString wineRuntimeDirectory(const QString &prefix = {});
QString wineRuntimeLibrary();
bool wineRuntimeWow64(const QString &prefix = {});
QString wineTool(const QString &name, const QString &prefix = {});
QString winetricksCache();
QString cachedWineMono(const QString &wine);

}
