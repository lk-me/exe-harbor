#pragma once

#include "common.h"
#include <functional>

namespace ExeHarbor {

QJsonObject browserContract(const QString &packageSha, const QString &entry, const QString &prefix);
QJsonObject observeBrowserReadiness(const QJsonObject &contract, const QString &entry,
                                    const std::function<void()> &launch, int timeoutMs, bool render=true);
bool browserRenderMatches(const QJsonObject &contract, const QString &title, const QString &rendered);
bool sameBrowserRoute(const QJsonObject &trial, const QJsonObject &formal);

}
