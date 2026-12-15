#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject aiProfileStatus(const Paths &paths);
QJsonObject resolveAiModel(const Paths &paths, QJsonObject model);
void rememberAiModel(const Paths &paths, const QString &provider, const QString &model, const QString &newKey);
void forgetAiKey(const Paths &paths);

}
