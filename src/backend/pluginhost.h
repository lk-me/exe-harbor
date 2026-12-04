#pragma once
#include "common.h"

namespace ExeHarbor {
QJsonObject winMergeContract(const QString &digest);
bool winMergeProof(const QJsonObject &proof);
QJsonObject inspectWinMergePlugin(const QString &digest,const QProcessEnvironment &environment);
}
