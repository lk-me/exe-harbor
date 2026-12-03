#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject installationCase(const QString &reason);
QString msiDiagnosisCode(const QJsonObject &log);
int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output);

}
