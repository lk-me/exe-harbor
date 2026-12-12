#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject installationCase(const QString &reason);
QString msiDiagnosisCode(const QJsonObject &log);
QString trialFailure(const QJsonObject &report, const QString &product);
QString classifyTrialFailure(const QJsonObject &report, const QString &product,
                             const QString &expectedWindow = {}, const QString &sha256 = {});
QString trialFailureMessage(const QString &reason);
int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output);

}
