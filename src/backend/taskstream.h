#pragma once

#include "common.h"

namespace ExeHarbor {

QJsonObject installationCase(const QString &reason);
int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output);

}
