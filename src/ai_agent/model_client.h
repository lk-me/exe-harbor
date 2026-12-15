#pragma once

#include "common.h"

#include <QIODevice>
#include <functional>

namespace ExeHarbor {

constexpr qsizetype FrameLimit = 32 * 1024;
using TaskModel = std::function<QJsonObject(const QJsonArray &conversation)>;
using ModelRetryCallback = std::function<void(int attempt, int delayMs, const QString &reason)>;
using ModelCancelCheck = std::function<bool()>;

class Cancelled {};
struct InteractiveRequired { QJsonObject context; };

QString installerObservation(const QJsonObject &evidence);
QJsonObject frame(QIODevice &input);
bool isNonRetryableModelHttpStatus(int status);
TaskModel providerModel(const Paths &paths, const QJsonObject &config,
                        ModelRetryCallback onRetry = {},
                        ModelCancelCheck shouldCancel = {},
                        int maxTokens = 350,
                        qint64 maxBodyBytes = 65536);
QString requestedTitle(const QJsonValue &title);
InteractiveRequired interactiveHandoff(const QJsonObject &plan, const QString &window,
                                       const QString &reason, const QStringList &repairs = {});
QJsonObject verificationFacts(const QJsonObject &report);

} // namespace ExeHarbor
