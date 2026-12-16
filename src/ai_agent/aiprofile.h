#pragma once

#include "common.h"

#include <QList>

namespace ExeHarbor {

struct AiProviderSpec {
    QString id;
    QString labelZh;
    QString labelEn;
    QString defaultModel;
    QString defaultEndpoint;
    bool requiresKey = true;
};

const QList<AiProviderSpec> &aiModelProviders();
const AiProviderSpec *findAiProvider(const QString &id);
bool isValidAiApiKey(const QString &key);
QString normalizeAiEndpointUrl(const QString &raw, QString *errorOut = nullptr);
QString maskAiApiKey(const QString &raw);

// Legacy-compatible compact status (provider, models, has_key) without secrets.
QJsonObject aiProfileStatus(const Paths &paths);
// Full multi-provider status for Settings -> API Key Management and AiTaskDialog (never contains raw keys).
QJsonObject aiProfileDetails(const Paths &paths);
QJsonObject resolveAiModel(const Paths &paths, QJsonObject model);
void rememberAiModel(const Paths &paths, const QString &provider, const QString &model,
                     const QString &newKey, const QString &baseUrl = {});
QJsonObject saveAiProviderConfig(const Paths &paths, const QJsonObject &spec);
QJsonObject setDefaultAiProvider(const Paths &paths, const QString &provider);
void forgetAiKey(const Paths &paths, const QString &provider = {});

} // namespace ExeHarbor
