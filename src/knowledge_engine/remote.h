#pragma once

#include "analysis.h"

namespace ExeHarbor {

enum class TrialExtension { None, Installer, Startup };

QJsonObject remoteRequest(const QJsonObject &settings, const QString &route,
                          const QJsonObject *payload = nullptr, int timeoutMs = 5000);
QString endpoint(const QString &input);
QJsonObject switchProvider(const Paths &paths, const QString &mode, const QJsonObject &details = {});
QJsonObject remoteAnalyze(const Paths &paths, const QJsonObject &settings, Analysis &result, const QString &wine);
QJsonObject authorizeRemoteTrial(const QJsonObject &settings, const QJsonObject &spec, const QString &hash);
QJsonObject publishArtifact(const Paths &paths, const QString &source, bool trial);
QJsonObject downloadArtifact(const Paths &paths, const QString &sha, const QString &expectedUrl);
int serve(const Paths &paths, int port, bool json);
QJsonObject runTrialWorker(const QString &installer, const QJsonObject &spec, const QString &xvfb,
                           const QString &expectedWindow = {}, const QStringList &verbs = {},
                           TrialExtension extension = TrialExtension::None);
QJsonObject runLocalModelTrial(const QString &file, const QJsonObject &plan,
                               const QString &wine, const QString &expectedWindow,
                               TrialExtension extension = TrialExtension::None,
                               const QString &snapshotDir = {}, bool reuseSnapshot = false,
                               bool acceptInstallerLicense = false,
                               const QString &wineOverlayDir = {},
                               const QString &extraWineDebug = {});

}
