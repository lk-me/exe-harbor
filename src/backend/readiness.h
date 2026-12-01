#pragma once

#include "common.h"

namespace ExeHarbor {

inline constexpr auto DetectWindow = "<detect-window>";
inline constexpr auto DetectLogin = "<detect-login>";
inline bool detectsWindow(const QString &mode) { return mode==DetectWindow || mode==DetectLogin; }

QString windowProbePath(const QString &arch);
QString windowsEntry(const QString &prefix, const QString &entry);
QJsonObject inspectReadiness(const QString &entry, const QString &arch, const QProcessEnvironment &environment);
bool informationWindow(const QJsonObject &window);
QJsonObject installerLogEvidence(const QByteArray &log);
QJsonObject launchFailure(const QByteArray &log);
bool startupError(const QByteArray &log);
QStringList installationRecords(const QString &prefix);

}
