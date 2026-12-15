#pragma once

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <functional>

namespace ExeHarborGui {

struct ProcessResult {
    QByteArray output;
    QString error;
    bool cancelled = false;

    QJsonDocument json() const { return QJsonDocument::fromJson(output); }
};

using Completion = std::function<void(ProcessResult)>;

QString backendPath();
QProcess *runBackend(const QStringList &arguments, QObject *context, Completion complete,
                     const QByteArray &input = {}, bool cancellable = false);
QString value(const QJsonObject &object, const char *key);
bool appHasRunningState(const QJsonObject &app);
bool isAppRunning(const QJsonObject &app);
QStringList registerArguments();

} // namespace ExeHarborGui
