#include "backend_client.h"
#include "i18n.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QPointer>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <memory>

namespace ExeHarborGui {

QString backendPath()
{
    const QString override = qEnvironmentVariable("EXEHARBOR_BACKEND");
    if (!override.isEmpty())
        return override;
    const auto sibling = QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(QStringLiteral("exe-manager"));
    if (QFileInfo(sibling).isExecutable())
        return sibling;
    const QString installed = QDir(QCoreApplication::applicationDirPath())
                                  .absoluteFilePath(QStringLiteral(EXEHARBOR_BACKEND_FROM_BIN));
    if (QFileInfo(installed).isExecutable())
        return installed;
    return QStandardPaths::findExecutable(QStringLiteral("exe-manager"));
}

QProcess *runBackend(const QStringList &arguments, QObject *context, Completion complete,
                     const QByteArray &input,bool cancellable)
{
    auto *process = new QProcess(context);
    if (cancellable) {
        auto environment=QProcessEnvironment::systemEnvironment();
        environment.insert("EXEHARBOR_CANCELLABLE","1");
        process->setProcessEnvironment(environment);
    }
    const QPointer<QProcess> proc(process);
    auto completed = std::make_shared<bool>(false);
    // Queue completion slots so QProcess::~QProcess() firing finished() synchronously inside
    // QWidget::~QWidget()->deleteChildren() never runs callbacks on a half-destroyed dialog.
    QObject::connect(process, &QProcess::errorOccurred, context, [proc, completed, complete](auto error) {
        if (error == QProcess::FailedToStart && proc && !*completed) {
            *completed = true;
            const QString message = proc->errorString();
            proc->deleteLater();
            complete({{}, bi("无法启动安装服务：", "Failed to start installation service: ") + message});
        }
    }, Qt::QueuedConnection);
    QObject::connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                     context, [proc, completed, complete](int code, QProcess::ExitStatus status) {
        if (!proc || *completed)
            return;
        *completed = true;
        const QByteArray output = proc->readAllStandardOutput();
        QString error;
        if (status != QProcess::NormalExit || code != 0) {
            error = QString::fromUtf8(proc->readAllStandardError()).trimmed();
            if (error.isEmpty())
                error = bi("安装服务退出码：%1", "Installation service exited with code %1").arg(code);
        }
        proc->deleteLater();
        complete({output,error,code==130 || status==QProcess::CrashExit});
    }, Qt::QueuedConnection);
    QObject::connect(process, &QProcess::started, context, [proc, input] {
        if (!proc)
            return;
        if (!input.isEmpty())
            proc->write(input);
        proc->closeWriteChannel();
    });
    process->start(backendPath(), arguments);
    return process;
}

QString value(const QJsonObject &object, const char *key)
{
    return object.value(QLatin1String(key)).toString();
}

bool appHasRunningState(const QJsonObject &app)
{
    if (app.contains(QStringLiteral("app_running")))
        return app.value(QStringLiteral("app_running")).isBool();
    return app.value(QStringLiteral("container_running")).isBool();
}

bool isAppRunning(const QJsonObject &app)
{
    if (app.contains(QStringLiteral("app_running")))
        return app.value(QStringLiteral("app_running")).toBool();
    return app.value(QStringLiteral("container_running")).toBool();
}

QStringList registerArguments()
{
    return {QStringLiteral("mime"), QStringLiteral("install"), QStringLiteral("--gui"),
            QCoreApplication::applicationFilePath()};
}

} // namespace ExeHarborGui
