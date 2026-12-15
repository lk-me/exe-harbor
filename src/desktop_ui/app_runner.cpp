#include "backend_client.h"
#include "dialogs/settings_dialogs.h"
#include "i18n.h"
#include "mainwindow.h"
#include "singleinstance.h"
#include "theme.h"

#include <QApplication>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QFileInfo>
#include <QGuiApplication>
#include <QIcon>
#include <QJsonObject>
#include <QMessageBox>
#include <QProcess>
#include <QTextStream>
#include <QTimer>

namespace ExeHarborGui {

int runApplication(int argc, char **argv)
{
    QCoreApplication::setAttribute(Qt::AA_EnableHighDpiScaling, true);
    QCoreApplication::setAttribute(Qt::AA_UseHighDpiPixmaps, true);
    QApplication app(argc, argv);
    ExeHarborTheme::apply(app);
    QCoreApplication::setOrganizationName(QStringLiteral("ExeHarbor"));
    QCoreApplication::setOrganizationDomain(QStringLiteral("exeharbor.local"));
    QCoreApplication::setApplicationName(QStringLiteral("ExeHarbor"));
    QGuiApplication::setApplicationDisplayName(QStringLiteral("ExeHarbor"));
    QCoreApplication::setApplicationVersion(QStringLiteral(EXEHARBOR_VERSION));
    QGuiApplication::setDesktopFileName(QStringLiteral("exe-manager"));
    QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("exeharbor"),
                                                QIcon(QStringLiteral(":/exeharbor/exeharbor.png"))));
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addPositionalArgument(QStringLiteral("file"), bi("Windows 安装文件", "Windows installer file"),
                                 QStringLiteral("[file]"));
    const QCommandLineOption mime(QStringLiteral("register-mime"), bi("注册文件关联", "Register file associations"));
    parser.addOption(mime);
    parser.process(app);
    const QStringList files = parser.positionalArguments();
    if (files.size() > 1)
        parser.showHelp(2);
    if (parser.isSet(mime)) {
        const QString program = backendPath();
        if (program.isEmpty()) {
            QTextStream(stderr) << bi("找不到安装服务。\n", "Installer service (exe-manager) not found.\n");
            return 2;
        }
        return QProcess::execute(program, registerArguments());
    }

    const QString initialFile = files.isEmpty() ? QString() : QFileInfo(files.first()).absoluteFilePath();
    ExeHarborGui::SingleInstance singleInstance(QStringLiteral("exeharbor-gui"));
    if (qEnvironmentVariable("EXEHARBOR_ALLOW_MULTI_INSTANCE") != QStringLiteral("1")) {
        if (!singleInstance.tryAcquire()) {
            if (singleInstance.sendToPrimary(initialFile))
                return 0;
            // Fallback: if lock is held by a dying/unresponsive process, warn cleanly instead of spawning duplicates.
            QMessageBox::information(nullptr, bi("ExeHarbor 已在运行", "ExeHarbor Is Already Running"),
                                     bi("ExeHarbor 已在当前会话中运行。请切换至已有窗口。",
                                        "ExeHarbor is already running in this session. Please switch to the existing window."));
            return 0;
        }
    }

    ExeHarborGui::SignalBridge signalBridge;
    MainWindow window;
    QObject::connect(&signalBridge, &ExeHarborGui::SignalBridge::quitRequested,
                     &window, [&window] { window.handleExternalShutdown(); });
    QObject::connect(&singleInstance, &ExeHarborGui::SingleInstance::activationRequested,
                     &window, [&window](const QString &filePath) {
        window.openExternalFile(filePath);
    });
    app.setQuitOnLastWindowClosed(false);
    QTimer::singleShot(0, &window, [&] {
        if (!initialFile.isEmpty() && qEnvironmentVariable("EXEHARBOR_AI_TASKS") != QStringLiteral("0")) {
            app.setQuitOnLastWindowClosed(true);
            window.bringToFront();
            window.installFile(initialFile);
            return;
        }
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("status")},
                   &window, [&](const ProcessResult &result) {
            const QJsonValue verified = result.json().object().value("verified");
            if (!result.error.isEmpty() || !verified.isBool()) {
                const QString message = result.error.isEmpty()
                    ? bi("安装服务未返回本机 API Key 状态。", "Installer service did not return local API Key status.") : result.error;
                QMessageBox::warning(&window, bi("启动失败", "Startup Failed"), message);
                app.exit(1);
                return;
            }
            if (!verified.toBool()) {
                auto setup = createFirstRunDialog(&window);
                if (setup->exec() != QDialog::Accepted) {
                    app.exit(1);
                    return;
                }
            }
            app.setQuitOnLastWindowClosed(true);
            window.bringToFront();
            if (initialFile.isEmpty())
                window.refresh();
            else
                window.installFile(initialFile);
        });
    });
    return app.exec();
}


} // namespace ExeHarborGui
