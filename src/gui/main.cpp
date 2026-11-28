#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCommandLineParser>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QStandardPaths>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>

#include <functional>
#include <utility>

namespace {

QString backendPath()
{
    const QString override = qEnvironmentVariable("EXEHARBOR_BACKEND");
    if (!override.isEmpty())
        return override;
    const QString installed = QDir(QCoreApplication::applicationDirPath())
                                  .absoluteFilePath(QStringLiteral(EXEHARBOR_BACKEND_FROM_BIN));
    if (QFileInfo(installed).isExecutable())
        return installed;
    const QString source = QStringLiteral(EXEHARBOR_SOURCE_BACKEND);
    if (QFileInfo(source).isExecutable())
        return source;
    return QStandardPaths::findExecutable(QStringLiteral("exe-manager"));
}

struct ProcessResult {
    QByteArray output;
    QString error;

    QJsonDocument json() const { return QJsonDocument::fromJson(output); }
};

using Completion = std::function<void(ProcessResult)>;

void runBackend(const QStringList &arguments, QObject *context, Completion complete,
                const QByteArray &input = {})
{
    auto *process = new QProcess(context);
    QObject::connect(process, &QProcess::errorOccurred, context, [process, complete](auto error) {
        if (error == QProcess::FailedToStart) {
            const QString message = process->errorString();
            process->deleteLater();
            complete({{}, QStringLiteral("无法启动安装服务：") + message});
        }
    });
    QObject::connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                     context, [process, complete](int code, QProcess::ExitStatus status) {
        const QByteArray output = process->readAllStandardOutput();
        QString error;
        if (status != QProcess::NormalExit || code != 0) {
            error = QString::fromUtf8(process->readAllStandardError()).trimmed();
            if (error.isEmpty())
                error = QStringLiteral("安装服务退出码：%1").arg(code);
        }
        process->deleteLater();
        complete({output, error});
    });
    QObject::connect(process, &QProcess::started, context, [process, input] {
        if (!input.isEmpty())
            process->write(input);
        process->closeWriteChannel();
    });
    process->start(backendPath(), arguments);
}

QString value(const QJsonObject &object, const char *key)
{
    return object.value(QLatin1String(key)).toString();
}

QStringList registerArguments()
{
    return {QStringLiteral("mime"), QStringLiteral("install"), QStringLiteral("--gui"),
            QCoreApplication::applicationFilePath()};
}

class FirstRunDialog final : public QDialog
{
public:
    explicit FirstRunDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(QStringLiteral("首次启动 · 本机 API Key"));
        resize(460, 150);
        auto *layout = new QVBoxLayout(this);
        layout->addWidget(new QLabel(QStringLiteral("复制本机 API Key，粘贴后校验。"), this));
        key = new QLineEdit(this);
        key->setEchoMode(QLineEdit::Password);
        key->setMaxLength(256);
        layout->addWidget(key);
        status = new QLabel(this);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        copy = buttons->addButton(QStringLiteral("复制本机 Key"), QDialogButtonBox::ActionRole);
        verify = buttons->addButton(QStringLiteral("校验"), QDialogButtonBox::AcceptRole);
        verify->setDefault(true);
        verify->setEnabled(false);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(key, &QLineEdit::textChanged, this, [this] { updateButtons(false); });
        connect(copy, &QPushButton::clicked, this, [this] { copyKey(); });
        connect(verify, &QPushButton::clicked, this, [this] { verifyKey(); });
        key->setFocus();
    }

private:
    void updateButtons(bool busy)
    {
        key->setEnabled(!busy);
        copy->setEnabled(!busy);
        verify->setEnabled(!busy && !key->text().trimmed().isEmpty());
    }

    void copyKey()
    {
        updateButtons(true);
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("init")},
                   this, [this](const ProcessResult &result) {
            updateButtons(false);
            const QString generated = value(result.json().object(), "key");
            if (!result.error.isEmpty() || generated.isEmpty()) {
                status->setText(QStringLiteral("无法读取本机 API Key。"));
                return;
            }
            QApplication::clipboard()->setText(generated);
            status->setText(QStringLiteral("已复制本机 API Key。"));
            key->setFocus();
        });
    }

    void verifyKey()
    {
        if (!verify->isEnabled())
            return;
        const QByteArray input = key->text().trimmed().toUtf8() + '\n';
        updateButtons(true);
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("verify")},
                   this, [this](const ProcessResult &result) {
            if (result.error.isEmpty() && result.json().object().value("verified").toBool()) {
                key->clear();
                accept();
                return;
            }
            updateButtons(false);
            status->setText(QStringLiteral("本机 API Key 校验失败，请重新输入。"));
            key->setFocus();
            key->selectAll();
        }, input);
    }

    QLineEdit *key = nullptr;
    QLabel *status = nullptr;
    QPushButton *copy = nullptr;
    QPushButton *verify = nullptr;
};

class InstallDialog final : public QDialog
{
public:
    explicit InstallDialog(QString path, QWidget *parent)
        : QDialog(parent), file(std::move(path))
    {
        setWindowTitle(QStringLiteral("安装 %1").arg(QFileInfo(file).fileName()));
        resize(640, 490);
        auto *layout = new QVBoxLayout(this);
        status = new QLabel(this);
        layout->addWidget(status);
        details = new QPlainTextEdit(this);
        details->setReadOnly(true);
        layout->addWidget(details);
        dependencies = new QCheckBox(QStringLiteral("安装检测到的运行库（Winetricks）"), this);
        dependencies->setChecked(true);
        layout->addWidget(dependencies);
        trial = new QCheckBox(QStringLiteral("使用临时 Wine 前缀试装"), this);
        trial->setEnabled(false);
        layout->addWidget(trial);
        launch = new QCheckBox(QStringLiteral("安装完成后自动启动"), this);
        launch->setChecked(true);
        layout->addWidget(launch);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        action = buttons->addButton(QStringLiteral("开始安装"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &InstallDialog::reject);
        connect(action, &QPushButton::clicked, this, [this] {
            if (prepared.isEmpty())
                prepare();
            else
                install();
        });
        QTimer::singleShot(0, this, [this] { prepare(); });
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void setBusy(bool running, const QString &message)
    {
        busy = running;
        status->setText(message);
        action->setEnabled(!running);
    }

    void showFailure(const QString &message)
    {
        setBusy(false, QStringLiteral("操作失败"));
        action->setText(QStringLiteral("重试"));
        QMessageBox::warning(this, QStringLiteral("失败"), message);
    }

    void prepare()
    {
        setBusy(true, QStringLiteral("正在分析安装文件…"));
        runBackend({QStringLiteral("--json"), QStringLiteral("prepare"),
                    QStringLiteral("--"), file}, this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                showFailure(result.error);
                return;
            }
            prepared = result.json().object();
            if (value(prepared, "sha256").isEmpty()) {
                prepared = {};
                showFailure(QStringLiteral("安装服务未返回有效的文件指纹。"));
                return;
            }

            if (value(prepared, "hit") == QStringLiteral("installed")) {
                setBusy(false, QStringLiteral("该文件已安装：") + value(prepared, "name"));
                details->setPlainText(value(prepared.value(QStringLiteral("app")).toObject(), "entry"));
                details->setMaximumHeight(80);
                dependencies->hide();
                trial->hide();
                launch->hide();
                action->setText(QStringLiteral("再次启动"));
                resize(600, 190);
                return;
            }
            const QJsonObject plan = prepared.value(QStringLiteral("plan")).toObject();
            QStringList notes;
            for (const QJsonValue &dep : plan.value(QStringLiteral("dependencies")).toArray()) {
                const QJsonObject item = dep.toObject();
                const QString source = value(item, "source");
                const QString label = source == QStringLiteral("manual")
                    ? QStringLiteral("需确认") : source;
                notes << QStringLiteral("%1 [%2]").arg(value(item, "name"), label);
            }
            const QString silent = value(plan, "silent_args");
            const bool canTrial = value(plan, "kind") == QStringLiteral("installer") && !silent.isEmpty();
            trial->setEnabled(canTrial);
            trial->setChecked(canTrial);
            const QString dependencyNames = notes.isEmpty() ? QStringLiteral("无") : notes.join(", ");
            const QString mode = value(plan, "backend");
            QString text = QStringLiteral("文件：%1\nSHA-256：%2\n分析：%3 / %4\n"
                                          "容器：%5-%6\n安装器：%7\n依赖：%8")
                               .arg(file, value(prepared, "sha256"), mode, value(prepared, "hit"),
                                    value(plan, "win_version"), value(plan, "arch"),
                                    value(plan, "installer"), dependencyNames);
            for (const QJsonValue &note : plan.value(QStringLiteral("notes")).toArray())
                text += QStringLiteral("\n") + note.toString();
            details->setPlainText(text);
            setBusy(false, QStringLiteral("分析完成，请确认安装计划"));
            action->setText(QStringLiteral("开始安装"));
        });
    }

    void install()
    {
        if (value(prepared, "hit") == QStringLiteral("installed")) {
            setBusy(true, QStringLiteral("正在启动…"));
            runBackend({QStringLiteral("run"), value(prepared, "appid")}, this,
                       [this](const ProcessResult &result) {
                busy = false;
                if (result.error.isEmpty())
                    accept();
                else
                    showFailure(result.error);
            });
            return;
        }
        QStringList args{QStringLiteral("--json"), QStringLiteral("install"), QStringLiteral("--yes"),
                         QStringLiteral("--expected-sha"), value(prepared, "sha256")};
        if (!dependencies->isChecked())
            args << QStringLiteral("--no-deps");
        if (trial->isChecked())
            args << QStringLiteral("--preinstall");
        if (!launch->isChecked())
            args << QStringLiteral("--no-launch");
        if (value(prepared.value(QStringLiteral("plan")).toObject(), "silent_args").isEmpty())
            args << QStringLiteral("--interactive");
        args << QStringLiteral("--") << file;
        setBusy(true, QStringLiteral("正在试装或安装 Windows 程序…"));
        runBackend(args, this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                showFailure(result.error);
                return;
            }
            const QJsonObject installed = result.json().object();
            const QString entry = value(installed, "entry");
            if (entry.isEmpty()) {
                showFailure(QStringLiteral("安装服务未返回有效的程序入口。"));
                return;
            }
            QString message = QStringLiteral("已安装 %1\n%2").arg(value(installed, "name"), entry);
            for (const QJsonValue &note : installed.value(QStringLiteral("notes")).toArray())
                message += QStringLiteral("\n") + note.toString();
            busy = false;
            QMessageBox::information(this, QStringLiteral("完成"), message);
            accept();
        });
    }

    const QString file;
    QJsonObject prepared;
    bool busy = false;
    QLabel *status = nullptr;
    QPlainTextEdit *details = nullptr;
    QCheckBox *dependencies = nullptr;
    QCheckBox *trial = nullptr;
    QCheckBox *launch = nullptr;
    QPushButton *action = nullptr;
};

class MainWindow final : public QMainWindow
{
public:
    MainWindow()
    {
        setWindowTitle(QStringLiteral("ExeHarbor"));
        resize(850, 520);
        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);
        auto *buttons = new QDialogButtonBox(central);
        layout->addWidget(buttons);
        auto *open = buttons->addButton(QStringLiteral("安装 exe…"), QDialogButtonBox::ActionRole);
        auto *run = buttons->addButton(QStringLiteral("启动"), QDialogButtonBox::ActionRole);
        auto *folder = buttons->addButton(QStringLiteral("打开容器目录"), QDialogButtonBox::ActionRole);
        auto *remove = buttons->addButton(QStringLiteral("卸载"), QDialogButtonBox::ActionRole);
        table = new QTableWidget(0, 3, central);
        table->setHorizontalHeaderLabels({QStringLiteral("名称"), QStringLiteral("应用 ID"),
                                          QStringLiteral("程序入口")});
        table->horizontalHeader()->setStretchLastSection(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table);
        setCentralWidget(central);
        connect(open, &QPushButton::clicked, this, [this] {
            const QString file = QFileDialog::getOpenFileName(this, QStringLiteral("选择安装文件"), {},
                QStringLiteral("Windows 程序 (*.exe *.msi);;所有文件 (*)"));
            if (!file.isEmpty())
                installFile(file);
        });
        connect(run, &QPushButton::clicked, this, [this] { appCommand(QStringLiteral("run")); });
        connect(folder, &QPushButton::clicked, this, [this] { appCommand(QStringLiteral("open")); });
        connect(remove, &QPushButton::clicked, this, [this] {
            if (selectedApp().isEmpty())
                return;
            if (QMessageBox::question(this, QStringLiteral("卸载"), QStringLiteral("卸载选中的程序？"))
                == QMessageBox::Yes)
                appCommand(QStringLiteral("uninstall"), {QStringLiteral("--yes")});
        });
        auto *tools = menuBar()->addMenu(QStringLiteral("工具"));
        auto *mime = tools->addAction(QStringLiteral("注册 .exe 双击处理器"));
        connect(mime, &QAction::triggered, this, [this] {
            runBackend(registerArguments(), this, [this](const ProcessResult &result) {
                if (result.error.isEmpty())
                    QMessageBox::information(this, QStringLiteral("已注册"),
                                             QString::fromUtf8(result.output).trimmed());
                else
                    QMessageBox::warning(this, QStringLiteral("失败"), result.error);
            });
        });
        auto *reload = tools->addAction(QStringLiteral("刷新"));
        connect(reload, &QAction::triggered, this, [this] { refresh(); });
    }

    void installFile(const QString &file)
    {
        InstallDialog dialog(file, this);
        dialog.exec();
        refresh();
    }

    void refresh()
    {
        runBackend({QStringLiteral("--json"), QStringLiteral("list")}, this,
                   [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                QMessageBox::warning(this, QStringLiteral("失败"), result.error);
                return;
            }
            const QJsonArray apps = result.json().array();
            table->setRowCount(apps.size());
            for (int row = 0; row < apps.size(); ++row) {
                const QJsonObject app = apps.at(row).toObject();
                table->setItem(row, 0, new QTableWidgetItem(value(app, "name")));
                table->setItem(row, 1, new QTableWidgetItem(value(app, "appid")));
                table->setItem(row, 2, new QTableWidgetItem(value(app, "entry")));
            }
        });
    }

private:
    QString selectedApp() const
    {
        const QTableWidgetItem *item = table->item(table->currentRow(), 1);
        return item ? item->text() : QString();
    }

    void appCommand(const QString &command, const QStringList &options = {})
    {
        const QString app = selectedApp();
        if (app.isEmpty())
            return;
        runBackend(QStringList{command, app} + options, this,
                   [this, command](const ProcessResult &result) {
            if (!result.error.isEmpty())
                QMessageBox::warning(this, QStringLiteral("失败"), result.error);
            else if (command == QStringLiteral("uninstall"))
                refresh();
        });
    }

    QTableWidget *table = nullptr;
};

} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("ExeHarbor"));
    QCoreApplication::setApplicationVersion(QStringLiteral(EXEHARBOR_VERSION));
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addPositionalArgument(QStringLiteral("file"), QStringLiteral("Windows 安装文件"),
                                 QStringLiteral("[file]"));
    const QCommandLineOption mime(QStringLiteral("register-mime"), QStringLiteral("注册文件关联"));
    parser.addOption(mime);
    parser.process(app);
    const QStringList files = parser.positionalArguments();
    if (files.size() > 1)
        parser.showHelp(2);
    if (parser.isSet(mime)) {
        const QString program = backendPath();
        if (program.isEmpty()) {
            QTextStream(stderr) << QStringLiteral("找不到安装服务。\n");
            return 2;
        }
        return QProcess::execute(program, registerArguments());
    }
    MainWindow window;
    app.setQuitOnLastWindowClosed(false);
    QTimer::singleShot(0, &window, [&] {
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("status")},
                   &window, [&](const ProcessResult &result) {
            const QJsonValue verified = result.json().object().value("verified");
            if (!result.error.isEmpty() || !verified.isBool()) {
                const QString message = result.error.isEmpty()
                    ? QStringLiteral("安装服务未返回本机 API Key 状态。") : result.error;
                QMessageBox::warning(&window, QStringLiteral("启动失败"), message);
                app.exit(1);
                return;
            }
            if (!verified.toBool()) {
                FirstRunDialog setup(&window);
                if (setup.exec() != QDialog::Accepted) {
                    app.exit(1);
                    return;
                }
            }
            app.setQuitOnLastWindowClosed(true);
            window.show();
            if (files.isEmpty())
                window.refresh();
            else
                window.installFile(QFileInfo(files.first()).absoluteFilePath());
        });
    });
    return app.exec();
}
