#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QClipboard>
#include <QCommandLineParser>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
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
#include <QStatusBar>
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

class ProcessDialog final : public QDialog
{
public:
    ProcessDialog(QString appid, const QString &name, QWidget *parent)
        : QDialog(parent), appid(std::move(appid))
    {
        setWindowTitle(QStringLiteral("%1 的容器进程").arg(name));
        resize(590, 360);
        auto *layout = new QVBoxLayout(this);
        table = new QTableWidget(0, 3, this);
        table->setHorizontalHeaderLabels({QStringLiteral("进程"), QStringLiteral("PID"),
                                          QStringLiteral("操作权限")});
        table->horizontalHeader()->setStretchLastSection(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table);
        status = new QLabel(this);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        close = buttons->button(QDialogButtonBox::Close);
        reload = buttons->addButton(QStringLiteral("刷新进程"), QDialogButtonBox::ActionRole);
        terminate = buttons->addButton(QStringLiteral("结束进程"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(reload, &QPushButton::clicked, this, [this] { refresh(); });
        connect(terminate, &QPushButton::clicked, this, [this] { endProcess(); });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] { updateActions(); });
        refresh();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void updateActions()
    {
        const QTableWidgetItem *item = table->item(table->currentRow(), 0);
        table->setEnabled(!busy);
        reload->setEnabled(!busy);
        close->setEnabled(!busy);
        terminate->setEnabled(!busy && item && item->isSelected() && item->data(Qt::UserRole).toBool());
    }

    void refresh()
    {
        busy = true;
        status->setText(QStringLiteral("正在读取进程…"));
        updateActions();
        runBackend({QStringLiteral("--json"), QStringLiteral("processes"), appid}, this,
                   [this](const ProcessResult &result) {
            busy = false;
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                table->setRowCount(0);
                status->setText(result.error.isEmpty() ? QStringLiteral("进程记录格式无效。") : result.error);
                updateActions();
                return;
            }
            const QJsonArray rows = data.array();
            table->setRowCount(rows.size());
            for (int row = 0; row < rows.size(); ++row) {
                const QJsonObject process = rows.at(row).toObject();
                const bool allowed = process.value(QStringLiteral("terminable")).toBool();
                auto *item = new QTableWidgetItem(value(process, "name"));
                item->setData(Qt::UserRole, allowed);
                table->setItem(row, 0, item);
                table->setItem(row, 1, new QTableWidgetItem(
                    QString::number(process.value(QStringLiteral("pid")).toVariant().toLongLong())));
                table->setItem(row, 2, new QTableWidgetItem(
                    allowed ? QStringLiteral("可结束") : QStringLiteral("受保护")));
            }
            table->clearSelection();
            status->setText(rows.isEmpty() ? QStringLiteral("容器中没有运行的进程。") : QString());
            updateActions();
        });
    }

    void endProcess()
    {
        const int row = table->currentRow();
        const QString image = table->item(row, 0)->text();
        const QString pid = table->item(row, 1)->text();
        if (QMessageBox::question(this, QStringLiteral("结束进程"),
                QStringLiteral("结束 %1（PID %2）？未保存的数据可能丢失。").arg(image, pid))
                != QMessageBox::Yes)
            return;
        busy = true;
        updateActions();
        runBackend({QStringLiteral("terminate"), appid, pid, image, QStringLiteral("--yes")},
                   this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty())
                QMessageBox::warning(this, QStringLiteral("结束进程失败"), result.error);
            refresh();
        });
    }

    const QString appid;
    QTableWidget *table = nullptr;
    QLabel *status = nullptr;
    QPushButton *reload = nullptr;
    QPushButton *terminate = nullptr;
    QPushButton *close = nullptr;
    bool busy = false;
};

class MainWindow final : public QMainWindow
{
public:
    MainWindow()
    {
        setWindowTitle(QStringLiteral("ExeHarbor"));
        resize(960, 540);
        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);
        auto *buttons = new QHBoxLayout;
        layout->addLayout(buttons);
        auto addButton = [central, buttons](const QString &label) {
            auto *button = new QPushButton(label, central);
            buttons->addWidget(button);
            return button;
        };
        open = addButton(QStringLiteral("安装 EXE…"));
        run = addButton(QStringLiteral("启动"));
        folder = addButton(QStringLiteral("打开程序目录"));
        drive = addButton(QStringLiteral("打开 C 盘"));
        processes = addButton(QStringLiteral("查看进程"));
        stop = addButton(QStringLiteral("关闭容器"));
        remove = addButton(QStringLiteral("卸载"));
        buttons->addStretch();
        table = new QTableWidget(0, 4, central);
        table->setHorizontalHeaderLabels({QStringLiteral("名称"), QStringLiteral("容器配置"),
                                          QStringLiteral("容器状态"),
                                          QStringLiteral("程序入口")});
        table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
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
        connect(run, &QPushButton::clicked, this, [this] {
            operate({QStringLiteral("run"), appId(), QStringLiteral("--exact")});
        });
        connect(folder, &QPushButton::clicked, this, [this] { openFolder(true); });
        connect(drive, &QPushButton::clicked, this, [this] { openFolder(false); });
        connect(processes, &QPushButton::clicked, this, [this] {
            ProcessDialog dialog(appId(), value(selectedApp(), "name"), this);
            dialog.exec();
            refresh();
        });
        connect(stop, &QPushButton::clicked, this, [this] {
            const QString name = value(selectedApp(), "name");
            if (QMessageBox::question(this, QStringLiteral("关闭容器"),
                    QStringLiteral("关闭 %1 所在的容器并结束其中所有进程？").arg(name))
                    == QMessageBox::Yes)
                operate({QStringLiteral("stop"), appId(), QStringLiteral("--yes")});
        });
        connect(remove, &QPushButton::clicked, this, [this] { uninstall(); });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] { updateActions(); });
        connect(table, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
            if (run->isEnabled())
                run->click();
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
        closeAll = tools->addAction(QStringLiteral("关闭全部容器"));
        connect(closeAll, &QAction::triggered, this, [this] {
            if (QMessageBox::question(this, QStringLiteral("关闭全部容器"),
                    QStringLiteral("关闭 ExeHarbor 的全部容器并结束其中所有进程？"))
                    == QMessageBox::Yes)
                operate({QStringLiteral("stop"), QStringLiteral("--all"), QStringLiteral("--yes")});
        });
        reload = tools->addAction(QStringLiteral("刷新"));
        connect(reload, &QAction::triggered, this, [this] { refresh(); });
        updateActions();
    }

    void installFile(const QString &file)
    {
        InstallDialog dialog(file, this);
        dialog.exec();
        refresh();
    }

    void refresh()
    {
        if (busy)
            return;
        const QString selected = appId();
        setBusy(true, QStringLiteral("正在读取已安装应用…"));
        runBackend({QStringLiteral("--json"), QStringLiteral("list"), QStringLiteral("--status")},
                   this, [this, selected](const ProcessResult &result) {
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                setBusy(false, QStringLiteral("无法读取应用列表"));
                QMessageBox::warning(this, QStringLiteral("刷新失败"),
                    result.error.isEmpty() ? QStringLiteral("应用列表格式无效。") : result.error);
                return;
            }
            const QJsonArray apps = data.array();
            table->clearContents();
            table->setRowCount(apps.size());
            int selectedRow = -1;
            for (int row = 0; row < apps.size(); ++row) {
                const QJsonObject app = apps.at(row).toObject();
                auto *name = new QTableWidgetItem(value(app, "name"));
                name->setData(Qt::UserRole, app);
                name->setToolTip(value(app, "appid"));
                table->setItem(row, 0, name);
                const QString version = value(app, "win_version");
                const QJsonValue state = app.value(QStringLiteral("container_running"));
                table->setItem(row, 1, new QTableWidgetItem(
                    version.isEmpty() ? QStringLiteral("—") : version + QLatin1Char('-') + value(app, "arch")));
                table->setItem(row, 2, new QTableWidgetItem(!state.isBool() ? QStringLiteral("不可用")
                    : state.toBool() ? QStringLiteral("运行中") : QStringLiteral("已关闭")));
                table->setItem(row, 3, new QTableWidgetItem(value(app, "entry")));
                if (value(app, "appid") == selected)
                    selectedRow = row;
            }
            if (selectedRow >= 0)
                table->selectRow(selectedRow);
            else {
                table->setCurrentItem(nullptr);
                table->clearSelection();
            }
            setBusy(false, apps.isEmpty() ? QStringLiteral("尚未安装应用。") : QString());
        });
    }

protected:
    void closeEvent(QCloseEvent *event) override
    {
        if (busy)
            event->ignore();
        else
            QMainWindow::closeEvent(event);
    }

private:
    QJsonObject selectedApp() const
    {
        const QTableWidgetItem *item = table->item(table->currentRow(), 0);
        return item && item->isSelected() ? item->data(Qt::UserRole).toJsonObject() : QJsonObject();
    }

    QString appId() const { return value(selectedApp(), "appid"); }

    void updateActions()
    {
        const QJsonObject app = selectedApp();
        const bool selected = !busy && !app.isEmpty();
        const bool hasContainer = selected && !value(app, "container_path").isEmpty();
        table->setEnabled(!busy);
        open->setEnabled(!busy);
        run->setEnabled(hasContainer && !value(app, "entry").isEmpty());
        folder->setEnabled(hasContainer && !value(app, "install_dir").isEmpty());
        drive->setEnabled(hasContainer);
        processes->setEnabled(hasContainer);
        stop->setEnabled(hasContainer);
        remove->setEnabled(selected);
        closeAll->setEnabled(!busy);
        reload->setEnabled(!busy);
    }

    void setBusy(bool value, const QString &status = {})
    {
        busy = value;
        statusBar()->showMessage(status);
        updateActions();
    }

    void openFolder(bool appFolder)
    {
        QStringList args{QStringLiteral("open"), appId(), QStringLiteral("--exact")};
        if (appFolder)
            args << QStringLiteral("--app");
        operate(args);
    }

    void uninstall()
    {
        const QJsonObject app = selectedApp();
        const QString id = value(app, "appid");
        QMessageBox confirm(QMessageBox::Question, QStringLiteral("确认卸载"),
                            QStringLiteral("卸载 %1？").arg(value(app, "name")),
                            QMessageBox::NoButton, this);
        auto *purge = new QCheckBox(QStringLiteral("同时删除 Wine 容器及其中的数据"), &confirm);
        purge->setEnabled(app.value(QStringLiteral("can_purge")).toBool());
        confirm.setCheckBox(purge);
        if (!purge->isEnabled() && !value(app, "container_path").isEmpty())
            confirm.setInformativeText(QStringLiteral("此容器仍有其他应用，将保留容器。"));
        auto *apply = confirm.addButton(QStringLiteral("确认卸载"), QMessageBox::AcceptRole);
        auto *cancel = confirm.addButton(QMessageBox::Cancel);
        confirm.setDefaultButton(cancel);
        confirm.exec();
        if (confirm.clickedButton() != apply)
            return;
        QStringList args{QStringLiteral("--json"), QStringLiteral("uninstall"), id, QStringLiteral("--yes")};
        if (purge->isChecked())
            args << QStringLiteral("--purge");
        operate(args, true);
    }

    void operate(const QStringList &args, bool showRemoval = false)
    {
        setBusy(true, QStringLiteral("正在处理…"));
        runBackend(args, this, [this, showRemoval](const ProcessResult &result) {
            setBusy(false);
            if (!result.error.isEmpty()) {
                QMessageBox::warning(this, QStringLiteral("操作失败"), result.error);
            } else if (showRemoval) {
                const QJsonObject report = result.json().object();
                QMessageBox message(QMessageBox::Information, QStringLiteral("卸载完成"),
                    report.value(QStringLiteral("purged")).toBool() ? QStringLiteral("应用和 Wine 容器已删除。")
                        : QStringLiteral("应用已从列表移除。保留项可在卸载详情中查看。"),
                    QMessageBox::Ok, this);
                QStringList details;
                for (const QJsonValue &file : report.value(QStringLiteral("removed")).toArray())
                    details << QStringLiteral("已删除 %1").arg(file.toString());
                for (const QJsonValue &file : report.value(QStringLiteral("missing")).toArray())
                    details << QStringLiteral("不存在 %1").arg(file.toString());
                for (const QJsonValue &item : report.value(QStringLiteral("retained")).toArray()) {
                    const QJsonObject entry = item.toObject();
                    details << QStringLiteral("已保留 %1（%2）").arg(value(entry, "path"), value(entry, "reason"));
                }
                message.setDetailedText(details.join(QLatin1Char('\n')));
                message.exec();
            }
            refresh();
        });
    }

    QTableWidget *table = nullptr;
    QPushButton *open = nullptr;
    QPushButton *run = nullptr;
    QPushButton *folder = nullptr;
    QPushButton *drive = nullptr;
    QPushButton *processes = nullptr;
    QPushButton *stop = nullptr;
    QPushButton *remove = nullptr;
    QAction *closeAll = nullptr;
    QAction *reload = nullptr;
    bool busy = false;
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
