#include "aitaskdialog.h"
#include "installprogress.h"
#include "mainwindow.h"
#include "packagedialog.h"
#include "singleinstance.h"
#include "theme.h"
#include "uninstalldialog.h"
#include "windowutils.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QClipboard>
#include <QComboBox>
#include <QCommandLineParser>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QShortcut>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStatusBar>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <utility>

namespace {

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

struct ProcessResult {
    QByteArray output;
    QString error;
    bool cancelled = false;

    QJsonDocument json() const { return QJsonDocument::fromJson(output); }
};

using Completion = std::function<void(ProcessResult)>;

QProcess *runBackend(const QStringList &arguments, QObject *context, Completion complete,
                     const QByteArray &input = {},bool cancellable=false)
{
    auto *process = new QProcess(context);
    if (cancellable) {
        auto environment=QProcessEnvironment::systemEnvironment();
        environment.insert("EXEHARBOR_CANCELLABLE","1");
        process->setProcessEnvironment(environment);
    }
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
        complete({output,error,code==130 || status==QProcess::CrashExit});
    });
    QObject::connect(process, &QProcess::started, context, [process, input] {
        if (!input.isEmpty())
            process->write(input);
        process->closeWriteChannel();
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

class FirstRunDialog final : public QDialog
{
public:
    explicit FirstRunDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(QStringLiteral("首次启动 · 本机 API Key"));
        resize(460, 150);
        ExeHarborGui::centerOnScreen(this, parent);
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
        ExeHarborTheme::setRole(verify, "primary");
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

class KeyRotationDialog final : public QDialog
{
public:
    explicit KeyRotationDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(QStringLiteral("更换本机 API Key"));
        resize(440, 160);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        auto *label = new QLabel(QStringLiteral("当前本机 API Key"), this);
        oldKey = new QLineEdit(this);
        oldKey->setEchoMode(QLineEdit::Password);
        oldKey->setMaxLength(256);
        label->setBuddy(oldKey);
        layout->addWidget(label);
        layout->addWidget(oldKey);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(QStringLiteral("关闭"), QDialogButtonBox::RejectRole);
        copy = buttons->addButton(QStringLiteral("复制新 Key"), QDialogButtonBox::ActionRole);
        copy->hide();
        rotate = buttons->addButton(QStringLiteral("校验并更换"), QDialogButtonBox::ActionRole);
        rotate->setDefault(true);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &KeyRotationDialog::reject);
        connect(oldKey, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(rotate, &QPushButton::clicked, this, [this, label] { rotateKey(label); });
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(newKey);
            status->setText(QStringLiteral("已复制新 Key。"));
        });
        updateButtons();
        oldKey->setFocus();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void updateButtons()
    {
        oldKey->setEnabled(!busy);
        closeButton->setEnabled(!busy);
        rotate->setEnabled(!busy && !oldKey->text().trimmed().isEmpty());
    }

    void rotateKey(QLabel *label)
    {
        if (!rotate->isEnabled())
            return;
        const QByteArray input = oldKey->text().trimmed().toUtf8() + '\n';
        busy = true;
        status->clear();
        updateButtons();
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("rotate")},
                   this, [this, label](const ProcessResult &result) {
            busy = false;
            const QJsonObject response = result.json().object();
            if (result.error.isEmpty() && response.value(QStringLiteral("rotated")).toBool())
                newKey = value(response, "key");
            if (newKey.isEmpty()) {
                status->setText(result.error.isEmpty()
                    ? QStringLiteral("安装服务未返回新 Key。") : result.error);
                updateButtons();
                oldKey->setFocus();
                oldKey->selectAll();
                return;
            }
            oldKey->clear();
            updateButtons();
            label->hide();
            oldKey->hide();
            rotate->hide();
            copy->show();
            copy->setDefault(true);
            copy->setFocus();
            status->setText(QStringLiteral("本机 API Key 已更换。请复制并保存新 Key。"));
        }, input);
    }

    QLineEdit *oldKey = nullptr;
    QLabel *status = nullptr;
    QPushButton *closeButton = nullptr;
    QPushButton *rotate = nullptr;
    QPushButton *copy = nullptr;
    QString newKey;
    bool busy = false;
};

class WineRuntimeDialog final : public QDialog
{
public:
    explicit WineRuntimeDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(tr("Wine 运行时"));
        resize(540, 140);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        auto *label = new QLabel(tr("Wine 安装目录或 bin/wine"), this);
        layout->addWidget(label);
        auto *row = new QHBoxLayout;
        path = new QLineEdit(this);
        path->setPlaceholderText(tr("留空使用随包 Wine（可用时）"));
        label->setBuddy(path);
        path->setAccessibleName(label->text());
        row->addWidget(path);
        browse = new QPushButton(tr("浏览…"), this);
        row->addWidget(browse);
        layout->addLayout(row);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Close, this);
        auto *useSystem=buttons->addButton(tr("使用系统 Wine"),QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, this, [this] {
            const auto chosen=path->text().trimmed();
            request(chosen.isEmpty()?QStringList{"reset"}:QStringList{"set",chosen});
        });
        connect(useSystem,&QPushButton::clicked,this,[this] { request({"system"}); });
        connect(browse, &QPushButton::clicked, this, [this] {
            const auto selected=QFileDialog::getOpenFileName(this,tr("选择 Wine 的 bin/wine"),path->text());
            if (!selected.isEmpty())
                path->setText(selected);
        });
        request({"status"});
    }

private:
    void request(const QStringList &arguments)
    {
        for (auto *widget : QList<QWidget *>{path,browse,buttons})
            widget->setEnabled(false);
        status->setText(tr("正在检查 Wine…"));
        runBackend(QStringList{"wine-runtime"}+arguments,this,[this](const ProcessResult &result) {
            for (auto *widget : QList<QWidget *>{path,browse,buttons})
                widget->setEnabled(true);
            if (!result.error.isEmpty()) {
                status->setText(result.error);
                return;
            }
            const auto settings=result.json().object();
            path->setText(value(settings,"configured_directory"));
            if (settings["available"]!=true) {
                status->setText(value(settings,"message"));
                return;
            }
            const auto version=value(settings,"version");
            const auto origin=value(settings,"source");
            const auto source=origin=="bundled"?tr("随包 Wine"):origin=="custom"?tr("指定路径"):tr("系统 Wine");
            status->setText(tr("%1 · %2").arg(source,settings["wow64"]==true?tr("%1 · WoW64").arg(version):version));
        });
    }

    QLineEdit *path = nullptr;
    QLabel *status = nullptr;
    QDialogButtonBox *buttons = nullptr;
    QPushButton *browse = nullptr;
};

class AnalysisProviderDialog final : public QDialog
{
public:
    explicit AnalysisProviderDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(QStringLiteral("分析后端"));
        resize(475, 220);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        provider = new QComboBox(this);
        provider->setAccessibleName(QStringLiteral("后端类型"));
        provider->addItems({QStringLiteral("本地分析"), QStringLiteral("远程分析"), QStringLiteral("离线分析")});
        layout->addWidget(provider);
        auto *urlLabel = new QLabel(QStringLiteral("服务根地址"), this);
        url = new QLineEdit(this);
        url->setAccessibleName(urlLabel->text());
        url->setPlaceholderText(QStringLiteral("http://127.0.0.1:8765"));
        url->setMaxLength(512);
        urlLabel->setBuddy(url);
        layout->addWidget(urlLabel);
        layout->addWidget(url);
        auto *tokenLabel = new QLabel(QStringLiteral("远程 API Token"), this);
        token = new QLineEdit(this);
        token->setAccessibleName(tokenLabel->text());
        token->setEchoMode(QLineEdit::Password);
        token->setMaxLength(514);
        tokenLabel->setBuddy(token);
        layout->addWidget(tokenLabel);
        layout->addWidget(token);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(QStringLiteral("关闭"), QDialogButtonBox::RejectRole);
        save = buttons->addButton(QStringLiteral("应用设置"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &AnalysisProviderDialog::reject);
        connect(provider, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { updateActions(); });
        connect(url, &QLineEdit::textChanged, this, [this] { updateActions(); });
        connect(token, &QLineEdit::textChanged, this, [this] { updateActions(); });
        connect(save, &QPushButton::clicked, this, [this] { apply(); });
        request(QStringLiteral("status"));
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void updateActions()
    {
        const bool useRemote = provider->currentIndex() == 1;
        provider->setEnabled(!busy);
        url->setEnabled(!busy && useRemote);
        token->setEnabled(!busy && useRemote);
        closeButton->setEnabled(!busy);
        save->setEnabled(!busy && (!useRemote || (!url->text().trimmed().isEmpty()
                                                 && !token->text().trimmed().isEmpty())));
    }

    void apply()
    {
        if (provider->currentIndex() != 1) {
            request(provider->currentIndex() == 2 ? QStringLiteral("set-offline") : QStringLiteral("set-local"));
            return;
        }
        const QJsonObject values{{QStringLiteral("url"), url->text().trimmed()},
                                 {QStringLiteral("token"), token->text().trimmed()}};
        request(QStringLiteral("set-remote"), QJsonDocument(values).toJson(QJsonDocument::Compact));
    }

    void request(const QString &operation, const QByteArray &input = {})
    {
        busy = true;
        status->setText(operation == QStringLiteral("set-remote")
            ? QStringLiteral("正在检查远程服务与 Token…") : QStringLiteral("正在读取分析设置…"));
        updateActions();
        runBackend({QStringLiteral("--json"), QStringLiteral("analysis-provider"), operation}, this,
                   [this, operation](const ProcessResult &result) {
            busy = false;
            const QJsonObject data = result.json().object();
            const QString mode = value(data, "provider");
            if (!result.error.isEmpty() || (mode != QStringLiteral("local") && mode != QStringLiteral("remote")
                                           && mode != QStringLiteral("offline"))) {
                status->setText(result.error.isEmpty() ? QStringLiteral("分析设置响应无效。") : result.error);
                updateActions();
                if (operation == QStringLiteral("set-remote")) {
                    token->setFocus();
                    token->selectAll();
                }
                return;
            }
            provider->setCurrentIndex(mode == QStringLiteral("remote") ? 1 : mode == QStringLiteral("offline") ? 2 : 0);
            url->setText(value(data, "url"));
            token->clear();
            status->setText(QStringLiteral("当前使用%1。").arg(provider->currentText()));
            updateActions();
            if (operation == QStringLiteral("status"))
                provider->setFocus();
        }, input);
    }

    QComboBox *provider = nullptr;
    QLineEdit *url = nullptr;
    QLineEdit *token = nullptr;
    QLabel *status = nullptr;
    QPushButton *save = nullptr;
    QPushButton *closeButton = nullptr;
    bool busy = false;
};

class InstallDialog final : public QDialog
{
public:
    explicit InstallDialog(QString path,QWidget *parent,bool interactive=false,bool loginRequired=false,
                           QString task={},const QJsonObject &recovery={})
        : QDialog(parent),file(std::move(path)),forceInstaller(interactive),requireLogin(loginRequired),
          recoveryTask(std::move(task)),recoveryContext(recovery)
    {
        setWindowTitle(QStringLiteral("安装 %1").arg(QFileInfo(file).fileName()));
        resize(680, 580);
        setMinimumSize(580, 480);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(18, 16, 18, 16);
        layout->setSpacing(12);
        progress = new InstallProgressWidget(QFileInfo(file).fileName(), this);
        layout->addWidget(progress);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        status->hide();
        layout->addWidget(status);
        optionsCard = new QGroupBox(QStringLiteral("安装选项"), this);
        auto *optLayout = new QVBoxLayout(optionsCard);
        optLayout->setSpacing(8);
        localPanel = new QWidget(optionsCard);
        auto *localLayout = new QVBoxLayout(localPanel);
        localLayout->setContentsMargins(0, 4, 0, 0);
        auto *localButtons = new QHBoxLayout;
        addLocal = new QPushButton(QStringLiteral("添加本地依赖…"), localPanel);
        addRemote = new QPushButton(QStringLiteral("从服务下载依赖…"), localPanel);
        addRemote->hide();
        editLocal = new QPushButton(QStringLiteral("设置安装参数…"), localPanel);
        removeLocal = new QPushButton(QStringLiteral("移除依赖"), localPanel);
        localButtons->addWidget(addLocal);
        localButtons->addWidget(addRemote);
        localButtons->addWidget(editLocal);
        localButtons->addWidget(removeLocal);
        localButtons->addStretch();
        localLayout->addLayout(localButtons);
        localList = new QListWidget(localPanel);
        localList->setAccessibleName(QStringLiteral("本地依赖清单"));
        localList->setMaximumHeight(94);
        localList->hide();
        localLayout->addWidget(localList);
        dependencies = new QCheckBox(QStringLiteral("自动安装检测到的运行库（Winetricks / Wine Mono）"), optionsCard);
        const auto runtimes=recoveryContext["runtime_repairs"].toArray();
        if (!runtimes.isEmpty()) {
            QStringList names;
            for (const auto &entry : runtimes)
                names.append(entry.toString());
            dependencies->setText(QStringLiteral("使用原任务补齐的离线运行库（%1）").arg(names.join(", ")));
        }
        dependencies->setChecked(true);
        optLayout->addWidget(dependencies);
        trial = new QCheckBox(QStringLiteral("先在独立 Wine 沙箱中试装验证（推荐）"), optionsCard);
        trial->setEnabled(false);
        optLayout->addWidget(trial);
        remoteTrial = new QCheckBox(QStringLiteral("使用服务端试装并申请放行"), optionsCard);
        remoteTrial->hide();
        optLayout->addWidget(remoteTrial);
        autoWizard = new QCheckBox(QStringLiteral("自动操作安装向导（协议和安装选项由你确认）"), optionsCard);
        autoWizard->setChecked(forceInstaller);
        optLayout->addWidget(autoWizard);
        launch = new QCheckBox(requireLogin ? QStringLiteral("安装后启动并验证登录输入框")
                                           : QStringLiteral("安装完成后自动启动"), optionsCard);
        launch->setChecked(true);
        optLayout->addWidget(launch);
        optLayout->addWidget(localPanel);
        layout->addWidget(optionsCard);

        auto *detailToggleRow = new QHBoxLayout;
        toggleDetailsBtn = new QPushButton(QStringLiteral("查看详细分析计划 ▸"), this);
        ExeHarborTheme::setRole(toggleDetailsBtn, "ghost");
        detailToggleRow->addWidget(toggleDetailsBtn);
        detailToggleRow->addStretch();
        layout->addLayout(detailToggleRow);

        details = new QPlainTextEdit(this);
        details->setReadOnly(true);
        details->setAccessibleName(QStringLiteral("安装计划"));
        details->setMaximumHeight(150);
        details->hide();
        layout->addWidget(details, 1);
        connect(toggleDetailsBtn, &QPushButton::clicked, this, [this] {
            const bool showNow = !details->isVisible();
            details->setVisible(showNow);
            toggleDetailsBtn->setText(showNow ? QStringLiteral("收起详细分析计划 ▾")
                                              : QStringLiteral("查看详细分析计划 ▸"));
        });

        stageTimer = new QTimer(this);
        stageTimer->setInterval(3500);
        connect(stageTimer, &QTimer::timeout, this, [this] { advanceSimulatedInstallPhase(); });

        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        action = buttons->addButton(QStringLiteral("开始安装"), QDialogButtonBox::ActionRole);
        ExeHarborTheme::setRole(action, "primary");
        action->setDefault(true);
        cancelButton = buttons->button(QDialogButtonBox::Cancel);
        cancelButton->setText(QStringLiteral("取消"));
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &InstallDialog::reject);
        connect(addLocal, &QPushButton::clicked, this, [this] { addLocalFiles(); });
        connect(addRemote, &QPushButton::clicked, this, [this] { downloadDependency(); });
        connect(editLocal, &QPushButton::clicked, this, [this] { editArguments(); });
        connect(removeLocal, &QPushButton::clicked, this, [this] {
            custom.removeAt(localList->currentRow());
            refreshLocalList();
        });
        connect(localList, &QListWidget::currentRowChanged, this, [this] { updateActions(); });
        connect(dependencies, &QCheckBox::toggled, this, [this] { updateActions(); });
        connect(autoWizard,&QCheckBox::toggled,this,[this] { updateActions(); });
        connect(remoteTrial, &QCheckBox::toggled, this, [this](bool checked) {
            if (checked)
                trial->setChecked(false);
            updateActions();
        });
        connect(trial, &QCheckBox::clicked, this, [this](bool checked) {
            if (checked)
                remoteTrial->setChecked(false);
        });
        connect(action, &QPushButton::clicked, this, [this] {
            if (prepared.isEmpty())
                prepare();
            else
                install();
        });
        updateActions();
        QTimer::singleShot(0, this, [this] { prepare(); });
    }

    ~InstallDialog() override
    {
        if (active) {
            active->disconnect(this);
            if (active->state() != QProcess::NotRunning) {
                active->terminate();
                active->waitForFinished(1500);
            }
            active = nullptr;
        }
    }

    void reject() override
    {
        if (!busy) {
            QDialog::reject();
        } else if (active && !cancelling) {
            cancelling=true;
            cancelButton->setEnabled(false);
            stageTimer->stop();
            progress->finishCancelled(QStringLiteral("正在取消安装并回滚容器…"));
            status->setText(tr("正在取消安装。程序会清理本次任务的文件或回滚容器。"));
            if (active->state()==QProcess::Running)
                active->terminate();
        }
    }

private:
    void runInstallationStep(const QStringList &arguments, Completion complete, const QByteArray &input = {})
    {
        active=runBackend(arguments,this,[this,complete](const ProcessResult &result) {
            active=nullptr;
            if (cancelling && result.cancelled) {
                QDialog::reject();
                return;
            }
            cancelling=false;
            cancelButton->setEnabled(true);
            complete(result);
        },input,true);
        connect(active,&QProcess::started,this,[this] {
            if (cancelling && active) active->terminate();
        });
    }

    void setBusy(bool running, const QString &message)
    {
        busy = running;
        status->setText(message);
        action->setEnabled(!running);
        updateActions();
    }

    static bool interactiveDependency(const QJsonObject &entry)
    {
        return value(entry, "kind") != QStringLiteral("dll")
            && entry.value(QStringLiteral("args")).toArray().isEmpty();
    }

    void updateActions()
    {
        const QJsonObject plan = prepared.value(QStringLiteral("plan")).toObject();
        const bool editable = !busy && !plan.isEmpty()
            && !plan.value(QStringLiteral("needs_extraction")).toBool();
        const int row = localList->currentRow();
        addLocal->setEnabled(editable);
        addRemote->setVisible(prepared.value(QStringLiteral("remote_capabilities")).toArray().contains(
            QJsonValue(QStringLiteral("artifacts:download"))));
        addRemote->setEnabled(editable);
        localList->setEnabled(editable);
        removeLocal->setEnabled(editable && row >= 0);
        editLocal->setEnabled(editable && row >= 0
            && value(custom.at(row).toObject(), "kind") != QStringLiteral("dll"));
        const bool interactive = std::any_of(custom.begin(), custom.end(), [](const QJsonValue &item) {
            return interactiveDependency(item.toObject());
        });
        const bool canUseWizard = !plan.isEmpty() && (forceInstaller || plan["kind"]=="installer");
        const bool useWizard = forceInstaller || (canUseWizard && autoWizard->isChecked());
        autoWizard->setVisible(canUseWizard);
        autoWizard->setEnabled(editable);
        if (useWizard)
            trial->setChecked(false);
        trial->setEnabled(!busy && trialAvailable && !interactive && !useWizard);
        trial->setText(trialAvailable && interactive
            ? QStringLiteral("交互运行库将在正式安装时运行，跳过试装")
            : QStringLiteral("先在独立 Wine 沙箱中试装验证（推荐）"));
        dependencies->setEnabled(!busy && recoveryContext["runtime_repairs"].toArray().isEmpty()
            && value(prepared, "analysis_provider") != QStringLiteral("offline"));
        const bool supportsRemoteTrial = prepared.value(QStringLiteral("remote_capabilities")).toArray()
            .contains(QJsonValue(QStringLiteral("trial:approved-installers")));
        const QJsonArray detected = plan.value(QStringLiteral("dependencies")).toArray();
        const bool runsVerbs = dependencies->isChecked()
            && std::any_of(detected.begin(), detected.end(), [](const QJsonValue &item) {
                return value(item.toObject(), "source") == QStringLiteral("winetricks");
            });
        const bool canRunRemote = supportsRemoteTrial && trialAvailable && custom.isEmpty() && !runsVerbs && !useWizard;
        if (!canRunRemote)
            remoteTrial->setChecked(false);
        remoteTrial->setVisible(supportsRemoteTrial && trialAvailable);
        remoteTrial->setEnabled(!busy && canRunRemote);
        launch->setEnabled(!busy && !requireLogin && recoveryTask.isEmpty() && !recoveryContext.contains("expected_state"));
    }

    static QString argumentText(const QJsonObject &entry)
    {
        QStringList lines;
        for (const QJsonValue &arg : entry.value(QStringLiteral("args")).toArray())
            lines << arg.toString();
        return lines.join(QLatin1Char('\n'));
    }

    void refreshLocalList(int selected = -1)
    {
        localList->clear();
        for (const QJsonValue &item : custom) {
            const QJsonObject entry = item.toObject();
            const QString kind = value(entry, "kind");
            const QString arch = value(entry, "arch") == QStringLiteral("unknown")
                ? QStringLiteral("由安装器判断") : value(entry, "arch");
            const QString mode = kind == QStringLiteral("dll") ? QStringLiteral("复制到程序目录")
                : interactiveDependency(entry) ? QStringLiteral("交互安装") : QStringLiteral("带参数运行");
            auto *row = new QListWidgetItem(QStringLiteral("%1  [%2 · %3 · %4]")
                .arg(value(entry, "name"), kind.toUpper(), arch, mode), localList);
            row->setToolTip(QStringLiteral("%1\nSHA-256 %2\n%3")
                .arg(value(entry, "path"), value(entry, "sha256"), argumentText(entry)));
        }
        localList->setVisible(!custom.isEmpty());
        localList->setCurrentRow(selected);
        updateActions();
    }

    void addLocalFiles()
    {
        const QStringList files = QFileDialog::getOpenFileNames(this,
            QStringLiteral("选择本地 DLL 或运行库安装包"), QFileInfo(file).absolutePath(),
            QStringLiteral("Windows 依赖 (*.dll *.DLL *.exe *.EXE *.msi *.MSI)"));
        if (files.isEmpty())
            return;
        const QString previousStatus = status->text();
        setBusy(true, QStringLiteral("正在读取本地依赖和 SHA-256…"));
        runInstallationStep(QStringList{QStringLiteral("--json"), QStringLiteral("inspect-dependencies"),
                                       QStringLiteral("--")} + files,
                   [this, previousStatus](const ProcessResult &result) {
            setBusy(false, previousStatus);
            if (!result.error.isEmpty() || !result.json().isArray()) {
                QMessageBox::warning(this, QStringLiteral("无法添加本地依赖"),
                    result.error.isEmpty() ? QStringLiteral("依赖信息格式无效。") : result.error);
                return;
            }
            addDependencies(result.json().array());
        });
    }

    void downloadDependency()
    {
        bool accepted = false;
        const QString url = value(prepared, "remote_url");
        const QString sha = QInputDialog::getText(this, QStringLiteral("下载远程依赖"),
            QStringLiteral("从 %1 下载。请输入服务器管理员提供的制品 SHA-256。").arg(url),
            QLineEdit::Normal, {}, &accepted).trimmed().toLower();
        if (!accepted || sha.isEmpty())
            return;
        const QString previousStatus = status->text();
        setBusy(true, QStringLiteral("正在下载并校验依赖…"));
        runInstallationStep({QStringLiteral("--json"), QStringLiteral("remote-artifact"), QStringLiteral("download"),
                             QStringLiteral("--expected-url"), url, QStringLiteral("--"), sha},
                   [this, previousStatus](const ProcessResult &result) {
            setBusy(false, previousStatus);
            if (!result.error.isEmpty() || !result.json().isObject()) {
                QMessageBox::warning(this, QStringLiteral("无法下载依赖"),
                    result.error.isEmpty() ? QStringLiteral("依赖信息格式无效。") : result.error);
                return;
            }
            addDependencies(QJsonArray{result.json().object()});
        });
    }

    void addDependencies(const QJsonArray &items)
    {
            QJsonArray pending = custom;
            for (const QJsonValue &item : items) {
                const QJsonObject entry = item.toObject();
                const bool dll = value(entry, "kind") == QStringLiteral("dll");
                const QString arch = value(entry, "arch");
                QString target = value(prepared.value(QStringLiteral("plan")).toObject(), "arch");
                if (target == QStringLiteral("unknown") || target.isEmpty())
                    target = QStringLiteral("x64");
                if ((dll && arch != target) || (arch == QStringLiteral("x64") && target == QStringLiteral("x86"))) {
                    QMessageBox::warning(this, QStringLiteral("无法添加本地依赖"),
                        QStringLiteral("%1 的架构 %2 与目标容器 %3 不兼容。")
                            .arg(value(entry, "name"), arch, target));
                    return;
                }
                const bool duplicate = std::any_of(pending.begin(), pending.end(), [&](const QJsonValue &old) {
                    const QJsonObject other = old.toObject();
                    if (dll)
                        return value(other, "kind") == QStringLiteral("dll")
                            && value(other, "name").compare(value(entry, "name"), Qt::CaseInsensitive) == 0;
                    return value(other, "sha256") == value(entry, "sha256");
                });
                if (duplicate || pending.size() >= 32) {
                    QMessageBox::warning(this, QStringLiteral("无法添加本地依赖"),
                        duplicate ? QStringLiteral("依赖重复或 DLL 同名：%1").arg(value(entry, "name"))
                                  : QStringLiteral("最多可以添加 32 个本地依赖。"));
                    return;
                }
                pending.append(item);
            }
            const int firstAdded = custom.size();
            custom = pending;
            refreshLocalList(firstAdded);
    }

    void editArguments()
    {
        const int row = localList->currentRow();
        QJsonObject entry = custom.at(row).toObject();
        bool accepted = false;
        const QString text = QInputDialog::getMultiLineText(this, QStringLiteral("运行库安装参数"),
            QStringLiteral("每行一个参数。留空时运行安装程序的交互界面。"), argumentText(entry), &accepted);
        if (!accepted)
            return;
        QJsonArray args;
        for (const QString &line : text.split(QLatin1Char('\n'))) {
            if (!line.isEmpty())
                args.append(line);
        }
        entry.insert(QStringLiteral("args"), args);
        custom.replace(row, entry);
        refreshLocalList(row);
    }

    bool confirmLocalDependencies()
    {
        QDialog confirm(this);
        confirm.setWindowTitle(QStringLiteral("确认本地依赖"));
        confirm.resize(650, 430);
        auto *layout = new QVBoxLayout(&confirm);
        auto *label = new QLabel(QStringLiteral(
            "运行库先在当前应用的 Wine 容器中执行，DLL 随后复制到程序目录。请核对文件和参数。"), &confirm);
        label->setWordWrap(true);
        layout->addWidget(label);
        auto *review = new QPlainTextEdit(&confirm);
        review->setReadOnly(true);
        QStringList entries;
        for (bool dll : {false, true}) {
            for (const QJsonValue &item : custom) {
                const QJsonObject dep = item.toObject();
                if ((value(dep, "kind") == QStringLiteral("dll")) != dll)
                    continue;
                const QString mode = dll ? QStringLiteral("DLL")
                    : value(dep, "kind").toUpper() + (interactiveDependency(dep)
                          ? QStringLiteral("（交互运行）") : QStringLiteral("（带参数运行）"));
                const QString parameters = QString::fromUtf8(
                    QJsonDocument(dep.value(QStringLiteral("args")).toArray()).toJson(QJsonDocument::Compact));
                entries << QStringLiteral("%1  %2\n架构 %3  SHA-256 %4\n参数 %5").arg(
                    mode, value(dep, "path"), value(dep, "arch"), value(dep, "sha256"), parameters);
            }
        }
        review->setPlainText(entries.join(QStringLiteral("\n\n")));
        layout->addWidget(review);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, &confirm);
        auto *apply = buttons->addButton(QStringLiteral("确认安装"), QDialogButtonBox::AcceptRole);
        buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
        connect(apply, &QPushButton::clicked, &confirm, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &confirm, &QDialog::reject);
        layout->addWidget(buttons);
        return confirm.exec() == QDialog::Accepted;
    }

    void showFailure(const QString &message)
    {
        stageTimer->stop();
        setBusy(false, QStringLiteral("操作失败"));
        progress->finishError(QStringLiteral("安装未能完成"), message.section('\n', 0, 0));
        action->setText(QStringLiteral("重试"));
        QMessageBox::warning(this, QStringLiteral("失败"), message);
    }

    void advanceSimulatedInstallPhase()
    {
        ++installPhaseTick;
        if (installUsesPreinstall) {
            if (installPhaseTick == 2)
                progress->setStage(InstallProgressWidget::Preinstalling,
                                   QStringLiteral("正在隔离沙箱中执行静默预安装并检测程序入口…"));
            else if (installPhaseTick == 7)
                progress->setStage(InstallProgressWidget::Installing,
                                   QStringLiteral("预安装校验通过，正在写入受管 Wine 容器…"));
            else if (installPhaseTick == 11)
                progress->setStage(InstallProgressWidget::Finalizing,
                                   QStringLiteral("正在提取高清图标并创建桌面快捷方式…"));
        } else {
            if (installPhaseTick == 2)
                progress->setStage(InstallProgressWidget::Installing,
                                   QStringLiteral("正在将 Windows 程序安装至受管容器…"));
            else if (installPhaseTick == 6)
                progress->setStage(InstallProgressWidget::Finalizing,
                                   QStringLiteral("正在提取高清图标并创建桌面快捷方式…"));
        }
    }

    void prepare(const QStringList &options = {QStringLiteral("--offer-remote")})
    {
        setBusy(true, QStringLiteral("正在分析安装文件…"));
        progress->setStage(InstallProgressWidget::Analyzing,
                           QStringLiteral("正在分析安装程序、检测框架与匹配本地指纹库…"));
        QStringList arguments{QStringLiteral("--json"), QStringLiteral("prepare")};
        arguments << options << QStringLiteral("--") << file;
        runInstallationStep(arguments, [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                showFailure(result.error);
                return;
            }
            const QJsonObject response = result.json().object();
            const QString sha = value(response, "sha256");
            if (sha.isEmpty()) {
                prepared = {};
                showFailure(QStringLiteral("安装服务未返回有效的文件指纹。"));
                return;
            }

            const QJsonObject offer = response.value(QStringLiteral("remote_offer")).toObject();
            if (!offer.isEmpty()) {
                confirmRemoteAnalysis(offer, sha);
                return;
            }
            prepared = response;
            if (value(prepared, "analysis_provider") == QStringLiteral("offline"))
                dependencies->setChecked(false);
            if (value(prepared, "hit") == QStringLiteral("installed")) {
                setBusy(false, QStringLiteral("该文件已安装：") + value(prepared, "name"));
                progress->finishSuccess(QStringLiteral("该程序已安装 · 可直接启动"),
                                        value(prepared.value(QStringLiteral("app")).toObject(), "entry"));
                details->setPlainText(value(prepared.value(QStringLiteral("app")).toObject(), "entry"));
                details->setMaximumHeight(80);
                optionsCard->hide();
                action->setText(QStringLiteral("立即启动"));
                resize(620, 290);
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
            trialAvailable = value(plan, "kind") == QStringLiteral("installer") && !silent.isEmpty();
            trial->setChecked(trialAvailable);
            const QString dependencyNames = notes.isEmpty() ? QStringLiteral("无需额外运行库") : notes.join(", ");
            const QString mode = value(plan, "backend");
            const auto environment=recoveryContext.isEmpty()?plan:recoveryContext;
            QString text = QStringLiteral("文件：%1\nSHA-256：%2\n分析：%3 / %4\n"
                                          "容器：%5-%6\n安装器：%7\n依赖：%8")
                               .arg(file, value(prepared, "sha256"), mode, value(prepared, "hit"),
                                    value(environment, "win_version"), value(environment, "arch"),
                                    value(plan, "installer"), dependencyNames);
            if (!value(recoveryContext,"ready_window").isEmpty())
                text += QStringLiteral("\n验收窗口：%1").arg(value(recoveryContext,"ready_window"));
            const QString analysisId = value(plan, "analysis_id");
            if (!analysisId.isEmpty())
                text += QStringLiteral("\n远程分析编号：%1").arg(analysisId);
            if (plan.contains(QStringLiteral("fingerprint_id")))
                text += QStringLiteral("\n共享指纹编号：%1").arg(
                    plan.value(QStringLiteral("fingerprint_id")).toVariant().toLongLong());
            for (const QJsonValue &note : plan.value(QStringLiteral("notes")).toArray())
                text += QStringLiteral("\n") + note.toString();
            details->setPlainText(text);
            const QString notice = value(response, "analysis_notice");
            const QString envSummary = QStringLiteral("目标环境：%1-%2 · 安装器：%3 · 依赖：%4")
                .arg(value(environment, "win_version"), value(environment, "arch"),
                     value(plan, "installer"), dependencyNames);
            setBusy(false, notice.isEmpty() ? QStringLiteral("分析完成，请确认安装计划") : notice);
            progress->pauseWaiting(QStringLiteral("分析完成"),
                                   notice.isEmpty() ? QStringLiteral("分析完成，点击“开始安装”继续") : notice,
                                   envSummary, 24, 1);
            action->setText(QStringLiteral("开始安装"));
        });
    }

    void confirmRemoteAnalysis(const QJsonObject &offer, const QString &sha)
    {
        const QString url = value(offer, "url");
        const qlonglong size = offer.value(QStringLiteral("size")).toVariant().toLongLong();
        const int retention = offer.value(QStringLiteral("retention_seconds")).toInt();
        QMessageBox confirmation(QMessageBox::Question, QStringLiteral("授权远程特征分析"), {}, {}, this);
        confirmation.setTextFormat(Qt::PlainText);
        confirmation.setText(QStringLiteral("向 %1 发送此文件的分析特征？").arg(url));
        confirmation.setInformativeText(QStringLiteral("原文件大小 %1 字节。发送 SHA-256、结构指纹、类型和 DLL 名称，用于依赖分析。原文件留在本机。\n%2")
            .arg(size).arg(retention > 0 ? QStringLiteral("服务声明特征保留 %1 秒。").arg(retention)
                                         : QStringLiteral("服务声明请求完成后不保留特征。")));
        auto *send = confirmation.addButton(QStringLiteral("发送特征"), QMessageBox::AcceptRole);
        auto *local = confirmation.addButton(QStringLiteral("仅本地分析"), QMessageBox::RejectRole);
        confirmation.setDefaultButton(local);
        confirmation.setEscapeButton(local);
        confirmation.exec();
        QStringList options{QStringLiteral("--expected-sha"), sha};
        if (confirmation.clickedButton() == send)
            options << QStringLiteral("--remote-url") << url;
        prepare(options);
    }

    void install()
    {
        if (value(prepared, "hit") == QStringLiteral("installed") && recoveryTask.isEmpty()
                && !recoveryContext.contains("expected_state")) {
            setBusy(true, QStringLiteral("正在启动…"));
            QStringList args{QStringLiteral("run"),value(prepared,"appid")};
            if (requireLogin)
                args << QStringLiteral("--require-login");
            runInstallationStep(args,
                       [this](const ProcessResult &result) {
                busy = false;
                if (result.error.isEmpty())
                    accept();
                else
                    showFailure(result.error);
            });
            return;
        }
        if (!custom.isEmpty() && !confirmLocalDependencies())
            return;
        if (remoteTrial->isChecked()) {
            QMessageBox approval(QMessageBox::Question, QStringLiteral("确认服务端试装"), {},
                                 QMessageBox::Yes | QMessageBox::No, this);
            approval.setTextFormat(Qt::PlainText);
            approval.setText(QStringLiteral("向 %1 发送文件摘要和 Wine 环境，试装管理员已登记的同一安装器？")
                                 .arg(value(prepared, "remote_url")));
            approval.setDefaultButton(QMessageBox::No);
            if (approval.exec() != QMessageBox::Yes)
                return;
        }
        QStringList args{QStringLiteral("--json"), QStringLiteral("install"), QStringLiteral("--yes"),
                         QStringLiteral("--expected-sha"), value(prepared, "sha256")};
        const qlonglong planId = prepared.value(QStringLiteral("plan_id")).toVariant().toLongLong();
        if (planId > 0)
            args << QStringLiteral("--reviewed-plan") << QString::number(planId);
        QByteArray input;
        if (!custom.isEmpty()) {
            args << QStringLiteral("--local-dependencies-stdin");
            input = QJsonDocument(custom).toJson(QJsonDocument::Compact);
        }
        if (!dependencies->isChecked())
            args << QStringLiteral("--no-deps");
        const auto expected=value(recoveryContext,"expected_state");
        if (expected=="service" || expected=="component")
            args << QStringLiteral("--expected-state") << expected;
        if (!recoveryTask.isEmpty())
            args << QStringLiteral("--recovery-task") << recoveryTask;
        const bool automate = autoWizard->isVisible() && autoWizard->isChecked();
        if (trial->isChecked() && !forceInstaller && !automate)
            args << QStringLiteral("--preinstall");
        if (remoteTrial->isChecked())
            args << QStringLiteral("--remote-trial-url") << value(prepared, "remote_url");
        if (!launch->isChecked())
            args << QStringLiteral("--no-launch");
        if (requireLogin)
            args << QStringLiteral("--require-login");
        if (forceInstaller || automate)
            args << QStringLiteral("--interactive") << QStringLiteral("--force-installer");
        else if (value(prepared.value(QStringLiteral("plan")).toObject(), "silent_args").isEmpty())
            args << QStringLiteral("--interactive");
        if (automate)
            args << QStringLiteral("--auto-wizard");
        args << QStringLiteral("--") << file;
        installUsesPreinstall = trial->isChecked() && !forceInstaller && !automate;
        installPhaseTick = 0;
        setBusy(true, automate
            ? QStringLiteral("正在自动操作安装向导。需要确认协议或选项时，请在 Windows 安装窗口操作。")
            : QStringLiteral("正在试装或安装 Windows 程序…"));
        progress->setStage(InstallProgressWidget::PreparingEnv,
                           automate ? QStringLiteral("正在启动安装向导，请留意弹出的 Windows 安装窗口…")
                                    : QStringLiteral("正在准备 Wine 容器、中文字体与运行库环境…"));
        stageTimer->start();
        runInstallationStep(args, [this](const ProcessResult &result) {
            stageTimer->stop();
            if (!result.error.isEmpty()) {
                showFailure(result.error);
                return;
            }
            const QJsonObject installed = result.json().object();
            if (installed["status"]=="installed-component" && installed["component_verified"]==true) {
                progress->finishSuccess(QStringLiteral("组件安装完成"),
                                        installed["readiness"].toObject()["product_name"].toString());
                showInstalled(QStringLiteral("组件已安装。已验证 %1 的产品登记及文件。")
                              .arg(installed["readiness"].toObject()["product_name"].toString()));
                return;
            }
            const QString entry = value(installed, "entry");
            if (entry.isEmpty()) {
                showFailure(QStringLiteral("安装服务未返回有效的程序入口。"));
                return;
            }
            progress->finishSuccess(QStringLiteral("安装完成 · %1 已就绪").arg(value(installed, "name")), entry);
            QString message = QStringLiteral("已安装 %1\n%2").arg(value(installed, "name"), entry);
            const QJsonArray results = installed.value(QStringLiteral("deps")).toObject()
                .value(QStringLiteral("custom")).toArray();
            for (const QJsonValue &item : results) {
                const QJsonObject dep = item.toObject();
                const QString outcome = value(dep, "status");
                const QString label = outcome == QStringLiteral("copied") ? QStringLiteral("已复制")
                    : outcome == QStringLiteral("reused") ? QStringLiteral("已复用") : QStringLiteral("安装成功");
                message += QStringLiteral("\n%1：%2").arg(value(dep, "name"), label);
            }
            for (const QJsonValue &note : installed.value(QStringLiteral("notes")).toArray())
                message += QStringLiteral("\n") + note.toString();
            showInstalled(message);
        }, input);
    }

    void showInstalled(const QString &message)
    {
        busy = false;
        const qlonglong planId = prepared.value(QStringLiteral("plan_id")).toVariant().toLongLong();
        if (planId <= 0 || !prepared.value(QStringLiteral("remote_capabilities")).toArray().contains(
                QJsonValue(QStringLiteral("fingerprints:install")))) {
            QMessageBox::information(this, QStringLiteral("完成"), message);
            accept();
            return;
        }
        QMessageBox complete(QMessageBox::Information, QStringLiteral("完成"), message, QMessageBox::Ok, this);
        complete.setTextFormat(Qt::PlainText);
        const QString url = value(prepared, "remote_url");
        complete.setInformativeText(QStringLiteral("可以向 %1 共享安装指纹、运行环境和依赖摘要。").arg(url));
        auto *share = complete.addButton(QStringLiteral("共享安装指纹"), QMessageBox::ActionRole);
        complete.exec();
        if (complete.clickedButton() != share) {
            accept();
            return;
        }
        setBusy(true, QStringLiteral("正在共享安装指纹…"));
        runInstallationStep({QStringLiteral("publish-fingerprint"), QStringLiteral("--reviewed-plan"), QString::number(planId),
                             QStringLiteral("--expected-url"), url, QStringLiteral("--"), file},
                   [this](const ProcessResult &result) {
            busy = false;
            if (result.error.isEmpty())
                QMessageBox::information(this, QStringLiteral("已共享"), QStringLiteral("安装指纹已保存到服务。"));
            else
                QMessageBox::warning(this, QStringLiteral("共享失败"), result.error);
            accept();
        });
    }

    const QString file;
    const bool forceInstaller;
    const bool requireLogin;
    const QString recoveryTask;
    const QJsonObject recoveryContext;
    QJsonObject prepared;
    QJsonArray custom;
    bool busy = false;
    bool trialAvailable = false;
    bool cancelling = false;
    bool installUsesPreinstall = false;
    int installPhaseTick = 0;
    QProcess *active = nullptr;
    InstallProgressWidget *progress = nullptr;
    QGroupBox *optionsCard = nullptr;
    QPushButton *toggleDetailsBtn = nullptr;
    QTimer *stageTimer = nullptr;
    QLabel *status = nullptr;
    QPlainTextEdit *details = nullptr;
    QWidget *localPanel = nullptr;
    QListWidget *localList = nullptr;
    QPushButton *addLocal = nullptr;
    QPushButton *addRemote = nullptr;
    QPushButton *editLocal = nullptr;
    QPushButton *removeLocal = nullptr;
    QCheckBox *dependencies = nullptr;
    QCheckBox *trial = nullptr;
    QCheckBox *remoteTrial = nullptr;
    QCheckBox *autoWizard = nullptr;
    QCheckBox *launch = nullptr;
    QPushButton *action = nullptr;
    QPushButton *cancelButton = nullptr;
};

class ProcessDialog final : public QDialog
{
public:
    ProcessDialog(QString appid, const QString &name, QWidget *parent)
        : QDialog(parent), appid(std::move(appid))
    {
        setWindowTitle(QStringLiteral("%1 的容器进程").arg(name));
        resize(590, 360);
        ExeHarborGui::centerOnScreen(this, parent);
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

class AuditDialog final : public QDialog
{
public:
    explicit AuditDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(QStringLiteral("审计与日志"));
        resize(850, 560);
        setMinimumSize(680, 420);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        table = new QTableWidget(0, 4, this);
        table->setHorizontalHeaderLabels({QStringLiteral("时间"), QStringLiteral("操作"),
                                          QStringLiteral("目标"), QStringLiteral("结果")});
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table, 2);
        detail = new QPlainTextEdit(this);
        detail->setReadOnly(true);
        detail->setAccessibleName(QStringLiteral("所选记录详情"));
        layout->addWidget(detail, 1);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(QStringLiteral("关闭"), QDialogButtonBox::RejectRole);
        reload = buttons->addButton(QStringLiteral("刷新记录"), QDialogButtonBox::ActionRole);
        exportButton = buttons->addButton(QStringLiteral("导出日志 ZIP…"), QDialogButtonBox::ActionRole);
        exportDialogue = buttons->addButton(QStringLiteral("导出 AI 对话…"), QDialogButtonBox::ActionRole);
        exportData = buttons->addButton(QStringLiteral("导出本机数据…"),QDialogButtonBox::ActionRole);
        importData = buttons->addButton(QStringLiteral("导入本机数据…"),QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &AuditDialog::reject);
        connect(reload, &QPushButton::clicked, this, [this] { refresh(); });
        connect(exportButton, &QPushButton::clicked, this, [this] { exportLogs(); });
        connect(exportData,&QPushButton::clicked,this,[this] { transferData(false); });
        connect(importData,&QPushButton::clicked,this,[this] { transferData(true); });
        connect(exportDialogue, &QPushButton::clicked, this, [this] {
            const auto task=selectedTask();
            if (!task.isEmpty())
                showAiTaskExport(this,backendPath(),task);
        });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] {
            const QTableWidgetItem *item = table->item(table->currentRow(), 0);
            detail->setPlainText(item && item->isSelected() ? item->data(Qt::UserRole).toString() : QString());
            exportDialogue->setEnabled(!busy && !selectedTask().isEmpty());
        });
        refresh();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    QString selectedTask() const
    {
        const auto row=table->currentRow();
        const auto *action=table->item(row,1);
        const auto *target=table->item(row,2);
        if (action && target && action->isSelected() && action->text().startsWith(QStringLiteral("ai.task.")))
            return target->text();
        return {};
    }

    void setBusy(bool running, const QString &message)
    {
        busy = running;
        status->setText(message);
        reload->setEnabled(!busy);
        exportButton->setEnabled(!busy);
        exportData->setEnabled(!busy);
        importData->setEnabled(!busy);
        exportDialogue->setEnabled(!busy && !selectedTask().isEmpty());
        closeButton->setEnabled(!busy);
    }

    void refresh()
    {
        setBusy(true, QStringLiteral("正在读取审计记录…"));
        runBackend({QStringLiteral("--json"), QStringLiteral("audit")}, this,
                   [this](const ProcessResult &result) {
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                setBusy(false, result.error.isEmpty() ? QStringLiteral("审计记录格式无效。") : result.error);
                return;
            }
            const QJsonArray rows = data.array();
            table->setRowCount(0);
            table->setRowCount(rows.size());
            for (int row = 0; row < rows.size(); ++row) {
                const QJsonObject entry = rows.at(row).toObject();
                const auto milliseconds = qint64(entry.value(QStringLiteral("created_at")).toDouble() * 1000);
                auto *time = new QTableWidgetItem(QDateTime::fromMSecsSinceEpoch(milliseconds).toString(Qt::ISODate));
                time->setData(Qt::UserRole, QString::fromUtf8(QJsonDocument(entry).toJson()));
                table->setItem(row, 0, time);
                table->setItem(row, 1, new QTableWidgetItem(value(entry, "action")));
                table->setItem(row, 2, new QTableWidgetItem(value(entry, "target")));
                table->setItem(row, 3, new QTableWidgetItem(value(entry, "result")));
            }
            if (!rows.isEmpty())
                table->selectRow(0);
            setBusy(false, rows.isEmpty() ? QStringLiteral("暂无审计记录。")
                                          : QStringLiteral("显示最近 %1 条审计记录。").arg(rows.size()));
        });
    }

    void exportLogs()
    {
        QFileDialog save(this, QStringLiteral("保存审计与日志 ZIP"), QDir::homePath(),
                         QStringLiteral("ZIP (*.zip)"));
        save.setAcceptMode(QFileDialog::AcceptSave);
        save.setDefaultSuffix(QStringLiteral("zip"));
        save.selectFile(QStringLiteral("exeharbor-logs.zip"));
        if (save.exec() != QDialog::Accepted)
            return;
        const QString destination = save.selectedFiles().first();
        setBusy(true, QStringLiteral("正在导出审计与日志…"));
        runBackend({QStringLiteral("export-logs"), QStringLiteral("--overwrite"),
                    QStringLiteral("--"), destination}, this, [this, destination](const ProcessResult &result) {
            setBusy(false, result.error.isEmpty()
                ? QStringLiteral("已导出到 %1").arg(destination) : result.error);
        });
    }

    void transferData(bool importing)
    {
        QFileDialog dialog(this,importing?QStringLiteral("导入本机数据包"):QStringLiteral("导出本机数据包"),
                           QDir::homePath(),QStringLiteral("JSON (*.json)"));
        if (importing) {
            dialog.setFileMode(QFileDialog::ExistingFile);
        } else {
            dialog.setAcceptMode(QFileDialog::AcceptSave);
            dialog.setDefaultSuffix(QStringLiteral("json"));
            dialog.selectFile(QStringLiteral("exeharbor-data.json"));
        }
        if (dialog.exec()!=QDialog::Accepted)
            return;
        const auto path=dialog.selectedFiles().first();
        QStringList args{importing?QStringLiteral("import-data"):QStringLiteral("export-data")};
        if (!importing)
            args << QStringLiteral("--overwrite");
        args << QStringLiteral("--") << path;
        setBusy(true,importing?QStringLiteral("正在导入本机数据…"):QStringLiteral("正在导出本机数据…"));
        runBackend(args,this,[this,importing,path](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                setBusy(false,result.error);
                return;
            }
            if (!importing) {
                setBusy(false,QStringLiteral("已导出到 %1").arg(path));
                return;
            }
            const auto counts=result.json().object();
            refresh();
            QMessageBox::information(this,QStringLiteral("本机数据已导入"),
                QStringLiteral("新增 %1 份计划、%2 个导入库签名、%3 条 AI 事件和 %4 份可复用试装证据。")
                    .arg(counts["plans"].toInt()).arg(counts["signatures"].toInt())
                    .arg(counts["task_events"].toInt()).arg(counts["trial_evidence"].toInt()));
        });
    }

    QTableWidget *table = nullptr;
    QPlainTextEdit *detail = nullptr;
    QLabel *status = nullptr;
    QPushButton *reload = nullptr;
    QPushButton *exportButton = nullptr;
    QPushButton *exportDialogue = nullptr;
    QPushButton *exportData = nullptr;
    QPushButton *importData = nullptr;
    QPushButton *closeButton = nullptr;
    bool busy = false;
};

class DoctorDialog final : public QDialog
{
public:
    explicit DoctorDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(QStringLiteral("环境自检 (Doctor)"));
        resize(660, 440);
        setMinimumSize(520, 320);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        status = new QLabel(QStringLiteral("正在检查本机运行环境…"), this);
        layout->addWidget(status);
        output = new QPlainTextEdit(this);
        output->setReadOnly(true);
        output->setAccessibleName(QStringLiteral("环境诊断详情"));
        layout->addWidget(output);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        auto *copy = buttons->addButton(QStringLiteral("复制报告"), QDialogButtonBox::ActionRole);
        auto *recheck = buttons->addButton(QStringLiteral("重新检查"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(output->toPlainText());
            status->setText(QStringLiteral("已复制环境诊断报告。"));
        });
        connect(recheck, &QPushButton::clicked, this, [this] { refresh(); });
        refresh();
    }

private:
    void refresh()
    {
        status->setText(QStringLiteral("正在检查本机运行环境…"));
        output->clear();
        runBackend({QStringLiteral("--json"), QStringLiteral("doctor")}, this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                status->setText(QStringLiteral("环境检查失败"));
                output->setPlainText(result.error);
                return;
            }
            const auto doc = result.json();
            const auto obj = doc.object();
            const bool ok = obj.value(QStringLiteral("ok")).toBool();
            status->setText(ok ? QStringLiteral("环境检查通过：内置运行环境与依赖正常。")
                               : QStringLiteral("环境检查发现异常项，请查看下方详情。"));
            output->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        });
    }

    QLabel *status = nullptr;
    QPlainTextEdit *output = nullptr;
};

} // namespace

namespace ExeHarborGui {

MainWindow::MainWindow()
{
    setWindowTitle(QStringLiteral("ExeHarbor"));
        setMinimumSize(860, 520);
        resize(1040, 640);
        setAcceptDrops(true);
        auto *central = new QWidget(this);
        central->setObjectName(QStringLiteral("centralContainer"));
        auto *rootLayout = new QHBoxLayout(central);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(0);

        // ===== Left Apple / macOS Frosted Sidebar =====
        auto *sidebar = new QWidget(central);
        sidebar->setObjectName(QStringLiteral("macSidebar"));
        sidebar->setFixedWidth(216);
        auto *sideLayout = new QVBoxLayout(sidebar);
        sideLayout->setContentsMargins(12, 16, 12, 14);
        sideLayout->setSpacing(4);

        auto *brandRow = new QHBoxLayout;
        brandRow->setSpacing(10);
        auto *brandIcon = new QLabel(sidebar);
        brandIcon->setFixedSize(40, 40);
        const QPixmap appPix(QStringLiteral(":/exeharbor/exeharbor.png"));
        if (!appPix.isNull())
            brandIcon->setPixmap(appPix.scaled(38, 38, Qt::KeepAspectRatio, Qt::SmoothTransformation));
        brandRow->addWidget(brandIcon);
        auto *brandCol = new QVBoxLayout;
        brandCol->setSpacing(1);
        auto *brandTitle = new QLabel(QStringLiteral("ExeHarbor"), sidebar);
        brandTitle->setObjectName(QStringLiteral("brandTitle"));
        auto *brandSub = new QLabel(QStringLiteral("v%1 · Wine 容器").arg(QStringLiteral(EXEHARBOR_VERSION)), sidebar);
        brandSub->setObjectName(QStringLiteral("brandSub"));
        brandCol->addWidget(brandTitle);
        brandCol->addWidget(brandSub);
        brandRow->addLayout(brandCol, 1);
        sideLayout->addLayout(brandRow);
        sideLayout->addSpacing(10);

        auto *navSection = new QLabel(QStringLiteral("应用库"), sidebar);
        navSection->setObjectName(QStringLiteral("sidebarSection"));
        sideLayout->addWidget(navSection);

        auto addNavBtn = [sidebar, sideLayout](const QString &label) {
            auto *btn = new QPushButton(label, sidebar);
            btn->setCheckable(true);
            btn->setCursor(Qt::PointingHandCursor);
            ExeHarborTheme::setRole(btn, "sidebar");
            sideLayout->addWidget(btn);
            return btn;
        };
        navAll = addNavBtn(QStringLiteral("  全部应用"));
        navRunning = addNavBtn(QStringLiteral("  运行中"));
        navGui = addNavBtn(QStringLiteral("  桌面应用"));
        navOther = addNavBtn(QStringLiteral("  工具与服务"));
        navAll->setChecked(true);

        sideLayout->addStretch();

        auto *toolSection = new QLabel(QStringLiteral("快捷工具"), sidebar);
        toolSection->setObjectName(QStringLiteral("sidebarSection"));
        sideLayout->addWidget(toolSection);

        auto addSideTool = [sidebar, sideLayout](const QString &label) {
            auto *btn = new QPushButton(label, sidebar);
            btn->setCursor(Qt::PointingHandCursor);
            ExeHarborTheme::setRole(btn, "sidebarTool");
            sideLayout->addWidget(btn);
            return btn;
        };
        sidePackage = addSideTool(QStringLiteral("  打包应用为 DEB…"));
        sideWine = addSideTool(QStringLiteral("  Wine 运行时…"));
        sideAnalysis = addSideTool(QStringLiteral("  分析后端设置…"));
        sideDoctor = addSideTool(QStringLiteral("  环境自检 (Doctor)…"));
        sideAudit = addSideTool(QStringLiteral("  审计与日志…"));
        rootLayout->addWidget(sidebar);

        // ===== Right Apple / macOS Content Workspace =====
        auto *content = new QWidget(central);
        content->setObjectName(QStringLiteral("contentArea"));
        auto *layout = new QVBoxLayout(content);
        layout->setContentsMargins(22, 18, 22, 16);
        layout->setSpacing(14);

        // Top Header Bar
        auto *headerRow = new QHBoxLayout;
        headerRow->setSpacing(12);
        auto *titleCol = new QVBoxLayout;
        titleCol->setSpacing(2);
        pageTitle = new QLabel(QStringLiteral("全部应用"), content);
        pageTitle->setObjectName(QStringLiteral("pageTitle"));
        pageSubtitle = new QLabel(QStringLiteral("正在读取已安装应用…"), content);
        pageSubtitle->setObjectName(QStringLiteral("pageSubtitle"));
        titleCol->addWidget(pageTitle);
        titleCol->addWidget(pageSubtitle);
        headerRow->addLayout(titleCol, 1);

        searchBox = new QLineEdit(content);
        ExeHarborTheme::setRole(searchBox, "search");
        searchBox->setPlaceholderText(QStringLiteral("搜索应用 (Ctrl+F)"));
        searchBox->setClearButtonEnabled(true);
        searchBox->setFixedWidth(230);
        searchBox->setAccessibleName(QStringLiteral("搜索已安装应用"));
        headerRow->addWidget(searchBox);

        open = new QPushButton(QStringLiteral("+ 安装应用"), content);
        ExeHarborTheme::setRole(open, "primary");
        open->setCursor(Qt::PointingHandCursor);
        headerRow->addWidget(open);
        layout->addLayout(headerRow);

        // Contextual Action Strip
        auto *actionStrip = new QFrame(content);
        actionStrip->setObjectName(QStringLiteral("actionStrip"));
        auto *buttons = new QHBoxLayout(actionStrip);
        buttons->setContentsMargins(10, 8, 10, 8);
        buttons->setSpacing(8);
        auto addButton = [actionStrip, buttons](const QString &label) {
            auto *button = new QPushButton(label, actionStrip);
            button->setCursor(Qt::PointingHandCursor);
            buttons->addWidget(button);
            return button;
        };
        run = addButton(QStringLiteral("启动"));
        ExeHarborTheme::setRole(run, "primary");
        folder = addButton(QStringLiteral("程序目录"));
        drive = addButton(QStringLiteral("C 盘"));
        processes = addButton(QStringLiteral("进程"));
        stop = addButton(QStringLiteral("关闭容器"));
        buttons->addStretch();
        packageDeb = addButton(QStringLiteral("打包 DEB…"));
        packageDeb->setToolTip(QStringLiteral("将选中的单个或多个应用与对应 Wine 打包为独立 .deb 安装包（支持 Ctrl/Shift 多选）"));
        remove = addButton(QStringLiteral("卸载"));
        ExeHarborTheme::setRole(remove, "destructive");
        layout->addWidget(actionStrip);

        // Main View Stack: Page 0 = Apple Empty State Hero Card, Page 1 = App Table
        contentStack = new QStackedWidget(content);

        auto *emptyCard = new QFrame(contentStack);
        emptyCard->setObjectName(QStringLiteral("dropZoneCard"));
        auto *emptyLayout = new QVBoxLayout(emptyCard);
        emptyLayout->setAlignment(Qt::AlignCenter);
        emptyLayout->setSpacing(12);
        emptyLayout->setContentsMargins(32, 32, 32, 32);
        auto *heroImg = new QLabel(emptyCard);
        heroImg->setAlignment(Qt::AlignCenter);
        const QPixmap heroPix(QStringLiteral(":/exeharbor/hero-empty.png"));
        if (!heroPix.isNull())
            heroImg->setPixmap(heroPix.scaled(300, 170, Qt::KeepAspectRatio, Qt::SmoothTransformation));
        emptyLayout->addWidget(heroImg);
        auto *emptyTitle = new QLabel(QStringLiteral("拖入 Windows 安装包即可开始"), emptyCard);
        emptyTitle->setAlignment(Qt::AlignCenter);
        emptyTitle->setStyleSheet(QStringLiteral("font-size: 18px; font-weight: 700; color: #1D1D1F;"));
        emptyLayout->addWidget(emptyTitle);
        auto *emptySub = new QLabel(QStringLiteral(
            "支持 .exe / .msi 自动框架分析、独立沙箱试装与容器隔离运行，\n"
            "安装后可一键导出为带 Wine 的独立 DEB 软件包。"), emptyCard);
        emptySub->setAlignment(Qt::AlignCenter);
        emptySub->setStyleSheet(QStringLiteral("font-size: 13px; color: #6E6E73;"));
        emptyLayout->addWidget(emptySub);
        emptyLayout->addSpacing(4);
        emptyInstallBtn = new QPushButton(QStringLiteral("+ 选择 .exe / .msi 安装包"), emptyCard);
        ExeHarborTheme::setRole(emptyInstallBtn, "primary");
        emptyInstallBtn->setCursor(Qt::PointingHandCursor);
        emptyInstallBtn->setMinimumWidth(210);
        emptyInstallBtn->setMinimumHeight(36);
        emptyLayout->addWidget(emptyInstallBtn, 0, Qt::AlignHCenter);
        auto *pillRow = new QHBoxLayout;
        pillRow->setAlignment(Qt::AlignCenter);
        pillRow->setSpacing(8);
        for (const QString &feat : {QStringLiteral("随包 Wine 11.23 WoW64"),
                                    QStringLiteral("内置中文字体防方框"),
                                    QStringLiteral("单/多应用独立打包 DEB")}) {
            auto *pill = new QLabel(feat, emptyCard);
            ExeHarborTheme::setRole(pill, "badge-info");
            pillRow->addWidget(pill);
        }
        emptyLayout->addSpacing(6);
        emptyLayout->addLayout(pillRow);
        contentStack->addWidget(emptyCard);

        table = new QTableWidget(0, 4, contentStack);
        table->setHorizontalHeaderLabels({QStringLiteral("应用名称"), QStringLiteral("容器配置"),
                                          QStringLiteral("运行状态"),
                                          QStringLiteral("程序入口")});
        table->verticalHeader()->setVisible(false);
        table->verticalHeader()->setDefaultSectionSize(46);
        table->setIconSize(QSize(26, 26));
        table->setShowGrid(false);
        table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setStretchLastSection(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::ExtendedSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->setSortingEnabled(true);
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        contentStack->addWidget(table);

        layout->addWidget(contentStack, 1);
        rootLayout->addWidget(content, 1);
        setCentralWidget(central);

        connect(emptyInstallBtn, &QPushButton::clicked, this, [this] { chooseInstallerFile(); });
        connect(navAll, &QPushButton::clicked, this, [this] { setSidebarFilter(0); });
        connect(navRunning, &QPushButton::clicked, this, [this] { setSidebarFilter(1); });
        connect(navGui, &QPushButton::clicked, this, [this] { setSidebarFilter(2); });
        connect(navOther, &QPushButton::clicked, this, [this] { setSidebarFilter(3); });
        connect(sidePackage, &QPushButton::clicked, this, [this] { openPackageDebDialog(); });
        connect(sideWine, &QPushButton::clicked, this, [this] {
            WineRuntimeDialog dialog(this);
            dialog.exec();
        });
        connect(sideAnalysis, &QPushButton::clicked, this, [this] {
            AnalysisProviderDialog dialog(this);
            dialog.exec();
        });
        connect(sideDoctor, &QPushButton::clicked, this, [this] {
            DoctorDialog dialog(this);
            dialog.exec();
        });
        connect(sideAudit, &QPushButton::clicked, this, [this] {
            AuditDialog dialog(this);
            dialog.exec();
        });
        connect(open, &QPushButton::clicked, this, [this] { chooseInstallerFile(); });
        connect(run, &QPushButton::clicked, this, [this] { launchApp(selectedApp()); });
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
                    QStringLiteral("关闭 %1 所在的容器？该容器的安装任务和正在运行的应用也会停止。").arg(name))
                    == QMessageBox::Yes)
                stopContainers({QStringLiteral("stop"), appId(), QStringLiteral("--yes")});
        });
        connect(packageDeb, &QPushButton::clicked, this, [this] { openPackageDebDialog(); });
        connect(remove, &QPushButton::clicked, this, [this] { uninstall(); });
        connect(searchBox, &QLineEdit::textChanged, this, [this](const QString &text) { applyFilter(text); });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] { updateActions(); });
        connect(table, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
            launchAppAtRow(row);
        });
        connect(table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint &pos) {
            showTableContextMenu(pos);
        });

        auto *fileMenu = menuBar()->addMenu(QStringLiteral("文件(&F)"));
        auto *installAction = fileMenu->addAction(QStringLiteral("安装 EXE / MSI…"));
        installAction->setShortcut(QKeySequence::Open);
        connect(installAction, &QAction::triggered, this, [this] { chooseInstallerFile(); });
        fileMenu->addSeparator();
        auto *quitAction = fileMenu->addAction(QStringLiteral("退出(&Q)"));
        quitAction->setShortcut(QKeySequence::Quit);
        connect(quitAction, &QAction::triggered, this, [this] { requestQuit(); });

        auto *tools = menuBar()->addMenu(QStringLiteral("工具(&T)"));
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
                stopContainers({QStringLiteral("stop"), QStringLiteral("--all"), QStringLiteral("--yes")});
        });
        reload = tools->addAction(QStringLiteral("刷新"));
        reload->setShortcuts({QKeySequence::Refresh, QKeySequence(Qt::Key_F5)});
        connect(reload, &QAction::triggered, this, [this] { refresh(); });
        auto *repairIcons=tools->addAction(tr("重建应用桌面图标"));
        connect(repairIcons,&QAction::triggered,this,[this] {
            operate({QStringLiteral("repair-shortcuts")});
        });
        packageDebAction = tools->addAction(QStringLiteral("打包应用为 DEB…"));
        connect(packageDebAction, &QAction::triggered, this, [this] { openPackageDebDialog(); });
        audit = tools->addAction(QStringLiteral("审计与日志…"));
        connect(audit, &QAction::triggered, this, [this] {
            AuditDialog dialog(this);
            dialog.exec();
        });
        auto *settings = menuBar()->addMenu(QStringLiteral("设置(&S)"));
        wineRuntime = settings->addAction(QStringLiteral("Wine 运行时…"));
        connect(wineRuntime, &QAction::triggered, this, [this] {
            WineRuntimeDialog dialog(this);
            dialog.exec();
        });
        analysisProvider = settings->addAction(QStringLiteral("分析后端…"));
        connect(analysisProvider, &QAction::triggered, this, [this] {
            AnalysisProviderDialog dialog(this);
            dialog.exec();
        });
        rotateKey = settings->addAction(QStringLiteral("更换本机 API Key…"));
        connect(rotateKey, &QAction::triggered, this, [this] {
            KeyRotationDialog dialog(this);
            dialog.exec();
        });
        settings->addSeparator();
        minimizeToTrayAction = settings->addAction(QStringLiteral("关闭窗口时最小化到系统托盘"));
        minimizeToTrayAction->setCheckable(true);
        minimizeToTrayAction->setChecked(QSettings().value(QStringLiteral("window/minimize_to_tray"), false).toBool());
        connect(minimizeToTrayAction, &QAction::toggled, this, [](bool checked) {
            QSettings().setValue(QStringLiteral("window/minimize_to_tray"), checked);
        });

        auto *help = menuBar()->addMenu(QStringLiteral("帮助(&H)"));
        auto *doctorAction = help->addAction(QStringLiteral("环境自检 (Doctor)…"));
        connect(doctorAction, &QAction::triggered, this, [this] {
            DoctorDialog dialog(this);
            dialog.exec();
        });
        auto *aboutAction = help->addAction(QStringLiteral("关于 ExeHarbor…"));
        aboutAction->setShortcut(QKeySequence::HelpContents);
        connect(aboutAction, &QAction::triggered, this, [this] { showAboutDialog(); });

        auto *findShortcut = new QShortcut(QKeySequence::Find, this);
        connect(findShortcut, &QShortcut::activated, this, [this] {
            searchBox->setFocus();
            searchBox->selectAll();
        });

        setupSystemTray();
        restoreWindowGeometry();
        updateActions();
    }

MainWindow::~MainWindow()
{
    launchingApps.clear();
    for (QProcess *proc : findChildren<QProcess *>()) {
        proc->disconnect(this);
        if (proc->state() != QProcess::NotRunning) {
            proc->terminate();
            if (!proc->waitForFinished(800))
                proc->kill();
        }
    }
}

void MainWindow::bringToFront()
{
    if (isMinimized())
        setWindowState((windowState() & ~Qt::WindowMinimized) | Qt::WindowActive);
    if (!isVisible())
        show();
    raise();
    activateWindow();
}

void MainWindow::openExternalFile(const QString &filePath)
{
    bringToFront();
    if (filePath.isEmpty())
        return;
    const QString abs = QFileInfo(filePath).absoluteFilePath();
    if (!QFileInfo(abs).isFile()) {
        statusBar()->showMessage(QStringLiteral("找不到文件：%1").arg(abs), 5000);
        return;
    }
    if (installingDialogOpen) {
        pendingFiles.append(abs);
        statusBar()->showMessage(QStringLiteral("已加入待安装队列：%1").arg(QFileInfo(abs).fileName()), 5000);
        return;
    }
    installFile(abs);
}

void MainWindow::requestQuit()
{
    if (busy || installingDialogOpen) {
        if (!suppressDialogs)
            QMessageBox::information(this, QStringLiteral("正在处理任务"),
                                     QStringLiteral("当前有正在执行的安装或容器操作，请先等待完成或取消后再退出。"));
        return;
    }
    forceQuit = true;
    saveWindowGeometry();
    if (trayIcon)
        trayIcon->hide();
    QCoreApplication::quit();
}

void MainWindow::handleExternalShutdown()
{
    forceQuit = true;
    pendingFiles.clear();
    launchingApps.clear();
    saveWindowGeometry();
    if (trayIcon)
        trayIcon->hide();
    if (QWidget *modal = QApplication::activeModalWidget()) {
        if (auto *dlg = qobject_cast<QDialog *>(modal))
            dlg->done(QDialog::Rejected);
        else
            modal->close();
    }
    for (QProcess *proc : findChildren<QProcess *>()) {
        proc->disconnect(this);
        if (proc->state() != QProcess::NotRunning) {
            proc->terminate();
            if (!proc->waitForFinished(800))
                proc->kill();
        }
    }
    QTimer::singleShot(0, qApp, &QCoreApplication::quit);
}

void MainWindow::installFile(const QString &file)
{
    if (qEnvironmentVariable("EXEHARBOR_AI_TASKS") != QStringLiteral("0")) {
        runBackend({QStringLiteral("--json"),QStringLiteral("analysis-provider"),QStringLiteral("status")},
                   this,[this,file](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                if (!suppressDialogs)
                    QMessageBox::warning(this,QStringLiteral("分析设置读取失败"),result.error);
                drainPendingFiles();
                return;
            }
            if (value(result.json().object(),"provider") == QStringLiteral("local")) {
                installingDialogOpen = true;
                AiTaskDialog dialog(file,backendPath(),this,[](QWidget *parent) {
                    WineRuntimeDialog settings(parent);
                    settings.exec();
                });
                dialog.exec();
                installingDialogOpen = false;
                if (forceQuit)
                    return;
                if (!dialog.useRules()) {
                    refresh();
                    drainPendingFiles();
                    return;
                }
                installWithRules(file,dialog.needsInteractiveInstaller(),dialog.requiresLoginAfterHandoff(),
                                 dialog.recoveryTask(),dialog.recoveryContext());
                return;
            }
            installWithRules(file);
        });
        return;
    }
    installWithRules(file);
}

void MainWindow::installWithRules(const QString &file,bool interactive,bool requireLogin,
                                  const QString &task,const QJsonObject &recovery)
{
    installingDialogOpen = true;
    InstallDialog dialog(file,this,interactive,requireLogin,task,recovery);
    dialog.exec();
    installingDialogOpen = false;
    if (forceQuit)
        return;
    refresh();
    drainPendingFiles();
}

void MainWindow::refresh()
{
    if (busy || forceQuit)
        return;
    ++refreshCalls;
    const QStringList previouslySelected = selectedAppIds();
    setBusy(true, QStringLiteral("正在读取已安装应用…"));
    runBackend({QStringLiteral("--json"), QStringLiteral("list"), QStringLiteral("--status")},
               this, [this, previouslySelected](const ProcessResult &result) {
        const QJsonDocument data = result.json();
        if (!result.error.isEmpty() || !data.isArray()) {
            setBusy(false, QStringLiteral("无法读取应用列表"));
            if (!suppressDialogs)
                QMessageBox::warning(this, QStringLiteral("刷新失败"),
                    result.error.isEmpty() ? QStringLiteral("应用列表格式无效。") : result.error);
            return;
        }
        const QJsonArray apps = data.array();
        installedApps = apps;
        table->setSortingEnabled(false);
        table->clearContents();
        table->setRowCount(apps.size());
        for (int row = 0; row < apps.size(); ++row) {
            const QJsonObject app = apps.at(row).toObject();
            const QString id = value(app, "appid");
            auto *name = new QTableWidgetItem(value(app, "name"));
            const QString iconPath = value(app, "icon");
            if (!iconPath.isEmpty() && QFileInfo(iconPath).isFile())
                name->setIcon(QIcon(iconPath));
            else
                name->setIcon(QIcon(QStringLiteral(":/exeharbor/exeharbor.png")));
            name->setData(Qt::UserRole, app);
            name->setToolTip(id);
            table->setItem(row, 0, name);

            const QString version = value(app, "win_version");
            const bool hasContainer = !value(app, "container_path").isEmpty();
            const bool entryExists = !app.contains(QStringLiteral("entry_exists"))
                || app.value(QStringLiteral("entry_exists")).toBool();
            const bool hasState = appHasRunningState(app);
            const bool isRunning = isAppRunning(app);
            const bool containerActive = app.value(QStringLiteral("container_running")).toBool();
            const bool isLaunching = launchingApps.contains(id);

            table->setItem(row, 1, new QTableWidgetItem(
                version.isEmpty() ? QStringLiteral("—") : version + QLatin1Char('-') + value(app, "arch")));

            QTableWidgetItem *stateItem = nullptr;
            if (isLaunching) {
                stateItem = new QTableWidgetItem(QStringLiteral("● 启动中…"));
                stateItem->setForeground(QColor(QStringLiteral("#007AFF")));
            } else if (!hasContainer || !entryExists) {
                stateItem = new QTableWidgetItem(QStringLiteral("⚠ 文件缺失"));
                stateItem->setForeground(QColor(QStringLiteral("#B86500")));
                stateItem->setToolTip(QStringLiteral("程序文件或 Wine 容器路径已失效，无法启动，可点击“卸载”清理记录。"));
            } else if (!hasState) {
                stateItem = new QTableWidgetItem(QStringLiteral("● 不可用"));
                stateItem->setForeground(QColor(QStringLiteral("#8E8E93")));
            } else if (isRunning) {
                stateItem = new QTableWidgetItem(QStringLiteral("● 运行中"));
                stateItem->setForeground(QColor(QStringLiteral("#1F8A3D")));
            } else {
                stateItem = new QTableWidgetItem(QStringLiteral("○ 已关闭"));
                stateItem->setForeground(QColor(QStringLiteral("#8E8E93")));
                if (containerActive)
                    stateItem->setToolTip(QStringLiteral("当前应用未运行（其所属共享 Wine 容器中有其他进程正在运行）"));
            }
            table->setItem(row, 2, stateItem);

            auto *entryItem = new QTableWidgetItem(value(app, "entry"));
            entryItem->setForeground(QColor(QStringLiteral("#6E6E73")));
            table->setItem(row, 3, entryItem);
        }
        table->setSortingEnabled(true);
        table->clearSelection();
        int firstSelectedRow = -1;
        for (const QString &selId : previouslySelected) {
            const int row = findRowByAppId(selId);
            if (row >= 0) {
                const QModelIndex idx = table->model()->index(row, 0);
                table->selectionModel()->select(idx, QItemSelectionModel::Select | QItemSelectionModel::Rows);
                if (firstSelectedRow < 0)
                    firstSelectedRow = row;
            }
        }
        if (firstSelectedRow >= 0) {
            table->setCurrentCell(firstSelectedRow, 0);
        } else {
            table->setCurrentItem(nullptr);
        }
        contentStack->setCurrentIndex(apps.isEmpty() ? 0 : 1);
        updateSidebarCounts();
        applyFilter(searchBox->text());
        setBusy(false, apps.isEmpty()
            ? QStringLiteral("就绪：拖入 .exe / .msi 即可开始安装")
            : QStringLiteral("共 %1 个已安装应用").arg(apps.size()));
    });
}

void MainWindow::launchAppAtRow(int row)
{
    if (!table || row < 0 || row >= table->rowCount())
        return;
    const QTableWidgetItem *item = table->item(row, 0);
    if (!item)
        return;
    launchApp(item->data(Qt::UserRole).toJsonObject());
}

void MainWindow::launchApp(const QJsonObject &app)
{
    if (app.isEmpty() || forceQuit)
        return;
    const QString id = value(app, "appid");
    if (id.isEmpty())
        return;
    const QString name = value(app, "name").isEmpty() ? id : value(app, "name");
    const bool hasContainer = !value(app, "container_path").isEmpty();
    const bool entryExists = !app.contains(QStringLiteral("entry_exists"))
        || app.value(QStringLiteral("entry_exists")).toBool();
    if (!hasContainer || !entryExists || value(app, "entry").isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("%1 的程序文件或 Wine 容器已缺失，无法启动。可点击“卸载”清理此失效记录。").arg(name), 6000);
        return;
    }
    if (launchingApps.contains(id)) {
        statusBar()->showMessage(QStringLiteral("%1 正在启动中，请稍候…").arg(name), 3000);
        return;
    }

    if (const int row = findRowByAppId(id); row >= 0) {
        if (auto *stateItem = table->item(row, 2)) {
            stateItem->setText(QStringLiteral("● 启动中…"));
            stateItem->setForeground(QColor(QStringLiteral("#007AFF")));
        }
    }
    statusBar()->showMessage(QStringLiteral("正在启动 %1…").arg(name), 4000);

    // Independent per-app launch: NEVER locks the whole UI and NEVER refreshes the entire list.
    QProcess *proc = runBackend({QStringLiteral("run"), id, QStringLiteral("--exact")},
                                this, [this, id, name](const ProcessResult &result) {
        launchingApps.remove(id);
        const int row = findRowByAppId(id);
        if (result.error.isEmpty()) {
            if (row >= 0) {
                if (auto *nameItem = table->item(row, 0)) {
                    QJsonObject updated = nameItem->data(Qt::UserRole).toJsonObject();
                    updated.insert(QStringLiteral("app_running"), true);
                    updated.insert(QStringLiteral("container_running"), true);
                    nameItem->setData(Qt::UserRole, updated);
                }
                if (auto *stateItem = table->item(row, 2)) {
                    stateItem->setText(QStringLiteral("● 运行中"));
                    stateItem->setForeground(QColor(QStringLiteral("#1F8A3D")));
                    stateItem->setToolTip(QString());
                }
            }
            for (int i = 0; i < installedApps.size(); ++i) {
                QJsonObject entry = installedApps.at(i).toObject();
                if (value(entry, "appid") == id) {
                    entry.insert(QStringLiteral("app_running"), true);
                    entry.insert(QStringLiteral("container_running"), true);
                    installedApps[i] = entry;
                    break;
                }
            }
            updateSidebarCounts();
            applyFilter(searchBox->text());
            statusBar()->showMessage(QStringLiteral("已启动 %1").arg(name), 4000);
        } else {
            if (row >= 0) {
                const QJsonObject cur = table->item(row, 0)
                    ? table->item(row, 0)->data(Qt::UserRole).toJsonObject() : QJsonObject();
                const bool wasRunning = isAppRunning(cur);
                if (auto *stateItem = table->item(row, 2)) {
                    stateItem->setText(wasRunning ? QStringLiteral("● 运行中") : QStringLiteral("○ 已关闭"));
                    stateItem->setForeground(wasRunning ? QColor(QStringLiteral("#1F8A3D")) : QColor(QStringLiteral("#8E8E93")));
                }
            }
            statusBar()->showMessage(QStringLiteral("启动 %1 失败：%2").arg(name, result.error), 6000);
            if (!suppressDialogs)
                QMessageBox::warning(this, QStringLiteral("启动失败"),
                                     QStringLiteral("无法启动 %1：\n%2").arg(name, result.error));
        }
        updateActions();
    });
    launchingApps.insert(id, proc);
    updateActions();
}

void MainWindow::uninstallApp(const QString &appid, bool purge)
{
    if (appid.isEmpty() || forceQuit || launchingApps.contains(appid))
        return;
    QStringList args{QStringLiteral("--json"), QStringLiteral("uninstall"), appid, QStringLiteral("--yes")};
    if (purge)
        args << QStringLiteral("--purge");
    operate(args, true);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (busy || installingDialogOpen) {
        event->ignore();
        statusBar()->showMessage(QStringLiteral("当前有正在执行的任务，请等待完成或取消后再关闭。"), 4000);
        return;
    }
    saveWindowGeometry();
    if (!forceQuit && trayIcon && trayIcon->isVisible()
            && minimizeToTrayAction && minimizeToTrayAction->isChecked()) {
        event->ignore();
        hide();
        trayIcon->showMessage(QStringLiteral("ExeHarbor"),
                              QStringLiteral("程序已最小化到系统托盘，点击托盘图标可随时恢复窗口。"),
                              QSystemTrayIcon::Information, 2500);
        return;
    }
    if (trayIcon)
        trayIcon->hide();
    QMainWindow::closeEvent(event);
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event)
{
    if (!extractDroppedInstaller(event->mimeData()).isEmpty())
        event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event)
{
    const QString dropped = extractDroppedInstaller(event->mimeData());
    if (!dropped.isEmpty()) {
        event->acceptProposedAction();
        openExternalFile(dropped);
    }
}

void MainWindow::keyPressEvent(QKeyEvent *event)
{
    if (table->hasFocus()) {
        if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) && run->isEnabled()) {
            launchApp(selectedApp());
            return;
        }
        if (event->key() == Qt::Key_Delete && remove->isEnabled()) {
            remove->click();
            return;
        }
    }
    QMainWindow::keyPressEvent(event);
}

QString MainWindow::extractDroppedInstaller(const QMimeData *mime)
{
    if (!mime || !mime->hasUrls())
        return {};
    for (const QUrl &url : mime->urls()) {
        if (!url.isLocalFile())
            continue;
        const QString local = url.toLocalFile();
        const QString suffix = QFileInfo(local).suffix().toLower();
        if ((suffix == QStringLiteral("exe") || suffix == QStringLiteral("msi")) && QFileInfo(local).isFile())
            return local;
    }
    return {};
}

void MainWindow::chooseInstallerFile()
{
    const QString lastDir = QSettings().value(QStringLiteral("paths/last_installer_dir"),
                                              QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)).toString();
    const QString file = QFileDialog::getOpenFileName(this, QStringLiteral("选择安装文件"), lastDir,
        QStringLiteral("Windows 程序 (*.exe *.msi *.EXE *.MSI);;所有文件 (*)"));
    if (!file.isEmpty()) {
        QSettings().setValue(QStringLiteral("paths/last_installer_dir"), QFileInfo(file).absolutePath());
        installFile(file);
    }
}

void MainWindow::setSidebarFilter(int mode)
{
    sidebarFilterMode = mode;
    navAll->setChecked(mode == 0);
    navRunning->setChecked(mode == 1);
    navGui->setChecked(mode == 2);
    navOther->setChecked(mode == 3);
    const QStringList titles{
        QStringLiteral("全部应用"), QStringLiteral("运行中应用"),
        QStringLiteral("桌面应用"), QStringLiteral("工具与服务")
    };
    if (mode >= 0 && mode < titles.size())
        pageTitle->setText(titles.at(mode));
    applyFilter(searchBox->text());
}

void MainWindow::applyFilter(const QString &query)
{
    const QString needle = query.trimmed().toLower();
    for (int row = 0; row < table->rowCount(); ++row) {
        const auto *first = table->item(row, 0);
        const QJsonObject app = first ? first->data(Qt::UserRole).toJsonObject() : QJsonObject();
        bool categoryMatch = true;
        if (sidebarFilterMode == 1) {
            categoryMatch = isAppRunning(app) || launchingApps.contains(value(app, "appid"));
        } else if (sidebarFilterMode == 2) {
            const QString t = value(app, "app_type");
            categoryMatch = (t != QStringLiteral("service") && t != QStringLiteral("console") && t != QStringLiteral("component"));
        } else if (sidebarFilterMode == 3) {
            const QString t = value(app, "app_type");
            categoryMatch = (t == QStringLiteral("service") || t == QStringLiteral("console") || t == QStringLiteral("component"));
        }
        bool textMatch = needle.isEmpty();
        if (categoryMatch && !textMatch) {
            for (int col = 0; col < table->columnCount(); ++col) {
                if (const auto *item = table->item(row, col)) {
                    if (item->text().toLower().contains(needle)) {
                        textMatch = true;
                        break;
                    }
                }
            }
        }
        table->setRowHidden(row, !(categoryMatch && textMatch));
    }
}

void MainWindow::showTableContextMenu(const QPoint &pos)
{
    const QModelIndex idx = table->indexAt(pos);
    if (!idx.isValid())
        return;
    if (!table->selectionModel()->isRowSelected(idx.row(), QModelIndex()))
        table->selectRow(idx.row());
    const int selCount = selectedAppIds().size();
    QMenu menu(this);
    auto *aRun = menu.addAction(QStringLiteral("启动"));
    aRun->setEnabled(run->isEnabled());
    connect(aRun, &QAction::triggered, run, &QPushButton::click);
    auto *aFolder = menu.addAction(QStringLiteral("打开程序目录"));
    aFolder->setEnabled(folder->isEnabled());
    connect(aFolder, &QAction::triggered, folder, &QPushButton::click);
    auto *aDrive = menu.addAction(QStringLiteral("打开 C 盘"));
    aDrive->setEnabled(drive->isEnabled());
    connect(aDrive, &QAction::triggered, drive, &QPushButton::click);
    auto *aProc = menu.addAction(QStringLiteral("查看容器进程…"));
    aProc->setEnabled(processes->isEnabled());
    connect(aProc, &QAction::triggered, processes, &QPushButton::click);
    menu.addSeparator();
    auto *aPkg = menu.addAction(selCount > 1
        ? QStringLiteral("打包选中的 %1 个应用为 DEB…").arg(selCount)
        : QStringLiteral("打包为 DEB…"));
    aPkg->setEnabled(packageDeb->isEnabled());
    connect(aPkg, &QAction::triggered, this, [this] { openPackageDebDialog(); });
    menu.addSeparator();
    auto *aStop = menu.addAction(QStringLiteral("关闭容器"));
    aStop->setEnabled(stop->isEnabled());
    connect(aStop, &QAction::triggered, stop, &QPushButton::click);
    auto *aRemove = menu.addAction(QStringLiteral("卸载…"));
    aRemove->setEnabled(remove->isEnabled());
    connect(aRemove, &QAction::triggered, remove, &QPushButton::click);
    menu.exec(table->viewport()->mapToGlobal(pos));
}

void MainWindow::setupSystemTray()
{
    if (!QSystemTrayIcon::isSystemTrayAvailable())
        return;
    trayIcon = new QSystemTrayIcon(QApplication::windowIcon(), this);
    trayIcon->setToolTip(QStringLiteral("ExeHarbor"));
    auto *menu = new QMenu(this);
    auto *showAct = menu->addAction(QStringLiteral("显示主窗口"));
    connect(showAct, &QAction::triggered, this, [this] { bringToFront(); });
    auto *installAct = menu->addAction(QStringLiteral("安装 EXE / MSI…"));
    connect(installAct, &QAction::triggered, this, [this] {
        bringToFront();
        chooseInstallerFile();
    });
    auto *refreshAct = menu->addAction(QStringLiteral("刷新列表"));
    connect(refreshAct, &QAction::triggered, this, [this] { refresh(); });
    menu->addSeparator();
    auto *quitAct = menu->addAction(QStringLiteral("退出 ExeHarbor"));
    connect(quitAct, &QAction::triggered, this, [this] { requestQuit(); });
    trayIcon->setContextMenu(menu);
    connect(trayIcon, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick)
            bringToFront();
    });
    trayIcon->show();
}

void MainWindow::restoreWindowGeometry()
{
    QSettings settings;
    const QRect savedRect = settings.value(QStringLiteral("window/rect")).toRect();
    const bool wasMaximized = settings.value(QStringLiteral("window/maximized"), false).toBool();
    if (ExeHarborGui::isGeometryVisibleOnAnyScreen(savedRect)) {
        resize(savedRect.size());
        move(savedRect.topLeft());
    } else {
        resize(1040, 640);
        ExeHarborGui::centerOnScreen(this);
    }
    if (wasMaximized)
        setWindowState(windowState() | Qt::WindowMaximized);
}

void MainWindow::saveWindowGeometry()
{
    QSettings settings;
    const bool maximized = isMaximized();
    settings.setValue(QStringLiteral("window/maximized"), maximized);
    if (!maximized)
        settings.setValue(QStringLiteral("window/rect"), QRect(pos(), size()));
}

void MainWindow::showAboutDialog()
{
    QMessageBox about(this);
    about.setWindowTitle(QStringLiteral("关于 ExeHarbor"));
    about.setIconPixmap(QApplication::windowIcon().pixmap(64, 64));
    about.setText(QStringLiteral("<h3>ExeHarbor %1</h3>").arg(QStringLiteral(EXEHARBOR_VERSION)));
    about.setInformativeText(QStringLiteral(
        "Linux 原生 Wine Windows 应用自动安装、隔离试装与容器管理工具。\n\n"
        "• 支持 .exe / .msi 双击关联与拖放安装\n"
        "• 单实例运行、窗口居中与状态记忆、系统托盘\n"
        "• L1/L2/L3 三层指纹复用、随包 Wine 11.23 WoW64 / Wine Mono / Winetricks / 中文字体"));
    about.setStandardButtons(QMessageBox::Ok);
    ExeHarborGui::centerOnScreen(&about, this);
    about.exec();
}

void MainWindow::drainPendingFiles()
{
    if (pendingFiles.isEmpty() || installingDialogOpen)
        return;
    const QString next = pendingFiles.takeFirst();
    QTimer::singleShot(0, this, [this, next] { openExternalFile(next); });
}

QStringList MainWindow::selectedAppIds() const
{
    QStringList ids;
    if (!table || !table->selectionModel())
        return ids;
    const auto rows = table->selectionModel()->selectedRows(0);
    for (const QModelIndex &idx : rows) {
        if (const auto *item = table->item(idx.row(), 0)) {
            const QString id = value(item->data(Qt::UserRole).toJsonObject(), "appid");
            if (!id.isEmpty() && !ids.contains(id))
                ids.append(id);
        }
    }
    return ids;
}

QJsonObject MainWindow::selectedApp() const
{
    if (!table || !table->selectionModel())
        return {};
    const auto rows = table->selectionModel()->selectedRows(0);
    if (rows.size() != 1)
        return {};
    const QTableWidgetItem *item = table->item(rows.first().row(), 0);
    return item ? item->data(Qt::UserRole).toJsonObject() : QJsonObject();
}

QString MainWindow::appId() const { return value(selectedApp(), "appid"); }

int MainWindow::findRowByAppId(const QString &id) const
{
    if (!table || id.isEmpty())
        return -1;
    for (int row = 0; row < table->rowCount(); ++row) {
        if (const auto *item = table->item(row, 0)) {
            if (value(item->data(Qt::UserRole).toJsonObject(), "appid") == id)
                return row;
        }
    }
    return -1;
}

void MainWindow::updateSidebarCounts()
{
    int total = 0;
    int runningCount = 0;
    int guiCount = 0;
    int otherCount = 0;
    for (int row = 0; row < table->rowCount(); ++row) {
        const auto *item = table->item(row, 0);
        if (!item)
            continue;
        ++total;
        const QJsonObject app = item->data(Qt::UserRole).toJsonObject();
        const bool isRunning = isAppRunning(app);
        const QString t = value(app, "app_type");
        const bool isGui = (t != QStringLiteral("service") && t != QStringLiteral("console")
                            && t != QStringLiteral("component"));
        if (isRunning) ++runningCount;
        if (isGui) ++guiCount; else ++otherCount;
    }
    navAll->setText(QStringLiteral("  全部应用 (%1)").arg(total));
    navRunning->setText(QStringLiteral("  运行中 (%1)").arg(runningCount));
    navGui->setText(QStringLiteral("  桌面应用 (%1)").arg(guiCount));
    navOther->setText(QStringLiteral("  工具与服务 (%1)").arg(otherCount));
    pageSubtitle->setText(total == 0
        ? QStringLiteral("尚未安装应用 · 支持直接拖入 .exe / .msi 或点击右上角“+ 安装应用”")
        : QStringLiteral("共 %1 个已安装应用 · 运行中 %2 个 · 按住 Ctrl/Shift 可多选打包 DEB")
              .arg(total).arg(runningCount));
}

void MainWindow::openPackageDebDialog()
{
    if (installedApps.isEmpty()) {
        if (!suppressDialogs)
            QMessageBox::information(this, QStringLiteral("暂无可打包应用"),
                                     QStringLiteral("请先安装至少一个 Windows 应用后再打包 DEB。"));
        return;
    }
    installingDialogOpen = true;
    PackageDebDialog dialog(installedApps, selectedAppIds(), backendPath(), this);
    dialog.exec();
    installingDialogOpen = false;
    drainPendingFiles();
}

void MainWindow::updateActions()
{
    const QJsonObject app = selectedApp();
    const int selCount = selectedAppIds().size();
    const bool selected = !busy && !app.isEmpty();
    const QString id = value(app, "appid");
    const bool hasContainer = selected && !value(app, "container_path").isEmpty();
    const bool entryExists = selected
        && (!app.contains(QStringLiteral("entry_exists")) || app.value(QStringLiteral("entry_exists")).toBool());
    const bool appLaunching = selected && launchingApps.contains(id);
    const bool canPackage = !busy && !installedApps.isEmpty();
    table->setEnabled(!busy);
    open->setEnabled(!busy);
    if (emptyInstallBtn) emptyInstallBtn->setEnabled(!busy);
    run->setEnabled(hasContainer && entryExists && !value(app, "entry").isEmpty() && !appLaunching);
    run->setText(appLaunching ? QStringLiteral("启动中…") : QStringLiteral("启动"));
    folder->setEnabled(hasContainer && !value(app, "install_dir").isEmpty());
    drive->setEnabled(hasContainer);
    processes->setEnabled(hasContainer);
    stop->setEnabled(!stopping && hasContainer);
    packageDeb->setEnabled(canPackage);
    packageDeb->setText(selCount > 1
        ? QStringLiteral("打包 DEB (%1)…").arg(selCount)
        : QStringLiteral("打包 DEB…"));
    if (sidePackage) sidePackage->setEnabled(canPackage);
    if (sideWine) sideWine->setEnabled(!busy);
    if (sideAnalysis) sideAnalysis->setEnabled(!busy);
    if (sideDoctor) sideDoctor->setEnabled(!busy);
    if (sideAudit) sideAudit->setEnabled(!busy);
    if (packageDebAction)
        packageDebAction->setEnabled(canPackage);
    remove->setEnabled(selected && !appLaunching);
    closeAll->setEnabled(!stopping);
    reload->setEnabled(!busy);
    audit->setEnabled(!busy);
    analysisProvider->setEnabled(!busy);
    wineRuntime->setEnabled(!busy);
    rotateKey->setEnabled(!busy);
}

void MainWindow::setBusy(bool value, const QString &status)
{
    busy = value;
    statusBar()->showMessage(status);
    updateActions();
}

void MainWindow::openFolder(bool appFolder)
{
    const QString id = appId();
    if (id.isEmpty())
        return;
    QStringList args{QStringLiteral("open"), id, QStringLiteral("--exact")};
    if (appFolder)
        args << QStringLiteral("--app");
    statusBar()->showMessage(appFolder ? QStringLiteral("正在打开程序目录…") : QStringLiteral("正在打开 C 盘目录…"), 3000);
    runBackend(args, this, [this](const ProcessResult &result) {
        if (!result.error.isEmpty()) {
            statusBar()->showMessage(QStringLiteral("打开目录失败：%1").arg(result.error), 5000);
            if (!suppressDialogs)
                QMessageBox::warning(this, QStringLiteral("打开目录失败"), result.error);
        }
    });
}

void MainWindow::stopContainers(const QStringList &args)
{
    stopping=true;
    statusBar()->showMessage(tr("正在关闭容器…"));
    updateActions();
    runBackend(args,this,[this](const ProcessResult &result) {
        stopping=false;
        updateActions();
        if (!result.error.isEmpty() && !suppressDialogs)
            QMessageBox::warning(this,tr("关闭容器失败"),result.error);
        refresh();
    });
}

void MainWindow::uninstall()
{
    const QJsonObject app = selectedApp();
    const QString id = value(app, "appid");
    if (app.isEmpty() || id.isEmpty())
        return;
    UninstallDialog dialog(app, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    uninstallApp(id, dialog.purgeContainer());
}

void MainWindow::operate(const QStringList &args, bool showRemoval)
{
    setBusy(true, QStringLiteral("正在处理…"));
    runBackend(args, this, [this, showRemoval](const ProcessResult &result) {
        setBusy(false);
        if (!result.error.isEmpty()) {
            if (!suppressDialogs)
                QMessageBox::warning(this, QStringLiteral("操作失败"), result.error);
        } else if (showRemoval && !suppressDialogs) {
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

    const QString initialFile = files.isEmpty() ? QString() : QFileInfo(files.first()).absoluteFilePath();
    ExeHarborGui::SingleInstance singleInstance(QStringLiteral("exeharbor-gui"));
    if (qEnvironmentVariable("EXEHARBOR_ALLOW_MULTI_INSTANCE") != QStringLiteral("1")) {
        if (!singleInstance.tryAcquire()) {
            if (singleInstance.sendToPrimary(initialFile))
                return 0;
            // Fallback: if lock is held by a dying/unresponsive process, warn cleanly instead of spawning duplicates.
            QMessageBox::information(nullptr, QStringLiteral("ExeHarbor 已在运行"),
                                     QStringLiteral("ExeHarbor 已在当前会话中运行。请切换至已有窗口。"));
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
