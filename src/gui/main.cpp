#include "aitaskdialog.h"
#include "i18n.h"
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
#include <QFormLayout>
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
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QShortcut>
#include <QSpinBox>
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
#include <memory>
#include <utility>

namespace {

using ExeHarborGui::bi;
using ExeHarborGui::localizeButtonBox;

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

class FirstRunDialog final : public QDialog
{
public:
    explicit FirstRunDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("首次启动 · 本机 API Key", "First Run · Local API Key"));
        resize(460, 150);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->addWidget(new QLabel(bi("复制本机 API Key，粘贴后校验。", "Copy the local API Key, paste it below, and verify."), this));
        key = new QLineEdit(this);
        key->setEchoMode(QLineEdit::Password);
        key->setMaxLength(256);
        layout->addWidget(key);
        status = new QLabel(this);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        localizeButtonBox(buttons);
        copy = buttons->addButton(bi("复制本机 Key", "Copy Local Key"), QDialogButtonBox::ActionRole);
        verify = buttons->addButton(bi("校验", "Verify"), QDialogButtonBox::AcceptRole);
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
                status->setText(bi("无法读取本机 API Key。", "Unable to read local API Key."));
                return;
            }
            QApplication::clipboard()->setText(generated);
            status->setText(bi("已复制本机 API Key。", "Local API Key copied."));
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
            status->setText(bi("本机 API Key 校验失败，请重新输入。", "Local API Key verification failed. Please re-enter."));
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
        setWindowTitle(bi("更换本机 API Key", "Rotate Local API Key"));
        resize(440, 160);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        auto *label = new QLabel(bi("当前本机 API Key", "Current Local API Key"), this);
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
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        copy = buttons->addButton(bi("复制新 Key", "Copy New Key"), QDialogButtonBox::ActionRole);
        copy->hide();
        rotate = buttons->addButton(bi("校验并更换", "Verify && Rotate"), QDialogButtonBox::ActionRole);
        rotate->setDefault(true);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &KeyRotationDialog::reject);
        connect(oldKey, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(rotate, &QPushButton::clicked, this, [this, label] { rotateKey(label); });
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(newKey);
            status->setText(bi("已复制新 Key。", "New Key copied."));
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
                    ? bi("安装服务未返回新 Key。", "Installation service did not return a new key.") : result.error);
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
            status->setText(bi("本机 API Key 已更换。请复制并保存新 Key。", "Local API Key rotated. Copy and store the new key."));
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
        setWindowTitle(bi("Wine 运行时", "Wine Runtime"));
        resize(560, 155);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        auto *label = new QLabel(bi("Wine 安装目录或 bin/wine", "Wine installation directory or bin/wine"), this);
        layout->addWidget(label);
        auto *row = new QHBoxLayout;
        path = new QLineEdit(this);
        path->setPlaceholderText(bi("留空或点击下方按钮使用安装包自带 Wine",
                                    "Leave empty or click below to use ExeHarbor's bundled Wine"));
        label->setBuddy(path);
        path->setAccessibleName(label->text());
        row->addWidget(path);
        browse = new QPushButton(bi("浏览…", "Browse…"), this);
        row->addWidget(browse);
        layout->addLayout(row);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        useBundled = buttons->addButton(bi("使用自带 Wine", "Use Bundled Wine"), QDialogButtonBox::ActionRole);
        useBundled->setObjectName(QStringLiteral("useBundledWineButton"));
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, this, [this] {
            const auto chosen = path->text().trimmed();
            request(chosen.isEmpty() ? QStringList{"bundled"} : QStringList{"set", chosen});
        });
        connect(useBundled, &QPushButton::clicked, this, [this] { request({"bundled"}); });
        connect(browse, &QPushButton::clicked, this, [this] {
            const auto selected = QFileDialog::getOpenFileName(this, bi("选择 Wine 的 bin/wine", "Select Wine bin/wine"), path->text());
            if (!selected.isEmpty())
                path->setText(selected);
        });
        request({"status"});
    }

private:
    void request(const QStringList &arguments)
    {
        for (auto *widget : QList<QWidget *>{path, browse, buttons})
            widget->setEnabled(false);
        status->setText(bi("正在检查 Wine…", "Checking Wine…"));
        runBackend(QStringList{"wine-runtime"} + arguments, this, [this](const ProcessResult &result) {
            for (auto *widget : QList<QWidget *>{path, browse, buttons})
                widget->setEnabled(true);
            if (!result.error.isEmpty()) {
                status->setText(result.error);
                return;
            }
            const auto settings = result.json().object();
            const bool lockedBySelfHeal = settings[QStringLiteral("locked_by_self_heal")] == true;
            path->setText(value(settings, "configured_directory"));
            path->setEnabled(!lockedBySelfHeal);
            browse->setEnabled(!lockedBySelfHeal);
            if (useBundled)
                useBundled->setEnabled(!lockedBySelfHeal);
            if (auto *saveBtn = buttons->button(QDialogButtonBox::Save))
                saveBtn->setEnabled(!lockedBySelfHeal);
            if (settings["available"] != true) {
                status->setText(value(settings, "message"));
                return;
            }
            const auto version = value(settings, "version");
            const auto origin = value(settings, "source");
            const auto source = origin == QLatin1String("self_heal_source") ? bi("源码自修复 Wine（已锁定）", "Self-Heal Source Wine (Locked)")
                : origin == QLatin1String("bundled") ? bi("自带 Wine", "Bundled Wine")
                : origin == QLatin1String("custom") ? bi("指定路径", "Custom Path")
                : bi("系统 Wine", "System Wine");
            QString summary = QStringLiteral("%1 · %2").arg(
                source, settings["wow64"] == true ? QStringLiteral("%1 · WoW64").arg(version) : version);
            if (lockedBySelfHeal) {
                summary += bi("\n当前已启用 Wine 代码自修复，程序已锁定使用源码对应的 Wine；如需切换其他 Wine，请先关闭代码自修复。",
                              "\nWine source self-healing is enabled and locks runtime to the source Wine. Disable self-healing first to switch.");
            }
            status->setText(summary);
        });
    }

    QLineEdit *path = nullptr;
    QLabel *status = nullptr;
    QDialogButtonBox *buttons = nullptr;
    QPushButton *browse = nullptr;
    QPushButton *useBundled = nullptr;
};

class WineSelfHealDialog final : public QDialog
{
public:
    explicit WineSelfHealDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("Wine 代码自修复", "Wine Source Self-Heal"));
        resize(720, 660);
        setMinimumSize(620, 540);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->setSpacing(10);

        enableCheck = new QCheckBox(
            bi("启用预安装 Wine 代码自修复（启用后将强制使用所选源码对应的 Wine，并在失败时由 AI 改码编译验证）",
               "Enable preinstall Wine source self-healing (locks Wine runtime to the selected source and lets AI patch, build, and verify)"),
            this);
        enableCheck->setObjectName(QStringLiteral("enableSelfHealCheck"));
        layout->addWidget(enableCheck);

        auto *sourceGroup = new QGroupBox(bi("Wine 源码与编译设置", "Wine Source && Build Settings"), this);
        sourceForm = new QFormLayout(sourceGroup);
        auto *form = sourceForm;
        form->setSpacing(8);

        sourceMode = new QComboBox(sourceGroup);
        sourceMode->setObjectName(QStringLiteral("selfHealSourceModeCombo"));
        sourceMode->addItem(bi("本地 Wine 源码目录", "Local Wine Source Directory"), QStringLiteral("local"));
        sourceMode->addItem(bi("远程服务器 Wine 源码（Git / 归档 URL，预留支持）", "Remote Server Wine Source (Git / Archive URL)"), QStringLiteral("remote"));
        form->addRow(bi("源码来源", "Source Mode"), sourceMode);

        auto *localRow = new QHBoxLayout;
        sourceDirEdit = new QLineEdit(sourceGroup);
        sourceDirEdit->setObjectName(QStringLiteral("selfHealSourceDirEdit"));
        sourceDirEdit->setPlaceholderText(bi("选择包含 configure 与 dlls/ 的 Wine 源码目录",
                                             "Choose Wine source directory containing configure and dlls/"));
        browseSourceBtn = new QPushButton(bi("浏览…", "Browse…"), sourceGroup);
        inspectSourceBtn = new QPushButton(bi("检测源码", "Inspect"), sourceGroup);
        inspectSourceBtn->setObjectName(QStringLiteral("inspectWineSourceButton"));
        localRow->addWidget(sourceDirEdit, 1);
        localRow->addWidget(browseSourceBtn);
        localRow->addWidget(inspectSourceBtn);
        localContainer = new QWidget(sourceGroup);
        localContainer->setLayout(localRow);
        localRow->setContentsMargins(0, 0, 0, 0);
        form->addRow(bi("本地源码目录", "Local Source Dir"), localContainer);

        remoteContainer = new QWidget(sourceGroup);
        auto *remoteLayout = new QVBoxLayout(remoteContainer);
        remoteLayout->setContentsMargins(0, 0, 0, 0);
        remoteLayout->setSpacing(6);
        auto *remoteTop = new QHBoxLayout;
        remoteUrlEdit = new QLineEdit(remoteContainer);
        remoteUrlEdit->setObjectName(QStringLiteral("selfHealRemoteUrlEdit"));
        remoteUrlEdit->setPlaceholderText(bi("https://server/wine.git 或 https://.../wine-11.23.tar.xz",
                                             "https://server/wine.git or https://.../wine-11.23.tar.xz"));
        syncRemoteBtn = new QPushButton(bi("拉取/同步源码", "Sync Source"), remoteContainer);
        syncRemoteBtn->setObjectName(QStringLiteral("syncRemoteWineSourceButton"));
        remoteTop->addWidget(remoteUrlEdit, 1);
        remoteTop->addWidget(syncRemoteBtn);
        remoteLayout->addLayout(remoteTop);
        remoteRefEdit = new QLineEdit(remoteContainer);
        remoteRefEdit->setObjectName(QStringLiteral("selfHealRemoteRefEdit"));
        remoteRefEdit->setPlaceholderText(bi("可选分支 / Tag（如 wine-11.23）", "Optional branch / tag (e.g. wine-11.23)"));
        remoteLayout->addWidget(remoteRefEdit);
        form->addRow(bi("服务器源码地址", "Remote Source URL"), remoteContainer);

        auto *buildRow = new QHBoxLayout;
        buildDirEdit = new QLineEdit(sourceGroup);
        buildDirEdit->setObjectName(QStringLiteral("selfHealBuildDirEdit"));
        buildDirEdit->setPlaceholderText(bi("留空自动使用缓存目录（可指定已预热的构建目录以秒级重编）",
                                            "Leave empty for auto cache (or select a pre-warmed build dir for instant rebuilds)"));
        browseBuildBtn = new QPushButton(bi("浏览…", "Browse…"), sourceGroup);
        buildRow->addWidget(buildDirEdit, 1);
        buildRow->addWidget(browseBuildBtn);
        auto *buildWrap = new QWidget(sourceGroup);
        buildWrap->setLayout(buildRow);
        buildRow->setContentsMargins(0, 0, 0, 0);
        form->addRow(bi("增量构建目录", "Build Cache Dir"), buildWrap);

        auto *tuneRow = new QHBoxLayout;
        maxIterSpin = new QSpinBox(sourceGroup);
        maxIterSpin->setObjectName(QStringLiteral("selfHealMaxIterSpin"));
        maxIterSpin->setRange(1, 8);
        maxIterSpin->setValue(4);
        jobsSpin = new QSpinBox(sourceGroup);
        jobsSpin->setObjectName(QStringLiteral("selfHealJobsSpin"));
        jobsSpin->setRange(1, 16);
        jobsSpin->setValue(4);
        tuneRow->addWidget(new QLabel(bi("最大自修复轮数：", "Max Patch Rounds:"), sourceGroup));
        tuneRow->addWidget(maxIterSpin);
        tuneRow->addSpacing(14);
        tuneRow->addWidget(new QLabel(bi("编译线程数：", "Build Jobs:"), sourceGroup));
        tuneRow->addWidget(jobsSpin);
        tuneRow->addStretch();
        auto *tuneWrap = new QWidget(sourceGroup);
        tuneWrap->setLayout(tuneRow);
        tuneRow->setContentsMargins(0, 0, 0, 0);
        form->addRow(bi("验证与编译参数", "Tuning"), tuneWrap);

        layout->addWidget(sourceGroup);

        buildEnvCard = new QFrame(this);
        buildEnvCard->setObjectName(QStringLiteral("selfHealBuildEnvCard"));
        buildEnvCard->setStyleSheet(QStringLiteral(
            "QFrame#selfHealBuildEnvCard { background:#F8F9FA; border:1px solid #D1D1D6; border-radius:8px; padding:6px; }"));
        auto *buildEnvLayout = new QHBoxLayout(buildEnvCard);
        buildEnvLayout->setContentsMargins(10, 8, 10, 8);
        buildEnvLayout->setSpacing(8);
        buildEnvLabel = new QLabel(bi("正在检测本机 Wine 编译环境…", "Checking local Wine build environment…"), buildEnvCard);
        buildEnvLabel->setObjectName(QStringLiteral("selfHealBuildEnvLabel"));
        buildEnvLabel->setWordWrap(true);
        buildEnvLayout->addWidget(buildEnvLabel, 1);
        copyBuildCmdBtn = new QPushButton(bi("复制安装命令", "Copy Command"), buildEnvCard);
        copyBuildCmdBtn->setObjectName(QStringLiteral("selfHealCopyBuildCmdButton"));
        copyBuildCmdBtn->setVisible(false);
        installBuildEnvBtn = new QPushButton(bi("安装编译环境…", "Install Build Tools…"), buildEnvCard);
        installBuildEnvBtn->setObjectName(QStringLiteral("selfHealInstallBuildEnvButton"));
        installBuildEnvBtn->setVisible(false);
        recheckBuildEnvBtn = new QPushButton(bi("重新检测", "Re-check"), buildEnvCard);
        recheckBuildEnvBtn->setObjectName(QStringLiteral("selfHealRecheckBuildEnvButton"));
        buildEnvLayout->addWidget(copyBuildCmdBtn);
        buildEnvLayout->addWidget(installBuildEnvBtn);
        buildEnvLayout->addWidget(recheckBuildEnvBtn);
        layout->addWidget(buildEnvCard);

        runtimeBindCard = new QFrame(this);
        runtimeBindCard->setObjectName(QStringLiteral("selfHealRuntimeBindCard"));
        runtimeBindCard->setStyleSheet(QStringLiteral(
            "QFrame#selfHealRuntimeBindCard { background:#F8F9FA; border:1px solid #D1D1D6; border-radius:8px; padding:6px; }"));
        auto *bindLayout = new QHBoxLayout(runtimeBindCard);
        bindLayout->setContentsMargins(10, 8, 10, 8);
        bindLayout->setSpacing(8);
        runtimeBindLabel = new QLabel(
            bi("说明：启用源码修复后，程序将强制使用所选源码对应的 Wine 运行环境。",
               "Note: When self-healing is enabled, ExeHarbor locks its runtime to the selected Wine source."),
            runtimeBindCard);
        runtimeBindLabel->setObjectName(QStringLiteral("selfHealRuntimeBindLabel"));
        runtimeBindLabel->setWordWrap(true);
        bindLayout->addWidget(runtimeBindLabel, 1);
        prepareRuntimeBtn = new QPushButton(bi("编译并绑定源码 Wine", "Build && Bind Source Wine"), runtimeBindCard);
        prepareRuntimeBtn->setObjectName(QStringLiteral("selfHealPrepareRuntimeButton"));
        bindLayout->addWidget(prepareRuntimeBtn);
        layout->addWidget(runtimeBindCard);

        statusLabel = new QLabel(bi("正在读取 Wine 代码自修复状态…", "Loading Wine self-heal status…"), this);
        statusLabel->setObjectName(QStringLiteral("selfHealStatusLabel"));
        statusLabel->setWordWrap(true);
        layout->addWidget(statusLabel);

        auto *patchGroup = new QGroupBox(bi("已验证通过的 Wine Patch（可查看并导出给用户）",
                                            "Verified Wine Self-Heal Patches"), this);
        auto *patchLayout = new QVBoxLayout(patchGroup);
        patchesList = new QListWidget(patchGroup);
        patchesList->setObjectName(QStringLiteral("selfHealPatchesList"));
        patchLayout->addWidget(patchesList, 1);
        auto *patchBtns = new QHBoxLayout;
        patchBtns->addStretch();
        viewPatchBtn = new QPushButton(bi("查看补丁…", "View Patch…"), patchGroup);
        viewPatchBtn->setObjectName(QStringLiteral("selfHealViewPatchButton"));
        viewPatchBtn->setEnabled(false);
        exportPatchBtn = new QPushButton(bi("导出 .patch…", "Export .patch…"), patchGroup);
        exportPatchBtn->setObjectName(QStringLiteral("selfHealExportPatchButton"));
        exportPatchBtn->setEnabled(false);
        patchBtns->addWidget(viewPatchBtn);
        patchBtns->addWidget(exportPatchBtn);
        patchLayout->addLayout(patchBtns);
        layout->addWidget(patchGroup, 1);

        buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        layout->addWidget(buttons);

        connect(enableCheck, &QCheckBox::toggled, this, [this](bool checked) {
            if (!checked || applyingStatus || !lastStatusLoaded)
                return;
            if (!lastToolchainReady)
                promptInstallBuildEnvironment();
        });
        connect(copyBuildCmdBtn, &QPushButton::clicked, this, [this] {
            if (!lastInstallCommand.isEmpty()) {
                if (auto *cb = QApplication::clipboard())
                    cb->setText(lastInstallCommand);
                statusLabel->setText(bi("已复制编译环境安装命令到剪贴板。", "Copied build environment install command to clipboard."));
            }
        });
        connect(installBuildEnvBtn, &QPushButton::clicked, this, [this] { promptInstallBuildEnvironment(); });
        connect(recheckBuildEnvBtn, &QPushButton::clicked, this, [this] { loadStatus(); });
        connect(prepareRuntimeBtn, &QPushButton::clicked, this, [this] { prepareSourceRuntime(); });
        connect(sourceMode, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { updateModeVisibility(); });
        connect(browseSourceBtn, &QPushButton::clicked, this, [this] {
            const auto dir = QFileDialog::getExistingDirectory(this, bi("选择 Wine 源码目录", "Select Wine Source Directory"), sourceDirEdit->text());
            if (!dir.isEmpty())
                sourceDirEdit->setText(dir);
        });
        connect(browseBuildBtn, &QPushButton::clicked, this, [this] {
            const auto dir = QFileDialog::getExistingDirectory(this, bi("选择 Wine 增量构建目录", "Select Wine Build Directory"), buildDirEdit->text());
            if (!dir.isEmpty())
                buildDirEdit->setText(dir);
        });
        connect(inspectSourceBtn, &QPushButton::clicked, this, [this] {
            const QString dir = sourceDirEdit->text().trimmed();
            if (dir.isEmpty()) {
                statusLabel->setText(bi("请先选择或填写本地 Wine 源码目录。", "Please choose a local Wine source directory first."));
                return;
            }
            setControlsEnabled(false);
            runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("inspect"), dir}, this, [this](const ProcessResult &res) {
                setControlsEnabled(true);
                if (!res.error.isEmpty()) {
                    statusLabel->setText(res.error);
                    return;
                }
                const auto obj = res.json().object();
                statusLabel->setText(value(obj, "message"));
            });
        });
        connect(syncRemoteBtn, &QPushButton::clicked, this, [this] {
            saveConfig(true);
        });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, this, [this] { saveConfig(false); });
        connect(patchesList, &QListWidget::currentRowChanged, this, [this](int row) {
            const bool valid = row >= 0 && row < patchRecords.size();
            viewPatchBtn->setEnabled(valid);
            exportPatchBtn->setEnabled(valid);
        });
        connect(viewPatchBtn, &QPushButton::clicked, this, [this] {
            const int row = patchesList->currentRow();
            if (row >= 0 && row < patchRecords.size())
                showWinePatchViewer(this, backendPath(), patchRecords[row].toObject());
        });
        connect(exportPatchBtn, &QPushButton::clicked, this, [this] {
            const int row = patchesList->currentRow();
            if (row < 0 || row >= patchRecords.size())
                return;
            const auto obj = patchRecords[row].toObject();
            const QString key = obj.value(QStringLiteral("id")).toInt() > 0
                ? QString::number(obj.value(QStringLiteral("id")).toInt())
                : value(obj, "sha256");
            showWinePatchExport(this, backendPath(), key, value(obj, "app_name"));
        });

        updateModeVisibility();
        loadStatus();
        loadPatches();
    }

private:
    void setControlsEnabled(bool enabled)
    {
        for (auto *w : QList<QWidget *>{enableCheck, sourceMode, sourceDirEdit, browseSourceBtn,
                                        inspectSourceBtn, remoteUrlEdit, remoteRefEdit, syncRemoteBtn,
                                        buildDirEdit, browseBuildBtn, maxIterSpin, jobsSpin,
                                        copyBuildCmdBtn, installBuildEnvBtn, recheckBuildEnvBtn,
                                        prepareRuntimeBtn, buttons}) {
            if (w) w->setEnabled(enabled);
        }
    }

    void updateModeVisibility()
    {
        const bool isRemote = sourceMode->currentData().toString() == QLatin1String("remote");
        localContainer->setVisible(!isRemote);
        if (auto *lbl = sourceForm ? sourceForm->labelForField(localContainer) : nullptr)
            lbl->setVisible(!isRemote);
        remoteContainer->setVisible(isRemote);
        if (auto *lbl = sourceForm ? sourceForm->labelForField(remoteContainer) : nullptr)
            lbl->setVisible(isRemote);
    }

    void applyStatusJson(const QJsonObject &st)
    {
        applyingStatus = true;
        const auto cfg = st.value(QStringLiteral("config")).toObject();
        enableCheck->setChecked(cfg.value(QStringLiteral("enabled")).toBool());
        const int idx = sourceMode->findData(value(cfg, "source_mode"));
        if (idx >= 0)
            sourceMode->setCurrentIndex(idx);
        sourceDirEdit->setText(value(cfg, "source_dir"));
        remoteUrlEdit->setText(value(cfg, "remote_url"));
        remoteRefEdit->setText(value(cfg, "remote_ref"));
        buildDirEdit->setText(value(cfg, "build_dir"));
        maxIterSpin->setValue(qBound(1, cfg.value(QStringLiteral("max_iterations")).toInt(4), 8));
        jobsSpin->setValue(qBound(1, cfg.value(QStringLiteral("build_jobs")).toInt(4), 16));
        applyingStatus = false;
        lastStatusLoaded = true;
        updateModeVisibility();

        const bool hasToolchain = st.contains(QStringLiteral("toolchain"));
        const auto tc = st.value(QStringLiteral("toolchain")).toObject();
        lastToolchainReady = hasToolchain ? tc.value(QStringLiteral("ready")).toBool() : st.value(QStringLiteral("ready")).toBool(true);
        lastCanPkexecInstall = tc.value(QStringLiteral("can_pkexec_install")).toBool();
        lastInstallCommand = value(tc, "install_command");
        lastMissingItems.clear();
        for (const auto &v : tc.value(QStringLiteral("missing")).toArray())
            lastMissingItems.append(v.toString());

        if (lastToolchainReady) {
            buildEnvCard->setStyleSheet(QStringLiteral(
                "QFrame#selfHealBuildEnvCard { background:#ECFDF3; border:1px solid #A6F4C5; border-radius:8px; padding:6px; }"));
            buildEnvLabel->setText(bi("✓ 编译环境已就绪（make / gcc / mingw-w64 / pkg-config 及基础开发库齐全）",
                                      "✓ Build environment ready (make, gcc, mingw-w64, pkg-config, and dev libraries present)"));
            installBuildEnvBtn->setVisible(false);
            copyBuildCmdBtn->setVisible(false);
        } else {
            buildEnvCard->setStyleSheet(QStringLiteral(
                "QFrame#selfHealBuildEnvCard { background:#FFFBEB; border:1px solid #FCD34D; border-radius:8px; padding:6px; }"));
            QString warn = bi("⚠ 缺少 Wine 编译环境：%1", "⚠ Missing Wine build environment: %1")
                .arg(lastMissingItems.join(QStringLiteral(", ")));
            if (!lastInstallCommand.isEmpty())
                warn += QStringLiteral("\n") + lastInstallCommand;
            buildEnvLabel->setText(warn);
            installBuildEnvBtn->setVisible(true);
            copyBuildCmdBtn->setVisible(!lastInstallCommand.isEmpty());
        }

        const QString srcVer = value(st, "source_version");
        const QString activeVer = value(st, "active_wine_version");
        const QString srcRtDir = value(st, "source_runtime_dir");
        const bool mismatch = st.value(QStringLiteral("runtime_mismatch")).toBool();
        const bool bound = st.value(QStringLiteral("runtime_bound_to_source")).toBool();
        const bool enabled = st.value(QStringLiteral("enabled")).toBool();

        if (enabled && mismatch) {
            runtimeBindCard->setStyleSheet(QStringLiteral(
                "QFrame#selfHealRuntimeBindCard { background:#FFFBEB; border:1px solid #FCD34D; border-radius:8px; padding:6px; }"));
            runtimeBindLabel->setText(bi("⚠ 源码为 %1，当前 Wine 运行时为 %2；启用源码修复后必须使用源码对应的 Wine，请点击右侧编译并绑定。",
                                         "⚠ Source is %1, active Wine is %2. Self-healing requires running the source Wine — click Build & Bind.")
                                          .arg(srcVer.isEmpty() ? QStringLiteral("Wine") : srcVer,
                                               activeVer.isEmpty() ? bi("未检测到", "unknown") : activeVer));
            prepareRuntimeBtn->setText(bi("编译并绑定源码 Wine", "Build && Bind Source Wine"));
            prepareRuntimeBtn->setVisible(true);
        } else if (enabled && bound) {
            runtimeBindCard->setStyleSheet(QStringLiteral(
                "QFrame#selfHealRuntimeBindCard { background:#ECFDF3; border:1px solid #A6F4C5; border-radius:8px; padding:6px; }"));
            const QString verDisplay = !value(st, "source_runtime_version").isEmpty()
                ? value(st, "source_runtime_version")
                : (!activeVer.isEmpty() ? activeVer : srcVer);
            runtimeBindLabel->setText(srcRtDir.isEmpty()
                ? bi("✓ 当前运行环境已与源码版本一致（%1）", "✓ Active Wine runtime matches source (%1)").arg(verDisplay)
                : bi("✓ 运行环境已自动锁定为源码 Wine（%1）\n路径：%2",
                     "✓ Active Wine runtime locked to source Wine (%1)\nPath: %2").arg(verDisplay, srcRtDir));
            prepareRuntimeBtn->setVisible(false);
        } else {
            runtimeBindCard->setStyleSheet(QStringLiteral(
                "QFrame#selfHealRuntimeBindCard { background:#F8F9FA; border:1px solid #D1D1D6; border-radius:8px; padding:6px; }"));
            runtimeBindLabel->setText(bi("说明：启用源码修复并指定 Wine 源码后，程序会自动切换并锁定使用该源码编译的 Wine 运行环境。",
                                         "Note: Once enabled with a Wine source tree, ExeHarbor locks its runtime to the Wine built from that source."));
            prepareRuntimeBtn->setText(bi("编译并绑定源码 Wine", "Build && Bind Source Wine"));
            prepareRuntimeBtn->setVisible(!sourceDirEdit->text().trimmed().isEmpty() || !remoteUrlEdit->text().trimmed().isEmpty());
        }

        statusLabel->setText(value(st, "message"));
    }

    void promptInstallBuildEnvironment()
    {
        if (lastToolchainReady)
            return;
        QMessageBox box(this);
        box.setObjectName(QStringLiteral("selfHealBuildEnvPromptDialog"));
        box.setIcon(QMessageBox::Warning);
        box.setWindowTitle(bi("需要安装 Wine 编译环境", "Wine Build Environment Required"));
        QString detail = bi("启用 Wine 代码自修复需要在本机编译 Wine 源码，但当前缺少以下编译工具或开发库：\n%1\n\n"
                            "安装命令：\n%2",
                            "Wine source self-healing requires a local Wine build environment. Missing tools or dev libraries:\n%1\n\n"
                            "Install command:\n%2")
            .arg(lastMissingItems.join(QStringLiteral(", ")),
                 lastInstallCommand.isEmpty() ? QStringLiteral("(N/A)") : lastInstallCommand);
        box.setText(detail);
        QPushButton *autoInstallBtn = nullptr;
        if (lastCanPkexecInstall)
            autoInstallBtn = box.addButton(bi("一键安装编译环境", "Install Build Tools"), QMessageBox::AcceptRole);
        auto *copyBtn = box.addButton(bi("复制安装命令", "Copy Command"), QMessageBox::ActionRole);
        box.addButton(bi("稍后安装", "Later"), QMessageBox::RejectRole);
        box.exec();
        if (autoInstallBtn && box.clickedButton() == autoInstallBtn) {
            setControlsEnabled(false);
            statusLabel->setText(bi("正在通过系统授权安装 Wine 编译环境，请稍候…",
                                    "Installing Wine build environment with system authorization…"));
            runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("install-build-deps")}, this,
                       [this](const ProcessResult &res) {
                setControlsEnabled(true);
                if (!res.error.isEmpty()) {
                    statusLabel->setText(res.error);
                    return;
                }
                statusLabel->setText(value(res.json().object(), "message"));
                loadStatus();
            });
        } else if (box.clickedButton() == copyBtn && !lastInstallCommand.isEmpty()) {
            if (auto *cb = QApplication::clipboard())
                cb->setText(lastInstallCommand);
            statusLabel->setText(bi("已复制编译环境安装命令到剪贴板。", "Copied build environment install command to clipboard."));
        }
    }

    void prepareSourceRuntime()
    {
        if (!lastToolchainReady) {
            promptInstallBuildEnvironment();
            return;
        }
        const QJsonObject spec{
            {QStringLiteral("enabled"), true},
            {QStringLiteral("source_mode"), sourceMode->currentData().toString()},
            {QStringLiteral("source_dir"), sourceDirEdit->text().trimmed()},
            {QStringLiteral("remote_url"), remoteUrlEdit->text().trimmed()},
            {QStringLiteral("remote_ref"), remoteRefEdit->text().trimmed()},
            {QStringLiteral("build_dir"), buildDirEdit->text().trimmed()},
            {QStringLiteral("max_iterations"), maxIterSpin->value()},
            {QStringLiteral("build_jobs"), jobsSpin->value()},
        };
        setControlsEnabled(false);
        statusLabel->setText(bi("正在编译并绑定所选源码对应的 Wine 运行时（首次完整编译耗时较长，已有构建目录将直接复用）…",
                                "Building and binding Wine runtime from selected source (reuses pre-built runtime when present)…"));
        const QByteArray body = QJsonDocument(spec).toJson(QJsonDocument::Compact);
        runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("configure"), QStringLiteral("--spec-stdin")},
                   this, [this](const ProcessResult &res) {
            if (!res.error.isEmpty()) {
                setControlsEnabled(true);
                statusLabel->setText(res.error);
                return;
            }
            runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("prepare-runtime")}, this,
                       [this](const ProcessResult &prepRes) {
                setControlsEnabled(true);
                if (!prepRes.error.isEmpty()) {
                    statusLabel->setText(prepRes.error);
                    return;
                }
                const auto obj = prepRes.json().object();
                if (obj.contains(QStringLiteral("status")))
                    applyStatusJson(obj.value(QStringLiteral("status")).toObject());
                else
                    loadStatus();
                if (!value(obj, "message").isEmpty())
                    statusLabel->setText(value(obj, "message"));
            });
        }, body);
    }

    void loadStatus()
    {
        setControlsEnabled(false);
        runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("status")}, this, [this](const ProcessResult &res) {
            setControlsEnabled(true);
            if (!res.error.isEmpty()) {
                statusLabel->setText(res.error);
                return;
            }
            applyStatusJson(res.json().object());
        });
    }

    void loadPatches()
    {
        runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("patches")}, this, [this](const ProcessResult &res) {
            patchesList->clear();
            patchRecords = QJsonArray{};
            if (!res.error.isEmpty())
                return;
            patchRecords = res.json().object().value(QStringLiteral("patches")).toArray();
            for (const auto &item : patchRecords) {
                const auto obj = item.toObject();
                const QString label = QStringLiteral("#%1  %2  [%3 → %4]  %5")
                    .arg(obj.value(QStringLiteral("id")).toInt())
                    .arg(value(obj, "app_name").isEmpty() ? value(obj, "sha256").left(12) : value(obj, "app_name"))
                    .arg(value(obj, "original_failure_code"))
                    .arg(value(obj, "verified_target"))
                    .arg(value(obj, "summary").left(80));
                patchesList->addItem(label);
            }
            viewPatchBtn->setEnabled(false);
            exportPatchBtn->setEnabled(false);
        });
    }

    void saveConfig(bool syncRemoteAfter)
    {
        const QJsonObject spec{
            {QStringLiteral("enabled"), enableCheck->isChecked()},
            {QStringLiteral("source_mode"), sourceMode->currentData().toString()},
            {QStringLiteral("source_dir"), sourceDirEdit->text().trimmed()},
            {QStringLiteral("remote_url"), remoteUrlEdit->text().trimmed()},
            {QStringLiteral("remote_ref"), remoteRefEdit->text().trimmed()},
            {QStringLiteral("build_dir"), buildDirEdit->text().trimmed()},
            {QStringLiteral("max_iterations"), maxIterSpin->value()},
            {QStringLiteral("build_jobs"), jobsSpin->value()},
        };
        setControlsEnabled(false);
        statusLabel->setText(syncRemoteAfter
            ? bi("正在保存并同步远程服务器 Wine 源码…", "Saving and syncing remote Wine source…")
            : bi("正在保存 Wine 代码自修复配置…", "Saving Wine self-heal configuration…"));
        const QByteArray body = QJsonDocument(spec).toJson(QJsonDocument::Compact);
        runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("configure"), QStringLiteral("--spec-stdin")},
                   this, [this, syncRemoteAfter](const ProcessResult &res) {
            if (!res.error.isEmpty()) {
                setControlsEnabled(true);
                statusLabel->setText(res.error);
                return;
            }
            if (!syncRemoteAfter) {
                setControlsEnabled(true);
                applyStatusJson(res.json().object());
                return;
            }
            runBackend({QStringLiteral("wine-self-heal"), QStringLiteral("sync-remote")},
                       this, [this](const ProcessResult &syncRes) {
                setControlsEnabled(true);
                if (!syncRes.error.isEmpty()) {
                    statusLabel->setText(syncRes.error);
                    return;
                }
                loadStatus();
            });
        }, body);
    }

    QCheckBox *enableCheck = nullptr;
    QFormLayout *sourceForm = nullptr;
    QComboBox *sourceMode = nullptr;
    QWidget *localContainer = nullptr;
    QLineEdit *sourceDirEdit = nullptr;
    QPushButton *browseSourceBtn = nullptr;
    QPushButton *inspectSourceBtn = nullptr;
    QWidget *remoteContainer = nullptr;
    QLineEdit *remoteUrlEdit = nullptr;
    QLineEdit *remoteRefEdit = nullptr;
    QPushButton *syncRemoteBtn = nullptr;
    QLineEdit *buildDirEdit = nullptr;
    QPushButton *browseBuildBtn = nullptr;
    QSpinBox *maxIterSpin = nullptr;
    QSpinBox *jobsSpin = nullptr;
    QFrame *buildEnvCard = nullptr;
    QLabel *buildEnvLabel = nullptr;
    QPushButton *copyBuildCmdBtn = nullptr;
    QPushButton *installBuildEnvBtn = nullptr;
    QPushButton *recheckBuildEnvBtn = nullptr;
    QFrame *runtimeBindCard = nullptr;
    QLabel *runtimeBindLabel = nullptr;
    QPushButton *prepareRuntimeBtn = nullptr;
    QLabel *statusLabel = nullptr;
    QListWidget *patchesList = nullptr;
    QPushButton *viewPatchBtn = nullptr;
    QPushButton *exportPatchBtn = nullptr;
    QDialogButtonBox *buttons = nullptr;
    QJsonArray patchRecords;
    bool applyingStatus = false;
    bool lastStatusLoaded = false;
    bool lastToolchainReady = true;
    bool lastCanPkexecInstall = false;
    QString lastInstallCommand;
    QStringList lastMissingItems;
};

class AnalysisProviderDialog final : public QDialog
{
public:
    explicit AnalysisProviderDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("分析后端", "Analysis Provider"));
        resize(475, 220);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        provider = new QComboBox(this);
        provider->setAccessibleName(bi("后端类型", "Provider Type"));
        provider->addItems({bi("本地分析", "Local Analysis"), bi("远程分析", "Remote Analysis"), bi("离线分析", "Offline Analysis")});
        layout->addWidget(provider);
        auto *urlLabel = new QLabel(bi("服务根地址", "Server Base URL"), this);
        url = new QLineEdit(this);
        url->setAccessibleName(urlLabel->text());
        url->setPlaceholderText(QStringLiteral("http://127.0.0.1:8765"));
        url->setMaxLength(512);
        urlLabel->setBuddy(url);
        layout->addWidget(urlLabel);
        layout->addWidget(url);
        auto *tokenLabel = new QLabel(bi("远程 API Token", "Remote API Token"), this);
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
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        save = buttons->addButton(bi("应用设置", "Apply"), QDialogButtonBox::ActionRole);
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
            ? bi("正在检查远程服务与 Token…", "Checking remote service and token…")
            : bi("正在读取分析设置…", "Loading analysis settings…"));
        updateActions();
        runBackend({QStringLiteral("--json"), QStringLiteral("analysis-provider"), operation}, this,
                   [this, operation](const ProcessResult &result) {
            busy = false;
            const QJsonObject data = result.json().object();
            const QString mode = value(data, "provider");
            if (!result.error.isEmpty() || (mode != QStringLiteral("local") && mode != QStringLiteral("remote")
                                           && mode != QStringLiteral("offline"))) {
                status->setText(result.error.isEmpty() ? bi("分析设置响应无效。", "Invalid analysis settings response.") : result.error);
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
            status->setText(bi("当前使用%1。", "Currently using %1.").arg(provider->currentText()));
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
        setWindowTitle(bi("安装 %1", "Install %1").arg(QFileInfo(file).fileName()));
        resize(680, 580);
        setMinimumSize(580, 480);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(18, 16, 18, 16);
        layout->setSpacing(12);
        progress = new InstallProgressWidget(QFileInfo(file).fileName(), this);
        layout->addWidget(progress);
        previousFailureCard = new QFrame(this);
        previousFailureCard->setObjectName(QStringLiteral("previousFailureBanner"));
        previousFailureCard->setStyleSheet(QStringLiteral(
            "QFrame#previousFailureBanner { background: #FFF8EC; border: 1px solid #F5C26B; border-radius: 10px; }"));
        auto *pfLayout = new QVBoxLayout(previousFailureCard);
        pfLayout->setContentsMargins(12, 10, 12, 10);
        pfLayout->setSpacing(8);
        previousFailureLabel = new QLabel(previousFailureCard);
        previousFailureLabel->setWordWrap(true);
        previousFailureLabel->setStyleSheet(QStringLiteral("color: #7A4400; font-size: 13px;"));
        pfLayout->addWidget(previousFailureLabel);
        auto *pfButtons = new QHBoxLayout;
        pfButtons->addStretch();
        cancelFailedBtn = new QPushButton(bi("取消", "Cancel"), previousFailureCard);
        cancelFailedBtn->setObjectName(QStringLiteral("cancelFailedInstallButton"));
        retryFailedBtn = new QPushButton(bi("重新尝试安装", "Retry Installation"), previousFailureCard);
        retryFailedBtn->setObjectName(QStringLiteral("retryFailedInstallButton"));
        ExeHarborTheme::setRole(retryFailedBtn, "primary");
        pfButtons->addWidget(cancelFailedBtn);
        pfButtons->addWidget(retryFailedBtn);
        pfLayout->addLayout(pfButtons);
        previousFailureCard->hide();
        layout->addWidget(previousFailureCard);
        connect(retryFailedBtn, &QPushButton::clicked, this, [this] { retryAfterPreviousFailure(); });
        connect(cancelFailedBtn, &QPushButton::clicked, this, &InstallDialog::reject);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        status->hide();
        layout->addWidget(status);
        optionsCard = new QGroupBox(bi("安装选项", "Installation Options"), this);
        auto *optLayout = new QVBoxLayout(optionsCard);
        optLayout->setSpacing(8);
        localPanel = new QWidget(optionsCard);
        auto *localLayout = new QVBoxLayout(localPanel);
        localLayout->setContentsMargins(0, 4, 0, 0);
        auto *localButtons = new QHBoxLayout;
        addLocal = new QPushButton(bi("添加本地依赖…", "Add Local Dependency…"), localPanel);
        addRemote = new QPushButton(bi("从服务下载依赖…", "Download Dependency…"), localPanel);
        addRemote->hide();
        editLocal = new QPushButton(bi("设置安装参数…", "Edit Arguments…"), localPanel);
        removeLocal = new QPushButton(bi("移除依赖", "Remove"), localPanel);
        localButtons->addWidget(addLocal);
        localButtons->addWidget(addRemote);
        localButtons->addWidget(editLocal);
        localButtons->addWidget(removeLocal);
        localButtons->addStretch();
        localLayout->addLayout(localButtons);
        localList = new QListWidget(localPanel);
        localList->setAccessibleName(bi("本地依赖清单", "Local Dependencies"));
        localList->setMaximumHeight(94);
        localList->hide();
        localLayout->addWidget(localList);
        dependencies = new QCheckBox(bi("自动安装检测到的运行库（Winetricks / Wine Mono）",
                                        "Automatically install detected runtimes (Winetricks / Wine Mono)"), optionsCard);
        const auto runtimes = recoveryContext["runtime_repairs"].toArray();
        if (!runtimes.isEmpty()) {
            QStringList names;
            for (const auto &entry : runtimes)
                names.append(entry.toString());
            dependencies->setText(bi("使用原任务补齐的离线运行库（%1）",
                                     "Use offline runtimes resolved by previous task (%1)").arg(names.join(", ")));
        }
        dependencies->setChecked(true);
        optLayout->addWidget(dependencies);
        trial = new QCheckBox(bi("先在独立 Wine 沙箱中试装验证（推荐）",
                                 "Run isolated Wine sandbox trial first (Recommended)"), optionsCard);
        trial->setEnabled(false);
        optLayout->addWidget(trial);
        remoteTrial = new QCheckBox(bi("使用服务端试装并申请放行",
                                       "Use remote server trial and request approval"), optionsCard);
        remoteTrial->hide();
        optLayout->addWidget(remoteTrial);
        autoWizard = new QCheckBox(bi("自动操作安装向导（协议和安装选项由你确认）",
                                      "Automate installer wizard clicks (license and options remain yours)"), optionsCard);
        autoWizard->setChecked(forceInstaller);
        optLayout->addWidget(autoWizard);
        launch = new QCheckBox(requireLogin
            ? bi("安装后启动并验证登录输入框", "Launch after install and verify login controls")
            : bi("安装完成后自动启动", "Launch automatically after installation"), optionsCard);
        launch->setChecked(true);
        optLayout->addWidget(launch);
        optLayout->addWidget(localPanel);
        layout->addWidget(optionsCard);

        auto *detailToggleRow = new QHBoxLayout;
        toggleDetailsBtn = new QPushButton(bi("查看详细分析计划 ▸", "Show Analysis Plan ▸"), this);
        ExeHarborTheme::setRole(toggleDetailsBtn, "ghost");
        detailToggleRow->addWidget(toggleDetailsBtn);
        detailToggleRow->addStretch();
        layout->addLayout(detailToggleRow);

        details = new QPlainTextEdit(this);
        details->setReadOnly(true);
        details->setAccessibleName(bi("安装计划", "Installation Plan"));
        details->setMaximumHeight(150);
        details->hide();
        layout->addWidget(details, 1);
        connect(toggleDetailsBtn, &QPushButton::clicked, this, [this] {
            const bool showNow = !details->isVisible();
            details->setVisible(showNow);
            toggleDetailsBtn->setText(showNow
                ? bi("收起详细分析计划 ▾", "Hide Analysis Plan ▾")
                : bi("查看详细分析计划 ▸", "Show Analysis Plan ▸"));
        });

        stageTimer = new QTimer(this);
        stageTimer->setInterval(3500);
        connect(stageTimer, &QTimer::timeout, this, [this] { advanceSimulatedInstallPhase(); });

        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        localizeButtonBox(buttons);
        action = buttons->addButton(bi("开始安装", "Install"), QDialogButtonBox::ActionRole);
        ExeHarborTheme::setRole(action, "primary");
        action->setDefault(true);
        cancelButton = buttons->button(QDialogButtonBox::Cancel);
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
            if (hasPreviousFailure)
                retryAfterPreviousFailure();
            else if (prepared.isEmpty())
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
            progress->finishCancelled(bi("正在取消安装并回滚容器…", "Cancelling installation and rolling back container…"));
            status->setText(bi("正在取消安装。程序会清理本次任务的文件或回滚容器。",
                               "Cancelling installation. Files will be cleaned up or container rolled back."));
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
            ? bi("交互运行库将在正式安装时运行，跳过试装", "Interactive dependencies run during formal install; skipping trial")
            : bi("先在独立 Wine 沙箱中试装验证（推荐）", "Run isolated Wine sandbox trial first (Recommended)"));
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
                ? bi("由安装器判断", "Auto") : value(entry, "arch");
            const QString mode = kind == QStringLiteral("dll") ? bi("复制到程序目录", "Copy to App Dir")
                : interactiveDependency(entry) ? bi("交互安装", "Interactive") : bi("带参数运行", "Run with Args");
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
            bi("选择本地 DLL 或运行库安装包", "Select Local DLL or Runtime Installer"), QFileInfo(file).absolutePath(),
            bi("Windows 依赖 (*.dll *.DLL *.exe *.EXE *.msi *.MSI)", "Windows Dependencies (*.dll *.DLL *.exe *.EXE *.msi *.MSI)"));
        if (files.isEmpty())
            return;
        const QString previousStatus = status->text();
        setBusy(true, bi("正在读取本地依赖和 SHA-256…", "Inspecting local dependencies and SHA-256…"));
        runInstallationStep(QStringList{QStringLiteral("--json"), QStringLiteral("inspect-dependencies"),
                                       QStringLiteral("--")} + files,
                   [this, previousStatus](const ProcessResult &result) {
            setBusy(false, previousStatus);
            if (!result.error.isEmpty() || !result.json().isArray()) {
                QMessageBox::warning(this, bi("无法添加本地依赖", "Cannot Add Dependency"),
                    result.error.isEmpty() ? bi("依赖信息格式无效。", "Invalid dependency metadata format.") : result.error);
                return;
            }
            addDependencies(result.json().array());
        });
    }

    void downloadDependency()
    {
        bool accepted = false;
        const QString url = value(prepared, "remote_url");
        const QString sha = QInputDialog::getText(this, bi("下载远程依赖", "Download Remote Dependency"),
            bi("从 %1 下载。请输入服务器管理员提供的制品 SHA-256。",
               "Download from %1. Enter the artifact SHA-256 provided by your server administrator.").arg(url),
            QLineEdit::Normal, {}, &accepted).trimmed().toLower();
        if (!accepted || sha.isEmpty())
            return;
        const QString previousStatus = status->text();
        setBusy(true, bi("正在下载并校验依赖…", "Downloading and verifying dependency…"));
        runInstallationStep({QStringLiteral("--json"), QStringLiteral("remote-artifact"), QStringLiteral("download"),
                             QStringLiteral("--expected-url"), url, QStringLiteral("--"), sha},
                   [this, previousStatus](const ProcessResult &result) {
            setBusy(false, previousStatus);
            if (!result.error.isEmpty() || !result.json().isObject()) {
                QMessageBox::warning(this, bi("无法下载依赖", "Download Failed"),
                    result.error.isEmpty() ? bi("依赖信息格式无效。", "Invalid dependency metadata format.") : result.error);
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
                    QMessageBox::warning(this, bi("无法添加本地依赖", "Cannot Add Dependency"),
                        bi("%1 的架构 %2 与目标容器 %3 不兼容。", "%1 (%2) is incompatible with target container architecture %3.")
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
                    QMessageBox::warning(this, bi("无法添加本地依赖", "Cannot Add Dependency"),
                        duplicate ? bi("依赖重复或 DLL 同名：%1", "Duplicate dependency or DLL name: %1").arg(value(entry, "name"))
                                  : bi("最多可以添加 32 个本地依赖。", "At most 32 local dependencies may be added."));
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
        const QString text = QInputDialog::getMultiLineText(this, bi("运行库安装参数", "Dependency Installer Arguments"),
            bi("每行一个参数。留空时运行安装程序的交互界面。", "One argument per line. Leave empty to run interactively."),
            argumentText(entry), &accepted);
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
        confirm.setWindowTitle(bi("确认本地依赖", "Confirm Local Dependencies"));
        confirm.resize(650, 430);
        auto *layout = new QVBoxLayout(&confirm);
        auto *label = new QLabel(bi(
            "运行库先在当前应用的 Wine 容器中执行，DLL 随后复制到程序目录。请核对文件和参数。",
            "Runtime installers run inside this app's Wine container first; DLLs are then copied into the application folder. Please review."), &confirm);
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
                          ? bi("（交互运行）", " (Interactive)") : bi("（带参数运行）", " (With Args)"));
                const QString parameters = QString::fromUtf8(
                    QJsonDocument(dep.value(QStringLiteral("args")).toArray()).toJson(QJsonDocument::Compact));
                entries << bi("%1  %2\n架构 %3  SHA-256 %4\n参数 %5", "%1  %2\nArch %3  SHA-256 %4\nArgs %5").arg(
                    mode, value(dep, "path"), value(dep, "arch"), value(dep, "sha256"), parameters);
            }
        }
        review->setPlainText(entries.join(QStringLiteral("\n\n")));
        layout->addWidget(review);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, &confirm);
        localizeButtonBox(buttons);
        auto *apply = buttons->addButton(bi("确认安装", "Confirm Install"), QDialogButtonBox::AcceptRole);
        buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
        connect(apply, &QPushButton::clicked, &confirm, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &confirm, &QDialog::reject);
        layout->addWidget(buttons);
        return confirm.exec() == QDialog::Accepted;
    }

    void showFailure(const QString &message)
    {
        stageTimer->stop();
        setBusy(false, bi("操作失败", "Operation failed"));
        progress->finishError(bi("安装未能完成", "Installation failed"), message.section('\n', 0, 0));
        action->setText(bi("重试", "Retry"));
        QMessageBox::warning(this, bi("失败", "Error"), message);
    }

    void advanceSimulatedInstallPhase()
    {
        ++installPhaseTick;
        if (installUsesPreinstall) {
            if (installPhaseTick == 2)
                progress->setStage(InstallProgressWidget::Preinstalling,
                                   bi("正在隔离沙箱中执行静默预安装并检测程序入口…",
                                      "Running silent pre-install in isolated sandbox and detecting entrypoint…"));
            else if (installPhaseTick == 7)
                progress->setStage(InstallProgressWidget::Installing,
                                   bi("预安装校验通过，正在写入受管 Wine 容器…",
                                      "Pre-install verified; installing into managed Wine container…"));
            else if (installPhaseTick == 11)
                progress->setStage(InstallProgressWidget::Finalizing,
                                   bi("正在提取高清图标并创建桌面快捷方式…",
                                      "Extracting application icon and creating desktop shortcut…"));
        } else {
            if (installPhaseTick == 2)
                progress->setStage(InstallProgressWidget::Installing,
                                   bi("正在将 Windows 程序安装至受管容器…",
                                      "Installing Windows application into managed container…"));
            else if (installPhaseTick == 6)
                progress->setStage(InstallProgressWidget::Finalizing,
                                   bi("正在提取高清图标并创建桌面快捷方式…",
                                      "Extracting application icon and creating desktop shortcut…"));
        }
    }

    void retryAfterPreviousFailure()
    {
        hasPreviousFailure = false;
        previousFailureCard->hide();
        optionsCard->show();
        prepare({QStringLiteral("--force-retry"), QStringLiteral("--offer-remote")});
    }

    void prepare(const QStringList &options = {QStringLiteral("--offer-remote")})
    {
        hasPreviousFailure = false;
        previousFailureCard->hide();
        setBusy(true, bi("正在分析安装文件…", "Analyzing installer…"));
        progress->setStage(InstallProgressWidget::Analyzing,
                           bi("正在分析安装程序、检测框架与匹配本地指纹库…",
                              "Analyzing installer, detecting framework, and querying local fingerprint DB…"));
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
                showFailure(bi("安装服务未返回有效的文件指纹。", "Backend did not return a valid file fingerprint."));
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
                setBusy(false, bi("该文件已安装：", "Already installed: ") + value(prepared, "name"));
                progress->finishSuccess(bi("该程序已安装 · 可直接启动", "Already installed · Ready to launch"),
                                        value(prepared.value(QStringLiteral("app")).toObject(), "entry"));
                details->setPlainText(value(prepared.value(QStringLiteral("app")).toObject(), "entry"));
                details->setMaximumHeight(80);
                optionsCard->hide();
                action->setText(bi("立即启动", "Launch Now"));
                resize(620, 290);
                return;
            }
            const QJsonObject plan = prepared.value(QStringLiteral("plan")).toObject();
            const QJsonObject prevFailure = prepared.value(QStringLiteral("previous_failure")).toObject();
            const bool verifiedFastHit = plan.value(QStringLiteral("verified_cache_hit")).toBool()
                || prepared.value(QStringLiteral("skip_trial")).toBool();
            QStringList notes;
            for (const QJsonValue &dep : plan.value(QStringLiteral("dependencies")).toArray()) {
                const QJsonObject item = dep.toObject();
                const QString source = value(item, "source");
                const QString label = source == QStringLiteral("manual")
                    ? bi("需确认", "Manual") : source;
                notes << QStringLiteral("%1 [%2]").arg(value(item, "name"), label);
            }
            const QString silent = value(plan, "silent_args");
            trialAvailable = value(plan, "kind") == QStringLiteral("installer") && !silent.isEmpty();
            // Same file previously succeeded or failed: do not run silent trial automatically.
            trial->setChecked(trialAvailable && !verifiedFastHit && !prevFailure.value(QStringLiteral("found")).toBool());
            const QString dependencyNames = notes.isEmpty() ? bi("无需额外运行库", "None") : notes.join(", ");
            const QString mode = value(plan, "backend");
            const auto environment = recoveryContext.isEmpty() ? plan : recoveryContext;
            QString text = bi("文件：%1\nSHA-256：%2\n分析：%3 / %4\n容器：%5-%6\n安装器：%7\n依赖：%8",
                              "File: %1\nSHA-256: %2\nAnalysis: %3 / %4\nContainer: %5-%6\nInstaller: %7\nDependencies: %8")
                               .arg(file, value(prepared, "sha256"), mode, value(prepared, "hit"),
                                    value(environment, "win_version"), value(environment, "arch"),
                                    value(plan, "installer"), dependencyNames);
            if (!value(recoveryContext, "ready_window").isEmpty())
                text += bi("\n验收窗口：%1", "\nTarget Window: %1").arg(value(recoveryContext, "ready_window"));
            const QString analysisId = value(plan, "analysis_id");
            if (!analysisId.isEmpty())
                text += bi("\n远程分析编号：%1", "\nRemote Analysis ID: %1").arg(analysisId);
            if (plan.contains(QStringLiteral("fingerprint_id")))
                text += bi("\n共享指纹编号：%1", "\nShared Fingerprint ID: %1").arg(
                    plan.value(QStringLiteral("fingerprint_id")).toVariant().toLongLong());
            for (const QJsonValue &note : plan.value(QStringLiteral("notes")).toArray())
                text += QStringLiteral("\n") + note.toString();
            details->setPlainText(text);

            if (prevFailure.value(QStringLiteral("found")).toBool()) {
                hasPreviousFailure = true;
                const QString failMsg = value(prevFailure, "message");
                const QString failStage = value(prevFailure, "stage");
                QString banner = bi("检测到相同文件上次安装失败，已跳过文件分析与静默试装。",
                                    "A previous installation for this exact file failed. File analysis and silent trial were skipped.");
                if (!failStage.isEmpty())
                    banner += QStringLiteral("\n") + bi("失败阶段：", "Failed stage: ") + failStage;
                if (!failMsg.isEmpty())
                    banner += QStringLiteral("\n") + bi("失败原因：", "Failure reason: ") + failMsg;
                banner += QStringLiteral("\n") + bi("是否重新尝试安装？", "Would you like to retry installation?");
                previousFailureLabel->setText(banner);
                previousFailureCard->show();
                optionsCard->hide();
                setBusy(false, bi("相同文件上次安装失败，等待选择是否重来",
                                  "Previous installation for this file failed; choose whether to retry"));
                progress->pauseWaiting(bi("上次失败", "Prev Failed"),
                                       bi("相同文件上次安装失败，已跳过分析与试装",
                                          "Exact file failed previously; skipped analysis and trial"),
                                       failMsg.isEmpty() ? bi("可点击“重新尝试安装”重新开始", "Click 'Retry Installation' to try again") : failMsg,
                                       15, 0);
                action->setText(bi("重新尝试", "Retry"));
                return;
            }

            optionsCard->show();
            const QString notice = value(response, "analysis_notice");
            const QString envSummary = bi("目标环境：%1-%2 · 安装器：%3 · 依赖：%4",
                                          "Target: %1-%2 · Installer: %3 · Dependencies: %4")
                .arg(value(environment, "win_version"), value(environment, "arch"),
                     value(plan, "installer"), dependencyNames);
            const QString fastHeadline = verifiedFastHit
                ? bi("相同文件命中历史成功记录，已跳过文件分析与静默试装",
                     "Exact file matched prior verified record; skipped analysis and silent trial")
                : (notice.isEmpty() ? bi("分析完成，点击“开始安装”继续", "Analysis complete; click 'Install' to continue") : notice);
            setBusy(false, notice.isEmpty() ? fastHeadline : notice);
            progress->pauseWaiting(verifiedFastHit ? bi("指纹复用", "Cached") : bi("分析完成", "Analyzed"),
                                   fastHeadline, envSummary, verifiedFastHit ? 50 : 24, verifiedFastHit ? 2 : 1);
            action->setText(bi("开始安装", "Install"));
        });
    }

    void confirmRemoteAnalysis(const QJsonObject &offer, const QString &sha)
    {
        const QString url = value(offer, "url");
        const qlonglong size = offer.value(QStringLiteral("size")).toVariant().toLongLong();
        const int retention = offer.value(QStringLiteral("retention_seconds")).toInt();
        QMessageBox confirmation(QMessageBox::Question, bi("授权远程特征分析", "Authorize Remote Analysis"), {}, {}, this);
        confirmation.setTextFormat(Qt::PlainText);
        confirmation.setText(bi("向 %1 发送此文件的分析特征？", "Send file analysis metadata to %1?").arg(url));
        confirmation.setInformativeText(bi(
            "原文件大小 %1 字节。发送 SHA-256、结构指纹、类型和 DLL 名称，用于依赖分析。原文件留在本机。\n%2",
            "File size: %1 bytes. Sends SHA-256, structural fingerprint, type, and DLL names for dependency analysis. The original file stays local.\n%2")
            .arg(size).arg(retention > 0
                ? bi("服务声明特征保留 %1 秒。", "Server declares metadata retention of %1 seconds.").arg(retention)
                : bi("服务声明请求完成后不保留特征。", "Server declares metadata is not retained after completion.")));
        auto *send = confirmation.addButton(bi("发送特征", "Send Metadata"), QMessageBox::AcceptRole);
        auto *local = confirmation.addButton(bi("仅本地分析", "Local Only"), QMessageBox::RejectRole);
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
            setBusy(true, bi("正在启动…", "Launching…"));
            QStringList args{QStringLiteral("run"), value(prepared, "appid")};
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
            QMessageBox approval(QMessageBox::Question, bi("确认服务端试装", "Confirm Remote Server Trial"), {},
                                 QMessageBox::Yes | QMessageBox::No, this);
            if (auto *y = approval.button(QMessageBox::Yes)) y->setText(bi("是", "Yes"));
            if (auto *n = approval.button(QMessageBox::No)) n->setText(bi("否", "No"));
            approval.setTextFormat(Qt::PlainText);
            approval.setText(bi("向 %1 发送文件摘要和 Wine 环境，试装管理员已登记的同一安装器？",
                                "Send file digest and Wine environment to %1 for an approved remote trial?")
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
        const auto expected = value(recoveryContext, "expected_state");
        if (expected == "service" || expected == "component")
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
            ? bi("正在自动操作安装向导。需要确认协议或选项时，请在 Windows 安装窗口操作。",
                 "Automating installer wizard. Interact with the Windows installer window for license terms or custom options.")
            : bi("正在试装或安装 Windows 程序…", "Running trial or installing Windows application…"));
        progress->setStage(InstallProgressWidget::PreparingEnv,
                           automate ? bi("正在启动安装向导，请留意弹出的 Windows 安装窗口…",
                                         "Launching installer wizard; watch for the Windows setup window…")
                                    : bi("正在准备 Wine 容器、中文字体与运行库环境…",
                                         "Preparing Wine container, fonts, and runtime environment…"));
        stageTimer->start();
        runInstallationStep(args, [this](const ProcessResult &result) {
            stageTimer->stop();
            if (!result.error.isEmpty()) {
                showFailure(result.error);
                return;
            }
            const QJsonObject installed = result.json().object();
            if (installed["status"] == "installed-component" && installed["component_verified"] == true) {
                progress->finishSuccess(bi("组件安装完成", "Component Installed"),
                                        installed["readiness"].toObject()["product_name"].toString());
                showInstalled(bi("组件已安装。已验证 %1 的产品登记及文件。",
                                 "Component installed. Verified product registration and files for %1.")
                              .arg(installed["readiness"].toObject()["product_name"].toString()));
                return;
            }
            const QString entry = value(installed, "entry");
            if (entry.isEmpty()) {
                showFailure(bi("安装服务未返回有效的程序入口。", "Backend did not return a valid application entrypoint."));
                return;
            }
            progress->finishSuccess(bi("安装完成 · %1 已就绪", "Installed · %1 is ready").arg(value(installed, "name")), entry);
            QString message = bi("已安装 %1\n%2", "Installed %1\n%2").arg(value(installed, "name"), entry);
            const QJsonArray results = installed.value(QStringLiteral("deps")).toObject()
                .value(QStringLiteral("custom")).toArray();
            for (const QJsonValue &item : results) {
                const QJsonObject dep = item.toObject();
                const QString outcome = value(dep, "status");
                const QString label = outcome == QStringLiteral("copied") ? bi("已复制", "Copied")
                    : outcome == QStringLiteral("reused") ? bi("已复用", "Reused") : bi("安装成功", "Installed");
                message += QStringLiteral("\n%1: %2").arg(value(dep, "name"), label);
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
            QMessageBox::information(this, bi("完成", "Complete"), message);
            accept();
            return;
        }
        QMessageBox complete(QMessageBox::Information, bi("完成", "Complete"), message, QMessageBox::Ok, this);
        if (auto *ok = complete.button(QMessageBox::Ok)) ok->setText(bi("确定", "OK"));
        complete.setTextFormat(Qt::PlainText);
        const QString url = value(prepared, "remote_url");
        complete.setInformativeText(bi("可以向 %1 共享安装指纹、运行环境和依赖摘要。",
                                       "You may share the installation fingerprint, runtime, and dependency summary with %1.").arg(url));
        auto *share = complete.addButton(bi("共享安装指纹", "Share Fingerprint"), QMessageBox::ActionRole);
        complete.exec();
        if (complete.clickedButton() != share) {
            accept();
            return;
        }
        setBusy(true, bi("正在共享安装指纹…", "Sharing installation fingerprint…"));
        runInstallationStep({QStringLiteral("publish-fingerprint"), QStringLiteral("--reviewed-plan"), QString::number(planId),
                             QStringLiteral("--expected-url"), url, QStringLiteral("--"), file},
                   [this](const ProcessResult &result) {
            busy = false;
            if (result.error.isEmpty())
                QMessageBox::information(this, bi("已共享", "Shared"), bi("安装指纹已保存到服务。", "Installation fingerprint saved to server."));
            else
                QMessageBox::warning(this, bi("共享失败", "Share Failed"), result.error);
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
    bool hasPreviousFailure = false;
    bool cancelling = false;
    bool installUsesPreinstall = false;
    int installPhaseTick = 0;
    QProcess *active = nullptr;
    InstallProgressWidget *progress = nullptr;
    QFrame *previousFailureCard = nullptr;
    QLabel *previousFailureLabel = nullptr;
    QPushButton *retryFailedBtn = nullptr;
    QPushButton *cancelFailedBtn = nullptr;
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
        setWindowTitle(bi("%1 的容器进程", "Container Processes · %1").arg(name));
        resize(590, 360);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        table = new QTableWidget(0, 3, this);
        table->setHorizontalHeaderLabels({bi("进程", "Process"), QStringLiteral("PID"), bi("操作权限", "Control")});
        table->horizontalHeader()->setStretchLastSection(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table);
        status = new QLabel(this);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        close = buttons->button(QDialogButtonBox::Close);
        reload = buttons->addButton(bi("刷新进程", "Refresh"), QDialogButtonBox::ActionRole);
        terminate = buttons->addButton(bi("结束进程", "Terminate"), QDialogButtonBox::ActionRole);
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
        status->setText(bi("正在读取进程…", "Loading processes…"));
        updateActions();
        runBackend({QStringLiteral("--json"), QStringLiteral("processes"), appid}, this,
                   [this](const ProcessResult &result) {
            busy = false;
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                table->setRowCount(0);
                status->setText(result.error.isEmpty() ? bi("进程记录格式无效。", "Invalid process list format.") : result.error);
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
                    allowed ? bi("可结束", "Terminable") : bi("受保护", "Protected")));
            }
            table->clearSelection();
            status->setText(rows.isEmpty() ? bi("容器中没有运行的进程。", "No running processes in this container.") : QString());
            updateActions();
        });
    }

    void endProcess()
    {
        const int row = table->currentRow();
        const QString image = table->item(row, 0)->text();
        const QString pid = table->item(row, 1)->text();
        if (QMessageBox::question(this, bi("结束进程", "Terminate Process"),
                bi("结束 %1（PID %2）？未保存的数据可能丢失。", "Terminate %1 (PID %2)? Unsaved data may be lost.").arg(image, pid))
                != QMessageBox::Yes)
            return;
        busy = true;
        updateActions();
        runBackend({QStringLiteral("terminate"), appid, pid, image, QStringLiteral("--yes")},
                   this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty())
                QMessageBox::warning(this, bi("结束进程失败", "Terminate Failed"), result.error);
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
        setWindowTitle(bi("审计与日志", "Audit & Logs"));
        resize(850, 560);
        setMinimumSize(680, 420);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        table = new QTableWidget(0, 4, this);
        table->setHorizontalHeaderLabels({bi("时间", "Time"), bi("操作", "Action"),
                                          bi("目标", "Target"), bi("结果", "Result")});
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table, 2);
        detail = new QPlainTextEdit(this);
        detail->setReadOnly(true);
        detail->setAccessibleName(bi("所选记录详情", "Selected Entry Details"));
        layout->addWidget(detail, 1);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        reload = buttons->addButton(bi("刷新记录", "Refresh"), QDialogButtonBox::ActionRole);
        exportButton = buttons->addButton(bi("导出日志 ZIP…", "Export Logs ZIP…"), QDialogButtonBox::ActionRole);
        exportDialogue = buttons->addButton(bi("导出 AI 对话…", "Export AI Log…"), QDialogButtonBox::ActionRole);
        exportData = buttons->addButton(bi("导出本机数据…", "Export Local Data…"), QDialogButtonBox::ActionRole);
        importData = buttons->addButton(bi("导入本机数据…", "Import Local Data…"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &AuditDialog::reject);
        connect(reload, &QPushButton::clicked, this, [this] { refresh(); });
        connect(exportButton, &QPushButton::clicked, this, [this] { exportLogs(); });
        connect(exportData, &QPushButton::clicked, this, [this] { transferData(false); });
        connect(importData, &QPushButton::clicked, this, [this] { transferData(true); });
        connect(exportDialogue, &QPushButton::clicked, this, [this] {
            const auto task = selectedTask();
            if (!task.isEmpty())
                showAiTaskExport(this, backendPath(), task);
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
        const auto row = table->currentRow();
        const auto *action = table->item(row, 1);
        const auto *target = table->item(row, 2);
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
        setBusy(true, bi("正在读取审计记录…", "Loading audit records…"));
        runBackend({QStringLiteral("--json"), QStringLiteral("audit")}, this,
                   [this](const ProcessResult &result) {
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                setBusy(false, result.error.isEmpty() ? bi("审计记录格式无效。", "Invalid audit log format.") : result.error);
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
            setBusy(false, rows.isEmpty() ? bi("暂无审计记录。", "No audit entries yet.")
                                          : bi("显示最近 %1 条审计记录。", "Showing %1 recent audit entries.").arg(rows.size()));
        });
    }

    void exportLogs()
    {
        QFileDialog save(this, bi("保存审计与日志 ZIP", "Save Audit & Logs ZIP"), QDir::homePath(),
                         QStringLiteral("ZIP (*.zip)"));
        save.setAcceptMode(QFileDialog::AcceptSave);
        save.setDefaultSuffix(QStringLiteral("zip"));
        save.selectFile(QStringLiteral("exeharbor-logs.zip"));
        if (save.exec() != QDialog::Accepted)
            return;
        const QString destination = save.selectedFiles().first();
        setBusy(true, bi("正在导出审计与日志…", "Exporting audit and logs…"));
        runBackend({QStringLiteral("export-logs"), QStringLiteral("--overwrite"),
                    QStringLiteral("--"), destination}, this, [this, destination](const ProcessResult &result) {
            setBusy(false, result.error.isEmpty()
                ? bi("已导出到 %1", "Exported to %1").arg(destination) : result.error);
        });
    }

    void transferData(bool importing)
    {
        QFileDialog dialog(this, importing ? bi("导入本机数据包", "Import Local Data") : bi("导出本机数据包", "Export Local Data"),
                           QDir::homePath(), QStringLiteral("JSON (*.json)"));
        if (importing) {
            dialog.setFileMode(QFileDialog::ExistingFile);
        } else {
            dialog.setAcceptMode(QFileDialog::AcceptSave);
            dialog.setDefaultSuffix(QStringLiteral("json"));
            dialog.selectFile(QStringLiteral("exeharbor-data.json"));
        }
        if (dialog.exec() != QDialog::Accepted)
            return;
        const auto path = dialog.selectedFiles().first();
        QStringList args{importing ? QStringLiteral("import-data") : QStringLiteral("export-data")};
        if (!importing)
            args << QStringLiteral("--overwrite");
        args << QStringLiteral("--") << path;
        setBusy(true, importing ? bi("正在导入本机数据…", "Importing local data…") : bi("正在导出本机数据…", "Exporting local data…"));
        runBackend(args, this, [this, importing, path](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                setBusy(false, result.error);
                return;
            }
            if (!importing) {
                setBusy(false, bi("已导出到 %1", "Exported to %1").arg(path));
                return;
            }
            const auto counts = result.json().object();
            refresh();
            QMessageBox::information(this, bi("本机数据已导入", "Local Data Imported"),
                bi("新增 %1 份计划、%2 个导入库签名、%3 条 AI 事件和 %4 份可复用试装证据。",
                   "Added %1 plan(s), %2 import signature(s), %3 AI event(s), and %4 reusable trial evidence record(s).")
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
        setWindowTitle(bi("环境自检 (Doctor)", "Environment Check (Doctor)"));
        resize(660, 440);
        setMinimumSize(520, 320);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        status = new QLabel(bi("正在检查本机运行环境…", "Checking local runtime environment…"), this);
        layout->addWidget(status);
        output = new QPlainTextEdit(this);
        output->setReadOnly(true);
        output->setAccessibleName(bi("环境诊断详情", "Environment Diagnostics"));
        layout->addWidget(output);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        auto *copy = buttons->addButton(bi("复制报告", "Copy Report"), QDialogButtonBox::ActionRole);
        auto *recheck = buttons->addButton(bi("重新检查", "Recheck"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(output->toPlainText());
            status->setText(bi("已复制环境诊断报告。", "Diagnostics report copied."));
        });
        connect(recheck, &QPushButton::clicked, this, [this] { refresh(); });
        refresh();
    }

private:
    void refresh()
    {
        status->setText(bi("正在检查本机运行环境…", "Checking local runtime environment…"));
        output->clear();
        runBackend({QStringLiteral("--json"), QStringLiteral("doctor")}, this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                status->setText(bi("环境检查失败", "Environment check failed"));
                output->setPlainText(result.error);
                return;
            }
            const auto doc = result.json();
            const auto obj = doc.object();
            const bool ok = obj.value(QStringLiteral("ok")).toBool();
            status->setText(ok ? bi("环境检查通过：内置运行环境与依赖正常。", "Environment check passed: bundled runtimes and dependencies look healthy.")
                               : bi("环境检查发现异常项，请查看下方详情。", "Environment check found issues; see details below."));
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
        setMinimumSize(920, 540);
        resize(1100, 660);
        setAcceptDrops(true);
        auto *central = new QWidget(this);
        central->setObjectName(QStringLiteral("centralContainer"));
        auto *rootLayout = new QHBoxLayout(central);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(0);

        // ===== Left Apple / macOS Frosted Sidebar =====
        auto *sidebar = new QWidget(central);
        sidebar->setObjectName(QStringLiteral("macSidebar"));
        sidebar->setFixedWidth(204);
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
        auto *brandSub = new QLabel(bi("v%1 · Wine 容器", "v%1 · Wine Apps").arg(QStringLiteral(EXEHARBOR_VERSION)), sidebar);
        brandSub->setObjectName(QStringLiteral("brandSub"));
        brandCol->addWidget(brandTitle);
        brandCol->addWidget(brandSub);
        brandRow->addLayout(brandCol, 1);
        sideLayout->addLayout(brandRow);
        sideLayout->addSpacing(10);

        auto *navSection = new QLabel(bi("应用库", "Library"), sidebar);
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
        navAll = addNavBtn(bi("  全部应用", "  All Apps"));
        navRunning = addNavBtn(bi("  运行中", "  Running"));
        navGui = addNavBtn(bi("  桌面应用", "  Desktop Apps"));
        navOther = addNavBtn(bi("  工具与服务", "  Tools && Services"));
        navAll->setChecked(true);

        sideLayout->addStretch();

        auto *toolSection = new QLabel(bi("快捷工具", "Quick Tools"), sidebar);
        toolSection->setObjectName(QStringLiteral("sidebarSection"));
        sideLayout->addWidget(toolSection);

        auto addSideTool = [sidebar, sideLayout](const QString &label) {
            auto *btn = new QPushButton(label, sidebar);
            btn->setCursor(Qt::PointingHandCursor);
            ExeHarborTheme::setRole(btn, "sidebarTool");
            sideLayout->addWidget(btn);
            return btn;
        };
        sidePackage = addSideTool(bi("  打包应用为 DEB…", "  Package as DEB…"));
        sideWine = addSideTool(bi("  Wine 运行时…", "  Wine Runtime…"));
        sideSelfHeal = addSideTool(bi("  Wine 代码自修复…", "  Wine Self-Heal…"));
        sideAnalysis = addSideTool(bi("  分析后端设置…", "  Analysis Provider…"));
        sideDoctor = addSideTool(bi("  环境自检 (Doctor)…", "  Environment Doctor…"));
        sideAudit = addSideTool(bi("  审计与日志…", "  Audit && Logs…"));
        rootLayout->addWidget(sidebar);

        // ===== Right Apple / macOS Content Workspace =====
        auto *content = new QWidget(central);
        content->setObjectName(QStringLiteral("contentArea"));
        auto *layout = new QVBoxLayout(content);
        layout->setContentsMargins(18, 16, 18, 14);
        layout->setSpacing(12);

        // Top Header Bar
        auto *headerRow = new QHBoxLayout;
        headerRow->setSpacing(12);
        auto *titleCol = new QVBoxLayout;
        titleCol->setSpacing(2);
        pageTitle = new QLabel(bi("全部应用", "All Apps"), content);
        pageTitle->setObjectName(QStringLiteral("pageTitle"));
        pageSubtitle = new QLabel(bi("正在读取已安装应用…", "Loading installed applications…"), content);
        pageSubtitle->setObjectName(QStringLiteral("pageSubtitle"));
        titleCol->addWidget(pageTitle);
        titleCol->addWidget(pageSubtitle);
        headerRow->addLayout(titleCol, 1);

        searchBox = new QLineEdit(content);
        ExeHarborTheme::setRole(searchBox, "search");
        searchBox->setPlaceholderText(bi("搜索应用 (Ctrl+F)", "Search apps (Ctrl+F)"));
        searchBox->setClearButtonEnabled(true);
        searchBox->setFixedWidth(230);
        searchBox->setAccessibleName(bi("搜索已安装应用", "Search installed applications"));
        headerRow->addWidget(searchBox);

        open = new QPushButton(bi("+ 安装应用", "+ Install App"), content);
        ExeHarborTheme::setRole(open, "primary");
        open->setCursor(Qt::PointingHandCursor);
        headerRow->addWidget(open);
        layout->addLayout(headerRow);

        // Contextual Action Strip
        auto *actionStrip = new QFrame(content);
        actionStrip->setObjectName(QStringLiteral("actionStrip"));
        auto *buttons = new QHBoxLayout(actionStrip);
        buttons->setContentsMargins(8, 6, 8, 6);
        buttons->setSpacing(5);
        auto addButton = [actionStrip, buttons](const QString &label) {
            auto *button = new QPushButton(label, actionStrip);
            button->setCursor(Qt::PointingHandCursor);
            buttons->addWidget(button);
            return button;
        };
        auto addDivider = [actionStrip, buttons]() {
            auto *div = new QFrame(actionStrip);
            div->setFixedSize(1, 18);
            ExeHarborTheme::setRole(div, "toolbarDivider");
            buttons->addSpacing(2);
            buttons->addWidget(div);
            buttons->addSpacing(2);
        };
        run = addButton(bi("启动", "Launch"));
        ExeHarborTheme::setRole(run, "primary");
        stopApp = addButton(bi("关闭应用", "Close App"));
        stopApp->setObjectName(QStringLiteral("stopAppButton"));
        stopApp->setToolTip(bi("仅关闭当前选中的运行程序，不影响同一共享容器内其他正在运行的应用",
                               "Close only the selected running app without stopping other apps in the same shared container"));
        addDivider();
        sendDesktop = addButton(bi("发送到桌面", "Shortcut"));
        sendDesktop->setObjectName(QStringLiteral("sendDesktopButton"));
        sendDesktop->setToolTip(bi("在当前用户桌面创建或刷新该应用的快捷方式图标",
                                   "Create or update a desktop shortcut icon for this application"));
        autoStartService = addButton(bi("自启动：已关闭", "Auto-start: OFF"));
        autoStartService->setObjectName(QStringLiteral("autoStartServiceButton"));
        autoStartService->setCheckable(true);
        autoStartService->setToolTip(bi("切换该服务应用在所属 Wine 容器启动时是否自动启动",
                                        "Toggle whether this service automatically starts when its Wine container starts"));
        autoStartService->hide();
        folder = addButton(bi("程序目录", "Folder"));
        folder->setToolTip(bi("打开该应用在容器内的安装目录", "Open this application's installation folder"));
        processes = addButton(bi("进程", "Processes"));
        stop = addButton(bi("关闭容器", "Stop Container"));
        buttons->addStretch();
        packageDeb = addButton(bi("打包 DEB…", "Package DEB…"));
        packageDeb->setToolTip(bi(
            "将选中的单个或多个应用与对应 Wine 打包为独立 .deb 安装包（支持 Ctrl/Shift 多选）",
            "Package one or more selected apps with their Wine runtime into a standalone .deb (supports Ctrl/Shift multi-select)"));
        remove = addButton(bi("卸载", "Uninstall"));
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
        auto *emptyTitle = new QLabel(bi("拖入 Windows 安装包即可开始", "Drop a Windows installer to get started"), emptyCard);
        emptyTitle->setAlignment(Qt::AlignCenter);
        emptyTitle->setStyleSheet(QStringLiteral("font-size: 18px; font-weight: 700; color: #1D1D1F;"));
        emptyLayout->addWidget(emptyTitle);
        auto *emptySub = new QLabel(bi(
            "支持 .exe / .msi 自动框架分析、独立沙箱试装与容器隔离运行，\n"
            "安装后可一键导出为带 Wine 的独立 DEB 软件包。",
            "Supports .exe / .msi framework analysis, isolated sandbox pre-installation, and container isolation.\n"
            "Export installed apps into standalone DEB packages with Wine included."), emptyCard);
        emptySub->setAlignment(Qt::AlignCenter);
        emptySub->setStyleSheet(QStringLiteral("font-size: 13px; color: #6E6E73;"));
        emptyLayout->addWidget(emptySub);
        emptyLayout->addSpacing(4);
        emptyInstallBtn = new QPushButton(bi("+ 选择 .exe / .msi 安装包", "+ Choose .exe / .msi Installer"), emptyCard);
        ExeHarborTheme::setRole(emptyInstallBtn, "primary");
        emptyInstallBtn->setCursor(Qt::PointingHandCursor);
        emptyInstallBtn->setMinimumWidth(210);
        emptyInstallBtn->setMinimumHeight(36);
        emptyLayout->addWidget(emptyInstallBtn, 0, Qt::AlignHCenter);
        auto *pillRow = new QHBoxLayout;
        pillRow->setAlignment(Qt::AlignCenter);
        pillRow->setSpacing(8);
        for (const QString &feat : {bi("随包 Wine 11.23 WoW64", "Bundled Wine 11.23 WoW64"),
                                    bi("内置中文字体防方框", "Built-in CJK Fonts"),
                                    bi("单/多应用独立打包 DEB", "Single / Multi-App DEB Packaging")}) {
            auto *pill = new QLabel(feat, emptyCard);
            ExeHarborTheme::setRole(pill, "badge-info");
            pillRow->addWidget(pill);
        }
        emptyLayout->addSpacing(6);
        emptyLayout->addLayout(pillRow);
        contentStack->addWidget(emptyCard);

        table = new QTableWidget(0, 4, contentStack);
        table->setHorizontalHeaderLabels({bi("应用名称", "Application"), bi("容器配置", "Container"),
                                          bi("运行状态", "Status"),
                                          bi("程序入口", "Entry Point")});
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
        connect(sideSelfHeal, &QPushButton::clicked, this, [this] {
            WineSelfHealDialog dialog(this);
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
        connect(stopApp, &QPushButton::clicked, this, [this] { stopRunningApp(selectedApp()); });
        connect(sendDesktop, &QPushButton::clicked, this, [this] { sendAppToDesktop(selectedApp()); });
        connect(autoStartService, &QPushButton::clicked, this, [this](bool checked) {
            toggleServiceAutostart(selectedApp(), checked);
        });
        connect(folder, &QPushButton::clicked, this, [this] { openFolder(); });
        connect(processes, &QPushButton::clicked, this, [this] {
            ProcessDialog dialog(appId(), value(selectedApp(), "name"), this);
            dialog.exec();
            refresh();
        });
        connect(stop, &QPushButton::clicked, this, [this] {
            const QJsonObject app = selectedApp();
            const QString name = value(app, "name");
            QStringList siblingNames;
            for (const QJsonValue &s : app.value(QStringLiteral("container_siblings")).toArray())
                siblingNames << s.toString();
            const QString prompt = siblingNames.isEmpty()
                ? bi("关闭 %1 所在的容器？该容器的安装任务和正在运行的应用也会停止。",
                     "Stop the container hosting %1? Any active installer or running apps in that container will also stop.").arg(name)
                : bi("关闭 %1 所在的共享容器？这会同时停止共享该容器的其他应用（%2）。\n\n如果只想关闭单个运行中的程序，请点击工具栏的“关闭应用”。",
                     "Stop the shared container hosting %1? This will also stop sibling apps (%2) in the same container.\n\nTo close only one running app, use 'Close App' instead.")
                      .arg(name, siblingNames.join(bi("、", ", ")));
            if (QMessageBox::question(this, bi("关闭容器", "Stop Container"), prompt)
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

        auto *fileMenu = menuBar()->addMenu(bi("文件(&F)", "&File"));
        auto *installAction = fileMenu->addAction(bi("安装 EXE / MSI…", "Install EXE / MSI…"));
        installAction->setShortcut(QKeySequence::Open);
        connect(installAction, &QAction::triggered, this, [this] { chooseInstallerFile(); });
        fileMenu->addSeparator();
        auto *quitAction = fileMenu->addAction(bi("退出(&Q)", "&Quit"));
        quitAction->setShortcut(QKeySequence::Quit);
        connect(quitAction, &QAction::triggered, this, [this] { requestQuit(); });

        auto *tools = menuBar()->addMenu(bi("工具(&T)", "&Tools"));
        auto *mime = tools->addAction(bi("注册 .exe 双击处理器", "Register .exe File Handler"));
        connect(mime, &QAction::triggered, this, [this] {
            runBackend(registerArguments(), this, [this](const ProcessResult &result) {
                if (result.error.isEmpty())
                    QMessageBox::information(this, bi("已注册", "Registered"),
                                             QString::fromUtf8(result.output).trimmed());
                else
                    QMessageBox::warning(this, bi("失败", "Failed"), result.error);
            });
        });
        closeAll = tools->addAction(bi("关闭全部容器", "Stop All Containers"));
        connect(closeAll, &QAction::triggered, this, [this] {
            if (QMessageBox::question(this, bi("关闭全部容器", "Stop All Containers"),
                    bi("关闭 ExeHarbor 的全部容器并结束其中所有进程？",
                       "Stop all ExeHarbor containers and terminate all processes inside them?"))
                    == QMessageBox::Yes)
                stopContainers({QStringLiteral("stop"), QStringLiteral("--all"), QStringLiteral("--yes")});
        });
        reload = tools->addAction(bi("刷新", "Refresh"));
        reload->setShortcuts({QKeySequence::Refresh, QKeySequence(Qt::Key_F5)});
        connect(reload, &QAction::triggered, this, [this] { refresh(); });
        auto *repairIcons = tools->addAction(bi("重建应用桌面图标", "Rebuild Desktop Shortcuts"));
        connect(repairIcons,&QAction::triggered,this,[this] {
            operate({QStringLiteral("repair-shortcuts")});
        });
        packageDebAction = tools->addAction(bi("打包应用为 DEB…", "Package as DEB…"));
        connect(packageDebAction, &QAction::triggered, this, [this] { openPackageDebDialog(); });
        audit = tools->addAction(bi("审计与日志…", "Audit && Logs…"));
        connect(audit, &QAction::triggered, this, [this] {
            AuditDialog dialog(this);
            dialog.exec();
        });
        auto *settings = menuBar()->addMenu(bi("设置(&S)", "&Settings"));
        wineRuntime = settings->addAction(bi("Wine 运行时…", "Wine Runtime…"));
        connect(wineRuntime, &QAction::triggered, this, [this] {
            WineRuntimeDialog dialog(this);
            dialog.exec();
        });
        wineSelfHeal = settings->addAction(bi("Wine 代码自修复…", "Wine Self-Heal…"));
        connect(wineSelfHeal, &QAction::triggered, this, [this] {
            WineSelfHealDialog dialog(this);
            dialog.exec();
        });
        analysisProvider = settings->addAction(bi("分析后端…", "Analysis Provider…"));
        connect(analysisProvider, &QAction::triggered, this, [this] {
            AnalysisProviderDialog dialog(this);
            dialog.exec();
        });
        rotateKey = settings->addAction(bi("更换本机 API Key…", "Rotate Local API Key…"));
        connect(rotateKey, &QAction::triggered, this, [this] {
            KeyRotationDialog dialog(this);
            dialog.exec();
        });
        settings->addSeparator();
        minimizeToTrayAction = settings->addAction(bi("关闭窗口时最小化到系统托盘", "Minimize to system tray on close"));
        minimizeToTrayAction->setCheckable(true);
        minimizeToTrayAction->setChecked(QSettings().value(QStringLiteral("window/minimize_to_tray"), false).toBool());
        connect(minimizeToTrayAction, &QAction::toggled, this, [](bool checked) {
            QSettings().setValue(QStringLiteral("window/minimize_to_tray"), checked);
        });

        auto *help = menuBar()->addMenu(bi("帮助(&H)", "&Help"));
        auto *doctorAction = help->addAction(bi("环境自检 (Doctor)…", "Environment Doctor…"));
        connect(doctorAction, &QAction::triggered, this, [this] {
            DoctorDialog dialog(this);
            dialog.exec();
        });
        auto *aboutAction = help->addAction(bi("关于 ExeHarbor…", "About ExeHarbor…"));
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
    stoppingApps.clear();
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
        statusBar()->showMessage(bi("找不到文件：%1", "File not found: %1").arg(abs), 5000);
        return;
    }
    if (installingDialogOpen) {
        pendingFiles.append(abs);
        statusBar()->showMessage(bi("已加入待安装队列：%1", "Queued for installation: %1").arg(QFileInfo(abs).fileName()), 5000);
        return;
    }
    installFile(abs);
}

void MainWindow::requestQuit()
{
    if (busy || installingDialogOpen) {
        if (!suppressDialogs)
            QMessageBox::information(this, bi("正在处理任务", "Task In Progress"),
                                     bi("当前有正在执行的安装或容器操作，请先等待完成或取消后再退出。",
                                        "An installation or container operation is still in progress. Please wait for it to finish or cancel it before quitting."));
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
    stoppingApps.clear();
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
                    QMessageBox::warning(this, bi("分析设置读取失败", "Failed to Load Analysis Settings"), result.error);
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
    setBusy(true, bi("正在读取已安装应用…", "Loading installed applications…"));
    runBackend({QStringLiteral("--json"), QStringLiteral("list"), QStringLiteral("--status")},
               this, [this, previouslySelected](const ProcessResult &result) {
        const QJsonDocument data = result.json();
        if (!result.error.isEmpty() || !data.isArray()) {
            setBusy(false, bi("无法读取应用列表", "Failed to load application list"));
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("刷新失败", "Refresh Failed"),
                    result.error.isEmpty() ? bi("应用列表格式无效。", "Invalid application list format.") : result.error);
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
            const bool isStopping = stoppingApps.contains(id);
            const bool isServiceApp = value(app, "app_type") == QStringLiteral("service");
            const bool serviceAutostart = isServiceApp && app.value(QStringLiteral("autostart_with_container")).toBool();

            QString containerText = version.isEmpty() ? QStringLiteral("—") : version + QLatin1Char('-') + value(app, "arch");
            if (serviceAutostart)
                containerText += bi(" · 自启动", " · Auto-start");
            table->setItem(row, 1, new QTableWidgetItem(containerText));

            QTableWidgetItem *stateItem = nullptr;
            if (isStopping) {
                stateItem = new QTableWidgetItem(bi("● 正在关闭…", "● Closing…"));
                stateItem->setForeground(QColor(QStringLiteral("#B86500")));
            } else if (isLaunching) {
                stateItem = new QTableWidgetItem(bi("● 启动中…", "● Launching…"));
                stateItem->setForeground(QColor(QStringLiteral("#007AFF")));
            } else if (!hasContainer || !entryExists) {
                stateItem = new QTableWidgetItem(bi("⚠ 文件缺失", "⚠ Missing Files"));
                stateItem->setForeground(QColor(QStringLiteral("#B86500")));
                stateItem->setToolTip(bi(
                    "程序文件或 Wine 容器路径已失效，无法启动，可点击“卸载”清理记录。",
                    "The application files or Wine container path no longer exist. Click Uninstall to clean up this record."));
            } else if (!hasState) {
                stateItem = new QTableWidgetItem(bi("● 不可用", "● Unavailable"));
                stateItem->setForeground(QColor(QStringLiteral("#8E8E93")));
            } else if (isRunning) {
                stateItem = new QTableWidgetItem(bi("● 运行中", "● Running"));
                stateItem->setForeground(QColor(QStringLiteral("#1F8A3D")));
            } else {
                stateItem = new QTableWidgetItem(bi("○ 已关闭", "○ Stopped"));
                stateItem->setForeground(QColor(QStringLiteral("#8E8E93")));
                if (containerActive)
                    stateItem->setToolTip(bi(
                        "当前应用未运行（其所属共享 Wine 容器中有其他进程正在运行）",
                        "This app is not running (other processes are active in its shared Wine container)."));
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
            ? bi("就绪：拖入 .exe / .msi 即可开始安装", "Ready: drop an .exe / .msi file to begin installation")
            : bi("共 %1 个已安装应用", "%1 installed application(s)").arg(apps.size()));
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
            bi("%1 的程序文件或 Wine 容器已缺失，无法启动。可点击“卸载”清理此失效记录。",
               "Files or Wine container for %1 are missing and cannot be launched. Click Uninstall to remove this stale entry.").arg(name), 6000);
        return;
    }
    if (launchingApps.contains(id)) {
        statusBar()->showMessage(bi("%1 正在启动中，请稍候…", "%1 is already launching, please wait…").arg(name), 3000);
        return;
    }

    if (const int row = findRowByAppId(id); row >= 0) {
        if (auto *stateItem = table->item(row, 2)) {
            stateItem->setText(bi("● 启动中…", "● Launching…"));
            stateItem->setForeground(QColor(QStringLiteral("#007AFF")));
        }
    }
    statusBar()->showMessage(bi("正在启动 %1…", "Launching %1…").arg(name), 4000);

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
                    stateItem->setText(bi("● 运行中", "● Running"));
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
            statusBar()->showMessage(bi("已启动 %1", "Launched %1").arg(name), 4000);
        } else {
            if (row >= 0) {
                const QJsonObject cur = table->item(row, 0)
                    ? table->item(row, 0)->data(Qt::UserRole).toJsonObject() : QJsonObject();
                const bool wasRunning = isAppRunning(cur);
                if (auto *stateItem = table->item(row, 2)) {
                    stateItem->setText(wasRunning ? bi("● 运行中", "● Running") : bi("○ 已关闭", "○ Stopped"));
                    stateItem->setForeground(wasRunning ? QColor(QStringLiteral("#1F8A3D")) : QColor(QStringLiteral("#8E8E93")));
                }
            }
            statusBar()->showMessage(bi("启动 %1 失败：%2", "Failed to launch %1: %2").arg(name, result.error), 6000);
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("启动失败", "Launch Failed"),
                                     bi("无法启动 %1：\n%2", "Unable to launch %1:\n%2").arg(name, result.error));
        }
        updateActions();
    });
    launchingApps.insert(id, proc);
    updateActions();
}

void MainWindow::stopRunningApp(const QJsonObject &app)
{
    if (app.isEmpty() || forceQuit)
        return;
    const QString id = value(app, "appid");
    if (id.isEmpty() || stoppingApps.contains(id) || launchingApps.contains(id))
        return;
    const QString name = value(app, "name").isEmpty() ? id : value(app, "name");

    if (const int row = findRowByAppId(id); row >= 0) {
        if (auto *stateItem = table->item(row, 2)) {
            stateItem->setText(bi("● 正在关闭…", "● Closing…"));
            stateItem->setForeground(QColor(QStringLiteral("#B86500")));
        }
    }
    statusBar()->showMessage(bi("正在关闭 %1（不影响同容器内其他程序）…",
                                "Closing %1 (keeping other apps in the same container running)…").arg(name), 4000);

    // Independent per-app stop: NEVER closes the whole container or refreshes other rows.
    QProcess *proc = runBackend({QStringLiteral("--json"), QStringLiteral("stop-app"), id, QStringLiteral("--yes")},
                                this, [this, id, name](const ProcessResult &result) {
        stoppingApps.remove(id);
        const int row = findRowByAppId(id);
        if (result.error.isEmpty()) {
            const QJsonObject rep = result.json().object();
            const bool stillRunning = rep.value(QStringLiteral("app_running")).toBool(false);
            const bool containerActive = rep.contains(QStringLiteral("container_running"))
                ? rep.value(QStringLiteral("container_running")).toBool() : true;
            if (row >= 0) {
                if (auto *nameItem = table->item(row, 0)) {
                    QJsonObject updated = nameItem->data(Qt::UserRole).toJsonObject();
                    updated.insert(QStringLiteral("app_running"), stillRunning);
                    updated.insert(QStringLiteral("container_running"), containerActive);
                    nameItem->setData(Qt::UserRole, updated);
                }
                if (auto *stateItem = table->item(row, 2)) {
                    stateItem->setText(stillRunning ? bi("● 运行中", "● Running") : bi("○ 已关闭", "○ Stopped"));
                    stateItem->setForeground(stillRunning ? QColor(QStringLiteral("#1F8A3D")) : QColor(QStringLiteral("#8E8E93")));
                    if (!stillRunning && containerActive)
                        stateItem->setToolTip(bi(
                            "当前应用未运行（其所属共享 Wine 容器中有其他进程正在运行）",
                            "This app is not running (other processes are active in its shared Wine container)."));
                    else
                        stateItem->setToolTip(QString());
                }
            }
            for (int i = 0; i < installedApps.size(); ++i) {
                QJsonObject entry = installedApps.at(i).toObject();
                if (value(entry, "appid") == id) {
                    entry.insert(QStringLiteral("app_running"), stillRunning);
                    entry.insert(QStringLiteral("container_running"), containerActive);
                    installedApps[i] = entry;
                    break;
                }
            }
            updateSidebarCounts();
            applyFilter(searchBox->text());
            statusBar()->showMessage(stillRunning
                ? bi("%1 仍在运行，可在“进程”中进一步处理。", "%1 is still running; check Processes for details.").arg(name)
                : bi("已关闭 %1", "Closed %1").arg(name), 4000);
        } else {
            if (row >= 0) {
                const QJsonObject cur = table->item(row, 0)
                    ? table->item(row, 0)->data(Qt::UserRole).toJsonObject() : QJsonObject();
                const bool wasRunning = isAppRunning(cur);
                if (auto *stateItem = table->item(row, 2)) {
                    stateItem->setText(wasRunning ? bi("● 运行中", "● Running") : bi("○ 已关闭", "○ Stopped"));
                    stateItem->setForeground(wasRunning ? QColor(QStringLiteral("#1F8A3D")) : QColor(QStringLiteral("#8E8E93")));
                }
            }
            statusBar()->showMessage(bi("关闭 %1 失败：%2", "Failed to close %1: %2").arg(name, result.error), 6000);
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("关闭应用失败", "Close App Failed"),
                                     bi("无法关闭 %1：\n%2", "Unable to close %1:\n%2").arg(name, result.error));
        }
        updateActions();
    });
    stoppingApps.insert(id, proc);
    updateActions();
}

void MainWindow::sendAppToDesktop(const QJsonObject &app)
{
    if (app.isEmpty() || forceQuit)
        return;
    const QString id = value(app, "appid");
    if (id.isEmpty())
        return;
    const QString name = value(app, "name").isEmpty() ? id : value(app, "name");
    statusBar()->showMessage(bi("正在发送 %1 桌面图标…", "Sending desktop icon for %1…").arg(name), 3000);
    runBackend({QStringLiteral("--json"), QStringLiteral("send-to-desktop"), id},
               this, [this, id, name](const ProcessResult &result) {
        if (!result.error.isEmpty()) {
            statusBar()->showMessage(bi("发送桌面图标失败：%1", "Failed to send desktop icon: %1").arg(result.error), 6000);
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("发送桌面图标失败", "Send to Desktop Failed"), result.error);
            return;
        }
        const QString desktopPath = value(result.json().object(), "desktop_path");
        if (const int row = findRowByAppId(id); row >= 0) {
            if (auto *nameItem = table->item(row, 0)) {
                QJsonObject updated = nameItem->data(Qt::UserRole).toJsonObject();
                updated.insert(QStringLiteral("desktop_shortcut_exists"), true);
                nameItem->setData(Qt::UserRole, updated);
            }
        }
        for (int i = 0; i < installedApps.size(); ++i) {
            QJsonObject entry = installedApps.at(i).toObject();
            if (value(entry, "appid") == id) {
                entry.insert(QStringLiteral("desktop_shortcut_exists"), true);
                installedApps[i] = entry;
                break;
            }
        }
        statusBar()->showMessage(desktopPath.isEmpty()
            ? bi("已发送 %1 到桌面", "Sent %1 icon to Desktop").arg(name)
            : bi("已发送 %1 到桌面：%2", "Sent %1 icon to Desktop: %2").arg(name, desktopPath), 5000);
        updateActions();
    });
}

void MainWindow::toggleServiceAutostart(const QJsonObject &app, bool enable)
{
    if (app.isEmpty() || forceQuit)
        return;
    const QString id = value(app, "appid");
    if (id.isEmpty())
        return;
    const QString name = value(app, "name").isEmpty() ? id : value(app, "name");
    statusBar()->showMessage(enable
        ? bi("正在为 %1 开启容器自启动…", "Enabling container auto-start for %1…").arg(name)
        : bi("正在为 %1 关闭容器自启动…", "Disabling container auto-start for %1…").arg(name), 3000);
    runBackend({QStringLiteral("--json"), QStringLiteral("set-autostart"), id,
                enable ? QStringLiteral("on") : QStringLiteral("off")},
               this, [this, id, name, enable](const ProcessResult &result) {
        if (!result.error.isEmpty()) {
            statusBar()->showMessage(bi("设置容器自启动失败：%1", "Failed to update container auto-start: %1").arg(result.error), 6000);
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("设置失败", "Update Failed"), result.error);
            updateActions();
            return;
        }
        const bool active = result.json().object().value(QStringLiteral("autostart_with_container")).toBool(enable);
        if (const int row = findRowByAppId(id); row >= 0) {
            if (auto *nameItem = table->item(row, 0)) {
                QJsonObject updated = nameItem->data(Qt::UserRole).toJsonObject();
                updated.insert(QStringLiteral("autostart_with_container"), active);
                nameItem->setData(Qt::UserRole, updated);
                const QString ver = value(updated, "win_version");
                QString colText = ver.isEmpty() ? QStringLiteral("—") : ver + QLatin1Char('-') + value(updated, "arch");
                if (active)
                    colText += bi(" · 自启动", " · Auto-start");
                if (auto *cfgItem = table->item(row, 1))
                    cfgItem->setText(colText);
            }
        }
        for (int i = 0; i < installedApps.size(); ++i) {
            QJsonObject entry = installedApps.at(i).toObject();
            if (value(entry, "appid") == id) {
                entry.insert(QStringLiteral("autostart_with_container"), active);
                installedApps[i] = entry;
                break;
            }
        }
        statusBar()->showMessage(active
            ? bi("已开启 %1 的容器自启动", "Enabled container auto-start for %1").arg(name)
            : bi("已关闭 %1 的容器自启动", "Disabled container auto-start for %1").arg(name), 4000);
        updateActions();
    });
}

void MainWindow::uninstallApp(const QString &appid, bool purge)
{
    if (appid.isEmpty() || forceQuit || launchingApps.contains(appid) || stoppingApps.contains(appid))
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
        statusBar()->showMessage(bi("当前有正在执行的任务，请等待完成或取消后再关闭。",
                                    "A task is currently running. Please wait for it to finish or cancel it before closing."), 4000);
        return;
    }
    saveWindowGeometry();
    if (!forceQuit && trayIcon && trayIcon->isVisible()
            && minimizeToTrayAction && minimizeToTrayAction->isChecked()) {
        event->ignore();
        hide();
        trayIcon->showMessage(QStringLiteral("ExeHarbor"),
                              bi("程序已最小化到系统托盘，点击托盘图标可随时恢复窗口。",
                                 "ExeHarbor was minimized to the system tray. Click the tray icon to restore."),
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
    const QString file = QFileDialog::getOpenFileName(this, bi("选择安装文件", "Select Installer File"), lastDir,
        bi("Windows 程序 (*.exe *.msi *.EXE *.MSI);;所有文件 (*)",
           "Windows Installers (*.exe *.msi *.EXE *.MSI);;All Files (*)"));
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
        bi("全部应用", "All Apps"), bi("运行中应用", "Running Apps"),
        bi("桌面应用", "Desktop Apps"), bi("工具与服务", "Tools & Services")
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
    // QTableWidget keeps hidden rows selected. Drop them as a single change
    // so toolbar actions and the package dialog only target visible apps.
    auto *selection = table->selectionModel();
    QItemSelection hidden;
    for (const auto &index : selection->selectedRows(0)) {
        if (table->isRowHidden(index.row()))
            hidden.select(index, index);
    }
    if (!hidden.isEmpty())
        selection->select(hidden, QItemSelectionModel::Deselect | QItemSelectionModel::Rows);
}

void MainWindow::showTableContextMenu(const QPoint &pos)
{
    const QModelIndex idx = table->indexAt(pos);
    if (!idx.isValid())
        return;
    if (!table->selectionModel()->isRowSelected(idx.row(), QModelIndex()))
        table->selectRow(idx.row());
    const int selCount = selectedAppIds().size();
    const QJsonObject selApp = selectedApp();
    const bool selIsService = value(selApp, "app_type") == QStringLiteral("service");
    QMenu menu(this);
    auto *aRun = menu.addAction(bi("启动", "Launch"));
    aRun->setEnabled(run->isEnabled());
    connect(aRun, &QAction::triggered, run, &QPushButton::click);
    auto *aStopApp = menu.addAction(bi("关闭应用", "Close App"));
    aStopApp->setEnabled(stopApp->isEnabled());
    connect(aStopApp, &QAction::triggered, stopApp, &QPushButton::click);
    if (selIsService) {
        auto *aAutoStart = menu.addAction(bi("容器开启时自启动", "Auto-start with Container"));
        aAutoStart->setCheckable(true);
        aAutoStart->setChecked(selApp.value(QStringLiteral("autostart_with_container")).toBool());
        aAutoStart->setEnabled(autoStartService->isEnabled());
        connect(aAutoStart, &QAction::triggered, this, [this, selApp](bool checked) {
            toggleServiceAutostart(selApp, checked);
        });
    } else {
        auto *aSendDesktop = menu.addAction(bi("发送到桌面", "Send to Desktop"));
        aSendDesktop->setEnabled(sendDesktop->isEnabled());
        connect(aSendDesktop, &QAction::triggered, sendDesktop, &QPushButton::click);
    }
    auto *aFolder = menu.addAction(bi("打开程序目录", "Open App Folder"));
    aFolder->setEnabled(folder->isEnabled());
    connect(aFolder, &QAction::triggered, folder, &QPushButton::click);
    auto *aProc = menu.addAction(bi("查看容器进程…", "Inspect Container Processes…"));
    aProc->setEnabled(processes->isEnabled());
    connect(aProc, &QAction::triggered, processes, &QPushButton::click);
    if (selApp.value(QStringLiteral("has_self_heal_patch")).toBool()) {
        auto *aExportPatch = menu.addAction(bi("导出 Wine 自修复 Patch…", "Export Wine Self-Heal Patch…"));
        connect(aExportPatch, &QAction::triggered, this, [this, selApp] {
            const int pid = selApp.value(QStringLiteral("self_heal_patch_id")).toInt();
            const QString key = pid > 0 ? QString::number(pid) : value(selApp, "exe_sha256");
            showWinePatchExport(this, backendPath(), key, value(selApp, "name"));
        });
    }
    menu.addSeparator();
    auto *aPkg = menu.addAction(selCount > 1
        ? bi("打包选中的 %1 个应用为 DEB…", "Package %1 Selected Apps as DEB…").arg(selCount)
        : bi("打包为 DEB…", "Package as DEB…"));
    aPkg->setEnabled(packageDeb->isEnabled());
    connect(aPkg, &QAction::triggered, this, [this] { openPackageDebDialog(); });
    menu.addSeparator();
    auto *aStop = menu.addAction(bi("关闭容器", "Stop Container"));
    aStop->setEnabled(stop->isEnabled());
    connect(aStop, &QAction::triggered, stop, &QPushButton::click);
    auto *aRemove = menu.addAction(bi("卸载…", "Uninstall…"));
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
    auto *showAct = menu->addAction(bi("显示主窗口", "Show Main Window"));
    connect(showAct, &QAction::triggered, this, [this] { bringToFront(); });
    auto *installAct = menu->addAction(bi("安装 EXE / MSI…", "Install EXE / MSI…"));
    connect(installAct, &QAction::triggered, this, [this] {
        bringToFront();
        chooseInstallerFile();
    });
    auto *refreshAct = menu->addAction(bi("刷新列表", "Refresh List"));
    connect(refreshAct, &QAction::triggered, this, [this] { refresh(); });
    menu->addSeparator();
    auto *quitAct = menu->addAction(bi("退出 ExeHarbor", "Quit ExeHarbor"));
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
        resize(1100, 660);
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
    about.setWindowTitle(bi("关于 ExeHarbor", "About ExeHarbor"));
    about.setIconPixmap(QApplication::windowIcon().pixmap(64, 64));
    about.setText(QStringLiteral("<h3>ExeHarbor %1</h3>").arg(QStringLiteral(EXEHARBOR_VERSION)));
    about.setInformativeText(bi(
        "Linux 原生 Wine Windows 应用自动安装、隔离试装与容器管理工具。\n\n"
        "• 支持 .exe / .msi 双击关联与拖放安装\n"
        "• 单实例运行、窗口居中与状态记忆、系统托盘\n"
        "• L1/L2/L3 三层指纹复用、随包 Wine 11.23 WoW64 / Wine Mono / Winetricks / 中文字体",
        "Native Linux Wine manager for automated Windows application installation, isolated pre-installation, and container lifecycle management.\n\n"
        "• Supports .exe / .msi double-click association and drag-and-drop installation\n"
        "• Single-instance enforcement, centered geometry persistence, and system tray\n"
        "• L1/L2/L3 fingerprint reuse, bundled Wine 11.23 WoW64, Wine Mono, Winetricks, and built-in CJK fonts"));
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
    navAll->setText(bi("  全部应用 (%1)", "  All Apps (%1)").arg(total));
    navRunning->setText(bi("  运行中 (%1)", "  Running (%1)").arg(runningCount));
    navGui->setText(bi("  桌面应用 (%1)", "  Desktop Apps (%1)").arg(guiCount));
    navOther->setText(bi("  工具与服务 (%1)", "  Tools && Services (%1)").arg(otherCount));
    pageSubtitle->setText(total == 0
        ? bi("尚未安装应用 · 支持直接拖入 .exe / .msi 或点击右上角“+ 安装应用”",
             "No apps installed · Drop .exe / .msi here or click “+ Install App”")
        : bi("共 %1 个已安装应用 · 运行中 %2 个 · 按住 Ctrl/Shift 可多选打包 DEB",
             "%1 installed · %2 running · Ctrl/Shift multi-select for DEB")
              .arg(total).arg(runningCount));
}

void MainWindow::openPackageDebDialog()
{
    if (installedApps.isEmpty()) {
        if (!suppressDialogs)
            QMessageBox::information(this, bi("暂无可打包应用", "No Apps to Package"),
                                     bi("请先安装至少一个 Windows 应用后再打包 DEB。",
                                        "Please install at least one Windows application before building a DEB package."));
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
    const bool appStopping = selected && stoppingApps.contains(id);
    const bool appRunningNow = selected && isAppRunning(app);
    const QString appType = value(app, "app_type");
    const bool isServiceApp = selected && appType == QStringLiteral("service");
    const bool isDesktopApp = selected && appType != QStringLiteral("service") && appType != QStringLiteral("component");
    const bool canPackage = !busy && !installedApps.isEmpty();
    table->setEnabled(!busy);
    open->setEnabled(!busy);
    if (emptyInstallBtn) emptyInstallBtn->setEnabled(!busy);
    run->setEnabled(hasContainer && entryExists && !value(app, "entry").isEmpty() && !appLaunching && !appStopping);
    run->setText(appLaunching ? bi("启动中…", "Launching…") : bi("启动", "Launch"));
    stopApp->setEnabled(hasContainer && appRunningNow && !appLaunching && !appStopping);
    stopApp->setText(appStopping ? bi("关闭中…", "Closing…") : bi("关闭应用", "Close App"));
    sendDesktop->setVisible(!isServiceApp);
    sendDesktop->setEnabled(isDesktopApp && hasContainer && entryExists && !value(app, "entry").isEmpty() && !appStopping);
    autoStartService->setVisible(isServiceApp);
    autoStartService->setEnabled(isServiceApp && !busy);
    if (isServiceApp) {
        const bool enabled = app.value(QStringLiteral("autostart_with_container")).toBool();
        autoStartService->setChecked(enabled);
        autoStartService->setText(enabled
            ? bi("自启动：已开启", "Auto-start: ON")
            : bi("自启动：已关闭", "Auto-start: OFF"));
    }
    folder->setEnabled(hasContainer && !value(app, "install_dir").isEmpty());
    processes->setEnabled(hasContainer);
    stop->setEnabled(!stopping && hasContainer);
    packageDeb->setEnabled(canPackage);
    packageDeb->setText(selCount > 1
        ? bi("打包 DEB (%1)…", "Package DEB (%1)…").arg(selCount)
        : bi("打包 DEB…", "Package DEB…"));
    if (sidePackage) sidePackage->setEnabled(canPackage);
    if (sideWine) sideWine->setEnabled(!busy);
    if (sideSelfHeal) sideSelfHeal->setEnabled(!busy);
    if (sideAnalysis) sideAnalysis->setEnabled(!busy);
    if (sideDoctor) sideDoctor->setEnabled(!busy);
    if (sideAudit) sideAudit->setEnabled(!busy);
    if (packageDebAction)
        packageDebAction->setEnabled(canPackage);
    remove->setEnabled(selected && !appLaunching && !appStopping);
    closeAll->setEnabled(!stopping);
    reload->setEnabled(!busy);
    audit->setEnabled(!busy);
    analysisProvider->setEnabled(!busy);
    wineRuntime->setEnabled(!busy);
    if (wineSelfHeal) wineSelfHeal->setEnabled(!busy);
    rotateKey->setEnabled(!busy);
}

void MainWindow::setBusy(bool value, const QString &status)
{
    busy = value;
    statusBar()->showMessage(status);
    updateActions();
}

void MainWindow::openFolder()
{
    const QString id = appId();
    if (id.isEmpty())
        return;
    const QStringList args{QStringLiteral("open"), id, QStringLiteral("--exact"), QStringLiteral("--app")};
    statusBar()->showMessage(bi("正在打开程序目录…", "Opening application folder…"), 3000);
    runBackend(args, this, [this](const ProcessResult &result) {
        if (!result.error.isEmpty()) {
            statusBar()->showMessage(bi("打开目录失败：%1", "Failed to open folder: %1").arg(result.error), 5000);
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("打开目录失败", "Open Folder Failed"), result.error);
        }
    });
}

void MainWindow::stopContainers(const QStringList &args)
{
    stopping=true;
    statusBar()->showMessage(bi("正在关闭容器…", "Stopping container…"));
    updateActions();
    runBackend(args,this,[this](const ProcessResult &result) {
        stopping=false;
        updateActions();
        if (!result.error.isEmpty() && !suppressDialogs)
            QMessageBox::warning(this, bi("关闭容器失败", "Stop Container Failed"), result.error);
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
    setBusy(true, bi("正在处理…", "Processing…"));
    runBackend(args, this, [this, showRemoval](const ProcessResult &result) {
        setBusy(false);
        if (!result.error.isEmpty()) {
            if (!suppressDialogs)
                QMessageBox::warning(this, bi("操作失败", "Operation Failed"), result.error);
        } else if (showRemoval && !suppressDialogs) {
            const QJsonObject report = result.json().object();
            QMessageBox message(QMessageBox::Information, bi("卸载完成", "Uninstall Complete"),
                report.value(QStringLiteral("purged")).toBool()
                    ? bi("应用和 Wine 容器已删除。", "Application and Wine container have been deleted.")
                    : bi("应用已从列表移除。保留项可在卸载详情中查看。",
                         "Application removed from the list. See details for any retained items."),
                QMessageBox::Ok, this);
            QStringList details;
            for (const QJsonValue &file : report.value(QStringLiteral("removed")).toArray())
                details << bi("已删除 %1", "Removed %1").arg(file.toString());
            for (const QJsonValue &file : report.value(QStringLiteral("missing")).toArray())
                details << bi("不存在 %1", "Missing %1").arg(file.toString());
            for (const QJsonValue &item : report.value(QStringLiteral("retained")).toArray()) {
                const QJsonObject entry = item.toObject();
                details << bi("已保留 %1（%2）", "Retained %1 (%2)").arg(value(entry, "path"), value(entry, "reason"));
            }
            message.setDetailedText(details.join(QLatin1Char('\n')));
            message.exec();
        }
        refresh();
    });
}

QDialog *createWineRuntimeDialog(QWidget *parent)
{
    return new WineRuntimeDialog(parent);
}

QDialog *createWineSelfHealDialog(QWidget *parent)
{
    return new WineSelfHealDialog(parent);
}

QDialog *createInstallDialog(const QString &file, QWidget *parent)
{
    return new InstallDialog(file, parent);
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
