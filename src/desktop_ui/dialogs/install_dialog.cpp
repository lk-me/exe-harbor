#include "install_dialog.h"
#include "backend_client.h"
#include "i18n.h"
#include "installprogress.h"
#include "mainwindow.h"
#include "theme.h"
#include "windowutils.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <utility>

namespace ExeHarborGui {

namespace {

class InstallDialog final : public QDialog
{
public:
    explicit InstallDialog(QString path,QWidget *parent,bool interactive=false,bool loginRequired=false,
                           QString task={},const QJsonObject &recovery={})
        : QDialog(parent),file(std::move(path)),forceInstaller(interactive),requireLogin(loginRequired),
          recoveryTask(std::move(task)),recoveryContext(recovery)
    {
        setWindowTitle(bi("安装 %1", "Install %1").arg(QFileInfo(file).fileName()));
        resize(680, 600);
        setMinimumSize(560, 440);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(18, 16, 18, 16);
        layout->setSpacing(12);
        progress = new InstallProgressWidget(QFileInfo(file).fileName(), this);
        layout->addWidget(progress);

        QWidget *scrollContent = nullptr;
        QVBoxLayout *scrollLayout = nullptr;
        scrollArea = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &scrollLayout, QStringLiteral("installScrollArea"), 10);
        layout->addWidget(scrollArea, 1);

        previousFailureCard = new QFrame(scrollContent);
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
        scrollLayout->addWidget(previousFailureCard);
        connect(retryFailedBtn, &QPushButton::clicked, this, [this] { retryAfterPreviousFailure(); });
        connect(cancelFailedBtn, &QPushButton::clicked, this, &InstallDialog::reject);
        status = new QLabel(scrollContent);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        status->hide();
        scrollLayout->addWidget(status);
        optionsCard = new QGroupBox(bi("安装选项", "Installation Options"), scrollContent);
        optionsCard->setObjectName(QStringLiteral("installOptionsCard"));
        optionsCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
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
        localList->setMinimumHeight(76);
        localList->setMaximumHeight(110);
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
        scrollLayout->addWidget(optionsCard);

        auto *detailToggleRow = new QHBoxLayout;
        toggleDetailsBtn = new QPushButton(bi("查看详细分析计划 ▸", "Show Analysis Plan ▸"), scrollContent);
        toggleDetailsBtn->setObjectName(QStringLiteral("toggleInstallDetailsButton"));
        ExeHarborTheme::setRole(toggleDetailsBtn, "ghost");
        detailToggleRow->addWidget(toggleDetailsBtn);
        detailToggleRow->addStretch();
        scrollLayout->addLayout(detailToggleRow);

        details = new QPlainTextEdit(scrollContent);
        details->setReadOnly(true);
        details->setAccessibleName(bi("安装计划", "Installation Plan"));
        details->setMinimumHeight(140);
        details->setMaximumHeight(220);
        details->hide();
        scrollLayout->addWidget(details);
        scrollLayout->addStretch(1);
        ExeHarborGui::protectWheelInScrollArea(scrollContent);
        connect(toggleDetailsBtn, &QPushButton::clicked, this, [this] {
            const bool showNow = !details->isVisible();
            details->setVisible(showNow);
            toggleDetailsBtn->setText(showNow
                ? bi("收起详细分析计划 ▾", "Hide Analysis Plan ▾")
                : bi("查看详细分析计划 ▸", "Show Analysis Plan ▸"));
            if (showNow) {
                QTimer::singleShot(0, this, [this] {
                    if (scrollArea && details && details->isVisible())
                        scrollArea->ensureWidgetVisible(details, 0, 12);
                });
            }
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
                details->setMinimumHeight(64);
                details->setMaximumHeight(96);
                optionsCard->hide();
                action->setText(bi("立即启动", "Launch Now"));
                setMinimumSize(560, 290);
                resize(620, 310);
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
            const bool isServiceApp = value(installed, "app_type") == QStringLiteral("service");
            if (entry.isEmpty() && !isServiceApp) {
                showFailure(bi("安装服务未返回有效的程序入口。", "Backend did not return a valid application entrypoint."));
                return;
            }
            const QString displayTarget = entry.isEmpty() ? value(installed, "container_path") : entry;
            progress->finishSuccess(bi("安装完成 · %1 已就绪", "Installed · %1 is ready").arg(value(installed, "name")), displayTarget);
            QString message = bi("已安装 %1\n%2", "Installed %1\n%2").arg(value(installed, "name"), displayTarget);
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
    QScrollArea *scrollArea = nullptr;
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

} // namespace

QDialog *createInstallDialog(const QString &file, QWidget *parent)
{
    return new InstallDialog(file, parent);
}

std::unique_ptr<QDialog> createRuleInstallDialog(const QString &file, QWidget *parent,
                                                 bool interactive, bool loginRequired,
                                                 const QString &taskId, const QJsonObject &recovery)
{
    return std::make_unique<InstallDialog>(file, parent, interactive, loginRequired, taskId, recovery);
}

} // namespace ExeHarborGui
