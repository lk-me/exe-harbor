#include "aitaskdialog.h"
#include "i18n.h"
#include "installprogress.h"
#include "theme.h"
#include "windowutils.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace {

using ExeHarborGui::bi;

QString stageName(const QString &stage)
{
    return QHash<QString,QString>{
        {"fingerprint", bi("查找本机指纹", "Fingerprint Lookup")},
        {"analyze", bi("分析安装程序", "Analyze Installer")},
        {"review_dependencies", bi("核对依赖", "Review Dependencies")},
        {"vendor_payload", bi("下载或校验厂商完整安装包", "Fetch / Verify Vendor Payload")},
        {"trial", bi("隔离静默试装", "Isolated Silent Trial")},
        {"reuse_trial", bi("复用验证结果", "Reuse Trial Evidence")},
        {"diagnose_trial", bi("分析试装失败", "Diagnose Trial Failure")},
        {"wine_self_heal", bi("Wine 代码自修复", "Wine Source Self-Heal")},
        {"diagnose_formal", bi("分析正式安装失败", "Diagnose Install Failure")},
        {"verify_trial", bi("验收试装日志、注册表和窗口", "Verify Trial Logs, Registry & Window")},
        {"verify_formal", bi("验收正式安装", "Verify Formal Install")},
        {"formal_verification", bi("核对正式安装证据", "Verify Formal Evidence")},
        {"record", bi("记录验证指纹", "Record Verified Fingerprint")},
        {"install", bi("正式安装", "Formal Install")},
        {"reuse_installed", bi("检查已安装程序", "Check Installed Application")},
        {"formal_prefix", bi("准备正式 Wine 前缀", "Prepare Formal Wine Prefix")},
        {"formal_dependencies", bi("安装正式依赖", "Install Runtime Dependencies")},
        {"formal_installer", bi("运行安装程序", "Run Installer")},
        {"formal_restart", bi("完成 Wine 前缀重启", "Complete Wine Prefix Restart")},
        {"formal_entry", bi("核对程序入口", "Verify Entrypoint")},
        {"formal_window", bi("启动并验证目标窗口", "Launch & Verify Window")},
        {"formal_shortcut", bi("创建桌面启动项", "Create Desktop Shortcut")}
    }.value(stage, stage);
}

}

void showAiTaskExport(QWidget *parent, const QString &backend, const QString &task)
{
    QFileDialog file(parent, bi("保存 AI 对话", "Export AI Dialogue"), QDir::homePath(), QStringLiteral("JSON (*.json)"));
    file.setAcceptMode(QFileDialog::AcceptSave);
    file.setDefaultSuffix("json");
    file.selectFile("exeharbor-ai-" + task.left(12) + ".json");
    if (file.exec() != QDialog::Accepted)
        return;
    const auto destination = file.selectedFiles().first();
    auto *save = new QProcess(parent);
    QObject::connect(save, &QProcess::errorOccurred, parent, [save, parent](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            QMessageBox::warning(parent, bi("导出失败", "Export Failed"), save->errorString());
            save->deleteLater();
        }
    });
    QObject::connect(save, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), parent,
                     [save, parent, destination](int code, QProcess::ExitStatus status) {
        if (code == 0 && status == QProcess::NormalExit)
            QMessageBox::information(parent, bi("AI 对话已导出", "AI Dialogue Exported"), destination);
        else
            QMessageBox::warning(parent, bi("导出失败", "Export Failed"), QString::fromUtf8(save->readAllStandardError()));
        save->deleteLater();
    });
    save->start(backend, {"export-task", "--overwrite", "--", task, destination});
}

void showWinePatchExport(QWidget *parent, const QString &backend, const QString &patchKey,
                         const QString &defaultStem)
{
    if (patchKey.trimmed().isEmpty())
        return;
    QFileDialog file(parent, bi("导出 Wine 自修复补丁 (.patch)", "Export Wine Self-Heal Patch (.patch)"),
                     QDir::homePath(), QStringLiteral("Patch (*.patch *.diff)"));
    file.setAcceptMode(QFileDialog::AcceptSave);
    file.setDefaultSuffix(QStringLiteral("patch"));
    const QString stem = defaultStem.trimmed().isEmpty()
        ? QStringLiteral("exeharbor-wine-fix-%1").arg(patchKey.left(12))
        : defaultStem.trimmed();
    file.selectFile(stem + QStringLiteral(".patch"));
    if (file.exec() != QDialog::Accepted)
        return;
    const auto destination = file.selectedFiles().first();
    auto *save = new QProcess(parent);
    QObject::connect(save, &QProcess::errorOccurred, parent, [save, parent](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            QMessageBox::warning(parent, bi("导出失败", "Export Failed"), save->errorString());
            save->deleteLater();
        }
    });
    QObject::connect(save, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), parent,
                     [save, parent, destination](int code, QProcess::ExitStatus status) {
        if (code == 0 && status == QProcess::NormalExit)
            QMessageBox::information(parent, bi("Wine 补丁已导出", "Wine Patch Exported"),
                                     bi("已将验证通过的 Wine 补丁保存至：\n%1",
                                        "Saved verified Wine patch to:\n%1").arg(destination));
        else
            QMessageBox::warning(parent, bi("导出失败", "Export Failed"),
                                 QString::fromUtf8(save->readAllStandardError()));
        save->deleteLater();
    });
    save->start(backend, {QStringLiteral("wine-self-heal"), QStringLiteral("export-patch"),
                          QStringLiteral("--overwrite"), QStringLiteral("--"), patchKey, destination});
}

void showWinePatchViewer(QWidget *parent, const QString &backend, const QJsonObject &patchRecord)
{
    QDialog dialog(parent);
    dialog.setWindowTitle(bi("查看已验证的 Wine 补丁", "Verified Wine Self-Heal Patch"));
    dialog.resize(740, 520);
    ExeHarborGui::centerOnScreen(&dialog, parent);
    auto *layout = new QVBoxLayout(&dialog);
    const QString appName = patchRecord.value(QStringLiteral("app_name")).toString();
    const QString summary = patchRecord.value(QStringLiteral("summary")).toString();
    const QString target = patchRecord.value(QStringLiteral("verified_target")).toString();
    auto *meta = new QLabel(
        bi("应用：%1 · 验收状态：%2\n说明：%3", "App: %1 · Verified Target: %2\nSummary: %3")
            .arg(appName.isEmpty() ? QStringLiteral("-") : appName,
                 target.isEmpty() ? QStringLiteral("main_window") : target,
                 summary),
        &dialog);
    meta->setWordWrap(true);
    layout->addWidget(meta);
    auto *diffView = new QPlainTextEdit(&dialog);
    diffView->setObjectName(QStringLiteral("winePatchDiffViewer"));
    diffView->setReadOnly(true);
    diffView->setPlainText(patchRecord.value(QStringLiteral("diff_text")).toString());
    layout->addWidget(diffView, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    ExeHarborGui::localizeButtonBox(buttons);
    auto *copyBtn = buttons->addButton(bi("复制补丁内容", "Copy Patch"), QDialogButtonBox::ActionRole);
    auto *exportBtn = buttons->addButton(bi("导出 .patch 文件…", "Export .patch…"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QObject::connect(copyBtn, &QPushButton::clicked, &dialog, [diffView] {
        if (auto *cb = QApplication::clipboard())
            cb->setText(diffView->toPlainText());
    });
    QObject::connect(exportBtn, &QPushButton::clicked, &dialog, [&dialog, backend, patchRecord] {
        QString key;
        if (patchRecord.value(QStringLiteral("id")).toInt() > 0)
            key = QString::number(patchRecord.value(QStringLiteral("id")).toInt());
        else if (!patchRecord.value(QStringLiteral("task_id")).toString().isEmpty())
            key = patchRecord.value(QStringLiteral("task_id")).toString();
        else
            key = patchRecord.value(QStringLiteral("sha256")).toString();
        showWinePatchExport(&dialog, backend, key);
    });
    dialog.exec();
}

AiTaskDialog::AiTaskDialog(const QString &file, const QString &backend, QWidget *parent,
                           std::function<void(QWidget *)> configureWine)
    : QDialog(parent), file(file), backend(backend)
{
    setWindowTitle(bi("AI 智能安装 · %1", "AI Smart Install · %1").arg(QFileInfo(file).fileName()));
    resize(700, 640);
    setMinimumSize(600, 460);
    ExeHarborGui::centerOnScreen(this, parent);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(18, 16, 18, 16);
    layout->setSpacing(12);

    progress = new InstallProgressWidget(QFileInfo(file).fileName(), this);
    progress->setStage(InstallProgressWidget::Idle,
                       bi("准备就绪 · 点击“开始 AI 分析”自动分析与隔离试装",
                          "Ready · Click 'Start AI Analysis' to analyze and run an isolated trial"),
                       bi("ExeHarbor 将自动分析安装程序结构、准备 Wine 容器并在安全沙箱中验证后完成安装。",
                          "ExeHarbor will inspect the installer, prepare a Wine container, and verify it in a sandbox before formal installation."));
    layout->addWidget(progress);

    QWidget *scrollContent = nullptr;
    QVBoxLayout *scrollLayout = nullptr;
    scrollArea = ExeHarborGui::createTransparentScrollArea(
        this, &scrollContent, &scrollLayout, QStringLiteral("aiTaskScrollArea"), 10);
    layout->addWidget(scrollArea, 1);

    retryCard = new QFrame(scrollContent);
    retryCard->setObjectName(QStringLiteral("aiRetryBanner"));
    retryCard->setStyleSheet(QStringLiteral(
        "QFrame#aiRetryBanner { background: #FFF8EC; border: 1px solid #F5C26B; border-radius: 10px; }"));
    auto *retryLayout = new QVBoxLayout(retryCard);
    retryLayout->setContentsMargins(12, 10, 12, 10);
    retryLayout->setSpacing(8);
    retryMessage = new QLabel(retryCard);
    retryMessage->setWordWrap(true);
    retryMessage->setStyleSheet(QStringLiteral("color: #7A4400; font-size: 13px;"));
    retryLayout->addWidget(retryMessage);
    auto *retryBtns = new QHBoxLayout;
    retryBtns->addStretch();
    retryCancelBtn = new QPushButton(bi("取消", "Cancel"), retryCard);
    retryCancelBtn->setObjectName(QStringLiteral("aiCancelRetryButton"));
    retryConfirmBtn = new QPushButton(bi("重新尝试安装", "Retry Installation"), retryCard);
    retryConfirmBtn->setObjectName(QStringLiteral("aiRetryButton"));
    ExeHarborTheme::setRole(retryConfirmBtn, "primary");
    retryBtns->addWidget(retryCancelBtn);
    retryBtns->addWidget(retryConfirmBtn);
    retryLayout->addLayout(retryBtns);
    retryCard->hide();
    scrollLayout->addWidget(retryCard);
    connect(retryConfirmBtn, &QPushButton::clicked, this, [this] {
        retryCard->hide();
        progress->setStage(InstallProgressWidget::Analyzing,
                           bi("已确认重新尝试，正在继续安装流程…", "Retry confirmed; continuing installation…"));
        writeFrame("input", {{"retry", true}});
    });
    connect(retryCancelBtn, &QPushButton::clicked, this, [this] {
        retryCard->hide();
        writeFrame("input", {{"retry", false}});
    });

    patchCard = new QFrame(scrollContent);
    patchCard->setObjectName(QStringLiteral("winePatchBanner"));
    patchCard->setStyleSheet(QStringLiteral(
        "QFrame#winePatchBanner { background: #ECFDF3; border: 1px solid #6CE9A6; border-radius: 10px; }"));
    auto *patchLayout = new QVBoxLayout(patchCard);
    patchLayout->setContentsMargins(12, 10, 12, 10);
    patchLayout->setSpacing(8);
    patchSummaryLabel = new QLabel(patchCard);
    patchSummaryLabel->setWordWrap(true);
    patchSummaryLabel->setStyleSheet(QStringLiteral("color: #065F46; font-size: 13px;"));
    patchLayout->addWidget(patchSummaryLabel);
    auto *patchBtns = new QHBoxLayout;
    patchBtns->addStretch();
    viewPatchBtn = new QPushButton(bi("查看补丁…", "View Patch…"), patchCard);
    viewPatchBtn->setObjectName(QStringLiteral("viewWinePatchButton"));
    exportPatchBtn = new QPushButton(bi("导出 .patch 文件…", "Export .patch…"), patchCard);
    exportPatchBtn->setObjectName(QStringLiteral("exportWinePatchButton"));
    ExeHarborTheme::setRole(exportPatchBtn, "primary");
    patchBtns->addWidget(viewPatchBtn);
    patchBtns->addWidget(exportPatchBtn);
    patchLayout->addLayout(patchBtns);
    patchCard->hide();
    scrollLayout->addWidget(patchCard);
    connect(viewPatchBtn, &QPushButton::clicked, this, [this] {
        if (!verifiedPatch.isEmpty())
            showWinePatchViewer(this, this->backend, verifiedPatch);
    });
    connect(exportPatchBtn, &QPushButton::clicked, this, [this] {
        if (verifiedPatch.isEmpty())
            return;
        QString key;
        if (verifiedPatch.value(QStringLiteral("id")).toInt() > 0)
            key = QString::number(verifiedPatch.value(QStringLiteral("id")).toInt());
        else if (!taskId.isEmpty())
            key = taskId;
        else
            key = verifiedPatch.value(QStringLiteral("sha256")).toString();
        showWinePatchExport(this, this->backend, key);
    });

    wineNotice = new QLabel(bi(
        "未检测到可用的 Wine。可以先进行本机分析，试装前请在「设置 → Wine 运行时」中选用自带 Wine 或指定路径。",
        "No usable Wine runtime detected. Local analysis can still run; before trial, choose Bundled Wine or a custom path in Settings → Wine Runtime."), scrollContent);
    wineNotice->setWordWrap(true);
    ExeHarborTheme::setRole(wineNotice, "badge-warning");
    wineNotice->hide();
    scrollLayout->addWidget(wineNotice);
    wineSettings = new QPushButton(bi("设置 Wine…", "Configure Wine…"), scrollContent);
    wineSettings->hide();
    scrollLayout->addWidget(wineSettings, 0, Qt::AlignLeft);
    connect(wineSettings, &QPushButton::clicked, this, [this, configureWine] {
        configureWine(this);
        queryWineRuntime();
    });

    configCard = new QGroupBox(bi("安装与 AI 模型配置", "Installation && AI Model Settings"), scrollContent);
    configCard->setObjectName(QStringLiteral("aiConfigCard"));
    configCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto *form = new QFormLayout(configCard);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setRowWrapPolicy(QFormLayout::DontWrapRows);
    form->setVerticalSpacing(10);
    form->setHorizontalSpacing(12);
    provider = new QComboBox(configCard);
    provider->setObjectName(QStringLiteral("aiProviderCombo"));
    provider->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    provider->setAccessibleName(bi("AI 模型服务选择", "AI Model Provider"));
    provider->addItem(QStringLiteral("DeepSeek"), QStringLiteral("deepseek"));
    provider->addItem(bi("智谱 GLM", "Zhipu GLM"), QStringLiteral("glm"));
    provider->addItem(bi("通义千问 (Qwen)", "Alibaba Qwen"), QStringLiteral("qwen"));
    provider->addItem(bi("腾讯混元 (Hunyuan)", "Tencent Hunyuan"), QStringLiteral("hunyuan"));
    provider->addItem(QStringLiteral("OpenAI (GPT)"), QStringLiteral("openai"));
    provider->addItem(QStringLiteral("Google Gemini"), QStringLiteral("gemini"));
    provider->addItem(bi("月之暗面 (Kimi)", "Moonshot (Kimi)"), QStringLiteral("moonshot"));
    provider->addItem(bi("自定义 OpenAI 兼容", "Custom OpenAI-Compatible"), QStringLiteral("custom"));
    provider->addItem(bi("本机 Ollama", "Local Ollama"), QStringLiteral("ollama"));
    form->addRow(bi("AI 模型服务", "AI Provider"), provider);
    model = new QLineEdit(configCard);
    model->setObjectName(QStringLiteral("aiModelEdit"));
    model->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    model->setMinimumWidth(0);
    model->setPlaceholderText(bi("留空使用已配置的默认模型", "Leave empty for configured default model"));
    form->addRow(bi("模型名称", "Model Name"), model);
    baseUrlLabel = new QLabel(bi("接口地址", "Endpoint URL"), configCard);
    baseUrl = new QLineEdit(configCard);
    baseUrl->setObjectName(QStringLiteral("aiBaseUrlEdit"));
    baseUrl->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    baseUrl->setMinimumWidth(0);
    baseUrl->setPlaceholderText(bi("例如 https://api.example.com/v1", "e.g. https://api.example.com/v1"));
    baseUrlLabel->setBuddy(baseUrl);
    form->addRow(baseUrlLabel, baseUrl);
    baseUrlLabel->hide();
    baseUrl->hide();
    key = new QLineEdit(configCard);
    key->setObjectName(QStringLiteral("aiApiKeyEdit"));
    key->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    key->setMinimumWidth(0);
    key->setEchoMode(QLineEdit::Password);
    key->setPlaceholderText(bi("输入模型服务发放的 API Key", "Enter API key from your model provider"));
    form->addRow(bi("模型 API Key", "Model API Key"), key);
    rememberProfile = new QCheckBox(bi("记住模型设置和 API Key", "Remember model settings and API Key"), configCard);
    rememberProfile->setChecked(true);
    form->addRow(rememberProfile);
    allowSummary = new QCheckBox(bi("允许向外部 AI 模型服务发送脱敏后的分析摘要",
                                    "Allow sending redacted analysis summaries to external AI providers"), configCard);
    allowSummary->setChecked(true);
    form->addRow(allowSummary);
    requireLogin = new QCheckBox(bi("必须验证登录输入框", "Require login input controls verification"), configCard);
    expectedState = new QComboBox(configCard);
    expectedState->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    expectedState->setAccessibleName(bi("安装后预期状态", "Expected State After Install"));
    expectedState->addItem(bi("自动判断", "Automatic"), "automatic");
    expectedState->addItem(bi("Windows 服务持续运行", "Windows service running"), "service");
    expectedState->addItem(bi("无界面组件已注册并写入文件", "Headless component registered"), "component");
    form->addRow(bi("安装后预期状态", "Expected State"), expectedState);
    form->addRow(requireLogin);
    connect(expectedState, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
        const bool automatic = expectedState->currentData() == "automatic";
        if (!automatic) requireLogin->setChecked(false);
        requireLogin->setEnabled(automatic);
    });
    scrollLayout->addWidget(configCard);

    auto *logHeader = new QHBoxLayout;
    toggleLogBtn = new QPushButton(bi("查看详细过程日志 ▸", "Show Detailed Log ▸"), scrollContent);
    toggleLogBtn->setObjectName(QStringLiteral("toggleAiLogButton"));
    ExeHarborTheme::setRole(toggleLogBtn, "ghost");
    logHeader->addWidget(toggleLogBtn);
    logHeader->addStretch();
    scrollLayout->addLayout(logHeader);

    conversation = new QPlainTextEdit(scrollContent);
    conversation->setReadOnly(true);
    conversation->setAccessibleName(bi("AI 安装任务对话", "AI Installation Task Dialogue"));
    conversation->setMinimumHeight(150);
    conversation->hide();
    scrollLayout->addWidget(conversation, 1);
    scrollLayout->addStretch(0);
    ExeHarborGui::protectWheelInScrollArea(scrollContent);
    connect(toggleLogBtn, &QPushButton::clicked, this, [this] {
        const bool nextVis = !conversation->isVisible();
        conversation->setVisible(nextVis);
        toggleLogBtn->setText(nextVis
            ? bi("收起详细过程日志 ▾", "Hide Detailed Log ▾")
            : bi("查看详细过程日志 ▸", "Show Detailed Log ▸"));
        if (nextVis) {
            QTimer::singleShot(0, this, [this] {
                if (scrollArea && conversation && conversation->isVisible())
                    scrollArea->ensureWidgetVisible(conversation, 0, 12);
            });
        }
    });

    auto *actions = new QHBoxLayout;
    auto *rules = new QPushButton(bi("使用本地规则", "Use Local Rules"), this);
    actions->addWidget(rules);
    exportDialogue = new QPushButton(bi("导出 AI 对话…", "Export AI Log…"), this);
    exportDialogue->setEnabled(false);
    actions->addWidget(exportDialogue);
    actions->addStretch();
    submit = new QPushButton(bi("开始 AI 分析", "Start AI Analysis"), this);
    ExeHarborTheme::setRole(submit, "primary");
    cancel = new QPushButton(bi("关闭", "Close"), this);
    actions->addWidget(cancel);
    actions->addWidget(submit);
    layout->addLayout(actions);

    connect(provider, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
        model->clear();
        baseUrl->clear();
        updateModelFields();
    });
    connect(exportDialogue, &QPushButton::clicked, this, [this] { showAiTaskExport(this, this->backend, taskId); });
    connect(rules, &QPushButton::clicked, this, [this] {
        if (process.state() == QProcess::NotRunning) {
            useBuiltinRules = true;
            QDialog::reject();
        }
    });
    connect(cancel, &QPushButton::clicked, this, &AiTaskDialog::reject);
    connect(submit, &QPushButton::clicked, this, &AiTaskDialog::acceptInput);
    connect(&process, &QProcess::readyReadStandardOutput, this, &AiTaskDialog::readFrames);
    connect(&process, &QProcess::readyReadStandardError, this, [this] { process.readAllStandardError(); });
    connect(&process, &QProcess::started, this, [this] {
        if (cancelling) {
            process.closeWriteChannel();
            process.terminate();
        }
    });
    connect(&process, &QProcess::stateChanged, this, [this, rules](QProcess::ProcessState state) {
        rules->setEnabled(state == QProcess::NotRunning);
        wineSettings->setEnabled(state == QProcess::NotRunning);
        if (state == QProcess::NotRunning)
            cancel->setEnabled(true);
    });
    connect(&process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            stopWithMessage(bi("无法启动本机 AI 安装服务。", "Failed to start local AI installation backend."));
    });
    connect(&process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this, [this] {
        readFrames();
        if (!terminal)
            stopWithMessage(cancelling
                ? bi("安装任务已结束。请在审计中查看本次结果。", "Installation task stopped. Check Audit & Logs for details.")
                : bi("本机 AI 安装服务在返回结果前退出。", "Local AI installation backend exited before returning a result."));
    });
    queryProfile();
    queryWineRuntime();
    provider->setFocus();
}

AiTaskDialog::~AiTaskDialog()
{
    process.disconnect(this);
    if (process.state() != QProcess::NotRunning) {
        process.closeWriteChannel();
        process.terminate();
        if (!process.waitForFinished(1200))
            process.kill();
    }
    for (QProcess *child : findChildren<QProcess *>()) {
        if (child == &process)
            continue;
        child->disconnect(this);
        if (child->state() != QProcess::NotRunning) {
            child->terminate();
            if (!child->waitForFinished(800))
                child->kill();
        }
    }
}

void AiTaskDialog::queryWineRuntime()
{
    auto *check = new QProcess(this);
    connect(check, &QProcess::errorOccurred, this, [check](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            check->deleteLater();
    });
    connect(check, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, check](int code, QProcess::ExitStatus status) {
        if (code == 0 && status == QProcess::NormalExit) {
            const auto available = QJsonDocument::fromJson(check->readAllStandardOutput()).object().value("available");
            wineNotice->setVisible(available == false);
            wineSettings->setVisible(available == false);
        }
        check->deleteLater();
    });
    check->start(backend, {"wine-runtime", "status"});
}

void AiTaskDialog::queryProfile()
{
    auto *readProfile = new QProcess(this);
    submit->setEnabled(false);
    const auto failed = [this, readProfile] {
        conversation->appendPlainText(bi("无法读取本机模型设置。", "Failed to read local model settings."));
        updateModelFields();
        submit->setEnabled(true);
        readProfile->deleteLater();
    };
    connect(readProfile, &QProcess::errorOccurred, this, [failed](auto error) {
        if (error == QProcess::FailedToStart) failed();
    });
    connect(readProfile, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, readProfile, failed](int code, QProcess::ExitStatus status) {
        if (code != 0 || status != QProcess::NormalExit) {
            failed();
            return;
        }
        modelProfile = QJsonDocument::fromJson(readProfile->readAllStandardOutput()).object();
        const auto index = provider->findData(modelProfile["provider"].toString());
        if (index >= 0)
            provider->setCurrentIndex(index);
        updateModelFields();
        submit->setEnabled(true);
        readProfile->deleteLater();
    });
    QTimer::singleShot(2400, readProfile, [readProfile] { readProfile->kill(); });
    readProfile->start(backend, {QStringLiteral("ai-profile"), QStringLiteral("list")});
}

void AiTaskDialog::updateModelFields()
{
    const auto selected = provider->currentData().toString();
    const bool external = selected != QLatin1String("ollama");
    const bool isCustom = selected == QLatin1String("custom");
    const auto savedModel = modelProfile["models"].toObject()[selected].toString();
    const auto savedUrl = modelProfile["base_urls"].toObject()[selected].toString();
    QString defaultModel;
    for (const auto &entry : modelProfile["providers"].toArray()) {
        const auto obj = entry.toObject();
        if (obj["id"].toString() == selected) {
            defaultModel = obj["default_model"].toString();
            break;
        }
    }
    const auto hasKeysObj = modelProfile["has_keys"].toObject();
    const bool savedKey = hasKeysObj.contains(selected)
        ? hasKeysObj[selected].toBool()
        : (selected == QLatin1String("deepseek") && modelProfile["has_key"] == true);
    const auto keyHint = modelProfile["key_hints"].toObject()[selected].toString();

    if (!savedModel.isEmpty()) {
        model->setPlaceholderText(bi("留空使用已保存的 %1", "Leave empty to use saved %1").arg(savedModel));
    } else if (!defaultModel.isEmpty()) {
        model->setPlaceholderText(bi("留空使用默认模型 %1", "Leave empty to use default %1").arg(defaultModel));
    } else {
        model->setPlaceholderText(bi("留空使用默认模型", "Leave empty to use default model"));
    }

    baseUrlLabel->setVisible(isCustom);
    baseUrl->setVisible(isCustom);
    baseUrl->setEnabled(isCustom);
    if (isCustom) {
        baseUrl->setPlaceholderText(savedUrl.isEmpty()
            ? bi("填写 OpenAI 兼容接口地址，如 https://api.example.com/v1",
                 "Enter OpenAI-compatible URL, e.g. https://api.example.com/v1")
            : bi("留空复用已保存的 %1", "Leave empty to reuse saved %1").arg(savedUrl));
    }

    key->setEnabled(external);
    if (!external) {
        key->setPlaceholderText(bi("本机 Ollama 无需 API Key", "Local Ollama does not require an API Key"));
    } else if (savedKey) {
        key->setPlaceholderText(keyHint.isEmpty()
            ? bi("已在设置中保存 API Key，留空复用", "API Key saved in Settings; leave empty to reuse")
            : bi("已保存 API Key (%1)，留空复用", "API Key saved (%1); leave empty to reuse").arg(keyHint));
    } else {
        key->setPlaceholderText(bi("输入 API Key，或在「设置 → API Key 管理」中预先配置",
                                   "Enter API Key or configure in Settings → API Key Management"));
    }
    allowSummary->setEnabled(external);
}

bool AiTaskDialog::requiresLoginAfterHandoff() const
{
    return handoff.isEmpty() ? requireLogin->isChecked() : handoff["require_login"] == true;
}

QJsonObject AiTaskDialog::recoveryContext() const
{
    if (!handoff.isEmpty() || expectedState->currentData() == "automatic")
        return handoff;
    return {{"expected_state", expectedState->currentData().toString()}};
}

void AiTaskDialog::acceptInput()
{
    if (!planToken.isEmpty()) {
        writeFrame("approve", {{"plan_token", planToken}});
        planToken.clear();
        progress->setStage(InstallProgressWidget::Installing,
                           bi("已确认方案，正在执行正式安装与快捷方式创建…",
                              "Plan confirmed; executing formal installation and creating shortcuts…"));
    } else if (process.state() == QProcess::NotRunning && !terminal) {
        const auto selectedProvider = provider->currentData().toString();
        const bool external = selectedProvider != QLatin1String("ollama");
        const auto hasKeysObj = modelProfile["has_keys"].toObject();
        const bool savedKey = hasKeysObj.contains(selectedProvider)
            ? hasKeysObj[selectedProvider].toBool()
            : (selectedProvider == QLatin1String("deepseek") && modelProfile["has_key"] == true);
        const bool hasKey = !key->text().trimmed().isEmpty() || savedKey;
        if (external && (!hasKey || !allowSummary->isChecked())) {
            conversation->show();
            toggleLogBtn->setText(bi("收起详细过程日志 ▾", "Hide Detailed Log ▾"));
            conversation->appendPlainText(bi("请输入 %1 的 API Key（或在「设置 → API Key 管理」中保存）并确认摘要授权。",
                                             "Please enter an API Key for %1 (or save one in Settings → API Key Management) and authorize sending redacted summaries.")
                                          .arg(provider->currentText()));
            return;
        }
        if (selectedProvider == QLatin1String("custom")) {
            const QString savedUrl = modelProfile["base_urls"].toObject()[selectedProvider].toString();
            if (baseUrl->text().trimmed().isEmpty() && savedUrl.isEmpty()) {
                conversation->show();
                toggleLogBtn->setText(bi("收起详细过程日志 ▾", "Hide Detailed Log ▾"));
                conversation->appendPlainText(bi("自定义 OpenAI 兼容服务必须填写接口地址（Base URL）。",
                                                 "Custom OpenAI-compatible provider requires an endpoint Base URL."));
                return;
            }
        }
        QJsonObject configuration{{"provider", selectedProvider},
                                  {"model", model->text().trimmed()}, {"remember", rememberProfile->isChecked()}};
        if (external) {
            configuration["api_key"] = key->text().trimmed();
            configuration["allow_external_summary"] = true;
            if (!baseUrl->text().trimmed().isEmpty())
                configuration["base_url"] = baseUrl->text().trimmed();
        }
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert("EXEHARBOR_CANCELLABLE", "1");
        process.setProcessEnvironment(environment);
        process.start(backend, {"task-stream"});
        cancel->setText(bi("取消安装", "Cancel Install"));
        configCard->hide();
        conversation->show();
        toggleLogBtn->setText(bi("收起详细过程日志 ▾", "Hide Detailed Log ▾"));
        progress->setStage(InstallProgressWidget::Analyzing,
                           bi("正在分析安装程序与检索本机指纹库…",
                              "Analyzing installer and querying local fingerprint database…"));
        writeFrame("start", {
            {"file", file},
            {"model", configuration},
            {"require_login", requireLogin->isChecked()},
            {"expected_state", expectedState->currentData().toString()},
            {"ui_language", ExeHarborGui::uiLanguageCode()}
        });
        key->clear();
        for (auto *field : QList<QWidget *>{provider, model, baseUrl, key, allowSummary, requireLogin, expectedState, rememberProfile})
            field->setEnabled(false);
    }
    submit->setEnabled(false);
}

void AiTaskDialog::writeFrame(const QString &type, const QJsonObject &payload)
{
    QJsonObject request{{"schema_version", 1}, {"type", type}, {"payload", payload}};
    if (type == "start")
        request["operation"] = "install";
    else
        request["task_id"] = taskId;
    process.write(QJsonDocument(request).toJson(QJsonDocument::Compact) + '\n');
}

void AiTaskDialog::readFrames()
{
    pending += process.readAllStandardOutput();
    for (auto end = pending.indexOf('\n'); end >= 0; end = pending.indexOf('\n')) {
        const auto event = QJsonDocument::fromJson(pending.left(end)).object();
        pending.remove(0, end + 1);
        if (event["schema_version"] == 1)
            handleEvent(event);
    }
}

void AiTaskDialog::handleEvent(const QJsonObject &event)
{
    const auto type = event["type"].toString();
    const auto stage = event["stage"].toString();
    const auto payload = event["payload"].toObject();
    if (taskId.isEmpty()) {
        taskId = event["task_id"].toString();
        exportDialogue->setEnabled(!taskId.isEmpty());
    }
    if (event["audit_available"] == false && !auditWarning) {
        auditWarning = true;
        conversation->appendPlainText(bi("无法写入本机审计。请保留当前对话内的错误信息。",
                                         "Unable to write local audit log. Keep error details shown in this dialogue."));
    }
    if (type == "accepted") {
        conversation->appendPlainText(bi("已启动本机 AI 安装任务 %1。可通过「工具 → 审计与日志」回查。",
                                         "Started local AI installation task %1. Review anytime in Tools → Audit & Logs.").arg(taskId));
    } else if (type == "profile_saved") {
        conversation->appendPlainText(bi("模型设置已保存，下次可以复用。", "Model settings saved for future runs."));
    } else if (type == "profile_error") {
        conversation->appendPlainText(bi("模型设置未能保存，请检查配置目录权限。",
                                         "Failed to save model settings; check configuration directory permissions."));
    } else if (type == "progress") {
        const auto status = payload["status"].toString();
        if (status == "retrying_model") {
            const int attempt = payload["attempt"].toInt(1);
            const int delaySec = qMax(1, (payload["delay_ms"].toInt(2000) + 500) / 1000);
            const QString msg = bi("网络异常，正在第 %1 次重试 AI 对话（%2 秒后重连）：%3",
                                   "Network error; retrying AI dialogue (attempt #%1 in %2s): %3")
                .arg(attempt).arg(delaySec).arg(payload["error"].toString());
            conversation->appendPlainText(msg);
            progress->advanceToBackendStage(stage, msg);
        } else if (stage == "wine_self_heal") {
            const QString custom = payload["message"].toString();
            const QString msg = custom.isEmpty()
                ? bi("正在执行 · %1", "Running · %1").arg(stageName(stage))
                : custom;
            conversation->appendPlainText(msg);
            progress->advanceToBackendStage(stage, msg);
        } else {
            const QString msg = (status == "running"
                ? bi("正在执行 · %1", "Running · %1")
                : bi("AI 正在决定下一步 · %1", "AI deciding next step · %1")).arg(stageName(stage));
            conversation->appendPlainText(msg);
            progress->advanceToBackendStage(stage, msg);
        }
    } else if (type == "wine_patch_verified") {
        showVerifiedPatchBanner(payload);
    } else if (type == "tool") {
        const QString msg = bi("正在执行 · %1", "Running · %1").arg(stageName(stage));
        conversation->appendPlainText(msg);
        progress->advanceToBackendStage(stage, msg);
    } else if (type == "evidence" && stage == "fingerprint") {
        const auto hit = payload["hit"].toString();
        if (payload["publisher_startup_login"] == true)
            conversation->appendPlainText(bi("该版本首次运行需要登录，本轮将核对登录输入控件。",
                                             "This release requires first-run login; login input controls will be verified."));
        if (hit == "installed")
            conversation->appendPlainText(bi("指纹命中已安装记录。", "Fingerprint matched an already-installed application."));
        else if (hit == "sha256")
            conversation->appendPlainText(bi("指纹命中本机分析计划。", "Fingerprint matched a local analysis plan."));
        else if (hit == "signature")
            conversation->appendPlainText(bi("导入库签名命中本机依赖清单。", "Import signature matched a local dependency list."));
        else
            conversation->appendPlainText(bi("本机没有可复用的分析计划。", "No reusable local analysis plan found."));
    } else if (type == "evidence" && stage == "analyze") {
        const auto plan = payload["plan"].toObject();
        const auto evidence = plan["evidence"].toArray();
        const auto hint = plan["readiness_hint"].toString();
        if (hint == "pinned_component_msi")
            conversation->appendPlainText(bi("原包匹配已核对的组件 MSI，可核对产品注册和组件文件。",
                                             "Package matches a reviewed component MSI; product registration and component files will be verified."));
        else if (hint == "obs_module")
            conversation->appendPlainText(bi("此包将安装到容器内的 OBS 插件目录，需要在对应位宽的 OBS Studio 中验证。",
                                             "Installs into the container OBS plugins directory and requires verification in matching-arch OBS Studio."));
        else if (hint == "vulkan_runtime")
            conversation->appendPlainText(bi("将核对运行库文件并在两个位宽下验证 Vulkan 版本和设备枚举。",
                                             "Will verify runtime files, Vulkan loader version, and physical device enumeration for both architectures."));
        else if (hint == "shell_extension")
            conversation->appendPlainText(bi("此组件将用已登记的外壳处理器读取文档缩略图和属性。",
                                             "Will verify registered shell handler thumbnails and document properties."));
        else if (hint == "native_messaging_host")
            conversation->appendPlainText(bi("此组件由浏览器启动。将核对浏览器注册和消息响应。",
                                             "Launched by browser; will verify browser host registration and native messaging."));
        else if (hint == "winmerge_plugin")
            conversation->appendPlainText(bi("此插件将用 WinMerge 比较两份样本，核对转换输出。",
                                             "Will verify WinMerge plugin loading and comparison output on sample inputs."));
        else if (hint == "vfw_codec")
            conversation->appendPlainText(bi("原包已有 VfW 组件记录，试装将使用 32 位和 64 位宿主验证编解码。",
                                             "Matches a reviewed VfW codec; trial will verify 32-bit and 64-bit lossless codec round-trip."));
        else if (hint == "pe_service_dispatcher")
            conversation->appendPlainText(bi("程序导入了 Windows 服务调度接口，可检查产品服务是否运行。",
                                             "Executable imports Windows Service dispatcher APIs; product service state can be verified."));
        else if (hint == "pe_console_subsystem")
            conversation->appendPlainText(bi("程序声明了控制台子系统，可检查命令行启动结果。",
                                             "Executable uses the console subsystem; CLI startup output can be verified."));
        if (payload["hit"] == "sha256" || payload["hit"] == "signature") {
            conversation->appendPlainText(payload["hit"] == "sha256"
                ? bi("文件内容相同，已跳过重新分析。", "Exact file hash matched; skipped redundant analysis.")
                : bi("已复用导入库依赖，接下来验证当前程序。", "Reused import dependencies; proceeding to verify this package."));
            return;
        }
        QStringList rea;
        if (evidence.contains("rea:json") || evidence.contains("rea:structure"))
            rea.append(bi("逆向分析结果", "Reverse Analysis"));
        if (evidence.contains("rea:pe-imports"))
            rea.append(bi("PE 导入表结果", "PE Imports"));
        conversation->appendPlainText(rea.isEmpty()
            ? bi("分析证据来自内置规则。", "Analysis evidence derived from built-in rules.")
            : bi("REA 证据 · %1", "REA Evidence · %1").arg(rea.join(bi("、", ", "))));
    } else if (type == "evidence" && stage == "vendor_payload") {
        conversation->appendPlainText(bi("已核对厂商完整安装包 %1。来源：%2",
                                         "Verified full vendor package %1. Source: %2")
            .arg(payload["filename"].toString(), payload["source"].toString()));
    } else if (type == "evidence" && stage == "compatibility") {
        const auto leads = payload["appdb_leads"].toArray();
        if (!leads.isEmpty())
            conversation->appendPlainText(bi("WineHQ AppDB 找到 %1 条按文件名匹配的排查线索，仅供参考。",
                                             "Found %1 WineHQ AppDB filename-matched reference lead(s).")
                .arg(leads.size()));
    } else if (type == "evidence" && stage == "review_dependencies") {
        for (const auto &candidate : payload["user_review"].toArray())
            conversation->appendPlainText(bi("AI 建议复核依赖 · %1", "AI suggested dependency review · %1").arg(candidate.toString()));
        for (const auto &source : payload["appdb_review_sources"].toArray())
            conversation->appendPlainText(bi("AI 建议复核 AppDB 报告 · %1", "AI suggested AppDB report review · %1").arg(source.toString()));
    } else if (type == "evidence" && stage == "trial") {
        const auto report = payload["report"].toObject();
        const auto writes = report["install_observation"].toObject();
        if (writes["installer_completed"] == true)
            conversation->appendPlainText(bi(
                "安装器已完成。新产品注册记录 %1 条，新增文件 %2 个，修改文件 %3 个。",
                "Installer finished. New product registrations: %1, added files: %2, modified files: %3.")
                .arg(writes["new_product_registrations"].toInt())
                .arg(writes["files_added"].toInt())
                .arg(writes["files_modified"].toInt()));
        if (payload["reused"] == true)
            conversation->appendPlainText(bi("已返回上次成功的试装结果。", "Reused previous passing trial result."));
        else if (report["installer_execution"] == "timeout")
            conversation->appendPlainText(bi("安装器在 %1 秒内未完成。", "Installer did not finish within %1 seconds.")
                .arg(report["installer_timeout_seconds"].toInt()));
        else if (report["installer_execution"] == "error")
            conversation->appendPlainText(bi("安装器执行失败，退出码 %1。", "Installer failed with exit code %1.")
                .arg(report["exit_code"].toInt()));
        else if (report["failure_stage"] == "installer" && report["installer_execution"] == "exited_zero")
            conversation->appendPlainText(bi("安装器退出码为 0，但安装日志或结果存在异常，试装未通过验收。",
                                             "Installer exited with code 0, but logs or artifacts failed verification."));
        else if (report["failure_stage"] == "installer")
            conversation->appendPlainText(bi("安装器未能完成试装。", "Installer failed to complete the trial."));
        else if (report["module_interface"] == "obs_module")
            conversation->appendPlainText(report["host_files_present"].toBool()
                ? bi("已找到 OBS 模块和宿主文件，仍需验证插件功能。", "Found OBS module and host files; plugin functionality still requires verification.")
                : bi("已识别 %1 OBS 模块。插件目录对应的宿主文件不完整。", "Identified %1 OBS module; matching host files are incomplete.")
                    .arg(report["probe_arch"].toString()));
        else if (report["mode"] == "vulkan_runtime")
            conversation->appendPlainText(bi("试装已验证 Vulkan 加载器 %1 和物理设备枚举。",
                                             "Trial verified Vulkan loader %1 and physical device enumeration.")
                .arg(report["loader_api_version"].toString()));
        else if (report["mode"] == "shell_extension")
            conversation->appendPlainText(bi("试装已验证两个位宽的文件关联、缩略图像素和文档尺寸。",
                                             "Trial verified 32-bit and 64-bit file associations, thumbnails, and document properties."));
        else if (report["mode"] == "native_messaging_host")
            conversation->appendPlainText(bi("试装已验证浏览器宿主注册和原生消息响应。",
                                             "Trial verified browser host registration and native messaging response."));
        else if (report["mode"] == "winmerge_plugin")
            conversation->appendPlainText(bi("试装已验证 WinMerge 插件加载及实际转换结果。",
                                             "Trial verified WinMerge plugin loading and output conversion."));
        else if (report["mode"] == "vfw_codec")
            conversation->appendPlainText(bi("试装已验证两个位宽的编解码器登记、驱动摘要和无损帧往返。",
                                             "Trial verified 32-bit and 64-bit codec registration, driver digests, and lossless frame round-trip."));
        else if (report["mode"] == "component_registry")
            conversation->appendPlainText(bi("试装已核实 MSI 产品登记和已安装组件文件。",
                                             "Trial verified MSI product registration and installed component files."));
        else if (report["mode"] == "background" && report["registered_process"] == true)
            conversation->appendPlainText(report["registration"] == "service"
                ? bi("试装已核实产品服务正在运行。", "Trial verified the product service is running.")
                : bi("试装已核实注册的后台进程。", "Trial verified the registered background process."));
        else if (report["console_probe"].isObject())
            conversation->appendPlainText(bi("试装已观察到命令行启动证据。", "Trial observed console launch evidence."));
        else if (report["installer_execution"] == "exited_zero" && report["window_observed"] != true)
            conversation->appendPlainText(bi("安装器返回成功，应用尚未通过启动验收。",
                                             "Installer succeeded, but application startup has not passed verification."));
        else
            conversation->appendPlainText(report["window_observed"] == true
                ? bi("试装已验证应用窗口。", "Trial verified the application window.")
                : bi("试装未通过窗口验证。", "Trial did not pass window verification."));
    } else if (type == "input_required" && cancelling) {
        return;
    } else if (type == "input_required" && payload["field"] == "plan_source") {
        const auto builtin = payload["builtin"].toObject();
        const auto report = payload["appdb"].toObject();
        const auto runtimes = [](const QJsonValue &items) {
            QStringList names;
            for (const auto &item : items.toArray())
                names.append(item.toString());
            return names.isEmpty() ? bi("无", "None") : names.join(bi("、", ", "));
        };
        QMessageBox choice(QMessageBox::Question, bi("选择试装方案", "Choose Trial Plan"),
            bi("ExeHarbor 推荐方案\nWine：%1 · Windows 配置：%2\n运行库：%3",
               "ExeHarbor Recommended Plan\nWine: %1 · Windows Target: %2\nRuntimes: %3")
                .arg(builtin["wine_version"].toString(), builtin["win_version"].toString(), runtimes(builtin["runtime_verbs"]))
            + bi("\n\nWineHQ AppDB 方案 · %1 %2（%3）\n报告使用的 Wine：%4 · Windows 配置：%5\n"
                 "在原有依赖上增加：%6\n报告来源：%7",
                 "\n\nWineHQ AppDB Plan · %1 %2 (%3)\nReported Wine: %4 · Windows Target: %5\n"
                 "Additional Runtimes: %6\nReport Source: %7")
                .arg(report["product"].toString(), report["product_version"].toString(), report["rating"].toString(),
                     report["wine_version"].toString(), report["win_version"].toString(), runtimes(report["runtime_verbs"]),
                     report["source_url"].toString()),
            QMessageBox::NoButton, this);
        choice.setTextFormat(Qt::PlainText);
        choice.setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        auto *local = choice.addButton(bi("使用 ExeHarbor 方案", "Use ExeHarbor Plan"), QMessageBox::AcceptRole);
        auto *external = choice.addButton(bi("使用 AppDB 方案", "Use AppDB Plan"), QMessageBox::ActionRole);
        auto *stop = choice.addButton(QMessageBox::Cancel);
        if (stop) stop->setText(bi("取消", "Cancel"));
        choice.setDefaultButton(local);
        choice.setEscapeButton(stop);
        choice.exec();
        if (choice.clickedButton() == local || choice.clickedButton() == external)
            writeFrame("input", {{"plan_source", choice.clickedButton() == external ? "appdb" : "builtin"}});
        else
            writeFrame("cancel");
    } else if (type == "input_received" && stage == "trial_source") {
        conversation->appendPlainText(payload["plan_source"] == "appdb"
            ? bi("已选择 WineHQ AppDB 方案。报告来源：%1", "Selected WineHQ AppDB plan. Source: %1").arg(payload["source_url"].toString())
            : bi("已选择 ExeHarbor 推荐方案。", "Selected ExeHarbor recommended plan."));
    } else if (type == "input_required" && payload["field"] == "retry") {
        const auto previous = payload["previous"].toObject();
        const bool earlySkip = payload["early_skip"].toBool();
        const QString reasonMsg = previous["message"].toString();
        const QString prevTask = previous["task"].toString();
        QString bannerText = earlySkip
            ? bi("检测到相同文件上次安装失败，已跳过文件分析与静默试装。",
                 "A previous installation for this exact file failed. File analysis and silent trial were skipped.")
            : bi("上一次安装任务失败。", "The previous installation task failed.");
        if (!reasonMsg.isEmpty())
            bannerText += QStringLiteral("\n") + bi("上次原因：", "Previous reason: ") + reasonMsg;
        if (!prevTask.isEmpty())
            bannerText += QStringLiteral("\n") + bi("任务编号：", "Task ID: ") + prevTask;
        bannerText += QStringLiteral("\n") + bi("是否重新尝试安装？", "Would you like to retry installation?");
        conversation->appendPlainText(bannerText);
        retryMessage->setText(bannerText);
        retryCard->show();
        progress->pauseWaiting(
            bi("上次失败", "Prev Failed"),
            bi("相同文件上次安装失败，请选择是否重来", "Previous install for this file failed; choose whether to retry"),
            reasonMsg.isEmpty() ? bi("点击下方“重新尝试安装”或“取消”", "Click 'Retry Installation' or 'Cancel' below") : reasonMsg,
            15, 0);
    } else if (type == "input_required" && payload["field"] == "ready_window") {
        QStringList titles;
        for (const auto &title : payload["observed_window_titles"].toArray())
            if (!title.toString().isEmpty()) titles.append(title.toString());
        bool accepted = false;
        const auto title = titles.isEmpty() ? QString{} : QInputDialog::getItem(
            this, bi("确认已观察到的窗口", "Confirm Observed Window"),
            payload["message"].toString(), titles, 0, false, &accepted);
        if (accepted)
            writeFrame("input", {{"ready_window", title}});
        else
            reject();
    } else if (type == "input_required") {
        conversation->appendPlainText(bi("当前客户端无法处理此确认请求，正在取消任务。",
                                         "This client cannot handle the requested prompt; cancelling task."));
        reject();
    } else if (type == "diagnosis") {
        conversation->appendPlainText((stage == "diagnose_formal"
            ? bi("正式安装诊断 · %1", "Formal Install Diagnosis · %1")
            : bi("试装诊断 · %1", "Trial Diagnosis · %1"))
            .arg(payload["message"].toString()));
        const auto action = payload["action"].toString();
        if (payload["decision_source"] == "local_evidence" && action != "await_user_configuration")
            conversation->appendPlainText(bi("模型未给出有效决定，已按本机证据继续处理。",
                                             "Model did not return a valid decision; proceeding using local evidence."));
        if (action == "retry_x64")
            conversation->appendPlainText(bi("AI 选择使用 64 位 Wine 前缀重新试装。", "AI chose to retry in a 64-bit Wine prefix."));
        else if (action == "retry_win10")
            conversation->appendPlainText(bi("AI 选择改用 Windows 10 兼容配置进行隔离复验。", "AI chose to retry with Windows 10 compatibility mode."));
        else if (action == "retry_cached_runtime")
            conversation->appendPlainText(bi("AI 选择使用已缓存的运行库重新试装。", "AI chose to retry with cached runtime libraries."));
        else if (action == "retry_cached_mono")
            conversation->appendPlainText(bi("AI 选择用与当前 Wine 匹配的离线 Mono 重新试装。", "AI chose to retry with bundled offline Wine Mono."));
        else if (action == "retry_timeout")
            conversation->appendPlainText(bi("延长超时阶段的等待时间并重新试装一次。", "Extending stage timeout and retrying once."));
        else if (action == "open_interactive")
            conversation->appendPlainText(bi("转入交互安装向导，并沿用原任务的验收要求。", "Switching to interactive installation wizard while preserving verification goals."));
        else if (action == "confirm_window_title")
            conversation->appendPlainText(bi("AI 选择在本轮任务中重新确认目标窗口标题。", "AI requested confirming the observed target window title."));
        else if (action == "apply_recipe")
            conversation->appendPlainText(bi("AI 选择应用兼容配方并在快照上重试。", "AI chose to apply a compatibility recipe and retry on the snapshot."));
        for (const auto &dll : payload["missing_dlls"].toArray())
            conversation->appendPlainText(bi("Wine 报告缺少 · %1", "Wine reported missing DLL · %1").arg(dll.toString()));
        for (const auto &runtime : payload["runtime_hints"].toArray())
            conversation->appendPlainText(bi("可核对的运行库 · %1", "Suggested runtime · %1").arg(runtime.toString()));
    } else if (type == "readiness") {
        conversation->appendPlainText(payload["mode"] == "login"
            ? (payload["server"] == true
                ? bi("已验证登录界面的服务器地址输入框。", "Verified server address input field on login screen.")
                : bi("已验证登录界面的账号和密码输入框。", "Verified account and password input fields on login screen."))
            : payload["mode"] == "console"
                ? bi("已验证命令行程序能正常显示帮助、版本或交互菜单。", "Verified console executable displays help, version, or interactive menu.")
            : payload["mode"] == "vulkan_runtime"
                ? bi("已验证两个位宽的 Vulkan 实例和物理设备枚举。", "Verified 32-bit and 64-bit Vulkan instance and device enumeration.")
            : payload["mode"] == "shell_extension"
                ? bi("已验证外壳处理器返回的缩略图和文档尺寸。", "Verified shell handler thumbnails and document dimensions.")
            : payload["mode"] == "native_messaging_host"
                ? bi("已验证浏览器宿主的注册与原生消息响应。", "Verified browser native messaging host registration and response.")
            : payload["mode"] == "winmerge_plugin"
                ? bi("已验证 WinMerge 加载插件并生成预期转换结果。", "Verified WinMerge plugin loading and expected output.")
            : payload["mode"] == "vfw_codec"
                ? bi("已验证两个位宽的驱动，均通过无损编解码。", "Verified 32-bit and 64-bit drivers passed lossless codec round-trip.")
            : payload["mode"] == "component_registry"
                ? (payload["verified_payload_files"].toInt() > 0
                    ? bi("已验证产品登记和原包清单中的 %1 个文件。", "Verified product registration and %1 manifest payload file(s).")
                        .arg(payload["verified_payload_files"].toInt())
                    : bi("已验证产品登记和组件关键文件。", "Verified product registration and key component files."))
            : payload["mode"] == "background"
                ? (payload["registration"] == "service"
                    ? bi("已验证产品服务正在运行。", "Verified product service is running.")
                    : bi("已验证注册的后台进程。", "Verified registered background process."))
            : bi("已验证程序主窗口。", "Verified main application window."));
        const auto records = payload["uninstall_registry_records"].toInt();
        conversation->appendPlainText(records > 0
            ? bi("检查到 %1 条卸载注册记录。", "Detected %1 uninstall registry record(s).").arg(records)
            : bi("本次没有新写入卸载注册项。", "No new uninstall registry entries written."));
    } else if (type == "approval_required") {
        if (cancelling) return;
        if (payload["wine_self_heal_patch"].isObject() && !payload["wine_self_heal_patch"].toObject().isEmpty())
            showVerifiedPatchBanner(payload["wine_self_heal_patch"].toObject());
        planToken = payload["plan_token"].toString();
        const auto plan = payload["plan"].toObject();
        const auto vendorInstaller = payload["vendor_full_installer"].toString();
        if (!vendorInstaller.isEmpty())
            conversation->appendPlainText(bi(
                "试装使用了已校验的同版本厂商完整安装包 %1。确认后，正式安装将使用同一文件。",
                "Trial used verified vendor full package %1. Formal installation will use the same file after approval.")
                .arg(vendorInstaller));
        QStringList dependencies;
        for (const auto &entry : plan["dependencies"].toArray())
            dependencies.append(entry.toObject()["name"].toString());
        conversation->appendPlainText(bi("请确认安装 %1\n依赖：%2", "Confirm installing %1\nDependencies: %2")
            .arg(plan["name"].toString(), dependencies.isEmpty() ? bi("无", "None") : dependencies.join(", ")));
        QStringList omitted;
        for (const auto &component : payload["omitted_optional_components"].toArray())
            omitted.append(component.toString());
        if (!omitted.isEmpty())
            conversation->appendPlainText(bi("本方案安装核心程序。可选组件 %1 需另行安装。",
                                             "This plan installs the core application. Optional components (%1) require separate installation.")
                .arg(omitted.join(", ")));
        submit->setText(bi("确认正式安装", "Confirm Formal Install"));
        submit->setEnabled(true);
        cancel->setEnabled(true);
        progress->pauseWaiting(bi("等待确认", "Needs Approval"),
                               bi("隔离试装已通过，请点击“确认正式安装”完成部署",
                                  "Sandbox trial passed; click 'Confirm Formal Install' to deploy"),
                               bi("方案已验证：%1 · 依赖：%2", "Plan verified: %1 · Dependencies: %2")
                                   .arg(plan["name"].toString(),
                                        dependencies.isEmpty() ? bi("无", "None") : dependencies.join(bi("、", ", "))),
                               72, 3);
    } else if (type == "result") {
        if (payload["wine_self_heal_patch"].isObject() && !payload["wine_self_heal_patch"].toObject().isEmpty())
            showVerifiedPatchBanner(payload["wine_self_heal_patch"].toObject());
        const auto status = payload["status"].toString();
        if (status == "interactive-required") {
            terminal = true;
            handoff = payload;
            useBuiltinRules = true;
            interactiveInstaller = true;
            QMessageBox::information(this, bi("交互安装", "Interactive Installation"),
                bi("接下来将打开交互安装向导。可以启用自动操作，协议和安装选项由你确认。",
                   "Opening the interactive installation wizard next. Automated clicks can be enabled while you review license terms and options."));
            QDialog::reject();
        } else if (status == "installed-component" && payload["component_verified"] == true) {
            const auto receipt = payload["readiness"].toObject();
            const auto message = receipt["mode"] == "vulkan_runtime"
                ? bi("运行库已安装，两个位宽的 Vulkan 加载器和设备枚举均通过验收。\n%1",
                     "Runtime installed; 32-bit and 64-bit Vulkan loader and device enumeration verified.\n%1")
                : receipt["mode"] == "shell_extension"
                ? bi("组件已安装，两个位宽的缩略图和文档属性已验证。\n%1",
                     "Component installed; 32-bit and 64-bit thumbnails and document properties verified.\n%1")
                : receipt["mode"] == "native_messaging_host"
                ? bi("组件已安装，浏览器宿主注册和消息响应验证通过。\n%1",
                     "Component installed; browser host registration and native messaging verified.\n%1")
                : receipt["mode"] == "winmerge_plugin"
                ? bi("组件已安装，WinMerge 已加载插件并完成比较。\n%1",
                     "Component installed; WinMerge loaded the plugin and verified comparison output.\n%1")
                : receipt["mode"] == "vfw_codec"
                ? bi("组件已安装，已核验两个位宽的驱动和无损编解码。\n%1",
                     "Component installed; 32-bit and 64-bit drivers and lossless codec round-trip verified.\n%1")
                : bi("组件已安装，已核验 MSI 产品登记及其文件。\n%1",
                     "Component installed; MSI product registration and files verified.\n%1");
            stopWithMessage(message.arg(receipt["product_name"].toString()));
            progress->finishSuccess(bi("组件安装完成", "Component Installed"), receipt["product_name"].toString());
        } else if (status == "installed" && (payload["launch_verified"] == true || payload["window_verified"] == true || payload["preinstall_verified"] == true)) {
            const auto summary = payload["launch_mode"] == "console"
                ? bi("安装完成，已验证命令行启动并创建终端启动项。\n%1",
                     "Installation complete; console launch verified and terminal launcher created.\n%1")
                : payload["launch_mode"] == "background"
                ? bi("安装完成，已验证后台进程和对应的启动注册项。\n%1",
                     "Installation complete; background process and startup registration verified.\n%1")
                : payload["preinstall_verified"] == true
                ? bi("安装完成，已沿用预安装验证结果并创建桌面启动项。\n%1",
                     "Installation complete; preinstall verification reused and desktop shortcut created.\n%1")
                : bi("安装完成，已验证正式启动的目标窗口并创建桌面启动项。\n%1",
                     "Installation complete; target window verified and desktop shortcut created.\n%1");
            auto message = summary.arg(payload["entry"].toString());
            for (const auto &note : payload["notes"].toArray())
                message += '\n' + note.toString();
            stopWithMessage(message);
            progress->finishSuccess(bi("安装完成，应用已就绪", "Installed & Ready"), payload["entry"].toString());
        } else if (status == "installed") {
            stopWithMessage(bi("正式安装尚未通过启动验证。请查看审计和启动日志。",
                               "Formal installation has not passed launch verification. Check Audit & Logs."));
            progress->finishError(bi("启动验证未通过", "Launch Verification Failed"),
                                  bi("请在下方日志或审计中查看原因。", "Review the detailed log or audit entries below."));
        } else if (status == "already-installed") {
            stopWithMessage(bi("该文件已安装，可从主界面或桌面启动项启动。",
                               "This application is already installed and can be launched from ExeHarbor or your desktop menu."));
            progress->finishSuccess(bi("该程序已安装", "Already Installed"),
                                    bi("可直接从主界面或桌面快捷方式启动。", "Launch directly from the main window or desktop shortcut."));
        } else {
            stopWithMessage(bi("AI 安装任务已取消。", "AI installation task cancelled."));
            progress->finishCancelled();
        }
    } else if (type == "error") {
        const auto title = stage == "diagnose_trial"
            ? bi("试装未通过验收", "Trial Verification Failed")
            : bi("%1失败", "%1 Failed").arg(stageName(stage));
        stopWithMessage(bi("%1\n%2\n任务编号 %3", "%1\n%2\nTask ID: %3").arg(title, payload["message"].toString(), taskId));
        progress->finishError(title, payload["message"].toString());
    }
}

void AiTaskDialog::showVerifiedPatchBanner(const QJsonObject &patchRecord)
{
    if (patchRecord.isEmpty())
        return;
    verifiedPatch = patchRecord;
    QStringList files;
    for (const auto &v : patchRecord.value(QStringLiteral("changed_files")).toArray())
        files.append(v.toString());
    const QString target = patchRecord.value(QStringLiteral("verified_target")).toString();
    const QString targetLabel = target == QLatin1String("login_window")
        ? bi("登录界面验收通过", "Login Screen Verified")
        : bi("主窗口/目标验收通过", "Target Verification Passed");
    patchSummaryLabel->setText(
        bi("Wine 代码自修复已编译并通过预安装验收（%1）！\n修改文件：%2\n说明：%3",
           "Wine source self-heal built and passed preinstall verification (%1)!\nChanged files: %2\nSummary: %3")
            .arg(targetLabel,
                 files.isEmpty() ? QStringLiteral("-") : files.join(QStringLiteral(", ")),
                 patchRecord.value(QStringLiteral("summary")).toString()));
    patchCard->show();
    conversation->appendPlainText(
        bi("已生成并验证 Wine 补丁（%1），可点击上方“导出 .patch 文件…”保存。",
           "Generated and verified Wine patch (%1). Click 'Export .patch…' above to save it.")
            .arg(patchRecord.value(QStringLiteral("patch_path")).toString()));
}

void AiTaskDialog::stopWithMessage(const QString &message)
{
    terminal = true;
    conversation->appendPlainText(message);
    submit->setEnabled(false);
    cancel->setText(bi("关闭", "Close"));
    cancel->setEnabled(true);
}

void AiTaskDialog::reject()
{
    if (process.state() == QProcess::NotRunning || terminal) {
        QDialog::reject();
    } else if (!cancelling) {
        cancelling = true;
        process.closeWriteChannel();
        process.terminate();
        planToken.clear();
        submit->setEnabled(false);
        cancel->setEnabled(false);
        conversation->appendPlainText(bi("正在取消安装。如果已开始写入容器，程序会先清理或回滚。",
                                         "Cancelling installation. Any partial container writes will be cleaned up or rolled back."));
        progress->finishCancelled(bi("正在取消安装并回滚临时容器…", "Cancelling installation and rolling back temporary container…"));
    }
}
