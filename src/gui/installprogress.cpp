#include "installprogress.h"
#include "theme.h"

#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPixmap>
#include <QProgressBar>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>

InstallProgressWidget::InstallProgressWidget(const QString &fileName, QWidget *parent)
    : QFrame(parent)
{
    setObjectName(QStringLiteral("card"));
    setFrameShape(QFrame::NoFrame);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(18, 16, 18, 16);
    root->setSpacing(12);

    // Top row: Apple Installer-style icon + title + status pill + large percentage
    auto *header = new QHBoxLayout;
    header->setSpacing(12);

    iconLabel = new QLabel(this);
    iconLabel->setFixedSize(46, 46);
    iconLabel->setAlignment(Qt::AlignCenter);
    const QPixmap iconPix(QStringLiteral(":/exeharbor/exeharbor.png"));
    if (!iconPix.isNull())
        iconLabel->setPixmap(iconPix.scaled(44, 44, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    header->addWidget(iconLabel);

    auto *titleCol = new QVBoxLayout;
    titleCol->setSpacing(4);
    auto *titleRow = new QHBoxLayout;
    titleRow->setSpacing(8);
    titleLabel = new QLabel(fileName, this);
    titleLabel->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 700; color: #1D1D1F;"));
    titleRow->addWidget(titleLabel);
    badgeLabel = new QLabel(QStringLiteral("准备就绪"), this);
    ExeHarborTheme::setRole(badgeLabel, "badge-info");
    titleRow->addWidget(badgeLabel);
    titleRow->addStretch();
    titleCol->addLayout(titleRow);

    headlineLabel = new QLabel(QStringLiteral("即将开始分析安装程序并配置运行环境…"), this);
    headlineLabel->setStyleSheet(QStringLiteral("font-size: 13px; font-weight: 500; color: #3A3A3C;"));
    headlineLabel->setWordWrap(true);
    titleCol->addWidget(headlineLabel);
    header->addLayout(titleCol, 1);

    auto *rightCol = new QVBoxLayout;
    rightCol->setSpacing(2);
    rightCol->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    percentLabel = new QLabel(QStringLiteral("0%"), this);
    percentLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    percentLabel->setMinimumSize(68, 30);
    percentLabel->setStyleSheet(QStringLiteral("font-size: 21px; font-weight: 700; color: #007AFF;"));
    elapsedLabel = new QLabel(QStringLiteral("00:00"), this);
    elapsedLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    elapsedLabel->setMinimumHeight(16);
    elapsedLabel->setStyleSheet(QStringLiteral("font-size: 11px; color: #8E8E93;"));
    rightCol->addWidget(percentLabel);
    rightCol->addWidget(elapsedLabel);
    header->addLayout(rightCol);
    root->addLayout(header);

    // Smooth macOS/Windows-style progress bar
    bar = new QProgressBar(this);
    bar->setRange(0, 1000);
    bar->setValue(0);
    bar->setTextVisible(false);
    root->addWidget(bar);

    // Secondary rotating Windows-setup-style detail hint
    hintLabel = new QLabel(QStringLiteral("提示：ExeHarbor 会先检测本地指纹库，并在需要时于独立沙箱中安全试装。"), this);
    hintLabel->setStyleSheet(QStringLiteral("font-size: 12px; color: #6E6E73;"));
    hintLabel->setWordWrap(true);
    root->addWidget(hintLabel);

    // 5-Step horizontal Apple Installer stepper
    auto *stepperRow = new QHBoxLayout;
    stepperRow->setSpacing(6);
    const QStringList stepTitles{
        QStringLiteral("分析文件"),
        QStringLiteral("准备环境"),
        QStringLiteral("隔离试装"),
        QStringLiteral("正式安装"),
        QStringLiteral("完成就绪")
    };
    for (int i = 0; i < stepTitles.size(); ++i) {
        StepNode node;
        auto *col = new QVBoxLayout;
        col->setSpacing(4);
        col->setAlignment(Qt::AlignCenter);

        node.dot = new QLabel(QString::number(i + 1), this);
        node.dot->setFixedSize(22, 22);
        node.dot->setAlignment(Qt::AlignCenter);

        node.text = new QLabel(stepTitles.at(i), this);
        node.text->setAlignment(Qt::AlignCenter);

        col->addWidget(node.dot, 0, Qt::AlignHCenter);
        col->addWidget(node.text, 0, Qt::AlignHCenter);
        stepperRow->addLayout(col);

        if (i + 1 < stepTitles.size()) {
            node.lineAfter = new QFrame(this);
            node.lineAfter->setFixedHeight(2);
            node.lineAfter->setStyleSheet(QStringLiteral("background-color: #E5E5EA; border-radius: 1px;"));
            stepperRow->addWidget(node.lineAfter, 1, Qt::AlignVCenter);
        }
        steps.append(node);
    }
    root->addLayout(stepperRow);

    timer = new QTimer(this);
    timer->setInterval(120);
    connect(timer, &QTimer::timeout, this, [this] { onTick(); });

    updateStepper(-1, false, false);
}

void InstallProgressWidget::setFileName(const QString &fileName)
{
    titleLabel->setText(fileName);
}

int InstallProgressWidget::percent() const
{
    return std::clamp(int(std::lround(currentProgress)), 0, 100);
}

void InstallProgressWidget::setBadge(const QString &text, const char *role)
{
    badgeLabel->setText(text);
    ExeHarborTheme::setRole(badgeLabel, role);
}

void InstallProgressWidget::loadTipsForStage(Stage stage)
{
    stageTips.clear();
    tipIndex = 0;
    tipTickCounter = 0;
    switch (stage) {
    case Analyzing:
        stageTips << QStringLiteral("正在计算 SHA-256 / MD5 摘要并检索本地已验证知识库…")
                  << QStringLiteral("正在解析 PE 文件头、导入库与内层载荷框架（NSIS / Inno / MSI / .NET）…")
                  << QStringLiteral("正在识别程序所需字体与兼容 Windows 版本基线…");
        break;
    case PreparingEnv:
        stageTips << QStringLiteral("正在初始化 Wine 11.23 WoW64 独立容器环境…")
                  << QStringLiteral("正在注入中文字体与打印度量字体，防止界面出现方框乱码…")
                  << QStringLiteral("正在校验并配置所需的离线运行库（Wine Mono / Winetricks）…");
        break;
    case Preinstalling:
        stageTips << QStringLiteral("正在隔离沙箱中执行静默预安装，不会污染正式容器…")
                  << QStringLiteral("正在监控安装程序释放的可执行文件与注册表写入记录…")
                  << QStringLiteral("正在试启动主程序并验证图形窗口、渲染与启动入口…")
                  << QStringLiteral("正在分析安装日志以确保所有组件就绪，请稍候…");
        break;
    case WaitingApproval:
        stageTips << QStringLiteral("请核对下方安装方案与依赖项，确认后立即执行正式安装。");
        break;
    case Installing:
        stageTips << QStringLiteral("正在将 Windows 程序正式写入受管容器目录…")
                  << QStringLiteral("正在配置容器注册表与文件关联环境…")
                  << QStringLiteral("正在提取程序高清原生图标并创建桌面启动快捷方式…")
                  << QStringLiteral("即将完成部署，正在收尾并同步本地指纹缓存…");
        break;
    case Finalizing:
        stageTips << QStringLiteral("正在写入桌面快捷方式与程序启动入口…")
                  << QStringLiteral("正在登记已验证安装记录，下次同类软件将极速匹配…");
        break;
    default:
        break;
    }
}

void InstallProgressWidget::setStage(Stage stage, const QString &headline, const QString &hint)
{
    currentStage = stage;
    loadTipsForStage(stage);
    customHintActive = !hint.isEmpty();

    if (!timerStarted && stage != Idle && stage != Completed && stage != Failed && stage != Cancelled) {
        elapsed.start();
        timerStarted = true;
    }

    int stepIdx = 0;
    double floorPct = currentProgress;
    QString defaultHead;

    switch (stage) {
    case Idle:
        stepIdx = -1;
        floorPct = 0.0;
        targetCeiling = 0.0;
        running = false;
        setBadge(QStringLiteral("准备就绪"), "badge-info");
        ExeHarborTheme::setState(bar, "normal");
        defaultHead = QStringLiteral("准备开始安装任务");
        break;
    case Analyzing:
        stepIdx = 0;
        floorPct = std::max(currentProgress, 4.0);
        targetCeiling = 21.0;
        running = true;
        setBadge(QStringLiteral("正在分析"), "badge-info");
        ExeHarborTheme::setState(bar, "normal");
        defaultHead = QStringLiteral("正在分析安装包结构与运行库依赖…");
        break;
    case PreparingEnv:
        stepIdx = 1;
        floorPct = std::max(currentProgress, 24.0);
        targetCeiling = 41.0;
        running = true;
        setBadge(QStringLiteral("准备环境"), "badge-info");
        ExeHarborTheme::setState(bar, "normal");
        defaultHead = QStringLiteral("正在准备 Wine 容器与运行库…");
        break;
    case Preinstalling:
        stepIdx = 2;
        floorPct = std::max(currentProgress, 43.0);
        targetCeiling = 71.0;
        running = true;
        setBadge(QStringLiteral("隔离试装中"), "badge-info");
        ExeHarborTheme::setState(bar, "normal");
        defaultHead = QStringLiteral("正在隔离沙箱中预安装并验证应用…");
        break;
    case WaitingApproval:
        stepIdx = 2;
        floorPct = std::max(currentProgress, 72.0);
        targetCeiling = floorPct;
        running = false;
        setBadge(QStringLiteral("等待确认"), "badge-warning");
        ExeHarborTheme::setState(bar, "paused");
        defaultHead = QStringLiteral("分析与试装已就绪，请确认后继续正式安装");
        break;
    case Installing:
        stepIdx = 3;
        floorPct = std::max(currentProgress, 74.0);
        targetCeiling = 93.0;
        running = true;
        setBadge(QStringLiteral("正在安装"), "badge-info");
        ExeHarborTheme::setState(bar, "normal");
        defaultHead = QStringLiteral("正在正式安装 Windows 程序到容器…");
        break;
    case Finalizing:
        stepIdx = 4;
        floorPct = std::max(currentProgress, 94.0);
        targetCeiling = 98.5;
        running = true;
        setBadge(QStringLiteral("收尾配置"), "badge-info");
        ExeHarborTheme::setState(bar, "normal");
        defaultHead = QStringLiteral("正在创建桌面快捷方式与启动图标…");
        break;
    case Completed:
        finishSuccess(headline.isEmpty() ? QStringLiteral("安装已完成") : headline, hint);
        return;
    case Failed:
        finishError(headline.isEmpty() ? QStringLiteral("安装未能完成") : headline, hint);
        return;
    case Cancelled:
        finishCancelled(headline);
        return;
    }

    currentProgress = floorPct;
    headlineLabel->setText(headline.isEmpty() ? defaultHead : headline);
    if (!hint.isEmpty())
        hintLabel->setText(hint);
    else if (!stageTips.isEmpty())
        hintLabel->setText(stageTips.first());

    updateStepper(stepIdx, false, false);
    applyVisualProgress();

    if (running && !timer->isActive())
        timer->start();
    else if (!running && timer->isActive())
        timer->stop();
}

void InstallProgressWidget::advanceToBackendStage(const QString &backendStage, const QString &customHint)
{
    if (backendStage == QStringLiteral("fingerprint")) {
        setStage(Analyzing, QStringLiteral("正在检索本机已验证指纹知识库…"), customHint);
    } else if (backendStage == QStringLiteral("analyze") || backendStage == QStringLiteral("compatibility")) {
        currentProgress = std::max(currentProgress, 10.0);
        setStage(Analyzing, QStringLiteral("正在深度分析安装包与内层框架…"), customHint);
    } else if (backendStage == QStringLiteral("review_dependencies") || backendStage == QStringLiteral("vendor_payload")) {
        setStage(PreparingEnv, QStringLiteral("正在核对依赖与厂商完整载荷…"), customHint);
    } else if (backendStage == QStringLiteral("trial") || backendStage == QStringLiteral("reuse_trial")) {
        setStage(Preinstalling, QStringLiteral("正在隔离沙箱中执行静默预安装…"), customHint);
    } else if (backendStage == QStringLiteral("verify_trial")) {
        currentProgress = std::max(currentProgress, 58.0);
        setStage(Preinstalling, QStringLiteral("正在验收试装日志、注册表与主窗口…"), customHint);
    } else if (backendStage == QStringLiteral("diagnose_trial")) {
        currentProgress = std::max(currentProgress, 63.0);
        setStage(Preinstalling, QStringLiteral("正在智能诊断并调整试装方案…"), customHint);
    } else if (backendStage == QStringLiteral("install") || backendStage == QStringLiteral("formal_prefix")) {
        setStage(Installing, QStringLiteral("正在准备正式 Wine 容器环境…"), customHint);
    } else if (backendStage == QStringLiteral("formal_dependencies")) {
        currentProgress = std::max(currentProgress, 79.0);
        setStage(Installing, QStringLiteral("正在安装程序所需的离线运行库…"), customHint);
    } else if (backendStage == QStringLiteral("formal_installer") || backendStage == QStringLiteral("formal_restart")) {
        currentProgress = std::max(currentProgress, 84.0);
        setStage(Installing, QStringLiteral("正在向受管容器写入程序文件…"), customHint);
    } else if (backendStage == QStringLiteral("formal_entry") || backendStage == QStringLiteral("formal_window")
               || backendStage == QStringLiteral("verify_formal") || backendStage == QStringLiteral("formal_verification")
               || backendStage == QStringLiteral("diagnose_formal")) {
        currentProgress = std::max(currentProgress, 90.0);
        setStage(Installing, QStringLiteral("正在核对启动入口与运行状态…"), customHint);
    } else if (backendStage == QStringLiteral("formal_shortcut") || backendStage == QStringLiteral("record")
               || backendStage == QStringLiteral("reuse_installed")) {
        setStage(Finalizing, QStringLiteral("正在生成桌面快捷方式并登记指纹库…"), customHint);
    }
}

void InstallProgressWidget::pauseWaiting(const QString &badgeText, const QString &headline,
                                         const QString &hint, int holdPercent, int completedSteps)
{
    running = false;
    if (timer->isActive())
        timer->stop();
    if (holdPercent >= 0)
        currentProgress = std::max(currentProgress, double(std::clamp(holdPercent, 0, 99)));
    targetCeiling = currentProgress;
    setBadge(badgeText, "badge-warning");
    ExeHarborTheme::setState(bar, "paused");
    headlineLabel->setText(headline);
    if (!hint.isEmpty())
        hintLabel->setText(hint);
    if (completedSteps >= 0)
        updateStepper(completedSteps, false, false);
    percentLabel->setStyleSheet(QStringLiteral("font-size: 21px; font-weight: 700; color: #FF9500;"));
    applyVisualProgress();
}

void InstallProgressWidget::finishSuccess(const QString &headline, const QString &hint)
{
    currentStage = Completed;
    running = false;
    if (timer->isActive())
        timer->stop();
    currentProgress = 100.0;
    targetCeiling = 100.0;
    setBadge(QStringLiteral("已完成"), "badge-success");
    ExeHarborTheme::setState(bar, "success");
    percentLabel->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 700; color: #28A745;"));
    headlineLabel->setText(headline);
    if (!hint.isEmpty())
        hintLabel->setText(hint);
    updateStepper(steps.size(), true, false);
    applyVisualProgress();
}

void InstallProgressWidget::finishError(const QString &headline, const QString &hint)
{
    int activeIdx = 0;
    if (currentStage == PreparingEnv) activeIdx = 1;
    else if (currentStage == Preinstalling || currentStage == WaitingApproval) activeIdx = 2;
    else if (currentStage == Installing) activeIdx = 3;
    else if (currentStage == Finalizing) activeIdx = 4;

    currentStage = Failed;
    running = false;
    if (timer->isActive())
        timer->stop();
    setBadge(QStringLiteral("安装失败"), "badge-error");
    ExeHarborTheme::setState(bar, "error");
    percentLabel->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 700; color: #FF3B30;"));
    headlineLabel->setText(headline);
    if (!hint.isEmpty())
        hintLabel->setText(hint);
    updateStepper(activeIdx, false, true);
    applyVisualProgress();
}

void InstallProgressWidget::finishCancelled(const QString &headline)
{
    currentStage = Cancelled;
    running = false;
    if (timer->isActive())
        timer->stop();
    setBadge(QStringLiteral("已取消"), "badge-warning");
    ExeHarborTheme::setState(bar, "paused");
    percentLabel->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 700; color: #8E8E93;"));
    headlineLabel->setText(headline.isEmpty() ? QStringLiteral("已取消安装并清理临时环境") : headline);
    applyVisualProgress();
}

void InstallProgressWidget::onTick()
{
    if (!running)
        return;

    // Asymptotic smooth progress easing toward stage ceiling so the bar feels alive like Windows/macOS installers.
    const double gap = targetCeiling - currentProgress;
    if (gap > 0.35) {
        const double step = std::max(0.06, gap * 0.032);
        currentProgress = std::min(targetCeiling - 0.3, currentProgress + step);
    }

    // Rotate helpful tips every ~3.4 seconds when no explicit custom hint is pinned.
    ++tipTickCounter;
    if (!stageTips.isEmpty() && tipTickCounter >= 28) {
        tipTickCounter = 0;
        if (customHintActive) {
            customHintActive = false;
            tipIndex = 0;
        } else {
            tipIndex = (tipIndex + 1) % stageTips.size();
        }
        hintLabel->setText(stageTips.at(tipIndex));
    }

    percentLabel->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 700; color: #007AFF;"));
    applyVisualProgress();
}

void InstallProgressWidget::applyVisualProgress()
{
    const int val = std::clamp(int(std::lround(currentProgress * 10.0)), 0, 1000);
    bar->setValue(val);
    percentLabel->setText(QStringLiteral("%1%").arg(percent()));
    if (timerStarted) {
        const qint64 secs = elapsed.elapsed() / 1000;
        elapsedLabel->setText(QStringLiteral("%1:%2")
            .arg(secs / 60, 2, 10, QLatin1Char('0'))
            .arg(secs % 60, 2, 10, QLatin1Char('0')));
    }
}

void InstallProgressWidget::updateStepper(int activeStepIndex, bool allDone, bool hasError)
{
    for (int i = 0; i < steps.size(); ++i) {
        const auto &node = steps.at(i);
        const bool done = allDone || (activeStepIndex >= 0 && i < activeStepIndex);
        const bool active = !allDone && i == activeStepIndex;

        if (done) {
            node.dot->setText(QStringLiteral("✓"));
            node.dot->setStyleSheet(QStringLiteral(
                "background-color: #34C759; color: #FFFFFF; border-radius: 11px; font-size: 12px; font-weight: 700;"));
            node.text->setStyleSheet(QStringLiteral("font-size: 11px; font-weight: 600; color: #1F8A3D;"));
        } else if (active && hasError) {
            node.dot->setText(QStringLiteral("!"));
            node.dot->setStyleSheet(QStringLiteral(
                "background-color: #FF3B30; color: #FFFFFF; border-radius: 11px; font-size: 12px; font-weight: 700;"));
            node.text->setStyleSheet(QStringLiteral("font-size: 11px; font-weight: 600; color: #C9241B;"));
        } else if (active) {
            node.dot->setText(QString::number(i + 1));
            node.dot->setStyleSheet(QStringLiteral(
                "background-color: #007AFF; color: #FFFFFF; border-radius: 11px; font-size: 11px; font-weight: 700;"));
            node.text->setStyleSheet(QStringLiteral("font-size: 11px; font-weight: 700; color: #007AFF;"));
        } else {
            node.dot->setText(QString::number(i + 1));
            node.dot->setStyleSheet(QStringLiteral(
                "background-color: #E5E5EA; color: #8E8E93; border-radius: 11px; font-size: 11px; font-weight: 600;"));
            node.text->setStyleSheet(QStringLiteral("font-size: 11px; color: #8E8E93;"));
        }

        if (node.lineAfter) {
            const bool lineDone = allDone || (activeStepIndex >= 0 && i < activeStepIndex);
            node.lineAfter->setStyleSheet(lineDone
                ? QStringLiteral("background-color: #34C759; border-radius: 1px;")
                : QStringLiteral("background-color: #E5E5EA; border-radius: 1px;"));
        }
    }
}
