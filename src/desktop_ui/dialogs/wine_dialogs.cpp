#include "wine_dialogs.h"
#include "aitaskdialog.h"
#include "backend_client.h"
#include "i18n.h"
#include "mainwindow.h"
#include "windowutils.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>

namespace ExeHarborGui {

namespace {

class WineRuntimeDialog final : public QDialog
{
public:
    explicit WineRuntimeDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("Wine 运行时", "Wine Runtime"));
        resize(560, 210);
        setMinimumSize(480, 175);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(10);
        QWidget *scrollContent = nullptr;
        QVBoxLayout *scrollLayout = nullptr;
        auto *scroll = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &scrollLayout, QStringLiteral("wineRuntimeScrollArea"), 8);
        layout->addWidget(scroll, 1);

        auto *label = new QLabel(bi("Wine 安装目录或 bin/wine", "Wine installation directory or bin/wine"), scrollContent);
        scrollLayout->addWidget(label);
        auto *row = new QHBoxLayout;
        path = new QLineEdit(scrollContent);
        path->setPlaceholderText(bi("留空或点击下方按钮使用安装包自带 Wine",
                                    "Leave empty or click below to use ExeHarbor's bundled Wine"));
        label->setBuddy(path);
        path->setAccessibleName(label->text());
        ExeHarborGui::enforceSingleLineInput(path);
        row->addWidget(path);
        browse = new QPushButton(bi("浏览…", "Browse…"), scrollContent);
        row->addWidget(browse);
        scrollLayout->addLayout(row);
        status = new QLabel(scrollContent);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        scrollLayout->addWidget(status);
        scrollLayout->addStretch(1);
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
        resize(740, 680);
        setMinimumSize(580, 440);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *outerLayout = new QVBoxLayout(this);
        outerLayout->setContentsMargins(16, 14, 16, 14);
        outerLayout->setSpacing(10);

        QWidget *scrollContent = nullptr;
        QVBoxLayout *layout = nullptr;
        auto *scroll = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &layout, QStringLiteral("selfHealScrollArea"), 10);
        outerLayout->addWidget(scroll, 1);

        enableCheck = new QCheckBox(
            bi("启用预安装 Wine 代码自修复（启用后将强制使用所选源码对应的 Wine，并在失败时由 AI 改码编译验证）",
               "Enable preinstall Wine source self-healing (locks Wine runtime to the selected source and lets AI patch, build, and verify)"),
            scrollContent);
        enableCheck->setObjectName(QStringLiteral("enableSelfHealCheck"));
        layout->addWidget(enableCheck);

        auto *sourceGroup = new QGroupBox(bi("Wine 源码与编译设置", "Wine Source && Build Settings"), scrollContent);
        sourceForm = new QFormLayout(sourceGroup);
        auto *form = sourceForm;
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        form->setRowWrapPolicy(QFormLayout::DontWrapRows);
        form->setSpacing(8);

        sourceMode = new QComboBox(sourceGroup);
        sourceMode->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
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

        buildEnvCard = new QFrame(scrollContent);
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

        runtimeBindCard = new QFrame(scrollContent);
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

        statusLabel = new QLabel(bi("正在读取 Wine 代码自修复状态…", "Loading Wine self-heal status…"), scrollContent);
        statusLabel->setObjectName(QStringLiteral("selfHealStatusLabel"));
        statusLabel->setWordWrap(true);
        layout->addWidget(statusLabel);

        auto *patchGroup = new QGroupBox(bi("已验证通过的 Wine Patch（可查看并导出给用户）",
                                            "Verified Wine Self-Heal Patches"), scrollContent);
        auto *patchLayout = new QVBoxLayout(patchGroup);
        patchesList = new QListWidget(patchGroup);
        patchesList->setObjectName(QStringLiteral("selfHealPatchesList"));
        patchesList->setMinimumHeight(120);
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
        ExeHarborGui::protectWheelInScrollArea(scrollContent);

        buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        outerLayout->addWidget(buttons);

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

} // namespace

QDialog *createWineRuntimeDialog(QWidget *parent)
{
    return new WineRuntimeDialog(parent);
}

QDialog *createWineSelfHealDialog(QWidget *parent)
{
    return new WineSelfHealDialog(parent);
}

} // namespace ExeHarborGui
