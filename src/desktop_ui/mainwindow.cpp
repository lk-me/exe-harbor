#include "mainwindow.h"
#include "aitaskdialog.h"
#include "backend_client.h"
#include "dialogs/install_dialog.h"
#include "dialogs/ops_dialogs.h"
#include "dialogs/settings_dialogs.h"
#include "dialogs/wine_dialogs.h"
#include "i18n.h"
#include "packagedialog.h"
#include "theme.h"
#include "uninstalldialog.h"
#include "windowutils.h"

#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QJsonArray>
#include <QJsonObject>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QPixmap>
#include <QPushButton>
#include <QSettings>
#include <QShortcut>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStatusBar>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>
#include <memory>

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
        sideLayout->addSpacing(8);

        QWidget *sideScrollContent = nullptr;
        QVBoxLayout *sideScrollLayout = nullptr;
        auto *sideScroll = ExeHarborGui::createTransparentScrollArea(
            sidebar, &sideScrollContent, &sideScrollLayout, QStringLiteral("sidebarScrollArea"), 4, QMargins(0, 0, 0, 0));
        sideLayout->addWidget(sideScroll, 1);

        auto *navSection = new QLabel(bi("应用库", "Library"), sideScrollContent);
        navSection->setObjectName(QStringLiteral("sidebarSection"));
        sideScrollLayout->addWidget(navSection);

        auto addNavBtn = [sideScrollContent, sideScrollLayout](const QString &label) {
            auto *btn = new QPushButton(label, sideScrollContent);
            btn->setCheckable(true);
            btn->setCursor(Qt::PointingHandCursor);
            ExeHarborTheme::setRole(btn, "sidebar");
            sideScrollLayout->addWidget(btn);
            return btn;
        };
        navAll = addNavBtn(bi("  全部应用", "  All Apps"));
        navRunning = addNavBtn(bi("  运行中", "  Running"));
        navGui = addNavBtn(bi("  桌面应用", "  Desktop Apps"));
        navOther = addNavBtn(bi("  工具与服务", "  Tools && Services"));
        navAll->setChecked(true);

        sideScrollLayout->addStretch();

        auto *toolSection = new QLabel(bi("快捷工具", "Quick Tools"), sideScrollContent);
        toolSection->setObjectName(QStringLiteral("sidebarSection"));
        sideScrollLayout->addWidget(toolSection);

        auto addSideTool = [sideScrollContent, sideScrollLayout](const QString &label) {
            auto *btn = new QPushButton(label, sideScrollContent);
            btn->setCursor(Qt::PointingHandCursor);
            ExeHarborTheme::setRole(btn, "sidebarTool");
            sideScrollLayout->addWidget(btn);
            return btn;
        };
        sidePackage = addSideTool(bi("  打包应用为 DEB…", "  Package as DEB…"));
        sideWine = addSideTool(bi("  Wine 运行时…", "  Wine Runtime…"));
        sideSelfHeal = addSideTool(bi("  Wine 代码自修复…", "  Wine Self-Heal…"));
        sideAnalysis = addSideTool(bi("  分析后端设置…", "  Analysis Provider…"));
        sideApiKeys = addSideTool(bi("  API Key 管理…", "  API Key Manager…"));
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
        ExeHarborGui::enforceSingleLineInput(searchBox, true);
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

        // Main View Stack: Page 0 = Apple Empty State Hero Card (scrollable on compact heights), Page 1 = App Table
        contentStack = new QStackedWidget(content);

        QWidget *emptyScrollHost = nullptr;
        QVBoxLayout *emptyScrollLayout = nullptr;
        auto *emptyScroll = ExeHarborGui::createTransparentScrollArea(
            contentStack, &emptyScrollHost, &emptyScrollLayout, QStringLiteral("emptyStateScrollArea"), 0, QMargins(0, 0, 0, 0));

        auto *emptyCard = new QFrame(emptyScrollHost);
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
        emptyScrollLayout->addWidget(emptyCard, 1);
        contentStack->addWidget(emptyScroll);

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
            std::unique_ptr<QDialog> dialog(createWineRuntimeDialog(this));
            dialog->exec();
        });
        connect(sideSelfHeal, &QPushButton::clicked, this, [this] {
            std::unique_ptr<QDialog> dialog(createWineSelfHealDialog(this));
            dialog->exec();
        });
        connect(sideAnalysis, &QPushButton::clicked, this, [this] {
            auto dialog = createAnalysisProviderDialog(this);
            dialog->exec();
        });
        connect(sideApiKeys, &QPushButton::clicked, this, [this] {
            auto dialog = createKeyRotationDialog(this);
            dialog->exec();
        });
        connect(sideDoctor, &QPushButton::clicked, this, [this] {
            auto dialog = createDoctorDialog(this);
            dialog->exec();
        });
        connect(sideAudit, &QPushButton::clicked, this, [this] {
            auto dialog = createAuditDialog(this);
            dialog->exec();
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
            auto dialog = createProcessDialog(appId(), value(selectedApp(), "name"), this);
            dialog->exec();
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
            auto dialog = createAuditDialog(this);
            dialog->exec();
        });
        auto *settings = menuBar()->addMenu(bi("设置(&S)", "&Settings"));
        wineRuntime = settings->addAction(bi("Wine 运行时…", "Wine Runtime…"));
        connect(wineRuntime, &QAction::triggered, this, [this] {
            std::unique_ptr<QDialog> dialog(createWineRuntimeDialog(this));
            dialog->exec();
        });
        wineSelfHeal = settings->addAction(bi("Wine 代码自修复…", "Wine Self-Heal…"));
        connect(wineSelfHeal, &QAction::triggered, this, [this] {
            std::unique_ptr<QDialog> dialog(createWineSelfHealDialog(this));
            dialog->exec();
        });
        analysisProvider = settings->addAction(bi("分析后端…", "Analysis Provider…"));
        connect(analysisProvider, &QAction::triggered, this, [this] {
            auto dialog = createAnalysisProviderDialog(this);
            dialog->exec();
        });
        rotateKey = settings->addAction(bi("API Key 管理…", "API Key Management…"));
        connect(rotateKey, &QAction::triggered, this, [this] {
            auto dialog = createKeyRotationDialog(this);
            dialog->exec();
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
            auto dialog = createDoctorDialog(this);
            dialog->exec();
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
        const QString lowerName = QFileInfo(local).fileName().toLower();
        const bool supported = lowerName.endsWith(QStringLiteral(".exe"))
            || lowerName.endsWith(QStringLiteral(".msi"))
            || lowerName.endsWith(QStringLiteral(".tar.xz"))
            || lowerName.endsWith(QStringLiteral(".txz"))
            || lowerName.endsWith(QStringLiteral(".tar.gz"))
            || lowerName.endsWith(QStringLiteral(".tgz"))
            || lowerName.endsWith(QStringLiteral(".tar.bz2"))
            || lowerName.endsWith(QStringLiteral(".tbz2"))
            || lowerName.endsWith(QStringLiteral(".tar"))
            || lowerName.endsWith(QStringLiteral(".zip"))
            || lowerName.endsWith(QStringLiteral(".7z"));
        if (supported && QFileInfo(local).isFile())
            return local;
    }
    return {};
}

void MainWindow::chooseInstallerFile()
{
    const QString lastDir = QSettings().value(QStringLiteral("paths/last_installer_dir"),
                                              QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)).toString();
    const QString file = QFileDialog::getOpenFileName(this, bi("选择安装文件", "Select Installer File"), lastDir,
        bi("Windows 程序或绿色压缩包 (*.exe *.msi *.tar.xz *.tar.gz *.tgz *.tar.bz2 *.zip *.7z *.EXE *.MSI);;所有文件 (*)",
           "Windows Installers or Portable Archives (*.exe *.msi *.tar.xz *.tar.gz *.tgz *.tar.bz2 *.zip *.7z *.EXE *.MSI);;All Files (*)"));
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
    if (sideApiKeys) sideApiKeys->setEnabled(!busy);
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


} // namespace ExeHarborGui
