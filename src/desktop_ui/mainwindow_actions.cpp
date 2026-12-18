#include "mainwindow.h"
#include "aitaskdialog.h"
#include "backend_client.h"
#include "dialogs/install_dialog.h"
#include "dialogs/wine_dialogs.h"
#include "i18n.h"
#include "packagedialog.h"
#include "uninstalldialog.h"

#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableWidget>
#include <QTimer>
#include <memory>

namespace ExeHarborGui {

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
                    std::unique_ptr<QDialog> settings(createWineRuntimeDialog(parent));
                    settings->exec();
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
    auto dialog = createRuleInstallDialog(file,this,interactive,requireLogin,task,recovery);
    dialog->exec();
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
            const bool isDebApp = value(app, "source_kind") == QLatin1String("deb");
            const QString debPkg = value(app, "deb_package");
            const QString debVer = value(app, "deb_version");
            const QString debUpVer = value(app, "deb_upstream_version");
            const QString debWine = value(app, "deb_wine_version");
            const QString debManifest = value(app, "deb_manifest");
            const QString debStamp = value(app, "deb_container_version_stamp");
            if (isDebApp) {
                QStringList tips;
                tips << bi("来源：系统 DEB 包 (%1)", "Source: System DEB (%1)").arg(debPkg);
                if (!debVer.isEmpty()) {
                    tips << (!debUpVer.isEmpty() && debUpVer != debVer
                                 ? bi("版本：%1（上游 %2）", "Version: %1 (upstream %2)").arg(debVer, debUpVer)
                                 : bi("版本：%1", "Version: %1").arg(debVer));
                }
                if (!debWine.isEmpty())
                    tips << bi("Wine 运行时：%1", "Wine Runtime: %1").arg(debWine);
                if (!debStamp.isEmpty())
                    tips << bi("已释放容器版本：%1", "Seeded Container: %1").arg(debStamp);
                if (!debManifest.isEmpty())
                    tips << bi("YAML 清单：%1", "YAML Manifest: %1").arg(debManifest);
                name->setToolTip(tips.join(QLatin1Char('\n')));
            } else {
                name->setToolTip(id);
            }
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
            if (isDebApp) {
                const QString debBadge = debVer.isEmpty()
                    ? QStringLiteral("DEB")
                    : QStringLiteral("DEB v%1").arg(debVer);
                containerText = (containerText == QStringLiteral("—"))
                    ? debBadge
                    : (debBadge + QStringLiteral(" · ") + containerText);
            }
            if (serviceAutostart)
                containerText += bi(" · 自启动", " · Auto-start");
            auto *containerItem = new QTableWidgetItem(containerText);
            if (isDebApp)
                containerItem->setToolTip(name->toolTip());
            table->setItem(row, 1, containerItem);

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

} // namespace ExeHarborGui
