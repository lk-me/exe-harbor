#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QMainWindow>
#include <QStringList>

class QAction;
class QCloseEvent;
class QDialog;
class QDragEnterEvent;
class QDropEvent;
class QKeyEvent;
class QLabel;
class QLineEdit;
class QMimeData;
class QProcess;
class QPushButton;
class QStackedWidget;
class QSystemTrayIcon;
class QTableWidget;

namespace ExeHarborGui {

class MainWindow final : public QMainWindow
{
public:
    MainWindow();
    ~MainWindow() override;

    void bringToFront();
    void openExternalFile(const QString &filePath);
    void requestQuit();
    void handleExternalShutdown();
    void installFile(const QString &file);
    void installWithRules(const QString &file, bool interactive = false, bool requireLogin = false,
                          const QString &task = {}, const QJsonObject &recovery = {});
    void refresh();
    void launchAppAtRow(int row);
    void launchApp(const QJsonObject &app);
    void stopRunningApp(const QJsonObject &app);
    void sendAppToDesktop(const QJsonObject &app);
    void toggleServiceAutostart(const QJsonObject &app, bool enable);
    void uninstallApp(const QString &appid, bool purge = false);
    void setSidebarFilter(int mode);
    void setSuppressDialogs(bool suppress) { suppressDialogs = suppress; }

    // Public read-only accessors for automated UI tests
    QTableWidget *appTable() const { return table; }
    QLineEdit *searchInput() const { return searchBox; }
    QPushButton *launchButton() const { return run; }
    QPushButton *stopAppButton() const { return stopApp; }
    QPushButton *sendDesktopButton() const { return sendDesktop; }
    QPushButton *autoStartServiceButton() const { return autoStartService; }
    QPushButton *folderButton() const { return folder; }
    QPushButton *processesButton() const { return processes; }
    QPushButton *stopButton() const { return stop; }
    QPushButton *uninstallButton() const { return remove; }
    QPushButton *packageButton() const { return packageDeb; }
    QPushButton *navRunningButton() const { return navRunning; }
    QLabel *pageSubtitleLabel() const { return pageSubtitle; }
    QStackedWidget *viewStack() const { return contentStack; }
    QStringList selectedAppIds() const;
    QStringList activeLaunchAppIds() const { return launchingApps.keys(); }
    bool isBusy() const { return busy; }
    int refreshCount() const { return refreshCalls; }

protected:
    void closeEvent(QCloseEvent *event) override;
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    static QString extractDroppedInstaller(const QMimeData *mime);
    void chooseInstallerFile();
    void applyFilter(const QString &query);
    void showTableContextMenu(const QPoint &pos);
    void setupSystemTray();
    void restoreWindowGeometry();
    void saveWindowGeometry();
    void showAboutDialog();
    void drainPendingFiles();
    QJsonObject selectedApp() const;
    QString appId() const;
    int findRowByAppId(const QString &id) const;
    void updateSidebarCounts();
    void openPackageDebDialog();
    void updateActions();
    void setBusy(bool value, const QString &status = {});
    void openFolder();
    void stopContainers(const QStringList &args);
    void uninstall();
    void operate(const QStringList &args, bool showRemoval = false);

    QStackedWidget *contentStack = nullptr;
    QLabel *pageTitle = nullptr;
    QLabel *pageSubtitle = nullptr;
    QPushButton *navAll = nullptr;
    QPushButton *navRunning = nullptr;
    QPushButton *navGui = nullptr;
    QPushButton *navOther = nullptr;
    QPushButton *sidePackage = nullptr;
    QPushButton *sideWine = nullptr;
    QPushButton *sideSelfHeal = nullptr;
    QPushButton *sideAnalysis = nullptr;
    QPushButton *sideApiKeys = nullptr;
    QPushButton *sideDoctor = nullptr;
    QPushButton *sideAudit = nullptr;
    QPushButton *emptyInstallBtn = nullptr;
    int sidebarFilterMode = 0;
    QTableWidget *table = nullptr;
    QLineEdit *searchBox = nullptr;
    QPushButton *open = nullptr;
    QPushButton *run = nullptr;
    QPushButton *stopApp = nullptr;
    QPushButton *sendDesktop = nullptr;
    QPushButton *autoStartService = nullptr;
    QPushButton *folder = nullptr;
    QPushButton *processes = nullptr;
    QPushButton *stop = nullptr;
    QPushButton *packageDeb = nullptr;
    QPushButton *remove = nullptr;
    QAction *closeAll = nullptr;
    QAction *reload = nullptr;
    QAction *packageDebAction = nullptr;
    QAction *audit = nullptr;
    QAction *analysisProvider = nullptr;
    QAction *wineRuntime = nullptr;
    QAction *wineSelfHeal = nullptr;
    QAction *rotateKey = nullptr;
    QAction *minimizeToTrayAction = nullptr;
    QSystemTrayIcon *trayIcon = nullptr;
    QJsonArray installedApps;
    QHash<QString, QProcess *> launchingApps;
    QHash<QString, QProcess *> stoppingApps;
    QStringList pendingFiles;
    int refreshCalls = 0;
    bool busy = false;
    bool stopping = false;
    bool installingDialogOpen = false;
    bool forceQuit = false;
    bool suppressDialogs = false;
};

QDialog *createWineRuntimeDialog(QWidget *parent = nullptr);
QDialog *createWineSelfHealDialog(QWidget *parent = nullptr);
QDialog *createInstallDialog(const QString &file, QWidget *parent = nullptr);
int runApplication(int argc, char **argv);

} // namespace ExeHarborGui
