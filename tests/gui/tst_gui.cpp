#include "installprogress.h"
#include "mainwindow.h"
#include "packagedialog.h"
#include "uninstalldialog.h"

#include <QCheckBox>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPixmap>
#include <QProcess>
#include <QPushButton>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QtTest>

namespace {

QString writeMockBackend(const QTemporaryDir &dir, const QString &stateFile, const QString &logFile, int runDelayMs = 0)
{
    const QString scriptPath = dir.filePath(QStringLiteral("mock-exe-manager.py"));
    QFile file(scriptPath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return {};
    const QStringList lines{
        QStringLiteral("#!/usr/bin/env python3"),
        QStringLiteral("import json, os, sys, time"),
        QStringLiteral("state_path = %1").arg(QString::fromUtf8(QJsonDocument(QJsonArray{stateFile}).toJson(QJsonDocument::Compact)).mid(1).chopped(1)),
        QStringLiteral("log_path = %1").arg(QString::fromUtf8(QJsonDocument(QJsonArray{logFile}).toJson(QJsonDocument::Compact)).mid(1).chopped(1)),
        QStringLiteral("run_delay = %1 / 1000.0").arg(runDelayMs),
        QStringLiteral("args = sys.argv[1:]"),
        QStringLiteral("with open(log_path, 'a', encoding='utf-8') as fh:"),
        QStringLiteral("    fh.write(' '.join(args) + '\\n')"),
        QStringLiteral("if args and args[0] == '--json':"),
        QStringLiteral("    args = args[1:]"),
        QStringLiteral("cmd = args[0] if args else ''"),
        QStringLiteral("def load_apps():"),
        QStringLiteral("    if not os.path.exists(state_path): return []"),
        QStringLiteral("    with open(state_path, 'r', encoding='utf-8') as fh: return json.load(fh)"),
        QStringLiteral("def save_apps(apps):"),
        QStringLiteral("    with open(state_path, 'w', encoding='utf-8') as fh: json.dump(apps, fh, ensure_ascii=False)"),
        QStringLiteral("if cmd == 'list':"),
        QStringLiteral("    print(json.dumps(load_apps(), ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'run':"),
        QStringLiteral("    if run_delay > 0: time.sleep(run_delay)"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    apps = load_apps()"),
        QStringLiteral("    for app in apps:"),
        QStringLiteral("        if app.get('appid') == target: app['container_running'] = True"),
        QStringLiteral("    save_apps(apps)"),
        QStringLiteral("    print(json.dumps({'launched': target}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'uninstall':"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    purge = '--purge' in args"),
        QStringLiteral("    apps = [a for a in load_apps() if a.get('appid') != target]"),
        QStringLiteral("    save_apps(apps)"),
        QStringLiteral("    print(json.dumps({'removed': ['app:' + target], 'missing': [], 'retained': [], 'purged': purge}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'package-deb' and len(args) > 1 and args[1] == 'inspect':"),
        QStringLiteral("    selected = [a for a in args[2:] if not a.startswith('--')]"),
        QStringLiteral("    print(json.dumps({'package_name': 'exeharbor-' + (selected[0] if selected else 'bundle'), 'version': '136.0.1', 'publisher': 'Mozilla Corporation', 'maintainer_email': 'packaging@example.com', 'architecture': 'amd64', 'section': 'utils', 'homepage': 'https://www.mozilla.org', 'summary': 'Mozilla Firefox (Wine)', 'description': 'Mozilla Firefox packaged with Wine runtime.', 'metadata_source': 'PE + Registry', 'wine_size_bytes': 125829120, 'apps_size_bytes': 83886080}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'open':"),
        QStringLiteral("    print(json.dumps({'opened': args[1] if len(args) > 1 else ''}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("print(json.dumps({'ok': True}))")
    };
    file.write((lines.join(QLatin1Char('\n')) + QLatin1Char('\n')).toUtf8());
    file.close();
    QFile::setPermissions(scriptPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner
                                          | QFileDevice::ReadGroup | QFileDevice::ExeGroup
                                          | QFileDevice::ReadOther | QFileDevice::ExeOther);
    return scriptPath;
}

void writeAppsState(const QString &stateFile, const QJsonArray &apps)
{
    QFile file(stateFile);
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    file.write(QJsonDocument(apps).toJson(QJsonDocument::Compact));
    file.close();
}

int findRow(QTableWidget *table, const QString &appid)
{
    for (int row = 0; row < table->rowCount(); ++row) {
        if (const auto *item = table->item(row, 0)) {
            if (item->data(Qt::UserRole).toJsonObject().value(QStringLiteral("appid")).toString() == appid)
                return row;
        }
    }
    return -1;
}

int visibleRowCount(QTableWidget *table)
{
    int count = 0;
    for (int row = 0; row < table->rowCount(); ++row) {
        if (!table->isRowHidden(row))
            ++count;
    }
    return count;
}

} // namespace

class GuiTest final : public QObject
{
    Q_OBJECT

private slots:
    void allBinariesLinkQt5Only();
    void embeddedResourcesLoaded();
    void emptyStateAndPopulatedSwitchingAndSidebarFilters();
    void independentPerAppDoubleClickLaunchNeverRefreshesList();
    void orphanedAndMigratedAppsCanBeManagedAndUninstalled();
    void uninstallDialogExplainsWineContainerAndPurgeStates();
    void multiSelectPackageDebDialogReadsMetadata();
    void installProgressWidgetStagesAndSmoothTransitions();
};

void GuiTest::allBinariesLinkQt5Only()
{
    const QDir buildDir(QStringLiteral(EXEHARBOR_BUILD_DIR));
    const QStringList binaries{
        buildDir.filePath(QStringLiteral("exe-manager")),
        buildDir.filePath(QStringLiteral("exeharbor"))
    };
    for (const QString &bin : binaries) {
        QVERIFY2(QFileInfo(bin).isExecutable(), qPrintable(QStringLiteral("Missing executable: %1").arg(bin)));
        QProcess proc;
        proc.start(QStringLiteral("readelf"), {QStringLiteral("-d"), bin});
        QVERIFY(proc.waitForFinished(5000));
        QCOMPARE(proc.exitCode(), 0);
        const QString out = QString::fromUtf8(proc.readAllStandardOutput());
        QVERIFY2(out.contains(QStringLiteral("libQt5Core.so.5")),
                 qPrintable(QStringLiteral("%1 is not linked to Qt 5!").arg(bin)));
        QVERIFY2(!out.contains(QStringLiteral("libQt6")),
                 qPrintable(QStringLiteral("%1 unexpectedly links Qt 6!").arg(bin)));
    }
}

void GuiTest::embeddedResourcesLoaded()
{
    const QStringList paths{
        QStringLiteral(":/exeharbor/exeharbor.png"),
        QStringLiteral(":/exeharbor/hero-empty.png"),
        QStringLiteral(":/exeharbor/check-white.png")
    };
    for (const QString &res : paths) {
        const QPixmap pix(res);
        QVERIFY2(!pix.isNull(), qPrintable(QStringLiteral("Embedded Qt resource failed to load: %1").arg(res)));
    }
}

void GuiTest::emptyStateAndPopulatedSwitchingAndSidebarFilters()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    writeAppsState(stateFile, QJsonArray{});
    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.viewStack()->currentIndex(), 0);
    QCOMPARE(window.appTable()->rowCount(), 0);

    const QJsonArray populated{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Program Files/Mozilla Firefox/firefox.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Program Files/Mozilla Firefox")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("7zip")},
            {QStringLiteral("name"), QStringLiteral("7-Zip File Manager")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Program Files/7-Zip/7zFM.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Program Files/7-Zip")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("my-daemon")},
            {QStringLiteral("name"), QStringLiteral("Print Background Service")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win7-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win7-x64/drive_c/svc/daemon.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win7-x64/drive_c/svc")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("service")},
            {QStringLiteral("can_purge"), true}
        }
    };
    writeAppsState(stateFile, populated);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.viewStack()->currentIndex(), 1);
    QCOMPARE(window.appTable()->rowCount(), 3);

    // Filter: Running (1) -> only Firefox
    window.setSidebarFilter(1);
    QCOMPARE(visibleRowCount(window.appTable()), 1);
    QVERIFY(!window.appTable()->isRowHidden(findRow(window.appTable(), QStringLiteral("firefox"))));

    // Filter: Desktop GUI (2) -> Firefox + 7-Zip
    window.setSidebarFilter(2);
    QCOMPARE(visibleRowCount(window.appTable()), 2);
    QVERIFY(window.appTable()->isRowHidden(findRow(window.appTable(), QStringLiteral("my-daemon"))));

    // Filter: Tools & Services (3) -> Print Background Service
    window.setSidebarFilter(3);
    QCOMPARE(visibleRowCount(window.appTable()), 1);
    QVERIFY(!window.appTable()->isRowHidden(findRow(window.appTable(), QStringLiteral("my-daemon"))));

    // Filter: All (0) + Search box
    window.setSidebarFilter(0);
    window.searchInput()->setText(QStringLiteral("7-zip"));
    QCOMPARE(visibleRowCount(window.appTable()), 1);
    QVERIFY(!window.appTable()->isRowHidden(findRow(window.appTable(), QStringLiteral("7zip"))));
    window.searchInput()->clear();
    QCOMPARE(visibleRowCount(window.appTable()), 3);

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::independentPerAppDoubleClickLaunchNeverRefreshesList()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 350);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    const QJsonArray apps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Firefox/firefox.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Firefox")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("7zip")},
            {QStringLiteral("name"), QStringLiteral("7-Zip")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win10-x64/drive_c/7-Zip/7zFM.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win10-x64/drive_c/7-Zip")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.refreshCount(), 1);

    const int ffRow = findRow(window.appTable(), QStringLiteral("firefox"));
    const int zRow = findRow(window.appTable(), QStringLiteral("7zip"));
    QVERIFY(ffRow >= 0 && zRow >= 0);

    // Double-click Firefox: must NOT lock UI, must NOT touch 7-Zip, must NOT refresh list
    window.launchAppAtRow(ffRow);
    QVERIFY(!window.isBusy());
    QVERIFY(window.appTable()->isEnabled());
    QVERIFY(window.activeLaunchAppIds().contains(QStringLiteral("firefox")));
    QVERIFY(window.appTable()->item(ffRow, 2)->text().contains(QStringLiteral("启动中")));
    QVERIFY(window.appTable()->item(zRow, 2)->text().contains(QStringLiteral("已关闭")));

    // Immediately double-click 7-Zip while Firefox is STILL starting (concurrent independent launches!)
    window.launchAppAtRow(zRow);
    QVERIFY(!window.isBusy());
    QVERIFY(window.appTable()->isEnabled());
    QCOMPARE(window.activeLaunchAppIds().size(), 2);
    QVERIFY(window.activeLaunchAppIds().contains(QStringLiteral("7zip")));
    QVERIFY(window.appTable()->item(zRow, 2)->text().contains(QStringLiteral("启动中")));

    // Wait for both independent launches to complete
    QTRY_VERIFY_WITH_TIMEOUT(window.activeLaunchAppIds().isEmpty(), 5000);
    QVERIFY(window.appTable()->item(ffRow, 2)->text().contains(QStringLiteral("运行中")));
    QVERIFY(window.appTable()->item(zRow, 2)->text().contains(QStringLiteral("运行中")));

    // Crucially: ZERO extra refreshes happened during or after launching!
    QCOMPARE(window.refreshCount(), 1);

    QFile log(logFile);
    QVERIFY(log.open(QIODevice::ReadOnly));
    const QStringList lines = QString::fromUtf8(log.readAll()).split(QLatin1Char('\n'), QString::SkipEmptyParts);
    int listCalls = 0;
    int runCalls = 0;
    for (const QString &line : lines) {
        if (line.contains(QStringLiteral("list --status")))
            ++listCalls;
        if (line.startsWith(QStringLiteral("run ")))
            ++runCalls;
    }
    QCOMPARE(listCalls, 1);
    QCOMPARE(runCalls, 2);

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::orphanedAndMigratedAppsCanBeManagedAndUninstalled()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    const QJsonArray apps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/home/user/.local/share/exe-manager/containers/shared-wow64/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/home/user/.local/share/exe-manager/containers/shared-wow64/win10-x64/drive_c/Firefox/firefox.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/home/user/.local/share/exe-manager/containers/shared-wow64/win10-x64/drive_c/Firefox")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), true}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("gaopaiyi-v4")},
            {QStringLiteral("name"), QStringLiteral("高拍仪影像系统安装包v4")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QString()},
            {QStringLiteral("entry"), QStringLiteral("/home/olduser/.local/share/exe-manager/containers/shared-wow64/win7-x64/drive_c/CaptureVideoV4.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/home/olduser/.local/share/exe-manager/containers/shared-wow64/win7-x64/drive_c")},
            {QStringLiteral("entry_exists"), false},
            {QStringLiteral("container_running"), QJsonValue()},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());

    const int orphanRow = findRow(window.appTable(), QStringLiteral("gaopaiyi-v4"));
    QVERIFY(orphanRow >= 0);
    QVERIFY(window.appTable()->item(orphanRow, 2)->text().contains(QStringLiteral("文件缺失")));

    // Selecting broken app: launch disabled, uninstall ALWAYS enabled!
    window.appTable()->selectRow(orphanRow);
    QVERIFY(!window.launchButton()->isEnabled());
    QVERIFY(window.uninstallButton()->isEnabled());

    // Double-clicking broken app must gracefully show hint instead of crashing or locking
    window.launchAppAtRow(orphanRow);
    QVERIFY(!window.isBusy());
    QVERIFY(window.activeLaunchAppIds().isEmpty());
    QVERIFY(window.statusBar()->currentMessage().contains(QStringLiteral("缺失")));

    // Uninstalling broken app cleanly removes it and keeps Firefox
    window.uninstallApp(QStringLiteral("gaopaiyi-v4"), false);
    QTRY_VERIFY(!window.isBusy());
    QTRY_COMPARE(window.appTable()->rowCount(), 1);
    QCOMPARE(findRow(window.appTable(), QStringLiteral("gaopaiyi-v4")), -1);
    QVERIFY(findRow(window.appTable(), QStringLiteral("firefox")) >= 0);

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::uninstallDialogExplainsWineContainerAndPurgeStates()
{
    // Case 1: Sole app in container -> purge checkbox ENABLED
    {
        const QJsonObject soleApp{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/win10-x64")},
            {QStringLiteral("can_purge"), true},
            {QStringLiteral("container_siblings"), QJsonArray{}},
            {QStringLiteral("container_has_components"), false}
        };
        UninstallDialog dlg(soleApp);
        QVERIFY(dlg.purgeCheckBox()->isEnabled());
        QVERIFY(!dlg.purgeCheckBox()->isChecked());
        QVERIFY(!dlg.purgeContainer());
        dlg.purgeCheckBox()->setChecked(true);
        QVERIFY(dlg.purgeContainer());
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("仅包含")));
    }

    // Case 2: Shared container -> purge checkbox DISABLED and lists exact sibling app names
    {
        const QJsonObject sharedApp{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/win10-x64")},
            {QStringLiteral("can_purge"), false},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("7-Zip"), QStringLiteral("Notepad++")}},
            {QStringLiteral("container_has_components"), false}
        };
        UninstallDialog dlg(sharedApp);
        QVERIFY(!dlg.purgeCheckBox()->isEnabled());
        QVERIFY(!dlg.purgeContainer());
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("7-Zip")));
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("Notepad++")));
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("保留容器")));
    }

    // Case 3: Missing / broken container -> purge checkbox DISABLED with clear explanation
    {
        const QJsonObject brokenApp{
            {QStringLiteral("appid"), QStringLiteral("gaopaiyi-v4")},
            {QStringLiteral("name"), QStringLiteral("高拍仪影像系统安装包v4")},
            {QStringLiteral("container_path"), QString()},
            {QStringLiteral("can_purge"), false}
        };
        UninstallDialog dlg(brokenApp);
        QVERIFY(!dlg.purgeCheckBox()->isEnabled());
        QVERIFY(!dlg.purgeContainer());
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("已不存在")));
    }
}

void GuiTest::multiSelectPackageDebDialogReadsMetadata()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    const QJsonArray apps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/win10-x64/drive_c/firefox.exe")},
            {QStringLiteral("entry_exists"), true}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("7zip")},
            {QStringLiteral("name"), QStringLiteral("7-Zip")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/win10-x64/drive_c/7zFM.exe")},
            {QStringLiteral("entry_exists"), true}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());

    // Multi-select both apps
    window.appTable()->selectAll();
    QCOMPARE(window.selectedAppIds().size(), 2);
    QCOMPARE(window.packageButton()->text(), QStringLiteral("打包 DEB (2)…"));

    // Open PackageDebDialog with preselected apps and verify async PE/Registry metadata auto-fill
    PackageDebDialog dlg(apps, {QStringLiteral("firefox"), QStringLiteral("7zip")}, backend);
    auto *list = dlg.findChild<QListWidget *>();
    QVERIFY(list != nullptr);
    QCOMPARE(list->count(), 2);
    QCOMPARE(list->item(0)->checkState(), Qt::Checked);
    QCOMPARE(list->item(1)->checkState(), Qt::Checked);

    // Wait for mock inspect metadata to populate QLineEdits
    QTRY_VERIFY_WITH_TIMEOUT(([&dlg] {
        for (const auto *edit : dlg.findChildren<QLineEdit *>()) {
            if (edit->text() == QStringLiteral("136.0.1"))
                return true;
        }
        return false;
    }()), 4000);

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::installProgressWidgetStagesAndSmoothTransitions()
{
    InstallProgressWidget widget(QStringLiteral("Firefox Setup.exe"));
    QCOMPARE(widget.percent(), 0);

    widget.setStage(InstallProgressWidget::Analyzing, QStringLiteral("正在分析安装包"));
    QVERIFY(widget.percent() >= 2);
    QTest::qWait(260);
    const int afterTick = widget.percent();
    QVERIFY(afterTick >= 2);

    widget.pauseWaiting(QStringLiteral("等待确认"), QStringLiteral("分析完成，请确认安装"),
                        QStringLiteral("确认后将继续试装"), 24, 1);
    QCOMPARE(widget.percent(), 24);

    widget.setStage(InstallProgressWidget::Preinstalling, QStringLiteral("沙箱试装中"));
    QVERIFY(widget.percent() >= 24);

    widget.setStage(InstallProgressWidget::Installing, QStringLiteral("正式安装中"));
    QVERIFY(widget.percent() >= 58);

    widget.finishSuccess(QStringLiteral("安装完成"));
    QCOMPARE(widget.percent(), 100);

    widget.finishError(QStringLiteral("安装失败"));
    widget.finishCancelled(QStringLiteral("已取消"));
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    GuiTest tc;
    return QTest::qExec(&tc, argc, argv);
}
#include "tst_gui.moc"
