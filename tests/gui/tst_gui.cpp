#include "aitaskdialog.h"
#include "i18n.h"
#include "installprogress.h"
#include "mainwindow.h"
#include "packagedialog.h"
#include "settings_dialogs.h"
#include "theme.h"
#include "uninstalldialog.h"

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QGroupBox>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QSettings>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QWheelEvent>
#include <QtTest>
#include <memory>

namespace {

QString writeMockBackend(const QTemporaryDir &dir, const QString &stateFile, const QString &logFile, int runDelayMs = 0)
{
    const QString scriptPath = dir.filePath(QStringLiteral("mock-exe-manager.py"));
    QFile file(scriptPath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return {};
    const QStringList lines{
        QStringLiteral("#!/usr/bin/env python3"),
        QStringLiteral("import fcntl, json, os, sys, time"),
        QStringLiteral("state_path = %1").arg(QString::fromUtf8(QJsonDocument(QJsonArray{stateFile}).toJson(QJsonDocument::Compact)).mid(1).chopped(1)),
        QStringLiteral("log_path = %1").arg(QString::fromUtf8(QJsonDocument(QJsonArray{logFile}).toJson(QJsonDocument::Compact)).mid(1).chopped(1)),
        QStringLiteral("lock_path = state_path + '.lock'"),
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
        QStringLiteral("    tmp = state_path + '.tmp.' + str(os.getpid())"),
        QStringLiteral("    with open(tmp, 'w', encoding='utf-8') as fh: json.dump(apps, fh, ensure_ascii=False)"),
        QStringLiteral("    os.replace(tmp, state_path)"),
        QStringLiteral("if cmd == 'list':"),
        QStringLiteral("    with open(lock_path, 'a+') as lf:"),
        QStringLiteral("        fcntl.flock(lf, fcntl.LOCK_SH)"),
        QStringLiteral("        apps = load_apps()"),
        QStringLiteral("    print(json.dumps(apps, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'run':"),
        QStringLiteral("    if run_delay > 0: time.sleep(run_delay)"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    with open(lock_path, 'a+') as lf:"),
        QStringLiteral("        fcntl.flock(lf, fcntl.LOCK_EX)"),
        QStringLiteral("        apps = load_apps()"),
        QStringLiteral("        target_app = next((a for a in apps if a.get('appid') == target), None)"),
        QStringLiteral("        if target_app and target_app.get('fail_launch'):"),
        QStringLiteral("            sys.stderr.write(target_app['fail_launch'] + '\\n')"),
        QStringLiteral("            sys.exit(1)"),
        QStringLiteral("        target_prefix = target_app.get('container_path', '') if target_app else ''"),
        QStringLiteral("        for app in apps:"),
        QStringLiteral("            if app.get('appid') == target:"),
        QStringLiteral("                app['app_running'] = True"),
        QStringLiteral("                app['container_running'] = True"),
        QStringLiteral("            elif target_prefix and app.get('container_path') == target_prefix:"),
        QStringLiteral("                app['container_running'] = True"),
        QStringLiteral("                app.setdefault('app_running', False)"),
        QStringLiteral("        save_apps(apps)"),
        QStringLiteral("    print(json.dumps({'launched': target}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'uninstall':"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    purge = '--purge' in args"),
        QStringLiteral("    with open(lock_path, 'a+') as lf:"),
        QStringLiteral("        fcntl.flock(lf, fcntl.LOCK_EX)"),
        QStringLiteral("        apps = load_apps()"),
        QStringLiteral("        target_app = next((a for a in apps if a.get('appid') == target), None)"),
        QStringLiteral("        if target_app and target_app.get('fail_uninstall'):"),
        QStringLiteral("            prefix = target_app.get('container_path', '')"),
        QStringLiteral("            for a in apps:"),
        QStringLiteral("                if prefix and a.get('container_path') == prefix:"),
        QStringLiteral("                    a['container_running'] = True"),
        QStringLiteral("                    a.setdefault('app_running', False)"),
        QStringLiteral("            save_apps(apps)"),
        QStringLiteral("            sys.stderr.write(target_app['fail_uninstall'] + '\\n')"),
        QStringLiteral("            sys.exit(1)"),
        QStringLiteral("        remaining = [a for a in apps if a.get('appid') != target]"),
        QStringLiteral("        for a in remaining:"),
        QStringLiteral("            prefix = a.get('container_path', '')"),
        QStringLiteral("            if prefix:"),
        QStringLiteral("                peers = [p['name'] for p in remaining if p.get('container_path') == prefix and p.get('appid') != a.get('appid')]"),
        QStringLiteral("                a['container_siblings'] = peers"),
        QStringLiteral("                a['container_app_count'] = len(peers) + 1"),
        QStringLiteral("                a['can_purge'] = (len(peers) == 0 and not a.get('container_has_components', False))"),
        QStringLiteral("        save_apps(remaining)"),
        QStringLiteral("    print(json.dumps({'removed': ['app:' + target], 'missing': [], 'retained': [], 'purged': purge}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'package-deb' and len(args) > 1 and args[1] == 'inspect':"),
        QStringLiteral("    selected = [a for a in args[2:] if not a.startswith('--')]"),
        QStringLiteral("    lang = (os.environ.get('EXEHARBOR_LANG') or os.environ.get('LC_ALL') or os.environ.get('LANG') or '').lower()"),
        QStringLiteral("    is_zh = lang.startswith('zh')"),
        QStringLiteral("    sources = ['PE 版本信息', 'Wine 注册表'] if is_zh else ['PE Version Info', 'Wine Registry']"),
        QStringLiteral("    print(json.dumps({'package': 'exeharbor-' + (selected[0] if selected else 'bundle'), 'version': '136.0.1', 'publisher': 'Mozilla Corporation', 'maintainer_email': 'packaging@example.com', 'architecture': 'amd64', 'section': 'utils', 'homepage': 'https://www.mozilla.org', 'summary': 'Mozilla Firefox (Wine)', 'description': 'Mozilla Firefox packaged with Wine runtime.', 'container_release_dir': '/opt/exeharbor-apps', 'metadata_sources': sources}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'wine-runtime':"),
        QStringLiteral("    sub = args[1] if len(args) > 1 else 'status'"),
        QStringLiteral("    wpath = state_path + '.wine.json'"),
        QStringLiteral("    w = {'source': 'configured', 'available': True, 'version': 'wine-11.20', 'wow64': True, 'directory': '/custom/wine', 'bundled_available': True, 'bundled_directory': '/usr/lib/exeharbor/wine'}"),
        QStringLiteral("    if os.path.exists(wpath):"),
        QStringLiteral("        with open(wpath, 'r', encoding='utf-8') as fh: w = json.load(fh)"),
        QStringLiteral("    if sub == 'bundled':"),
        QStringLiteral("        w.update({'source': 'bundled', 'available': True, 'version': 'wine-11.23', 'wow64': True, 'directory': '/usr/lib/exeharbor/wine'})"),
        QStringLiteral("        with open(wpath, 'w', encoding='utf-8') as fh: json.dump(w, fh)"),
        QStringLiteral("    elif sub == 'set' and len(args) > 2:"),
        QStringLiteral("        w.update({'source': 'configured', 'available': True, 'version': 'wine-11.23', 'wow64': True, 'directory': args[2]})"),
        QStringLiteral("        with open(wpath, 'w', encoding='utf-8') as fh: json.dump(w, fh)"),
        QStringLiteral("    elif sub == 'reset':"),
        QStringLiteral("        w.update({'source': 'bundled', 'available': True, 'version': 'wine-11.23', 'wow64': True, 'directory': '/usr/lib/exeharbor/wine'})"),
        QStringLiteral("        with open(wpath, 'w', encoding='utf-8') as fh: json.dump(w, fh)"),
        QStringLiteral("    print(json.dumps(w, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'ai-profile':"),
        QStringLiteral("    ap_path = state_path + '.aiprofile.json'"),
        QStringLiteral("    if os.path.exists(ap_path):"),
        QStringLiteral("        with open(ap_path, 'r', encoding='utf-8') as fh: ap = json.load(fh)"),
        QStringLiteral("    else:"),
        QStringLiteral("        ap = {'provider': 'deepseek', 'models': {'deepseek': 'deepseek-chat', 'ollama': 'qwen2.5:7b'}, 'base_urls': {}, 'keys': {}}"),
        QStringLiteral("    sub = args[1] if len(args) > 1 else 'status'"),
        QStringLiteral("    if sub == 'set-key':"),
        QStringLiteral("        spec = json.loads(sys.stdin.read() or '{}')"),
        QStringLiteral("        pid = spec.get('provider', 'deepseek')"),
        QStringLiteral("        if spec.get('api_key'): ap['keys'][pid] = spec['api_key']"),
        QStringLiteral("        if spec.get('model'): ap['models'][pid] = spec['model']"),
        QStringLiteral("        if spec.get('base_url'): ap['base_urls'][pid] = spec['base_url']"),
        QStringLiteral("        if spec.get('set_default'): ap['provider'] = pid"),
        QStringLiteral("        with open(ap_path, 'w', encoding='utf-8') as fh: json.dump(ap, fh, ensure_ascii=False)"),
        QStringLiteral("    elif sub in ('delete-key', 'forget-key'):"),
        QStringLiteral("        pid = args[2] if len(args) > 2 else 'deepseek'"),
        QStringLiteral("        ap['keys'].pop(pid, None)"),
        QStringLiteral("        with open(ap_path, 'w', encoding='utf-8') as fh: json.dump(ap, fh, ensure_ascii=False)"),
        QStringLiteral("    elif sub == 'set-default' and len(args) > 2:"),
        QStringLiteral("        ap['provider'] = args[2]"),
        QStringLiteral("        with open(ap_path, 'w', encoding='utf-8') as fh: json.dump(ap, fh, ensure_ascii=False)"),
        QStringLiteral("    has_keys = {p: bool(ap['keys'].get(p)) for p in ['deepseek','glm','qwen','hunyuan','openai','gemini','moonshot','custom']}"),
        QStringLiteral("    key_hints = {p: (k[:3] + '••••' + k[-4:] if len(k) >= 12 else '••••••••') for p, k in ap['keys'].items() if k}"),
        QStringLiteral("    out = {'provider': ap['provider'], 'models': ap['models'], 'base_urls': ap['base_urls'], 'has_key': has_keys.get(ap['provider'], False), 'has_keys': has_keys, 'key_hints': key_hints}"),
        QStringLiteral("    print(json.dumps(out, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'stop-app':"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    with open(lock_path, 'a+') as lf:"),
        QStringLiteral("        fcntl.flock(lf, fcntl.LOCK_EX)"),
        QStringLiteral("        apps = load_apps()"),
        QStringLiteral("        target_prefix = ''"),
        QStringLiteral("        for app in apps:"),
        QStringLiteral("            if app.get('appid') == target:"),
        QStringLiteral("                app['app_running'] = False"),
        QStringLiteral("                target_prefix = app.get('container_path', '')"),
        QStringLiteral("        any_other_running = any(a.get('app_running') for a in apps if target_prefix and a.get('container_path') == target_prefix)"),
        QStringLiteral("        save_apps(apps)"),
        QStringLiteral("    print(json.dumps({'appid': target, 'stopped': 1, 'app_running': False, 'container_running': any_other_running, 'already_stopped': False}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'send-to-desktop':"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    print(json.dumps({'appid': target, 'desktop_path': '/tmp/Desktop/exe-manager-' + target + '.desktop'}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'set-autostart':"),
        QStringLiteral("    target = args[1] if len(args) > 1 else ''"),
        QStringLiteral("    enable = (args[2] == 'on') if len(args) > 2 else False"),
        QStringLiteral("    with open(lock_path, 'a+') as lf:"),
        QStringLiteral("        fcntl.flock(lf, fcntl.LOCK_EX)"),
        QStringLiteral("        apps = load_apps()"),
        QStringLiteral("        for app in apps:"),
        QStringLiteral("            if app.get('appid') == target:"),
        QStringLiteral("                app['autostart_with_container'] = enable"),
        QStringLiteral("        save_apps(apps)"),
        QStringLiteral("    print(json.dumps({'appid': target, 'autostart_with_container': enable}, ensure_ascii=False))"),
        QStringLiteral("    sys.exit(0)"),
        QStringLiteral("if cmd == 'prepare':"),
        QStringLiteral("    force_retry = '--force-retry' in args"),
        QStringLiteral("    target_file = args[-1] if args else ''"),
        QStringLiteral("    plan = {'appid': 'demo-app', 'name': 'Demo App', 'win_version': 'win10', 'arch': 'x64', 'installer': 'nsis', 'silent_args': '/S', 'kind': 'installer', 'backend': 'rules', 'dependencies': []}"),
        QStringLiteral("    resp = {'sha256': 'a'*64, 'appid': 'demo-app', 'name': 'Demo App', 'hit': 'sha256', 'plan_id': 1, 'plan': plan, 'analysis_provider': 'local'}"),
        QStringLiteral("    if 'prevfail' in target_file and not force_retry:"),
        QStringLiteral("        resp['hit'] = 'previous_failure'"),
        QStringLiteral("        resp['skip_analysis'] = True"),
        QStringLiteral("        resp['skip_trial'] = True"),
        QStringLiteral("        resp['previous_failure'] = {'found': True, 'stage': 'trial', 'reason': 'launch_window_timeout', 'message': 'Previous trial timed out'}"),
        QStringLiteral("    elif 'verifiedhit' in target_file:"),
        QStringLiteral("        plan['verified_cache_hit'] = True"),
        QStringLiteral("        resp['skip_analysis'] = True"),
        QStringLiteral("        resp['skip_trial'] = True"),
        QStringLiteral("    print(json.dumps(resp, ensure_ascii=False))"),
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

void assertNoChineseInWidgetTree(QWidget *root, const char *context)
{
    static const QRegularExpression cjkRe(QStringLiteral("[\\x{4e00}-\\x{9fff}]"));
    auto checkText = [context](const QString &where, const QString &text) {
        if (text.contains(cjkRe)) {
            QFAIL(qPrintable(QStringLiteral("[%1] Unexpected Chinese text in %2: %3")
                .arg(QString::fromLatin1(context), where, text)));
        }
    };
    checkText(QStringLiteral("windowTitle"), root->windowTitle());
    for (const auto *w : root->findChildren<QWidget *>()) {
        if (!w->toolTip().isEmpty())
            checkText(QStringLiteral("toolTip(%1)").arg(QString::fromLatin1(w->metaObject()->className())), w->toolTip());
        if (const auto *lbl = qobject_cast<const QLabel *>(w))
            checkText(QStringLiteral("QLabel"), lbl->text());
        if (const auto *btn = qobject_cast<const QAbstractButton *>(w))
            checkText(QStringLiteral("QAbstractButton"), btn->text());
        if (const auto *grp = qobject_cast<const QGroupBox *>(w))
            checkText(QStringLiteral("QGroupBox"), grp->title());
        if (const auto *edit = qobject_cast<const QLineEdit *>(w)) {
            checkText(QStringLiteral("QLineEdit::placeholder"), edit->placeholderText());
            checkText(QStringLiteral("QLineEdit::accessibleName"), edit->accessibleName());
        }
        if (const auto *combo = qobject_cast<const QComboBox *>(w)) {
            for (int i = 0; i < combo->count(); ++i)
                checkText(QStringLiteral("QComboBox[%1]").arg(i), combo->itemText(i));
        }
        if (const auto *tbl = qobject_cast<const QTableWidget *>(w)) {
            for (int c = 0; c < tbl->columnCount(); ++c) {
                if (const auto *hdr = tbl->horizontalHeaderItem(c))
                    checkText(QStringLiteral("QTableWidget::header[%1]").arg(c), hdr->text());
            }
            for (int r = 0; r < tbl->rowCount(); ++r) {
                for (int c = 0; c < tbl->columnCount(); ++c) {
                    if (const auto *cell = tbl->item(r, c)) {
                        checkText(QStringLiteral("QTableWidget::cell[%1,%2]").arg(r).arg(c), cell->text());
                        checkText(QStringLiteral("QTableWidget::cellTip[%1,%2]").arg(r).arg(c), cell->toolTip());
                    }
                }
            }
        }
        if (const auto *bar = qobject_cast<const QStatusBar *>(w))
            checkText(QStringLiteral("QStatusBar"), bar->currentMessage());
    }
    for (const auto *act : root->findChildren<QAction *>())
        checkText(QStringLiteral("QAction"), act->text());
    for (const auto *menu : root->findChildren<QMenu *>())
        checkText(QStringLiteral("QMenu"), menu->title());
}

} // namespace

class GuiTest final : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();
    void allBinariesLinkQt5Only();
    void embeddedResourcesLoaded();
    void emptyStateAndPopulatedSwitchingAndSidebarFilters();
    void independentPerAppDoubleClickLaunchNeverRefreshesList();
    void orphanedAndMigratedAppsCanBeManagedAndUninstalled();
    void uninstallDialogExplainsWineContainerAndPurgeStates();
    void multiSelectPackageDebDialogReadsMetadata();
    void clickThroughFiltersMultiSelectionAndCancelPackage();
    void installProgressWidgetStagesAndSmoothTransitions();
    void sharedContainerUninstallFailureNeverFlipsSiblingToRunning();
    void sharedContainerLaunchFailAndSuccessLinkageIsolation();
    void toolbarActionStatesAndSortedSelectionLinkage();
    void packageDebDialogContainerReleasePathSelectionAndValidation();
    void wineRuntimeDialogUsesBundledButtonAndHidesSystemButton();
    void englishLocaleSwitchesAllGuiAndAiDialogsWithoutChineseResidue();
    void sharedContainerCloseSingleRunningAppKeepsSiblingRunning();
    void desktopSendToDesktopAndServiceAutostartButtons();
    void installDialogSameFileFastSkipAndPreviousFailureRetryBanner();
    void wineSelfHealDialogConfiguresLocalRemoteAndListsPatchesInBothLocales();
    void wineSelfHealDialogBuildEnvPromptAndRuntimeLock();
    void scrollableDialogsPreventClippingAndSupportMouseWheel();
    void singleLineInputsRejectNewlinesAndEnterKey();
    void apiKeyManagerSupportsMainstreamProvidersAndAiDialogHasNoDeleteButton();
    void debManagedAppDisplaysVersionBadgeAndUninstallDialog();
};

void GuiTest::init()
{
    // Existing GUI regression tests assert Chinese labels; pin deterministic locale before each test.
    qputenv("EXEHARBOR_LANG", "zh_CN");
}

void GuiTest::cleanup()
{
    qunsetenv("EXEHARBOR_BACKEND");
    qunsetenv("EXEHARBOR_LANG");
}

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

void GuiTest::clickThroughFiltersMultiSelectionAndCancelPackage()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const auto state = tmp.filePath("apps.json");
    const auto log = tmp.filePath("calls.log");
    const auto backend = writeMockBackend(tmp, state, log, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());
    QJsonArray apps;
    for (const QString &id : {QStringLiteral("alpha"), QStringLiteral("bravo"), QStringLiteral("daemon")}) {
        apps.append(QJsonObject{{"appid", id}, {"name", id}, {"entry", tmp.filePath(id + ".exe")},
            {"entry_exists", true}, {"win_version", "win10"}, {"arch", "x64"},
            {"container_path", tmp.path()}, {"app_type", id == "daemon" ? "service" : "gui"}});
    }
    writeAppsState(state, apps);
    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.show();
    window.refresh();
    auto *table = window.appTable();
    QTRY_VERIFY(!window.isBusy() && table->rowCount() == 3);
    const auto button = [](QWidget *parent, const QString &text) -> QPushButton * {
        for (auto *b : parent->findChildren<QPushButton *>())
            if (b->text().trimmed().section(" (", 0, 0) == text) return b;
        return nullptr;
    };
    const auto clickRow = [table](const QString &id, Qt::KeyboardModifiers modifiers) {
        const auto row = findRow(table, id);
        QVERIFY(row >= 0 && !table->isRowHidden(row));
        const QRect cell = table->visualItemRect(table->item(row, 0));
        QVERIFY(table->viewport()->rect().contains(cell.center()));
        QTest::mouseClick(table->viewport(), Qt::LeftButton, modifiers, cell.center());
    };
    auto *desktop = button(&window, "桌面应用");
    auto *services = button(&window, "工具与服务");
    QVERIFY(desktop && services);
    QTest::mouseClick(desktop, Qt::LeftButton);
    QCOMPARE(visibleRowCount(table), 2);
    clickRow("alpha", Qt::NoModifier);
    clickRow("bravo", Qt::ControlModifier);
    QCOMPARE(window.selectedAppIds().size(), 2);
    QVERIFY(!window.uninstallButton()->isEnabled());

    auto *search = window.searchInput();
    QTest::mouseClick(search, Qt::LeftButton);
    QTest::keyClicks(search, "brav");
    QCOMPARE(visibleRowCount(table), 1);
    QCOMPARE(window.selectedAppIds(), QStringList{"bravo"});
    QVERIFY(window.uninstallButton()->isEnabled());
    QTest::mouseClick(services, Qt::LeftButton);
    QCOMPARE(visibleRowCount(table), 0);
    QVERIFY(window.selectedAppIds().isEmpty());
    QVERIFY(!window.uninstallButton()->isEnabled());
    QTest::keyClick(search, Qt::Key_A, Qt::ControlModifier);
    QTest::keyClick(search, Qt::Key_Backspace);
    QCOMPARE(visibleRowCount(table), 1);
    QTest::mouseClick(desktop, Qt::LeftButton);
    QVERIFY(window.selectedAppIds().isEmpty());

    clickRow("bravo", Qt::NoModifier);
    clickRow("alpha", Qt::ControlModifier);
    const auto selection = window.selectedAppIds();
    QCOMPARE(selection.size(), 2);
    bool cancelled = false;
    QTimer::singleShot(0, &window, [&] {
        auto *modal = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        QVERIFY(modal);
        // Always unwind the modal event loop, including on an assertion failure.
        QTimer::singleShot(5000, modal, &QDialog::reject);
        auto *dlg = dynamic_cast<PackageDebDialog *>(modal);
        QVERIFY(dlg);
        auto *clear = button(dlg, "清空");
        auto *all = button(dlg, "全选");
        auto *buttons = dlg->findChild<QDialogButtonBox *>();
        QVERIFY(clear && all && buttons && buttons->button(QDialogButtonBox::Cancel));
        QCOMPARE(dlg->buildSpec()["app_ids"].toArray().size(), 2);
        QTest::mouseClick(clear, Qt::LeftButton);
        QVERIFY(dlg->buildSpec()["app_ids"].toArray().isEmpty());
        QVERIFY(!dlg->buildButton()->isEnabled());
        QTest::mouseClick(all, Qt::LeftButton);
        QCOMPARE(dlg->buildSpec()["app_ids"].toArray().size(), 3);
        QTest::mouseClick(buttons->button(QDialogButtonBox::Cancel), Qt::LeftButton);
        cancelled = !dlg->isVisible();
    });
    QTest::mouseClick(window.packageButton(), Qt::LeftButton);
    QVERIFY(cancelled);
    QCOMPARE(window.selectedAppIds(), selection);
    QFile calls(log);
    QVERIFY(calls.open(QIODevice::ReadOnly));
    const auto history = calls.readAll();
    QVERIFY(!history.contains("package-deb build") && !history.contains("uninstall"));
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

void GuiTest::sharedContainerUninstallFailureNeverFlipsSiblingToRunning()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    // Two apps in the exact same shared container, both initially stopped.
    // Uninstalling firefox fails AND leaves container_running=true on both apps (wineserver alive),
    // while app_running remains false on the unlaunched sibling 7-Zip!
    const QJsonArray initialApps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/shared-win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/Firefox/firefox.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/Firefox")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false},
            {QStringLiteral("fail_uninstall"), QStringLiteral("请先结束所选应用的进程。")}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("7zip")},
            {QStringLiteral("name"), QStringLiteral("7-Zip File Manager")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/shared-win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/7-Zip/7zFM.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/7-Zip")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false}
        }
    };
    writeAppsState(stateFile, initialApps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.appTable()->rowCount(), 2);

    const int ffRow0 = findRow(window.appTable(), QStringLiteral("firefox"));
    const int zRow0 = findRow(window.appTable(), QStringLiteral("7zip"));
    QVERIFY(window.appTable()->item(ffRow0, 2)->text().contains(QStringLiteral("已关闭")));
    QVERIFY(window.appTable()->item(zRow0, 2)->text().contains(QStringLiteral("已关闭")));
    QVERIFY(window.navRunningButton()->text().contains(QStringLiteral("(0)")));

    // Case A: Uninstall fails while container wineserver is lingering -> unlaunched 7-Zip MUST stay "已关闭"!
    const int refreshesBefore = window.refreshCount();
    window.uninstallApp(QStringLiteral("firefox"), false);
    QTRY_VERIFY(window.refreshCount() > refreshesBefore && !window.isBusy());

    const int zRowA = findRow(window.appTable(), QStringLiteral("7zip"));
    const int ffRowA = findRow(window.appTable(), QStringLiteral("firefox"));
    QVERIFY(zRowA >= 0 && ffRowA >= 0);
    QVERIFY2(window.appTable()->item(zRowA, 2)->text().contains(QStringLiteral("已关闭")),
             qPrintable(QStringLiteral("Unlaunched sibling flipped to: %1").arg(window.appTable()->item(zRowA, 2)->text())));
    QVERIFY(window.navRunningButton()->text().contains(QStringLiteral("(0)")));
    window.setSidebarFilter(1);
    QCOMPARE(visibleRowCount(window.appTable()), 0);
    window.setSidebarFilter(0);

    // Case B: Firefox actually IS running (app_running=true), 7-Zip NOT running (app_running=false, container_running=true).
    // Uninstall Firefox fails -> ONLY Firefox shows "运行中", 7-Zip MUST stay "已关闭"!
    QJsonArray runningFirefox = initialApps;
    QJsonObject ffObj = runningFirefox[0].toObject();
    ffObj[QStringLiteral("app_running")] = true;
    ffObj[QStringLiteral("container_running")] = true;
    runningFirefox[0] = ffObj;
    QJsonObject zObj = runningFirefox[1].toObject();
    zObj[QStringLiteral("app_running")] = false;
    zObj[QStringLiteral("container_running")] = true;
    runningFirefox[1] = zObj;
    writeAppsState(stateFile, runningFirefox);

    const int refreshesBeforeB = window.refreshCount();
    window.uninstallApp(QStringLiteral("firefox"), false);
    QTRY_VERIFY(window.refreshCount() > refreshesBeforeB && !window.isBusy());

    const int ffRowB = findRow(window.appTable(), QStringLiteral("firefox"));
    const int zRowB = findRow(window.appTable(), QStringLiteral("7zip"));
    QVERIFY(window.appTable()->item(ffRowB, 2)->text().contains(QStringLiteral("运行中")));
    QVERIFY(window.appTable()->item(zRowB, 2)->text().contains(QStringLiteral("已关闭")));
    QVERIFY(window.navRunningButton()->text().contains(QStringLiteral("(1)")));
    window.setSidebarFilter(1);
    QCOMPARE(visibleRowCount(window.appTable()), 1);
    QVERIFY(!window.appTable()->isRowHidden(ffRowB));
    QVERIFY(window.appTable()->isRowHidden(zRowB));

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::sharedContainerLaunchFailAndSuccessLinkageIsolation()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    // Firefox is running (container_running=true, app_running=true);
    // 7-Zip is in the SAME container (container_running=true, app_running=false) and fails to launch!
    const QJsonArray apps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("firefox")},
            {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/shared-win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/Firefox/firefox.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/Firefox")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("app_running"), true},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("7-Zip File Manager")}}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("7zip")},
            {QStringLiteral("name"), QStringLiteral("7-Zip File Manager")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/shared-win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/7-Zip/7zFM.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/shared-win10-x64/drive_c/7-Zip")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("can_purge"), false},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("Mozilla Firefox")}},
            {QStringLiteral("fail_launch"), QStringLiteral("模拟启动失败")}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());

    const int zRow = findRow(window.appTable(), QStringLiteral("7zip"));
    const int ffRow = findRow(window.appTable(), QStringLiteral("firefox"));
    QVERIFY(window.appTable()->item(ffRow, 2)->text().contains(QStringLiteral("运行中")));
    QVERIFY(window.appTable()->item(zRow, 2)->text().contains(QStringLiteral("已关闭")));

    // 1. Launch failure on 7-Zip MUST revert 7-Zip to "已关闭" (NOT "运行中" despite container_running=true!)
    window.launchAppAtRow(zRow);
    QTRY_VERIFY_WITH_TIMEOUT(window.activeLaunchAppIds().isEmpty(), 4000);
    QVERIFY(window.appTable()->item(zRow, 2)->text().contains(QStringLiteral("已关闭")));
    QVERIFY(window.appTable()->item(ffRow, 2)->text().contains(QStringLiteral("运行中")));
    QVERIFY(window.navRunningButton()->text().contains(QStringLiteral("(1)")));

    // 2. Uninstalling stopped 7-Zip succeeds -> Firefox stays running AND becomes sole container owner (can_purge=true)!
    const int refreshesBefore = window.refreshCount();
    window.uninstallApp(QStringLiteral("7zip"), false);
    QTRY_VERIFY(window.refreshCount() > refreshesBefore && !window.isBusy());
    QCOMPARE(window.appTable()->rowCount(), 1);
    QCOMPARE(findRow(window.appTable(), QStringLiteral("7zip")), -1);
    const int ffRowAfter = findRow(window.appTable(), QStringLiteral("firefox"));
    QVERIFY(ffRowAfter >= 0);
    QVERIFY(window.appTable()->item(ffRowAfter, 2)->text().contains(QStringLiteral("运行中")));
    const QJsonObject updatedFirefox = window.appTable()->item(ffRowAfter, 0)->data(Qt::UserRole).toJsonObject();
    QCOMPARE(updatedFirefox.value(QStringLiteral("can_purge")).toBool(), true);
    UninstallDialog dlg(updatedFirefox);
    QVERIFY(dlg.purgeCheckBox()->isEnabled());

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::toolbarActionStatesAndSortedSelectionLinkage()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 250);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    const QJsonArray apps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("alpha")},
            {QStringLiteral("name"), QStringLiteral("Alpha Tool")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Alpha/alpha.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Alpha")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("zulu")},
            {QStringLiteral("name"), QStringLiteral("Zulu App")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/fake/win10-x64")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Zulu/zulu.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/fake/win10-x64/drive_c/Zulu")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("container_running"), false},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("app_type"), QStringLiteral("gui")}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("broken")},
            {QStringLiteral("name"), QStringLiteral("Broken Entry")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QString()},
            {QStringLiteral("entry"), QStringLiteral("/missing/broken.exe")},
            {QStringLiteral("install_dir"), QString()},
            {QStringLiteral("entry_exists"), false},
            {QStringLiteral("container_running"), QJsonValue()},
            {QStringLiteral("app_running"), QJsonValue()},
            {QStringLiteral("app_type"), QStringLiteral("gui")}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());

    // 1. 0 rows selected -> all row-specific buttons disabled, packageDeb enabled; no Drive C button exists
    for (const auto *btn : window.findChildren<QPushButton *>()) {
        QVERIFY(btn->text() != QStringLiteral("C 盘") && btn->text() != QStringLiteral("Drive C"));
    }
    auto *actionStrip = window.findChild<QFrame *>(QStringLiteral("actionStrip"));
    QVERIFY(actionStrip != nullptr);
    window.resize(960, 560);
    window.show();
    QApplication::processEvents();
    QVERIFY2(actionStrip->sizeHint().width() <= actionStrip->width(),
             qPrintable(QStringLiteral("actionStrip overflows 960px window: sizeHint=%1 actual=%2")
                        .arg(actionStrip->sizeHint().width()).arg(actionStrip->width())));
    for (const auto *btn : actionStrip->findChildren<QPushButton *>()) {
        if (!btn->isHidden()) {
            QVERIFY2(btn->width() >= btn->sizeHint().width(),
                     qPrintable(QStringLiteral("zh_CN button '%1' clipped at 960px: width=%2 hint=%3")
                                .arg(btn->text()).arg(btn->width()).arg(btn->sizeHint().width())));
        }
    }
    window.appTable()->clearSelection();
    QVERIFY(!window.launchButton()->isEnabled());
    QVERIFY(!window.folderButton()->isEnabled());
    QVERIFY(!window.processesButton()->isEnabled());
    QVERIFY(!window.stopButton()->isEnabled());
    QVERIFY(!window.uninstallButton()->isEnabled());
    QVERIFY(window.packageButton()->isEnabled());

    // 2. Descending sort + selection preservation across refresh()!
    window.appTable()->sortItems(0, Qt::DescendingOrder);
    const int alphaRow = findRow(window.appTable(), QStringLiteral("alpha"));
    QVERIFY(alphaRow >= 0);
    window.appTable()->selectRow(alphaRow);
    QCOMPARE(window.selectedAppIds(), QStringList{QStringLiteral("alpha")});
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.selectedAppIds(), QStringList{QStringLiteral("alpha")});

    // 3. 1 healthy row selected -> all action buttons enabled
    QVERIFY(window.launchButton()->isEnabled());
    QVERIFY(window.folderButton()->isEnabled());
    QVERIFY(window.processesButton()->isEnabled());
    QVERIFY(window.stopButton()->isEnabled());
    QVERIFY(window.uninstallButton()->isEnabled());

    // 4. While Alpha is launching, Alpha's launch & uninstall are disabled, but switching to Zulu keeps Zulu enabled!
    window.launchAppAtRow(findRow(window.appTable(), QStringLiteral("alpha")));
    QVERIFY(!window.launchButton()->isEnabled());
    QVERIFY(!window.uninstallButton()->isEnabled());
    window.appTable()->selectRow(findRow(window.appTable(), QStringLiteral("zulu")));
    QVERIFY(window.launchButton()->isEnabled());
    QVERIFY(window.uninstallButton()->isEnabled());
    QTRY_VERIFY_WITH_TIMEOUT(window.activeLaunchAppIds().isEmpty(), 4000);

    // 5. 1 broken row selected -> launch/folder/processes/stop disabled, uninstall STILL enabled!
    window.appTable()->selectRow(findRow(window.appTable(), QStringLiteral("broken")));
    QVERIFY(!window.launchButton()->isEnabled());
    QVERIFY(!window.folderButton()->isEnabled());
    QVERIFY(!window.processesButton()->isEnabled());
    QVERIFY(!window.stopButton()->isEnabled());
    QVERIFY(window.uninstallButton()->isEnabled());

    // 6. Multi-select (2+ rows) -> single-row buttons disabled, packageDeb enabled with count!
    window.appTable()->selectAll();
    QCOMPARE(window.selectedAppIds().size(), 3);
    QVERIFY(!window.launchButton()->isEnabled());
    QVERIFY(!window.folderButton()->isEnabled());
    QVERIFY(!window.uninstallButton()->isEnabled());
    QVERIFY(window.packageButton()->isEnabled());
    QCOMPARE(window.packageButton()->text(), QStringLiteral("打包 DEB (3)…"));

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::packageDebDialogContainerReleasePathSelectionAndValidation()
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
        }
    };
    writeAppsState(stateFile, apps);

    QSettings().remove(QStringLiteral("packager/release_dir_v2"));
    PackageDebDialog dlg(apps, {QStringLiteral("firefox")}, backend);
    QVERIFY(dlg.releaseDirInput() != nullptr);
    QVERIFY(dlg.releaseDirInput()->count() >= 3);
    // Default release path MUST match actual /opt/exeharbor-apps install & release root!
    QCOMPARE(dlg.containerReleaseDir(), QStringLiteral("/opt/exeharbor-apps"));
    dlg.outputDirInput()->setText(tmp.path());

    // Wait for mock inspect metadata to populate package & version
    QTRY_VERIFY_WITH_TIMEOUT(dlg.buildSpec().value(QStringLiteral("package")).toString() == QStringLiteral("exeharbor-firefox"), 4000);
    QCOMPARE(dlg.buildSpec().value(QStringLiteral("version")).toString(), QStringLiteral("136.0.1"));
    QCOMPARE(dlg.buildSpec().value(QStringLiteral("container_release_dir")).toString(), QStringLiteral("/opt/exeharbor-apps"));
    QVERIFY(dlg.buildButton()->isEnabled());

    // /opt/exeharbor-apps and subpaths under /opt are valid unified release paths
    for (const QString &optPath : {QStringLiteral("/opt/exeharbor-apps"),
                                   QStringLiteral("/opt/exeharbor-apps/custom")}) {
        dlg.releaseDirInput()->setCurrentText(optPath);
        QVERIFY2(dlg.buildButton()->isEnabled(),
                 qPrintable(QStringLiteral("Expected valid /opt release path to enable build: %1").arg(optPath)));
    }

    // Invalid paths must disable build button & display warning
    for (const QString &badPath : {QStringLiteral("/etc/evil"),
                                   QStringLiteral("$HOME/bad;id"),
                                   QStringLiteral("relative/path"),
                                   QStringLiteral("/usr/local/wine")}) {
        dlg.releaseDirInput()->setCurrentText(badPath);
        QVERIFY2(!dlg.buildButton()->isEnabled(),
                 qPrintable(QStringLiteral("Expected invalid release path to disable build: %1").arg(badPath)));
        QVERIFY(!dlg.statusInfoLabel()->text().isEmpty());
    }

    // Valid custom home-relative path
    dlg.releaseDirInput()->setCurrentText(QStringLiteral("$HOME/MyWineApps"));
    QVERIFY(dlg.buildButton()->isEnabled());
    QCOMPARE(dlg.containerReleaseDir(), QStringLiteral("$HOME/MyWineApps"));
    QCOMPARE(dlg.buildSpec().value(QStringLiteral("container_release_dir")).toString(), QStringLiteral("$HOME/MyWineApps"));

    // Valid custom absolute path
    dlg.releaseDirInput()->setCurrentText(QStringLiteral("/data/wine-containers"));
    QVERIFY(dlg.buildButton()->isEnabled());
    QCOMPARE(dlg.containerReleaseDir(), QStringLiteral("/data/wine-containers"));
    QCOMPARE(dlg.buildSpec().value(QStringLiteral("container_release_dir")).toString(), QStringLiteral("/data/wine-containers"));

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::wineRuntimeDialogUsesBundledButtonAndHidesSystemButton()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    // 1. Chinese locale check + click "使用自带 Wine" invokes `wine-runtime bundled`
    qputenv("EXEHARBOR_LANG", "zh_CN");
    {
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineRuntimeDialog());
        auto *bundledBtn = dlg->findChild<QPushButton *>(QStringLiteral("useBundledWineButton"));
        QVERIFY(bundledBtn != nullptr);
        QCOMPARE(bundledBtn->text(), QStringLiteral("使用自带 Wine"));

        for (const auto *btn : dlg->findChildren<QPushButton *>()) {
            QVERIFY2(!btn->text().contains(QStringLiteral("系统 Wine"))
                     && !btn->text().contains(QStringLiteral("System Wine")),
                     qPrintable(QStringLiteral("System Wine button must be removed, found: %1").arg(btn->text())));
        }

        // Wait for initial wine-runtime status to finish
        QTRY_VERIFY_WITH_TIMEOUT(bundledBtn->isEnabled(), 4000);
        bundledBtn->click();

        QTRY_VERIFY_WITH_TIMEOUT(([&logFile] {
            QFile fh(logFile);
            return fh.open(QIODevice::ReadOnly)
                && QString::fromUtf8(fh.readAll()).contains(QStringLiteral("wine-runtime bundled"));
        }()), 4000);
    }

    // 2. English locale check
    qputenv("EXEHARBOR_LANG", "en_US");
    {
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineRuntimeDialog());
        auto *bundledBtn = dlg->findChild<QPushButton *>(QStringLiteral("useBundledWineButton"));
        QVERIFY(bundledBtn != nullptr);
        QCOMPARE(bundledBtn->text(), QStringLiteral("Use Bundled Wine"));
        QTRY_VERIFY_WITH_TIMEOUT(bundledBtn->isEnabled(), 4000);
        assertNoChineseInWidgetTree(dlg.get(), "WineRuntimeDialog(en_US)");
    }
}

void GuiTest::englishLocaleSwitchesAllGuiAndAiDialogsWithoutChineseResidue()
{
    qputenv("EXEHARBOR_LANG", "en_US");
    QCOMPARE(ExeHarborGui::uiLanguageCode(), QStringLiteral("en-US"));
    QVERIFY(!ExeHarborGui::isChineseUi());

    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    // 1. MainWindow empty state -> zero Chinese
    writeAppsState(stateFile, QJsonArray{});
    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.launchButton()->text(), QStringLiteral("Launch"));
    QCOMPARE(window.uninstallButton()->text(), QStringLiteral("Uninstall"));
    QCOMPARE(window.packageButton()->text(), QStringLiteral("Package DEB…"));
    assertNoChineseInWidgetTree(&window, "MainWindow(empty, en_US)");

    // 2. MainWindow populated state (running + stopped + missing files) -> zero Chinese
    const QJsonArray apps{
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("app-run")},
            {QStringLiteral("name"), QStringLiteral("Alpha App")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/c1")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/c1/drive_c/alpha.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/c1/drive_c")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("app_running"), true},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("can_purge"), false},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("Beta App")}}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("app-stop")},
            {QStringLiteral("name"), QStringLiteral("Beta App")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/c1")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/c1/drive_c/beta.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/c1/drive_c")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("can_purge"), true}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("app-miss")},
            {QStringLiteral("name"), QStringLiteral("Gamma Orphan")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("arch"), QStringLiteral("x86")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/missing")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/missing/drive_c/gamma.exe")},
            {QStringLiteral("entry_exists"), false},
            {QStringLiteral("can_purge"), true}
        }
    };
    writeAppsState(stateFile, apps);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    QCOMPARE(window.appTable()->rowCount(), 3);
    assertNoChineseInWidgetTree(&window, "MainWindow(populated, en_US)");
    auto *enStrip = window.findChild<QFrame *>(QStringLiteral("actionStrip"));
    QVERIFY(enStrip != nullptr);
    window.resize(960, 560);
    window.show();
    window.appTable()->selectRow(0);
    QApplication::processEvents();
    QVERIFY2(enStrip->sizeHint().width() <= enStrip->width(),
             qPrintable(QStringLiteral("en_US actionStrip overflows 960px window: sizeHint=%1 actual=%2")
                        .arg(enStrip->sizeHint().width()).arg(enStrip->width())));
    for (const auto *btn : enStrip->findChildren<QPushButton *>()) {
        if (!btn->isHidden()) {
            QVERIFY2(btn->width() >= btn->sizeHint().width(),
                     qPrintable(QStringLiteral("en_US button '%1' clipped at 960px: width=%2 hint=%3")
                                .arg(btn->text()).arg(btn->width()).arg(btn->sizeHint().width())));
        }
    }

    // 3. PackageDebDialog -> zero Chinese
    QSettings().remove(QStringLiteral("packager/release_dir_v2"));
    {
        PackageDebDialog pkgDlg(apps, {QStringLiteral("app-run")}, backend);
        QTRY_VERIFY_WITH_TIMEOUT(pkgDlg.buildSpec().value(QStringLiteral("package")).toString() == QStringLiteral("exeharbor-app-run"), 4000);
        QCOMPARE(pkgDlg.containerReleaseDir(), QStringLiteral("/opt/exeharbor-apps"));
        assertNoChineseInWidgetTree(&pkgDlg, "PackageDebDialog(en_US)");
    }

    // 4. UninstallDialog (both shared-container and purgeable) -> zero Chinese
    {
        UninstallDialog sharedDlg(apps.at(0).toObject());
        assertNoChineseInWidgetTree(&sharedDlg, "UninstallDialog(shared, en_US)");
        UninstallDialog soloDlg(apps.at(1).toObject());
        assertNoChineseInWidgetTree(&soloDlg, "UninstallDialog(solo, en_US)");
    }

    // 5. InstallProgressWidget -> zero Chinese across all stages
    {
        InstallProgressWidget prog(QStringLiteral("Setup.exe"));
        prog.setStage(InstallProgressWidget::Analyzing);
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Analyzing, en_US)");
        prog.setStage(InstallProgressWidget::PreparingEnv);
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(PreparingEnv, en_US)");
        prog.setStage(InstallProgressWidget::Preinstalling);
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Preinstalling, en_US)");
        prog.setStage(InstallProgressWidget::WaitingApproval);
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(WaitingApproval, en_US)");
        prog.setStage(InstallProgressWidget::Installing);
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Installing, en_US)");
        prog.setStage(InstallProgressWidget::Finalizing);
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Finalizing, en_US)");
        prog.finishSuccess(QStringLiteral("Installation completed"));
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Done, en_US)");
        prog.finishError(QStringLiteral("Installation failed"));
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Error, en_US)");
        prog.finishCancelled();
        assertNoChineseInWidgetTree(&prog, "InstallProgressWidget(Cancelled, en_US)");
    }

    // 6. AiTaskDialog -> zero Chinese
    {
        const QString dummyExe = tmp.filePath(QStringLiteral("SampleSetup.exe"));
        QFile f(dummyExe);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("MZ");
        f.close();
        AiTaskDialog aiDlg(dummyExe, backend, nullptr, [](QWidget *) {});
        QTest::qWait(150);
        assertNoChineseInWidgetTree(&aiDlg, "AiTaskDialog(en_US)");
    }
}

void GuiTest::sharedContainerCloseSingleRunningAppKeepsSiblingRunning()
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
            {QStringLiteral("appid"), QStringLiteral("alpha")},
            {QStringLiteral("name"), QStringLiteral("Alpha App")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/shared-c1")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/shared-c1/drive_c/Alpha/alpha.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/shared-c1/drive_c/Alpha")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("app_running"), true},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("Beta App")}}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("beta")},
            {QStringLiteral("name"), QStringLiteral("Beta App")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/shared-c1")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/shared-c1/drive_c/Beta/beta.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/shared-c1/drive_c/Beta")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("app_running"), true},
            {QStringLiteral("container_running"), true},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("Alpha App")}}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());
    const int initialRefreshes = window.refreshCount();

    const int rowA = findRow(window.appTable(), QStringLiteral("alpha"));
    const int rowB = findRow(window.appTable(), QStringLiteral("beta"));
    QVERIFY(rowA >= 0 && rowB >= 0);

    window.appTable()->selectRow(rowA);
    QVERIFY(window.stopAppButton()->isEnabled());
    QCOMPARE(window.stopAppButton()->text(), QStringLiteral("关闭应用"));

    // Click "关闭应用" -> stops ONLY Alpha, Beta MUST remain Running, zero full refresh!
    window.stopAppButton()->click();
    QTRY_VERIFY_WITH_TIMEOUT(window.appTable()->item(rowA, 2)->text().contains(QStringLiteral("已关闭")), 4000);
    QVERIFY(window.appTable()->item(rowB, 2)->text().contains(QStringLiteral("运行中")));
    QCOMPARE(window.refreshCount(), initialRefreshes);
    QVERIFY(!window.stopAppButton()->isEnabled());

    // Selecting Beta still allows closing Beta independently
    window.appTable()->selectRow(rowB);
    QVERIFY(window.stopAppButton()->isEnabled());
}

void GuiTest::desktopSendToDesktopAndServiceAutostartButtons()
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
            {QStringLiteral("name"), QStringLiteral("Firefox")},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/c1")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/c1/drive_c/firefox.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/c1/drive_c")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("container_running"), false}
        },
        QJsonObject{
            {QStringLiteral("appid"), QStringLiteral("bgsvc")},
            {QStringLiteral("name"), QStringLiteral("Background Agent")},
            {QStringLiteral("app_type"), QStringLiteral("service")},
            {QStringLiteral("autostart_with_container"), false},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/c1")},
            {QStringLiteral("entry"), QStringLiteral("/tmp/c1/drive_c/agent.exe")},
            {QStringLiteral("install_dir"), QStringLiteral("/tmp/c1/drive_c")},
            {QStringLiteral("entry_exists"), true},
            {QStringLiteral("app_running"), false},
            {QStringLiteral("container_running"), false}
        }
    };
    writeAppsState(stateFile, apps);

    ExeHarborGui::MainWindow window;
    window.setSuppressDialogs(true);
    window.refresh();
    QTRY_VERIFY(!window.isBusy());

    const int rowGui = findRow(window.appTable(), QStringLiteral("firefox"));
    const int rowSvc = findRow(window.appTable(), QStringLiteral("bgsvc"));
    QVERIFY(rowGui >= 0 && rowSvc >= 0);

    // 1. Desktop app selected -> Send to Desktop visible & enabled, Service Autostart hidden
    window.appTable()->selectRow(rowGui);
    QVERIFY(!window.sendDesktopButton()->isHidden());
    QVERIFY(window.sendDesktopButton()->isEnabled());
    QVERIFY(window.autoStartServiceButton()->isHidden());
    window.sendDesktopButton()->click();
    QTRY_VERIFY_WITH_TIMEOUT(([&logFile] {
        QFile fh(logFile);
        return fh.open(QIODevice::ReadOnly)
            && QString::fromUtf8(fh.readAll()).contains(QStringLiteral("send-to-desktop firefox"));
    }()), 4000);

    // 2. Service app selected -> Service Autostart visible & toggleable, Send to Desktop hidden
    window.appTable()->selectRow(rowSvc);
    QVERIFY(window.sendDesktopButton()->isHidden());
    QVERIFY(!window.autoStartServiceButton()->isHidden());
    QVERIFY(window.autoStartServiceButton()->isEnabled());
    QVERIFY(!window.autoStartServiceButton()->isChecked());

    window.autoStartServiceButton()->click();
    QTRY_VERIFY_WITH_TIMEOUT(window.autoStartServiceButton()->text().contains(QStringLiteral("已开启")), 4000);
    QVERIFY(window.autoStartServiceButton()->isChecked());
    QVERIFY(window.appTable()->item(rowSvc, 1)->text().contains(QStringLiteral("自启动")));

    window.autoStartServiceButton()->click();
    QTRY_VERIFY_WITH_TIMEOUT(window.autoStartServiceButton()->text().contains(QStringLiteral("已关闭")), 4000);
    QVERIFY(!window.autoStartServiceButton()->isChecked());

    // 3. Verify English mode zero CJK residue for service autostart & close-app buttons
    qputenv("EXEHARBOR_LANG", "en_US");
    ExeHarborGui::MainWindow enWin;
    enWin.setSuppressDialogs(true);
    enWin.refresh();
    QTRY_VERIFY(!enWin.isBusy());
    enWin.appTable()->selectRow(findRow(enWin.appTable(), QStringLiteral("bgsvc")));
    assertNoChineseInWidgetTree(&enWin, "MainWindow(service, en_US)");
}

void GuiTest::installDialogSameFileFastSkipAndPreviousFailureRetryBanner()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    // 1. Previous failure -> shows retry banner, skips silent trial (checkbox unchecked), clicking retry runs --force-retry
    const QString failFile = tmp.filePath(QStringLiteral("prevfail-setup.exe"));
    { QFile f(failFile); QVERIFY(f.open(QIODevice::WriteOnly)); f.write("MZ"); }
    {
        qputenv("EXEHARBOR_LANG", "zh_CN");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createInstallDialog(failFile));
        auto *banner = dlg->findChild<QFrame *>(QStringLiteral("previousFailureBanner"));
        auto *retryBtn = dlg->findChild<QPushButton *>(QStringLiteral("retryFailedInstallButton"));
        QVERIFY(banner != nullptr && retryBtn != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(!banner->isHidden(), 4000);

        // Silent trial checkbox must NOT be auto-checked on prior failure
        for (const auto *cb : dlg->findChildren<QCheckBox *>()) {
            if (cb->text().contains(QStringLiteral("沙箱")) || cb->text().contains(QStringLiteral("sandbox")))
                QVERIFY(!cb->isChecked());
        }

        // Clicking Retry sends --force-retry and hides the failure banner
        retryBtn->click();
        QTRY_VERIFY_WITH_TIMEOUT(banner->isHidden(), 4000);
        QTRY_VERIFY_WITH_TIMEOUT(([&logFile] {
            QFile fh(logFile);
            return fh.open(QIODevice::ReadOnly)
                && QString::fromUtf8(fh.readAll()).contains(QStringLiteral("--force-retry"));
        }()), 4000);
    }

    // 2. Previous verified success -> skips silent trial cleanly and zero Chinese in en_US
    const QString okFile = tmp.filePath(QStringLiteral("verifiedhit-setup.exe"));
    { QFile f(okFile); QVERIFY(f.open(QIODevice::WriteOnly)); f.write("MZ"); }
    {
        qputenv("EXEHARBOR_LANG", "en_US");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createInstallDialog(okFile));
        auto *banner = dlg->findChild<QFrame *>(QStringLiteral("previousFailureBanner"));
        QVERIFY(banner != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(([&dlg] {
            for (const auto *btn : dlg->findChildren<QPushButton *>()) {
                if (btn->text() == QStringLiteral("Install") && btn->isEnabled())
                    return true;
            }
            return false;
        }()), 4000);
        QVERIFY(banner->isHidden());
        for (const auto *cb : dlg->findChildren<QCheckBox *>()) {
            if (cb->text().contains(QStringLiteral("sandbox"), Qt::CaseInsensitive))
                QVERIFY(!cb->isChecked());
        }
        assertNoChineseInWidgetTree(dlg.get(), "InstallDialog(verified, en_US)");
    }

    // 3. Previous failure in en_US -> zero Chinese residue in retry banner!
    {
        qputenv("EXEHARBOR_LANG", "en_US");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createInstallDialog(failFile));
        auto *banner = dlg->findChild<QFrame *>(QStringLiteral("previousFailureBanner"));
        QTRY_VERIFY_WITH_TIMEOUT(!banner->isHidden(), 4000);
        assertNoChineseInWidgetTree(dlg.get(), "InstallDialog(prevFail, en_US)");
    }
}

void GuiTest::wineSelfHealDialogConfiguresLocalRemoteAndListsPatchesInBothLocales()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString mockBackend = tmp.filePath(QStringLiteral("mock-self-heal-backend.sh"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    {
        QFile f(mockBackend);
        QVERIFY(f.open(QIODevice::WriteOnly));
        const QString script = QString::fromUtf8(R"MOCK(#!/usr/bin/env bash
echo "$*" >> "%1"
if [[ "$1" == "wine-self-heal" && "$2" == "status" ]]; then
  cat <<'JSON'
{"enabled":true,"ready":true,"config":{"enabled":true,"source_mode":"local","source_dir":"/opt/wine-11.23","remote_url":"https://git.example.com/wine.git","remote_ref":"wine-11.23","build_dir":"","max_iterations":4,"build_jobs":6},"message":"Ready (Wine 11.23)"}
JSON
  exit 0
fi
if [[ "$1" == "wine-self-heal" && "$2" == "patches" ]]; then
  cat <<'JSON'
{"count":1,"patches":[{"id":7,"app_name":"ZosmaCowork","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","original_failure_code":"startup_access_violation","verified_target":"login_window","summary":"Guard cross-process RevokeDragDrop","diff_text":"diff --git a/dlls/ole32/ole2.c b/dlls/ole32/ole2.c\n"}]}
JSON
  exit 0
fi
if [[ "$1" == "wine-self-heal" && "$2" == "configure" ]]; then
  cat >/dev/null
  cat <<'JSON'
{"enabled":true,"ready":true,"config":{"enabled":true,"source_mode":"remote","source_dir":"/opt/wine-11.23","remote_url":"https://git.example.com/wine.git","remote_ref":"wine-11.23","build_dir":"","max_iterations":4,"build_jobs":6},"message":"Saved remote mode"}
JSON
  exit 0
fi
echo '{}'
)MOCK").arg(logFile);
        f.write(script.toUtf8());
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    }
    qputenv("EXEHARBOR_BACKEND", mockBackend.toUtf8());

    // 1. Chinese locale: loads status + verified patch + switches local/remote visibility
    {
        qputenv("EXEHARBOR_LANG", "zh_CN");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineSelfHealDialog());
        auto *enableCheck = dlg->findChild<QCheckBox *>(QStringLiteral("enableSelfHealCheck"));
        auto *modeCombo = dlg->findChild<QComboBox *>(QStringLiteral("selfHealSourceModeCombo"));
        auto *srcEdit = dlg->findChild<QLineEdit *>(QStringLiteral("selfHealSourceDirEdit"));
        auto *remoteEdit = dlg->findChild<QLineEdit *>(QStringLiteral("selfHealRemoteUrlEdit"));
        auto *patchesList = dlg->findChild<QListWidget *>(QStringLiteral("selfHealPatchesList"));
        auto *exportBtn = dlg->findChild<QPushButton *>(QStringLiteral("selfHealExportPatchButton"));
        QVERIFY(enableCheck && modeCombo && srcEdit && remoteEdit && patchesList && exportBtn);

        QTRY_VERIFY_WITH_TIMEOUT(enableCheck->isChecked() && srcEdit->text() == QStringLiteral("/opt/wine-11.23"), 4000);
        QTRY_VERIFY_WITH_TIMEOUT(patchesList->count() == 1, 4000);
        QVERIFY(patchesList->item(0)->text().contains(QStringLiteral("ZosmaCowork")));
        QVERIFY(patchesList->item(0)->text().contains(QStringLiteral("login_window")));

        // Selecting a patch enables Export .patch button
        QVERIFY(!exportBtn->isEnabled());
        patchesList->setCurrentRow(0);
        QVERIFY(exportBtn->isEnabled());

        // Switching to remote server source mode reveals remote URL field and hides local dir field
        const int remoteIdx = modeCombo->findData(QStringLiteral("remote"));
        QVERIFY(remoteIdx >= 0);
        modeCombo->setCurrentIndex(remoteIdx);
        QVERIFY(remoteEdit->parentWidget() && !remoteEdit->parentWidget()->isHidden());
        QVERIFY(srcEdit->parentWidget() && srcEdit->parentWidget()->isHidden());
    }

    // 2. English locale: zero Chinese residue anywhere in WineSelfHealDialog!
    {
        qputenv("EXEHARBOR_LANG", "en_US");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineSelfHealDialog());
        auto *patchesList = dlg->findChild<QListWidget *>(QStringLiteral("selfHealPatchesList"));
        QVERIFY(patchesList != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(patchesList->count() == 1, 4000);
        assertNoChineseInWidgetTree(dlg.get(), "WineSelfHealDialog(en_US)");
    }

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::wineSelfHealDialogBuildEnvPromptAndRuntimeLock()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString mockBackend = tmp.filePath(QStringLiteral("mock-self-heal-env-lock.sh"));
    {
        QFile f(mockBackend);
        QVERIFY(f.open(QIODevice::WriteOnly));
        const QString script = QString::fromUtf8(R"MOCK(#!/usr/bin/env bash
if [[ "$1" == "wine-self-heal" && "$2" == "status" ]]; then
  cat <<'JSON'
{"enabled":false,"ready":false,"source_version":"Wine version 11.16","active_wine_version":"wine-11.23","runtime_mismatch":true,"runtime_bound_to_source":false,"needs_baseline_build":true,"config":{"enabled":false,"source_mode":"local","source_dir":"/home/user/wine-11.16","remote_url":"","remote_ref":"","build_dir":"","max_iterations":4,"build_jobs":4},"toolchain":{"ready":false,"missing":["pkg-config","libgnutls28-dev"],"missing_packages":["pkg-config","libgnutls28-dev"],"install_command":"sudo apt-get update && sudo apt-get install -y pkg-config libgnutls28-dev","can_pkexec_install":true},"message":"Missing build tools"}
JSON
  exit 0
fi
if [[ "$1" == "wine-self-heal" && "$2" == "patches" ]]; then
  echo '{"count":0,"patches":[]}'
  exit 0
fi
if [[ "$1" == "wine-runtime" && "$2" == "status" ]]; then
  cat <<'JSON'
{"available":true,"locked_by_self_heal":true,"source":"self_heal_source","directory":"/home/user/wine-11.16-runtime","configured_directory":"/home/user/wine-11.16-runtime","version":"wine-11.16","wow64":true,"bundled_available":true}
JSON
  exit 0
fi
echo '{}'
)MOCK");
        f.write(script.toUtf8());
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    }
    qputenv("EXEHARBOR_BACKEND", mockBackend.toUtf8());

    // 1. Chinese locale: build env card warns + checking enableCheck triggers build env install prompt
    {
        qputenv("EXEHARBOR_LANG", "zh_CN");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineSelfHealDialog());
        auto *enableCheck = dlg->findChild<QCheckBox *>(QStringLiteral("enableSelfHealCheck"));
        auto *envLabel = dlg->findChild<QLabel *>(QStringLiteral("selfHealBuildEnvLabel"));
        auto *installBtn = dlg->findChild<QPushButton *>(QStringLiteral("selfHealInstallBuildEnvButton"));
        auto *copyBtn = dlg->findChild<QPushButton *>(QStringLiteral("selfHealCopyBuildCmdButton"));
        QVERIFY(enableCheck && envLabel && installBtn && copyBtn);
        QTRY_VERIFY_WITH_TIMEOUT(envLabel->text().contains(QStringLiteral("libgnutls28-dev")), 4000);
        QVERIFY(!installBtn->isHidden());
        QVERIFY(!copyBtn->isHidden());

        bool promptSeen = false;
        QTimer::singleShot(150, [&] {
            if (auto *active = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
                promptSeen = active->objectName() == QLatin1String("selfHealBuildEnvPromptDialog")
                    && active->text().contains(QStringLiteral("libgnutls28-dev"));
                active->reject();
            }
        });
        enableCheck->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(promptSeen, 3000);

        // WineRuntimeDialog locks editing and disables "Use Bundled Wine" when locked by self-heal
        std::unique_ptr<QDialog> rtDlg(ExeHarborGui::createWineRuntimeDialog());
        auto *pathEdit = rtDlg->findChild<QLineEdit *>();
        auto *useBundled = rtDlg->findChild<QPushButton *>(QStringLiteral("useBundledWineButton"));
        QVERIFY(pathEdit && useBundled);
        QTRY_VERIFY_WITH_TIMEOUT(pathEdit->text() == QStringLiteral("/home/user/wine-11.16-runtime"), 4000);
        QVERIFY(!pathEdit->isEnabled());
        QVERIFY(!useBundled->isEnabled());
    }

    // 2. English locale: zero Chinese residue in both dialogs
    {
        qputenv("EXEHARBOR_LANG", "en_US");
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineSelfHealDialog());
        auto *envLabel = dlg->findChild<QLabel *>(QStringLiteral("selfHealBuildEnvLabel"));
        QVERIFY(envLabel != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(envLabel->text().contains(QStringLiteral("libgnutls28-dev")), 4000);
        assertNoChineseInWidgetTree(dlg.get(), "WineSelfHealDialog-MissingEnv(en_US)");

        std::unique_ptr<QDialog> rtDlg(ExeHarborGui::createWineRuntimeDialog());
        auto *pathEdit = rtDlg->findChild<QLineEdit *>();
        auto *useBundled = rtDlg->findChild<QPushButton *>(QStringLiteral("useBundledWineButton"));
        QVERIFY(pathEdit && useBundled);
        QTRY_VERIFY_WITH_TIMEOUT(pathEdit->text() == QStringLiteral("/home/user/wine-11.16-runtime"), 4000);
        QVERIFY(!pathEdit->isEnabled());
        QVERIFY(!useBundled->isEnabled());
        assertNoChineseInWidgetTree(rtDlg.get(), "WineRuntimeDialog-Locked(en_US)");
    }

    qunsetenv("EXEHARBOR_LANG");
    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::scrollableDialogsPreventClippingAndSupportMouseWheel()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("apps.json"));
    const QString logFile = tmp.filePath(QStringLiteral("calls.log"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());
    qputenv("EXEHARBOR_LANG", "zh_CN");

    auto sendWheelDown = [](QWidget *target) {
        const QPoint globalPt = target->mapToGlobal(QPoint(target->width() / 2, target->height() / 2));
        for (QWidget *w = target; w; w = w->parentWidget()) {
            const QPointF localPos = w->mapFromGlobal(globalPt);
            QWheelEvent ev(localPos, QPointF(globalPt), QPoint(0, 0), QPoint(0, -120),
                           -120, Qt::Vertical, Qt::NoButton, Qt::NoModifier);
            QApplication::sendEvent(w, &ev);
            if (ev.isAccepted())
                break;
        }
        QApplication::processEvents();
    };

    // 1. InstallDialog (exact screenshot scenario): expanding details must activate scroll area
    //    WITHOUT squishing any checkbox or button inside installOptionsCard, and keep bottom buttons visible.
    const QString sampleExe = tmp.filePath(QStringLiteral("ChromeSetup.exe"));
    { QFile f(sampleExe); QVERIFY(f.open(QIODevice::WriteOnly)); f.write("MZ"); }
    {
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createInstallDialog(sampleExe));
        dlg->resize(640, 500);
        dlg->show();
        QApplication::processEvents();
        auto *scroll = dlg->findChild<QScrollArea *>(QStringLiteral("installScrollArea"));
        auto *optionsCard = dlg->findChild<QGroupBox *>(QStringLiteral("installOptionsCard"));
        auto *toggleBtn = dlg->findChild<QPushButton *>(QStringLiteral("toggleInstallDetailsButton"));
        auto *btnBox = dlg->findChild<QDialogButtonBox *>();
        QVERIFY(scroll && optionsCard && toggleBtn && btnBox);

        QTRY_VERIFY_WITH_TIMEOUT(([&btnBox] {
            for (const auto *b : btnBox->findChildren<QPushButton *>()) {
                if (b->text().contains(QStringLiteral("开始安装")) && b->isEnabled())
                    return true;
            }
            return false;
        }()), 4000);

        toggleBtn->click();
        QApplication::processEvents();
        QTest::qWait(50);

        QVERIFY2(scroll->verticalScrollBar()->maximum() > 0,
                 "InstallDialog scroll area must enable scrolling when details expand at compact height");
        QVERIFY2(dlg->rect().contains(btnBox->geometry()),
                 "InstallDialog bottom button box must remain inside dialog rect");
        for (const auto *cb : optionsCard->findChildren<QCheckBox *>()) {
            if (!cb->isHidden()) {
                QVERIFY2(cb->height() >= cb->sizeHint().height(),
                         qPrintable(QStringLiteral("Checkbox '%1' squished: height=%2 hint=%3")
                                    .arg(cb->text()).arg(cb->height()).arg(cb->sizeHint().height())));
            }
        }
        for (const auto *btn : optionsCard->findChildren<QPushButton *>()) {
            if (!btn->isHidden()) {
                QVERIFY2(btn->height() >= btn->sizeHint().height(),
                         qPrintable(QStringLiteral("Option button '%1' squished: height=%2 hint=%3")
                                    .arg(btn->text()).arg(btn->height()).arg(btn->sizeHint().height())));
            }
        }
        scroll->verticalScrollBar()->setValue(0);
        QApplication::processEvents();
        sendWheelDown(optionsCard);
        QVERIFY2(scroll->verticalScrollBar()->value() > 0,
                 "Mouse wheel over InstallDialog options card must scroll installScrollArea");
    }

    // 2. AiTaskDialog: pasting a long API key must NOT jump field width, expanding log must NEVER overlap
    //    rows inside aiConfigCard, scroll area must activate, and unfocused QComboBox must NOT hijack wheel.
    {
        AiTaskDialog aiDlg(sampleExe, backend, nullptr, [](QWidget *) {});
        aiDlg.resize(640, 480);
        aiDlg.show();
        QApplication::processEvents();
        auto *scroll = aiDlg.findChild<QScrollArea *>(QStringLiteral("aiTaskScrollArea"));
        auto *configCard = aiDlg.findChild<QGroupBox *>(QStringLiteral("aiConfigCard"));
        auto *apiKeyEdit = aiDlg.findChild<QLineEdit *>(QStringLiteral("aiApiKeyEdit"));
        auto *toggleLog = aiDlg.findChild<QPushButton *>(QStringLiteral("toggleAiLogButton"));
        auto *combo = aiDlg.findChild<QComboBox *>();
        QVERIFY(scroll && configCard && apiKeyEdit && toggleLog && combo);

        const int widthBeforePaste = apiKeyEdit->width();
        QVERIFY2(qAbs(combo->width() - widthBeforePaste) <= 2,
                 qPrintable(QStringLiteral("Form fields misaligned: combo=%1 key=%2")
                            .arg(combo->width()).arg(widthBeforePaste)));

        // Simulate pasting a very long API key (video scenario)
        apiKeyEdit->setFocus();
        apiKeyEdit->setText(QStringLiteral("sk-") + QString(117, QLatin1Char('a')));
        QApplication::processEvents();
        QCOMPARE(apiKeyEdit->width(), widthBeforePaste);

        // Expand detailed process log (video 00:05 scenario) -> ZERO overlap inside configCard!
        toggleLog->click();
        QApplication::processEvents();
        QTest::qWait(50);
        QVERIFY(scroll->verticalScrollBar()->maximum() > 0);
        QCOMPARE(apiKeyEdit->width(), widthBeforePaste);

        QList<QWidget *> fields;
        for (auto *w : configCard->findChildren<QWidget *>()) {
            if (!w->isHidden()
                    && (qobject_cast<QLineEdit *>(w) || qobject_cast<QComboBox *>(w)
                        || qobject_cast<QCheckBox *>(w) || qobject_cast<QPushButton *>(w))) {
                fields.append(w);
            }
        }
        QVERIFY(fields.size() >= 7);
        for (int i = 0; i < fields.size(); ++i) {
            const QRect r1(fields[i]->mapTo(configCard, QPoint(0, 0)), fields[i]->size());
            QVERIFY2(fields[i]->height() >= fields[i]->sizeHint().height(),
                     qPrintable(QStringLiteral("AiTaskDialog field squished: h=%1 hint=%2")
                                .arg(fields[i]->height()).arg(fields[i]->sizeHint().height())));
            for (int j = i + 1; j < fields.size(); ++j) {
                const QRect r2(fields[j]->mapTo(configCard, QPoint(0, 0)), fields[j]->size());
                QVERIFY2(!r1.intersects(r2),
                         qPrintable(QStringLiteral("AiTaskDialog form widgets overlapped: %1 vs %2")
                                    .arg(QString::fromLatin1(fields[i]->metaObject()->className()),
                                         QString::fromLatin1(fields[j]->metaObject()->className()))));
            }
        }

        scroll->verticalScrollBar()->setValue(0);
        aiDlg.setFocus();
        QApplication::processEvents();
        const int idxBefore = combo->currentIndex();
        sendWheelDown(combo);
        QCOMPARE(combo->currentIndex(), idxBefore);
        QVERIFY2(scroll->verticalScrollBar()->value() > 0,
                 "Mouse wheel over unfocused QComboBox in AiTaskDialog must scroll aiTaskScrollArea");
    }

    // 3. WineSelfHealDialog: compact height activates scroll area & unfocused QSpinBox ignores wheel
    {
        std::unique_ptr<QDialog> dlg(ExeHarborGui::createWineSelfHealDialog());
        dlg->resize(620, 460);
        dlg->show();
        QApplication::processEvents();
        auto *scroll = dlg->findChild<QScrollArea *>(QStringLiteral("selfHealScrollArea"));
        auto *spin = dlg->findChild<QSpinBox *>(QStringLiteral("selfHealMaxIterSpin"));
        auto *btnBox = dlg->findChild<QDialogButtonBox *>();
        QVERIFY(scroll && spin && btnBox);
        QTRY_VERIFY_WITH_TIMEOUT(spin->isEnabled(), 4000);
        QApplication::processEvents();
        QVERIFY(scroll->verticalScrollBar()->maximum() > 0);
        QVERIFY(dlg->rect().contains(btnBox->geometry()));

        scroll->verticalScrollBar()->setValue(0);
        dlg->setFocus();
        QApplication::processEvents();
        const int valBefore = spin->value();
        sendWheelDown(spin);
        QCOMPARE(spin->value(), valBefore);
        QVERIFY2(scroll->verticalScrollBar()->value() > 0,
                 "Mouse wheel over unfocused QSpinBox in WineSelfHealDialog must scroll selfHealScrollArea");
    }

    // 4. PackageDebDialog: compact height activates right form scroll area & keeps bottom buttons visible
    {
        const QJsonArray apps{
            QJsonObject{
                {QStringLiteral("appid"), QStringLiteral("firefox")},
                {QStringLiteral("name"), QStringLiteral("Mozilla Firefox")},
                {QStringLiteral("win_version"), QStringLiteral("win10")},
                {QStringLiteral("arch"), QStringLiteral("x64")},
                {QStringLiteral("container_path"), QStringLiteral("/tmp/win10-x64")},
                {QStringLiteral("entry"), QStringLiteral("/tmp/win10-x64/drive_c/firefox.exe")},
                {QStringLiteral("entry_exists"), true}
            }
        };
        PackageDebDialog pkgDlg(apps, {QStringLiteral("firefox")}, backend);
        pkgDlg.resize(820, 520);
        pkgDlg.show();
        QApplication::processEvents();
        auto *scroll = pkgDlg.findChild<QScrollArea *>(QStringLiteral("packageFormScrollArea"));
        auto *btnBox = pkgDlg.findChild<QDialogButtonBox *>();
        auto *combo = scroll ? scroll->findChild<QComboBox *>() : nullptr;
        QVERIFY(scroll && btnBox && combo);
        QTRY_VERIFY_WITH_TIMEOUT(pkgDlg.buildSpec().value(QStringLiteral("package")).toString() == QStringLiteral("exeharbor-firefox"), 4000);
        QApplication::processEvents();
        QVERIFY(scroll->verticalScrollBar()->maximum() > 0);
        QVERIFY(pkgDlg.rect().contains(btnBox->geometry()));

        scroll->verticalScrollBar()->setValue(0);
        pkgDlg.setFocus();
        QApplication::processEvents();
        const int idxBefore = combo->currentIndex();
        sendWheelDown(combo);
        QCOMPARE(combo->currentIndex(), idxBefore);
        QVERIFY(scroll->verticalScrollBar()->value() > 0);
    }

    // 5. UninstallDialog & WineRuntimeDialog & MainWindow scroll areas present and non-clipping
    {
        const QJsonObject sharedApp{
            {QStringLiteral("appid"), QStringLiteral("alpha")},
            {QStringLiteral("name"), QStringLiteral("Alpha App")},
            {QStringLiteral("win_version"), QStringLiteral("win10")},
            {QStringLiteral("arch"), QStringLiteral("x64")},
            {QStringLiteral("container_path"), QStringLiteral("/tmp/c1")},
            {QStringLiteral("can_purge"), false},
            {QStringLiteral("container_siblings"), QJsonArray{QStringLiteral("AppOne"), QStringLiteral("AppTwo"), QStringLiteral("AppThree"), QStringLiteral("AppFour")}}
        };
        UninstallDialog uDlg(sharedApp);
        uDlg.resize(460, 270);
        uDlg.show();
        QApplication::processEvents();
        auto *uScroll = uDlg.findChild<QScrollArea *>(QStringLiteral("uninstallScrollArea"));
        auto *uBtns = uDlg.findChild<QDialogButtonBox *>();
        QVERIFY(uScroll && uBtns);
        QVERIFY(uDlg.rect().contains(uBtns->geometry()));

        std::unique_ptr<QDialog> rtDlg(ExeHarborGui::createWineRuntimeDialog());
        rtDlg->resize(480, 175);
        rtDlg->show();
        QApplication::processEvents();
        auto *rtScroll = rtDlg->findChild<QScrollArea *>(QStringLiteral("wineRuntimeScrollArea"));
        auto *rtBtns = rtDlg->findChild<QDialogButtonBox *>();
        auto *rtBundled = rtDlg->findChild<QPushButton *>(QStringLiteral("useBundledWineButton"));
        QVERIFY(rtScroll && rtBtns && rtBundled);
        QTRY_VERIFY_WITH_TIMEOUT(rtBundled->isEnabled(), 4000);
        QVERIFY(rtDlg->rect().contains(rtBtns->geometry()));

        writeAppsState(stateFile, QJsonArray{});
        ExeHarborGui::MainWindow mainWin;
        mainWin.setSuppressDialogs(true);
        mainWin.resize(960, 540);
        mainWin.show();
        QApplication::processEvents();
        QVERIFY(mainWin.findChild<QScrollArea *>(QStringLiteral("sidebarScrollArea")) != nullptr);
        QVERIFY(mainWin.findChild<QScrollArea *>(QStringLiteral("emptyStateScrollArea")) != nullptr);
    }

    qunsetenv("EXEHARBOR_LANG");
    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::singleLineInputsRejectNewlinesAndEnterKey()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const QString stateFile = temp.filePath(QStringLiteral("state.json"));
    const QString logFile = temp.filePath(QStringLiteral("backend.log"));
    writeAppsState(stateFile, QJsonArray{});
    const QString backend = writeMockBackend(temp, stateFile, logFile);
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());
    const QString sampleExe = temp.filePath(QStringLiteral("sample.exe"));
    QFile f(sampleExe);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("MZ");
    f.close();

    // 1. AiTaskDialog API key & model inputs strip CR/LF/LineSeparator and ignore Return/Enter keys
    {
        AiTaskDialog aiDlg(sampleExe, backend, nullptr, [](QWidget *) {});
        aiDlg.resize(640, 480);
        aiDlg.show();
        QApplication::processEvents();
        auto *apiKeyEdit = aiDlg.findChild<QLineEdit *>(QStringLiteral("aiApiKeyEdit"));
        QVERIFY(apiKeyEdit != nullptr);
        const int singleLineHeight = apiKeyEdit->height();
        const int singleLineWidth = apiKeyEdit->width();

        apiKeyEdit->setFocus();
        apiKeyEdit->setText(QStringLiteral("sk-live-abc123\r\nsecond-line\n")
                            + QChar(QChar::LineSeparator) + QStringLiteral("tail"));
        QApplication::processEvents();
        QCOMPARE(apiKeyEdit->text(), QStringLiteral("sk-live-abc123second-linetail"));
        QVERIFY(!apiKeyEdit->text().contains(QLatin1Char('\n')));
        QVERIFY(!apiKeyEdit->text().contains(QLatin1Char('\r')));
        QCOMPARE(apiKeyEdit->height(), singleLineHeight);
        QCOMPARE(apiKeyEdit->width(), singleLineWidth);

        // Sending Return and Enter keys must neither insert newlines nor close the dialog
        QTest::keyClick(apiKeyEdit, Qt::Key_Return);
        QTest::keyClick(apiKeyEdit, Qt::Key_Enter);
        QApplication::processEvents();
        QVERIFY(aiDlg.isVisible());
        QCOMPARE(apiKeyEdit->text(), QStringLiteral("sk-live-abc123second-linetail"));
        QCOMPARE(apiKeyEdit->height(), singleLineHeight);
    }

    // 2. MainWindow search input replaces pasted line breaks with spaces and ignores Return/Enter
    {
        ExeHarborGui::MainWindow mainWin;
        mainWin.setSuppressDialogs(true);
        mainWin.resize(960, 540);
        mainWin.show();
        QApplication::processEvents();
        QLineEdit *search = mainWin.searchInput();
        QVERIFY(search != nullptr);
        search->setFocus();
        search->setText(QStringLiteral("Firefox\r\nBrowser\n"));
        QApplication::processEvents();
        QCOMPARE(search->text(), QStringLiteral("Firefox Browser "));
        QTest::keyClick(search, Qt::Key_Return);
        QApplication::processEvents();
        QVERIFY(!search->text().contains(QLatin1Char('\n')));
    }

    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::apiKeyManagerSupportsMainstreamProvidersAndAiDialogHasNoDeleteButton()
{
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const QString stateFile = temp.filePath(QStringLiteral("state.json"));
    const QString logFile = temp.filePath(QStringLiteral("backend.log"));
    writeAppsState(stateFile, QJsonArray{});
    const QString backend = writeMockBackend(temp, stateFile, logFile);
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());
    const QString sampleExe = temp.filePath(QStringLiteral("sample.exe"));
    QFile f(sampleExe);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("MZ");
    f.close();

    // 1. AiTaskDialog MUST NOT contain any '删除已保存的 Key' / 'Forget Saved Key' button
    //    and MUST offer all mainstream providers (DeepSeek, GLM, Qwen, Hunyuan, OpenAI, Gemini, Kimi, Custom, Ollama).
    {
        qputenv("EXEHARBOR_LANG", "zh_CN");
        AiTaskDialog aiDlg(sampleExe, backend, nullptr, [](QWidget *) {});
        aiDlg.resize(640, 480);
        aiDlg.show();
        QApplication::processEvents();
        for (const auto *btn : aiDlg.findChildren<QPushButton *>()) {
            QVERIFY2(!btn->text().contains(QStringLiteral("删除已保存的 Key"))
                     && !btn->text().contains(QStringLiteral("Forget Saved Key")),
                     qPrintable(QStringLiteral("Unexpected delete-key button in AiTaskDialog: ") + btn->text()));
        }
        auto *providerCombo = aiDlg.findChild<QComboBox *>(QStringLiteral("aiProviderCombo"));
        auto *baseUrlEdit = aiDlg.findChild<QLineEdit *>(QStringLiteral("aiBaseUrlEdit"));
        QVERIFY(providerCombo && baseUrlEdit);
        for (const QString &pid : {QStringLiteral("deepseek"), QStringLiteral("glm"), QStringLiteral("qwen"),
                                   QStringLiteral("hunyuan"), QStringLiteral("openai"), QStringLiteral("gemini"),
                                   QStringLiteral("moonshot"), QStringLiteral("custom"), QStringLiteral("ollama")}) {
            QVERIFY2(providerCombo->findData(pid) >= 0, qPrintable(QStringLiteral("Missing provider in AiTaskDialog: ") + pid));
        }
        QVERIFY(baseUrlEdit->isHidden());
        providerCombo->setCurrentIndex(providerCombo->findData(QStringLiteral("custom")));
        QApplication::processEvents();
        QVERIFY(!baseUrlEdit->isHidden());
        providerCombo->setCurrentIndex(providerCombo->findData(QStringLiteral("glm")));
        QApplication::processEvents();
        QVERIFY(baseUrlEdit->isHidden());
    }

    // 2. Settings -> API Key Management dialog supports adding, saving, setting default, and deleting mainstream keys
    {
        qputenv("EXEHARBOR_LANG", "zh_CN");
        std::unique_ptr<QDialog> mgr(ExeHarborGui::createKeyRotationDialog());
        mgr->resize(660, 620);
        mgr->show();
        QApplication::processEvents();
        auto *table = mgr->findChild<QTableWidget *>(QStringLiteral("aiKeyTable"));
        auto *providerCombo = mgr->findChild<QComboBox *>(QStringLiteral("apiMgrProviderCombo"));
        auto *modelEdit = mgr->findChild<QLineEdit *>(QStringLiteral("apiMgrModelEdit"));
        auto *keyEdit = mgr->findChild<QLineEdit *>(QStringLiteral("apiMgrKeyEdit"));
        auto *saveBtn = mgr->findChild<QPushButton *>(QStringLiteral("apiMgrSaveKeyBtn"));
        auto *delBtn = mgr->findChild<QPushButton *>(QStringLiteral("apiMgrDeleteKeyBtn"));
        QVERIFY(table && providerCombo && modelEdit && keyEdit && saveBtn && delBtn);
        QTRY_VERIFY_WITH_TIMEOUT(providerCombo->isEnabled(), 4000);
        QCOMPARE(table->rowCount(), 8);

        // Select GLM, enter key with trailing newline (must strip newline!), save -> delete button enables
        providerCombo->setCurrentIndex(providerCombo->findData(QStringLiteral("glm")));
        QApplication::processEvents();
        QVERIFY(!delBtn->isEnabled());
        modelEdit->setText(QStringLiteral("glm-4-plus"));
        keyEdit->setText(QStringLiteral("a1b2c3d4.secretkey9876\r\n"));
        QApplication::processEvents();
        QCOMPARE(keyEdit->text(), QStringLiteral("a1b2c3d4.secretkey9876"));
        QVERIFY(saveBtn->isEnabled());
        saveBtn->click();
        QTRY_VERIFY_WITH_TIMEOUT(delBtn->isEnabled(), 4000);
        QVERIFY(table->item(1, 2)->text().contains(QStringLiteral("已保存")));

        // Delete GLM key -> delete button disables and status returns to 未配置
        delBtn->click();
        QTRY_VERIFY_WITH_TIMEOUT(!delBtn->isEnabled() && providerCombo->isEnabled(), 4000);
        QVERIFY(table->item(1, 2)->text().contains(QStringLiteral("未配置")));
    }

    // 3. English locale renders ZERO Chinese residue in both dialogs
    {
        qputenv("EXEHARBOR_LANG", "en_US");
        std::unique_ptr<QDialog> mgrEn(ExeHarborGui::createKeyRotationDialog());
        mgrEn->show();
        auto *comboEn = mgrEn->findChild<QComboBox *>(QStringLiteral("apiMgrProviderCombo"));
        QVERIFY(comboEn != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(comboEn->isEnabled(), 4000);
        assertNoChineseInWidgetTree(mgrEn.get(), "ApiKeyManagerDialog(en_US)");

        AiTaskDialog aiEn(sampleExe, backend, nullptr, [](QWidget *) {});
        aiEn.show();
        QApplication::processEvents();
        QTest::qWait(80);
        assertNoChineseInWidgetTree(&aiEn, "AiTaskDialog-MultiProvider(en_US)");
    }

    qunsetenv("EXEHARBOR_LANG");
    qunsetenv("EXEHARBOR_BACKEND");
}

void GuiTest::debManagedAppDisplaysVersionBadgeAndUninstallDialog()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString stateFile = tmp.filePath(QStringLiteral("state.json"));
    const QString logFile = tmp.filePath(QStringLiteral("log.txt"));
    const QString backend = writeMockBackend(tmp, stateFile, logFile, 0);
    QVERIFY(!backend.isEmpty());
    qputenv("EXEHARBOR_BACKEND", backend.toUtf8());

    const QJsonObject debApp{
        {QStringLiteral("appid"), QStringLiteral("deb-notepad-demo-notepad-demo")},
        {QStringLiteral("name"), QStringLiteral("NotePad Demo")},
        {QStringLiteral("source_kind"), QStringLiteral("deb")},
        {QStringLiteral("deb_package"), QStringLiteral("notepad-demo")},
        {QStringLiteral("deb_version"), QStringLiteral("5.2.1-1exeharbor1")},
        {QStringLiteral("deb_upstream_version"), QStringLiteral("5.2.1")},
        {QStringLiteral("deb_wine_version"), QStringLiteral("wine-11.16")},
        {QStringLiteral("deb_manifest"), QStringLiteral("/usr/share/exeharbor/packages/notepad-demo.yaml")},
        {QStringLiteral("deb_container_version_stamp"), QStringLiteral("notepad-demo:5.2.1-1exeharbor1")},
        {QStringLiteral("win_version"), QStringLiteral("win10")},
        {QStringLiteral("arch"), QStringLiteral("x64")},
        {QStringLiteral("container_path"), QStringLiteral("/opt/exeharbor-apps/notepad-demo/containers/c1-win10-x64")},
        {QStringLiteral("entry"), QStringLiteral("/opt/exeharbor-apps/notepad-demo/containers/c1-win10-x64/drive_c/Program Files/NotePadDemo/notepaddemo.exe")},
        {QStringLiteral("install_dir"), QStringLiteral("/opt/exeharbor-apps/notepad-demo/containers/c1-win10-x64/drive_c/Program Files/NotePadDemo")},
        {QStringLiteral("entry_exists"), true},
        {QStringLiteral("app_running"), false},
        {QStringLiteral("container_running"), false},
        {QStringLiteral("can_purge"), true},
        {QStringLiteral("app_type"), QStringLiteral("gui")},
        {QStringLiteral("container_siblings"), QJsonArray{}},
    };
    writeAppsState(stateFile, QJsonArray{debApp});

    ExeHarborGui::MainWindow win;
    win.setSuppressDialogs(true);
    win.show();
    win.refresh();
    QTRY_COMPARE_WITH_TIMEOUT(win.appTable()->rowCount(), 1, 4000);
    QCOMPARE(win.appTable()->item(0, 0)->text(), QStringLiteral("NotePad Demo"));
    QCOMPARE(win.appTable()->item(0, 1)->text(), QStringLiteral("DEB v5.2.1-1exeharbor1 · win10-x64"));
    const QString tip = win.appTable()->item(0, 0)->toolTip();
    QVERIFY(tip.contains(QStringLiteral("notepad-demo")));
    QVERIFY(tip.contains(QStringLiteral("5.2.1")));
    QVERIFY(tip.contains(QStringLiteral("wine-11.16")));
    QVERIFY(tip.contains(QStringLiteral("/usr/share/exeharbor/packages/notepad-demo.yaml")));

    // Single-app DEB UninstallDialog
    {
        UninstallDialog dlg(debApp);
        QVERIFY(dlg.purgeCheckBox()->isEnabled());
        QVERIFY(dlg.purgeCheckBox()->text().contains(QStringLiteral("dpkg --purge")));
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("notepad-demo")));
    }

    // Multi-app DEB UninstallDialog clearly explains whole-package removal
    {
        QJsonObject multiDeb = debApp;
        multiDeb[QStringLiteral("container_siblings")] = QJsonArray{QStringLiteral("Excel Demo"), QStringLiteral("PPT Demo")};
        UninstallDialog dlg(multiDeb);
        QVERIFY(dlg.purgeCheckBox()->isEnabled());
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("Excel Demo")));
        QVERIFY(dlg.reasonLabel()->text().contains(QStringLiteral("notepad-demo")));
    }
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    ExeHarborTheme::apply(app);
    GuiTest tc;
    return QTest::qExec(&tc, argc, argv);
}
#include "tst_gui.moc"
