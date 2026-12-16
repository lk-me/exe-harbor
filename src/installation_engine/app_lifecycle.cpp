#include "install_internal.h"
#include "analysis.h"
#include "browserreadiness.h"
#include "dependency_installer.h"
#include "failuretaxonomy.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "readiness.h"
#include "recipe.h"
#include "registry_records.h"
#include "remote.h"
#include "trial_observer.h"
#include "wineruntime.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHash>
#include <QSet>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QThread>
#include <algorithm>
#include <signal.h>

namespace ExeHarbor {

QJsonObject findApp(Database &db, const QString &key, bool exact)
{
    const auto app = db.one("SELECT * FROM apps WHERE appid=?",{key});
    if (!app.isEmpty() || exact)
        return app;
    const auto matches = db.all("SELECT * FROM apps WHERE name=? COLLATE NOCASE OR instr(lower(appid),lower(?))=1 "
                                "ORDER BY id LIMIT 2",{key,key});
    return matches.size()==1 ? matches.first().toObject() : QJsonObject{};
}


QJsonObject Lifecycle::installedProof(const QString &appid,bool requireLogin)
{
    const auto record=db.one("SELECT a.entry,a.name,a.exe_sha256,c.path,c.wine_version FROM apps a JOIN containers c "
                             "ON c.id=a.container_id WHERE a.appid=?",{appid});
    if (wine.isEmpty() || record["wine_version"]!=wine)
        return {};
    const auto previous=db.one("SELECT detail_json FROM audit AS w WHERE action='app.window' AND target=? AND result='ok' "
                               "AND NOT EXISTS (SELECT 1 FROM audit WHERE target=w.target AND id>w.id "
                               "AND action='app.launch_verify' AND result='failed') ORDER BY id DESC LIMIT 1",{appid});
    if (previous.isEmpty())
        return {};
    const auto detail=parseJson(value(previous,"detail_json").toUtf8()).toObject();
    const auto proof=detail["readiness"].toObject();
    if ((proof["mode"]=="main" || proof["mode"]=="login") && !stableWindowProof(proof)) return {};
    if (!blockingWindowReason(proof["window"].toObject(),value(record,"entry")).isEmpty()) return {};
    if (proof["mode"]=="login" && !loginProof(proof)) return {};
    if (proof["mode"]=="main" && (informationWindow(proof["window"].toObject()) || installerWindow(proof["window"].toObject())))
        return {};
    if (detail["entry"]!=record["entry"]
            || (proof["mode"]!="login" && (requireLogin || (proof["mode"]!="main" && !consoleProof(proof) && !backgroundProof(proof)))))
        return {};
    const auto path=value(record,"entry");
    if (!QFileInfo(path).isFile() || bundledHelperEntry(path,value(record,"name")) || installerCachePath(QDir(value(record,"path")).relativeFilePath(path)))
        return {};
    if (proof.contains("java_jar_sha256")) {
        const auto jar=javaGuiJar(path);
        if (jar.isEmpty() || sha256(jar)!=proof["java_jar_sha256"].toString()) return {};
    }
    const auto runtimeIdentity = wineProofRuntimeIdentity(value(record,"path"));
    const bool acceptedProof = detail["formal_verification_skipped"] != true || detail["preinstall_verified"] == true;
    if (runtimeIdentity.isEmpty() || detail["wine_runtime_identity"] != runtimeIdentity
            || !acceptedProof || value(detail,"entry_sha256").isEmpty())
        return {};
    return detail["entry_sha256"] == sha256(path) ? proof : QJsonObject{};
}

QJsonObject Lifecycle::verifyLaunch(const QString &appid,bool requireLogin,bool serviceOnly,bool presentBrowser)
{
    const auto app=findApp(db,appid,true);
    if (app.isEmpty())
        throw Error(QStringLiteral("找不到此桌面图标对应的已安装程序。"));
    ScopedWineRuntimeOverride runtimeOverrideGuard(validatedWineOverlayDir(paths, value(app, "wine_runtime_override")));
    const auto container=db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
    FileLock lock(applicationLockPath(paths,value(container,"appid")),false);
    const auto prefix=validatedPrefix(paths,container);
    lock.trackManagedPrefix(prefix);
    const auto entry=drivePath(prefix,value(app,"entry"));
    if (!QFileInfo(entry).isFile() || bundledHelperEntry(entry,value(app,"name")) || installerCachePath(QDir(prefix).relativeFilePath(entry)))
        throw Error(QStringLiteral("程序入口已丢失或无效。"));
    const auto previous=db.one("SELECT detail_json FROM audit WHERE action='app.window' AND target=? ORDER BY id DESC LIMIT 1",
                              {appid});
    const auto detail=previous.isEmpty()?QJsonObject{}:parseJson(value(previous,"detail_json").toUtf8()).toObject();
    const bool login=requireLogin || detail["readiness"].toObject()["mode"]=="login";
    try {
        QJsonObject evidence;
        const auto arch=value(container,"arch");
        if (serviceOnly) {
            evidence=inspectBackground(entry,arch,wineEnv(prefix,arch),true);
            if (!targetProof(DetectService,evidence)) {
                if (!evidence.contains("reason")) evidence["reason"]="service_evidence_missing";
                throw Error(QStringLiteral("未核实已安装入口拥有正在运行的服务。"),1,evidence);
            }
        } else if (!login) {
            const auto hash=value(app,"exe_sha256");
            if (presentBrowser) {
                auto confirmed=detail["readiness"].toObject();
                if (!confirmed.contains("browser_route")) {
                    const auto observed=db.one("SELECT detail_json FROM audit WHERE action='app.launch_verify' "
                        "AND target=? AND result='ok' AND created_at>=? AND json_extract(detail_json,'$.window_observed')=1 "
                        "AND json_extract(detail_json,'$.browser_route.kind')='publisher_setup' ORDER BY id DESC LIMIT 1",
                        {appid,field(app,"installed_at")});
                    if (!observed.isEmpty())
                        confirmed=parseJson(value(observed,"detail_json").toUtf8()).toObject();
                }
                if (confirmed.contains("browser_route") && stableWindowProof(confirmed)) {
                    const auto route=publisherBrowser(paths,hash,entry,prefix,arch,20000,false);
                    if (route.contains("reason"))
                        throw Error(QStringLiteral("未核实本机产品服务。"),1,route);
                    if (!route.isEmpty() && sameBrowserRoute(confirmed,route)) {
                        db.audit("app.launch",appid,route);
                        return route;
                    }
                }
            }
            evidence=publisherBrowser(paths,hash,entry,prefix,arch,45000);
            if (evidence.contains("reason"))
                throw Error(QStringLiteral("未核实产品的浏览器界面。"),1,evidence);
            QByteArray diagnostics;
            if (evidence.isEmpty())
                evidence=observeConsole(entry,wineEnv(prefix,arch),{},&diagnostics,hash);
            if (evidence.isEmpty() && !diagnostics.isEmpty())
                appendLog(paths,"launch.log",diagnostics);
            if (evidence.value("reason")=="windows_java_runtime_missing")
                throw Error(QStringLiteral("Java 产品启动脚本报告找不到 Windows Java 运行时。"),1,evidence);
            if (consoleProof(detail["readiness"].toObject()) && !consoleProof(evidence))
                throw Error(QStringLiteral("命令行程序未通过启动验证。"));
        }
        if (evidence.isEmpty()) {
            const auto last=db.one("SELECT result FROM audit WHERE action='app.launch_verify' AND target=? ORDER BY id DESC LIMIT 1",{appid});
            // A failed launch can leave a dependency dialog owned by the application's process.
            try {
                evidence=verifyDetectedWindow(paths,entry,prefix,arch,login?QStringLiteral("login"):QString{},last["result"]!="failed",
                                              {},value(app,"exe_sha256"));
            } catch (const Error &blankErr) {
                if (blankErr.evidence.value("reason") != "blank_window")
                    throw;
                // Generic no-3D / VM software-rendering fallback when a GUI window renders blank on first probe.
                command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                QJsonObject softRecipe{
                    {"env_vars", QJsonObject{
                        {"LIBGL_ALWAYS_SOFTWARE", "1"},
                        {"ELECTRON_DISABLE_GPU", "1"},
                        {"QT_OPENGL", "software"},
                        {"QT_QUICK_BACKEND", "software"}
                    }},
                    {"renderer", "gdi"}
                };
                const QDir appDir(QFileInfo(entry).absolutePath());
                if (QFileInfo::exists(appDir.filePath("chrome_elf.dll"))
                        || QFileInfo::exists(appDir.filePath("libcef.dll"))
                        || QFileInfo::exists(appDir.filePath("resources/app.asar"))) {
                    softRecipe["launch_args"] = QJsonArray{"--disable-gpu", "--disable-gpu-compositing", "--no-sandbox"};
                }
                evidence = verifyDetectedWindow(paths, entry, prefix, arch, login?QStringLiteral("login"):QString{},
                                                false, {}, value(app, "exe_sha256"), softRecipe, 30000);
                evidence["auto_software_recipe"] = softRecipe;
            }
        }
        db.audit("app.launch_verify",appid,evidence);
        const auto runtimeIdentity = wineProofRuntimeIdentity(prefix);
        if (!runtimeIdentity.isEmpty() && targetProof(login ? DetectLogin : serviceOnly ? DetectService : DetectWindow, evidence))
            db.audit("app.window", appid, {{"entry", entry}, {"container", prefix}, {"entry_sha256", sha256(entry)},
                     {"readiness", evidence}, {"wine_runtime", wineRuntimeDirectory(prefix)}, {"wine_runtime_identity", runtimeIdentity}});
        return evidence;
    } catch (const Error &error) {
        auto detail=error.evidence;
        detail.insert("error",QString::fromUtf8(error.what()));
        db.audit("app.launch_verify",appid,detail,"failed");
        throw;
    }
}

int Lifecycle::runConsole(const QString &appid,const QStringList &arguments)
{
    const auto app=findApp(db,appid,true);
    if (app.isEmpty())
        throw Error(QStringLiteral("找不到此桌面图标对应的已安装程序。"));
    ScopedWineRuntimeOverride runtimeOverrideGuard(validatedWineOverlayDir(paths, value(app, "wine_runtime_override")));
    const auto container=db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
    QProcess process;
    QString entry;
    {
        const FileLock lock(applicationLockPath(paths,value(container,"appid")),false);
        const auto current=findApp(db,appid,true);
        if (current["id"]!=app["id"] || current["container_id"]!=app["container_id"] || current["entry"]!=app["entry"])
            throw Error(QStringLiteral("程序记录发生变化，请刷新列表。"));
        const auto prefix=validatedPrefix(paths,container);
        entry=drivePath(prefix,value(app,"entry"));
        if (!isConsoleExecutable(entry) && !javaConsoleLauncher(entry))
            throw Error(QStringLiteral("命令行程序入口已丢失或无效。"));
        const auto environment=wineEnv(prefix,value(container,"arch"));
        const auto hash=value(app,"exe_sha256");
        const auto bootstrap=installerCacheFor(hash,"console-bootstrap-cache");
        if (!bootstrap.isEmpty() && !cachedOfflineRuntime(bootstrap).isEmpty()
                && !consoleProof(observeConsole(entry,environment,"--version",nullptr,hash)))
            throw Error(QStringLiteral("离线命令行引导未通过产品版本验证。"),1,{{"reason","console_bootstrap_unverified"}});
        process.setProcessEnvironment(environment);
        process.setWorkingDirectory(QFileInfo(entry).absolutePath());
        process.setInputChannelMode(QProcess::ForwardedInputChannel);
        process.setProcessChannelMode(QProcess::ForwardedChannels);
        // Trigger container auto-start services before launching this app inside the container.
        {
            const auto autoServices = db.all(
                "SELECT * FROM apps WHERE container_id=? AND app_type='service' AND COALESCE(autostart_with_container,0)=1 AND appid<>?",
                {field(container, "id"), appid});
            if (!autoServices.isEmpty()) {
                const auto activeProcs = runningProcessesInPrefix(prefix);
                for (const auto &svcVal : autoServices) {
                    const auto svc = svcVal.toObject();
                    const auto svcId = value(svc, "appid");
                    const auto svcEntry = relocateDriveSubpath(prefix, value(svc, "entry"));
                    const auto svcDir = relocateDriveSubpath(prefix, value(svc, "install_dir"));
                    if (isAppRunningInPrefix(activeProcs, prefix, svcEntry, svcDir))
                        continue;
                    try {
                        const auto prevProof = db.one("SELECT detail_json FROM audit WHERE target=? AND result='ok' "
                                                      "AND action IN ('app.window','app.launch_verify') ORDER BY id DESC LIMIT 1", {svcId});
                        auto svcProof = QJsonDocument::fromJson(value(prevProof, "detail_json").toUtf8()).object();
                        if (svcProof["readiness"].isObject())
                            svcProof = svcProof["readiness"].toObject();
                        const QString svcName = value(svcProof, "service").trimmed();
                        if (backgroundProof(svcProof) && svcProof["registration"] == "service" && !svcName.isEmpty()) {
                            detached(paths, wineTool("wine", prefix),
                                     {QStringLiteral(R"(C:\windows\system32\net.exe)"), QStringLiteral("start"), svcName},
                                     "service-autostart.log", environment);
                        } else if (!svcEntry.isEmpty() && QFileInfo(drivePath(prefix, svcEntry)).isFile()) {
                            const auto svcProgram = drivePath(prefix, svcEntry);
                            detached(paths, wineTool("wine", prefix), entryArguments(prefix, svcProgram),
                                     "service-autostart.log", environment, QFileInfo(svcProgram).absolutePath());
                        }
                        db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appid}});
                    } catch (const Error &e) {
                        db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appid},
                                                            {"error", QString::fromUtf8(e.what())}}, "failed");
                    }
                }
            }
        }
        process.start(wineTool("wine",prefix),entryArguments(prefix,entry,arguments));
        if (!process.waitForStarted(5000))
            throw Error(QStringLiteral("无法启动命令行程序。%1").arg(process.errorString()));
        db.audit("app.launch",entry,{{"mode","console"}});
    }
    if ((process.state()!=QProcess::NotRunning && !process.waitForFinished(-1))
            || process.exitStatus()!=QProcess::NormalExit)
        throw Error(QStringLiteral("命令行程序异常结束。"));
    return process.exitCode();
}

int Lifecycle::repairShortcuts()
{
    int repaired=0;
    QSet<QString> upgradedPrefixes;
    for (const auto &item : db.all("SELECT * FROM apps")) {
        const auto app=item.toObject();
        const auto container=db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
        const auto id=value(app,"appid");
        if (!safeComponent(id) || container.isEmpty())
            continue;
        const auto prefix = validatedPrefix(paths, container);
        const auto entry=drivePath(prefix,value(app,"entry"));
        if (!QFileInfo(entry).isFile())
            continue;
        if (!upgradedPrefixes.contains(prefix)) {
            upgradedPrefixes.insert(prefix);
            if (QFileInfo(prefix + QStringLiteral("/drive_c/windows/Fonts")).isDir()
                    && !QFileInfo(prefix + QStringLiteral("/.exeharbor-fonts-seeded-v4")).isFile()) {
                try { seedPrefixFonts(prefix, value(container, "arch"), true); } catch (const Error &) {}
            }
        }
        const QString installDir = relocateDriveSubpath(prefix, value(app, "install_dir"));
        const QString resolvedName = resolveInstalledAppDisplayName(prefix, installDir, entry, value(app, "name"));
        const QString finalName = resolvedName.isEmpty() ? value(app, "name") : resolvedName;
        const QString newDesktop = appShortcut(paths, id, finalName, entry, consoleProof(installedProof(id, false)),
                                               value(app, "exe_sha256"));
        const QString oldDesktop = value(app, "desktop_file");
        if (!oldDesktop.isEmpty() && oldDesktop != newDesktop && !QFileInfo(oldDesktop).isSymLink()) {
            const QString oldParent = QFileInfo(oldDesktop).absolutePath();
            if ((oldParent == absolutePath(paths.applications()) || oldParent == absolutePath(paths.desktop()))
                    && oldDesktop.endsWith(QStringLiteral(".desktop"))) {
                const QString oldBase = QFileInfo(oldDesktop).fileName();
                const QString newBase = QFileInfo(newDesktop).fileName();
                if (oldBase != newBase) {
                    QFile::remove(paths.applications() + QLatin1Char('/') + oldBase);
                    QFile::remove(paths.desktop() + QLatin1Char('/') + oldBase);
                }
            }
        }
        db.query("UPDATE apps SET name=?, desktop_file=? WHERE id=?",
                 {finalName, newDesktop, field(app, "id")});
        ++repaired;
    }
    return repaired;
}

QJsonArray Lifecycle::list(bool status)
{
    const auto apps = db.all("SELECT * FROM apps ORDER BY name COLLATE NOCASE,appid");
    if (!status)
        return apps;
    QHash<QString, bool> prefixHealthyCache;
    QHash<QString, bool> prefixRunningCache;
    QHash<QString, QList<PrefixProcess>> prefixProcsCache;
    QJsonArray result;
    for (const auto &item : apps) {
        auto app = item.toObject();
        const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
        app["container_path"] = QString{};
        const auto icon=paths.root+"/apps/"+value(app,"appid")+"/icon.png";
        if (safeComponent(value(app,"appid")) && QFileInfo(icon).isFile()) app["icon"]=icon;
        bool hasDesktopShortcut = false;
        const QString regDesktop = value(app, "desktop_file");
        if (!regDesktop.isEmpty()) {
            const QString regBase = QFileInfo(regDesktop).fileName();
            if (!regBase.isEmpty() && !regBase.contains(QLatin1Char('/')) && !regBase.contains(QLatin1Char('\\')))
                hasDesktopShortcut = QFileInfo(paths.desktop() + QLatin1Char('/') + regBase).isFile();
        }
        if (!hasDesktopShortcut && safeComponent(value(app, "appid"))) {
            hasDesktopShortcut = QFileInfo(paths.desktop() + QStringLiteral("/exe-manager-")
                                           + value(app, "appid") + QStringLiteral(".desktop")).isFile();
        }
        app["desktop_shortcut_exists"] = hasDesktopShortcut;
        app["autostart_with_container"] = app.value(QStringLiteral("autostart_with_container")).toInt() != 0;
        app["container_running"] = QJsonValue::Null;
        app["app_running"] = QJsonValue::Null;
        app["can_purge"] = false;
        app["entry_exists"] = false;
        app["container_app_count"] = 0;
        app["container_siblings"] = QJsonArray{};
        app["container_has_components"] = false;
        try {
            const auto prefix = validatedPrefix(paths,container);
            // Auto-heal migrated container & app paths when DB was transferred from another user home.
            if (absolutePath(value(container, "path")) != prefix) {
                try {
                    db.query("UPDATE containers SET path=? WHERE id=?", {prefix, field(container, "id")});
                } catch (const Error &) {}
            }
            const auto origEntry = value(app, "entry");
            const auto origDir = value(app, "install_dir");
            const auto healedEntry = relocateDriveSubpath(prefix, origEntry);
            const auto healedDir = relocateDriveSubpath(prefix, origDir);
            if (healedEntry != origEntry || healedDir != origDir) {
                app["entry"] = healedEntry;
                app["install_dir"] = healedDir;
                if (QFileInfo(healedEntry).isFile() || QFileInfo(healedDir).isDir()) {
                    try {
                        db.query("UPDATE apps SET entry=?, install_dir=? WHERE appid=?",
                                 {healedEntry, healedDir, value(app, "appid")});
                    } catch (const Error &) {}
                }
            }
            app["container_path"] = prefix;
            app["win_version"] = container["win_version"];
            app["arch"] = container["arch"];
            app["entry_exists"] = !healedEntry.isEmpty() && QFileInfo(healedEntry).isFile();

            const auto containerApps = db.all("SELECT appid, name, entry, install_dir FROM apps WHERE container_id=?",{field(container,"id")});
            QJsonArray siblings;
            QSet<QString> peerEntryRels;
            QSet<QString> peerDirRels;
            for (const auto &ca : containerApps) {
                const auto obj = ca.toObject();
                if (value(obj, "appid") != value(app, "appid")) {
                    siblings.append(value(obj, "name"));
                    const QString peerEntry = relocateDriveSubpath(prefix, value(obj, "entry"));
                    const QString peerRel = driveCRelativeLower(prefix, peerEntry);
                    if (!peerRel.isEmpty())
                        peerEntryRels.insert(peerRel);
                    const QString peerDir = specificAppDirRelLower(prefix, relocateDriveSubpath(prefix, value(obj, "install_dir")));
                    if (!peerDir.isEmpty())
                        peerDirRels.insert(peerDir);
                }
            }

            if (!prefixHealthyCache.contains(prefix))
                prefixHealthyCache.insert(prefix, healthy(prefix));
            if (prefixHealthyCache.value(prefix)) {
                if (!prefixRunningCache.contains(prefix))
                    prefixRunningCache.insert(prefix, running(prefix, value(container, "arch")));
                if (!prefixProcsCache.contains(prefix))
                    prefixProcsCache.insert(prefix, runningProcessesInPrefix(prefix));
                app["container_running"] = prefixRunningCache.value(prefix);
                app["app_running"] = isAppRunningInPrefix(prefixProcsCache.value(prefix), prefix,
                                                          healedEntry, healedDir, peerEntryRels, peerDirRels);
            }
            const bool hasComponents = !db.one(
                "SELECT 1 FROM local_components WHERE container_id=? LIMIT 1",{field(container,"id")}).isEmpty();
            app["container_app_count"] = containerApps.size();
            app["container_siblings"] = siblings;
            app["container_has_components"] = hasComponents;
            app["can_purge"] = containerApps.size() == 1 && !hasComponents;
            const auto patchRow = db.one("SELECT id, patch_path, summary FROM wine_self_heal_patches WHERE sha256=? ORDER BY id DESC LIMIT 1",
                                         {value(app, "exe_sha256")});
            app["has_self_heal_patch"] = !patchRow.isEmpty();
            if (!patchRow.isEmpty()) {
                app["self_heal_patch_id"] = patchRow["id"];
                app["self_heal_patch_path"] = patchRow["patch_path"];
                app["self_heal_patch_summary"] = patchRow["summary"];
            }
        } catch (const Error &) {}
        result.append(app);
    }
    return result;
}

QJsonObject Lifecycle::manage(const QString &operation, const QString &key, bool option, int pid, const QString &image)
{
    const auto stopRecord = [&](const QJsonObject &container,bool priority=false) {
        const auto owner = value(container,"appid");
        try {
            const auto prefix = validatedPrefix(paths,container);
            const auto lockPath=applicationLockPath(paths,owner);
            const auto token=priority?FileLock::requestManagedStop(lockPath,prefix):QString{};
            if (!token.isEmpty()) {
                QElapsedTimer wait;
                wait.start();
                while (wait.elapsed()<12000 && FileLock::managedTaskActive(lockPath,token))
                    QThread::msleep(100);
            }
            stop(validatedPrefix(paths,container),value(container,"arch"));
            db.audit("container.stop",owner,{{"path",prefix},{"task_cancel_requested",!token.isEmpty()},
                                            {"task_cancel_pending",!token.isEmpty() && FileLock::managedTaskActive(lockPath,token)}});
        } catch (const Error &error) {
            db.audit("container.stop",owner,{{"error",QString::fromUtf8(error.what())}},"failed");
            throw;
        }
    };
    if (operation == "stop-all") {
        QStringList errors;
        for (const auto &item : db.all("SELECT * FROM containers")) {
            const auto container = item.toObject();
            try {
                stopRecord(container,true);
            } catch (const Error &error) { errors.append(QString::fromUtf8(error.what())); }
        }
        db.audit("container.stop_all",{},{{"errors",jsonArray(errors)}},errors.isEmpty()?"ok":"failed");
        if (!errors.isEmpty())
            throw Error(errors.join('\n'));
        return {};
    }

    const auto found = findApp(db,key,operation!="run" && operation!="open" ? true : option);
    if (found.isEmpty())
        throw Error(bi("未找到已安装程序 %1。", "Installed application not found: %1.").arg(key));
    const auto appId = value(found,"appid");
    const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(found,"container_id")});
    if (operation=="stop") {
        stopRecord(container,true);
        return {};
    }
    const auto owner = container.isEmpty() ? appId : value(container,"appid");
    std::optional<FileLock> lock;
    if (operation=="run" || operation=="uninstall")
        lock.emplace(applicationLockPath(paths,owner),false);
    const auto app = db.one("SELECT * FROM apps WHERE appid=?",{appId});
    if (app.isEmpty() || app["id"]!=found["id"] || app["container_id"]!=found["container_id"])
        throw Error(bi("程序记录发生变化，请刷新列表。", "Application record changed; please refresh the list."));
    if (operation == "set-autostart") {
        if (value(app, "app_type") != QStringLiteral("service"))
            throw Error(bi("只有服务类应用支持设置容器开启自启动。",
                           "Only service applications support container auto-start."));
        db.query("UPDATE apps SET autostart_with_container=? WHERE appid=?", {option ? 1 : 0, appId});
        db.audit("app.autostart", appId, {{"enabled", option}, {"container_id", container["id"]}});
        return {{"appid", appId}, {"name", value(app, "name")}, {"autostart_with_container", option}};
    }
    QString prefix;
    if (!container.isEmpty()) {
        if (operation == "uninstall") {
            try {
                prefix = validatedPrefix(paths, container);
            } catch (const Error &) {
                prefix.clear();
            }
        } else {
            prefix = validatedPrefix(paths, container);
        }
    }
    const auto arch = value(container,"arch");
    const auto entry = prefix.isEmpty() ? value(app,"entry") : relocateDriveSubpath(prefix, value(app,"entry"));
    const auto installDir = prefix.isEmpty() ? value(app,"install_dir") : relocateDriveSubpath(prefix, value(app,"install_dir"));
    const auto peers = db.all("SELECT * FROM apps WHERE container_id=? AND appid<>?",{field(container,"id"),appId});
    const auto terminable = [&](const QString &name) {
        if (name.startsWith("wine",Qt::CaseInsensitive)
                || name.compare(QFileInfo(entry).fileName(),Qt::CaseInsensitive)!=0
                || QStringList{"services.exe","explorer.exe","tasklist.exe","taskkill.exe","svchost.exe","rpcss.exe",
                               "rundll32.exe","winedevice.exe","plugplay.exe","conhost.exe","winemenubuilder.exe"}
                        .contains(name.toLower()))
            return false;
        return std::none_of(peers.begin(),peers.end(),[&](const auto &peer) {
            return QFileInfo(value(peer.toObject(),"entry")).fileName().compare(name,Qt::CaseInsensitive)==0;
        });
    };
    if (operation == "send-to-desktop") {
        if (prefix.isEmpty())
            throw Error(bi("容器记录缺失。", "Container record is missing."));
        const QString appType = value(app, "app_type");
        if (appType == QStringLiteral("service") || appType == QStringLiteral("component"))
            throw Error(bi("服务或组件类条目不支持发送桌面图标。",
                           "Service and component entries do not support desktop shortcuts."));
        const auto program = drivePath(prefix, entry);
        if (!QFileInfo(program).isFile())
            throw Error(bi("程序入口已丢失或无效。", "Application entrypoint is missing or invalid."));
        const bool isConsole = appType == QStringLiteral("console") || consoleProof(installedProof(appId, false));
        QString displayName = value(app, "name");
        if (isInstallerLikeAppName(displayName)) {
            const QString resolved = resolveInstalledAppDisplayName(prefix, installDir, program, displayName);
            if (!resolved.isEmpty())
                displayName = resolved;
        }
        const QString desktopPath = sendAppToDesktop(paths, appId, displayName, program, isConsole,
                                                     value(app, "exe_sha256"));
        const QString appDesktop = paths.applications() + QLatin1Char('/') + QFileInfo(desktopPath).fileName();
        const QString oldDesktop = value(app, "desktop_file");
        if (!oldDesktop.isEmpty() && oldDesktop != appDesktop && !QFileInfo(oldDesktop).isSymLink()) {
            const QString oldParent = QFileInfo(oldDesktop).absolutePath();
            if ((oldParent == absolutePath(paths.applications()) || oldParent == absolutePath(paths.desktop()))
                    && oldDesktop.endsWith(QStringLiteral(".desktop"))) {
                const QString oldBase = QFileInfo(oldDesktop).fileName();
                if (oldBase != QFileInfo(desktopPath).fileName()) {
                    QFile::remove(paths.applications() + QLatin1Char('/') + oldBase);
                    QFile::remove(paths.desktop() + QLatin1Char('/') + oldBase);
                }
            }
        }
        try { db.query("UPDATE apps SET name=?, desktop_file=? WHERE appid=?", {displayName, appDesktop, appId}); } catch (const Error &) {}
        db.audit("app.send_desktop", appId, {{"desktop_path", desktopPath}, {"name", displayName}});
        return {{"appid", appId}, {"name", displayName}, {"desktop_path", desktopPath}};
    }
    if (operation == "stop-app") {
        if (prefix.isEmpty())
            throw Error(bi("容器记录缺失。", "Container record is missing."));
        if (entry.isEmpty())
            throw Error(bi("程序入口已丢失或无效。", "Application entrypoint is missing or invalid."));
        QSet<QString> peerEntryRels;
        QSet<QString> peerDirRels;
        QSet<QString> peerExeBases;
        for (const auto &peerItem : peers) {
            const auto po = peerItem.toObject();
            const QString peerEntry = relocateDriveSubpath(prefix, value(po, "entry"));
            const QString peerRel = driveCRelativeLower(prefix, peerEntry);
            if (!peerRel.isEmpty())
                peerEntryRels.insert(peerRel);
            const QString peerDir = specificAppDirRelLower(prefix, relocateDriveSubpath(prefix, value(po, "install_dir")));
            if (!peerDir.isEmpty())
                peerDirRels.insert(peerDir);
            const QString peerBase = QFileInfo(peerEntry).fileName().toLower();
            if (!peerBase.isEmpty())
                peerExeBases.insert(peerBase);
        }
        const auto initialPids = matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                         peerEntryRels, peerDirRels, peerExeBases);
        QJsonArray stoppedPidArray;
        int stoppedCount = 0;
        bool stillRunning = false;
        if (!initialPids.isEmpty()) {
            for (const qint64 targetPid : initialPids) {
                if (::kill(static_cast<pid_t>(targetPid), SIGTERM) == 0) {
                    stoppedPidArray.append(double(targetPid));
                    ++stoppedCount;
                }
            }
            QElapsedTimer wait;
            wait.start();
            QSet<qint64> remaining = initialPids;
            while (wait.elapsed() < 2500 && !remaining.isEmpty()) {
                QThread::msleep(100);
                const auto currentMatched = matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                                    peerEntryRels, peerDirRels, peerExeBases);
                remaining.intersect(currentMatched);
            }
            if (!remaining.isEmpty()) {
                // Re-verify matched PIDs right before SIGKILL to prevent PID-reuse hazards.
                const auto currentMatched = matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                                    peerEntryRels, peerDirRels, peerExeBases);
                remaining.intersect(currentMatched);
                for (const qint64 targetPid : remaining)
                    ::kill(static_cast<pid_t>(targetPid), SIGKILL);
                QElapsedTimer killWait;
                killWait.start();
                while (killWait.elapsed() < 1000 && !remaining.isEmpty()) {
                    QThread::msleep(80);
                    remaining.intersect(matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                                peerEntryRels, peerDirRels, peerExeBases));
                }
            }
            stillRunning = !matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                    peerEntryRels, peerDirRels, peerExeBases).isEmpty();
        } else if (running(prefix, arch) && terminable(QFileInfo(entry).fileName())) {
            const QString targetExeName = QFileInfo(entry).fileName();
            for (const auto &rowVal : processes(prefix, arch)) {
                const auto row = rowVal.toObject();
                const int wpid = row["pid"].toInt();
                if (wpid > 0 && value(row, "name").compare(targetExeName, Qt::CaseInsensitive) == 0) {
                    try {
                        checkedCommand(wineTool("wine", prefix),
                                       {R"(C:\windows\system32\taskkill.exe)", "/PID", QString::number(wpid), "/F"},
                                       10000, wineEnv(prefix, arch));
                        stoppedPidArray.append(wpid);
                        ++stoppedCount;
                    } catch (const Error &) {}
                }
            }
        }
        const bool containerStillRunning = running(prefix, arch);
        const QJsonObject report{
            {"appid", appId},
            {"name", value(app, "name")},
            {"stopped", stoppedCount},
            {"pids", stoppedPidArray},
            {"already_stopped", stoppedCount == 0 && !stillRunning},
            {"app_running", stillRunning},
            {"container_running", containerStillRunning}
        };
        db.audit("app.stop", appId, report, stillRunning ? "failed" : "ok");
        return report;
    }
    if (operation == "run" || operation == "open") {
        if (prefix.isEmpty())
            throw Error(bi("容器记录缺失。", "Container record is missing."));
        if (operation == "run") {
            ScopedWineRuntimeOverride runtimeOverrideGuard(validatedWineOverlayDir(paths, value(app, "wine_runtime_override")));
            const auto program = drivePath(prefix,entry);
            if (!QFileInfo(program).isFile())
                throw Error(bi("程序入口已丢失或无效。", "Application entrypoint is missing or invalid."));
            if (QFileInfo(prefix + QStringLiteral("/drive_c/windows/Fonts")).isDir()
                    && !QFileInfo(prefix + QStringLiteral("/.exeharbor-fonts-seeded-v4")).isFile()) {
                try { seedPrefixFonts(prefix, arch, true); } catch (const Error &) {}
            }
            const auto previous=db.one("SELECT detail_json FROM audit WHERE target=? AND result='ok' "
                                       "AND action IN ('app.window','app.launch_verify') ORDER BY id DESC LIMIT 1",{appId});
            auto proof=QJsonDocument::fromJson(value(previous,"detail_json").toUtf8()).object();
            if (proof["readiness"].isObject())
                proof=proof["readiness"].toObject();
            const auto launchEnv = wineEnv(prefix, arch);
            // Trigger any service apps marked autostart_with_container=1 inside this container.
            {
                const auto autoServices = db.all(
                    "SELECT * FROM apps WHERE container_id=? AND app_type='service' AND COALESCE(autostart_with_container,0)=1 AND appid<>?",
                    {field(container, "id"), appId});
                if (!autoServices.isEmpty()) {
                    const auto activeProcs = runningProcessesInPrefix(prefix);
                    for (const auto &svcVal : autoServices) {
                        const auto svc = svcVal.toObject();
                        const auto svcId = value(svc, "appid");
                        const auto svcEntry = relocateDriveSubpath(prefix, value(svc, "entry"));
                        const auto svcDir = relocateDriveSubpath(prefix, value(svc, "install_dir"));
                        if (isAppRunningInPrefix(activeProcs, prefix, svcEntry, svcDir))
                            continue;
                        try {
                            const auto prevSvc = db.one("SELECT detail_json FROM audit WHERE target=? AND result='ok' "
                                                        "AND action IN ('app.window','app.launch_verify') ORDER BY id DESC LIMIT 1", {svcId});
                            auto svcProof = QJsonDocument::fromJson(value(prevSvc, "detail_json").toUtf8()).object();
                            if (svcProof["readiness"].isObject())
                                svcProof = svcProof["readiness"].toObject();
                            const QString svcName = value(svcProof, "service").trimmed();
                            if (backgroundProof(svcProof) && svcProof["registration"] == "service" && !svcName.isEmpty()) {
                                detached(paths, wineTool("wine", prefix),
                                         {QStringLiteral(R"(C:\windows\system32\net.exe)"), QStringLiteral("start"), svcName},
                                         "service-autostart.log", launchEnv);
                            } else if (!svcEntry.isEmpty() && QFileInfo(drivePath(prefix, svcEntry)).isFile()) {
                                const auto svcProgram = drivePath(prefix, svcEntry);
                                detached(paths, wineTool("wine", prefix), entryArguments(prefix, svcProgram),
                                         "service-autostart.log", launchEnv, QFileInfo(svcProgram).absolutePath());
                            }
                            db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appId}});
                        } catch (const Error &e) {
                            db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appId},
                                                                {"error", QString::fromUtf8(e.what())}}, "failed");
                        }
                    }
                }
            }
            try {
                if (backgroundProof(proof) && proof["registration"]=="service") {
                    const auto current=inspectBackground(program,arch,launchEnv);
                    if (!backgroundProof(current) || current["registration"]!="service" || current["service"]!=proof["service"])
                        throw Error(bi("已安装的 Windows 服务未通过启动验证。", "Installed Windows service failed startup verification."));
                } else {
                    detached(paths,wineTool("wine",prefix),entryArguments(prefix,program),"launch.log",launchEnv,QFileInfo(program).absolutePath());
                }
            } catch (const Error &error) {
                db.audit("app.launch",program,{{"error",QString::fromUtf8(error.what())}},"failed");
                throw;
            }
            db.audit("app.launch",program);
            return app;
        }
        const auto target = drivePath(prefix,image=="app" ? installDir : QString{});
        if (!QFileInfo(target).isDir())
            throw Error(bi("目录不存在。", "Directory does not exist."));
        detached(paths,"xdg-open",{target},"open.log");
        return {{"path",target}};
    }
    if (operation == "processes" || operation == "terminate") {
        const auto items = prefix.isEmpty() ? QJsonArray{} : processes(prefix,arch);
        if (operation == "processes") {
            QJsonArray report;
            for (const auto &item : items) {
                auto row = item.toObject();
                row["terminable"]=terminable(value(row,"name"));
                report.append(row);
            }
            return {{"processes",report}};
        }
        QJsonObject audit{{"pid",pid},{"name",image}};
        try {
            if (!terminable(image) || std::none_of(items.begin(),items.end(),[&](const auto &item) {
                    const auto row=item.toObject();
                    return row["pid"].toInt()==pid && value(row,"name").compare(image,Qt::CaseInsensitive)==0;
                }))
                throw Error(bi("只能结束所选应用已登记并且仍在运行的程序进程。",
                               "Only registered running processes belonging to the selected application can be terminated."));
            checkedCommand(wineTool("wine",prefix),{R"(C:\windows\system32\taskkill.exe)","/PID",QString::number(pid),"/F"},15000,
                           wineEnv(prefix,arch));
        } catch (const Error &error) {
            audit.insert("error",QString::fromUtf8(error.what()));
            db.audit("process.terminate",appId,audit,"failed");
            throw;
        }
        db.audit("process.terminate",appId,audit);
        return {};
    }
    if (operation != "uninstall")
        throw Error(bi("未知应用操作。", "Unknown application operation."));

    QJsonArray removed, missing, retained;
    QJsonObject report{{"appid",appId},{"purged",false}};
    const auto remove = [&](const QString &path, bool directory) {
        const QFileInfo info(path);
        if (!info.exists() && !info.isSymLink()) {
            missing.append(path);
            return;
        }
        if (!(directory && !info.isSymLink() ? QDir(path).removeRecursively() : QFile::remove(path)))
            throw Error(bi("无法删除 %1。", "Unable to delete %1.").arg(path));
        removed.append(path);
    };
    try {
        const bool hasComponents=!container.isEmpty() && !db.one(
            "SELECT 1 FROM local_components WHERE container_id=? LIMIT 1",{field(container,"id")}).isEmpty();
        if (!safeComponent(appId) || (option && (!peers.isEmpty() || hasComponents)))
            throw Error(bi("应用 ID 无效或容器仍由其他程序使用。",
                           "Invalid application ID or the container is still used by other applications."));
        const auto legacyFilename = QStringLiteral("exe-manager-") + appId + QStringLiteral(".desktop");
        const auto legacyMenu = paths.applications() + QLatin1Char('/') + legacyFilename;
        const auto legacyShortcut = paths.desktop() + QLatin1Char('/') + legacyFilename;
        const auto icon = paths.root+"/apps/"+appId+"/icon.png";
        const auto registered = value(app,"desktop_file");
        QString menu = legacyMenu;
        QString shortcut = legacyShortcut;
        if (!registered.isEmpty()) {
            const QFileInfo regInfo(registered);
            const QString regParent = regInfo.absolutePath();
            const bool inManagedDir = !regInfo.isSymLink()
                && (regParent == absolutePath(paths.applications()) || regParent == absolutePath(paths.desktop()))
                && regInfo.fileName().endsWith(QStringLiteral(".desktop"));
            if (inManagedDir) {
                menu = paths.applications() + QLatin1Char('/') + regInfo.fileName();
                shortcut = paths.desktop() + QLatin1Char('/') + regInfo.fileName();
            } else if (registered != legacyMenu && registered != legacyShortcut) {
                retained.append(QJsonObject{{"path",registered},{"reason",bi("原快捷方式位于当前桌面目录之外", "Original shortcut is outside the current desktop directory")}});
            }
        }
        if (!prefix.isEmpty()) {
            if (peers.isEmpty() && !hasComponents)
                stopRecord(container);
            else {
                const QList<PrefixProcess> activeProcs = runningProcessesInPrefix(prefix);
                QSet<QString> peerEntryRels;
                for (const auto &peerItem : peers) {
                    const QString peerEntry = relocateDriveSubpath(prefix, value(peerItem.toObject(), "entry"));
                    const QString peerRel = driveCRelativeLower(prefix, peerEntry);
                    if (!peerRel.isEmpty())
                        peerEntryRels.insert(peerRel);
                }
                if (isAppRunningInPrefix(activeProcs, prefix, entry, installDir, peerEntryRels))
                    throw Error(bi("请先结束所选应用的进程。", "Please terminate the selected application's running process first."));
                // Only fall back to Wine tasklist when wineserver is already active and /proc saw no user processes.
                if (activeProcs.isEmpty() && running(prefix, arch)) {
                    for (const auto &row : processes(prefix, arch))
                        if (value(row.toObject(), "name").compare(QFileInfo(entry).fileName(), Qt::CaseInsensitive) == 0)
                            throw Error(bi("请先结束所选应用的进程。", "Please terminate the selected application's running process first."));
                }
            }
            if (option) {
                remove(prefix,true);
            } else {
                retained.append(QJsonObject{{"path",prefix},{"reason",bi("保留 Wine 前缀和注册表", "Wine prefix and registry retained")}});
                if (!entry.isEmpty()) {
                    try {
                        const auto program = drivePath(prefix,entry);
                        const auto folder = drivePath(prefix,installDir.isEmpty()
                                                              ? QFileInfo(program).absolutePath() : installDir);
                        const auto relative = QDir(prefix+"/drive_c").relativeFilePath(folder).toLower();
                        bool broad = relative == "." || relative == "program files" || relative == "program files (x86)"
                            || relative.section('/',0,0)=="users" || relative.section('/',0,0)=="programdata"
                            || QFileInfo(program).absolutePath()!=folder;
                        bool reference = false;
                        for (const auto &item : peers) {
                            const auto peer=item.toObject();
                            const auto other=relocateDriveSubpath(prefix, value(peer,"entry"));
                            const auto home=relocateDriveSubpath(prefix, value(peer,"install_dir"));
                            reference |= other==program;
                            broad |= (!other.isEmpty() && containedPath(other,folder,true))
                                  || (!home.isEmpty() && (containedPath(home,folder,true) || containedPath(folder,home,true)));
                        }
                        if (!reference)
                            remove(broad?program:folder,!broad);
                        else
                            retained.append(QJsonObject{{"path",program},{"reason",bi("其他应用引用同一程序入口", "Another application references the same entrypoint")}});
                    } catch (const Error &) {
                        retained.append(QJsonObject{{"path",entry},{"reason",bi("程序路径不在当前受管容器内，已跳过文件删除并清理记录", "Application path is outside the managed container; skipped file deletion and cleaned record")}});
                    }
                }
            }
        } else if (!container.isEmpty() && !value(container, "path").isEmpty()) {
            retained.append(QJsonObject{{"path",value(container,"path")},{"reason",bi("原容器路径已失效或位于其他目录，已仅清理失效应用记录", "Original container path is missing or relocated; cleaned stale application record only")}});
        }
        if (QFileInfo(icon).isFile()) remove(icon,false);
        remove(menu,false);
        if (shortcut!=menu)
            remove(shortcut,false);
        if (legacyMenu != menu && (QFileInfo::exists(legacyMenu) || QFileInfo(legacyMenu).isSymLink()))
            remove(legacyMenu, false);
        if (legacyShortcut != shortcut && legacyShortcut != legacyMenu
                && (QFileInfo::exists(legacyShortcut) || QFileInfo(legacyShortcut).isSymLink()))
            remove(legacyShortcut, false);
        db.query("DELETE FROM apps WHERE appid=?",{appId});
        if (!container.isEmpty() && (option || (prefix.isEmpty() && peers.isEmpty() && !hasComponents))) {
            db.query("DELETE FROM containers WHERE id=?",{field(container,"id")});
            if (option)
                report["purged"]=true;
        }
    } catch (const Error &error) {
        report["removed"]=removed;
        report["missing"]=missing;
        report["retained"]=retained;
        report["error"]=QString::fromUtf8(error.what());
        db.audit("app.uninstall",appId,report,"failed");
        throw;
    }
    report["removed"]=removed;
    report["missing"]=missing;
    report["retained"]=retained;
    db.audit("app.uninstall",appId,report);
    return report;
}

QJsonObject Lifecycle::publishFingerprint(const QString &source, qint64 planId, const QString &url)
{
    const auto settings = provider(paths);
    if (value(settings,"provider")!="remote" || value(settings,"url")!=url)
        throw Error(QStringLiteral("远程服务已切换，请重新确认共享目标。"));
    const auto hash = sha256(absolutePath(source));
    const auto app = db.one("SELECT * FROM apps WHERE exe_sha256=?",{hash});
    const auto binary = db.one("SELECT * FROM binaries WHERE sha256=?",{hash});
    const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
    const auto audit = db.one("SELECT detail_json FROM audit WHERE action='app.install' AND result='ok' AND target=? "
                               "ORDER BY id DESC LIMIT 1",{field(app,"appid")});
    if (audit.isEmpty() || identifier(parseJson(value(audit,"detail_json").toUtf8()).toObject(),"plan_id")!=planId
            || value(container,"wine_version").isEmpty() || !QFileInfo(value(app,"entry")).isFile())
        throw Error(QStringLiteral("只能共享已有成功安装记录的计划。"));
    const auto stored = db.one("SELECT * FROM plans WHERE id=? AND binary_id=? AND windows_version=?",
                                {planId,field(binary,"id"),field(container,"win_version")});
    if (stored.isEmpty())
        throw Error(QStringLiteral("找不到该应用的已确认计划。"));
    const auto plan=cachedPlan(stored,source);
    QStringList names;
    const auto allowed=allowedRuntimes();
    for (const auto &dep : plan["dependencies"].toArray()) {
        const auto name=value(dep.toObject(),"name");
        if (allowed.contains(name))
            names.append(name);
    }
    names.removeDuplicates();
    names.sort();
    const QJsonObject request{{"sha256",hash},{"key_hash",binary["key_hash"]},{"installed",true},
        {"environment",QJsonObject{{"arch",container["arch"]},{"win_version",container["win_version"]},{"wine",container["wine_version"]}}},
        {"plan",QJsonObject{{"installer",plan["installer"]},{"framework",plan["framework"]},{"dependencies",jsonArray(names)}}}};
    const auto result=remoteRequest(settings,"fingerprints",&request);
    return {{"fingerprint_id",result["fingerprint_id"]}};
}

QJsonObject Lifecycle::doctor() const
{
    const auto rea=findRea(paths);
    QJsonObject checks{{"wine",wine},{"rea",rea},{"display",qEnvironmentVariable("DISPLAY")},
        {"wine_directory",wineRuntimeDirectory()},{"wine_wow64",wineRuntimeWow64()},
        {"ok",!wine.isEmpty()},{"paths",QJsonObject{{"root",paths.root},{"db",paths.database()},{"containers",paths.containers()}}}};
    const QStorageInfo storage(paths.root);
    checks["disk_free_gb"]=storage.bytesAvailable() / (1024.0*1024.0*1024.0);
    const auto environment=reaCommandEnvironment(paths,rea);
    checks["rea_version"]=rea.isEmpty()?QString{}:QString::fromUtf8(command(rea,{"--version"},15000,environment).output).trimmed();
    const auto searchPaths=environment.value("PATH").split(QDir::listSeparator(),QString::SkipEmptyParts);
    checks.insert(QStringLiteral("winetricks"), winetricksPath());
    checks.insert(QStringLiteral("bundled_fonts_dir"), bundledFontsDirectory());
    checks.insert(QStringLiteral("seed_fonts_count"), collectSeedFontFiles().size());
    for (const QString &tool : {QStringLiteral("node"),QStringLiteral("npm")})
        checks.insert(tool,QStandardPaths::findExecutable(tool,searchPaths));
    return checks;
}

QPair<QString, bool> classifyAppType(const QString &mode, const QString &expectedState,
                                     bool isConsole, bool isService, bool isComponent)
{
    static const QSet<QString> ComponentModes{
        QStringLiteral("component_registry"), QStringLiteral("vulkan_runtime"),
        QStringLiteral("vfw_codec"), QStringLiteral("winmerge_plugin"),
        QStringLiteral("shell_extension"), QStringLiteral("native_messaging_host")
    };
    if (isComponent || expectedState == QLatin1String("component") || ComponentModes.contains(mode))
        return {QStringLiteral("component"), false};
    if (isService || expectedState == QLatin1String("service") || mode == QLatin1String("background"))
        return {QStringLiteral("service"), false};
    if (isConsole || mode == QLatin1String("console"))
        return {QStringLiteral("console"), false};
    return {QStringLiteral("gui"), true};
}

QJsonObject latestFileFailure(Database &db, const QString &sha)
{
    if (!isSha(sha))
        return {};

    double latestPassTs = 0.0;
    try {
        const auto v = db.one(
            "SELECT MAX(created_at) AS ts FROM verified_installations "
            "WHERE sha256=? AND json_valid(result_json) "
            "AND (json_extract(result_json,'$.formal_launch_verified')=1 "
            "     OR json_extract(result_json,'$.formal_component_verified')=1)",
            {sha});
        latestPassTs = qMax(latestPassTs, v.value(QStringLiteral("ts")).toDouble());
    } catch (const Error &) {}
    try {
        const auto a = db.one("SELECT MAX(finished_at) AS ts FROM attempts WHERE sha256=? AND outcome='passed'", {sha});
        latestPassTs = qMax(latestPassTs, a.value(QStringLiteral("ts")).toDouble());
    } catch (const Error &) {}

    double bestTs = 0.0;
    QString bestTask, bestStage, bestReason, bestSource, bestMessage;

    try {
        const auto row = db.one(
            "SELECT task, stage, message, created_at FROM installation_failures "
            "WHERE sha256=? ORDER BY created_at DESC LIMIT 1", {sha});
        const double ts = row.value(QStringLiteral("created_at")).toDouble();
        if (!row.isEmpty() && ts > bestTs) {
            bestTs = ts;
            bestTask = value(row, "task");
            bestStage = value(row, "stage");
            bestReason.clear();
            bestSource = QStringLiteral("ai");
            bestMessage = value(row, "message");
        }
    } catch (const Error &) {}

    try {
        const auto row = db.one(
            "SELECT task_id, source, stage, failure_code, evidence_json, finished_at FROM attempts "
            "WHERE sha256=? AND outcome='failed' AND COALESCE(failure_code,'')<>'user_cancelled' "
            "ORDER BY finished_at DESC LIMIT 1", {sha});
        const double ts = row.value(QStringLiteral("finished_at")).toDouble();
        if (!row.isEmpty() && ts > bestTs) {
            bestTs = ts;
            bestTask = value(row, "task_id");
            bestStage = value(row, "stage");
            bestReason = value(row, "failure_code");
            bestSource = value(row, "source");
            QString msg = !bestReason.isEmpty() ? failureInfo(bestReason).localizedMessage() : QString{};
            if (msg.isEmpty()) {
                const auto ev = QJsonDocument::fromJson(value(row, "evidence_json").toUtf8()).object();
                msg = value(ev, "message");
                if (msg.isEmpty())
                    msg = value(ev, "error");
            }
            if (msg.isEmpty()) {
                msg = bestReason.isEmpty()
                    ? bi("上一次安装尝试失败。", "The previous installation attempt failed.")
                    : bi("上一次安装尝试失败（%1）。", "The previous installation attempt failed (%1).").arg(bestReason);
            }
            bestMessage = msg;
        }
    } catch (const Error &) {}

    try {
        const auto row = db.one(
            "SELECT p.result, p.exit_code, p.diff_json, p.created_at FROM preinstalls p "
            "JOIN binaries b ON b.id=p.binary_id WHERE b.sha256=? AND p.result<>'ok' "
            "ORDER BY p.created_at DESC LIMIT 1", {sha});
        const double ts = row.value(QStringLiteral("created_at")).toDouble();
        if (!row.isEmpty() && ts > bestTs) {
            bestTs = ts;
            bestTask.clear();
            bestStage = QStringLiteral("trial");
            const auto diff = QJsonDocument::fromJson(value(row, "diff_json").toUtf8()).object();
            bestReason = value(diff, "reason");
            bestSource = QStringLiteral("preinstall");
            QString msg = !bestReason.isEmpty() ? failureInfo(bestReason).localizedMessage() : QString{};
            if (msg.isEmpty()) {
                msg = bi("上一次隔离试装失败（退出码 %1）。", "The previous isolated trial failed (exit code %1).")
                    .arg(row.value(QStringLiteral("exit_code")).toInt());
            }
            bestMessage = msg;
        }
    } catch (const Error &) {}

    if (bestTs <= 0.0 || (latestPassTs > 0.0 && latestPassTs >= bestTs))
        return {};

    if (bestMessage.isEmpty())
        bestMessage = bi("上一次安装任务失败。", "The previous installation task failed.");
    return QJsonObject{
        {"found", true},
        {"task", bestTask},
        {"stage", bestStage},
        {"reason", bestReason},
        {"source", bestSource},
        {"message", bestMessage},
        {"created_at", bestTs}
    };
}

} // namespace ExeHarbor
