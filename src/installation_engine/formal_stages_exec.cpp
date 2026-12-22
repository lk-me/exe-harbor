#include "install_context.h"
#include "analysis.h"
#include "browserreadiness.h"
#include "dependency_installer.h"
#include "failuretaxonomy.h"
#include "installer_runner.h"
#include "office_c2r.h"
#include "pluginhost.h"
#include "readiness.h"
#include "recipe.h"
#include "registry_records.h"
#include "remote.h"
#include "suite_discovery.h"
#include "trial_observer.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>
#include <QSet>
#include <QStorageInfo>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QThread>
#include <QUuid>
#include <algorithm>
#include <memory>

namespace ExeHarbor {

namespace {

QString resolveProfileEntryPath(const QString &prefix, const QString &arch, const QString &suffix, bool strictUserQuery)
{
    if (suffix.isEmpty() || suffix.startsWith(QLatin1Char('/')) || suffix.contains(QStringLiteral("..")))
        return {};
    // 1. Check real host $USER profile directly first (fast, no Wine spawn needed).
    const QString hostUser = qEnvironmentVariable("USER").trimmed();
    if (safeComponent(hostUser)) {
        try {
            const QString candidate = drivePath(prefix, prefix + QStringLiteral("/drive_c/users/") + hostUser + QLatin1Char('/') + suffix);
            if (QFileInfo(candidate).isFile())
                return candidate;
        } catch (const Error &) {}
    }
    // 2. Ask Wine for %USERPROFILE%.
    const auto profile = command(wineTool("wine", prefix), {"cmd", "/d", "/c", "echo %USERPROFILE%"}, 10000, wineEnv(prefix, arch));
    const auto folder = QString::fromUtf8(profile.output).trimmed().replace('\\', '/');
    const auto user = folder.mid(QStringLiteral("C:/users/").size());
    if (profile.exitCode == 0 && folder.startsWith(QStringLiteral("C:/users/"), Qt::CaseInsensitive)
            && safeComponent(user) && !user.contains('\r') && !user.contains('\n')) {
        try {
            const QString candidate = drivePath(prefix, prefix + QStringLiteral("/drive_c/users/") + user + QLatin1Char('/') + suffix);
            if (QFileInfo(candidate).isFile())
                return candidate;
        } catch (const Error &) {}
    } else if (strictUserQuery) {
        throw Error(QStringLiteral("无法辨认正式 Wine 前缀的用户目录。"));
    }
    // 3. Fallback: scan existing non-system user directories inside drive_c/users.
    const QDir usersDir(prefix + QStringLiteral("/drive_c/users"));
    for (const QFileInfo &entry : usersDir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) {
        const QString name = entry.fileName();
        if (!safeComponent(name)
                || name.compare(QStringLiteral("Public"), Qt::CaseInsensitive) == 0
                || name.compare(QStringLiteral("Default"), Qt::CaseInsensitive) == 0
                || name.compare(QStringLiteral("Default User"), Qt::CaseInsensitive) == 0
                || name.compare(QStringLiteral("All Users"), Qt::CaseInsensitive) == 0)
            continue;
        try {
            const QString candidate = drivePath(prefix, entry.absoluteFilePath() + QLatin1Char('/') + suffix);
            if (QFileInfo(candidate).isFile())
                return candidate;
        } catch (const Error &) {}
    }
    return {};
}

QString resolveKnownEntry(const QString &prefix, const QString &arch, bool portable,
                          bool strictFormalVerify, const QJsonObject &verifiedWindow,
                          const QJsonObject &trial, const QJsonObject &plan,
                          const QString &detectedEntry, QJsonArray &notes)
{
    struct Source {
        const QJsonObject *obj;
        bool isStrictVerifiedWindow;
    };
    const QList<Source> sources{
        {&verifiedWindow, true},
        {&trial, false},
        {&plan, false},
    };
    for (const auto &src : sources) {
        if (!src.obj || src.obj->isEmpty())
            continue;
        const QString verifiedEntry = value(*src.obj, "verified_entry");
        const QString suffix = value(*src.obj, "profile_entry");
        const QString expectedSha = value(*src.obj, "entry_sha256");
        if (verifiedEntry.isEmpty() && suffix.isEmpty())
            continue;

        QString candidate;
        if (!suffix.isEmpty()) {
            candidate = resolveProfileEntryPath(prefix, arch, suffix, strictFormalVerify && src.isStrictVerifiedWindow);
        }
        if (candidate.isEmpty() && !verifiedEntry.isEmpty() && verifiedEntry.startsWith(QStringLiteral("drive_c/"))) {
            try {
                const QString direct = drivePath(prefix, prefix + QLatin1Char('/') + verifiedEntry);
                if (QFileInfo(direct).isFile())
                    candidate = direct;
            } catch (const Error &) {}
        }

        if (!candidate.isEmpty() && QFileInfo(candidate).isFile()) {
            if (!expectedSha.isEmpty() && sha256(candidate) != expectedSha) {
                if (strictFormalVerify && src.isStrictVerifiedWindow)
                    throw Error(QStringLiteral("正式安装的程序入口与试装验证的文件不一致。"));
                notes.append(bi("程序入口哈希与预安装记录存在差异（可能因安装包动态写入或更新），已沿用已验证路径。",
                                "Entry SHA-256 differs from preinstall record (installer may write dynamic or updated binaries); keeping verified entrypoint."));
            }
            return candidate;
        }

        if (strictFormalVerify && src.isStrictVerifiedWindow)
            throw Error(QStringLiteral("正式安装的程序入口与试装验证的文件不一致。"));
        // For portable executables or relocated shared-prefix installs, preserve a valid detected entry.
        if ((portable || !detectedEntry.isEmpty()) && !detectedEntry.isEmpty() && QFileInfo(detectedEntry).isFile())
            return detectedEntry;
    }
    return detectedEntry;
}

} // namespace

void Lifecycle::stageFormal(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Formal)) {
        const QString savedEntry = value(ctx.loadedCheckpoint.state, "entry");
        const QString savedEntrySha = value(ctx.loadedCheckpoint.state, "entry_sha256");
        bool entryValid = false;
        if (!savedEntry.isEmpty() && !QFileInfo(savedEntry).isSymLink()
                && containedPath(savedEntry, ctx.prefix + QStringLiteral("/drive_c"))
                && QFileInfo(savedEntry).isFile()) {
            try {
                entryValid = savedEntrySha.isEmpty() || sha256(savedEntry) == savedEntrySha;
            } catch (...) {
                entryValid = false;
            }
        }
        if (entryValid) {
            // R12: Always re-verify shared-prefix entry conflicts before trusting skipped formal entry.
            if (ctx.shared && !db.one("SELECT id FROM apps WHERE container_id=? AND lower(entry)=lower(?) AND appid<>?",
                                      {ctx.containerId, savedEntry, ctx.appid}).isEmpty())
                throw Error(QStringLiteral("此安装器会覆盖共用前缀内的其他已安装应用，已停止安装。"));
            if (ctx.shared) {
                const auto entryFile = QFileInfo(savedEntry).fileName();
                const auto peers = db.all("SELECT entry,exe_sha256 FROM apps WHERE container_id=? AND appid<>?",
                                          {ctx.containerId, ctx.appid});
                for (const auto &item : peers) {
                    const auto peer = item.toObject();
                    if (QFileInfo(value(peer, "entry")).fileName().compare(entryFile, Qt::CaseInsensitive) == 0
                            && (!ctx.applicationWindows.isEmpty() || !installerApplicationWindows(value(peer, "exe_sha256")).isEmpty()))
                        throw Error(QStringLiteral("两个应用使用同名入口，共用前缀无法独立设置它们的 Windows 版本。"), 1,
                                    {{"reason", "application_windows_version_conflict"}});
                }
            }
            ctx.entry = savedEntry;
            ctx.entrySha256 = savedEntrySha;
            if (!value(ctx.loadedCheckpoint.state, "app_type").isEmpty())
                ctx.appType = value(ctx.loadedCheckpoint.state, "app_type");
            if (ctx.loadedCheckpoint.state.contains(QStringLiteral("has_main_window")))
                ctx.hasMainWindow = ctx.loadedCheckpoint.state.value(QStringLiteral("has_main_window")).toBool();
            ctx.installerState = ctx.loadedCheckpoint.state.value(QStringLiteral("installer_state")).toObject();
            ctx.dependencyResult = ctx.loadedCheckpoint.state.value(QStringLiteral("dependency_result")).toObject();
            ctx.notes.append(QStringLiteral("已复用检查点已安装程序入口，跳过重复运行安装器。"));
            return;
        }
    }

    // R10: Initialize formal attempt record ONLY when formal stage actually executes!
    {
        const auto task = ctx.formal.taskId;
        ctx.formal = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer,
                                     ctx.verbs, {}, 1, {}, {}, now(), {});
        ctx.formal.stage = QStringLiteral("formal");
        ctx.formal.taskId = task;
        ctx.formalExecuted = true;
    }
    ctx.requiresVerifyBaseline = ctx.requiresWindow && !ctx.skipFormalVerify
        && (options.forceInstaller || !ctx.readinessMode.isEmpty());
    ctx.markStageRunning(db, InstallStage::Formal);
    auto &prefix = ctx.prefix;
    auto &arch = ctx.arch;
    auto &version = ctx.version;
    auto &plan = ctx.plan;
    auto &path = ctx.path;
    auto &hash = ctx.hash;
    auto &appid = ctx.appid;
    auto &installer = ctx.installer;
    auto &args = ctx.args;
    auto &verbs = ctx.verbs;
    auto &notes = ctx.notes;
    auto &entry = ctx.entry;
    auto &custom = ctx.custom;
    auto &customResult = ctx.customResult;
    auto &dependencyResult = ctx.dependencyResult;
    auto &installerState = ctx.installerState;
    auto &appType = ctx.appType;
    auto &hasMainWindow = ctx.hasMainWindow;
    const auto &handoff = ctx.handoff;
    const auto &readinessMode = ctx.readinessMode;
    const auto &applicationWindows = ctx.applicationWindows;
    const bool portable = ctx.portable;
    auto &shared = ctx.shared;
    auto &existed = ctx.existed;
    const bool requiresWindow = ctx.requiresWindow;
    const bool skipFormalVerify = ctx.skipFormalVerify;
    const bool serviceOnly = ctx.serviceOnly;
    const bool componentOnly = ctx.componentOnly;
    const int timeout = ctx.timeout;
    const int runtimeTimeout = ctx.runtimeTimeout;
    auto &containerId = ctx.containerId;
    const auto activeRecipe = !options.recipe.isEmpty() ? options.recipe : plan["recipe"].toObject();
    const bool effectiveAutoWizard = options.autoWizard || activeRecipe["auto_wizard"].toBool();
    const bool strictFormalVerify = qEnvironmentVariable("EXEHARBOR_STRICT_FORMAL_VERIFY") == QLatin1String("1");

    auto registerSkippedComponent = [&]() {
        QJsonObject component = options.verifiedWindow;
        if (value(component, "mode").isEmpty())
            component["mode"] = readinessMode.isEmpty() ? QStringLiteral("component_registry") : readinessMode;
        component["installer_native_exit_code"] = installerState["installer_native_exit_code"];
        component["installer_execution"] = installerState["installer_execution"];
        component["formal_verification_skipped"] = true;
        component["preinstall_verified"] = true;
        QString componentKey = value(component, "product_code");
        if (componentKey.isEmpty()) componentKey = QStringLiteral("component:") + hash;
        if (component["mode"] == "vulkan_runtime") componentKey = "vulkan:" + hash;
        if (component["mode"] == "vfw_codec") componentKey = "vfw:" + hash;
        if (component["mode"] == "winmerge_plugin") componentKey = "winmerge:" + hash;
        if (component["mode"] == "shell_extension") componentKey = "shell:" + hash;
        if (component["mode"] == "native_messaging_host") componentKey = "native-messaging:" + hash;
        db.query("INSERT INTO local_components(container_id,product_code,sha256,evidence_json,created_at) "
                 "VALUES(?,?,?,?,?) ON CONFLICT(container_id,product_code) DO UPDATE SET sha256=excluded.sha256,"
                 "evidence_json=excluded.evidence_json,created_at=excluded.created_at",
                 {containerId, componentKey, hash, compact(component), now()});
        db.audit("component.install", appid, component);
        ctx.markStageCompleted(db, paths, wine, InstallStage::Register);
        ctx.checkpoint.status = QStringLiteral("completed");
        saveInstallCheckpointQuietly(&db, ctx.checkpoint);
        pruneInstallTasksQuietly(&db);
        ctx.earlyResult = {{"status", "installed-component"}, {"appid", appid}, {"plan", plan}, {"container_path", prefix},
                           {"component_verified", true}, {"launch_verified", false},
                           {"formal_verification_skipped", true}, {"preinstall_verified", true},
                           {"promoted_from_preinstall", ctx.promotedFromSnapshot},
                           {"app_type", appType}, {"has_main_window", false}, {"readiness", component},
                           {"install_task_id", ctx.checkpoint.taskId}};
        ctx.earlyDone = true;
    };

    auto recoverInDedicatedContainer = [&](const QString &reasonNote) -> bool {
        if (ctx.promotedFromSnapshot || options.forceInstaller || !options.runInstaller)
            return false;
        if (!ctx.preinstallSucceeded && !ctx.dbVerifiedHit)
            return false;
        const bool hasSnapshot = !ctx.preinstallSnapshotPath.isEmpty() && healthy(ctx.preinstallSnapshotPath);
        const bool canCleanRetryDedicated = !hasSnapshot && shared && existed && (ctx.preinstallSucceeded || ctx.dbVerifiedHit);
        if (!hasSnapshot && !canCleanRetryDedicated)
            return false;

        // Roll back any partial mutations to the previous/shared container cleanly first.
        ctx.performRollback(db);
        ctx.backupReady = false;
        ctx.rollback.reset();
        ctx.previousContainer = {};
        containerId = 0;

        shared = false;
        ctx.owner = appid;
        ctx.prefixArch = arch;
        ctx.prefixWinVersion = version;
        prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
        if (QFileInfo::exists(prefix)) {
            ctx.owner = appid + QLatin1Char('-') + hash.left(8);
            prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
        }
        ctx.sharedLock.reset();
        ctx.applicationLock->trackManagedPrefix(prefix);
        existed = false;
        ctx.prefixCreatedByTask = true;
        ctx.protectExisting = taskCancellationEnabled();

        if (hasSnapshot) {
            QString promoteErr;
            if (!promotePreinstallSnapshot(ctx.preinstallSnapshotPath, prefix, hash, arch, version, wine, verbs, &promoteErr)) {
                appendLog(paths, "container.log",
                          QStringLiteral("dedicated fallback snapshot promotion failed (%1)\n").arg(promoteErr).toUtf8());
                return false;
            }
            ctx.promotedFromSnapshot = true;
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
                     "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
                     {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, prefix, wine, now()});
            containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                            {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
            if (!custom.isEmpty())
                ctx.customResult = applyDependencies(db, paths, prefix, plan, custom, "install", timeout, {}, containerId);
            installerState["installer_execution"] = "recovered_from_preinstall_snapshot";
            dependencyResult["promoted_from_preinstall"] = true;
            const auto detected = waitForInstalledEntries(prefix, plan, nullptr, serviceOnly).value(0);
            entry = resolveKnownEntry(prefix, arch, portable, strictFormalVerify, options.verifiedWindow, ctx.trial, plan, detected, notes);
            notes.append(bi("共用容器正式安装受阻（%1），已安全回滚共用容器并从预安装快照部署到独立容器。",
                            "Formal install in shared container hit an issue (%1); rolled back shared container cleanly and deployed verified preinstall snapshot into a dedicated container.")
                             .arg(reasonNote));
            db.audit("container.fallback_dedicated", appid, {{"container_id", double(containerId)}, {"path", prefix},
                                                             {"reason", reasonNote}, {"promoted_from_preinstall", true}});
            return true;
        }

        // DB-verified hit without a live snapshot: retry once in a pristine dedicated container.
        try {
            initialize(prefix, arch, version);
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
                     "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
                     {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, prefix, wine, now()});
            containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                            {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
            installVerbs(paths, prefix, arch, verbs, runtimeTimeout, version, hash);
            if (!custom.isEmpty())
                ctx.customResult = applyDependencies(db, paths, prefix, plan, custom, "install", timeout, {}, containerId);
            const auto beforeClean = snapshot(prefix);
            const auto cleanExec = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                effectiveAutoWizard, {}, options.acceptInstallerLicense, hash,
                                                options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
            if (cleanExec.needsRestart())
                finishInstallerRestart(paths, prefix, arch, cleanExec);
            const auto detected = waitForInstalledEntries(prefix, plan, &beforeClean, serviceOnly).value(0);
            entry = resolveKnownEntry(prefix, arch, portable, strictFormalVerify, options.verifiedWindow, ctx.trial, plan, detected, notes);
            if (!entry.isEmpty() && QFileInfo(entry).isFile()) {
                installerState["installer_execution"] = "recovered_in_dedicated_container";
                notes.append(bi("共用容器正式安装受阻（%1），已安全回滚共用容器并在独立容器中按数据库已验证方案完成安装。",
                                "Formal install in shared container hit an issue (%1); rolled back shared container cleanly and completed install in a dedicated container using verified database plan.")
                                 .arg(reasonNote));
                db.audit("container.fallback_dedicated", appid, {{"container_id", double(containerId)}, {"path", prefix},
                                                                 {"reason", reasonNote}, {"db_verified_retry", true}});
                return true;
            }
        } catch (const Error &) {}
        // Clean up failed dedicated retry container cleanly before propagating original error.
        if (!QFileInfo(prefix).isSymLink() && QFileInfo(prefix).isDir())
            QDir(prefix).removeRecursively();
        if (containerId) {
            db.query("DELETE FROM containers WHERE id=?", {containerId});
            containerId = 0;
        }
        return false;
    };

    ctx.reportStage("formal_installer");
    if (requiresWindow && (options.forceInstaller || !readinessMode.isEmpty())) {
        ctx.beforeInstallRecords = installationRecords(prefix);
        ctx.beforeInstallRegistry = registry(prefix);
    }
    if (existed && !ctx.promotedFromSnapshot)
        ctx.beforeInstallRegistryKeys = snapshotRegistryLaunchKeys(prefix);
    if (ctx.promotedFromSnapshot) {
        installerState["installer_execution"] = "promoted_from_preinstall";
        if (skipFormalVerify && appType == "component") {
            registerSkippedComponent();
            return;
        }
        const auto detected = portable
            ? portableDestination(prefix, plan, path, shared || requiresWindow)
            : waitForInstalledEntries(prefix, plan, nullptr, serviceOnly).value(0);
        entry = resolveKnownEntry(prefix, arch, portable, strictFormalVerify, options.verifiedWindow, ctx.trial, plan, detected, notes);
        if ((entry.isEmpty() || !QFileInfo(entry).isFile()) && portable) {
            entry = portableDestination(prefix, plan, path, shared || requiresWindow);
            stagePortableExecutable(path, entry, hash, plan["portable_bundle"].toBool());
        }
    } else if (portable) {
        entry = portableDestination(prefix, plan, path, shared || requiresWindow);
        stagePortableExecutable(path, entry, hash, plan["portable_bundle"].toBool());
    } else if (options.runInstaller) {
        const bool compareInstallFiles = !existed || shared || options.forceInstaller || !custom.isEmpty();
        if (compareInstallFiles) ctx.beforeInstallFiles = snapshot(prefix);
        const auto &previous = ctx.beforeInstallFiles;
        const auto logFamily = installerRunLogFamily(installer, hash, prefix, arch, effectiveAutoWizard);
        const QString temp = prefix + "/drive_c/windows/temp";
        std::unique_ptr<QTemporaryDir> diagnostic;
        QString logPath;
        if (!logFamily.isEmpty() && (installer == "msi" || !effectiveAutoWizard)
                && containedPath(QFileInfo(temp).canonicalFilePath(), prefix)) {
            diagnostic = std::make_unique<QTemporaryDir>(temp + "/exeharbor-logs-XXXXXX");
            if (diagnostic->isValid())
                logPath = diagnostic->filePath("setup.log");
        }
        if (installer == "squirrel" && !verbs.contains(QStringLiteral("wine-mono")) && !cachedWineMono(wine).isEmpty()) {
            try {
                installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                verbs.append(QStringLiteral("wine-mono"));
                notes.append(QStringLiteral("Squirrel 安装引导器需要 .NET 运行时，已自动装入本机缓存的 Wine Mono。"));
                appendLog(paths, "container.log", "proactively installed cached wine-mono for squirrel installer\n");
            } catch (const Error &) {}
        }
        auto execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false, effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                      options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
        auto installerFailed = [](const InstallerRun &exec) {
            if (exec.needsRestart()) return false;
            if (!exec.burnFailure.isEmpty()) return true;
            if (exec.process.timedOut) return true;
            if (exec.nativeExit >= 0) return exec.nativeExit != 0;
            return exec.process.exitCode != 0;
        };
        auto decodeLog = [](const QByteArray &raw) -> QString {
            if (raw.isEmpty()) return {};
            return decodeAutoText(raw);
        };
        auto checkInnoCompletedLog = [&](InstallerRun &exec) {
            if (!exec.process.timedOut || logFamily != "inno" || logPath.isEmpty())
                return;
            const auto logText = decodeLog(readInstallerLog(logPath, logFamily));
            if (logText.contains(QStringLiteral("Installation process succeeded."))
                    || logText.contains(QStringLiteral("Log closed."))) {
                const auto env = wineEnv(prefix, arch);
                command(wineTool("wineserver", prefix), {"-k"}, 15000, env);
                exec.process.timedOut = false;
                exec.process.exitCode = 0;
                exec.nativeExit = 0;
                notes.append(QStringLiteral("Inno 安装日志已确认安装成功（结束时残留托盘/自启子进程），已安全收尾。"));
                appendLog(paths, "container.log", "inno setup.log confirmed completion after post-install child hang\n");
            }
        };
        checkInnoCompletedLog(execution);
        auto checkMsiCompletedLog = [&](InstallerRun &exec) {
            if (!exec.process.timedOut || installer != "msi" || logPath.isEmpty())
                return;
            const auto logEv = installerLogEvidence(readInstallerLog(logPath, logFamily),
                                                    exec.process.output + '\n' + exec.process.error, true, hash);
            if (logEv["msi_last_action"] == "INSTALL"
                    && logEv["msi_last_action_completed"] == true
                    && logEv["msi_action_failed"] != true) {
                command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                exec.process.timedOut = false;
                exec.process.exitCode = 0;
                exec.nativeExit = 0;
                notes.append(QStringLiteral("MSI 安装日志已确认 INSTALL 完成（残留后置子进程导致超时），已安全收尾。"));
                appendLog(paths, "container.log", "msi setup.log confirmed INSTALL completion after post-install child hang\n");
            }
        };
        checkMsiCompletedLog(execution);
        if (installerFailed(execution) && !execution.process.timedOut && version == "win7" && !effectiveAutoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const bool win10Retryable = execution.windowsRejected
                || ((installer == "inno" || installer == "inno-vscode") && code == 1)
                || (installer == "nsis" && (code == 2 || code == 118))
                || (installer == "wix" && code == 1)
                || (installer == "msi" && (code == 1603 || code == 67));
            if (win10Retryable) {
                const auto env = wineEnv(prefix, arch);
                const auto cfg = command(wineTool("wine", prefix), {"winecfg", "-v", "win10"}, 30000, env);
                command(wineTool("wineserver", prefix), {"-w"}, 15000, env);
                if (cfg.exitCode == 0) {
                    version = QStringLiteral("win10");
                    plan["win_version"] = version;
                    notes.append(QStringLiteral("安装器在 win7 下退出码 %1，已自动切换容器为 win10 重试安装。").arg(code));
                    appendLog(paths, "container.log",
                              QStringLiteral("auto-upgraded prefix to win10 after %1 exit=%2\n").arg(installer).arg(code).toUtf8());
                    execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                             effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                             options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                    checkInnoCompletedLog(execution);
                }
            }
        }
        if (installerFailed(execution) && !execution.process.timedOut && installer == "nsis" && !effectiveAutoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const bool hasScope = std::any_of(args.cbegin(), args.cend(), [](const QString &a) {
                return a.compare(QStringLiteral("/allusers"), Qt::CaseInsensitive) == 0
                    || a.compare(QStringLiteral("/currentuser"), Qt::CaseInsensitive) == 0;
            });
            if (code == 36 && !hasScope) {
                auto retryArgs = args;
                retryArgs.append(QStringLiteral("/allusers"));
                notes.append(QStringLiteral("NSIS MultiUser 返回退出码 36，已自动追加 /allusers 重试安装。"));
                appendLog(paths, "container.log", "auto-retrying NSIS MultiUser installer with /allusers\n");
                execution = runInstaller(paths, prefix, arch, path, installer, retryArgs, timeout, false,
                                         effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                         options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
            }
        }
        if (installerFailed(execution) && !execution.process.timedOut && logFamily == "inno" && !effectiveAutoWizard) {
            const auto logText = decodeLog(readInstallerLog(logPath, logFamily));
            const bool hasLang = std::any_of(args.cbegin(), args.cend(), [](const QString &a) {
                return a.startsWith(QStringLiteral("/LANG="), Qt::CaseInsensitive);
            });
            if (!hasLang && logText.contains(QStringLiteral("Unknown custom message name"), Qt::CaseInsensitive)) {
                auto retryArgs = args;
                retryArgs.append(QStringLiteral("/LANG=english"));
                notes.append(QStringLiteral("Inno 安装脚本在当前语言缺少自定义消息定义，已自动切换 /LANG=english 重试安装。"));
                appendLog(paths, "container.log", "auto-retrying Inno installer with /LANG=english after missing custom message\n");
                execution = runInstaller(paths, prefix, arch, path, installer, retryArgs, timeout, false,
                                         effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                         options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                checkInnoCompletedLog(execution);
            }
        }
        if (installerFailed(execution) && logFamily == "inno" && !effectiveAutoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const auto logData = readInstallerLog(logPath, logFamily);
            const auto logText = decodeLog(logData);
            const auto logEvidence = installerLogEvidence(logData, execution.process.output + '\n' + execution.process.error, execution.process.timedOut, hash);
            const int modernMajor = logEvidence["modern_dotnet_major"].toInt(0);
            if (modernMajor >= 6 && !cachedDotnetDesktop(modernMajor, arch).isEmpty()) {
                const auto dnVerb = QStringLiteral("dotnetdesktop%1").arg(modernMajor);
                if (!verbs.contains(dnVerb)) {
                    try {
                        if (execution.process.timedOut)
                            command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                        installVerbs(paths, prefix, arch, {dnVerb}, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(dnVerb);
                        notes.append(QStringLiteral("Inno 安装前置要求 .NET %1 Runtime，已自动装入本机离线缓存并重试安装。").arg(modernMajor));
                        appendLog(paths, "container.log", QStringLiteral("auto-installed cached %1 after inno failure\n").arg(dnVerb).toUtf8());
                        execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                 effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                                 options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                        checkInnoCompletedLog(execution);
                    } catch (const Error &) {}
                }
            } else if (!execution.process.timedOut && code == 1 && modernMajor < 6
                       && !cachedWineMono(wine).isEmpty() && !verbs.contains(QStringLiteral("wine-mono"))) {
                const bool dotnetMention = logText.contains(QStringLiteral(".NET"), Qt::CaseInsensitive)
                    || logText.contains(QStringLiteral("DotNet"), Qt::CaseInsensitive)
                    || logText.contains(QStringLiteral("InitializeSetup returned False"), Qt::CaseInsensitive)
                    || logText.contains(QStringLiteral("InitializeSetup raised an exception"), Qt::CaseInsensitive)
                    || logText.isEmpty();
                if (dotnetMention) {
                    try {
                        installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(QStringLiteral("wine-mono"));
                        notes.append(QStringLiteral("Inno 前置检查失败，已自动装入本机缓存的 Wine Mono 运行库并重试安装。"));
                        appendLog(paths, "container.log", "auto-installed cached wine-mono after inno exit=1\n");
                        execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                 effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                                 options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                        checkInnoCompletedLog(execution);
                    } catch (const Error &) {}
                }
            }
        }
        if (installerFailed(execution) && !execution.process.timedOut && installer == "msi" && !effectiveAutoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const auto rawLog = readInstallerLog(logPath, logFamily);
            const QString combinedOutput = QString::fromUtf8(execution.process.output + '\n' + execution.process.error)
                + QLatin1Char('\n') + decodeAutoText(rawLog);
            const bool hasAddLocal = std::any_of(args.cbegin(), args.cend(), [](const QString &a) {
                return a.startsWith(QStringLiteral("ADDLOCAL="), Qt::CaseInsensitive);
            });
            if ((code == 1603 || code == 67) && !hasAddLocal
                    && combinedOutput.contains(QStringLiteral("Node.js website.url"), Qt::CaseInsensitive)) {
                auto retryArgs = args;
                retryArgs.append(QStringLiteral("ADDLOCAL=NodeRuntime,npm"));
                notes.append(QStringLiteral("MSI 在写入 .url 快捷方式时返回 1603，已使用 ADDLOCAL=NodeRuntime,npm 自动重试。"));
                appendLog(paths, "container.log", "auto-retrying Node.js MSI with ADDLOCAL=NodeRuntime,npm\n");
                execution = runInstaller(paths, prefix, arch, path, installer, retryArgs, timeout, false,
                                         effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                         options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                checkMsiCompletedLog(execution);
            }
        }
        if (installerFailed(execution) && !effectiveAutoWizard) {
            const auto combinedRaw = execution.process.output + '\n' + execution.process.error;
            auto failLog = installerLogEvidence(readInstallerLog(logPath, logFamily), combinedRaw, execution.process.timedOut, hash);
            for (auto it = execution.burnFailure.constBegin(); it != execution.burnFailure.constEnd(); ++it)
                failLog.insert(it.key(), it.value());
            for (auto it = execution.childMsiFailure.constBegin(); it != execution.childMsiFailure.constEnd(); ++it)
                failLog.insert(it.key(), it.value());
            if (installer == "msi" && !execution.process.timedOut)
                addMsiFailureEvidence(failLog, path, prefix, arch, version, execution.nativeExit, execution.process.exitCode);
            const auto execFail = installerExecutionFailure(execution.process.timedOut, execution.process.exitCode, failLog, combinedRaw);
            const auto failReason = value(execFail, "reason");
            const bool monoStore = failLog["msi_mono_certificate_store_unimplemented"] == true;
            const bool needsClassicClr = !monoStore
                && (failReason == "installer_framework_missing"
                    || failReason == "installer_msi_framework_required"
                    || failLog["custom_action_clr_missing"] == true
                    || failLog["framework_installer_missing"] == true
                    || failLog["inno_framework_wait"] == true
                    || strings(execFail["missing_dlls"].toArray()).contains(QStringLiteral("mscoree.dll")));
            if (needsClassicClr && !verbs.contains(QStringLiteral("wine-mono")) && !cachedWineMono(wine).isEmpty()) {
                try {
                    if (execution.process.timedOut)
                        command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                    installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                    verbs.append(QStringLiteral("wine-mono"));
                    notes.append(QStringLiteral("安装阶段检测到 .NET Framework / CLR 依赖缺失（%1），已自动装入内置离线 Wine Mono 并重试安装。").arg(failReason));
                    appendLog(paths, "container.log", QStringLiteral("auto-installed bundled wine-mono after %1\n").arg(failReason).toUtf8());
                    execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                             effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                             options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                    checkInnoCompletedLog(execution);
                    checkMsiCompletedLog(execution);
                } catch (const Error &) {}
            } else if (!execution.process.timedOut && failReason == "missing_runtime") {
                const auto hinted = runtimeHints(strings(execFail["missing_dlls"].toArray()));
                const auto cache = winetricksCache();
                QStringList cachedRepairs;
                if (!cache.isEmpty()) {
                    for (const auto &v : hinted) {
                        if (verbs.contains(v)) continue;
                        const QFileInfo folder(cache + '/' + runtimeCacheSubdirectory(v));
                        if (!folder.isSymLink() && folder.isDir()
                                && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty())
                            cachedRepairs.append(v);
                    }
                }
                if (!cachedRepairs.isEmpty()) {
                    try {
                        installVerbs(paths, prefix, arch, cachedRepairs, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(cachedRepairs);
                        notes.append(QStringLiteral("安装程序缺少系统运行库（%1），已自动从本地 winetricks 缓存补齐并重试安装。").arg(cachedRepairs.join(", ")));
                        appendLog(paths, "container.log", QStringLiteral("auto-installed cached %1 after installer missing_runtime\n").arg(cachedRepairs.join(",")).toUtf8());
                        execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                 effectiveAutoWizard, logPath, options.acceptInstallerLicense, hash,
                                                 options.verifiedWindow.value("installer_payload").toObject(), version, activeRecipe);
                        checkInnoCompletedLog(execution);
                        checkMsiCompletedLog(execution);
                    } catch (const Error &) {}
                }
            }
        }
        if (!execution.installerPayload.isEmpty()) dependencyResult["installer_payload"] = execution.installerPayload;
        if (!execution.bootstrapEvidence.isEmpty()) dependencyResult["bootstrap_environment"] = execution.bootstrapEvidence;
        if (!execution.runtimeFile.isEmpty()) installerState["runtime_file_repair"] = execution.runtimeFile;
        if (execution.nativeExit >= 0)
            installerState["installer_native_exit_code"] = execution.nativeExit;
        bool recoveredDuringFormal = false;
        if (execution.needsRestart()) {
            installerState["installer_execution"] = "restart_pending";
            ctx.reportStage("formal_restart");
            finishInstallerRestart(paths, prefix, arch, execution);
            installerState["installer_execution"] = "restart_completed";
        } else {
            try {
                if (!execution.burnFailure.isEmpty())
                    throw Error(QStringLiteral("安装引导器应用失败（%1）。")
                        .arg(value(execution.burnFailure, "burn_apply_hresult")));
                failInstaller(execution.process, execution.nativeExit);
            } catch (const Error &error) {
                // When preinstall or DB already verified this installer, first check if the verified entry is already on disk,
                // otherwise roll back shared container cleanly and recover in a dedicated container from verified snapshot/plan.
                if (skipFormalVerify && !strictFormalVerify) {
                    const QString existingEntry = resolveKnownEntry(
                        prefix, arch, portable, false, options.verifiedWindow, ctx.trial, plan, {}, notes);
                    if (!existingEntry.isEmpty() && QFileInfo(existingEntry).isFile()) {
                        entry = existingEntry;
                        recoveredDuringFormal = true;
                        appendLog(paths, "container.log",
                                  QStringLiteral("formal installer exited non-zero after preinstall success, but verified entry already exists: %1\n")
                                      .arg(existingEntry).toUtf8());
                        notes.append(bi("正式安装器返回非零状态，但预安装已验证的程序入口已完整就绪，已继续完成登记。",
                                        "Formal installer returned non-zero, but the preinstall-verified executable is already in place; proceeding with registration."));
                    } else if (recoverInDedicatedContainer(QString::fromUtf8(error.what()).left(160))) {
                        recoveredDuringFormal = true;
                    }
                }
                if (!recoveredDuringFormal) {
                    const auto output = execution.process.output + '\n' + execution.process.error;
                    auto log = installerLogEvidence(readInstallerLog(logPath, logFamily), output, execution.process.timedOut, hash);
                    for (auto it = execution.burnFailure.constBegin(); it != execution.burnFailure.constEnd(); ++it)
                        log.insert(it.key(), it.value());
                    for (auto it = execution.childMsiFailure.constBegin(); it != execution.childMsiFailure.constEnd(); ++it)
                        log.insert(it.key(), it.value());
                    if (execution.windowsRejected) log["installer_required_windows"] = "win10";
                    if (execution.webViewDnsFailure) log["webview2_bootstrap_dns_failure"] = true;
                    if (!execution.process.timedOut)
                        addWebViewInstallerEvidence(log, path, installer, prefix, execution.process.exitCode);
                    if (installer == "msi" && !execution.process.timedOut)
                        addMsiFailureEvidence(log, path, prefix, arch, version, execution.nativeExit, execution.process.exitCode);
                    auto failure = installerExecutionFailure(execution.process.timedOut, execution.process.exitCode, log, output);
                    failure["installer_log_evidence"] = log;
                    throw Error(QString::fromUtf8(error.what()), 1, failure);
                }
            }
        }
        if (!recoveredDuringFormal && (!readinessMode.isEmpty() || options.forceInstaller)
                && startupError(execution.process.output + execution.process.error)) {
            if (skipFormalVerify && !strictFormalVerify) {
                appendLog(paths, "container.log", "ignored non-fatal formal installer stderr noise because preinstall verification already succeeded\n");
            } else {
                throw Error(QStringLiteral("安装器退出后仍检测到错误。请检查 container.log。"));
            }
        }
        if (skipFormalVerify && appType == "component") {
            registerSkippedComponent();
            return;
        }
        if (!recoveredDuringFormal && !options.requireLogin && !serviceOnly && (handoff.isEmpty() || componentOnly) && custom.isEmpty()
                && (options.verifiedWindow.isEmpty() || readinessMode == "component_registry" || readinessMode == "vulkan_runtime" || readinessMode == "vfw_codec" || readinessMode == "winmerge_plugin" || readinessMode == "shell_extension" || readinessMode == "native_messaging_host")) {
            auto component = inspectInstallerComponent(path, installer, arch, wineEnv(prefix, arch), hash,
                installer == "wix" ? readInstallerLog(logPath, {}) : QByteArray{});
            if (component.contains("reason"))
                throw Error(QStringLiteral("未核实原包组件及其宿主功能。"), 1, component);
            if (componentOnly && !targetProof(DetectComponent, component)) {
                const auto host = obsModuleEvidence(paths, prefix, previous, hash, wineEnv(prefix, arch));
                if (!host.isEmpty())
                    throw Error(QStringLiteral("需要在 OBS Studio 中验证插件功能。"), 1, host);
                throw Error(QStringLiteral("未核实原包对应的组件及其验收证据。"), 1, {{"reason", "component_evidence_missing"}});
            }
            if (readinessMode == "vulkan_runtime" && (!componentProof(component) || component["mode"] != readinessMode
                    || component != options.verifiedWindow["runtime_receipt"].toObject()))
                throw Error(QStringLiteral("正式安装的 Vulkan 加载器或设备枚举结果与试装不一致。"), 1, {{"reason", "vulkan_runtime_unverified"}});
            if ((readinessMode == "winmerge_plugin" || readinessMode == "shell_extension" || readinessMode == "native_messaging_host")
                    && (!componentProof(component) || component["mode"] != readinessMode
                    || component != options.verifiedWindow["plugin_receipt"].toObject()))
                throw Error(QStringLiteral("正式安装的插件或宿主功能与试装不一致。"), 1,
                            {{"reason", readinessMode == "native_messaging_host" ? "native_messaging_protocol_unverified"
                                : readinessMode == "shell_extension" ? "shell_handler_unverified" : "plugin_function_unverified"}});
            if (readinessMode == "vfw_codec" && (!componentProof(component)
                    || component["mode"] != "vfw_codec" || component["package_sha256"] != options.verifiedWindow["package_sha256"]
                    || component["installed_files"] != options.verifiedWindow["installed_files"]
                    || component["activated_handlers"] != options.verifiedWindow["activated_handlers"]
                    || component["lossless_bgr24"] != options.verifiedWindow["lossless_bgr24"]))
                throw Error(QStringLiteral("正式安装的编解码驱动或功能与试装不一致。"), 1, {{"reason", "component_evidence_missing"}});
            if (readinessMode == "component_registry") {
                QStringList fields{"mode", "framework_sdk", "msbuild_tools", "product_code", "installed_files"};
                if (componentOnly)
                    fields.append({"verified_key_files", "verified_registry_files", "verified_payload_files"});
                if (options.verifiedWindow.contains("products"))
                    fields.append({"products", "architecture_exclusions"});
                QStringList differences;
                for (const auto &field : fields)
                    if (component.value(field) != options.verifiedWindow.value(field))
                        differences.append(field);
                if (!componentProof(component) || !differences.isEmpty())
                    throw Error(QStringLiteral("正式安装的 MSI 产品或组件文件与试装不一致。"), 1,
                                {{"reason", "component_evidence_missing"}, {"component_receipt_differences", jsonArray(differences)}});
            }
            if (componentProof(component)) {
                ctx.reportStage("formal_verification");
                if (installerState.contains("runtime_file_repair")) component["runtime_file_repair"] = installerState["runtime_file_repair"];
                component["installer_native_exit_code"] = installerState["installer_native_exit_code"];
                component["installer_execution"] = installerState["installer_execution"];
                if (options.verifyFormal)
                    options.verifyFormal(component);
                QString componentKey = value(component, "product_code");
                if (component["mode"] == "vulkan_runtime") componentKey = "vulkan:" + hash;
                if (component["mode"] == "vfw_codec") componentKey = "vfw:" + hash;
                if (component["mode"] == "winmerge_plugin") componentKey = "winmerge:" + hash;
                if (component["mode"] == "shell_extension") componentKey = "shell:" + hash;
                if (component["mode"] == "native_messaging_host") componentKey = "native-messaging:" + hash;
                db.query("INSERT INTO local_components(container_id,product_code,sha256,evidence_json,created_at) "
                         "VALUES(?,?,?,?,?) ON CONFLICT(container_id,product_code) DO UPDATE SET sha256=excluded.sha256,"
                         "evidence_json=excluded.evidence_json,created_at=excluded.created_at",
                         {containerId, componentKey, hash, compact(component), now()});
                db.audit("component.install", appid, component);
                ctx.markStageCompleted(db, paths, wine, InstallStage::Register);
                ctx.checkpoint.status = QStringLiteral("completed");
                saveInstallCheckpointQuietly(&db, ctx.checkpoint);
                pruneInstallTasksQuietly(&db);
                ctx.earlyResult = {{"status", "installed-component"}, {"appid", appid}, {"plan", plan}, {"container_path", prefix},
                                   {"component_verified", true}, {"launch_verified", false}, {"readiness", component},
                                   {"install_task_id", ctx.checkpoint.taskId}};
                ctx.earlyDone = true;
                return;
            }
        }
        if (!recoveredDuringFormal) {
            entry = waitForInstalledEntries(prefix, plan, compareInstallFiles ? &previous : nullptr, serviceOnly).value(0);
            if (entry.isEmpty() && logFamily == "installshield" && execution.nativeExit == 0) {
                const auto failure = installShieldPrerequisiteFailure(readInstallerLog(logPath, logFamily));
                if (!failure.isEmpty())
                    throw Error(QStringLiteral("InstallShield 在启动产品安装前停止，需要离线 .NET Framework 4.8。"), 1, failure);
            }
            if (entry.isEmpty() && compareInstallFiles && !options.requireLogin && !serviceOnly
                    && (handoff.isEmpty() || componentOnly)) {
                const auto host = obsModuleEvidence(paths, prefix, previous, hash, wineEnv(prefix, arch));
                if (!host.isEmpty())
                    throw Error(QStringLiteral("已安装 OBS 插件，需要在匹配的 OBS Studio 宿主中验证加载和功能。"), 1, host);
            }
        }
    } else {
        ctx.checkpoint.status = QStringLiteral("interrupted");
        saveInstallCheckpointQuietly(&db, ctx.checkpoint);
        ctx.earlyResult = outcome("prepared", plan, plan, prefix, false, notes, ctx.trial, dependencyResult);
        ctx.earlyResult.insert(QStringLiteral("install_task_id"), ctx.checkpoint.taskId);
        ctx.earlyDone = true;
        return;
    }
    if (componentOnly)
        throw Error(QStringLiteral("正式安装缺少原包对应的组件完整性证明。"), 1, {{"reason", "component_evidence_missing"}});
    ctx.reportStage("formal_entry");
    entry = resolveKnownEntry(prefix, arch, portable, strictFormalVerify, options.verifiedWindow, ctx.trial, plan, entry, notes);
    if ((entry.isEmpty() || !QFileInfo(drivePath(prefix, entry)).isFile())
            && !(skipFormalVerify && !hasMainWindow)) {
        if (!recoverInDedicatedContainer(QStringLiteral("entry_not_found_in_shared_prefix")))
            throw Error(QStringLiteral("未在 Wine 前缀中找到可启动的程序。"));
    }
    if ((entry.isEmpty() || !QFileInfo(drivePath(prefix, entry)).isFile())
            && !(skipFormalVerify && !hasMainWindow))
        throw Error(QStringLiteral("未在 Wine 前缀中找到可启动的程序。"));
    if (!options.verifiedWindow.contains("app_type") && !entry.isEmpty()
            && appType == "gui" && isConsoleExecutable(entry)) {
        appType = QStringLiteral("console");
        hasMainWindow = false;
    }
    if (!entry.isEmpty()) {
        const QFileInfo entryInfo(entry);
        int neededMajor = 0;
        const QString rcPath = entryInfo.dir().filePath(entryInfo.completeBaseName() + QStringLiteral(".runtimeconfig.json"));
        if (QFileInfo(rcPath).isFile()) {
            QByteArray raw = readFile(rcPath);
            if (raw.startsWith("\xEF\xBB\xBF"))
                raw = raw.mid(3);
            const auto rcDoc = parseJson(raw).toObject();
            const auto ro = rcDoc["runtimeOptions"].toObject();
            QList<QJsonObject> fws;
            if (ro["framework"].isObject())
                fws.append(ro["framework"].toObject());
            for (const auto &v : ro["frameworks"].toArray())
                if (v.isObject()) fws.append(v.toObject());
            for (const auto &fw : fws) {
                const auto fwName = value(fw, "name");
                const auto fwVer = value(fw, "version");
                if (fwName.contains(QStringLiteral("WindowsDesktop"), Qt::CaseInsensitive)
                        || fwName.contains(QStringLiteral("NETCore"), Qt::CaseInsensitive)) {
                    const int maj = fwVer.section('.', 0, 0).toInt();
                    if (maj >= 6 && maj > neededMajor)
                        neededMajor = maj;
                }
            }
        }
        if (neededMajor == 0 && entryInfo.isFile() && entryInfo.size() <= 128 * 1024 * 1024) {
            QFile bin(entry);
            if (bin.open(QIODevice::ReadOnly)) {
                QByteArray sample = bin.read(2 * 1024 * 1024);
                constexpr qint64 tailLimit = 4 * 1024 * 1024;
                if (entryInfo.size() > 2 * 1024 * 1024) {
                    const qint64 tailPos = qMax<qint64>(2 * 1024 * 1024, entryInfo.size() - tailLimit);
                    if (bin.seek(tailPos))
                        sample.append(bin.read(tailLimit));
                }
                if (sample.contains("Microsoft.WindowsDesktop.App") || sample.contains("Microsoft.NETCore.App")) {
                    static const QRegularExpression embeddedFw(
                        R"rx("name"\s*:\s*"Microsoft\.(?:WindowsDesktop|NETCore)\.App"\s*,\s*"version"\s*:\s*"(\d{1,2})\.)rx");
                    const auto text = QString::fromLatin1(sample.constData(), sample.size());
                    for (auto it = embeddedFw.globalMatch(text); it.hasNext();) {
                        const int maj = it.next().captured(1).toInt();
                        if (maj >= 6 && maj > neededMajor)
                            neededMajor = maj;
                    }
                }
            }
        }
        if (neededMajor >= 6 && !cachedDotnetDesktop(neededMajor, arch).isEmpty()) {
            const QString sharedDir = prefix + QStringLiteral("/drive_c/Program Files/dotnet/shared/Microsoft.WindowsDesktop.App");
            const auto installedVers = QDir(sharedDir).entryList(
                {QStringLiteral("%1.*").arg(neededMajor)}, QDir::Dirs | QDir::NoDotAndDotDot);
            const auto dnVerb = QStringLiteral("dotnetdesktop%1").arg(neededMajor);
            if (installedVers.isEmpty() && !verbs.contains(dnVerb)) {
                try {
                    installVerbs(paths, prefix, arch, {dnVerb}, qMin(runtimeTimeout, 180), version, hash);
                    verbs.append(dnVerb);
                    notes.append(QStringLiteral("检测到应用依赖 .NET %1 Desktop Runtime，已自动从本地缓存装入。").arg(neededMajor));
                    appendLog(paths, "container.log", QStringLiteral("auto-installed %1 for %2\n").arg(dnVerb, entryInfo.fileName()).toUtf8());
                } catch (const Error &) {}
            }
        }
        const auto entryImports = executableImportLibraries(entry);
        if (neededMajor == 0 && (isManagedExecutable(entry) || entryImports.contains(QStringLiteral("mscoree.dll")))
                && !verbs.contains(QStringLiteral("wine-mono"))
                && !cachedWineMono(wine).isEmpty()
                && !QDir(prefix + QStringLiteral("/drive_c/windows/mono")).exists()) {
            try {
                installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                verbs.append(QStringLiteral("wine-mono"));
                notes.append(QStringLiteral("检测到已安装入口依赖经典 .NET CLR，已自动装入内置离线 Wine Mono。"));
                appendLog(paths, "container.log", QStringLiteral("auto-installed bundled wine-mono for managed entry %1\n").arg(entryInfo.fileName()).toUtf8());
            } catch (const Error &) {}
        }
        if (!entryImports.isEmpty()) {
            const auto cache = winetricksCache();
            if (!cache.isEmpty()) {
                const auto hinted = runtimeHints(entryImports);
                QStringList neededCached;
                for (const auto &v : hinted) {
                    if (verbs.contains(v)) continue;
                    if (v != QStringLiteral("vb6run") && v != QStringLiteral("vcrun6sp6")) continue;
                    const bool alreadyPresent = (v == QStringLiteral("vb6run"))
                        ? (QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/system32/msvbvm60.dll"))
                            || QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/syswow64/msvbvm60.dll")))
                        : (QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/system32/mfc42.dll"))
                            || QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/syswow64/mfc42.dll")));
                    if (alreadyPresent) continue;
                    const QFileInfo folder(cache + '/' + runtimeCacheSubdirectory(v));
                    if (!folder.isSymLink() && folder.isDir()
                            && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty())
                        neededCached.append(v);
                }
                if (!neededCached.isEmpty()) {
                    try {
                        installVerbs(paths, prefix, arch, neededCached, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(neededCached);
                        notes.append(QStringLiteral("检测到已安装程序导入经典运行库（%1），已自动从本地 winetricks 缓存补齐。").arg(neededCached.join(", ")));
                        appendLog(paths, "container.log", QStringLiteral("auto-installed cached %1 for %2\n").arg(neededCached.join(","), entryInfo.fileName()).toUtf8());
                    } catch (const Error &) {}
                }
            }
        }
    }
    if (!entry.isEmpty() && shared && !db.one("SELECT id FROM apps WHERE container_id=? AND lower(entry)=lower(?) AND appid<>?",
                          {containerId, entry, appid}).isEmpty()) {
        if (!recoverInDedicatedContainer(QStringLiteral("shared_prefix_entry_collision")))
            throw Error(QStringLiteral("此安装器会覆盖共用前缀内的其他已安装应用，已停止安装。"));
    }
    if (!entry.isEmpty() && shared) {
        const auto entryFile = QFileInfo(entry).fileName();
        const auto peers = db.all("SELECT entry,exe_sha256 FROM apps WHERE container_id=? AND appid<>?", {containerId, appid});
        bool conflict = false;
        for (const auto &item : peers) {
            const auto peer = item.toObject();
            if (QFileInfo(value(peer, "entry")).fileName().compare(entryFile, Qt::CaseInsensitive) == 0
                    && (!applicationWindows.isEmpty() || !installerApplicationWindows(value(peer, "exe_sha256")).isEmpty())) {
                conflict = true;
                break;
            }
        }
        if (conflict && !recoverInDedicatedContainer(QStringLiteral("application_windows_version_conflict")))
            throw Error(QStringLiteral("两个应用使用同名入口，共用前缀无法独立设置它们的 Windows 版本。"), 1,
                        {{"reason", "application_windows_version_conflict"}});
    }
    if (!entry.isEmpty() && !applicationWindows.isEmpty()) {
        if (!matchesApplicationWindows(entry, applicationWindows))
            throw Error(QStringLiteral("已装入口与审核过的应用级 Windows 版本配置不一致。"), 1,
                        {{"reason", "application_windows_entry_unverified"}});
        applyApplicationWindows(prefix, arch, applicationWindows);
        dependencyResult["application_windows"] = applicationWindows;
        db.audit("app.windows_compatibility", appid, applicationWindows);
    }
    for (const auto &item : applyDependencies(db, paths, prefix, plan, custom, "install", timeout, entry, containerId))
        customResult.append(item);
    if (!custom.isEmpty())
        dependencyResult.insert("custom", customResult);
    ctx.markStageCompleted(db, paths, wine, InstallStage::Formal);
}

void Lifecycle::stageVerify(InstallContext &ctx)
{
    const auto &options = ctx.options;
    const auto resolveFinalName = [&]() {
        const QString preferredFallback = !ctx.preinstallResolvedName.isEmpty() ? ctx.preinstallResolvedName : ctx.name;
        if (!ctx.entry.isEmpty() && QFileInfo(ctx.entry).isFile()) {
            const QString effInstallDir = ctx.installer == "portable-python-sfx"
                ? portableSfxDirectory(ctx.prefix, ctx.hash)
                : QFileInfo(ctx.entry).absolutePath();
            const QString resolved = resolveInstalledAppDisplayName(ctx.prefix, effInstallDir, ctx.entry, preferredFallback);
            if (!resolved.isEmpty() && (!isInstallerLikeAppName(resolved) || ctx.preinstallResolvedName.isEmpty()))
                ctx.name = resolved;
            else if (!ctx.preinstallResolvedName.isEmpty())
                ctx.name = ctx.preinstallResolvedName;
        } else if (!ctx.preinstallResolvedName.isEmpty()) {
            ctx.name = ctx.preinstallResolvedName;
        }
    };
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Verify)) {
        const QString savedName = value(ctx.loadedCheckpoint.state, "name");
        if (!savedName.isEmpty() && !isInstallerLikeAppName(savedName))
            ctx.name = savedName;
        else
            resolveFinalName();
        // R7: Never trust an arbitrary desktop path from SQLite; accept only managed applications -wine.desktop or regenerate.
        const QString savedDesktop = value(ctx.loadedCheckpoint.state, "desktop");
        const bool savedDesktopValid = !savedDesktop.isEmpty()
            && !QFileInfo(savedDesktop).isSymLink()
            && QFileInfo(savedDesktop).absolutePath() == absolutePath(paths.applications())
            && savedDesktop.endsWith(QStringLiteral("-wine.desktop"))
            && QFileInfo(savedDesktop).isFile();
        if (savedDesktopValid)
            ctx.desktop = savedDesktop;
        else if (!ctx.entry.isEmpty() && (ctx.hasMainWindow || ctx.console || ctx.appType == "console"))
            ctx.desktop = appShortcut(paths, ctx.appid, ctx.name, ctx.entry, ctx.console || ctx.appType == "console",
                                      ctx.hash, ctx.preinstallIconPng);
        ctx.notes.append(QStringLiteral("已复用检查点验收结果，跳过 verify 阶段直接登记。"));
        return;
    }

    ctx.markStageRunning(db, InstallStage::Verify);
    const auto &prefix = ctx.prefix;
    const auto &arch = ctx.arch;
    const auto &entry = ctx.entry;
    const auto &appid = ctx.appid;
    const auto &hash = ctx.hash;
    const auto &handoff = ctx.handoff;
    const auto &expectedTitle = ctx.expectedTitle;
    const auto &readinessMode = ctx.readinessMode;
    const auto &plan = ctx.plan;
    const auto &installerState = ctx.installerState;
    const bool requiresWindow = ctx.requiresWindow;
    const bool skipFormalVerify = ctx.skipFormalVerify;
    const bool console = ctx.console;
    const bool serviceOnly = ctx.serviceOnly;
    const bool portable = ctx.portable;

    if (requiresWindow && skipFormalVerify) {
        QJsonObject readiness = options.verifiedWindow;
        readiness.remove(QStringLiteral("icon_png_base64"));
        db.audit("app.window", appid, {{"entry", entry}, {"title", handoff.isEmpty() ? options.verifiedWindow["title"] : QJsonValue(expectedTitle)},
                 {"container", prefix}, {"readiness", readiness}, {"entry_sha256", entry.isEmpty() ? QString{} : sha256(entry)},
                 {"app_type", ctx.appType}, {"has_main_window", ctx.hasMainWindow},
                 {"formal_verification_skipped", true}, {"preinstall_verified", true},
                 {"wine_runtime_identity", wineProofRuntimeIdentity(prefix)},
                 {"wine_runtime", wineRuntimeDirectory(prefix)}, {"recovery_task", options.recoveryTask}});
    } else if (requiresWindow) {
        ctx.reportStage("formal_window");
        QJsonObject evidence;
        if (!options.forceInstaller && readinessMode.isEmpty()) {
            verifyInstalledWindow(paths, entry, value(options.verifiedWindow, "title"), prefix, arch);
        } else {
            if (console) {
                QByteArray diagnostics;
                const auto argument = value(options.verifiedWindow["console_probe"].toObject(), "argument");
                evidence = observeConsole(entry, wineEnv(prefix, arch), argument, &diagnostics, hash);
                const auto expectedProbe = options.verifiedWindow["console_probe"].toObject();
                if (expectedProbe.contains("offline_bootstrap")
                        && expectedProbe["offline_bootstrap"] != evidence["console_probe"].toObject()["offline_bootstrap"])
                    throw Error(QStringLiteral("正式安装未核实试装时的离线命令行引导。"), 1, {{"reason", "console_bootstrap_unverified"}});
                if (expectedProbe["evidence"] == "publisher_sdk_script" && expectedProbe != evidence["console_probe"].toObject())
                    throw Error(QStringLiteral("正式安装的 SDK 回执与试装不一致。"), 1, {{"reason", "installer_payload_unverified"}});
                const auto expected = expectedProbe["frameworks"].toArray();
                const auto actual = evidence["console_probe"].toObject()["frameworks"].toArray();
                if (!consoleProof(evidence) || !std::all_of(expected.begin(), expected.end(),
                        [&](const QJsonValue &framework) { return actual.contains(framework); })) {
                    if (!diagnostics.isEmpty())
                        appendLog(paths, "launch.log", diagnostics);
                    throw Error(QStringLiteral("正式安装的命令行程序未通过启动验证。"));
                }
                if (!evidence.contains("installed_records"))
                    evidence["installed_records"] = jsonArray(installationRecords(prefix));
            } else {
                if (serviceOnly) {
                    evidence = inspectBackground(entry, arch, wineEnv(prefix, arch), true);
                    if (!targetProof(DetectService, evidence)) {
                        if (!evidence.contains("reason")) evidence["reason"] = "service_evidence_missing";
                        throw Error(QStringLiteral("未核实该入口拥有持续运行的 Windows 服务。"), 1, evidence);
                    }
                } else {
                    if (expectedTitle.isEmpty() && (readinessMode == "main" || readinessMode.isEmpty()))
                        evidence = publisherBrowser(paths, hash, entry, prefix, arch, 45000);
                    if (evidence.isEmpty())
                        evidence = verifyDetectedWindow(paths, entry, prefix, arch, readinessMode, false, expectedTitle, portable ? QString{} : hash,
                                                        !options.recipe.isEmpty() ? options.recipe : plan["recipe"].toObject());
                    if (!value(evidence, "reason").isEmpty() || !sameBrowserRoute(options.verifiedWindow, evidence))
                        throw Error(QStringLiteral("正式安装未核实试装时的浏览器界面。"), 1, evidence);
                }
                if (!value(options.verifiedWindow, "registration").isEmpty()
                        && (evidence["registration"] != options.verifiedWindow["registration"]
                            || evidence["service"] != options.verifiedWindow["service"]))
                    throw Error(QStringLiteral("正式安装的后台注册类型或服务名与试装不一致。"));
                verifyMsiStartupServices(evidence, entry, prefix, plan, ctx.beforeInstallFiles);
                if (evidence.value("reason") == "companion_service_not_running")
                    throw Error(QStringLiteral("正式安装的登录启动项已运行，但 MSI 声明的随附服务未通过启动验收。"), 1, evidence);
                if (evidence.value("reason") == "application_exited")
                    throw Error(QStringLiteral("随附服务检查完成后，未确认登录启动项仍在运行。"), 1, evidence);
                if (options.verifiedWindow.contains("startup_services")
                        && options.verifiedWindow["startup_services"] != evidence["startup_services"])
                    throw Error(QStringLiteral("正式安装的随附服务回执与试装不一致。"), 1, evidence);
            }
            ctx.reportStage("formal_verification");
            const auto installed = strings(evidence["installed_records"].toArray());
            QStringList records;
            for (const auto &item : installed)
                if (!ctx.beforeInstallRecords.contains(item))
                    records.append(item);
            evidence["registry_install_records"] = jsonArray(records);
            QJsonArray changed;
            const auto after = registry(prefix);
            for (auto hive = after.cbegin(); hive != after.cend(); ++hive)
                if (ctx.beforeInstallRegistry.value(hive.key()) != hive.value())
                    changed.append(hive.key());
            evidence["diff"] = QJsonObject{{"registry_changed", changed}};
            for (auto status = installerState.constBegin(); status != installerState.constEnd(); ++status)
                evidence.insert(status.key(), status.value());
            for (const auto &expected : options.verifiedWindow["registry_install_records"].toArray())
                if (!installed.contains(expected.toString()))
                    throw Error(QStringLiteral("正式安装缺少试装时写入的卸载注册项。"));
            if (options.verifiedWindow.contains("java_jar_sha256")
                    && options.verifiedWindow["java_jar_sha256"] != evidence["java_jar_sha256"])
                throw Error(QStringLiteral("正式安装的 Java 产品 JAR 与试装不一致。"));
            if (options.verifyFormal)
                options.verifyFormal(evidence);
        }
        db.audit("app.window", appid, {{"entry", entry}, {"title", handoff.isEmpty() ? options.verifiedWindow["title"] : QJsonValue(expectedTitle)},
                 {"container", prefix}, {"readiness", evidence}, {"entry_sha256", sha256(entry)},
                 {"wine_runtime_identity", wineProofRuntimeIdentity(prefix)}, {"wine_runtime", wineRuntimeDirectory(prefix)}, {"recovery_task", options.recoveryTask}});
    }
    ctx.reportStage("formal_shortcut");
    resolveFinalName();
    if (!entry.isEmpty() && (ctx.hasMainWindow || console || ctx.appType == "console"))
        ctx.desktop = appShortcut(paths, appid, ctx.name, entry, console || ctx.appType == "console",
                                  ctx.hash, ctx.preinstallIconPng);
    ctx.markStageCompleted(db, paths, wine, InstallStage::Verify);
}

QJsonObject Lifecycle::stageRegister(InstallContext &ctx)
{
    const auto &options = ctx.options;
    ctx.markStageRunning(db, InstallStage::Register);
    const auto &prefix = ctx.prefix;
    const auto &arch = ctx.arch;
    const auto &entry = ctx.entry;
    const auto &desktop = ctx.desktop;
    const auto &appid = ctx.appid;
    const auto &hash = ctx.hash;
    const auto &path = ctx.path;
    const auto &plan = ctx.plan;
    const auto &installer = ctx.installer;
    const auto &info = ctx.info;
    const auto &appType = ctx.appType;
    const bool hasMainWindow = ctx.hasMainWindow;
    const bool requiresWindow = ctx.requiresWindow;
    const bool skipFormalVerify = ctx.skipFormalVerify;
    const bool console = ctx.console;

    const auto installDirectory = installer == "portable-python-sfx"
        ? portableSfxDirectory(prefix, hash)
        : (entry.isEmpty() ? (prefix + QStringLiteral("/drive_c")) : QFileInfo(entry).absolutePath());
    if (!entry.isEmpty() && QFileInfo(entry).isFile() && isInstallerLikeAppName(ctx.name)) {
        const QString resolved = resolveInstalledAppDisplayName(prefix, installDirectory, entry, ctx.name);
        if (!resolved.isEmpty())
            ctx.name = resolved;
    }
    const auto &name = ctx.name;
    const QString validOverride = validatedWineOverlayDir(paths, options.wineRuntimeOverride);
    db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window,wine_runtime_override) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(appid) DO UPDATE SET name=excluded.name,exe_sha256=excluded.exe_sha256,"
             "container_id=excluded.container_id,install_dir=excluded.install_dir,entry=excluded.entry,"
             "desktop_file=excluded.desktop_file,installed_at=excluded.installed_at,source_exe=excluded.source_exe,"
             "app_type=excluded.app_type,has_main_window=excluded.has_main_window,wine_runtime_override=excluded.wine_runtime_override",
             {appid, name, hash, ctx.containerId, installDirectory, entry, desktop, now(), path, appType, hasMainWindow ? 1 : 0, validOverride});
    QJsonArray suiteApps;
    if (!ctx.serviceOnly && !ctx.componentOnly && ctx.containerId > 0) {
        SuiteDiscoveryOptions discOpts;
        discOpts.primaryEntry = entry;
        discOpts.primaryName = name;
        discOpts.installerKind = installer;
        discOpts.plan = plan;
        discOpts.beforeFiles = ctx.beforeInstallFiles.isEmpty() ? nullptr : &ctx.beforeInstallFiles;
        discOpts.beforeRegistryKeys = (ctx.existed && !ctx.promotedFromSnapshot) ? &ctx.beforeInstallRegistryKeys : nullptr;
        discOpts.prefixExistedBeforeInstall = ctx.existed && !ctx.promotedFromSnapshot;
        const QDir pfxDir(prefix);
        for (const auto &rowVal : db.all("SELECT entry, launch_args FROM apps WHERE container_id=? AND appid<>?",
                                         {ctx.containerId, appid})) {
            const auto row = rowVal.toObject();
            const QString exEntry = QDir::cleanPath(value(row, "entry"));
            const QString exRel = pfxDir.relativeFilePath(exEntry).toLower();
            const QString exArgs = value(row, "launch_args").trimmed().toLower();
            if (exRel.startsWith(QStringLiteral("drive_c/"))) {
                discOpts.existingDbEntriesLower.insert(exRel + QLatin1Char('|') + exArgs);
                if (exArgs.isEmpty())
                    discOpts.existingDbEntriesLower.insert(exRel);
            }
        }

        const auto discovered = discoverInstalledSuiteApps(prefix, discOpts);
        QSet<QString> usedIds{appid};
        for (const auto &comp : discovered) {
            if (comp.isPrimary)
                continue;
            QString companionId = appid + QLatin1Char('-') + comp.slug;
            int dupN = 2;
            while (usedIds.contains(companionId) || !db.one("SELECT 1 FROM apps WHERE appid=? LIMIT 1", {companionId}).isEmpty())
                companionId = QStringLiteral("%1-%2-%3").arg(appid, comp.slug).arg(dupN++);
            if (!safeComponent(companionId))
                continue;
            usedIds.insert(companionId);

            const bool compConsole = (comp.appType == QLatin1String("console"));
            QString companionDesktop;
            try {
                companionDesktop = appShortcut(paths, companionId, comp.displayName, comp.entry, compConsole);
            } catch (const Error &) {}
            const QString companionArgs = comp.launchArgs.isEmpty() ? QStringLiteral("") : comp.launchArgs;
            const QString companionSha = QFileInfo(comp.entry).isFile() ? sha256(comp.entry) : QString{};
            const QString companionDir = QFileInfo(comp.entry).absolutePath();
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,"
                     "source_exe,app_type,has_main_window,wine_runtime_override,launch_args) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(appid) DO UPDATE SET name=excluded.name,"
                     "exe_sha256=excluded.exe_sha256,container_id=excluded.container_id,install_dir=excluded.install_dir,"
                     "entry=excluded.entry,desktop_file=excluded.desktop_file,installed_at=excluded.installed_at,"
                     "source_exe=excluded.source_exe,app_type=excluded.app_type,has_main_window=excluded.has_main_window,"
                     "wine_runtime_override=excluded.wine_runtime_override,launch_args=excluded.launch_args",
                     {companionId, comp.displayName, companionSha, ctx.containerId, companionDir, comp.entry,
                      companionDesktop, now(), path, comp.appType, comp.hasMainWindow ? 1 : 0, validOverride,
                      companionArgs});
            db.audit("app.install", companionId, {{"entry", comp.entry}, {"launch_args", comp.launchArgs},
                                                  {"desktop", companionDesktop}, {"container", prefix},
                                                  {"suite_primary", appid}, {"app_type", comp.appType},
                                                  {"has_main_window", comp.hasMainWindow},
                                                  {"discovery_sources", QJsonArray::fromStringList(comp.sources)},
                                                  {"discovery_score", comp.score}});
            suiteApps.append(QJsonObject{{"appid", companionId}, {"name", comp.displayName},
                                         {"entry", comp.entry}, {"launch_args", comp.launchArgs},
                                         {"desktop_file", companionDesktop},
                                         {"sources", QJsonArray::fromStringList(comp.sources)}});
        }
    }
    db.audit("app.install", appid, {{"entry", entry}, {"desktop", desktop}, {"container", prefix}, {"hit", info["hit"]},
                                    {"plan_id", info["plan_id"]}, {"recovery_task", options.recoveryTask},
                                    {"app_type", appType}, {"has_main_window", hasMainWindow},
                                    {"formal_verification_skipped", skipFormalVerify},
                                    {"install_task_id", ctx.checkpoint.taskId}});
    if (const auto sig = requirementSignature(plan); !sig.isEmpty() && !isGenericInstallerShell(installer)) {
        const auto pid = identifier(info, "plan_id");
        if (pid > 0) {
            try {
                db.query("INSERT INTO plan_signatures(signature,plan_id,created_at) VALUES(?,?,?) "
                         "ON CONFLICT(signature) DO UPDATE SET plan_id=excluded.plan_id,created_at=excluded.created_at",
                         {sig, pid, now()});
            } catch (const Error &) {}
        }
    }
    if (value(info, "hit") == "new" || value(info, "hit") == "key_hash") {
        try {
            const auto binary = db.one("SELECT id,key_hash FROM binaries WHERE sha256=?", {hash});
            auto profile = runtimeVerbs(plan);
            profile.sort();
            const auto dependencyProfile = profile.isEmpty() ? QStringLiteral("none") : profile.join('+');
            const QJsonObject taxonomy{{"runtime", plan["framework"]}, {"installer", installer}, {"dep_profile", dependencyProfile}};
            const auto normalize = [](QString text) { return text.trimmed().toLower().replace(' ', '-'); };
            const auto key = normalize(value(plan, "framework")) + '|' + normalize(installer) + '|' + normalize(dependencyProfile);
            db.query("INSERT INTO prototypes(proto_key,taxonomy_json,signature_hash,plan_json,confidence,sample_count,"
                     "success_count,fail_count,status,version,updated_at) VALUES(?,?,?,?,?,1,0,0,'provisional',1,?) "
                     "ON CONFLICT(proto_key) DO UPDATE SET sample_count=prototypes.sample_count+1,"
                     "confidence=excluded.confidence,signature_hash=excluded.signature_hash,updated_at=excluded.updated_at",
                     {key, compact(taxonomy), field(binary, "key_hash"), compact(plan), field(plan, "confidence"), now()});
            const auto prototype = db.one("SELECT id FROM prototypes WHERE proto_key=?", {key});
            db.query("INSERT INTO prototype_members(prototype_id,binary_id,similarity,outcome,created_at) "
                     "VALUES(?,?,1.0,'success',?)", {field(prototype, "id"), field(binary, "id"), now()});
        } catch (const Error &) {
        }
    }
    bool launched = requiresWindow && !skipFormalVerify;
    if (options.launch && !requiresWindow && !entry.isEmpty() && (hasMainWindow || console)) {
        try {
            auto launchEnv = wineEnv(prefix, arch);
            const auto activeRecipe = !options.recipe.isEmpty() ? options.recipe : plan["recipe"].toObject();
            applyRecipeToEnvironment(launchEnv, activeRecipe);
            applyRecipeWebView2Policy(prefix, entry, launchEnv, activeRecipe);
            auto launchArgs = entryArguments(prefix, entry);
            applyRecipeToEntryArguments(launchArgs, activeRecipe);
            detached(paths, wineTool("wine", prefix), launchArgs, "launch.log", launchEnv, QFileInfo(entry).absolutePath());
            db.audit("app.launch", entry);
            launched = true;
        } catch (const Error &error) {
            db.audit("app.launch", entry, {{"error", QString::fromUtf8(error.what())}}, "failed");
            ctx.notes.append(QString::fromUtf8(error.what()));
        }
    }
    QString relativeEntry;
    if (!entry.isEmpty() && entry.startsWith(prefix + QLatin1Char('/')))
        relativeEntry = entry.mid(prefix.size() + 1);

    ctx.markStageCompleted(db, paths, wine, InstallStage::Register);
    ctx.checkpoint.status = QStringLiteral("completed");
    saveInstallCheckpointQuietly(&db, ctx.checkpoint);
    pruneInstallTasksQuietly(&db);

    auto result = outcome("installed", {{"appid", appid}, {"name", name}, {"entry", entry}, {"desktop_file", desktop},
                                        {"verified_entry", relativeEntry}, {"app_type", appType}, {"has_main_window", hasMainWindow}},
                          plan, prefix, launched, ctx.notes, ctx.trial, ctx.dependencyResult);
    result["entry"] = entry;
    result["desktop_file"] = desktop;
    result["verified_entry"] = relativeEntry;
    result["app_type"] = appType;
    result["has_main_window"] = hasMainWindow;
    result["install_task_id"] = ctx.checkpoint.taskId;
    if (ctx.resumed)
        result["resumed_from"] = ctx.resumedFromStage;
    if (!entry.isEmpty() && QFileInfo(entry).isFile())
        result["entry_sha256"] = sha256(entry);
    if (!suiteApps.isEmpty()) {
        result["multi_app"] = true;
        result["suite_apps"] = suiteApps;
    }
    if (ctx.promotedFromSnapshot)
        result["promoted_from_preinstall"] = true;
    if (requiresWindow) {
        result["launch_verified"] = !skipFormalVerify;
        result["window_verified"] = !skipFormalVerify && hasMainWindow;
        result["launch_mode"] = ctx.readinessMode;
        if (skipFormalVerify) {
            result["formal_verification_skipped"] = true;
            result["preinstall_verified"] = true;
        }
    }
    return result;
}

} // namespace ExeHarbor
