#include "install_internal.h"
#include "analysis.h"
#include "browserreadiness.h"
#include "dependency_installer.h"
#include "installer_runner.h"
#include "pluginhost.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "readiness.h"
#include "recipe.h"
#include "registry_records.h"
#include "trial_observer.h"
#include "wineruntime.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <algorithm>

namespace ExeHarbor {

QJsonObject cachedPlan(QJsonObject stored, const QString &path)
{
    auto plan = parseJson(value(stored,"plan_json").toUtf8()).toObject();
    plan.insert("source_exe",path);
    plan.insert("_plan_id",stored["id"]);
    plan.insert("_created_at",stored["created_at"]);
    plan.insert("_source",stored["source"]);
    return plan;
}

QJsonObject outcome(const QString &status, const QJsonObject &app, const QJsonObject &plan,
                    const QString &prefix, bool launched, const QJsonArray &notes,
                    const QJsonObject &trial, const QJsonObject &deps)
{
    return {{"status",status},{"appid",app["appid"]},{"name",app["name"]},{"plan",plan},
        {"entry",value(app,"entry")},{"desktop_file",value(app,"desktop_file")},{"container_path",prefix},
        {"launched",launched},{"notes",notes},
        {"preinstall",trial.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(trial)},
        {"deps",deps.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(deps)}};
}

bool isGenericInstallerShell(const QString &installer)
{
    static const QSet<QString> shells{
        "nsis", "inno", "inno-vscode", "wix", "burn", "squirrel", "7z-sfx", "sfx-wrapper",
        "mozilla-sfx", "winrar-sfx", "msi", "autohotkey-setup", "bandizip-setup", "sumatrapdf-installer", "omaha"
    };
    return shells.contains(installer.trimmed().toLower());
}

QString requirementSignature(const QJsonObject &plan)
{
    const auto imports = plan["imports"].toArray();
    const auto delayed = plan["delay_imports"].toArray();
    if (plan["installer"]=="portable-python-sfx" || !plan["delay_imports"].isArray() || (imports.isEmpty() && delayed.isEmpty()))
        return {};
    auto family=value(plan,"installer");
    if (family=="manifest-exe") {
        family=value(plan,"detected_installer");
        if (family.isEmpty() || family=="none" || family=="sfx-wrapper" || family=="7z-sfx")
            return {};
    }
    QJsonObject requirement{{"version",1},{"arch",plan["arch"]},{"kind",plan["kind"]},
        {"win_version",plan["win_version"]},{"installer",family},{"framework",plan["framework"]},
        {"imports",imports},{"delay_imports",delayed}};
    if (plan["application_windows"].isObject())
        requirement["application_windows"]=plan["application_windows"];
    return digest(requirement);
}

QJsonObject performTrial(const Paths &paths, const QString &file, const QJsonObject &plan,
                         const QStringList &verbs, const TrialTimeouts &limits, Database *db,
                         const QJsonArray &custom, const QString &expectedWindow, bool acceptInstallerLicense)
{
    makeDirectory(paths.cache + "/preinstall");
    QTemporaryDir workspace(paths.cache + "/preinstall/trial-XXXXXX");
    if (!workspace.isValid())
        throw Error(QStringLiteral("无法创建试装前缀。"));
    const auto prefix = workspace.path();
    const auto arch = archFor(plan);
    const auto env = wineEnv(prefix,arch);
    const auto activeRecipe = !limits.recipe.isEmpty() ? limits.recipe : plan["recipe"].toObject();
    auto effectivePlan = plan;
    if (!activeRecipe.isEmpty())
        effectivePlan["recipe"] = activeRecipe;
    const auto installer = value(plan,"installer");
    if (plan["truncated_installer"].toBool()) {
        const double actualMb = plan["size"].toDouble() / (1024.0 * 1024.0);
        const double expectedMb = plan["expected_size"].toDouble() / (1024.0 * 1024.0);
        throw Error(QStringLiteral("安装文件下载不完整或已截断（实际 %1 MB，预期 %2 MB），请重新下载完整安装包。")
            .arg(actualMb, 0, 'f', 1).arg(expectedMb, 0, 'f', 1),
            1, {{"reason", "corrupted_or_truncated_installer"},
                {"actual_size", plan["size"]}, {"expected_size", plan["expected_size"]}});
    }
    const auto logFamily=installerRunLogFamily(installer,value(plan,"sha256"),prefix,arch);
    QElapsedTimer timer;
    timer.start();
    QJsonObject result{{"status","failed"},{"exit_code",-1},{"log_tail",QString{}},
                       {"diff",QJsonObject{}},{"runtime_dlls",QJsonArray{}},{"installer_execution","not_run"}};
    if (!activeRecipe.isEmpty())
        result["recipe"] = activeRecipe;
    QString trialPhase="prefix_setup";
    try {
        auto required=verbs;
        QMap<QString,QString> before;
        QMap<QString,QString> beforeRegistry;
        QStringList beforeRecords;
        CommandResult execution;
        bool webViewDnsFailure=false;
        bool windowsRejected=false;
        QJsonObject burnFailure;
        QJsonObject childMsiFailure;
        QTemporaryFile installerLog(prefix+"/drive_c/windows/temp/exeharbor-XXXXXX.log");
        const bool portable=plan["kind"]=="executable" && (installer=="none" || installer=="pyinstaller");
        const auto installerSha = value(plan,"sha256");
        const auto copied = portable ? portableDestination(prefix,plan,file,true) : QString{};
        const bool snapshotReused = limits.reuseSnapshot && !limits.snapshotPath.isEmpty()
            && restorePrefixSnapshot(limits.snapshotPath, prefix, installerSha, copied, before, beforeRegistry, beforeRecords);
        if (snapshotReused) {
            result["snapshot_reused"] = true;
            result["runtime_verbs"] = jsonArray(required);
            result["installer_execution"] = "snapshot_reused";
            execution.exitCode = 0;
        } else {
        initialize(prefix,arch,value(plan,"win_version"));
        trialPhase="runtime_setup";
        if (installer=="msi") {
            // MSI 的 LaunchConditions 可能要求 Windows PowerShell 或 VC 运行库，试装前先按条件补齐依赖。
            const auto wine=wineTool("wine",prefix);
            const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
            const auto path=command(wine,{"winepath.exe","-w",file},5000,env);
            if (!probe.isEmpty() && path.exitCode==0 && !path.output.trimmed().isEmpty()) {
                const auto report=command(wine,{probe,"--msi-launch-conditions",QString::fromUtf8(path.output).trimmed()},5000,env);
                if (report.exitCode==0) {
                    const auto components=requiredMsiComponents(
                        parseJson(report.output).toObject()["conditions"].toArray());
                    const auto cache=winetricksCache();
                    if (components.contains(PowerShellRuntime) && !required.contains(PowerShellRuntime))
                        required.append(PowerShellRuntime);
                    if (components.contains("vcruntime") && !required.contains("vcrun2022")) {
                        const QFileInfo folder(cache+'/'+runtimeCacheSubdirectory("vcrun2022"));
                        if (!cache.isEmpty() && !folder.isSymLink() && folder.isDir()
                                && !QDir(folder.filePath()).entryList(QDir::Files|QDir::Readable|QDir::NoSymLinks).isEmpty())
                            required.append("vcrun2022");
                    }
                }
            }
        }
        installVerbs(paths,prefix,arch,required,limits.runtimeSeconds,value(plan,"win_version"),value(plan,"sha256"));
        result["runtime_verbs"]=jsonArray(required);
        before = snapshot(prefix);
        beforeRegistry = registry(prefix);
        beforeRecords=detectsWindow(expectedWindow)?installationRecords(prefix):QStringList{};
        if (db)
            applyDependencies(*db,paths,prefix,plan,custom,"trial",limits.runtimeSeconds);
        const auto entries = custom.isEmpty() ? QMap<QString,QString>{} : snapshot(prefix);
        trialPhase="installer_failed";
        if (portable) {
            stagePortableExecutable(file, copied, value(plan, "sha256"), plan["portable_bundle"].toBool());
            execution.exitCode=0;
            result["installer_execution"]="not_applicable";
        } else {
            QString diagnostic;
            if (!logFamily.isEmpty() && installerLog.open()) {
                diagnostic=installerLog.fileName();
                installerLog.close();
            }
            const bool autoWizard = activeRecipe["auto_wizard"].toBool();
            auto runArgs = installerArguments(plan);
            applyRecipeToInstallerArguments(runArgs, activeRecipe);
            if (plan["nsis_crc_mismatch"] == true)
                result["nsis_crc_mismatch"] = true;
            if (plan["pe_checksum_mismatch"] == true)
                result["pe_checksum_mismatch"] = true;
            const int effectiveInstallerSeconds = installer == QLatin1String("office-c2r")
                ? qMax(limits.installerSeconds, 900) : limits.installerSeconds;
            auto run=runInstaller(paths,prefix,arch,file,installer,runArgs,effectiveInstallerSeconds,
                                  true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"),activeRecipe);
            if (!run.process.timedOut && run.process.exitCode!=0 && installer=="nsis" && !autoWizard) {
                const int code = run.nativeExit >= 0 ? run.nativeExit : run.process.exitCode;
                const bool hasScope = std::any_of(runArgs.cbegin(), runArgs.cend(), [](const QString &a) {
                    return a.compare(QStringLiteral("/allusers"), Qt::CaseInsensitive) == 0
                        || a.compare(QStringLiteral("/currentuser"), Qt::CaseInsensitive) == 0;
                });
                if (code == 36 && !hasScope) {
                    auto retryArgs = runArgs;
                    retryArgs.append(QStringLiteral("/allusers"));
                    run=runInstaller(paths,prefix,arch,file,installer,retryArgs,limits.installerSeconds,
                                     true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"),activeRecipe);
                }
            }
            if (!run.process.timedOut && run.process.exitCode!=0 && logFamily=="inno" && !autoWizard) {
                const auto rawLog = readInstallerLog(diagnostic, logFamily);
                const auto logText = decodeAutoText(rawLog);
                const bool hasLang = std::any_of(runArgs.cbegin(), runArgs.cend(), [](const QString &a) {
                    return a.startsWith(QStringLiteral("/LANG="), Qt::CaseInsensitive);
                });
                if (!hasLang && logText.contains(QStringLiteral("Unknown custom message name"), Qt::CaseInsensitive)) {
                    auto retryArgs = runArgs;
                    retryArgs.append(QStringLiteral("/LANG=english"));
                    run=runInstaller(paths,prefix,arch,file,installer,retryArgs,limits.installerSeconds,
                                     true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"),activeRecipe);
                }
            }
            if (!run.process.timedOut && run.process.exitCode!=0 && installer=="msi" && !autoWizard) {
                const int code = run.nativeExit >= 0 ? run.nativeExit : run.process.exitCode;
                const auto rawLog = readInstallerLog(diagnostic, logFamily);
                const QString combinedOutput = QString::fromUtf8(run.process.output + '\n' + run.process.error)
                    + QLatin1Char('\n') + decodeAutoText(rawLog);
                const bool hasAddLocal = std::any_of(runArgs.cbegin(), runArgs.cend(), [](const QString &a) {
                    return a.startsWith(QStringLiteral("ADDLOCAL="), Qt::CaseInsensitive);
                });
                if ((code == 1603 || code == 67) && !hasAddLocal
                        && combinedOutput.contains(QStringLiteral("Node.js website.url"), Qt::CaseInsensitive)) {
                    auto retryArgs = runArgs;
                    retryArgs.append(QStringLiteral("ADDLOCAL=NodeRuntime,npm"));
                    run=runInstaller(paths,prefix,arch,file,installer,retryArgs,limits.installerSeconds,
                                     true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"),activeRecipe);
                }
            }
            if (!run.installerPayload.isEmpty()) result["installer_payload"]=run.installerPayload;
            if (!run.bootstrapEvidence.isEmpty()) result["bootstrap_environment"]=run.bootstrapEvidence;
            if (!run.runtimeFile.isEmpty()) result["runtime_file_repair"]=run.runtimeFile;
            if (run.nativeExit>=0)
                result["installer_native_exit_code"]=run.nativeExit;
            webViewDnsFailure=run.webViewDnsFailure;
            windowsRejected=run.windowsRejected;
            burnFailure=run.burnFailure;
            childMsiFailure=run.childMsiFailure;
            execution=std::move(run.process);
            result["exit_code"]=execution.exitCode;
            result["installer_execution"]=execution.timedOut?"timeout":execution.exitCode==0?"exited_zero":"error";
            if (run.needsRestart()) {
                trialPhase="installer_restart_failed";
                result["installer_execution"]="restart_pending";
                finishInstallerRestart(paths,prefix,arch,run);
                result["installer_execution"]="restart_completed";
                trialPhase="installer_failed";
            }
        }
        const bool installedNow=!execution.timedOut
            && (execution.exitCode==0 || result["installer_execution"]=="restart_completed");
        if (installedNow && db && !custom.isEmpty()) {
            const auto entry = findEntry(prefix,plan,&entries);
            if (!entry.isEmpty())
                applyDependencies(*db,paths,prefix,plan,custom,"trial",limits.runtimeSeconds,entry);
        }
        if (installedNow && expectedWindow != DetectService) {
            const auto waitFlush = command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 8000, env);
            if (waitFlush.timedOut) {
                bool activeInstallerChild = false;
                for (const auto &proc : runningProcessesInPrefix(prefix)) {
                    const QString &name = proc.exeNameLower;
                    if (name == QLatin1String("msiexec.exe") || name.contains(QStringLiteral("setup"))
                            || name.contains(QStringLiteral("install")) || name.contains(QStringLiteral("unins"))
                            || name.contains(QStringLiteral("extract")) || name.contains(QStringLiteral("update"))) {
                        activeInstallerChild = true;
                        break;
                    }
                }
                if (activeInstallerChild) {
                    command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 22000, env);
                } else {
                    // Resident post-install autostart/cloud daemons hold wineserver open indefinitely;
                    // terminate cleanly so registry hives flush before snapshotting and startup probing.
                    command(wineTool("wineserver", prefix), {QStringLiteral("-k")}, 10000, env);
                    command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 10000, env);
                }
            }
        }
        if (installedNow && !limits.snapshotPath.isEmpty() && (limits.reuseSnapshot || !healthy(limits.snapshotPath))) {
            if (expectedWindow == DetectService)
                command(wineTool("wineserver",prefix),{"-w"},30000,env);
            const QJsonObject snapMeta{
                {QStringLiteral("user"), env.value(QStringLiteral("USER"))},
                {QStringLiteral("win_version"), value(plan, "win_version")},
                {QStringLiteral("arch"), arch},
                {QStringLiteral("wine_version"), wineVersion()},
                {QStringLiteral("verbs"), jsonArray(required)}
            };
            if (savePrefixSnapshot(prefix,limits.snapshotPath,installerSha,before,beforeRegistry,beforeRecords,snapMeta))
                result["snapshot_saved"]=true;
        }
        }
        const auto captureEntryMetadata = [&](QJsonObject &target, const QString &entryPath, const QString &precomputedSha = {}) {
            if (entryPath.isEmpty() || !QFileInfo(entryPath).isFile())
                return;
            const auto relative = QDir(prefix).relativeFilePath(entryPath);
            if (!relative.startsWith(QStringLiteral("drive_c/")))
                return;
            const auto profile = QStringLiteral("drive_c/users/") + env.value(QStringLiteral("USER")) + QLatin1Char('/');
            target["verified_entry"] = relative;
            if (!env.value(QStringLiteral("USER")).isEmpty() && relative.startsWith(profile, Qt::CaseInsensitive))
                target["profile_entry"] = relative.mid(profile.size());
            const auto entryHash = precomputedSha.isEmpty() ? sha256(entryPath) : precomputedSha;
            if (!entryHash.isEmpty())
                target["entry_sha256"] = entryHash;
            const QString effDir = installer == QLatin1String("portable-python-sfx")
                ? portableSfxDirectory(prefix, installerSha)
                : QFileInfo(entryPath).absolutePath();
            const QString resolvedName = resolveInstalledAppDisplayName(prefix, effDir, entryPath, value(plan, "name"));
            if (!resolvedName.isEmpty())
                target["resolved_name"] = resolvedName;
            const QByteArray iconPng = extractExecutableIconPng(entryPath);
            if (!iconPng.isEmpty() && iconPng.size() <= 196 * 1024) {
                target["icon_png_base64"] = QString::fromLatin1(iconPng.toBase64());
                cacheInstallerIconPng(paths, installerSha, iconPng);
            }
        };
        const bool installCompleted=snapshotReused || (!execution.timedOut
            && (execution.exitCode==0 || result["installer_execution"]=="restart_completed"));
        if (installCompleted && expectedWindow.isEmpty()) {
            const auto detectedEntries = portable ? QStringList{copied}
                : waitForInstalledEntries(prefix, plan, &before, false);
            if (!detectedEntries.isEmpty())
                captureEntryMetadata(result, detectedEntries.first());
        }
        if (installCompleted && !expectedWindow.isEmpty()) {
            trialPhase="launch_unavailable";
            const auto component=(expectedWindow==DetectWindow || expectedWindow==DetectComponent)
                ?inspectInstallerComponent(file,installer,arch,env,value(plan,"sha256"),
                    installer=="wix"?readInstallerLog(installerLog.fileName(),{}):QByteArray{}):QJsonObject{};
            auto entries=(componentProof(component) || component.contains("reason"))?QStringList{}:portable?QStringList{copied}
                :waitForInstalledEntries(prefix,plan,&before,expectedWindow==DetectService);
            const auto applicationWindows=installerApplicationWindows(value(plan,"sha256"));
            if (!applicationWindows.isEmpty()) {
                removeMatching(entries, [&](const QString &entry) { return !matchesApplicationWindows(entry,applicationWindows); });
                if (!entries.isEmpty()) {
                    applyApplicationWindows(prefix,arch,applicationWindows);
                    result["application_windows"]=applicationWindows;
                }
            }
            if (componentProof(component)) {
                for (auto it=component.constBegin();it!=component.constEnd();++it)
                    result.insert(it.key(),it.value());
            } else if (expectedWindow==DetectComponent || entries.isEmpty()) {
                result["reason"]=expectedWindow==DetectComponent?"component_evidence_missing":"no_program_entry";
                if (component.isEmpty() && (expectedWindow==DetectWindow || expectedWindow==DetectComponent)) {
                    const auto host=obsModuleEvidence(paths,prefix,before,value(plan,"sha256"),env);
                    for (auto it=host.begin();it!=host.end();++it) result[it.key()]=it.value();
                }
                for (auto it=component.constBegin();it!=component.constEnd();++it)
                    result[it.key()]=it.value();
                result["failure_stage"]="entry";
            } else {
                QJsonObject observation;
                QJsonArray attempts;
                for (qsizetype index=0;index<entries.size();++index) {
                    const auto &entry=entries[index];
                    const auto relative=QDir(prefix).relativeFilePath(entry);
                    const auto entrySha=sha256(entry);
                    if (expectedWindow==DetectWindow) {
                        observation=publisherBrowser(paths,value(plan,"sha256"),entry,prefix,arch,limits.startupMilliseconds);
                        if (observation.isEmpty())
                            observation=observeConsole(entry,env,installer=="portable-python-sfx"?QStringLiteral("--version"):QString{},
                                                       nullptr,value(plan,"sha256"));
                    } else {
                        observation={};
                    }
                    if (expectedWindow==DetectService) {
                        observation=inspectBackground(entry,arch,env,true);
                        if (!targetProof(DetectService,observation) && !observation.contains("reason"))
                            observation["reason"]="service_evidence_missing";
                    } else if (observation.isEmpty()) {
                        const int baseStartupMs = installer == QLatin1String("office-c2r")
                            ? qMax(limits.startupMilliseconds, 45000) : limits.startupMilliseconds;
                        observation=observeTrialWindow(entry,expectedWindow,arch,env,
                            index==0?baseStartupMs:qMax(10000, baseStartupMs-8000),value(plan,"sha256"),
                            required.contains("wine-mono"),effectivePlan,before);
                    }
                    if (!portable && observation["reason"]=="interactive_installer_window")
                        observation["reason"]=startupSetupReason(value(observation,"reason"),value(plan,"sha256"),entrySha);
                    observation["attempted_entry"]=relative;
                    if (isManagedExecutable(entry))
                        observation["entry_managed"]=true;
                    const auto entryFontProfile = detectRequiredFonts(entry);
                    auto mergedFonts = strings(plan["required_fonts"].toArray());
                    for (const auto &f : strings(entryFontProfile["required_fonts"].toArray()))
                        if (!mergedFonts.contains(f))
                            mergedFonts.append(f);
                    mergedFonts.sort();
                    if (!mergedFonts.isEmpty())
                        observation["required_fonts"] = jsonArray(mergedFonts);
                    if (!entryFontProfile.isEmpty())
                        observation["entry_font_profile"] = entryFontProfile;
                    if (observation["reason"]=="missing_font_family" && !observation.contains("font_runtime_hints")) {
                        auto hints = fontRuntimeHints(entry);
                        for (const auto &h : strings(entryFontProfile["runtime_hints"].toArray()))
                            if (!hints.contains(h))
                                hints.append(h);
                        observation["font_runtime_hints"]=jsonArray(hints);
                    }
                    attempts.append(QJsonObject{{"entry",relative},{"reason",observation["reason"]},
                        {"window_observed",observation["window_observed"]},{"mode",observation["mode"]}});
                    if (observation["window_observed"]==true || consoleProof(observation) || backgroundProof(observation)) {
                        const QString resolvedEntry = value(observation, "resolved_window_entry");
                        observation.remove("resolved_window_entry");
                        const QString effectiveEntry = (!resolvedEntry.isEmpty() && QFileInfo(resolvedEntry).isFile()
                                                        && containedPath(resolvedEntry, prefix + QStringLiteral("/drive_c")))
                            ? resolvedEntry : entry;
                        const QString effectiveSha = effectiveEntry == entry ? entrySha : sha256(effectiveEntry);
                        captureEntryMetadata(observation, effectiveEntry, effectiveSha);
                        break;
                    }
                    observation.remove("resolved_window_entry");
                    const auto reason=value(observation,"reason");
                    if (!detectsWindow(expectedWindow) || (reason!="window_timeout" && reason!="application_exited"
                            && reason!="information_window_only" && reason!="service_evidence_missing"))
                        break;
                }
                for (auto it=observation.constBegin();it!=observation.constEnd();++it)
                    result.insert(it.key(),it.value());
                result["entry_attempts"]=attempts;
                if (result["window_observed"]!=true && !consoleProof(result) && !backgroundProof(result))
                    result["failure_stage"]="startup";
            }
        }
        const auto diagnostics=execution.output+'\n'+execution.error;
        const auto logPath=installerLog.fileName();
        const auto installerLogData=readInstallerLog(logPath,logFamily);
        if (!logPath.isEmpty()) installerLog.remove();
        auto installerEvidence=installerLogEvidence(installerLogData,diagnostics,execution.timedOut,value(plan,"sha256"));
        for (auto it=burnFailure.constBegin();it!=burnFailure.constEnd();++it)
            installerEvidence.insert(it.key(),it.value());
        for (auto it=childMsiFailure.constBegin();it!=childMsiFailure.constEnd();++it)
            installerEvidence.insert(it.key(),it.value());
        if (windowsRejected) installerEvidence["installer_required_windows"]="win10";
        if (webViewDnsFailure) installerEvidence["webview2_bootstrap_dns_failure"]=true;
        if (!installCompleted && !execution.timedOut)
            addWebViewInstallerEvidence(installerEvidence,file,installer,prefix,execution.exitCode);
        if (installer=="msi" && !installCompleted && !execution.timedOut)
            addMsiFailureEvidence(installerEvidence,file,prefix,arch,value(plan,"win_version"),
                                  jsonInt(result["installer_native_exit_code"],-1),execution.exitCode);
        command(wineTool("wineserver",prefix),{"-k"},15000,env);
        if (!installerEvidence.isEmpty())
            result["installer_log_evidence"]=installerEvidence;
        const auto after = snapshot(prefix);
        QStringList added, modified, removed, changed;
        for (auto it=after.cbegin(); it!=after.cend(); ++it) {
            if (!before.contains(it.key()))
                added.append(it.key());
            else if (before.value(it.key()) != it.value())
                modified.append(it.key());
        }
        for (auto it=before.cbegin(); it!=before.cend(); ++it)
            if (!after.contains(it.key()))
                removed.append(it.key());
        const auto afterRegistry = registry(prefix);
        for (const QString &key : {QStringLiteral("system.reg"),QStringLiteral("user.reg"),QStringLiteral("userdef.reg")})
            if (beforeRegistry.value(key) != afterRegistry.value(key))
                changed.append(key);
        auto reportedAdded=added;
        if (installCompleted && installer=="portable-python-sfx" && before.size()<50000 && after.size()<50000
                && result["installer_payload"].toObject()["profile"]=="portable-python-sfx") {
            const auto root=QDir(prefix).relativeFilePath(portableSfxDirectory(prefix,value(plan,"sha256")))+'/';
            const auto count=removeMatching(reportedAdded, [&](const auto &member) { return member.startsWith(root); });
            result["portable_archive_files"]=double(count);
        }
        result["diff"] = QJsonObject{{"added",jsonArray(reportedAdded.mid(0,2000))},{"removed",jsonArray(removed.mid(0,2000))},
            {"modified",jsonArray(modified.mid(0,2000))},{"registry_changed",jsonArray(changed)}};
        result["diff_counts"] = QJsonObject{{"added",reportedAdded.size()},{"removed",removed.size()},{"modified",modified.size()}};
        const auto hasStartupOrDriverPath = [](const QStringList &items) {
            return std::any_of(items.cbegin(), items.cend(), [](const QString &item) {
                return item.contains(QStringLiteral("/startup/"), Qt::CaseInsensitive)
                    || item.contains(QStringLiteral("/system32/drivers/"), Qt::CaseInsensitive);
            });
        };
        if (hasStartupOrDriverPath(reportedAdded) || hasStartupOrDriverPath(modified))
            result["diff_risk_startup_or_driver"] = true;
        {
            bool electronObs = false;
            bool qtObs = false;
            bool webviewObs = false;
            for (const auto &p : reportedAdded) {
                if (!webviewObs && (p.contains(QStringLiteral("EBWebView"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("WebView2Loader"), Qt::CaseInsensitive)))
                    webviewObs = true;
                if (!electronObs && (p.endsWith(QStringLiteral("app.asar"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("LICENSE.electron.txt"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("chrome_100_percent.pak"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("v8_context_snapshot.bin"), Qt::CaseInsensitive)
                        || p.endsWith(QStringLiteral("libcef.dll"), Qt::CaseInsensitive)))
                    electronObs = true;
                if (!qtObs && (p.endsWith(QStringLiteral("qwindows.dll"), Qt::CaseInsensitive)
                        || p.endsWith(QStringLiteral("Qt5Core.dll"), Qt::CaseInsensitive)
                        || p.endsWith(QStringLiteral("Qt6Core.dll"), Qt::CaseInsensitive)))
                    qtObs = true;
            }
            if (electronObs) result["electron_observed"] = true;
            if (qtObs) result["qt_observed"] = true;
            if (webviewObs) result["webview2_process_observed"] = true;
        }
        if (detectsWindow(expectedWindow)) {
            if (portable && std::any_of(added.cbegin(),added.cend(),[](const auto &path) {
                const auto lower=path.toLower();
                return lower.contains("/appdata/local/temp/") && lower.endsWith("/setup.exe");
            })) {
                result["window_observed"]=false;
                result.remove("console_probe");
                result.remove("mode");
                result.remove("verified_entry");
                result.remove("entry_sha256");
                result.remove("profile_entry");
                result["reason"]="interactive_installer_window";
                result["failure_stage"]="startup";
            }
            auto observedRecords=installationRecords(prefix)+strings(result["installed_records"].toArray());
            observedRecords.removeDuplicates();
            observedRecords.sort();
            QStringList records;
            for (const auto &item : observedRecords)
                if (!beforeRecords.contains(item))
                    records.append(item);
            result["registry_install_records"]=jsonArray(records);
            // Counts describe what the installer wrote even when the separate launch check fails.
            result["install_observation"]=QJsonObject{{"installer_completed",installCompleted && !portable},
                {"new_product_registrations",records.size()},{"files_added",added.size()},
                {"files_modified",modified.size()},{"candidate_entry_found",result.contains("attempted_entry")}};
            result["installer_error_log"]=startupError(diagnostics);
        }
        QSet<QString> dlls;
        auto matches = QRegularExpression(R"rea(:loaddll:[^ ]+ Loaded L"([^"]+\.dll)")rea",
            QRegularExpression::CaseInsensitiveOption).globalMatch(QString::fromUtf8(execution.error));
        while (matches.hasNext()) {
            auto path = matches.next().captured(1);
            dlls.insert(path.replace('\\','/').section('/',-1).toLower());
        }
        auto names = dlls.values();
        names.sort();
        result["runtime_dlls"] = jsonArray(names);
        result["exit_code"] = installCompleted?0:execution.exitCode;
        result["status"] = execution.timedOut ? "timeout" : installCompleted ? "ok" : "failed";
        if (!installCompleted || result["installer_error_log"]==true) {
            const auto failure=installerExecutionFailure(execution.timedOut,execution.exitCode,installerEvidence,diagnostics);
            result["failure_stage"]="installer";
            for (auto it=failure.constBegin();it!=failure.constEnd();++it)
                result.insert(it.key(),it.value());
            if (!execution.timedOut && installer==QLatin1String("nsis") && plan["nsis_crc_mismatch"]==true) {
                const int code = result.contains("installer_native_exit_code")
                    ? jsonInt(result["installer_native_exit_code"], execution.exitCode)
                    : execution.exitCode;
                if (code == 2) {
                    result["reason"] = QStringLiteral("corrupted_or_truncated_installer");
                    result["failure_owner"] = QStringLiteral("package");
                }
            }
        }
        if (installCompleted && logFamily=="installshield" && result["reason"]=="no_program_entry") {
            const auto failure=installShieldPrerequisiteFailure(installerLogData);
            if (!failure.isEmpty()) {
                result["failure_stage"]="installer";
                result["reason"]=failure["reason"];
                result["installer_log_evidence"]=failure["installer_log_evidence"];
            }
        }
        result["log_tail"] = execution.detail();
    } catch (const TaskCancelled &) {
        const PauseTaskCancellation cleanup;
        command(wineTool("wineserver",prefix),{"-k"},15000,env);
        throw;
    } catch (const Error &error) {
        result["log_tail"] = QString::fromUtf8(error.what());
        const auto reason=value(error.evidence,"reason");
        result["reason"]=reason.isEmpty()?trialPhase:reason;
        if (reason=="installer_payload_unavailable" && error.evidence.contains("installer_payload_filename"))
            result["installer_log_evidence"]=QJsonObject{{"installer_payload_filename",error.evidence["installer_payload_filename"]}};
        result["failure_stage"]=trialPhase=="installer_failed"?"installer":
            trialPhase=="installer_restart_failed"?"restart":trialPhase=="launch_unavailable"?"startup":trialPhase;
    }
    command(wineTool("wineserver",prefix),{"-k"},15000,env);
    result["duration_ms"] = double(timer.elapsed());
    return result;
}

} // namespace ExeHarbor
