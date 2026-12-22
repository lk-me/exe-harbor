#include "install_context.h"
#include "analysis.h"
#include "dependency_installer.h"
#include "failuretaxonomy.h"
#include "installer_runner.h"
#include "readiness.h"
#include "recipe.h"
#include "registry_records.h"
#include "remote.h"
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

// Attempt rows for `install --preinstall` (batch corpus runs). Logging never alters the trial outcome.
AttemptRecord cliTrialAttempt(const QString &sha,const QJsonObject &plan,const QString &wine,const QString &winVersion,
                                     const QString &arch,const QString &installer,const QStringList &verbs,
                                     const QString &environment,int attempt,const QString &outcome,
                                     const QString &failureCode,double startedAt,const QJsonObject &evidence)
{
    AttemptRecord record;
    record.source=QStringLiteral("cli");
    record.sha256=sha;
    record.stage=QStringLiteral("trial");
    record.attempt=attempt;
    record.environment=environment;
    record.wineVersion=wine;
    record.wineRuntime=wineRuntimeDirectory();
    record.winVersion=winVersion;
    record.arch=arch;
    record.installer=installer;
    record.framework=value(plan,"framework");
    record.recipe=plan["recipe"].toObject();
    record.runtimeVerbs=verbs;
    record.rulesVersion=RulesVersion;
    record.outcome=outcome;
    record.failureCode=failureCode;
    record.evidence=evidence;
    record.startedAt=startedAt;
    record.finishedAt=now();
    return record;
}

QJsonObject Lifecycle::install(const QString &source, const InstallOptions &options)
{
    const QString validOverride = validatedWineOverlayDir(paths, options.wineRuntimeOverride);
    ScopedWineRuntimeOverride runtimeOverrideGuard(validOverride);
    if (validOverride.isEmpty()) {
        const auto shPrecheck = wineSelfHealStatus(paths);
        if (shPrecheck[QStringLiteral("enabled")] == true && shPrecheck[QStringLiteral("runtime_mismatch")] == true) {
            throw Error(value(shPrecheck, "message"), 1,
                        {{QStringLiteral("reason"), QStringLiteral("wine_self_heal_runtime_mismatch")},
                         {QStringLiteral("source_version"), shPrecheck[QStringLiteral("source_version")]},
                         {QStringLiteral("active_wine_version"), shPrecheck[QStringLiteral("active_wine_version")]}});
        }
    }
    // The AI task stream records its own formal attempt with task context.
    const bool record=!options.reviewed.modelOperated;
    AttemptRecord formal;
    formal.taskId=randomHex().left(32);
    const auto finish=[&](const QString &outcome,const QString &code,const QJsonObject &evidence,const QString &owner) {
        if (!record || formal.startedAt<=0)
            return;
        formal.outcome=outcome;
        formal.failureCode=code;
        formal.failureOwner=owner;
        formal.evidence=evidence;
        formal.finishedAt=now();
        recordAttemptQuietly(&db,formal);
    };
    try {
        auto result=installStages(source,options,formal);
        const auto status=value(result,"status");
        if (status=="interrupted") {
            // R10: If formal stage actually executed before pausing, record an interrupted attempt.
            if (formal.startedAt>0)
                finish(QStringLiteral("interrupted"),{},result,{});
            return result;
        }
        const bool passed=status=="installed" || (status=="installed-component" && result["component_verified"]==true);
        finish(passed?QStringLiteral("passed"):QStringLiteral("failed"),passed?QString{}:value(result,"reason"),result,{});
        return result;
    } catch (const TaskCancelled &) {
        finish(QStringLiteral("cancelled"),QStringLiteral("user_cancelled"),{},{});
        throw;
    } catch (const Error &error) {
        auto evidence=error.evidence;
        evidence["message"]=QString::fromUtf8(error.what()).left(800);
        finish(QStringLiteral("failed"),value(error.evidence,"reason"),evidence,value(error.evidence,"failure_owner"));
        throw;
    }
}

namespace {

QString canonicalPlanHash(const QJsonObject &plan)
{
    QJsonObject clean = plan;
    for (auto it = clean.begin(); it != clean.end();) {
        if (it.key().startsWith(QLatin1Char('_')))
            it = clean.erase(it);
        else
            ++it;
    }
    return digest(clean);
}

QString computeInstallOptionsFingerprint(const InstallOptions &options, const QString &origin, const QString &wineVer, const QString &runtimeIdentity)
{
    return digest(QJsonObject{
        {QStringLiteral("origin"), origin},
        {QStringLiteral("wine_version"), wineVer},
        {QStringLiteral("wine_runtime_identity"), runtimeIdentity},
        {QStringLiteral("rules_version"), RulesVersion},
        {QStringLiteral("dependencies"), options.dependencies},
        {QStringLiteral("trial"), options.trial},
        {QStringLiteral("interactive"), options.interactive},
        {QStringLiteral("force_installer"), options.forceInstaller},
        {QStringLiteral("auto_wizard"), options.autoWizard},
        {QStringLiteral("accept_installer_license"), options.acceptInstallerLicense},
        {QStringLiteral("require_login"), options.requireLogin},
        {QStringLiteral("launch"), options.launch},
        {QStringLiteral("run_installer"), options.runInstaller},
        {QStringLiteral("expected_state"), options.expectedState},
        {QStringLiteral("recovery_task"), options.recoveryTask},
        {QStringLiteral("remote_trial_url"), options.remoteTrialUrl},
        {QStringLiteral("trust_preinstalled_verification"), options.trustPreinstalledVerification},
        {QStringLiteral("no_rea"), options.reviewed.noRea},
        {QStringLiteral("custom"), options.custom},
        {QStringLiteral("offline_retry"), options.offlineRetry},
        {QStringLiteral("verified_window"), options.verifiedWindow},
        {QStringLiteral("recipe"), options.recipe}
    });
}

} // namespace

QJsonObject Lifecycle::installStages(const QString &source, const InstallOptions &options, AttemptRecord &formal)
{
    InstallContext ctx(source, options, formal);
    const auto markAborted = [&](const QString &status, const QString &message, bool rolledBack) {
        if (!ctx.checkpoint.isValid() || ctx.checkpoint.currentStage == InstallStage::None)
            return;
        ctx.checkpoint.status = status;
        ctx.checkpoint.errorMessage = message.left(800);
        ctx.checkpoint.updatedAt = now();
        if (rolledBack) {
            ctx.checkpoint.state.insert(QStringLiteral("rolled_back"), true);
            if (installStageOrder(ctx.checkpoint.lastCompletedStage) >= installStageOrder(InstallStage::Provision)) {
                ctx.checkpoint.lastCompletedStage = ctx.checkpoint.state.value(QStringLiteral("trial_performed")).toBool()
                    ? InstallStage::Trial : InstallStage::Approve;
            }
        }
        saveInstallCheckpointQuietly(&db, ctx.checkpoint);
        pruneInstallTasksQuietly(&db);
    };

    try {
        stageResolve(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Resolve))
            return ctx.earlyResult;

        stagePlan(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Plan))
            return ctx.earlyResult;

        stageApprove(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Approve))
            return ctx.earlyResult;

        stageTrial(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Trial))
            return ctx.earlyResult;
    } catch (const TaskCancelled &) {
        markAborted(QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), false);
        throw;
    } catch (const Error &error) {
        markAborted(QStringLiteral("failed"), QString::fromUtf8(error.what()), false);
        throw;
    }

    ctx.existed = QFileInfo::exists(ctx.prefix);
    ctx.requiresWindow = !ctx.strictTarget.isEmpty() || ctx.options.requireLogin
        || !ctx.options.verifiedWindow.isEmpty() || (ctx.options.forceInstaller && ctx.options.launch);
    const bool strictFormalVerify = qEnvironmentVariable("EXEHARBOR_STRICT_FORMAL_VERIFY") == QLatin1String("1");
    ctx.dbVerifiedHit = ctx.plan["verified_cache_hit"] == true;
    const QString trialStatus = value(ctx.trial, "status");
    ctx.preinstallSucceeded = ctx.options.trustPreinstalledVerification
        || (ctx.trialPerformed && (trialStatus == QLatin1String("ok")
            || trialStatus == QLatin1String("reused")
            || trialStatus == QLatin1String("remote")));
    if (ctx.preinstallSnapshotPath.isEmpty() && !ctx.options.preinstallSnapshotPath.isEmpty())
        ctx.preinstallSnapshotPath = ctx.options.preinstallSnapshotPath;
    for (const QString &candidateName : {
             value(ctx.options.verifiedWindow, "resolved_name"),
             value(ctx.trial, "resolved_name"),
             value(ctx.plan, "resolved_name")}) {
        if (!candidateName.isEmpty() && !isInstallerLikeAppName(candidateName)) {
            ctx.preinstallResolvedName = candidateName;
            break;
        }
    }
    if (ctx.preinstallIconPng.isEmpty()) {
        const QString iconB64 = value(ctx.options.verifiedWindow, "icon_png_base64");
        if (!iconB64.isEmpty()) {
            const QByteArray decoded = QByteArray::fromBase64(iconB64.toLatin1());
            if (!decoded.isEmpty()) {
                ctx.preinstallIconPng = decoded;
                cacheInstallerIconPng(paths, ctx.hash, decoded);
            }
        }
    }
    if (ctx.preinstallIconPng.isEmpty())
        ctx.preinstallIconPng = loadCachedInstallerIconPng(paths, ctx.hash);
    const bool trustPreinstall = ctx.options.trustPreinstalledVerification
        || ((ctx.preinstallSucceeded || ctx.dbVerifiedHit) && !ctx.options.requireLogin && !ctx.options.forceInstaller);
    ctx.skipFormalVerify = trustPreinstall && !strictFormalVerify;
    ctx.readinessMode = ctx.serviceOnly ? QStringLiteral("background")
        : ctx.options.requireLogin ? QStringLiteral("login") : value(ctx.options.verifiedWindow, "mode");
    ctx.console = ctx.readinessMode == "console";
    const auto inferredApp = classifyAppType(ctx.readinessMode, ctx.recordedState, ctx.console, ctx.serviceOnly, ctx.componentOnly);
    ctx.appType = !value(ctx.options.verifiedWindow, "app_type").isEmpty()
        ? value(ctx.options.verifiedWindow, "app_type")
        : (!value(ctx.plan, "app_type").isEmpty() ? value(ctx.plan, "app_type") : inferredApp.first);
    ctx.hasMainWindow = ctx.options.verifiedWindow.contains("has_main_window")
        ? ctx.options.verifiedWindow["has_main_window"].toBool()
        : (ctx.plan.contains("has_main_window") ? ctx.plan["has_main_window"].toBool() : inferredApp.second);
    ctx.name = value(ctx.plan, "name");
    ctx.protectExisting = ctx.shared || taskCancellationEnabled();
    ctx.previousContainer = ctx.protectExisting
        ? db.one("SELECT * FROM containers WHERE appid=? AND win_version=? AND arch=?",
                 {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch})
        : QJsonObject{};

    try {
        stageProvision(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Provision))
            return ctx.earlyResult;

        stageFormal(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Formal))
            return ctx.earlyResult;

        stageVerify(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Verify))
            return ctx.earlyResult;
    } catch (const TaskCancelled &) {
        const bool rolledBack = ctx.performRollback(db);
        markAborted(QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), rolledBack);
        db.audit("app.install", ctx.appid, {{"reason", "user_cancelled"}, {"stage", ctx.stage}, {"sha256", ctx.hash},
                                            {"recovery_task", ctx.options.recoveryTask}}, "cancelled");
        throw;
    } catch (const Error &error) {
        const bool rolledBack = ctx.performRollback(db);
        markAborted(QStringLiteral("failed"), QString::fromUtf8(error.what()), rolledBack);
        db.audit("app.install", ctx.appid, {{"error", QString::fromUtf8(error.what())}, {"stage", ctx.stage},
                                            {"container", ctx.prefix}, {"sha256", ctx.hash}, {"recovery_task", ctx.options.recoveryTask},
                                            {"installer_state", ctx.installerState}, {"startup_evidence", error.evidence}}, "failed");
        throw;
    }

    return stageRegister(ctx);
}

void Lifecycle::stageResolve(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (!options.resumeTaskId.isEmpty() && options.resumeLatest)
        throw Error(QStringLiteral("--resume 与 --resume-latest 不能同时指定。"), 2);
    if (!options.stopAfterStage.isEmpty() && parseInstallStage(options.stopAfterStage) == InstallStage::None)
        throw Error(QStringLiteral("无效的 --stop-after-stage 阶段：%1。").arg(options.stopAfterStage), 2);
    if (options.autoWizard && (!options.interactive || !options.forceInstaller || !options.runInstaller))
        throw Error(QStringLiteral("自动操作向导需要运行交互式安装器。"));
    if (options.requireLogin && !options.launch)
        throw Error(QStringLiteral("登录验收要求安装后启动程序。"));
    ctx.origin = options.reviewed.modelOperated ? QStringLiteral("ai") : QStringLiteral("cli");
    ctx.runtimeIdentity = wineProofRuntimeIdentity();
    ctx.optionsFingerprint = computeInstallOptionsFingerprint(options, ctx.origin, wine, ctx.runtimeIdentity);
    ctx.info = prepare(ctx.source, options.reviewed);
    ctx.hash = value(ctx.info, "sha256");
    ctx.appid = value(ctx.info, "appid");
    ctx.checkpoint.sha256 = ctx.hash;
    ctx.checkpoint.appid = ctx.appid;
    ctx.checkpoint.sourceExe = value(ctx.info["plan"].toObject(), "source_exe");
    ctx.checkpoint.state.insert(QStringLiteral("origin"), ctx.origin);
    ctx.checkpoint.state.insert(QStringLiteral("options_fingerprint"), ctx.optionsFingerprint);
    if (!wine.isEmpty())
        ctx.checkpoint.state.insert(QStringLiteral("wine_version"), wine);

    if (options.acceptInstallerLicense) {
        if (options.reviewed.expectedSha != ctx.hash) throw Error(QStringLiteral("安装许可授权与原包不匹配。"));
        db.audit("installer.license_consent", ctx.appid, {{"sha256", ctx.hash}, {"scope", "this_installation"}});
    }
    ctx.fileLock.emplace(paths.root + "/locks/" + ctx.hash, false);

    // Resolve recovery / state expectations BEFORE already-installed check and checkpoint creation (R8).
    ctx.repairs = strings(options.verifiedWindow["runtime_repairs"].toArray());
    if (!options.recoveryTask.isEmpty()) {
        static const QRegularExpression taskId(QStringLiteral("\\A[0-9a-f]{32}\\z"));
        if (!options.interactive || !options.forceInstaller || !options.runInstaller || !options.launch
                || !options.remoteTrialUrl.isEmpty() || options.reviewed.expectedSha != ctx.hash
                || !taskId.match(options.recoveryTask).hasMatch())
            throw Error(QStringLiteral("交互恢复必须使用原安装包，并在安装后验证启动。"));
        const auto row = db.one(
            "SELECT e.detail_json FROM audit e WHERE e.target=? AND e.action='ai.task.result' "
            "AND json_extract(e.detail_json,'$.payload.status')='interactive-required' "
            "AND EXISTS (SELECT 1 FROM audit f WHERE f.target=e.target AND f.action='ai.task.evidence' "
            "AND json_extract(f.detail_json,'$.stage')='fingerprint' "
            "AND json_extract(f.detail_json,'$.payload.sha256')=?) ORDER BY e.id DESC LIMIT 1",
            {options.recoveryTask, ctx.hash});
        if (row.isEmpty())
            throw Error(QStringLiteral("找不到与安装包匹配的交互恢复任务。"));
        ctx.handoff = parseJson(value(row, "detail_json").toUtf8()).toObject()["payload"].toObject();
        ctx.repairs = strings(ctx.handoff["runtime_repairs"].toArray());
        if ((!ctx.repairs.isEmpty() && !options.dependencies) || (ctx.handoff["require_login"] == true && !options.requireLogin))
            throw Error(QStringLiteral("交互安装须沿用原任务的依赖和登录验收要求。"));
    }
    ctx.expectedTitle = value(ctx.handoff, "ready_window");
    ctx.recordedState = value(ctx.handoff.isEmpty() ? options.verifiedWindow : ctx.handoff, "expected_state");
    if (!options.expectedState.isEmpty() && (!QStringList{"service", "component"}.contains(options.expectedState)
            || (!ctx.recordedState.isEmpty() && ctx.recordedState != options.expectedState)))
        throw Error(QStringLiteral("安装验收类型与任务不符。"));
    ctx.requestedState = ctx.recordedState.isEmpty() ? options.expectedState : ctx.recordedState;
    ctx.serviceOnly = ctx.requestedState == "service";
    ctx.componentOnly = ctx.requestedState == "component";
    ctx.strictTarget = ctx.serviceOnly ? QString::fromLatin1(DetectService)
        : ctx.componentOnly ? QString::fromLatin1(DetectComponent) : QString{};
    if (!ctx.strictTarget.isEmpty() && (options.requireLogin || !options.launch || !options.runInstaller))
        throw Error(QStringLiteral("服务或组件验收需要执行安装并保留所选验收目标。"));

    // R8: Handle already-installed hit BEFORE creating/touching any install_tasks row.
    const auto existing = db.one("SELECT * FROM apps WHERE exe_sha256=? ORDER BY id DESC LIMIT 1", {ctx.hash});
    if (value(ctx.info, "hit") == "installed" || (!existing.isEmpty() && QFileInfo(value(existing, "entry")).isFile())) {
        if (!options.custom.isEmpty())
            throw Error(QStringLiteral("此应用已安装，未执行本地依赖。"));
        const auto container = db.one("SELECT * FROM containers WHERE id=?", {field(existing, "container_id")});
        const auto prefix = validatedPrefix(paths, container);
        if (ctx.componentOnly)
            throw Error(QStringLiteral("已有记录属于可运行应用，缺少此任务要求的组件文件证明。"));
        if (ctx.serviceOnly)
            verifyLaunch(value(existing, "appid"), false, true);
        else if (!ctx.expectedTitle.isEmpty())
            verifyDetectedWindow(paths, drivePath(prefix, value(existing, "entry")), prefix, value(container, "arch"),
                                 options.requireLogin ? QStringLiteral("login") : QString{}, true, ctx.expectedTitle);
        else if (options.requireLogin)
            verifyLaunch(value(existing, "appid"), true);
        else if (options.launch)
            manage("run", value(existing, "appid"), true);
        ctx.earlyResult = outcome("already-installed", existing, {}, prefix, options.launch);
        ctx.earlyDone = true;
        return;
    }

    // Phase 3.2 (R3/R4/R6/R7/R8): Evaluate --resume / --resume-latest BEFORE writing any 'running' row.
    if (!options.resumeTaskId.isEmpty() || options.resumeLatest) {
        InstallCheckpoint cp = !options.resumeTaskId.isEmpty()
            ? loadInstallCheckpoint(db, options.resumeTaskId)
            : findResumableCheckpoint(db, ctx.hash, ctx.origin);
        if (!options.resumeTaskId.isEmpty() && !cp.isValid())
            throw Error(QStringLiteral("找不到指定的安装任务检查点：%1").arg(options.resumeTaskId));
        if (cp.isValid()) {
            const QString savedPrefix = value(cp.state, "prefix");
            // R7: Strictly verify persisted prefix and entry reside inside managed containers / drive_c.
            const bool prefixInBounds = !savedPrefix.isEmpty()
                && !QFileInfo(savedPrefix).isSymLink()
                && !QFileInfo(QFileInfo(savedPrefix).absolutePath()).isSymLink()
                && containedPath(savedPrefix, paths.containers());
            const bool prefixOk = prefixInBounds && healthy(savedPrefix);
            const QString savedEntry = value(cp.state, "entry");
            const QString savedEntrySha = value(cp.state, "entry_sha256");
            bool entryInBounds = savedEntry.isEmpty();
            bool entryOk = false;
            if (prefixOk && !savedEntry.isEmpty() && !QFileInfo(savedEntry).isSymLink()
                    && containedPath(savedEntry, savedPrefix + QStringLiteral("/drive_c"))
                    && QFileInfo(savedEntry).isFile()) {
                entryInBounds = true;
                try {
                    entryOk = savedEntrySha.isEmpty() || sha256(savedEntry) == savedEntrySha;
                } catch (...) {
                    entryOk = false;
                }
            }
            ResumeValidation rv;
            rv.currentFileSha = ctx.hash;
            rv.expectedOrigin = ctx.origin;
            rv.expectedOptionsFingerprint = ctx.optionsFingerprint;
            rv.currentWineVersion = wine;
            rv.currentRulesVersion = RulesVersion;
            rv.requiresTrial = options.trial && options.runInstaller;
            rv.prefixInsideManagedRoot = savedPrefix.isEmpty() || prefixInBounds;
            rv.prefixHealthy = prefixOk;
            rv.entryInsidePrefix = entryInBounds;
            rv.entryExistsWithMatchingSha = entryOk;
            rv.explicitTaskResume = !options.resumeTaskId.isEmpty();
            const auto decision = computeResumeStage(cp, rv);
            if (!options.resumeTaskId.isEmpty() && (decision.rejected || !decision.canResume))
                throw Error(decision.reason);
            if (decision.canResume) {
                ctx.loadedCheckpoint = cp;
                ctx.checkpoint = cp;
                ctx.checkpoint.status = QStringLiteral("running");
                ctx.checkpoint.errorMessage.clear();
                ctx.checkpoint.state.insert(QStringLiteral("origin"), ctx.origin);
                ctx.checkpoint.state.insert(QStringLiteral("options_fingerprint"), ctx.optionsFingerprint);
                if (!wine.isEmpty())
                    ctx.checkpoint.state.insert(QStringLiteral("wine_version"), wine);
                ctx.formal.taskId = cp.taskId;
                ctx.resumeFrom = decision.resumeStage;
                ctx.resumed = true;
                ctx.resumedFromStage = installStageName(decision.resumeStage);
                db.audit("install.resume", ctx.appid, {
                    {"task_id", cp.taskId},
                    {"last_completed_stage", installStageName(cp.lastCompletedStage)},
                    {"resume_stage", ctx.resumedFromStage},
                    {"reason", decision.reason}
                });
            }
        }
    }

    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Resolve)) {
        ctx.markStageRunning(db, InstallStage::Resolve);
        ctx.markStageCompleted(db, paths, wine, InstallStage::Resolve);
    }
}

void Lifecycle::stagePlan(InstallContext &ctx)
{
    const auto &options = ctx.options;
    ctx.applicationLock.emplace(applicationLockPath(paths, ctx.appid), false);

    // R2: ALWAYS construct the freshly confirmed plan first and verify its hash against the checkpoint.
    ctx.plan = ctx.info["plan"].toObject();
    ctx.path = value(ctx.plan, "source_exe");
    if (ctx.plan["needs_extraction"].toBool())
        throw Error(QStringLiteral("请先解压压缩包，再打开其中的 Windows 安装程序。"));

    {
        const auto verifiedArch = value(ctx.handoff.isEmpty() ? options.verifiedWindow : ctx.handoff, "arch");
        if (!verifiedArch.isEmpty() && verifiedArch != "unknown" && verifiedArch != archFor(ctx.plan)) {
            if ((!options.reviewed.modelOperated && ctx.handoff.isEmpty())
                    || ctx.plan["arch"] != "x86" || ctx.plan["installer"] != "nsis" || verifiedArch != "x64")
                throw Error(QStringLiteral("正式安装的架构与试装验证不一致。"));
            ctx.plan["arch"] = verifiedArch;
        }
        const auto verifiedVersion = value(ctx.handoff.isEmpty() ? options.verifiedWindow : ctx.handoff, "win_version");
        if (!verifiedVersion.isEmpty() && verifiedVersion != ctx.plan["win_version"].toString()) {
            if ((!options.reviewed.modelOperated && ctx.handoff.isEmpty()) || ctx.plan["win_version"] != "win7" || verifiedVersion != "win10")
                throw Error(QStringLiteral("正式安装的 Windows 版本与试装不一致。"));
            ctx.plan["win_version"] = verifiedVersion;
        }
        if (!ctx.repairs.isEmpty()) {
            if ((!options.reviewed.modelOperated && options.recoveryTask.isEmpty()) || !options.dependencies)
                throw Error(QStringLiteral("正式安装需要使用试装验收的运行库。"));
            addRuntimeRepairs(ctx.plan, ctx.repairs);
        }
        if (!options.offlineRetry.isEmpty()) {
            bool needsWin10 = false;
            QJsonArray reasons;
            const auto planArch = archFor(ctx.plan);
            for (const auto &item : options.offlineRetry) {
                const auto failure = item.toObject();
                auto proposed = offlineStartupRepairs(failure, planArch, ctx.hash, wine);
                const auto log = failure["installer_log_evidence"].toObject();
                const bool missingMono = failure["reason"] == "missing_runtime" && failure["wine_mono_missing"] == true;
                const bool missingFramework = (failure["reason"] == "installer_framework_missing"
                        && log["framework_installer_missing"] == true && log["msi_mono_certificate_store_unimplemented"] != true)
                        || (failure["reason"] == "installer_msi_framework_required" && log["msi_mono_certificate_store_unimplemented"] != true);
                if ((missingMono || (proposed.isEmpty() && missingFramework)) && !cachedWineMono(wine).isEmpty())
                    proposed = QStringList{"wine-mono"};
                const bool windows = (failure["reason"] == "installer_windows_version_rejected" && ctx.plan["win_version"] == "win7")
                    || (failure["reason"] == "installer_msi_windows_required"
                        && failure["installer_log_evidence"].toObject()["msi_required_windows"] == "win10");
                if (proposed.isEmpty() && !windows)
                    throw Error(QStringLiteral("未找到与本次启动错误匹配的离线运行库。"));
                if (log["msi_mono_certificate_store_unimplemented"] == true && proposed.contains("dotnet48"))
                    ctx.repairs.removeAll("wine-mono");
                ctx.repairs.append(proposed);
                needsWin10 |= windows;
                reasons.append(failure["reason"]);
            }
            ctx.repairs.removeDuplicates();
            addRuntimeRepairs(ctx.plan, ctx.repairs);
            if (needsWin10 || hasOfflineDotnet(ctx.repairs) || ctx.repairs.contains(WebView2Runtime)
                    || ctx.repairs.contains(LocalPackagesFolder) || ctx.repairs.contains(DeveloperMode))
                ctx.plan["win_version"] = "win10";
            db.audit("deps.offline.retry", ctx.appid, {{"sha256", ctx.hash}, {"reasons", reasons},
                        {"runtime_verbs", jsonArray(ctx.repairs)}, {"win_version", ctx.plan["win_version"]}});
        }
    }

    ctx.arch = archFor(ctx.plan);
    ctx.version = value(ctx.plan, "win_version");
    ctx.prefixWinVersion = ctx.version;
    ctx.installer = value(ctx.plan, "installer");
    if (ctx.plan["truncated_installer"].toBool()) {
        const double actualMb = ctx.plan["size"].toDouble() / (1024.0 * 1024.0);
        const double expectedMb = ctx.plan["expected_size"].toDouble() / (1024.0 * 1024.0);
        throw Error(QStringLiteral("安装文件下载不完整或已截断（实际 %1 MB，预期 %2 MB），请重新下载完整安装包。")
            .arg(actualMb, 0, 'f', 1).arg(expectedMb, 0, 'f', 1),
            1, {{"reason", "corrupted_or_truncated_installer"},
                {"actual_size", ctx.plan["size"]}, {"expected_size", ctx.plan["expected_size"]}});
    }
    if (ctx.plan["nsis_crc_mismatch"].toBool() && ctx.plan["pe_checksum_mismatch"].toBool()) {
        throw Error(bi("安装包完整性校验失败（NSIS 内嵌 CRC32 与 PE 校验和均与文件数据不一致），文件可能已损坏或传输不完整，请重新获取完整安装包。",
                       "Installer integrity check failed (both embedded NSIS CRC32 and PE checksum mismatch). The file appears corrupted or incomplete; please obtain a fresh copy."),
            1, {{"reason", "corrupted_or_truncated_installer"},
                {"nsis_crc_mismatch", true}, {"pe_checksum_mismatch", true}});
    }
    ctx.custom = reviewDependencies(options.custom, ctx.arch);
    if (!ctx.strictTarget.isEmpty()) ctx.plan["expected_state"] = ctx.requestedState;
    if (!ctx.custom.isEmpty())
        ctx.plan.insert("local_dependencies", ctx.custom);
    ctx.initialPlanHash = canonicalPlanHash(ctx.plan);

    // R2: Compare newly confirmed plan hash against checkpointed initial_plan_hash BEFORE mutating checkpoint!
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Plan)) {
        const QString savedPlanHash = !value(ctx.loadedCheckpoint.state, "initial_plan_hash").isEmpty()
            ? value(ctx.loadedCheckpoint.state, "initial_plan_hash")
            : value(ctx.loadedCheckpoint.state, "hash_plan");
        if (!options.offlineRetry.isEmpty() || (!savedPlanHash.isEmpty() && savedPlanHash != ctx.initialPlanHash)) {
            if (!options.resumeTaskId.isEmpty()) {
                ctx.checkpoint = InstallCheckpoint{};
                throw Error(QStringLiteral("当前确认的安装计划与检查点计划哈希不一致，请去掉 --resume 重新安装。"));
            }
            ctx.resumed = false;
            ctx.resumeFrom = InstallStage::Plan;
            ctx.resumedFromStage.clear();
        } else if (ctx.loadedCheckpoint.state.value(QStringLiteral("plan")).isObject()) {
            // Plan hash matched: restore any post-formal in-place win_version upgrade (R5) & verbs.
            ctx.plan = ctx.loadedCheckpoint.state.value(QStringLiteral("plan")).toObject();
            ctx.arch = archFor(ctx.plan);
            ctx.version = value(ctx.plan, "win_version");
            ctx.installer = value(ctx.plan, "installer");
            if (!value(ctx.loadedCheckpoint.state, "prefix_win_version").isEmpty())
                ctx.prefixWinVersion = value(ctx.loadedCheckpoint.state, "prefix_win_version");
        }
    }
    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Plan))
        ctx.markStageRunning(db, InstallStage::Plan);

    ctx.args = options.forceInstaller ? QStringList{} : installerArguments(ctx.plan);
    const auto activeRecipeForInstall = !options.recipe.isEmpty() ? options.recipe : ctx.plan["recipe"].toObject();
    if (!options.forceInstaller)
        applyRecipeToInstallerArguments(ctx.args, activeRecipeForInstall);
    else if (ctx.installer == "nsis" && ctx.plan["nsis_crc_mismatch"] == true)
        ctx.args.prepend(QStringLiteral("/NCRC"));
    ctx.applicationWindows = installerApplicationWindows(ctx.hash);
    ctx.shared = wineRuntimeWow64() && options.remoteTrialUrl.isEmpty() && ctx.installer != QLatin1String("office-c2r");
    ctx.owner = ctx.shared ? QStringLiteral("shared-wow64") : ctx.appid;
    ctx.prefixArch = ctx.shared ? QStringLiteral("x64") : ctx.arch;

    // R5 & R7: On resume past Provision, bind directly to the validated checkpoint prefix (not recomputed from upgraded win10).
    const QString savedPrefix = value(ctx.loadedCheckpoint.state, "prefix");
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Provision)
            && !savedPrefix.isEmpty()
            && !QFileInfo(savedPrefix).isSymLink()
            && !QFileInfo(QFileInfo(savedPrefix).absolutePath()).isSymLink()
            && containedPath(savedPrefix, paths.containers())) {
        ctx.prefix = savedPrefix;
    } else {
        ctx.prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
    }

    if (ctx.shared) {
        ctx.sharedLock.emplace(applicationLockPath(paths, ctx.owner), false);
        ctx.sharedLock->trackManagedPrefix(ctx.prefix);
    } else {
        ctx.applicationLock->trackManagedPrefix(ctx.prefix);
    }

    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Plan)
            && ctx.loadedCheckpoint.state.contains(QStringLiteral("verbs"))) {
        ctx.verbs = strings(ctx.loadedCheckpoint.state.value(QStringLiteral("verbs")).toArray());
    } else if (options.dependencies && options.verifiedWindow.contains(QStringLiteral("runtime_verbs"))
            && options.verifiedWindow.value(QStringLiteral("runtime_verbs")).isArray()) {
        const auto allowed = allowedRuntimes();
        for (const QString &v : strings(options.verifiedWindow.value(QStringLiteral("runtime_verbs")).toArray())) {
            if (allowed.contains(v) && !ctx.verbs.contains(v))
                ctx.verbs.append(v);
        }
    } else {
        ctx.verbs = options.dependencies && (options.reviewed.modelOperated || value(provider(paths), "provider") != "offline")
            ? runtimeVerbs(ctx.plan) : ctx.repairs;
        if (const auto host = nativeMessagingContract(ctx.hash); options.dependencies && !host.isEmpty()) {
            const auto runtime = value(host, "runtime");
            if (!ctx.verbs.contains(runtime)) ctx.verbs.append(runtime);
        }
    }
    ctx.portable = !options.forceInstaller && value(ctx.plan, "kind") == "executable"
        && (ctx.installer == "none" || ctx.installer == "pyinstaller");
    if (!ctx.portable && options.runInstaller && ctx.args.isEmpty() && !options.interactive
            && !activeRecipeForInstall["auto_wizard"].toBool())
        throw Error(QStringLiteral("无已知的静默安装参数，请使用交互安装。"));
    if (!ctx.custom.isEmpty() && !options.runInstaller)
        throw Error(QStringLiteral("本地依赖只能在应用安装时添加。"));

    ctx.hashPlan = digest(ctx.plan);
    ctx.timeout = options.timeout;
    ctx.runtimeTimeout = options.runtimeTimeout > 0 ? options.runtimeTimeout : ctx.timeout;
    if (ctx.verbs.contains(QStringLiteral("dotnet48")) && options.offlineRetry.isEmpty()
            && !options.reviewed.modelOperated && options.preinstallSnapshotPath.isEmpty()
            && !cachedWineMono(wine).isEmpty()) {
        ctx.verbs.removeAll(QStringLiteral("dotnet48"));
        if (!ctx.verbs.contains(QStringLiteral("wine-mono")))
            ctx.verbs.append(QStringLiteral("wine-mono"));
        ctx.notes.append(QStringLiteral("初装已自动优先使用内置离线 Wine Mono（支持 .NET Framework 2.0–4.8.1）替代耗时较长的原生 dotnet48。"));
    }

    // R3: Compute exact trial environment signature and enforce Trial if requested without valid trial proof.
    bool interactiveDependency = false;
    for (const auto &item : ctx.custom)
        interactiveDependency |= item.toObject()["interactive"].toBool();
    const bool trialRequiredNow = options.trial && options.runInstaller && !ctx.portable
        && !ctx.args.isEmpty() && !interactiveDependency;
    if (trialRequiredNow) {
        QJsonObject trialEnv{
            {QStringLiteral("wine"), wine},
            {QStringLiteral("win_version"), ctx.version},
            {QStringLiteral("arch"), ctx.arch},
            {QStringLiteral("verbs"), jsonArray(ctx.verbs)},
            {QStringLiteral("installer"), ctx.installer},
            {QStringLiteral("args"), jsonArray(ctx.args)},
            {QStringLiteral("strict_target"), ctx.strictTarget},
            {QStringLiteral("license"), options.acceptInstallerLicense}
        };
        ctx.trialEnvSig = digest(trialEnv);
        if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Trial)) {
            const bool hadTrial = ctx.loadedCheckpoint.state.value(QStringLiteral("trial_performed")).toBool();
            const QString savedSig = value(ctx.loadedCheckpoint.state, "trial_env_sig");
            if (ctx.runtimeIdentity.isEmpty() || !hadTrial || savedSig != ctx.trialEnvSig) {
                ctx.resumeFrom = InstallStage::Trial;
                ctx.resumedFromStage = installStageName(InstallStage::Trial);
                ctx.notes.append(QStringLiteral("检查点缺少匹配的隔离试装记录，已安全回退至 trial 阶段重新试装。"));
            }
        }
    }

    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Plan))
        ctx.markStageCompleted(db, paths, wine, InstallStage::Plan);
}

void Lifecycle::stageApprove(InstallContext &ctx)
{
    const auto &options = ctx.options;
    // R2: NEVER skip local approval token issuance/verification, approve audit, or dependency caching on resume!
    const bool skipRemoteTrialAuth = ctx.resumed
        && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Approve)
        && ctx.loadedCheckpoint.state.value(QStringLiteral("trial_performed")).toBool();
    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Approve))
        ctx.markStageRunning(db, InstallStage::Approve);
    if (!options.remoteTrialUrl.isEmpty() && !skipRemoteTrialAuth) {
        const auto remote = provider(paths);
        if (value(remote, "provider") != "remote" || value(remote, "url") != options.remoteTrialUrl
                || !strings(remote["capabilities"].toArray()).contains("trial:approved-installers")
                || ctx.portable || !options.runInstaller || ctx.args.isEmpty() || !ctx.verbs.isEmpty() || !ctx.custom.isEmpty()
                || wine.isEmpty() || sha256(ctx.path) != ctx.hash)
            throw Error(QStringLiteral("远程试装要求已登记的静默安装器、匹配环境和无额外依赖的计划。"));
        try {
            ctx.trial = authorizeRemoteTrial(remote, {{"sha256", ctx.hash}, {"installer", ctx.installer}, {"args", jsonArray(ctx.args)},
                {"environment", QJsonObject{{"arch", ctx.arch}, {"win_version", ctx.version}, {"wine", wine}}}}, ctx.hashPlan);
            ctx.trialPerformed = true;
        } catch (const Error &error) {
            db.audit("preinstall.remote", ctx.appid, {{"error", QString::fromUtf8(error.what())}}, "failed");
            throw Error(QStringLiteral("远程试装未放行。%1").arg(QString::fromUtf8(error.what())));
        }
        db.audit("preinstall.remote", ctx.appid, ctx.trial);
        ctx.notes.append(QStringLiteral("已使用服务端隔离试装证据并消费一次性放行。"));
    }
    if (!verifyApproval(paths, issueApproval(paths, ctx.hashPlan), ctx.hashPlan))
        throw Error(QStringLiteral("本机放行令牌校验失败。"));
    db.audit("approve", ctx.appid, {{"plan_hash", ctx.hashPlan}, {"resumed", ctx.resumed}});
    if (!ctx.custom.isEmpty()) {
        try { cacheDependencies(db, paths, ctx.custom); }
        catch (const Error &error) {
            db.audit("deps.custom.prepare", ctx.appid, {{"error", QString::fromUtf8(error.what())}}, "failed");
            throw;
        }
        db.audit("deps.custom.approve", ctx.appid, {{"win_version", ctx.version}, {"arch", ctx.arch}, {"items", ctx.custom}});
    }
    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Approve))
        ctx.markStageCompleted(db, paths, wine, InstallStage::Approve);
}

void Lifecycle::stageTrial(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Trial)) {
        ctx.trial = ctx.loadedCheckpoint.state.value(QStringLiteral("trial")).toObject();
        ctx.trialPerformed = ctx.loadedCheckpoint.state.value(QStringLiteral("trial_performed")).toBool();
        for (const auto &verb : strings(ctx.trial["runtime_verbs"].toArray()))
            if (!ctx.verbs.contains(verb))
                ctx.verbs.append(verb);
        if (sha256(ctx.path) != ctx.hash)
            throw Error(QStringLiteral("安装文件在确认后已发生变化。"));
        ctx.notes.append(QStringLiteral("已从中断检查点恢复，跳过重复试装。"));
        return;
    }
    ctx.markStageRunning(db, InstallStage::Trial);
    bool interactiveDependency = false;
    for (const auto &item : ctx.custom)
        interactiveDependency |= item.toObject()["interactive"].toBool();
    if (ctx.trial.isEmpty() && options.trial && options.runInstaller && !ctx.portable && !ctx.args.isEmpty() && !interactiveDependency) {
        QJsonObject environment{{"version", 2}, {"wine", wine}, {"wine_runtime_identity", ctx.runtimeIdentity}, {"win_version", ctx.version}, {"arch", ctx.arch},
                                {"verbs", jsonArray(ctx.verbs)}, {"installer", ctx.installer}, {"args", jsonArray(ctx.args)}};
        const auto runtime = wineRuntimeDirectory();
        if (!runtime.isEmpty())
            environment["wine_runtime"] = runtime;
        if (!ctx.custom.isEmpty()) {
            QJsonArray list;
            for (const auto &item : ctx.custom) {
                const auto dep = item.toObject();
                list.append(QJsonArray{dep["kind"], dep["name"], dep["sha256"], dep["args"]});
            }
            environment["local_dependencies"] = list;
        }
        if (options.acceptInstallerLicense)
            environment["installer_license_authorized"] = true;
        if (!ctx.strictTarget.isEmpty()) environment["expected_state"] = ctx.requestedState;
        if (!ctx.applicationWindows.isEmpty()) environment["application_windows"] = ctx.applicationWindows;
        const auto cacheKey = digest(environment);
        const auto binary = db.one("SELECT id FROM binaries WHERE sha256=?", {ctx.hash});
        const auto previous = db.one("SELECT * FROM preinstalls WHERE binary_id=? ORDER BY id DESC LIMIT 1",
                                     {field(binary, "id")});
        auto difference = previous.isEmpty() ? QJsonObject{} : parseJson(value(previous, "diff_json").toUtf8()).toObject();
        if (!ctx.runtimeIdentity.isEmpty() && ctx.strictTarget.isEmpty() && !wine.isEmpty() && value(previous, "result") == "ok" && value(difference, "environment") == cacheKey) {
            difference.remove("environment");
            ctx.trial = {{"status", "reused"}, {"exit_code", previous["exit_code"]}, {"diff", difference},
                         {"runtime_verbs", difference["runtime_verbs"]}};
            for (const auto *metaKey : {"verified_entry", "profile_entry", "entry_sha256", "resolved_name"}) {
                if (!value(difference, metaKey).isEmpty())
                    ctx.trial.insert(QLatin1String(metaKey), difference.value(QLatin1String(metaKey)));
            }
            ctx.trialPerformed = true;
            db.audit("preinstall.cache", ctx.appid);
            {
                auto reused = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer, ctx.verbs, cacheKey, 0,
                                              QStringLiteral("reused"), {}, now(), ctx.trial);
                reused.taskId = ctx.formal.taskId;
                recordAttemptQuietly(&db, reused);
            }
        } else {
            const int trialTimeout = qMin(ctx.timeout, 900);
            makeDirectory(paths.cache + QStringLiteral("/preinstall"));
            ctx.trialSnapshotDir = std::make_unique<QTemporaryDir>(paths.cache + QStringLiteral("/preinstall/formal-snap-XXXXXX"));
            const auto activeTrialRecipe = !options.recipe.isEmpty() ? options.recipe : ctx.plan["recipe"].toObject();
            QSet<QString> attemptedFrameworks = QSet<QString>::fromList(ctx.verbs);
            int trialNumber = 0;
            for (;;) {
                const double trialStarted = now();
                TrialTimeouts trialLimits{qMin(ctx.runtimeTimeout, 900), trialTimeout};
                if (!activeTrialRecipe.isEmpty())
                    trialLimits.recipe = activeTrialRecipe;
                if (ctx.trialSnapshotDir && ctx.trialSnapshotDir->isValid())
                    trialLimits.snapshotPath = ctx.trialSnapshotDir->filePath(QStringLiteral("prefix"));
                try {
                    ctx.trial = performTrial(paths, ctx.path, ctx.plan, ctx.verbs,
                                             trialLimits, &db, ctx.custom,
                                             ctx.strictTarget, options.acceptInstallerLicense);
                } catch (const TaskCancelled &) {
                    auto cancelled = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer, ctx.verbs, cacheKey, ++trialNumber,
                                                     QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), trialStarted, {});
                    cancelled.taskId = ctx.formal.taskId;
                    recordAttemptQuietly(&db, cancelled);
                    throw;
                }
                if (!ctx.strictTarget.isEmpty() && ctx.trial["status"] == "ok" && !targetProof(ctx.strictTarget, ctx.trial))
                    ctx.trial["status"] = "failed";
                if (!value(ctx.trial, "icon_png_base64").isEmpty()) {
                    const QByteArray decoded = QByteArray::fromBase64(value(ctx.trial, "icon_png_base64").toLatin1());
                    if (!decoded.isEmpty()) {
                        ctx.preinstallIconPng = decoded;
                        cacheInstallerIconPng(paths, ctx.hash, decoded);
                    }
                    ctx.trial.remove(QStringLiteral("icon_png_base64"));
                }
                {
                    const bool passed = value(ctx.trial, "status") == "ok";
                    auto failureCode = passed ? QString{} : value(ctx.trial, "reason");
                    if (!passed && failureCode.isEmpty() && value(ctx.trial, "status") == "timeout")
                        failureCode = QStringLiteral("installer_timeout");
                    auto record = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer, ctx.verbs, cacheKey, ++trialNumber,
                                                  passed ? QStringLiteral("passed") : QStringLiteral("failed"),
                                                  failureCode, trialStarted, ctx.trial);
                    record.taskId = ctx.formal.taskId;
                    record.failureOwner = value(ctx.trial, "failure_owner");
                    recordAttemptQuietly(&db, record);
                }
                if (value(ctx.trial, "status") == "ok" || !options.dependencies)
                    break;
                if (ctx.trialSnapshotDir && ctx.trialSnapshotDir->isValid())
                    QDir(ctx.trialSnapshotDir->filePath(QStringLiteral("prefix"))).removeRecursively();
                const auto evidence = ctx.trial["installer_log_evidence"].toObject();
                QStringList missing;
                for (const auto &component : strings(evidence["msi_required_components"].toArray())) {
                    if (component == PowerShellRuntime && !ctx.verbs.contains(PowerShellRuntime))
                        missing.append(PowerShellRuntime);
                    if (component == "vcruntime" && !ctx.verbs.contains("vcrun2022")) {
                        const auto cache = winetricksCache();
                        const QFileInfo folder(cache + '/' + runtimeCacheSubdirectory("vcrun2022"));
                        if (!cache.isEmpty() && !folder.isSymLink() && folder.isDir()
                                && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty())
                            missing.append("vcrun2022");
                    }
                }
                if (!missing.isEmpty()) {
                    ctx.verbs.append(missing);
                    ctx.notes.append(QStringLiteral("试装缺少容器运行库（%1），已补齐后重新试装。").arg(missing.join(", ")));
                    continue;
                }
                const auto framework = classicFrameworkVersion(evidence);
                const bool monoStore = evidence["msi_mono_certificate_store_unimplemented"] == true;
                if (framework.isEmpty() && !monoStore && evidence["custom_action_clr_missing"] != true && evidence["framework_installer_missing"] != true)
                    break;
                const auto matching = offlineStartupRepairs(
                    {{"reason", "installer_framework_missing"}, {"installer_log_evidence", evidence}}, ctx.arch, ctx.hash, wine);
                const QString repair = matching.isEmpty() ? QStringLiteral("wine-mono") : matching.first();
                if (attemptedFrameworks.contains(repair) || (matching.isEmpty()
                        && (monoStore || cachedWineMono(wine).isEmpty())))
                    break;
                for (const auto &previousVerb : {QStringLiteral("dotnet40"), QStringLiteral("dotnet48"), QStringLiteral("wine-mono")})
                    ctx.verbs.removeAll(previousVerb);
                ctx.verbs.append(repair);
                attemptedFrameworks.insert(repair);
                if (monoStore)
                    ctx.notes.append(QStringLiteral("试装的 MSI 在 Wine Mono 写入证书时失败，已选择离线 .NET Framework 4.8 重新试装。"));
                else
                    ctx.notes.append(QStringLiteral("试装记录了 .NET Framework %1 前置条件，已加入离线运行库 %2 重新试装。")
                        .arg(framework.isEmpty() ? QStringLiteral("CLR") : framework, repair));
            }
            difference = ctx.trial["diff"].toObject();
            difference.insert("environment", cacheKey);
            if (!ctx.trial["runtime_verbs"].toArray().isEmpty())
                difference.insert("runtime_verbs", ctx.trial["runtime_verbs"]);
            for (const auto *metaKey : {"verified_entry", "profile_entry", "entry_sha256", "resolved_name"}) {
                if (!value(ctx.trial, metaKey).isEmpty())
                    difference.insert(QLatin1String(metaKey), ctx.trial.value(QLatin1String(metaKey)));
            }
            db.query("INSERT INTO preinstalls(binary_id,diff_json,runtime_dlls_json,exit_code,duration_ms,result,created_at) "
                     "VALUES(?,?,?,?,?,?,?)", {field(binary, "id"), compact(difference), compact(ctx.trial["runtime_dlls"].toArray()),
                    field(ctx.trial, "exit_code"), field(ctx.trial, "duration_ms"), field(ctx.trial, "status"), now()});
            db.audit("preinstall", ctx.appid, ctx.trial, value(ctx.trial, "status"));
            if (value(ctx.trial, "status") != "ok")
                throw Error(QStringLiteral("预安装失败（%1，退出码 %2）。\n%3").arg(value(ctx.trial, "status"))
                            .arg(ctx.trial["exit_code"].toInt()).arg(value(ctx.trial, "log_tail")));
            ctx.trial.remove("log_tail");
            ctx.trialPerformed = true;
            if (ctx.trial["snapshot_saved"] == true && ctx.trialSnapshotDir && ctx.trialSnapshotDir->isValid()
                    && healthy(ctx.trialSnapshotDir->filePath(QStringLiteral("prefix")))) {
                ctx.preinstallSnapshotPath = ctx.trialSnapshotDir->filePath(QStringLiteral("prefix"));
            }
        }
    } else if (options.trial && interactiveDependency) {
        ctx.notes.append(QStringLiteral("本地运行库需要交互安装，此次直接进行正式安装。"));
    }
    for (const auto &verb : strings(ctx.trial["runtime_verbs"].toArray()))
        if (!ctx.verbs.contains(verb))
            ctx.verbs.append(verb);
    if (sha256(ctx.path) != ctx.hash)
        throw Error(QStringLiteral("安装文件在确认后已发生变化。"));
    ctx.markStageCompleted(db, paths, wine, InstallStage::Trial);
}

void Lifecycle::stageProvision(InstallContext &ctx)
{
    const auto &options = ctx.options;
    // R1: Run desktop, symlink, running-process, and rollback-backup safety checks BEFORE any resume skip!
    if (((ctx.requiresWindow && !ctx.skipFormalVerify && !ctx.console && !ctx.serviceOnly && !ctx.componentOnly) || options.autoWizard)
            && command("xwininfo", {"-root", "-stats"}, 2000).exitCode != 0)
        throw Error(QStringLiteral("无法读取正式桌面上的窗口。请在已登录的桌面会话里运行 ExeHarbor。"));
    if (QFileInfo(ctx.prefix).isSymLink() || QFileInfo(QFileInfo(ctx.prefix).absolutePath()).isSymLink())
        throw Error(QStringLiteral("容器路径包含符号链接。"));

    const bool skippingProvision = ctx.resumed
        && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Provision)
        && healthy(ctx.prefix);
    if (skippingProvision) {
        // R1: Restore whether this task originally created the prefix so rollback cleans up or restores properly.
        ctx.prefixCreatedByTask = ctx.loadedCheckpoint.state.value(QStringLiteral("prefix_created_by_task")).toBool();
        ctx.existed = !ctx.prefixCreatedByTask;
    } else {
        ctx.existed = QFileInfo::exists(ctx.prefix);
        ctx.prefixCreatedByTask = !ctx.existed;
    }

    const bool canPromoteSnapshot = !ctx.preinstallSnapshotPath.isEmpty()
        && !ctx.resumed
        && !ctx.options.forceInstaller
        && ctx.custom.isEmpty()
        && options.runInstaller;

    if (ctx.protectExisting && ctx.existed && QFileInfo::exists(ctx.prefix)) {
        if (running(ctx.prefix, ctx.arch)) {
            if (ctx.shared && canPromoteSnapshot) {
                // Shared container is actively running another app; deploy verified preinstall snapshot into a clean dedicated container instead of failing.
                ctx.shared = false;
                ctx.owner = ctx.appid;
                ctx.prefixArch = ctx.arch;
                ctx.prefixWinVersion = ctx.version;
                ctx.prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
                if (QFileInfo::exists(ctx.prefix)) {
                    ctx.owner = ctx.appid + QLatin1Char('-') + ctx.hash.left(8);
                    ctx.prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
                }
                ctx.sharedLock.reset();
                ctx.applicationLock->trackManagedPrefix(ctx.prefix);
                ctx.existed = QFileInfo::exists(ctx.prefix);
                ctx.prefixCreatedByTask = !ctx.existed;
                ctx.protectExisting = taskCancellationEnabled();
                ctx.previousContainer = ctx.protectExisting
                    ? db.one("SELECT * FROM containers WHERE appid=? AND win_version=? AND arch=?",
                             {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch})
                    : QJsonObject{};
                ctx.notes.append(bi("共用容器内有其他程序正在运行，已自动切换到独立容器并直接部署已验证的预安装快照。",
                                    "Another app is running in the shared container; automatically deploying verified preinstall snapshot into a dedicated container."));
            } else {
                throw Error(QStringLiteral("请先关闭此 Wine 容器内正在运行的程序，以便安全安装和回滚。"));
            }
        }
        if (ctx.protectExisting && ctx.existed && QFileInfo::exists(ctx.prefix)) {
            ctx.rollback = std::make_unique<QTemporaryDir>(QFileInfo(ctx.prefix).absolutePath() + "/.install-XXXXXX");
            if (!ctx.rollback->isValid())
                throw Error(QStringLiteral("无法为共用容器创建安装回滚目录。"));
            checkedCommand("cp", {"-a", "--reflink=auto", "--", ctx.prefix, ctx.rollback->filePath("saved")}, 180000);
            ctx.backupReady = true;
        }
    }

    if (skippingProvision) {
        // R5: Lookup container by prefixWinVersion (matching actual prefix path, even after win7->win10 upgrade).
        auto containerRow = db.one("SELECT id,path FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                   {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch});
        if (!containerRow.isEmpty() && absolutePath(value(containerRow, "path")) == absolutePath(ctx.prefix)) {
            ctx.containerId = identifier(containerRow);
        } else {
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
                     "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
                     {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, ctx.prefix, wine, now()});
            ctx.containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                                {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
        }
        ctx.dependencyResult = ctx.loadedCheckpoint.state.value(QStringLiteral("dependency_result")).toObject();
        ctx.promotedFromSnapshot = ctx.loadedCheckpoint.state.value(QStringLiteral("promoted_from_preinstall")).toBool();
        ctx.notes.append(QStringLiteral("已复用检查点容器与已装运行库（并已重建安全回滚备份），跳过 provision 阶段。"));
        return;
    }

    ctx.markStageRunning(db, InstallStage::Provision);
    ctx.reportStage("formal_prefix");
    if (!ctx.existed && canPromoteSnapshot) {
        QString promoteFailure;
        if (promotePreinstallSnapshot(ctx.preinstallSnapshotPath, ctx.prefix, ctx.hash, ctx.arch,
                                      ctx.version, wine, ctx.verbs, &promoteFailure)) {
            ctx.promotedFromSnapshot = true;
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
                     "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
                     {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, ctx.prefix, wine, now()});
            ctx.containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                                {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
            db.audit("container.ensure", ctx.appid, {{"container_id", double(ctx.containerId)}, {"path", ctx.prefix},
                                                     {"created", true}, {"promoted_from_preinstall", true}});
            ctx.dependencyResult = {{"verbs", jsonArray(ctx.verbs)}, {"ok", true}, {"promoted_from_preinstall", true}};
            if (options.dependencies)
                db.audit("deps.install", ctx.appid, {{"verbs", jsonArray(ctx.verbs)}, {"promoted_from_preinstall", true}});
            ctx.notes.append(bi("已直接复用隔离预安装验证通过的容器快照完成正式部署。",
                                "Directly promoted verified isolated preinstall container snapshot for formal deployment."));
            ctx.markStageCompleted(db, paths, wine, InstallStage::Provision);
            return;
        }
        appendLog(paths, "container.log",
                  QStringLiteral("preinstall snapshot promotion skipped (%1); falling back to fresh provision\n").arg(promoteFailure).toUtf8());
    }
    if (!healthy(ctx.prefix)) {
        appendLog(paths, "container.log", ("Create prefix " + ctx.prefix + '\n').toUtf8());
        initialize(ctx.prefix, ctx.arch, ctx.version);
    } else {
        seedPrefixFonts(ctx.prefix, ctx.arch, true);
    }
    db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
             "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
             "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
             {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, ctx.prefix, wine, now()});
    ctx.containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                        {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
    db.audit("container.ensure", ctx.appid, {{"container_id", double(ctx.containerId)}, {"path", ctx.prefix}, {"created", !ctx.existed}});
    ctx.reportStage("formal_dependencies");
    try {
        installVerbs(paths, ctx.prefix, ctx.arch, ctx.verbs, ctx.runtimeTimeout, ctx.version, ctx.hash);
    } catch (const Error &verbError) {
        if (canPromoteSnapshot && ctx.shared && ctx.existed) {
            // Shared container runtime setup failed, yet preinstall already succeeded with a verified snapshot:
            // roll back shared container cleanly and promote snapshot into a dedicated container.
            ctx.performRollback(db);
            ctx.backupReady = false;
            ctx.rollback.reset();
            ctx.previousContainer = {};
            ctx.containerId = 0;
            ctx.shared = false;
            ctx.owner = ctx.appid;
            ctx.prefixArch = ctx.arch;
            ctx.prefixWinVersion = ctx.version;
            ctx.prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
            if (QFileInfo::exists(ctx.prefix)) {
                ctx.owner = ctx.appid + QLatin1Char('-') + ctx.hash.left(8);
                ctx.prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
            }
            ctx.sharedLock.reset();
            ctx.applicationLock->trackManagedPrefix(ctx.prefix);
            ctx.existed = false;
            ctx.prefixCreatedByTask = true;
            ctx.protectExisting = taskCancellationEnabled();
            QString promoteFailure;
            if (promotePreinstallSnapshot(ctx.preinstallSnapshotPath, ctx.prefix, ctx.hash, ctx.arch,
                                          ctx.version, wine, ctx.verbs, &promoteFailure)) {
                ctx.promotedFromSnapshot = true;
                db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                         "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
                         "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
                         {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, ctx.prefix, wine, now()});
                ctx.containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                                    {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
                db.audit("container.fallback_dedicated", ctx.appid, {{"container_id", double(ctx.containerId)},
                                                                     {"path", ctx.prefix}, {"reason", QString::fromUtf8(verbError.what()).left(200)},
                                                                     {"promoted_from_preinstall", true}});
                ctx.dependencyResult = {{"verbs", jsonArray(ctx.verbs)}, {"ok", true}, {"promoted_from_preinstall", true}};
                ctx.notes.append(bi("共用容器运行库准备受阻，已安全回滚共用容器并从预安装快照部署到独立容器。",
                                    "Runtime provisioning in shared container failed; rolled back shared container cleanly and deployed verified preinstall snapshot into a dedicated container."));
                ctx.markStageCompleted(db, paths, wine, InstallStage::Provision);
                return;
            }
        }
        throw;
    }
    if (options.dependencies) {
        ctx.dependencyResult = {{"verbs", jsonArray(ctx.verbs)}, {"ok", true}};
        db.audit("deps.install", ctx.appid, {{"verbs", jsonArray(ctx.verbs)}});
        if (!options.recoveryTask.isEmpty()) {
            ctx.dependencyResult["recovery_task"] = options.recoveryTask;
            db.audit("deps.recovery", ctx.appid, {{"task_id", options.recoveryTask}, {"verbs", jsonArray(ctx.repairs)}});
        }
    }
    ctx.customResult = applyDependencies(db, paths, ctx.prefix, ctx.plan, ctx.custom, "install", ctx.timeout, {}, ctx.containerId);
    ctx.markStageCompleted(db, paths, wine, InstallStage::Provision);
}


} // namespace ExeHarbor
