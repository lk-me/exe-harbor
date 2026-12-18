#include "task_session.h"
#include "aiprofile.h"
#include "analysis.h"
#include "appdb.h"
#include "failuretaxonomy.h"
#include "lifecycle.h"
#include "prefix_manager.h"
#include "readiness.h"
#include "recipe.h"
#include "remote.h"
#include "taskstream.h"
#include "trialrules.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QDir>
#include <QFileInfo>
#include <QSysInfo>
#include <QTemporaryDir>
#include <algorithm>

namespace ExeHarbor {

QJsonObject TaskSession::verifyTrial(const QString &file,const QString &sha,QJsonObject &plan,const QString &wine,
                        QString &window,const QJsonObject &compatibility,const QJsonObject &appDbOption,
                        bool retryConfirmedEarly)
{
    constexpr int MaxInstallAttempts=3;
    constexpr int MaxTotalAttempts=6;
    const bool canTryX64=plan["arch"]=="x86" && plan["installer"]=="nsis"
        && QSysInfo::currentCpuArchitecture()=="x86_64";
    const auto runtimeIdentity=wineProofRuntimeIdentity();
    const auto signatureFor=[&](const QJsonObject &attemptPlan) {
        QJsonObject environment{{"version",6},{"rules_version",RulesVersion},{"runtime_identity",runtimeIdentity},{"win_version",attemptPlan["win_version"]},
            {"arch",attemptPlan["arch"]},{"wine",wine},{"installer",attemptPlan["installer"]},
            {"args",jsonArray(installerArguments(attemptPlan))},
            {"dependencies",jsonArray(runtimeVerbs(attemptPlan))},{"window",window}};
        const auto recipeFp=recipeFingerprint(attemptPlan["recipe"].toObject());
        if (!recipeFp.isEmpty())
            environment["recipe"]=recipeFp;
        return digest(environment);
    };
    const auto hydrateProofColumns=[](QJsonObject proof,const QJsonObject &row) {
        if (value(proof,"verified_entry").isEmpty() && !value(row,"verified_entry").isEmpty())
            proof["verified_entry"]=value(row,"verified_entry");
        if (value(proof,"profile_entry").isEmpty() && !value(row,"profile_entry").isEmpty())
            proof["profile_entry"]=value(row,"profile_entry");
        if (value(proof,"app_type").isEmpty() && !value(row,"app_type").isEmpty())
            proof["app_type"]=value(row,"app_type");
        if (!proof.contains("has_main_window") && !row.value("has_main_window").isNull() && !row.value("has_main_window").isUndefined())
            proof["has_main_window"]=(row["has_main_window"].toInt()!=0);
        return proof;
    };
    const auto findProof=[&](const QString &signature) {
        if (runtimeIdentity.isEmpty())
            return QJsonObject{};
        const auto row=audit->one("SELECT result_json,verified_entry,profile_entry,app_type,has_main_window FROM verified_installations WHERE sha256=? AND environment=?",
                                  {sha,signature});
        if (row.isEmpty())
            return QJsonObject{};
        const auto proof=hydrateProofColumns(parseJson(value(row,"result_json").toUtf8()).toObject(),row);
        const auto hint=value(plan,"readiness_hint");
        if (proof["seed_verified"]==true || proof["formal_verification_skipped"]==true
                || ((hint=="framework_sdk" || hint=="msbuild_tools") && !proof.value(hint).isObject()))
            return QJsonObject{};
        return targetProof(window,proof) && trialFailure(proof,value(plan,"name")).isEmpty() && (proof["formal_launch_verified"]==true
                || ((window==DetectWindow || window==DetectComponent) && componentProof(proof) && proof["formal_component_verified"]==true))
            ?proof:QJsonObject{};
    };
    const auto requested=signatureFor(plan);
    auto resolved=plan;
    auto cached=findProof(requested);
    if (cached.isEmpty() && canTryX64) {
        auto x64=plan;
        x64["arch"]="x64";
        cached=findProof(signatureFor(x64));
        if (!cached.isEmpty())
            resolved=x64;
    }
    if (cached.isEmpty() && plan["win_version"]=="win7") {
        for (const auto &arch : QStringList{value(plan,"arch"),canTryX64?QStringLiteral("x64"):QString{}}) {
            if (arch.isEmpty())
                continue;
            auto alternative=plan;
            alternative["arch"]=arch;
            alternative["win_version"]="win10";
            const auto proof=findProof(signatureFor(alternative));
            if (proof["requested_environment"]==requested) {
                cached=proof;
                resolved=alternative;
                break;
            }
        }
    }
    if (cached.isEmpty() && !runtimeIdentity.isEmpty()) {
        const auto repairs=audit->all(
            "SELECT environment,result_json FROM verified_installations WHERE sha256=? "
            "AND json_extract(result_json,'$.requested_environment')=? "
            "AND json_type(result_json,'$.runtime_repairs')='array' ORDER BY created_at DESC",{sha,requested});
        const auto allowed=allowedRuntimes();
        for (const auto &item : repairs) {
            const auto row=item.toObject();
            const auto proof=parseJson(value(row,"result_json").toUtf8()).toObject();
            const auto verbs=strings(proof["runtime_repairs"].toArray());
            const auto arch=proof["verified_arch"];
            const auto windows=proof["verified_windows"];
            const auto hint=value(plan,"readiness_hint");
            if (proof["seed_verified"]==true || proof["formal_verification_skipped"]==true
                    || ((hint=="framework_sdk" || hint=="msbuild_tools") && !proof.value(hint).isObject())
                    || !targetProof(window,proof) || verbs.isEmpty() || verbs.size()!=proof["runtime_repairs"].toArray().size()
                    || std::any_of(verbs.cbegin(),verbs.cend(),[&](const auto &verb) { return !allowed.contains(verb); })
                    || (arch!=plan["arch"] && !(canTryX64 && arch=="x64"))
                    || (windows!=plan["win_version"] && !(plan["win_version"]=="win7" && windows=="win10"))
                    || (proof["formal_launch_verified"]!=true && !((window==DetectWindow || window==DetectComponent) && componentProof(proof) && proof["formal_component_verified"]==true))
                    || !trialFailure(proof,value(plan,"name")).isEmpty())
                continue;
            auto alternative=plan;
            alternative["arch"]=arch;
            alternative["win_version"]=windows;
            addRuntimeRepairs(alternative,verbs);
            if (signatureFor(alternative)==row["environment"].toString()) {
                cached=proof;
                resolved=alternative;
                break;
            }
        }
    }
    const auto failed=previousFailure(sha,requested,plan,window,!cached.isEmpty());
    const auto previousStage=value(failed,"stage");
    const bool retryTrial=retryConfirmedEarly || (!failed.isEmpty() && previousStage!="install" && !previousStage.startsWith("formal_"));
    if (!retryConfirmedEarly && !failed.isEmpty()) {
        publish("input_required","retry",{{"field","retry"},{"previous",failed}});
        const auto decision=receive("input")["payload"].toObject()["retry"].toBool();
        publish("input_received","retry",{{"retry",decision}});
        if (!decision)
            throw Cancelled{};
    }
    verifiedSnapshotPath.clear();
    verifiedSnapshotDir.reset();
    const auto cacheEvidenceIcon = [&](const QJsonObject &report) {
        const QString b64 = value(report, "icon_png_base64");
        if (!b64.isEmpty()) {
            const QByteArray png = QByteArray::fromBase64(b64.toLatin1());
            if (!png.isEmpty())
                cacheInstallerIconPng(paths, sha, png);
        }
    };
    const auto sanitizeTrialForEvent = [](QJsonObject report) {
        report.remove("icon_png_base64");
        return report;
    };
    const auto reuse = [&](const QJsonObject &evidence,int attempt) {
        cacheEvidenceIcon(evidence);
        const auto sanitized = sanitizeTrialForEvent(evidence);
        logAttempt(attemptFor("trial",sha,plan,wine,signatureFor(plan),attempt),"reused",{},sanitized);
        publish("tool","reuse_trial",{{"architecture",plan["arch"]},{"attempt",attempt}});
        publish("evidence","trial",{{"reused",true},{"attempt",attempt},{"arch",plan["arch"]},{"report",sanitized}});
        return evidence;
    };
    if (!cached.isEmpty() && !retryTrial) {
        plan=resolved;
        return reuse(cached,0);
    }
    auto extension=TrialExtension::None;
    QStringList appliedRepairs;
    QJsonObject appliedAppDb;
    const auto &option=appDbOption;
    if (!option.isEmpty()) {
        const QJsonObject builtin{{"wine_version",wine},{"win_version",plan["win_version"]},
                                  {"runtime_verbs",jsonArray(runtimeVerbs(plan))}};
        publish("input_required","trial_source",{{"field","plan_source"},{"builtin",builtin},{"appdb",option}});
        const auto source=value(receive("input")["payload"].toObject(),"plan_source");
        if (source!="builtin" && source!="appdb")
            throw Error(bi("请选择当前任务提供的试装方案。", "Please select one of the trial plans offered by this task."),1,{{"reason","task_reply_mismatch"}});
        publish("input_received","trial_source",{{"plan_source",source},{"source_url",option["source_url"]}});
        if (source=="appdb") {
            appliedAppDb=option;
            appliedRepairs=strings(option["runtime_verbs"].toArray());
            addRuntimeRepairs(plan,appliedRepairs);
            plan["win_version"]=option["win_version"];
            publish("evidence","appdb_repair",option);
        }
    }
    failureSha=sha;
    failureEnvironment=requested;
    makeDirectory(paths.cache+"/preinstall");
    verifiedSnapshotDir = std::make_unique<QTemporaryDir>(paths.cache+"/preinstall/snap-XXXXXX");
    QTemporaryDir &snapshotDir = *verifiedSnapshotDir;
    bool snapshotReady=false;
    bool reuseNextSnapshot=false;
    int installAttempts=0;
    QStringList triedRecipes;
    QString lastReason;
    QString lastOwner;
    QJsonObject lastEvidence;
    QString lastSignature;
    QString bestLaunchLogTail;
    QString lastSelfHealSummary;
    const auto tryPreinstallSelfHeal = [&](const QString &failReason, const QString &failOwner,
                                           const QJsonObject &failEvidence, const QString &failSig,
                                           int failAttempt) -> std::optional<QJsonObject> {
        const auto &healModel = selfHealModel ? selfHealModel : model;
        if (!healModel || !isWineSelfHealEligibleFailure(failReason, failOwner))
            return std::nullopt;
        const auto shStatus = wineSelfHealStatus(paths);
        if (shStatus["enabled"] != true)
            return std::nullopt;
        publish("progress", "wine_self_heal", {
            {"status", "running"},
            {"step", "start"},
            {"reason", failReason},
            {"failure_owner", failOwner},
            {"message", bi("常规试装未通过，正在启动预安装 Wine 代码自修复（AI 逆向分析 → 源码修改 → 增量编译 → 验证）…",
                           "Standard trial failed; starting preinstall Wine self-healing (AI reverse analysis → source patch → build → verify)…")},
        });
        WineSelfHealRequest req;
        req.taskId = job;
        req.installerPath = file;
        req.sha256 = sha;
        req.appName = value(plan, "name");
        req.wineVersion = wine;
        req.acceptanceTarget = acceptanceTarget;
        req.requireLogin = (window == DetectLogin);
        req.snapshotDir = snapshotDir.isValid() ? snapshotDir.path() : QString{};
        req.originalFailureCode = failReason;
        req.originalFailureOwner = failOwner;
        req.plan = plan;
        req.initialEvidence = failEvidence;
        if (!bestLaunchLogTail.isEmpty()) {
            const QString curTail = value(req.initialEvidence, "launch_log_tail");
            const bool bestHasFatal = bestLaunchLogTail.contains(QStringLiteral("FATAL:"), Qt::CaseInsensitive);
            const bool curHasFatal = curTail.contains(QStringLiteral("FATAL:"), Qt::CaseInsensitive);
            if ((bestHasFatal && !curHasFatal) || bestLaunchLogTail.size() > curTail.size() + 80)
                req.initialEvidence["launch_log_tail"] = bestLaunchLogTail;
        }

        WineSelfHealCallbacks cbs;
        cbs.askModel = healModel;
        cbs.runTrial = [&](const QString &overlayDir, const QString &extraDebug) {
            QJsonObject probePlan = plan;
            if (!extraDebug.isEmpty()) {
                // Remove virtual_desktop during diagnostic trace probes so explorer.exe does not
                // swallow the target process's stdout/stderr or FATAL crash messages.
                auto rec = probePlan["recipe"].toObject();
                if (rec.contains("virtual_desktop")) {
                    rec.remove("virtual_desktop");
                    probePlan["recipe"] = rec;
                }
            }
            const bool canReuseSnap = snapshotReady && snapshotDir.isValid();
            return runLocalModelTrial(file, probePlan, wine, window, extension,
                                      snapshotDir.isValid() ? snapshotDir.path() : QString{},
                                      canReuseSnap, acceptInstallerLicense, overlayDir, extraDebug);
        };
        cbs.verifyReadiness = [&](const QJsonObject &candidateReport) -> QString {
            const QString candidateFailure = classifyTrialFailure(candidateReport, value(plan, "name"), window, sha);
            if (!candidateFailure.isEmpty())
                return candidateFailure;
            if (!detectsWindow(window))
                return {};
            try {
                verifyReadiness("verify_trial", candidateReport);
                return {};
            } catch (const Error &err) {
                return QString::fromUtf8(err.what());
            } catch (const Cancelled &) {
                throw;
            }
        };
        cbs.onProgress = [&](const QString &step, const QString &detailMsg, const QJsonObject &extra) {
            QJsonObject pl = extra;
            pl["status"] = "running";
            pl["step"] = step;
            pl["message"] = detailMsg;
            publish("progress", "wine_self_heal", pl);
        };
        cbs.onDialogue = [&](const QString &role, const QString &content) {
            publish("dialogue", "wine_self_heal", {{"role", role}, {"content", content}});
        };

        const auto outcome = runPreinstallWineSelfHeal(paths, audit ? &*audit : nullptr, req, cbs);
        if (!outcome.verified) {
            lastSelfHealSummary = outcome.failureSummary.trimmed();
            publish("progress", "wine_self_heal", {
                {"status", "failed"},
                {"step", "finished"},
                {"message", outcome.failureSummary},
            });
            return std::nullopt;
        }
        activeSelfHealOverlay = outcome.runtimeOverlayDir;
        verifiedSelfHealPatch = outcome.patchRecord;
        publish("wine_patch_verified", "wine_self_heal", outcome.patchRecord);
        auto verified = outcome.verifiedReport;
        if (!appliedRepairs.isEmpty()) {
            verified["runtime_repairs"] = jsonArray(appliedRepairs);
            verified["verified_arch"] = plan["arch"];
            verified["verified_windows"] = plan["win_version"];
        }
        if (plan.contains("recipe") && !plan["recipe"].toObject().isEmpty())
            verified["recipe"] = plan["recipe"].toObject();
        if (!appliedAppDb.isEmpty())
            verified["appdb_repair"] = appliedAppDb;
        verified["wine_self_heal_patch"] = outcome.patchRecord;
        verified["requested_environment"] = requested;
        if (!runtimeIdentity.isEmpty())
            verifiedTrialEnvironment = failSig;
        if (snapshotReady && snapshotDir.isValid() && healthy(snapshotDir.filePath("prefix")))
            verifiedSnapshotPath = snapshotDir.filePath("prefix");
        cacheEvidenceIcon(verified);
        auto passAttempt = attemptFor("trial", sha, plan, wine, failSig, failAttempt + 1);
        logAttempt(passAttempt, "passed", {}, sanitizeTrialForEvent(verified));
        if (audit)
            audit->query("DELETE FROM installation_failures WHERE sha256=? AND environment=? AND stage NOT LIKE 'formal_%'",
                         {sha, requested});
        return verified;
    };
    for (int attempt=1;attempt<=MaxTotalAttempts;++attempt) {
        if (!reuseNextSnapshot)
            ++installAttempts;
        const auto signature=signatureFor(plan);
        auto evidence=retryTrial || !appliedAppDb.isEmpty()?QJsonObject{}:findProof(signature);
        if (!evidence.isEmpty())
            return reuse(evidence,attempt);
        QJsonObject attemptContext{{"architecture",plan["arch"]},{"installer",plan["installer"]},
            {"framework",plan["framework"]},
            {"windows_target",plan["win_version"]},{"attempt",attempt},{"wine_version",wine},{"readiness_hint",plan["readiness_hint"]},
            {"plan_source",appliedAppDb.isEmpty()?"builtin":"appdb"},{"runtime_verbs",jsonArray(runtimeVerbs(plan))},
            {"snapshot_reused",reuseNextSnapshot}};
        if (plan.contains("recipe") && !plan["recipe"].toObject().isEmpty())
            attemptContext["recipe"]=plan["recipe"].toObject();
        if (!appliedAppDb.isEmpty())
            attemptContext["reported_codes"]=appliedAppDb["reported_codes"];
        if (attempt==1 && !compatibility.isEmpty())
            attemptContext["compatibility_evidence"]=compatibility;
        if (attempt==1)
            choose("trial",attemptContext);
        else
            publish("tool","trial",attemptContext);
        auto trialAttempt=attemptFor("trial",sha,plan,wine,signature,attempt);
        trialAttempt.snapshotReused=reuseNextSnapshot;
        try {
            evidence=runLocalModelTrial(file,plan,wine,window,extension,
                                        snapshotDir.isValid()?snapshotDir.path():QString{},reuseNextSnapshot,
                                        acceptInstallerLicense);
        } catch (const TaskCancelled &) {
            logAttempt(trialAttempt,"cancelled",QStringLiteral("user_cancelled"));
            throw;
        } catch (const Error &error) {
            const QString detail = QString::fromUtf8(error.what()).left(800);
            const bool timedOut = detail.contains(QStringLiteral("isolated_trial_timeout"));
            evidence={{"status","failed"},
                      {"reason", timedOut ? QStringLiteral("isolated_trial_timeout") : QStringLiteral("sandbox_unavailable")},
                      {"failure_stage","sandbox"},
                      {"detail", detail}};
        }
        reuseNextSnapshot=false;
        if (evidence["snapshot_saved"]==true)
            snapshotReady=true;
        if (!appliedRepairs.isEmpty()) {
            evidence["runtime_repairs"]=jsonArray(appliedRepairs);
            evidence["verified_arch"]=plan["arch"];
            evidence["verified_windows"]=plan["win_version"];
        }
        if (plan.contains("recipe") && !plan["recipe"].toObject().isEmpty())
            evidence["recipe"]=plan["recipe"].toObject();
        if (!appliedAppDb.isEmpty())
            evidence["appdb_repair"]=appliedAppDb;
        publish("evidence","trial",{{"reused",false},{"attempt",attempt},{"arch",plan["arch"]},{"report",sanitizeTrialForEvent(evidence)}});
        auto reason=classifyTrialFailure(evidence,value(plan,"name"),window,sha);
        if (reason.isEmpty()) {
            if (detectsWindow(window)) {
                try {
                    verifyReadiness("verify_trial",evidence);
                } catch (const Error &error) {
                    logAttempt(trialAttempt,"failed",value(error.evidence,"reason"),sanitizeTrialForEvent(evidence));
                    throw;
                }
            }
            logAttempt(trialAttempt,"passed",{},sanitizeTrialForEvent(evidence));
            choose("record",{{"window_observed",evidence["window_observed"]==true},
                             {"component_verified",componentProof(evidence)},{"background_verified",backgroundProof(evidence)},{"console_verified",consoleProof(evidence)},{"architecture",plan["arch"]}});
            evidence["requested_environment"]=requested;
            // Keep provisional proof in this task until the separate local installation is verified.
            if (!runtimeIdentity.isEmpty())
                verifiedTrialEnvironment=signature;
            if (snapshotReady && snapshotDir.isValid() && healthy(snapshotDir.filePath("prefix")))
                verifiedSnapshotPath = snapshotDir.filePath("prefix");
            cacheEvidenceIcon(evidence);
            audit->query("DELETE FROM installation_failures WHERE sha256=? AND environment=? AND stage NOT LIKE 'formal_%'",
                         {sha,requested});
            return evidence;
        }
        logAttempt(trialAttempt,"failed",reason,sanitizeTrialForEvent(evidence),value(evidence,"failure_owner"));
        auto titles=evidence["observed_window_titles"].toArray();
        for (const auto &item : evidence["windows"].toArray()) {
            const auto title=value(item.toObject(),"title");
            if (!title.isEmpty() && !titles.contains(title))
                titles.append(title);
        }
        const auto missing=evidence["missing_dlls"].toArray();
        auto hints=runtimeHints(strings(missing));
        if (reason=="missing_font_family") {
            hints=strings(evidence["font_runtime_hints"].toArray());
            if (hints.isEmpty() && evidence["font_evidence"]!="directwrite_no_font")
                hints.append("corefonts");
        }
        const auto detail=value(evidence,"detail");
        const auto current=runtimeVerbs(plan);
        QStringList offlineRepairs;
        const bool canReinstall=installAttempts<MaxInstallAttempts && attempt<MaxTotalAttempts;
        if (canReinstall) {
            for (const auto &verb : offlineStartupRepairs(evidence,value(plan,"arch"),value(plan,"sha256"),wine))
                if (!current.contains(verb))
                    offlineRepairs.append(verb);
        }
        const auto installerLog=evidence["installer_log_evidence"].toObject();
        const auto dotnetHost=evidence["dotnet_host"].toObject();
        const bool modernDotnet=hasOfflineDotnet(offlineRepairs);
        const bool monoStore=installerLog["msi_mono_certificate_store_unimplemented"]==true;
        TrialActionInput actionInput;
        actionInput.reason=reason;
        actionInput.plan=plan;
        actionInput.evidence=evidence;
        actionInput.currentVerbs=current;
        actionInput.offlineRepairs=offlineRepairs;
        actionInput.triedRecipes=triedRecipes;
        actionInput.acceptanceTarget=acceptanceTarget;
        actionInput.titles=titles;
        if (audit)
            actionInput.recipeStats=queryRecipeEffectiveness(*audit,reason,value(plan,"installer"),value(plan,"framework"),wine);
        actionInput.canReinstall=canReinstall;
        actionInput.canAttemptMore=attempt<MaxTotalAttempts;
        actionInput.extensionUsed=extension!=TrialExtension::None;
        actionInput.cachedWineMonoAvailable=!cachedWineMono(wine).isEmpty();
        actionInput.canTryX64=canTryX64;
        actionInput.wineWow64=wineRuntimeWow64();
        actionInput.snapshotReady=snapshotReady;
        const auto actionDecision=selectTrialActions(actionInput);
        lastReason = reason;
        lastOwner = actionDecision.failureOwner;
        lastEvidence = evidence;
        lastSignature = signature;
        {
            const QString tail = value(evidence, "launch_log_tail");
            const bool tailHasFatal = tail.contains(QStringLiteral("FATAL:"), Qt::CaseInsensitive);
            const bool bestHasFatal = bestLaunchLogTail.contains(QStringLiteral("FATAL:"), Qt::CaseInsensitive);
            if (!tail.isEmpty() && (bestLaunchLogTail.isEmpty()
                    || (tailHasFatal && !bestHasFatal)
                    || (tailHasFatal == bestHasFatal && tail.size() > bestLaunchLogTail.size()))) {
                bestLaunchLogTail = tail;
            }
        }
        if (actionDecision.earlyStop) {
            if (actionDecision.failureOwner=="wine_code") {
                if (auto healed = tryPreinstallSelfHeal(reason, QStringLiteral("wine_code"), evidence, signature, attempt))
                    return *healed;
                const auto api=value(evidence,"wine_missing_api");
                const auto knownBug=value(evidence,"known_wine_bug");
                auto message=trialFailureMessage(reason);
                if (!api.isEmpty())
                    message+=bi("接口 %1。", " Missing API: %1.").arg(api);
                else if (!knownBug.isEmpty())
                    message+=bi(" 已识别 Wine 已知缺陷 %1（%2!%3）。", " Known Wine defect %1 (%2!%3).")
                        .arg(knownBug,value(evidence,"fault_module"),value(evidence,"fault_symbol"));
                QJsonObject decision{{"reason",reason},{"failure_owner","wine_code"},{"failure_stage",evidence["failure_stage"]},
                    {"message",message},{"action",actionDecision.earlyAction},{"decision_source","local_evidence"},{"attempt",attempt},
                    {"matched_rules",jsonArray(actionDecision.matchedRuleIds)},
                    {"wine_missing_api",api},{"known_wine_bug",knownBug},
                    {"fault_module",evidence["fault_module"]},{"fault_symbol",evidence["fault_symbol"]},
                    {"fault_offset",evidence["fault_offset"]},{"fixme_stubs",evidence["fixme_stubs"]},
                    {"installer_log_evidence",evidence["installer_log_evidence"]}};
                dialogue("diagnose_trial","user",compact(decision));
                publish("diagnosis","diagnose_trial",decision);
                throw Error(message,1,{{"reason",reason},{"failure_owner","wine_code"},{"known_wine_bug",knownBug}});
            }
            const auto message=trialFailureMessage(reason);
            QJsonObject decision{{"reason",reason},{"failure_owner",actionDecision.failureOwner},{"failure_stage",evidence["failure_stage"]},
                {"message",message},{"action",actionDecision.earlyAction},{"decision_source","local_evidence"},{"attempt",attempt},
                {"matched_rules",jsonArray(actionDecision.matchedRuleIds)},
                {"install_observation",evidence["install_observation"]}};
            dialogue("diagnose_trial","user",compact(decision));
            publish("diagnosis","diagnose_trial",decision);
            throw Error(message,1,{{"reason",reason}});
        }
        const auto &actions=actionDecision.actions;
        const bool offlineMono=actionDecision.offlineMono;
        const auto &candidateRecipes=actionDecision.candidateRecipes;
        const auto &owner=actionDecision.failureOwner;
        auto message=trialFailureMessage(reason);
        const auto pluginHost=evidence["host_requirement"].toObject();
        if (!pluginHost.isEmpty())
            message+=bi(" 已核对的宿主为 %1 %2（%3，最低 Windows 设置 %4）。",
                        " Verified host: %1 %2 (%3, minimum Windows %4).")
                .arg(value(evidence,"required_host_application"),value(pluginHost,"version"),
                     value(pluginHost,"arch"),value(pluginHost,"minimum_windows"));
        const auto archive=value(installerLog,"installer_payload_filename");
        if (reason=="installer_payload_unavailable" && !archive.isEmpty())
            message+=bi(" 所需文件为 %1。", " Required file: %1.").arg(archive);
        if (reason=="application_exited" && evidence["launch_exit_code"].isDouble()) {
            message=bi("安装后的程序在显示目标窗口前退出，启动退出码 %1。",
                       "The installed application exited before showing the target window (exit code %1).")
                .arg(evidence["launch_exit_code"].toInt());
            const auto observedExceptions=strings(evidence["startup_exception_codes"].toArray());
            if (!observedExceptions.isEmpty())
                message+=bi("Wine 启动日志记录异常码 %1。", " Wine launch log recorded exception code(s): %1.")
                    .arg(observedExceptions.join(bi("、", ", ")));
        }
        if (installerLog["wine_powershell_stub_observed"]==true)
            message+=bi(" 安装日志观察到 Wine PowerShell 桩实现，可能影响安装；请核对所需运行时，尚不能确定其为失败原因。 ",
                        " Wine PowerShell stub observed in installer log; check required runtimes (root cause not confirmed). ");
        if (!dotnetHost.isEmpty())
            message+=bi("应用宿主版本 %1，架构 %2。", " App host version %1, arch %2.")
                .arg(value(dotnetHost,"version"),value(dotnetHost,"arch"));
        if (reason=="runtime_setup" && (detail.contains("unable to resolve host",Qt::CaseInsensitive)
                || detail.contains("read-only file system",Qt::CaseInsensitive)))
            message+=bi("隔离环境未找到所需的离线运行库包。", " Required offline runtime package was not found in the isolated environment.");
        const auto declaredHost=value(installerLog,"msi_declared_host_candidate");
        if (!declaredHost.isEmpty())
            message+=bi("安装包属性声明可能需要宿主 %1（最低 %2，入口 %3）；请核实宿主版本和位宽。",
                        " Package properties suggest host %1 (min %2, entry %3); verify host version and architecture.")
                .arg(declaredHost,value(installerLog,"msi_declared_host_minimum"),value(installerLog,"msi_declared_host_executable"));
        const auto installerCodes=strings(installerLog["error_codes"].toArray());
        const auto msiAction=value(installerLog,"msi_failed_action");
        if (!installerCodes.isEmpty() && (reason=="installer_failed" || reason=="installer_network_unresolved"))
            message+=bi("安装日志错误码 %1。", " Installer log error code(s): %1.").arg(installerCodes.join(", "));
        if (reason=="installer_failed" && !msiAction.isEmpty())
            message+=bi("Windows Installer 操作 %1 返回 %2。", " Windows Installer action %1 returned %2.").arg(msiAction)
                .arg(installerLog["msi_action_result"].toInt());
        if (reason=="installer_failed" && installerLog.contains("msi_custom_action"))
            message+=bi("详细 MSI 日志中的失败自定义操作为 %1，HRESULT 为 %2。",
                        " Failed MSI custom action: %1 (HRESULT %2).")
                .arg(value(installerLog,"msi_custom_action"),value(installerLog,"msi_custom_action_hresult"));
        if (reason=="installer_failed" && installerLog.contains("msi_custom_action_exception"))
            message+=bi("安装中止前，自定义操作入口 %1 记录异常 %2。",
                        " Custom action entry %1 recorded exception %2 before aborting.")
                .arg(value(installerLog,"msi_custom_action_entry"),value(installerLog,"msi_custom_action_exception"));
        if (reason=="installer_host_application_required" && installerLog["required_host_application"]=="Internet Explorer")
            message+=bi("安装器提示需 Internet Explorer %1 或更高版本。",
                        " Installer requires Internet Explorer %1 or later.")
                .arg(installerLog["installer_host_minimum_version"].toInt());
        if (reason=="installer_failed" && installerLog.contains("burn_apply_hresult")) {
            message+=bi("引导器应用结果 %1。", " Bootstrapper apply result: %1.").arg(value(installerLog,"burn_apply_hresult"));
            if (installerLog.contains("burn_failed_package"))
                message+=bi("同一错误来自子包 %1。", " Failed child package: %1.").arg(value(installerLog,"burn_failed_package"));
        }
        if (reason=="installer_failed" && installerLog.contains("msi_service_result")) {
            const auto service=value(installerLog,"msi_failed_service");
            const auto code=installerLog["msi_service_result"].toInt();
            message+=service.isEmpty()
                ? bi("服务启动错误码 %1。", " Service start error code %1.").arg(code)
                : bi("服务 %1 启动失败，错误码 %2。", " Service %1 failed to start (error %2).").arg(service).arg(code);
        }
        QJsonObject facts{{"reason",reason},{"failure_stage",evidence["failure_stage"]},{"failure_owner",owner},
            {"architecture",plan["arch"]},{"installer",plan["installer"]},{"framework",plan["framework"]},
            {"attempt",attempt},{"attempt_limit",MaxTotalAttempts},{"install_attempts",installAttempts},
            {"snapshot_available",snapshotReady},{"candidate_recipes",candidateRecipes},
            {"matched_rules",jsonArray(actionDecision.matchedRuleIds)},
            {"fault_module",evidence["fault_module"]},{"fault_symbol",evidence["fault_symbol"]},
            {"fault_offset",evidence["fault_offset"]},{"fixme_stubs",evidence["fixme_stubs"]},
            {"installer_execution",evidence["installer_execution"]},
            {"install_observation",evidence["install_observation"]},
            {"installer_timeout_seconds",evidence["installer_timeout_seconds"]},{"startup_timeout_seconds",evidence["startup_timeout_seconds"]},
            {"installer_exit_code",evidence["exit_code"]},{"installer_native_exit_code",evidence["installer_native_exit_code"]},
            {"nsis_crc_mismatch",evidence["nsis_crc_mismatch"]==true || plan["nsis_crc_mismatch"]==true},
            {"electron_observed",evidence["electron_observed"]==true},
            {"qt_observed",evidence["qt_observed"]==true},
            {"webview2_process_observed",evidence["webview2_process_observed"]==true},
            {"launch_exit_code",evidence["launch_exit_code"]},
            {"launch_log_tail",value(evidence,"launch_log_tail").right(1200)},
            {"startup_exception_codes",evidence["startup_exception_codes"]},
            {"installer_log_evidence",installerLog},
            {"assembly",evidence["assembly"]},{"assembly_version",evidence["assembly_version"]},
            {"assembly_public_key_token",evidence["assembly_public_key_token"]},
            {"exception_code",evidence["exception_code"]},{"exception_kind",evidence["exception_kind"]},{"state_type",evidence["state_type"]},
            {"network_evidence",evidence["network_evidence"]},{"font_evidence",evidence["font_evidence"]},
            {"font_family",evidence["font_family"]},
            {"required_fonts",evidence["required_fonts"].isArray()?evidence["required_fonts"]:plan["required_fonts"]},
            {"startup_services",evidence["startup_services"]},
            {"probe_arch",evidence["probe_arch"]},{"probe_exit",evidence["probe_exit"]},{"required_host_application",evidence["required_host_application"]},{"module_interface",evidence["module_interface"]},{"host_files_present",evidence["host_files_present"]},{"plugin_sha256",evidence["plugin_sha256"]},{"host_profile",evidence["host_profile"]},
            {"host_requirement",evidence["host_requirement"]},{"dotnet_host",evidence["dotnet_host"]},
            {"windows_target",plan["win_version"]},
            {"visible_window_count",titles.size()},{"missing_dlls",missing},{"wine_missing_api",evidence["wine_missing_api"]},
            {"missing_dll_importers",evidence["missing_dll_importers"]},{"startup_entry",evidence["startup_entry"]},
            {"startup_dns_error_observed",evidence["startup_dns_error_observed"]},
            {"risk_flags",evidence["risk_flags"]},{"available_cached_runtimes",jsonArray(offlineRepairs)},
            {"managed_runtime",evidence["managed_runtime"]},
            {"matched_offline_clr",offlineMono},{"managed_entry",evidence["entry_managed"]==true}};
        if (detectsWindow(window)) {
            facts["verification_target"]=window==DetectLogin?"login":"main_or_login";
            facts["verification"]=verificationFacts(evidence);
        }
        QString action;
        QJsonObject chosenRecipe;
        QString decisionSource="model";
        try {
            const auto decision=choose("diagnose_trial",facts,actions);
            action=value(decision,"action");
            if (decision["recipe"].isObject())
                chosenRecipe=decision["recipe"].toObject();
        } catch (const Error &) {
            // Continue only with the recovery already justified by local evidence (shared decision).
            if (actionDecision.localFallbackAction.isEmpty()) {
                publish("diagnosis","diagnose_trial",{{"reason",reason},{"message",message},{"action","model_unavailable"},
                    {"failure_stage",evidence["failure_stage"]},{"installer_log_evidence",installerLog},
                    {"launch_exit_code",evidence["launch_exit_code"]},{"startup_exception_codes",evidence["startup_exception_codes"]}});
                throw Error(message+bi(" AI 未能给出有效的处理决定。", " AI did not provide a valid next action."),1,{{"reason",reason}});
            }
            action=actionDecision.localFallbackAction;
            if (!actionDecision.localFallbackRecipe.isEmpty())
                chosenRecipe=actionDecision.localFallbackRecipe;
            decisionSource="local_evidence";
            dialogue("diagnose_trial","user",compact(QJsonObject{{"decision_source",decisionSource},
                {"action",action},{"attempt",attempt},{"reason",reason}}));
            publish("tool","diagnose_trial",{{"action",action},{"decision_source",decisionSource}});
        }
        publish("diagnosis","diagnose_trial",{{"reason",reason},{"failure_stage",evidence["failure_stage"]},{"failure_owner",owner},
            {"message",message},{"action",action},{"decision_source",decisionSource},{"attempt",attempt},
            {"matched_rules",jsonArray(actionDecision.matchedRuleIds)},
            {"installer_execution",evidence["installer_execution"]},
            {"installer_native_exit_code",evidence["installer_native_exit_code"]},
            {"launch_exit_code",evidence["launch_exit_code"]},
            {"launch_log_tail",value(evidence,"launch_log_tail").right(1200)},
            {"startup_exception_codes",evidence["startup_exception_codes"]},
            {"observed_window_titles",titles},{"missing_dlls",missing},{"wine_missing_api",evidence["wine_missing_api"]},
            {"missing_dll_importers",evidence["missing_dll_importers"]},{"startup_entry",evidence["startup_entry"]},
            {"startup_dns_error_observed",evidence["startup_dns_error_observed"]},
            {"managed_runtime",evidence["managed_runtime"]},
            {"installer_log_evidence",installerLog},
            {"assembly",evidence["assembly"]},{"assembly_version",evidence["assembly_version"]},
            {"assembly_public_key_token",evidence["assembly_public_key_token"]},
            {"exception_code",evidence["exception_code"]},{"exception_kind",evidence["exception_kind"]},{"state_type",evidence["state_type"]},
            {"network_evidence",evidence["network_evidence"]},{"font_evidence",evidence["font_evidence"]},
            {"font_family",evidence["font_family"]},
            {"required_fonts",evidence["required_fonts"].isArray()?evidence["required_fonts"]:plan["required_fonts"]},
            {"startup_services",evidence["startup_services"]},
            {"probe_arch",evidence["probe_arch"]},{"probe_exit",evidence["probe_exit"]},{"required_host_application",evidence["required_host_application"]},{"module_interface",evidence["module_interface"]},{"host_files_present",evidence["host_files_present"]},{"plugin_sha256",evidence["plugin_sha256"]},{"host_profile",evidence["host_profile"]},
            {"host_requirement",evidence["host_requirement"]},{"dotnet_host",evidence["dotnet_host"]},
            {"runtime_hints",jsonArray(hints)},{"available_cached_runtimes",jsonArray(offlineRepairs)}});
        const auto invalidateSnapshot=[&] {
            snapshotReady=false;
            if (snapshotDir.isValid())
                QDir(snapshotDir.path()+"/prefix").removeRecursively();
        };
        if (action=="retry_x64") {
            plan["arch"]="x64";
            invalidateSnapshot();
        } else if (action=="retry_win10") {
            plan["win_version"]="win10";
            auto rec=plan["recipe"].toObject();
            if (rec.contains("virtual_desktop")) {
                rec.remove("virtual_desktop");
                plan["recipe"]=rec;
            }
            invalidateSnapshot();
        } else if (action=="retry_cached_runtime") {
            addRuntimeRepairs(plan,offlineRepairs);
            if (monoStore && offlineRepairs.contains("dotnet48"))
                appliedRepairs.removeAll("wine-mono");
            appliedRepairs.append(offlineRepairs);
            const bool declaredWindows=reason=="installer_framework_missing" && offlineRepairs.contains("dotnet48")
                && installerLog["msi_required_windows"]=="win10";
            if ((modernDotnet || declaredWindows || offlineRepairs.contains(WebView2Runtime)
                    || offlineRepairs.contains(LocalPackagesFolder) || offlineRepairs.contains(DeveloperMode)) && plan["win_version"]=="win7")
                plan["win_version"]="win10";
            invalidateSnapshot();
        } else if (action=="retry_cached_mono") {
            addRuntimeRepairs(plan,QStringList{"wine-mono"});
            appliedRepairs.append("wine-mono");
            invalidateSnapshot();
        } else if (action=="confirm_window_title") {
            publish("input_required","trial",{{"field","ready_window"},{"observed_window_titles",titles},
                {"message",bi("请从观察到的窗口中确认实际的登录窗口标题。",
                              "Select the actual login window title from the observed windows.")}});
            const auto corrected=requestedTitle(receive("input")["payload"].toObject()["ready_window"]);
            if (corrected.isEmpty() || detectsWindow(corrected) || corrected==window || !titles.contains(corrected))
                throw Error(bi("请从本次观察到的窗口中选择新的目标标题，然后重试。",
                               "Choose a new target window title from the observed windows and retry."),1,{{"reason","window_title_mismatch"}});
            window=corrected;
            publish("input_received","trial",{{"ready_window",window}});
        } else if (action=="apply_recipe") {
            if (chosenRecipe.isEmpty() && !candidateRecipes.isEmpty())
                chosenRecipe=candidateRecipes.first().toObject()["recipe"].toObject();
            const auto checked=validateRecipe(chosenRecipe,allowedRuntimes());
            if (!checked.ok)
                throw Error(bi("AI 提出的修复配方未通过白名单校验。",
                               "The recipe proposed by AI failed whitelist validation."),1,{{"reason","model_invalid_action"}});
            const auto previousRecipe=plan["recipe"].toObject();
            auto nextRecipe=mergeRecipes(previousRecipe,checked.recipe);
            if (checked.recipe.contains("win_version")
                    && checked.recipe["win_version"].toString()!=value(plan,"win_version")) {
                if (!checked.recipe.contains("auto_wizard"))
                    nextRecipe.remove("auto_wizard");
                if (!checked.recipe.contains("virtual_desktop"))
                    nextRecipe.remove("virtual_desktop");
            }
            if (checked.recipe.contains("installer_args") && !checked.recipe.contains("auto_wizard"))
                nextRecipe.remove("auto_wizard");
            const auto fp=recipeFingerprint(nextRecipe);
            const auto candFp=recipeFingerprint(checked.recipe);
            if (fp.isEmpty() || triedRecipes.contains(fp))
                break;
            triedRecipes.append(fp);
            if (!candFp.isEmpty() && !triedRecipes.contains(candFp))
                triedRecipes.append(candFp);
            const bool needsReinstall=recipeRequiresReinstall(previousRecipe,nextRecipe);
            if (needsReinstall) {
                if (installAttempts>=MaxInstallAttempts)
                    break;
                if (nextRecipe.contains("win_version"))
                    plan["win_version"]=nextRecipe["win_version"];
                if (nextRecipe.contains("arch"))
                    plan["arch"]=nextRecipe["arch"];
                const auto extraVerbs=strings(nextRecipe["runtime_verbs"].toArray());
                if (!extraVerbs.isEmpty()) {
                    addRuntimeRepairs(plan,extraVerbs);
                    appliedRepairs.append(extraVerbs);
                }
                snapshotReady=false;
                if (snapshotDir.isValid())
                    QDir(snapshotDir.path()+"/prefix").removeRecursively();
            } else if (snapshotReady) {
                reuseNextSnapshot=true;
            }
            plan["recipe"]=nextRecipe;
        } else if (action=="retry_timeout") {
            extension=(reason=="installer_timeout" || reason=="isolated_trial_timeout")?TrialExtension::Installer:TrialExtension::Startup;
        } else if (action=="open_interactive") {
            throw interactiveHandoff(plan,window,reason,appliedRepairs);
        } else {
            if (auto healed = tryPreinstallSelfHeal(reason, owner, evidence, signature, attempt))
                return *healed;
            QJsonObject errDetails{{"reason", reason}};
            QString finalMsg = message;
            if (!lastSelfHealSummary.isEmpty()) {
                errDetails["self_heal_diagnosis"] = lastSelfHealSummary;
                finalMsg += QStringLiteral("\n") + bi("自修复 AI 诊断结论：", "Self-heal AI diagnosis: ") + lastSelfHealSummary;
            }
            throw Error(finalMsg, 1, errDetails);
        }
    }
    if (!lastReason.isEmpty()) {
        if (auto healed = tryPreinstallSelfHeal(lastReason, lastOwner, lastEvidence, lastSignature, MaxTotalAttempts))
            return *healed;
    }
    QJsonObject limitDetails{{"reason", "retry_limit"}};
    QString limitMsg = bi("已达到隔离试装次数上限。", "Maximum isolated trial attempt limit reached.");
    if (!lastSelfHealSummary.isEmpty()) {
        limitDetails["self_heal_diagnosis"] = lastSelfHealSummary;
        limitMsg += QStringLiteral("\n") + bi("自修复 AI 诊断结论：", "Self-heal AI diagnosis: ") + lastSelfHealSummary;
    }
    throw Error(limitMsg, 1, limitDetails);
}

} // namespace ExeHarbor
