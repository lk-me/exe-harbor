#include "task_session.h"
#include "aiprofile.h"
#include "analysis.h"
#include "appdb.h"
#include "failuretaxonomy.h"
#include "lifecycle.h"
#include "readiness.h"
#include "recipe.h"
#include "remote.h"
#include "taskstream.h"
#include "trialrules.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QDir>
#include <QFileDevice>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSysInfo>
#include <QTemporaryDir>
#include <algorithm>
#include <poll.h>

namespace ExeHarbor {

int TaskSession::run()
{
    bool requireLogin=false;
    try {
        const auto request=frame(input);
        if (request["type"]!="start" || request["operation"]!="install" || !request["payload"].isObject())
            throw Error(bi("首条任务消息须启动 install 操作。", "The first task message must start an install operation."),1,{{"reason","invalid_start"}});
        job=randomHex().left(32);
        paths.ensure();
        audit.emplace(paths.database(),":/exeharbor/manager.sql");
        const auto payload=request["payload"].toObject();
        if (!qEnvironmentVariableIsSet("EXEHARBOR_LANG")) {
            const QString reqLang = value(payload, "ui_language").trimmed().toLower();
            if (reqLang == QStringLiteral("zh") || reqLang == QStringLiteral("zh-cn") || reqLang == QStringLiteral("zh_cn"))
                qputenv("EXEHARBOR_LANG", "zh_CN");
            else if (reqLang == QStringLiteral("en") || reqLang == QStringLiteral("en-us") || reqLang == QStringLiteral("en_us"))
                qputenv("EXEHARBOR_LANG", "en_US");
        }
        const auto path=value(payload,"file");
        if (!QFileInfo(path).isAbsolute() || !QFileInfo(path).isFile())
            throw Error(bi("请选择本机已有的安装文件。", "Please choose an existing local installer file."),1,{{"reason","source_missing"}});
        const auto file=resolveArchivePackageSource(paths, absolutePath(path));
        const auto requested=payload["model"].toObject();
        const auto configuration=resolveAiModel(paths,requested);
        const auto retryReporter = [this](int attempt, int delayMs, const QString &reason) {
            publish("progress", stage, {
                {"status", "retrying_model"},
                {"attempt", attempt},
                {"delay_ms", delayMs},
                {"error", reason},
            });
        };
        const auto cancelPoller = [this]() { return pollInputCancelled(); };
        model=providerModel(paths,configuration,retryReporter,cancelPoller,350,65536);
        selfHealModel=providerModel(paths,configuration,retryReporter,cancelPoller,2048,512*1024);
        if (requested["remember"]==true)
            pendingProfile={{"provider",configuration["provider"]},{"model",configuration["model"]},
                            {"api_key",requested["api_key"]},{"base_url",requested["base_url"]}};
        QString window=requestedTitle(payload["ready_window"]);
        requireLogin=payload["require_login"]==true;
        acceptInstallerLicense=payload["accept_installer_license"]==true;
        const auto expected=value(payload,"expected_state");
        if (payload.contains("expected_state") && (!payload["expected_state"].isString()
                || !QStringList{"automatic","component","service"}.contains(expected)
                || (expected!="automatic" && (requireLogin || !window.isEmpty()))))
            throw Error(bi("预期状态无效，或与登录要求、指定窗口冲突。",
                           "Invalid expected state, or it conflicts with login verification or a named window."),1,{{"reason","invalid_start"}});
        if (expected=="service") window=QLatin1String(DetectService);
        else if (expected=="component") window=QLatin1String(DetectComponent);
        else if (requireLogin)
            window=QLatin1String(DetectLogin);
        else if (window.isEmpty())
            window=QLatin1String(DetectWindow);
        acceptanceTarget=window==DetectService?QStringLiteral("service"):window==DetectComponent?QStringLiteral("component"):window==DetectLogin?QStringLiteral("login"):
            window==DetectWindow?QStringLiteral("automatic"):QStringLiteral("named_window");
        publish("accepted","start",{{"file",file},{"rules_version",RulesVersion},{"ui_language",uiLanguageCode()},{"require_login",requireLogin},{"expected_state",acceptanceTarget},
                                      {"provider",configuration["provider"]},{"model",configuration["model"]}});
        dialogue("start","system",QString::fromUtf8(
            readFile(":/exeharbor/prompts/installer-system.en.txt")).trimmed());

        Lifecycle backend(paths);
        PrepareOptions scan;
        scan.cacheOnly=true;
        scan.modelOperated=true;
        const auto probe=backend.prepare(file,scan);
        scan.expectedSha=value(probe,"sha256");
        failureSha=scan.expectedSha;
        const auto priorFailure = probe["hit"]=="installed" ? QJsonObject{} : latestFileFailure(*audit,scan.expectedSha);
        if (probe["hit"]=="miss" && priorFailure.isEmpty())
            choose("fingerprint");
        else
            publish("tool","fingerprint",{{"hit",probe["hit"]}});
        const bool publisherLogin=window==DetectWindow && installerRequiresStartupLogin(scan.expectedSha);
        if (publisherLogin) {
            window=QLatin1String(DetectLogin);
            requireLogin=true;
            acceptanceTarget=QStringLiteral("login");
        }
        publish("evidence","fingerprint",{{"sha256",scan.expectedSha},{"hit",probe["hit"]},{"publisher_startup_login",publisherLogin}});
        if (probe["hit"]=="installed") {
            if (window==DetectComponent)
                throw Error(bi("已有记录属于可运行应用，未核实独立组件文件。",
                               "The existing record is a runnable application rather than verified standalone component files."),1,{{"reason","component_evidence_missing"}});
            const auto appid=value(probe["app"].toObject(),"appid");
            auto proof=detectsWindow(window)?backend.installedProof(appid,requireLogin):QJsonObject{};
            if ((proof.isEmpty() || window==DetectService || !targetProof(window,proof)) && detectsWindow(window)) {
                choose("reuse_installed",{{"installed",true}});
                try {
                    proof=backend.verifyLaunch(appid,requireLogin,window==DetectService);
                    verifyReadiness("verify_formal",proof);
                } catch (const Error &error) {
                    diagnoseFormalFailure(error,"formal_verification");
                    throw;
                }
            }
            publish("result","complete",{{"status","already-installed"},{"app",probe["app"]},
                {"launch_verified",!proof.isEmpty()},{"window_verified",!proof.isEmpty() && !consoleProof(proof) && !backgroundProof(proof)},{"report",proof}});
            return 0;
        }

        // Same file previously failed: skip redundant file analysis, LLM calls, and silent trial,
        // and let the user decide right away whether to retry or cancel.
        bool retryConfirmedEarly=false;
        if (!priorFailure.isEmpty()) {
            publish("input_required","retry",{{"field","retry"},{"previous",priorFailure},{"early_skip",true}});
            const auto decision=receive("input")["payload"].toObject()["retry"].toBool();
            publish("input_received","retry",{{"retry",decision}});
            if (!decision)
                throw Cancelled{};
            retryConfirmedEarly=true;
        }

        auto prepared=probe;
        if (probe["hit"]=="miss") {
            choose("analyze",{{"plan_cache",false}});
            scan.cacheOnly=false;
            scan.forceRetry=retryConfirmedEarly;
            prepared=backend.prepare(file,scan);
        }
        const bool reused=prepared["hit"]=="sha256" || prepared["hit"]=="signature";
        auto plan=prepared["plan"].toObject();
        publish("evidence","analyze",{{"plan",plan},{"hit",prepared["hit"]}});
        if (plan["kind"]!="installer" && plan["kind"]!="executable")
            throw Error(bi("请先解压文件，再选择其中的 Windows 安装器或程序。",
                           "Extract the archive first, then choose the Windows installer or executable inside."),1,{{"reason","unsupported_input"}});
        const auto wine=wineVersion();
        const bool needsWizard=plan["kind"]=="installer" && installerArguments(plan).isEmpty();
        auto compatibility=compatibilityEvidence(*audit,plan,value(prepared,"hit"),needsWizard?QString{}:wine);
        auto appDbOption=compatibility.take("appdb_trial_option").toObject();
        if (!appDbOption.isEmpty()) {
            QJsonObject reviewed;
            for (const auto key : {"source_url","rating","wine_version","win_version","runtime_verbs","reported_codes"})
                reviewed[key]=appDbOption[key];
            reviewed["reuse_scope"]="trial_after_user_selection";
            compatibility["appdb_verified_option"]=reviewed;
        }
        publish("evidence","compatibility",compatibility);
        if (wine.isEmpty())
            throw Error(bi("本机分析已完成。请在「设置 → Wine 运行时」中选用自带 Wine 或指定 Wine 路径，再启动试装。",
                           "Local analysis completed. Choose Bundled Wine or specify a Wine path in Settings → Wine Runtime before running the trial."),1,{{"reason","wine_unavailable"}});
        {
            const auto shPrecheck = wineSelfHealStatus(paths);
            if (shPrecheck[QStringLiteral("enabled")] == true) {
                if (shPrecheck[QStringLiteral("runtime_mismatch")] == true) {
                    throw Error(value(shPrecheck, "message"), 1,
                                {{QStringLiteral("reason"), QStringLiteral("wine_self_heal_runtime_mismatch")},
                                 {QStringLiteral("source_version"), shPrecheck[QStringLiteral("source_version")]},
                                 {QStringLiteral("active_wine_version"), shPrecheck[QStringLiteral("active_wine_version")]}});
                }
                const auto tc = shPrecheck[QStringLiteral("toolchain")].toObject();
                if (tc[QStringLiteral("ready")] != true) {
                    publish("progress", "wine_self_heal", {
                        {"status", "warning"},
                        {"step", "toolchain_missing"},
                        {"missing", tc[QStringLiteral("missing")]},
                        {"install_command", tc[QStringLiteral("install_command")]},
                        {"message", bi("已启用 Wine 代码自修复，但本机缺少编译环境（%1）。如需触发源码修复，请先在「设置 → Wine 代码自修复」中安装编译环境。",
                                       "Wine source self-healing is enabled, but build tools are missing (%1). Install build environment in Settings → Wine Self-Heal before patching.")
                                        .arg(strings(tc[QStringLiteral("missing")].toArray()).join(QStringLiteral(", ")))},
                    });
                }
            }
        }
        if (needsWizard)
            throw interactiveHandoff(plan,window,QStringLiteral("no_silent_arguments"));
        const auto payloadKey=installerCacheFor(scan.expectedSha,"installer-payload",value(plan,"arch"));
        const auto vendorPayload=offlineRuntimeCatalog().value(payloadKey).toObject();
        if (vendorPayload["delivery"]=="vendor_full_installer" && vendorPayload["fetch_before_trial"]==true) {
            publish("progress","vendor_payload",{{"status","running"},{"filename",vendorPayload["filename"]}});
            prepareVendorPayload(payloadKey,file);
            publish("evidence","vendor_payload",{{"filename",vendorPayload["filename"]},{"source",vendorPayload["source"]}});
        }
        if (!reused) {
            QJsonArray names;
            for (const auto &item : plan["dependencies"].toArray()) {
                if (names.size()==32)
                    break;
                const auto name=value(item.toObject(),"name");
                if (name.size()<=100)
                    names.append(name);
            }
            const QJsonObject facts{{"architecture",plan["arch"]},{"installer",plan["installer"]},
                {"framework",plan["framework"]},{"readiness_hint",plan["readiness_hint"]},{"dependency_candidates",names},
                {"compatibility_evidence",compatibility}};
            const auto dependencyDecision=choose("review_dependencies",facts);
            publish("evidence","review_dependencies",{{"user_review",dependencyDecision["review"].toArray()},
                {"appdb_review_sources",dependencyDecision["appdb_review_sources"].toArray()}});
        }

        const auto evidence=verifyTrial(file,scan.expectedSha,plan,wine,window,
                                        reused?compatibility:QJsonObject{},appDbOption,retryConfirmedEarly);
        const auto token=randomHex();
        const auto offlinePayload=evidence["installer_payload"].toObject();
        QJsonObject approvalPayload{{"plan",plan},{"plan_token",token},
            {"omitted_optional_components",offlinePayload["omitted_optional_components"]},
            {"vendor_full_installer",offlinePayload["delivery"]=="vendor_full_installer"
                ?offlinePayload["filename"]:QJsonValue{}}};
        if (!verifiedSelfHealPatch.isEmpty())
            approvalPayload["wine_self_heal_patch"]=verifiedSelfHealPatch;
        publish("approval_required","review",approvalPayload);
        if (!constantTimeEqual(value(receive("approve")["payload"].toObject(),"plan_token").toLatin1(),token.toLatin1()))
            throw Error(bi("安装确认与当前计划不匹配。", "Installation approval does not match the current plan."),1,{{"reason","approval_mismatch"}});
        publish("input_received","review",{{"approved",true}});
        choose("install",{{"window_observed",evidence["window_observed"]==true},
                          {"component_verified",componentProof(evidence)},{"background_verified",backgroundProof(evidence)},{"console_verified",consoleProof(evidence)},{"user_approved",true}});
        InstallOptions installation;
        installation.requireLogin=requireLogin;
        installation.acceptInstallerLicense=acceptInstallerLicense;
        installation.reviewed.expectedSha=scan.expectedSha;
        installation.reviewed.reviewedPlan=jsonInt(prepared["plan_id"]);
        installation.reviewed.modelOperated=true;
        if (plan.contains("recipe") && plan["recipe"].isObject())
            installation.recipe=plan["recipe"].toObject();
        const auto arch=value(plan,"arch");
        const auto classifiedApp=classifyAppType(
            value(evidence,"mode"),acceptanceTarget,
            consoleProof(evidence),backgroundProof(evidence),componentProof(evidence));
        const auto appType=!value(evidence,"app_type").isEmpty()
            ? value(evidence,"app_type") : classifiedApp.first;
        const bool hasMainWindow=evidence.contains("has_main_window")
            ? evidence["has_main_window"].toBool() : classifiedApp.second;
        const bool strictFormalVerify = qEnvironmentVariable("EXEHARBOR_STRICT_FORMAL_VERIFY") == QLatin1String("1");
        installation.trustPreinstalledVerification = !strictFormalVerify;
        if (!verifiedSnapshotPath.isEmpty())
            installation.preinstallSnapshotPath = verifiedSnapshotPath;
        installation.verifiedWindow={{"title",detectsWindow(window)?value(evidence["window"].toObject(),"title"):window},
            {"arch",arch.isEmpty() || arch=="unknown"?QStringLiteral("x64"):arch},
            {"win_version",plan["win_version"]},{"verified_entry",evidence["verified_entry"]},
            {"profile_entry",evidence["profile_entry"]},{"entry_sha256",evidence["entry_sha256"]},
            {"resolved_name",evidence["resolved_name"]},
            {"runtime_repairs",evidence["runtime_repairs"]},
            {"app_type",appType},{"has_main_window",hasMainWindow}};
        if (evidence["window"].isObject())
            installation.verifiedWindow["window"]=evidence["window"];
        if (evidence["window_observed"]==true)
            installation.verifiedWindow["window_observed"]=true;
        if (evidence.contains("runtime_verbs") && evidence["runtime_verbs"].isArray())
            installation.verifiedWindow["runtime_verbs"]=evidence["runtime_verbs"];
        if (!value(evidence,"icon_png_base64").isEmpty())
            installation.verifiedWindow["icon_png_base64"]=evidence["icon_png_base64"];
        if (evidence.contains("installer_payload"))
            installation.verifiedWindow["installer_payload"]=evidence["installer_payload"];
        if (detectsWindow(window)) {
            installation.verifiedWindow["mode"]=evidence["mode"];
            installation.verifiedWindow["expected_state"]=acceptanceTarget;
            if (evidence.contains("java_jar_sha256")) installation.verifiedWindow["java_jar_sha256"]=evidence["java_jar_sha256"];
            if (evidence.contains("browser_route")) installation.verifiedWindow["browser_route"]=evidence["browser_route"];
            if (componentProof(evidence)) {
                if (evidence["framework_sdk"].isObject())
                    installation.verifiedWindow["framework_sdk"]=evidence["framework_sdk"];
                if (evidence["msbuild_tools"].isObject())
                    installation.verifiedWindow["msbuild_tools"]=evidence["msbuild_tools"];
                if (evidence["mode"]=="vulkan_runtime") {
                    QJsonObject receipt;
                    for (const auto key : {"mode","package_sha256","product_name","installed_files","loader_api_version","device_enumeration"})
                        receipt[key]=evidence[key];
                    installation.verifiedWindow["runtime_receipt"]=receipt;
                }
                if (evidence["mode"]=="winmerge_plugin" || evidence["mode"]=="shell_extension" || evidence["mode"]=="native_messaging_host") {
                    QJsonObject receipt;
                    for (const auto key : {"mode","package_sha256","product_name","installed_files","host_profile","host_sha256",
                                           "unpacked_markers","baseline_has_markers","plugin_loaded","shell_handlers","shell_fixture","native_messaging"})
                        if (evidence.contains(key)) receipt[key]=evidence[key];
                    installation.verifiedWindow["plugin_receipt"]=receipt;
                }
                if (evidence["mode"]=="vfw_codec") {
                    for (const auto key : {"package_sha256","activated_handlers","lossless_bgr24"})
                        installation.verifiedWindow[key]=evidence[key];
                }
                if (evidence.contains("products")) {
                    installation.verifiedWindow["products"]=evidence["products"];
                    installation.verifiedWindow["architecture_exclusions"]=evidence["architecture_exclusions"];
                }
                installation.verifiedWindow["declared_entry_scan"]=evidence["declared_entry_scan"];
                installation.verifiedWindow["verified_key_files"]=evidence["verified_key_files"];
                installation.verifiedWindow["verified_registry_files"]=evidence["verified_registry_files"];
                installation.verifiedWindow["verified_payload_files"]=evidence["verified_payload_files"];
                installation.verifiedWindow["product_code"]=evidence["product_code"];
                installation.verifiedWindow["installed_files"]=evidence["installed_files"];
            }
            if (backgroundProof(evidence)) {
                installation.verifiedWindow["registration"]=evidence["registration"];
                installation.verifiedWindow["service"]=evidence["service"];
            }
            installation.verifiedWindow["registry_install_records"]=evidence["registry_install_records"];
            installation.verifiedWindow["console_probe"]=evidence["console_probe"];
            if (strictFormalVerify) {
                installation.verifyFormal=[this](const QJsonObject &proof) {
                    try {
                        verifyReadiness("verify_formal",proof);
                    } catch (const Cancelled &) {
                        throw Error(bi("模型取消了正式验收，安装未登记。", "The model cancelled formal verification; installation was not registered."));
                    }
                };
            }
        }
        installation.reportStage=[this](const QString &phase) {
            publish("progress",phase,{{"status","running"}});
        };
        if (!activeSelfHealOverlay.isEmpty())
            installation.wineRuntimeOverride=activeSelfHealOverlay;
        QJsonObject result;
        auto formalAttempt=attemptFor("formal",scan.expectedSha,plan,wine,verifiedTrialEnvironment,1);
        try {
            result=backend.install(file,installation);
        } catch (const TaskCancelled &) {
            logAttempt(formalAttempt,"cancelled",QStringLiteral("user_cancelled"));
            throw;
        } catch (const Error &error) {
            logAttempt(formalAttempt,"failed",value(error.evidence,"reason"),error.evidence,value(error.evidence,"failure_owner"));
            const auto failed=stage;
            if (detectsWindow(window) && QStringList{"formal_installer","formal_restart","formal_entry","formal_window",
                                                    "formal_verification"}.contains(failed)) {
                diagnoseFormalFailure(error,failed);
            }
            throw;
        }
        const bool preinstallTrustedFormal = !strictFormalVerify && installation.trustPreinstalledVerification
            && result["formal_verification_skipped"] == true;
        if (preinstallTrustedFormal) {
            result["preinstall_verified"] = true;
            if (result["status"] == "installed") {
                result["launch_verified"] = true;
                result["window_verified"] = hasMainWindow && (evidence["window_observed"] == true);
            } else if (result["status"] == "installed-component" && componentProof(evidence)) {
                result["component_verified"] = true;
            }
        }
        if ((strictFormalVerify && result["formal_verification_skipped"]==true)
                || (result["status"]=="installed" && result["launch_verified"]!=true)) {
            logAttempt(formalAttempt,"failed",QStringLiteral("startup_unverified"),result);
            throw Error(bi("正式安装未通过启动验证。", "Formal installation did not pass startup verification."),1,{{"reason","startup_unverified"}});
        }
        const bool formalComponent=result["status"]=="installed-component" && result["component_verified"]==true;
        if (formalComponent || (result["status"]=="installed" && result["launch_verified"]==true))
            logAttempt(formalAttempt,"passed",{},result);
        else
            logAttempt(formalAttempt,"failed",value(result,"reason"),result);
        if (!verifiedTrialEnvironment.isEmpty() && (formalComponent || (result["status"]=="installed" && result["launch_verified"]==true))) {
            auto proof=evidence;
            proof.remove("formal_verification_skipped");
            proof["formal_launch_verified"]=result["launch_verified"]==true;
            proof["formal_component_verified"]=formalComponent;
            if (!value(result,"verified_entry").isEmpty())
                proof["verified_entry"]=result["verified_entry"];
            if (!value(result,"entry_sha256").isEmpty())
                proof["entry_sha256"]=result["entry_sha256"];
            if (!value(result,"name").isEmpty() && !isInstallerLikeAppName(value(result,"name")))
                proof["resolved_name"]=value(result,"name");
            if (value(proof,"icon_png_base64").isEmpty()) {
                const QByteArray cachedIcon = loadCachedInstallerIconPng(paths, scan.expectedSha);
                if (!cachedIcon.isEmpty() && cachedIcon.size() <= 196 * 1024)
                    proof["icon_png_base64"] = QString::fromLatin1(cachedIcon.toBase64());
            }
            if (!value(result,"app_type").isEmpty())
                proof["app_type"]=result["app_type"];
            if (result.contains("has_main_window"))
                proof["has_main_window"]=result["has_main_window"];
            saveTrial(scan.expectedSha,verifiedTrialEnvironment,proof,plan);
        }
        try {
            audit->query("DELETE FROM installation_failures WHERE sha256=? AND environment=?",{failureSha,failureEnvironment});
        } catch (const Error &) {}
        if (!verifiedSelfHealPatch.isEmpty())
            result["wine_self_heal_patch"]=verifiedSelfHealPatch;
        publish("result","complete",result);
        return 0;
    } catch (const TaskCancelled &) {
        publish("result","complete",{{"status","cancelled"},{"reason","user_cancelled"}});
        return 0;
    } catch (const Cancelled &) {
        publish("result","complete",{{"status","cancelled"}});
        return 0;
    } catch (const InteractiveRequired &handoff) {
        auto result=handoff.context;
        result["status"]="interactive-required";
        result["require_login"]=requireLogin;
        result["expected_state"]=acceptanceTarget;
        if (!verifiedSelfHealPatch.isEmpty())
            result["wine_self_heal_patch"]=verifiedSelfHealPatch;
        publish("result","complete",result);
        return 0;
    } catch (const Error &error) {
        const auto message=QString::fromUtf8(error.what());
        if (!failureEnvironment.isEmpty()) {
            try {
                audit->query("INSERT INTO installation_failures(sha256,environment,task,stage,message,created_at) "
                    "VALUES(?,?,?,?,?,?) ON CONFLICT(sha256,environment) DO UPDATE SET task=excluded.task,"
                    "stage=excluded.stage,message=excluded.message,created_at=excluded.created_at",
                    {failureSha,failureEnvironment,job,stage,message,now()});
            } catch (const Error &) {}
        }
        QJsonObject failure{{"message",message},{"reason",error.evidence["reason"]}};
        if (failure["reason"]=="native_windows_host_required") {
            failure["sha256"]=error.evidence["sha256"];
            failure["failure_owner"]=error.evidence["failure_owner"];
            failure["native_windows_operation"]=error.evidence["native_windows_operation"];
        }
        publish("error",stage,failure);
        return 1;
    }
}

bool TaskSession::pollInputCancelled()
{
    auto readIncomingFrame = [&]() -> bool {
        const auto incoming = frame(input);
        if (incoming.isEmpty() || (incoming["type"] == "cancel" && incoming["task_id"] == job))
            return true;
        queuedFrames.enqueue(incoming);
        return false;
    };
    if (input.bytesAvailable() > 0) {
        if (readIncomingFrame())
            return true;
    }
    if (auto *fileDev = qobject_cast<QFileDevice *>(&input)) {
        const int fd = fileDev->handle();
        if (fd >= 0) {
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN | POLLHUP;
            const int rc = ::poll(&pfd, 1, 0);
            if (rc > 0) {
                if ((pfd.revents & POLLHUP) && !(pfd.revents & POLLIN))
                    return true;
                if (pfd.revents & POLLIN) {
                    if (readIncomingFrame())
                        return true;
                }
            }
        }
    }
    return false;
}

// Attempt rows are observability only: recordAttemptQuietly never changes the task result.
AttemptRecord TaskSession::attemptFor(const QString &attemptStage,const QString &sha,const QJsonObject &plan,const QString &wine,
                         const QString &environment,int attempt) const
{
    AttemptRecord record;
    record.taskId=job;
    record.source=QStringLiteral("task_stream");
    record.sha256=sha;
    record.stage=attemptStage;
    record.attempt=attempt;
    record.environment=environment;
    record.wineVersion=wine;
    record.wineRuntime=wineRuntimeDirectory();
    record.winVersion=value(plan,"win_version");
    record.arch=value(plan,"arch");
    record.installer=value(plan,"installer");
    record.framework=value(plan,"framework");
    record.recipe=plan["recipe"].toObject();
    record.runtimeVerbs=runtimeVerbs(plan);
    record.rulesVersion=RulesVersion;
    record.startedAt=now();
    return record;
}

void TaskSession::logAttempt(AttemptRecord record,const QString &outcome,const QString &code,
                const QJsonObject &evidence,const QString &owner)
{
    record.outcome=outcome;
    record.failureCode=code;
    record.failureOwner=owner;
    record.evidence=evidence;
    record.finishedAt=now();
    recordAttemptQuietly(audit?&*audit:nullptr,record);
}

void TaskSession::diagnoseFormalFailure(const Error &error,QString failed)
{
    const bool pendingInput=error.evidence["reason"]=="first_run_input_required";
    QString decisionSource=pendingInput?QStringLiteral("local_evidence"):QStringLiteral("model");
    if (!pendingInput) {
        try {
            choose("diagnose_formal",{{"failed_stage",failed},{"reason",error.evidence["reason"]},{"status","verification_failed"},{"startup_evidence",error.evidence}},
                   QJsonArray{"stop_install"});
        } catch (const Error &) {
            decisionSource="model_unavailable";
        } catch (const Cancelled &) {
            decisionSource="cancelled";
        }
    }
    publish("diagnosis","diagnose_formal",{{"message",QString::fromUtf8(error.what())},
            {"action",pendingInput?"await_user_configuration":"stop_install"},{"failed_stage",failed},
            {"reason",error.evidence["reason"]},{"startup_evidence",error.evidence},{"decision_source",decisionSource}});
    stage=failed;
}

void TaskSession::saveTrial(const QString &sha,const QString &environment,const QJsonObject &evidence,const QJsonObject &plan)
{
    const auto fileMd5=value(plan,"md5");
    const auto arch=value(plan,"arch");
    const auto framework=value(plan,"framework");
    const auto installer=value(plan,"installer");
    const auto winVer=value(plan,"win_version");
    const auto recipe=plan["recipe"].isObject()?compact(plan["recipe"].toObject()):QString{};
    const int rulesRev=RulesVersion;
    const auto verifiedEntry=!value(evidence,"verified_entry").isEmpty()
        ? value(evidence,"verified_entry") : value(plan,"verified_entry");
    const auto profileEntry=!value(evidence,"profile_entry").isEmpty()
        ? value(evidence,"profile_entry") : value(plan,"profile_entry");
    const auto classified=classifyAppType(
        value(evidence,"mode"),value(evidence,"expected_state"),
        consoleProof(evidence),backgroundProof(evidence),
        componentProof(evidence) || evidence["formal_component_verified"]==true);
    const auto appType=!value(evidence,"app_type").isEmpty()
        ? value(evidence,"app_type") : classified.first;
    const bool hasMainWindow=evidence.contains("has_main_window")
        ? evidence["has_main_window"].toBool() : classified.second;
    auto mergedFonts = strings(plan["required_fonts"].toArray());
    for (const auto &f : strings(evidence["required_fonts"].toArray()))
        if (!mergedFonts.contains(f))
            mergedFonts.append(f);
    mergedFonts.sort();
    const QJsonObject analysisSummary{
        {"arch",arch},{"framework",framework},{"installer",installer},
        {"win_version",winVer},{"silent_args",plan["silent_args"]},
        {"dependencies",plan["dependencies"]},{"imports",plan["imports"]},
        {"required_fonts",jsonArray(mergedFonts)},
        {"font_profile",evidence["entry_font_profile"].isObject()?evidence["entry_font_profile"]:plan["font_profile"]},
        {"verified_entry",verifiedEntry},{"profile_entry",profileEntry},
        {"app_type",appType},{"has_main_window",hasMainWindow},
        {"ai_rules_revision",rulesRev}
    };
    audit->query(
        "INSERT INTO verified_installations(sha256,environment,result_json,created_at,md5,arch,framework,installer,win_version,recipe_json,ai_rules_revision,analysis_json,verified_entry,profile_entry,app_type,has_main_window) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(sha256,environment) DO UPDATE SET result_json=excluded.result_json,created_at=excluded.created_at,"
        "md5=COALESCE(NULLIF(excluded.md5,''),verified_installations.md5),"
        "arch=COALESCE(NULLIF(excluded.arch,''),verified_installations.arch),"
        "framework=COALESCE(NULLIF(excluded.framework,''),verified_installations.framework),"
        "installer=COALESCE(NULLIF(excluded.installer,''),verified_installations.installer),"
        "win_version=COALESCE(NULLIF(excluded.win_version,''),verified_installations.win_version),"
        "recipe_json=COALESCE(NULLIF(excluded.recipe_json,''),verified_installations.recipe_json),"
        "ai_rules_revision=COALESCE(excluded.ai_rules_revision,verified_installations.ai_rules_revision),"
        "analysis_json=COALESCE(NULLIF(excluded.analysis_json,''),verified_installations.analysis_json),"
        "verified_entry=COALESCE(NULLIF(excluded.verified_entry,''),verified_installations.verified_entry),"
        "profile_entry=COALESCE(NULLIF(excluded.profile_entry,''),verified_installations.profile_entry),"
        "app_type=COALESCE(NULLIF(excluded.app_type,''),verified_installations.app_type),"
        "has_main_window=COALESCE(excluded.has_main_window,verified_installations.has_main_window)",
        {sha,environment,compact(evidence),now(),fileMd5,arch,framework,installer,winVer,recipe,rulesRev,compact(analysisSummary),
         verifiedEntry,profileEntry,appType,hasMainWindow?1:0});
}

void TaskSession::verifyReadiness(const QString &phase,const QJsonObject &report)
{
    const auto facts=verificationFacts(report);
    if ((acceptanceTarget=="component" && !targetProof(DetectComponent,report))
            || (acceptanceTarget=="service" && !targetProof(DetectService,report)))
        throw Error(bi("验收证据与安装前选定的预期状态不符。", "Verification evidence does not match the expected installation state."),1,{{"reason","expected_state_unverified"}});
    if (acceptanceTarget=="login" && !loginProof(report))
        throw Error(bi("缺少本任务要求的登录控件证据。", "Required login input controls evidence is missing."),1,{{"reason","login_controls_unverified"}});
    if (!loginProof(report) && report["mode"]!="main" && !consoleProof(report) && !backgroundProof(report) && !componentProof(report))
        throw Error(bi("启动证据不足。", "Insufficient startup verification evidence."),1,{{"reason","startup_unverified"}});
    const auto action=report["mode"]=="login"?QStringLiteral("verify_login"):
        consoleProof(report)?QStringLiteral("verify_console"):
        backgroundProof(report)?QStringLiteral("verify_background"):
        componentProof(report)?QStringLiteral("verify_component"):QStringLiteral("verify_main");
    if (choose(phase,facts,QJsonArray{action,"reject_install"})["action"]!=action)
        throw Error(bi("AI 未通过安装证据验收。", "AI rejected the installation verification evidence."),1,{{"reason","acceptance_rejected"}});
    publish("readiness",phase,facts);
}

QJsonObject TaskSession::previousFailure(const QString &sha,const QString &environment,const QJsonObject &plan,
                           const QString &window,bool hasProof)
{
    const auto previous=audit->one("SELECT task,stage,message,created_at FROM installation_failures "
                                  "WHERE sha256=? AND environment=?",{sha,environment});
    if (!previous.isEmpty() || hasProof || !detectsWindow(window) || window==DetectService || window==DetectComponent)
        return previous;

    // Earlier versions logged failures without the Wine environment digest. Use them only to ask the user.
    return audit->one("SELECT e.target AS task,json_extract(e.detail_json,'$.stage') AS stage,"
        "json_extract(e.detail_json,'$.payload.message') AS message,e.created_at "
        "FROM audit e WHERE e.action='ai.task.error' AND e.target<>? "
        "AND (json_extract(e.detail_json,'$.stage') IN ('trial','diagnose_trial','verify_trial','record') "
            "OR json_extract(e.detail_json,'$.stage') LIKE 'formal_%') "
        "AND EXISTS (SELECT 1 FROM audit f WHERE f.target=e.target AND f.action='ai.task.evidence' "
            "AND json_extract(f.detail_json,'$.stage')='fingerprint' AND json_extract(f.detail_json,'$.payload.sha256')=?) "
        "AND EXISTS (SELECT 1 FROM audit a WHERE a.target=e.target AND a.action='ai.task.accepted' "
            "AND json_extract(a.detail_json,'$.payload.require_login')=?) "
        "AND EXISTS (SELECT 1 FROM audit p WHERE p.target=e.target AND p.action='ai.task.evidence' "
            "AND json_extract(p.detail_json,'$.stage')='analyze' AND json_extract(p.detail_json,'$.payload.plan.installer')=? "
            "AND json_extract(p.detail_json,'$.payload.plan.arch')=? AND json_extract(p.detail_json,'$.payload.plan.win_version')=?) "
        "ORDER BY e.id DESC LIMIT 1",{job,sha,window==DetectLogin?1:0,value(plan,"installer"),
                                     value(plan,"arch"),value(plan,"win_version")});
}

void TaskSession::publish(const QString &type, const QString &current, QJsonObject payload)
{
    stage=current;
    if (type=="diagnosis" || type=="error" || (type=="result" && payload["status"]=="interactive-required"))
        payload["case_category"]=installationCase(value(payload,"reason"))["category"];
    if (type=="diagnosis") {
        const auto code=installerObservation(payload);
        if (!code.isEmpty()) payload["installer_observation_code"]=code;
    }
    QJsonObject event{{"schema_version",1},{"task_id",job},{"seq",++sequence},
                      {"type",type},{"stage",current},{"payload",payload}};
    if (audit) {
        auto detail=payload;
        detail.remove("plan_token");
        try {
            audit->audit("ai.task."+type,job,{{"seq",sequence},{"stage",current},{"payload",detail}},
                         type=="error"?QStringLiteral("failed"):QStringLiteral("ok"));
        } catch (const Error &) {
            event["audit_available"]=false;
        }
    }
    const auto message=compact(event).toUtf8()+'\n';
    output.write(message);
    if (auto *file=qobject_cast<QFileDevice *>(&output))
        file->flush();
}

QJsonObject TaskSession::receive(const QString &type)
{
    taskCancellationPoint();
    QJsonObject response;
    if (!queuedFrames.isEmpty()) {
        response = queuedFrames.dequeue();
    } else {
        response = frame(input);
    }
    taskCancellationPoint();
    if (response.isEmpty() || (response["type"]=="cancel" && response["task_id"]==job))
        throw Cancelled{};
    if (response["type"]!=type || response["task_id"]!=job || !response["payload"].isObject())
        throw Error(bi("任务回复类型或任务编号不匹配。", "Task reply type or task ID mismatch."),1,{{"reason","task_reply_mismatch"}});
    return response;
}

QJsonObject TaskSession::choose(const QString &tool, const QJsonObject &facts,QJsonArray allowed)
{
    taskCancellationPoint();
    if (allowed.isEmpty())
        allowed.append(tool);
    allowed.append("cancel");
    publish("progress",tool,{{"status","awaiting_model"}});
    QJsonObject turn{{"stage",tool},{"ui_language",uiLanguageCode()},{"acceptance_target",acceptanceTarget},{"allowed_actions",allowed},{"evidence",facts}};
    if (tool=="diagnose_trial" || tool=="diagnose_formal") {
        turn["case_policy"]=installationCase(value(facts,"reason"));
        const auto code=installerObservation(facts);
        if (!code.isEmpty()) turn["installer_observation_code"]=code;
    }
    dialogue(tool,"user",compact(turn));
    const auto decision=model(conversation);
    if (decision["action"]=="cancel") {
        dialogue(tool,"assistant",compact(QJsonObject{{"action","cancel"}}));
        throw Cancelled{};
    }
    if (!decision["action"].isString() || !allowed.contains(decision["action"])) {
        dialogue(tool,"assistant",compact(QJsonObject{{"result","invalid_action"}}));
        throw Error(bi("AI 返回了当前阶段不可用的工具。", "AI returned an action not allowed in the current stage."),1,{{"reason","model_invalid_action"}});
    }
    QJsonObject accepted{{"action",decision["action"]}};
    if (decision["review"].isArray() && tool=="review_dependencies") {
        QJsonArray allowed;
        const auto candidates=facts["dependency_candidates"].toArray();
        for (const auto &item : decision["review"].toArray())
            if (allowed.size()<8 && candidates.contains(item) && !allowed.contains(item))
                allowed.append(item);
        accepted.insert("review",allowed);
    }
    if (tool=="review_dependencies" && decision["appdb_review_sources"].isArray()) {
        QJsonArray available;
        for (const auto &item : facts["compatibility_evidence"].toObject()["appdb_leads"].toArray())
            available.append(item.toObject()["source_url"]);
        QJsonArray selected;
        for (const auto &source : decision["appdb_review_sources"].toArray())
            if (selected.size()<3 && available.contains(source) && !selected.contains(source))
                selected.append(source);
        accepted["appdb_review_sources"]=selected;
    }
    if (tool=="diagnose_trial" && decision["action"]=="apply_recipe") {
        QJsonObject rawRecipe;
        if (decision["recipe"].isObject()) {
            rawRecipe=decision["recipe"].toObject();
        } else if (decision["recipe_id"].isString()) {
            const auto wantId=decision["recipe_id"].toString();
            for (const auto &item : facts["candidate_recipes"].toArray()) {
                const auto candidate=item.toObject();
                if (candidate["id"].toString()==wantId) {
                    rawRecipe=candidate["recipe"].toObject();
                    break;
                }
            }
        }
        if (!rawRecipe.isEmpty()) {
            const auto checked=validateRecipe(rawRecipe,allowedRuntimes());
            if (checked.ok)
                accepted["recipe"]=checked.recipe;
        }
    }
    dialogue(tool,"assistant",compact(accepted));
    if (!pendingProfile.isEmpty()) {
        try {
            rememberAiModel(paths,value(pendingProfile,"provider"),value(pendingProfile,"model"),
                            value(pendingProfile,"api_key"),value(pendingProfile,"base_url"));
            publish("profile_saved",tool);
        } catch (const Error &) {
            publish("profile_error",tool);
        }
        pendingProfile={};
    }
    publish("tool",tool,{{"action",accepted["action"]}});
    return accepted;
}

void TaskSession::dialogue(const QString &current, const QString &role, const QString &content)
{
    const QJsonObject message{{"role",role},{"content",content}};
    conversation.append(message);
    publish("dialogue",current,message);
}

int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output)
{
    return TaskSession(paths, input, output).run();
}

} // namespace ExeHarbor
