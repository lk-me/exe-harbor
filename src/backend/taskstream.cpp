#include "taskstream.h"
#include "appdb.h"
#include "aiprofile.h"
#include "attempts.h"
#include "failuretaxonomy.h"
#include "lifecycle.h"
#include "network.h"
#include "remote.h"
#include "readiness.h"
#include "recipe.h"
#include "trialrules.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QDir>
#include <QFileDevice>
#include <QFileInfo>
#include <QQueue>
#include <QRegularExpression>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QThread>
#include <algorithm>
#include <functional>
#include <optional>
#include <poll.h>

namespace ExeHarbor {

QJsonObject installationCase(const QString &reason)
{
    static const auto cases=parseJson(readFile(":/exeharbor/prompts/installer-cases.json")).toObject();
    auto build=[](const QString &category, const QJsonObject &policy) {
        QJsonObject out{{"category",category},{"handling",policy["handling"]}};
        if (policy.contains("candidate_recipes"))
            out["candidate_recipes"]=policy["candidate_recipes"];
        if (policy.contains("acceptance"))
            out["acceptance"]=policy["acceptance"];
        if (policy.contains("ownership_rules"))
            out["ownership_rules"]=policy["ownership_rules"];
        return out;
    };
    // The category comes from failure-taxonomy.json, the single registry of reason codes;
    // installer-cases.json only holds the handling policy of each category.
    const auto category=failureInfo(reason).category;
    if (cases.value(category).isObject())
        return build(category,cases.value(category).toObject());
    return build(QStringLiteral("unclassified"),cases.value(QStringLiteral("unclassified")).toObject());
}

QString msiDiagnosisCode(const QJsonObject &log)
{
    const auto action=value(log,"msi_failed_action");
    const auto result=log["msi_action_result"].toInt();
    if ((action=="LaunchConditions" || action=="VSDCA_VsdLaunchConditions") && result==1603)
        return QStringLiteral("msi_launch_conditions_rejected");
    if (action=="StartServices" && (result==1603 || result==1627) && log["msi_service_result"].toInt()>0)
        return QStringLiteral("msi_start_services_failed");
    if ((!value(log,"msi_custom_action").isEmpty() && !value(log,"msi_custom_action_hresult").isEmpty())
            || ((result==1603 || result==1627) && !value(log,"msi_custom_action_entry").isEmpty()
                && !value(log,"msi_custom_action_exception").isEmpty()))
        return QStringLiteral("msi_custom_action_failed");
    return {};
}

namespace {

QString installerObservation(const QJsonObject &evidence)
{
    auto log=evidence["installer_log_evidence"].toObject();
    if (log.isEmpty())
        log=evidence["startup_evidence"].toObject()["installer_log_evidence"].toObject();
    const auto msiCode=msiDiagnosisCode(log);
    if (!msiCode.isEmpty())
        return msiCode;
    return log["empty_package_transaction_observed"]==true
        ?QStringLiteral("empty_package_transaction"):QString{};
}

constexpr qsizetype FrameLimit = 32 * 1024;
using TaskModel = std::function<QJsonObject(const QJsonArray &conversation)>;

QJsonObject frame(QIODevice &input)
{
    const auto line=input.readLine(FrameLimit+2);
    if (line.isEmpty())
        return {};
    if (line.size()>FrameLimit || !line.endsWith('\n'))
        throw Error(bi("任务输入须为一行完整的 JSON，且小于 32 KiB。",
                       "Task input must be a single complete JSON line under 32 KiB."),1,{{"reason","invalid_frame"}});
    const auto parsed=parseJson(line);
    if (!parsed.isObject() || parsed.toObject().isEmpty() || parsed.toObject()["schema_version"]!=1)
        throw Error(bi("任务消息的协议版本无效。", "Invalid task message protocol version."),1,{{"reason","invalid_frame"}});
    return parsed.toObject();
}

class Cancelled {};
struct InteractiveRequired { QJsonObject context; };

using ModelRetryCallback = std::function<void(int attempt, int delayMs, const QString &reason)>;
using ModelCancelCheck = std::function<bool()>;

bool isNonRetryableModelHttpStatus(int status)
{
    return status == 400 || status == 401 || status == 403;
}

TaskModel providerModel(const Paths &paths, const QJsonObject &config,
                        ModelRetryCallback onRetry = {},
                        ModelCancelCheck shouldCancel = {},
                        int maxTokens = 350,
                        qint64 maxBodyBytes = 65536)
{
    const auto providerName=value(config,"provider");
    const auto key=value(config,"api_key");
    const auto model=value(config,"model");
    QUrl address;
    bool deepseek=false;
    if (providerName=="deepseek") {
        deepseek=true;
        static const QRegularExpression validKey(QStringLiteral("\\A[A-Za-z0-9._-]{1,512}\\z"));
        if (!validKey.match(key).hasMatch() || config["allow_external_summary"]!=true)
            throw Error(bi("使用 DeepSeek 前，请填入模型 API Key 并授权发送分析摘要。",
                           "Enter a DeepSeek API Key and authorize sending redacted analysis summaries first."),1,{{"reason","model_configuration"}});
        address=QUrl(QStringLiteral("https://api.deepseek.com/chat/completions"));
    } else if (providerName=="ollama") {
        const int port=qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_PORT")?qEnvironmentVariableIntValue("EXEHARBOR_OLLAMA_PORT"):
            readObject(paths.config+"/ollama.json")["port"].toInt(11434);
        if (port<1 || port>65535)
            throw Error(bi("本机 Ollama 端口无效。", "Invalid local Ollama port."),1,{{"reason","model_configuration"}});
        address=QUrl(QStringLiteral("http://127.0.0.1:%1/api/chat").arg(port));
    } else {
        throw Error(bi("请选择 DeepSeek 或本机 Ollama。", "Please choose DeepSeek or local Ollama."),1,{{"reason","model_configuration"}});
    }
    if (model.isEmpty() || model.size()>100)
        throw Error(bi("模型名无效，请配置服务端已提供的模型。", "Invalid model name; configure a model provided by the server."),1,{{"reason","model_configuration"}});

    return [=](const QJsonArray &conversation) {
        QJsonObject request{{"model",model},{"stream",false},{"messages",conversation}};
        QHash<QByteArray,QByteArray> headers{{"Content-Type","application/json"}};
        if (deepseek) {
            headers.insert("Authorization","Bearer "+key.toLatin1());
            request["response_format"]=QJsonObject{{"type","json_object"}};
            request["thinking"]=QJsonObject{{"type","disabled"}};
            request["max_tokens"]=maxTokens;
            request["temperature"]=0;
        } else {
            request["format"]="json";
            request["options"]=QJsonObject{{"temperature",0},{"num_predict",maxTokens}};
        }
        // Default: unlimited retries on network/transient errors until network recovers or task is cancelled.
        const int maxRetries = qEnvironmentVariableIsSet("EXEHARBOR_AI_MAX_RETRIES")
            ? qEnvironmentVariableIntValue("EXEHARBOR_AI_MAX_RETRIES") : -1;
        const int baseDelayMs = qEnvironmentVariableIsSet("EXEHARBOR_AI_RETRY_BASE_MS")
            ? qMax(10, qEnvironmentVariableIntValue("EXEHARBOR_AI_RETRY_BASE_MS")) : 2000;
        const int maxDelayMs = qMax(baseDelayMs, 30000);
        const QByteArray payloadBytes = compact(request).toUtf8();
        const int requestTimeoutMs = maxTokens > 512 ? 120000 : 45000;

        int retryAttempt = 0;
        for (;;) {
            taskCancellationPoint();
            if (shouldCancel && shouldCancel())
                throw Cancelled{};
            QString transientError;
            try {
                const auto reply=http(address,"POST",payloadBytes,headers,requestTimeoutMs,maxBodyBytes);
                if (reply.status == 200) {
                    const auto payload=parseJson(reply.body).toObject();
                    const auto choices=payload["choices"].toArray();
                    const auto message=deepseek?(choices.isEmpty()?QJsonObject{}:choices.first().toObject()["message"].toObject())
                        :payload["message"].toObject();
                    const auto content=value(message,"content").trimmed();
                    if (!content.isEmpty()) {
                        const auto parsed=parseJson(content.toUtf8());
                        if (parsed.isObject() && !parsed.toObject().isEmpty())
                            return parsed.toObject();
                    }
                    transientError = bi("AI 返回了空或截断的 JSON 响应。", "AI returned an empty or truncated JSON response.");
                } else if (isNonRetryableModelHttpStatus(reply.status)) {
                    throw Error(bi("AI 模型鉴权或请求参数错误（HTTP %1），请检查 API Key 与模型名。",
                                   "AI model authentication or request error (HTTP %1); check API Key and model name.")
                                .arg(reply.status), 1, {{"reason","model_request_failed"}});
                } else {
                    transientError = bi("AI 服务暂时不可用（HTTP %1）。", "AI service temporarily unavailable (HTTP %1).").arg(reply.status);
                }
            } catch (const TaskCancelled &) {
                throw;
            } catch (const Cancelled &) {
                throw;
            } catch (const Error &error) {
                if (value(error.evidence, "reason") == QLatin1String("model_request_failed"))
                    throw;
                transientError = QString::fromUtf8(error.what());
            }

            ++retryAttempt;
            if (maxRetries >= 0 && retryAttempt > maxRetries)
                throw Error(bi("AI 模型请求失败：%1", "AI model request failed: %1").arg(transientError),
                            1, {{"reason","model_request_failed"}});

            const int shift = qMin(retryAttempt - 1, 4);
            const int delayMs = qMin(maxDelayMs, baseDelayMs * (1 << shift));
            if (onRetry)
                onRetry(retryAttempt, delayMs, transientError);

            int slept = 0;
            while (slept < delayMs) {
                taskCancellationPoint();
                if (shouldCancel && shouldCancel())
                    throw Cancelled{};
                const int step = qMin(100, delayMs - slept);
                QThread::msleep(static_cast<unsigned long>(step));
                slept += step;
            }
        }
    };
}

QString requestedTitle(const QJsonValue &title)
{
    const auto name=title.toString().trimmed();
    if (name.size()>160 || std::any_of(name.begin(),name.end(),[](QChar character) { return !character.isPrint(); }))
        throw Error(bi("目标窗口标题无效。", "Invalid target window title."),1,{{"reason","window_title_mismatch"}});
    return name;
}

InteractiveRequired interactiveHandoff(const QJsonObject &plan,const QString &window,const QString &reason,
                                       const QStringList &repairs = {})
{
    return {{{"reason",reason},{"arch",plan["arch"]},{"win_version",plan["win_version"]},
             {"ready_window",detectsWindow(window)?QString{}:window},{"runtime_repairs",jsonArray(repairs)}}};
}

QJsonObject verificationFacts(const QJsonObject &report)
{
    const auto window=report["window"].toObject();
    return {{"mode",report["mode"]},{"editable",window["editable"]},{"account",window["account"]},
        {"password",window["password"]},{"server",window["server"]},{"accessible",window["accessible"]},{"compact_render_verified",window["compact_render_verified"]},
        {"stable_samples",window["stable_samples"]},{"stable_ms",window["stable_ms"]},
        {"trial_notice_acknowledged",report["trial_notice_acknowledged"]},
        {"startup_services",report["startup_services"]},
        {"browser_route",report["browser_route"]},
        {"install_observation",report["install_observation"]},{"portable_archive_files",report["portable_archive_files"]},
        {"window_count",report["windows"].toArray().size()},{"console_probe",report["console_probe"]},{"registered_process",backgroundProof(report)},{"registration",report["registration"]},{"verified_key_files",report["verified_key_files"]},{"verified_registry_files",report["verified_registry_files"]},{"verified_payload_files",report["verified_payload_files"]},
        {"runtime_file_repair",report["runtime_file_repair"]},{"component_verified",componentProof(report)},{"component_files",report["installed_files"].toArray().size()},
        {"framework_sdk",report["framework_sdk"]},{"msbuild_tools",report["msbuild_tools"]},
        {"loader_api_version",report["loader_api_version"]},{"device_enumeration",report["device_enumeration"]},
        {"shell_handlers",report["shell_handlers"]},{"shell_fixture",report["shell_fixture"]},{"host_profile",report["host_profile"]},{"plugin_loaded",report["plugin_loaded"]},{"unpacked_markers",report["unpacked_markers"]},
        {"baseline_has_markers",report["baseline_has_markers"]},{"activated_handlers",report["activated_handlers"]},{"lossless_bgr24",report["lossless_bgr24"]},{"decoded_bytes",report["decoded_bytes"]},
        {"uninstall_registry_records",report["registry_install_records"].toArray().size()},
        {"registry_files_changed",report["diff"].toObject()["registry_changed"].toArray().size()},
        {"installer_execution",report["installer_execution"]},
        {"omitted_optional_components",report["installer_payload"].toObject()["omitted_optional_components"]},
        {"installer_native_exit_code",report["installer_native_exit_code"]},
        {"installer_error_log",report["installer_error_log"]==true}};
}

class Session
{
public:
    Session(const Paths &paths, QIODevice &input, QIODevice &output)
        : paths(paths), input(input), output(output) {}

    int run()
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
            const auto file=absolutePath(path);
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
                                {"api_key",requested["api_key"]}};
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
            installation.verifiedWindow={{"title",detectsWindow(window)?value(evidence["window"].toObject(),"title"):window},
                {"arch",arch.isEmpty() || arch=="unknown"?QStringLiteral("x64"):arch},
                {"win_version",plan["win_version"]},{"verified_entry",evidence["verified_entry"]},
                {"profile_entry",evidence["profile_entry"]},{"entry_sha256",evidence["entry_sha256"]},
                {"runtime_repairs",evidence["runtime_repairs"]},
                {"app_type",appType},{"has_main_window",hasMainWindow}};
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
                installation.verifyFormal=[this](const QJsonObject &proof) {
                    try {
                        verifyReadiness("verify_formal",proof);
                    } catch (const Cancelled &) {
                        throw Error(bi("模型取消了正式验收，安装未登记。", "The model cancelled formal verification; installation was not registered."));
                    }
                };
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
            if (result["formal_verification_skipped"]==true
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
                proof["formal_launch_verified"]=result["launch_verified"]==true;
                proof["formal_component_verified"]=formalComponent;
                if (!value(result,"verified_entry").isEmpty())
                    proof["verified_entry"]=result["verified_entry"];
                if (!value(result,"entry_sha256").isEmpty())
                    proof["entry_sha256"]=result["entry_sha256"];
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

private:
    Paths paths;
    QIODevice &input;
    QIODevice &output;
    TaskModel model;
    TaskModel selfHealModel;
    std::optional<Database> audit;
    QQueue<QJsonObject> queuedFrames;
    QString job;
    QString stage="start";
    int sequence=0;
    QJsonArray conversation;
    QString acceptanceTarget;
    QJsonObject pendingProfile;
    QString failureSha;
    QString failureEnvironment;
    QString verifiedTrialEnvironment;
    QString activeSelfHealOverlay;
    QJsonObject verifiedSelfHealPatch;
    bool acceptInstallerLicense = false;

    bool pollInputCancelled()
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
    AttemptRecord attemptFor(const QString &attemptStage,const QString &sha,const QJsonObject &plan,const QString &wine,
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

    void logAttempt(AttemptRecord record,const QString &outcome,const QString &code={},
                    const QJsonObject &evidence={},const QString &owner={})
    {
        record.outcome=outcome;
        record.failureCode=code;
        record.failureOwner=owner;
        record.evidence=evidence;
        record.finishedAt=now();
        recordAttemptQuietly(audit?&*audit:nullptr,record);
    }

    void diagnoseFormalFailure(const Error &error,QString failed)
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

    void saveTrial(const QString &sha,const QString &environment,const QJsonObject &evidence,const QJsonObject &plan={})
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

    void verifyReadiness(const QString &phase,const QJsonObject &report)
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

    QJsonObject previousFailure(const QString &sha,const QString &environment,const QJsonObject &plan,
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

    QJsonObject verifyTrial(const QString &file,const QString &sha,QJsonObject &plan,const QString &wine,
                            QString &window,const QJsonObject &compatibility,const QJsonObject &appDbOption,
                            bool retryConfirmedEarly=false)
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
        const auto reuse = [&](const QJsonObject &evidence,int attempt) {
            logAttempt(attemptFor("trial",sha,plan,wine,signatureFor(plan),attempt),"reused",{},evidence);
            publish("tool","reuse_trial",{{"architecture",plan["arch"]},{"attempt",attempt}});
            publish("evidence","trial",{{"reused",true},{"attempt",attempt},{"arch",plan["arch"]},{"report",evidence}});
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
        QTemporaryDir snapshotDir(paths.cache+"/preinstall/snap-XXXXXX");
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
            auto passAttempt = attemptFor("trial", sha, plan, wine, failSig, failAttempt + 1);
            logAttempt(passAttempt, "passed", {}, verified);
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
                evidence={{"status","failed"},{"reason","sandbox_unavailable"},{"failure_stage","sandbox"},
                          {"detail",QString::fromUtf8(error.what()).left(800)}};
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
            publish("evidence","trial",{{"reused",false},{"attempt",attempt},{"arch",plan["arch"]},{"report",evidence}});
            auto reason=classifyTrialFailure(evidence,value(plan,"name"),window,sha);
            if (reason.isEmpty()) {
                if (detectsWindow(window)) {
                    try {
                        verifyReadiness("verify_trial",evidence);
                    } catch (const Error &error) {
                        logAttempt(trialAttempt,"failed",value(error.evidence,"reason"),evidence);
                        throw;
                    }
                }
                logAttempt(trialAttempt,"passed",{},evidence);
                choose("record",{{"window_observed",evidence["window_observed"]==true},
                                 {"component_verified",componentProof(evidence)},{"background_verified",backgroundProof(evidence)},{"console_verified",consoleProof(evidence)},{"architecture",plan["arch"]}});
                evidence["requested_environment"]=requested;
                // Keep provisional proof in this task until the separate local installation is verified.
                if (!runtimeIdentity.isEmpty())
                    verifiedTrialEnvironment=signature;
                audit->query("DELETE FROM installation_failures WHERE sha256=? AND environment=? AND stage NOT LIKE 'formal_%'",
                             {sha,requested});
                return evidence;
            }
            logAttempt(trialAttempt,"failed",reason,evidence,value(evidence,"failure_owner"));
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
                extension=reason=="installer_timeout"?TrialExtension::Installer:TrialExtension::Startup;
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

    void publish(const QString &type, const QString &current, QJsonObject payload = {})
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

    QJsonObject receive(const QString &type)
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

    QJsonObject choose(const QString &tool, const QJsonObject &facts = {},QJsonArray allowed = {})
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
                                value(pendingProfile,"api_key"));
                publish("profile_saved",tool);
            } catch (const Error &) {
                publish("profile_error",tool);
            }
            pendingProfile={};
        }
        publish("tool",tool,{{"action",accepted["action"]}});
        return accepted;
    }

    void dialogue(const QString &current, const QString &role, const QString &content)
    {
        const QJsonObject message{{"role",role},{"content",content}};
        conversation.append(message);
        publish("dialogue",current,message);
    }
};

}

QString trialFailure(const QJsonObject &report, const QString &product)
{
    if (!report["risk_flags"].toArray().isEmpty())
        return QStringLiteral("risk_review");
    const auto reason=value(report,"reason");
    if (reason=="login_required_main_window")
        return reason;
    if ((report["mode"]=="main" || report["mode"]=="login") && !stableWindowProof(report))
        return QStringLiteral("window_stability_unverified");
    const auto blocked=blockingWindowReason(report["window"].toObject(),value(report,"verified_entry"));
    if (!blocked.isEmpty()) return blocked;
    if (report["mode"]=="login" && !loginProof(report))
        return QStringLiteral("login_controls_unverified");
    if (bundledHelperEntry(value(report,"verified_entry"),product))
        return QStringLiteral("bundled_helper_entry");
    if (installerCachePath(value(report,"verified_entry")))
        return QStringLiteral("installer_cache_entry");
    if (report["installer_error_log"]==true)
        return report["failure_stage"]=="installer" && !reason.isEmpty()?reason:QStringLiteral("installer_error_log");
    if (report["mode"]=="main" && installerWindow(report["window"].toObject()))
        return QStringLiteral("interactive_installer_window");
    if (report["mode"]=="main" && informationWindow(report["window"].toObject()))
        return QStringLiteral("information_window_only");
    if (report["status"]=="ok" && componentProof(report))
        return {};
    if (report["status"]=="ok" && (report["window_observed"]==true || consoleProof(report) || backgroundProof(report))
            && !value(report,"verified_entry").isEmpty() && isSha(value(report,"entry_sha256")))
        return {};
    return reason.isEmpty()?QStringLiteral("unverified"):reason;
}

QString classifyTrialFailure(const QJsonObject &report, const QString &product,
                             const QString &expectedWindow, const QString &sha256)
{
    auto reason=trialFailure(report,product);
    if (reason.isEmpty() && !targetProof(expectedWindow,report)
            && (expectedWindow==DetectService || expectedWindow==DetectComponent))
        reason=QStringLiteral("expected_state_unverified");
    if (reason.isEmpty() && expectedWindow==DetectLogin && report["mode"]!="login")
        reason=QStringLiteral("login_controls_unverified");
    if (expectedWindow==DetectLogin && !sha256.isEmpty() && installerRequiresStartupLogin(sha256)
            && (reason=="login_required_main_window" || reason=="login_controls_unverified"))
        reason=QStringLiteral("startup_account_login_required");
    return reason;
}

QString trialFailureMessage(const QString &reason)
{
    // Messages live in failure-taxonomy.json together with category, owner and retry policy.
    const auto message=failureInfo(reason).localizedMessage();
    return message.isEmpty()
        ? bi("试装未验证目标窗口，也没有足够的失败证据。",
             "Pre-install trial did not verify the target window and lacked sufficient failure evidence.")
        : message;
}

TrialActionDecision selectTrialActions(const TrialActionInput &input)
{
    return evaluateTrialActionRules(input);
}

int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output)
{
    return Session(paths,input,output).run();
}

}
