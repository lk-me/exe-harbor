#include "model_client.h"
#include "aiprofile.h"
#include "network.h"
#include "readiness.h"
#include "taskstream.h"

#include <QRegularExpression>
#include <QThread>
#include <QUrl>
#include <algorithm>

namespace ExeHarbor {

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

bool isNonRetryableModelHttpStatus(int status)
{
    return status == 400 || status == 401 || status == 403;
}

TaskModel providerModel(const Paths &paths, const QJsonObject &config,
                        ModelRetryCallback onRetry,
                        ModelCancelCheck shouldCancel,
                        int maxTokens,
                        qint64 maxBodyBytes)
{
    const auto providerName=value(config,"provider").trimmed().toLower();
    const auto key=value(config,"api_key").trimmed();
    const auto model=value(config,"model").trimmed();
    const auto *spec = findAiProvider(providerName);
    QUrl address;
    bool openAiCompat=false;
    const bool isDeepSeek = (providerName == QLatin1String("deepseek"));
    if (spec && spec->requiresKey) {
        openAiCompat=true;
        const QString displayLabel = isChineseUi() ? spec->labelZh : spec->labelEn;
        if (!isValidAiApiKey(key) || config["allow_external_summary"]!=true)
            throw Error(bi("使用 %1 前，请在「设置 → API Key 管理」或当前窗口填入模型 API Key，并授权发送分析摘要。",
                           "Before using %1, configure an API Key in Settings → API Key Management (or below) and authorize sending redacted analysis summaries.")
                        .arg(displayLabel), 1, {{"reason","model_configuration"}});
        const QString rawEndpoint = value(config, "base_url").trimmed().isEmpty()
            ? spec->defaultEndpoint
            : value(config, "base_url").trimmed();
        QString urlErr;
        const QString normalized = normalizeAiEndpointUrl(rawEndpoint, &urlErr);
        if (normalized.isEmpty())
            throw Error(urlErr.isEmpty()
                        ? bi("请为 %1 配置有效的模型接口地址。", "Please configure a valid endpoint URL for %1.").arg(displayLabel)
                        : urlErr,
                        1, {{"reason","model_configuration"}});
        address = QUrl(normalized);
    } else if (providerName=="ollama") {
        const int port=qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_PORT")?qEnvironmentVariableIntValue("EXEHARBOR_OLLAMA_PORT"):
            readObject(paths.config+"/ollama.json")["port"].toInt(11434);
        if (port<1 || port>65535)
            throw Error(bi("本机 Ollama 端口无效。", "Invalid local Ollama port."),1,{{"reason","model_configuration"}});
        address=QUrl(QStringLiteral("http://127.0.0.1:%1/api/chat").arg(port));
    } else {
        throw Error(bi("请选择支持的 AI 模型服务（DeepSeek、智谱 GLM、通义千问、腾讯混元、OpenAI GPT、Google Gemini、Kimi、自定义接口或本机 Ollama）。",
                       "Please choose a supported AI provider (DeepSeek, Zhipu GLM, Qwen, Hunyuan, OpenAI GPT, Google Gemini, Kimi, Custom, or local Ollama)."),
                    1, {{"reason","model_configuration"}});
    }
    if (model.isEmpty() || model.size()>100)
        throw Error(bi("模型名无效，请配置服务端已提供的模型。", "Invalid model name; configure a model provided by the server."),1,{{"reason","model_configuration"}});

    return [=](const QJsonArray &conversation) {
        QJsonObject request{{"model",model},{"stream",false},{"messages",conversation}};
        QHash<QByteArray,QByteArray> headers{{"Content-Type","application/json"}};
        if (openAiCompat) {
            headers.insert("Authorization","Bearer "+key.toLatin1());
            request["response_format"]=QJsonObject{{"type","json_object"}};
            if (isDeepSeek)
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
                    const auto message=openAiCompat?(choices.isEmpty()?QJsonObject{}:choices.first().toObject()["message"].toObject())
                        :payload["message"].toObject();
                    auto content=value(message,"content").trimmed();
                    if (content.startsWith(QStringLiteral("```"))) {
                        const int firstNl = content.indexOf(QLatin1Char('\n'));
                        const int lastFence = content.lastIndexOf(QStringLiteral("```"));
                        if (firstNl > 0 && lastFence > firstNl)
                            content = content.mid(firstNl + 1, lastFence - firstNl - 1).trimmed();
                    }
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
                                       const QStringList &repairs)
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

} // namespace ExeHarbor
