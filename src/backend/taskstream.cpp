#include "taskstream.h"
#include "appdb.h"
#include "aiprofile.h"
#include "lifecycle.h"
#include "network.h"
#include "remote.h"
#include "readiness.h"
#include "recipe.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileDevice>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSysInfo>
#include <QTemporaryDir>
#include <algorithm>
#include <functional>
#include <optional>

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
    for (auto it=cases.begin();it!=cases.end();++it) {
        const auto policy=it.value().toObject();
        if (policy["reasons"].toArray().contains(reason))
            return build(it.key(),policy);
    }
    return build(QStringLiteral("unclassified"),cases["unclassified"].toObject());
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
constexpr int RulesVersion = 100;
using TaskModel = std::function<QJsonObject(const QJsonArray &conversation)>;

QJsonObject frame(QIODevice &input)
{
    const auto line=input.readLine(FrameLimit+2);
    if (line.isEmpty())
        return {};
    if (line.size()>FrameLimit || !line.endsWith('\n'))
        throw Error(QStringLiteral("任务输入须为一行完整的 JSON，且小于 32 KiB。"),1,{{"reason","invalid_frame"}});
    const auto parsed=parseJson(line);
    if (!parsed.isObject() || parsed.toObject().isEmpty() || parsed.toObject()["schema_version"]!=1)
        throw Error(QStringLiteral("任务消息的协议版本无效。"),1,{{"reason","invalid_frame"}});
    return parsed.toObject();
}

TaskModel providerModel(const Paths &paths, const QJsonObject &config)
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
            throw Error(QStringLiteral("使用 DeepSeek 前，请填入模型 API Key 并授权发送分析摘要。"),1,{{"reason","model_configuration"}});
        address=QUrl(QStringLiteral("https://api.deepseek.com/chat/completions"));
    } else if (providerName=="ollama") {
        const int port=qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_PORT")?qEnvironmentVariableIntValue("EXEHARBOR_OLLAMA_PORT"):
            readObject(paths.config+"/ollama.json")["port"].toInt(11434);
        if (port<1 || port>65535)
            throw Error(QStringLiteral("本机 Ollama 端口无效。"),1,{{"reason","model_configuration"}});
        address=QUrl(QStringLiteral("http://127.0.0.1:%1/api/chat").arg(port));
    } else {
        throw Error(QStringLiteral("请选择 DeepSeek 或本机 Ollama。"),1,{{"reason","model_configuration"}});
    }
    if (model.isEmpty() || model.size()>100)
        throw Error(QStringLiteral("模型名无效，请配置服务端已提供的模型。"),1,{{"reason","model_configuration"}});

    return [=](const QJsonArray &conversation) {
        QJsonObject request{{"model",model},{"stream",false},{"messages",conversation}};
        QHash<QByteArray,QByteArray> headers{{"Content-Type","application/json"}};
        if (deepseek) {
            headers.insert("Authorization","Bearer "+key.toLatin1());
            request["response_format"]=QJsonObject{{"type","json_object"}};
            request["thinking"]=QJsonObject{{"type","disabled"}};
            request["max_tokens"]=350;
            request["temperature"]=0;
        } else {
            request["format"]="json";
            request["options"]=QJsonObject{{"temperature",0},{"num_predict",350}};
        }
        const auto reply=http(address,"POST",compact(request).toUtf8(),headers,45000,65536);
        if (reply.status!=200)
            throw Error(QStringLiteral("AI 模型请求失败（HTTP %1）。").arg(reply.status),1,{{"reason","model_request_failed"}});
        const auto payload=parseJson(reply.body).toObject();
        const auto choices=payload["choices"].toArray();
        const auto message=deepseek?(choices.isEmpty()?QJsonObject{}:choices.first().toObject()["message"].toObject())
            :payload["message"].toObject();
        return parseJson(value(message,"content").toUtf8()).toObject();
    };
}

QString requestedTitle(const QJsonValue &title)
{
    const auto name=title.toString().trimmed();
    if (name.size()>160 || std::any_of(name.begin(),name.end(),[](QChar character) { return !character.isPrint(); }))
        throw Error(QStringLiteral("目标窗口标题无效。"),1,{{"reason","window_title_mismatch"}});
    return name;
}

class Cancelled {};
struct InteractiveRequired { QJsonObject context; };

QString trialFailure(const QJsonObject &report,const QString &product)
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

QString trialFailureMessage(const QString &reason)
{
    return QHash<QString,QString>{
        {"no_program_entry",QStringLiteral("安装器退出成功，但没有找到可启动的程序。请核对安装包是否包含完整应用。")},
        {"console_bootstrap_unavailable",QStringLiteral("无法准备已核验的离线命令行引导。")},
        {"console_bootstrap_version_mismatch",QStringLiteral("命令行版本与已审阅的发行记录不符。")},
        {"console_bootstrap_unverified",QStringLiteral("未核实同一份离线命令行引导回执。")},
        {"service_evidence_missing",QStringLiteral("未找到与安装入口对应的运行服务。")},
        {"browser_probe_unavailable",QStringLiteral("缺少独立浏览器验收所需的 Firefox 或窗口探针。")},
        {"browser_listener_unverified",QStringLiteral("未核实回环端口由本次安装的产品服务监听。")},
        {"browser_setup_unverified",QStringLiteral("浏览器未呈现已审阅的产品设置界面。")},
        {"vulkan_runtime_unverified",QStringLiteral("未验证厂商 Vulkan 加载器版本、实例或物理设备枚举。")},
        {"shell_handler_unverified",QStringLiteral("未验证文件关联、产品 DLL 或缩略图及文档属性。")},
        {"plugin_host_unavailable",QStringLiteral("缺少可校验的插件宿主，或现有宿主与制品不一致。")},
        {"plugin_registration_unverified",QStringLiteral("已找到对应宿主，未核实原包组件在目标位宽下的注册。")},
        {"plugin_function_unverified",QStringLiteral("仍需核实宿主加载插件并执行预期功能。")},
        {"component_evidence_missing",QStringLiteral("未核实原包的组件文件及对应的验收证据。")},
        {"framework_sdk_unverified",QStringLiteral("未核实开发包的 SDK 登记、参考程序集或实际编译与运行。")},
        {"msbuild_tools_unverified",QStringLiteral("未核实 Build Tools 的 MSI 登记、MSBuild 版本或实际构建结果。")},
        {"expected_state_unverified",QStringLiteral("现有证据未满足安装前选定的预期状态。")},
        {"bundled_helper_entry",QStringLiteral("已启动随包工具，仍需验收目标程序本身。")},
        {"installer_cache_entry",QStringLiteral("记录中的入口指向安装器缓存，需重新验收实际应用。")},
        {"window_title_mismatch",QStringLiteral("找到了程序窗口，但标题与目标不一致。请核对实际的登录窗口标题。")},
        {"webview2_runtime_missing",QStringLiteral("应用错误对话框明确报告找不到 WebView2 Runtime。")},
        {"webview2_runtime_candidate",QStringLiteral("检测到 WebView2 初始化或安装引导失败，可在新前缀中使用已校验的离线运行库复验。")},
        {"missing_runtime",QStringLiteral("Wine 报告缺少 DLL。请按诊断中列出的名称核对或补充受支持的运行库。")},
        {"coreclr_gc_os_initialization_failed",QStringLiteral("CoreCLR 垃圾回收器无法初始化操作系统接口。请核对容器的 CPU 和 NUMA 拓扑。")},
        {"managed_assembly_binding_failed",QStringLiteral("托管入口无法加载声明的程序集。")},
        {"managed_field_missing",QStringLiteral("托管工具无法解析所需字段。请核对实际加载的运行时及 SDK 版本。")},
        {"managed_pipe_enumeration_failed",QStringLiteral("托管入口枚举命名管道时失败，可用离线原生 .NET 重新验收。")},
        {"managed_entry_framework_required",QStringLiteral("安装入口声明的 .NET Framework 版本高于该前缀已注册的版本。")},
        {"installer_dotnet_download_failed",QStringLiteral("安装器下载 .NET 桌面运行库时 DNS 解析失败，可核对所需制品和离线缓存。")},
        {"shader_compiler_resource_array",QStringLiteral("FXC 编译 Shader Model 5.1 资源数组失败，可用已校验的离线 D3DCompiler 47 复试。")},
        {"dotnet_host_missing",QStringLiteral("程序报告缺少新版 .NET 运行库。")},
        {"wine_unimplemented_api",QStringLiteral("当前 Wine 运行时缺少程序调用的 Windows 接口。")},
        {"local_packages_directory_missing",QStringLiteral("应用枚举当前用户的 LocalAppData 下的 Packages 目录时失败。可在 Win10 前缀中补齐标准空目录后复验。")},
        {"startup_access_violation",QStringLiteral("启动时出现未处理的内存访问异常。检查应用和运行库的崩溃栈以确定归属。")},
        {"application_error_window",QStringLiteral("应用启动时只出现错误对话框。请查看对话导出中的启动日志。")},
        {"installer_error_log",QStringLiteral("安装器虽返回成功，但 Wine 安装日志有明确错误。")},
        {"windows_developer_mode_required",QStringLiteral("应用报告开发者模式未启用，可在 Windows 10 前缀内启用后重新验证启动。")},
        {"launch_error_log",QStringLiteral("Windows 程序启动日志有明确错误。")},
        {"application_state_uninitialized",QStringLiteral("产品启动时读取了尚未注册的应用状态。请保留异常和状态类型，供应用维护者复核。")},
        {"windows_java_runtime_missing",QStringLiteral("产品启动脚本报告找不到 Windows Java 运行时。")},
        {"missing_font_family",QStringLiteral("程序启动时报告缺少字体。")},
        {"window_probe_unavailable",QStringLiteral("无法读取 Wine 中的窗口和控件。")},
        {"login_controls_unverified",QStringLiteral("检测到登录提示，但未验证账号密码或服务器地址输入框。")},
        {"login_required_main_window",QStringLiteral("程序已显示主窗口，但此任务要求验证登录输入框。如果应用无需登录，请取消勾选「必须验证登录输入框」后重试。")},
        {"startup_account_login_required",QStringLiteral("产品首次启动要求登录。已看到产品窗口，登录输入控件尚未通过验证。")},
        {"blank_window",QStringLiteral("程序窗口持续白屏，未通过启动验收。")},
        {"product_activation_required",QStringLiteral("应用停在产品注册或许可激活页。")},
        {"introductory_window_only",QStringLiteral("仅观察到欢迎、声明或等待页面。")},
        {"information_window_only",QStringLiteral("只观察到通用提示对话框，未验证程序主窗口。")},
        {"application_exited",QStringLiteral("程序在显示目标窗口前退出。请查看诊断记录中的启动退出码。")},
        {"launch_unavailable",QStringLiteral("试装程序入口无法启动。")},
        {"window_timeout",QStringLiteral("程序在观察时限内未显示目标窗口。")},
        {"installer_timeout",QStringLiteral("安装器运行超时。请确认该包支持静默安装。")},
        {"installer_failed",QStringLiteral("安装器执行失败。请查看诊断记录中的退出码。")},
        {"installer_archive_tool_unavailable",QStringLiteral("本机缺少 unar，无法从原安装包提取已核验的内置 MSI。")},
        {"installer_payload_unverified",QStringLiteral("未能提取或核验当前安装包中的目标安装文件。")},
        {"installer_payload_unavailable",QStringLiteral("本机缺少安装器所需的已校验离线载荷。请准备来源和摘要均匹配的厂商制品后复试。")},
        {"installer_restart_failed",QStringLiteral("Windows Installer 已执行完毕，但 Wine 前缀未在时限内完成重启。")},
        {"interactive_installer_window",QStringLiteral("试装只观察到了安装向导，需要继续处理安装步骤。")},
        {"first_run_review_required",QStringLiteral("已安装程序仍停在首启设置或确认页面，需要核对原验收目标。")},
        {"first_run_input_required",QStringLiteral("程序首次运行需要填写本地设置。请由用户在产品界面填写，之后继续验证原目标。")},
        {"installer_network_unresolved",QStringLiteral("安装器访问网络时无法解析服务器名称。请核对离线安装包或其依赖。")},
        {"installer_framework_missing",QStringLiteral("安装器未找到所需的 .NET Framework。")},
        {"installer_prerequisite_unidentified",QStringLiteral("安装器正在等待前置组件。请核对该安装包声明的组件和版本。")},
        {"installer_msi_framework_required",QStringLiteral("MSI 前置条件检查失败，安装包声明需要 .NET Framework。")},
        {"installer_msi_dependency_required",QStringLiteral("MSI 前置条件检查失败，安装包声明需要 Windows PowerShell 或 Visual C++ 运行库。")},
        {"installer_host_application_required",QStringLiteral("安装包需要配套的宿主程序。请核对宿主名称、位宽和已安装路径。")},
        {"installer_license_required",QStringLiteral("原 MSI 要求确认许可条款，请在交互安装向导中查看并决定。")},
        {"first_run_executable_required",QStringLiteral("首次配置窗口要求提供外部程序路径，请核对所需程序及文件来源。")},
        {"first_run_vault_creation",QStringLiteral("首次运行需要用户创建本地密码库。请在产品界面设置凭据后重新验证。")},
        {"first_run_language",QStringLiteral("仅观察到首次语言选择，继续等待产品主窗口。")},
        {"first_run_trial_notice",QStringLiteral("产品仍停在试用提示窗口，主窗口尚未通过启动验收。")},
        {"companion_service_not_running",QStringLiteral("登录启动项已运行，MSI 声明的随附服务仍未通过启动验收。")},
        {"installer_windows_version_rejected",QStringLiteral("安装器明确拒绝当前 Windows 版本，可在新的 Windows 10 前缀复验。")},
        {"installer_msi_windows_required",QStringLiteral("MSI 声明需要比 Windows 7 更新的系统版本，可在 Windows 10 前缀复验。")},
        {"installer_msi_summary_invalid",QStringLiteral("x64 MSI 声明的最低 Windows Installer 版本低于格式要求 200。")},
        {"prefix_setup",QStringLiteral("无法初始化试装 Wine 前缀。")},
        {"runtime_setup",QStringLiteral("试装需要的运行库安装失败。")},
        {"risk_review",QStringLiteral("试装发现需要人工复核的文件变化。")},
        {"sandbox_unavailable",QStringLiteral("隔离试装未能运行。请查看本机隔离环境日志。")},
        {"display_unavailable",QStringLiteral("试装的独立显示会话未能启动。")},
        {"installer_or_environment_mismatch",QStringLiteral("安装包或试装环境与计划不一致。")}
    }.value(reason,QStringLiteral("试装未验证目标窗口，也没有足够的失败证据。"));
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
                throw Error(QStringLiteral("首条任务消息须启动 install 操作。"),1,{{"reason","invalid_start"}});
            job=randomHex().left(32);
            paths.ensure();
            audit.emplace(paths.database(),":/exeharbor/manager.sql");
            const auto payload=request["payload"].toObject();
            const auto path=value(payload,"file");
            if (!QFileInfo(path).isAbsolute() || !QFileInfo(path).isFile())
                throw Error(QStringLiteral("请选择本机已有的安装文件。"),1,{{"reason","source_missing"}});
            const auto file=absolutePath(path);
            const auto requested=payload["model"].toObject();
            const auto configuration=resolveAiModel(paths,requested);
            model=providerModel(paths,configuration);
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
                throw Error(QStringLiteral("预期状态无效，或与登录要求、指定窗口冲突。"),1,{{"reason","invalid_start"}});
            if (expected=="service") window=QLatin1String(DetectService);
            else if (expected=="component") window=QLatin1String(DetectComponent);
            else if (requireLogin)
                window=QLatin1String(DetectLogin);
            else if (window.isEmpty())
                window=QLatin1String(DetectWindow);
            acceptanceTarget=window==DetectService?QStringLiteral("service"):window==DetectComponent?QStringLiteral("component"):window==DetectLogin?QStringLiteral("login"):
                window==DetectWindow?QStringLiteral("automatic"):QStringLiteral("named_window");
            publish("accepted","start",{{"file",file},{"rules_version",RulesVersion},{"require_login",requireLogin},{"expected_state",acceptanceTarget},
                                          {"provider",configuration["provider"]},{"model",configuration["model"]}});
            dialogue("start","system",QString::fromUtf8(
                readFile(":/exeharbor/prompts/installer-system.en.txt")).trimmed());

            Lifecycle backend(paths);
            PrepareOptions scan;
            scan.cacheOnly=true;
            scan.modelOperated=true;
            const auto probe=backend.prepare(file,scan);
            if (probe["hit"]=="miss")
                choose("fingerprint");
            else
                publish("tool","fingerprint",{{"hit",probe["hit"]}});
            scan.expectedSha=value(probe,"sha256");
            const bool publisherLogin=window==DetectWindow && installerRequiresStartupLogin(scan.expectedSha);
            if (publisherLogin) {
                window=QLatin1String(DetectLogin);
                requireLogin=true;
                acceptanceTarget=QStringLiteral("login");
            }
            publish("evidence","fingerprint",{{"sha256",scan.expectedSha},{"hit",probe["hit"]},{"publisher_startup_login",publisherLogin}});
            if (probe["hit"]=="installed") {
                if (window==DetectComponent)
                    throw Error(QStringLiteral("已有记录属于可运行应用，未核实独立组件文件。"),1,{{"reason","component_evidence_missing"}});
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

            auto prepared=probe;
            if (probe["hit"]=="miss") {
                choose("analyze",{{"plan_cache",false}});
                scan.cacheOnly=false;
                prepared=backend.prepare(file,scan);
            }
            const bool reused=prepared["hit"]=="sha256" || prepared["hit"]=="signature";
            auto plan=prepared["plan"].toObject();
            publish("evidence","analyze",{{"plan",plan},{"hit",prepared["hit"]}});
            if (plan["kind"]!="installer" && plan["kind"]!="executable")
                throw Error(QStringLiteral("请先解压文件，再选择其中的 Windows 安装器或程序。"),1,{{"reason","unsupported_input"}});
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
                throw Error(QStringLiteral("本机分析已完成。请安装系统 Wine，或在「设置 → Wine 运行时」中指定 Wine 路径，再启动试装。"),1,{{"reason","wine_unavailable"}});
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
                                            reused?compatibility:QJsonObject{},appDbOption);
            const auto token=randomHex();
            const auto offlinePayload=evidence["installer_payload"].toObject();
            publish("approval_required","review",{{"plan",plan},{"plan_token",token},
                {"omitted_optional_components",offlinePayload["omitted_optional_components"]},
                {"vendor_full_installer",offlinePayload["delivery"]=="vendor_full_installer"
                    ?offlinePayload["filename"]:QJsonValue{}}});
            if (!constantTimeEqual(value(receive("approve")["payload"].toObject(),"plan_token").toLatin1(),token.toLatin1()))
                throw Error(QStringLiteral("安装确认与当前计划不匹配。"),1,{{"reason","approval_mismatch"}});
            publish("input_received","review",{{"approved",true}});
            choose("install",{{"window_observed",evidence["window_observed"]==true},
                              {"component_verified",componentProof(evidence)},{"background_verified",backgroundProof(evidence)},{"console_verified",consoleProof(evidence)},{"user_approved",true}});
            InstallOptions installation;
            installation.requireLogin=requireLogin;
            installation.acceptInstallerLicense=acceptInstallerLicense;
            installation.reviewed.expectedSha=scan.expectedSha;
            installation.reviewed.reviewedPlan=prepared["plan_id"].toInteger();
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
            installation.trustPreinstalledVerification=
                (qEnvironmentVariable("EXEHARBOR_STRICT_FORMAL_VERIFY")!=QLatin1String("1"));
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
                if (!installation.trustPreinstalledVerification) {
                    installation.verifyFormal=[this](const QJsonObject &proof) {
                        try {
                            verifyReadiness("verify_formal",proof);
                        } catch (const Cancelled &) {
                            throw Error(QStringLiteral("模型取消了正式验收，安装未登记。"));
                        }
                    };
                }
            }
            installation.reportStage=[this](const QString &phase) {
                publish("progress",phase,{{"status","running"}});
            };
            QJsonObject result;
            try {
                result=backend.install(file,installation);
            } catch (const Error &error) {
                const auto failed=stage;
                if (detectsWindow(window) && QStringList{"formal_installer","formal_restart","formal_entry","formal_window",
                                                        "formal_verification"}.contains(failed)) {
                    diagnoseFormalFailure(error,failed);
                }
                throw;
            }
            if (result["status"]=="installed" && result["launch_verified"]!=true)
                throw Error(QStringLiteral("正式安装未通过启动验证。"),1,{{"reason","startup_unverified"}});
            const bool formalComponent=result["status"]=="installed-component" && result["component_verified"]==true;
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
    std::optional<Database> audit;
    QString job;
    QString stage="start";
    int sequence=0;
    QJsonArray conversation;
    QString acceptanceTarget;
    QJsonObject pendingProfile;
    QString failureSha;
    QString failureEnvironment;
    QString verifiedTrialEnvironment;
    bool acceptInstallerLicense = false;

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
        const int rulesRev=plan["ai_rules_revision"].toInt(103);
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
            throw Error(QStringLiteral("验收证据与安装前选定的预期状态不符。"),1,{{"reason","expected_state_unverified"}});
        if (acceptanceTarget=="login" && !loginProof(report))
            throw Error(QStringLiteral("缺少本任务要求的登录控件证据。"),1,{{"reason","login_controls_unverified"}});
        if (!loginProof(report) && report["mode"]!="main" && !consoleProof(report) && !backgroundProof(report) && !componentProof(report))
            throw Error(QStringLiteral("启动证据不足。"),1,{{"reason","startup_unverified"}});
        const auto action=report["mode"]=="login"?QStringLiteral("verify_login"):
            consoleProof(report)?QStringLiteral("verify_console"):
            backgroundProof(report)?QStringLiteral("verify_background"):
            componentProof(report)?QStringLiteral("verify_component"):QStringLiteral("verify_main");
        if (choose(phase,facts,QJsonArray{action,"reject_install"})["action"]!=action)
            throw Error(QStringLiteral("AI 未通过安装证据验收。"),1,{{"reason","acceptance_rejected"}});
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
                            QString &window,const QJsonObject &compatibility,const QJsonObject &appDbOption)
    {
        constexpr int MaxInstallAttempts=3;
        constexpr int MaxTotalAttempts=6;
        const bool canTryX64=plan["arch"]=="x86" && plan["installer"]=="nsis"
            && QSysInfo::currentCpuArchitecture()=="x86_64";
        const auto signatureFor=[&](const QJsonObject &attemptPlan) {
            QJsonObject environment{{"version",detectsWindow(window)?5:3},{"win_version",attemptPlan["win_version"]},
                {"arch",attemptPlan["arch"]},{"wine",wine},{"installer",attemptPlan["installer"]},
                {"args",jsonArray(installerArguments(attemptPlan))},
                {"dependencies",jsonArray(runtimeVerbs(attemptPlan))},{"window",window}};
            const auto recipeFp=recipeFingerprint(attemptPlan["recipe"].toObject());
            if (!recipeFp.isEmpty())
                environment["recipe"]=recipeFp;
            const auto runtime=wineRuntimeDirectory();
            if (!runtime.isEmpty())
                environment["wine_runtime"]=runtime;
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
            const auto row=audit->one("SELECT result_json,verified_entry,profile_entry,app_type,has_main_window FROM verified_installations WHERE sha256=? AND environment=?",
                                      {sha,signature});
            if (row.isEmpty())
                return QJsonObject{};
            const auto proof=hydrateProofColumns(parseJson(value(row,"result_json").toUtf8()).toObject(),row);
            const auto hint=value(plan,"readiness_hint");
            if ((hint=="framework_sdk" || hint=="msbuild_tools") && !proof.value(hint).isObject())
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
        if (cached.isEmpty()) {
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
                if (((hint=="framework_sdk" || hint=="msbuild_tools") && !proof.value(hint).isObject())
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
                if (signatureFor(alternative)==row["environment"]) {
                    cached=proof;
                    resolved=alternative;
                    break;
                }
            }
        }
        // L1 fallback: reuse formally verified records (including recipe-fixed, md5-matched, or path-independent records).
        if (cached.isEmpty()) {
            const auto fileMd5=value(plan,"md5");
            const auto rows=audit->all(
                "SELECT sha256, md5, arch, framework, installer, win_version, recipe_json, result_json, "
                "verified_entry, profile_entry, app_type, has_main_window "
                "FROM verified_installations "
                "WHERE (sha256=? OR (md5 IS NOT NULL AND md5<>'' AND md5=?)) "
                "AND (json_extract(result_json,'$.formal_launch_verified')=1 "
                "     OR json_extract(result_json,'$.formal_component_verified')=1 "
                "     OR json_extract(result_json,'$.seed_verified')=1) "
                "ORDER BY created_at DESC LIMIT 8",{sha,fileMd5});
            const auto allowed=allowedRuntimes();
            for (const auto &item : rows) {
                const auto row=item.toObject();
                const auto proof=hydrateProofColumns(parseJson(value(row,"result_json").toUtf8()).toObject(),row);
                const bool seeded=proof["seed_verified"]==true;
                if (!seeded && (!targetProof(window,proof) || !trialFailure(proof,value(plan,"name")).isEmpty()))
                    continue;
                auto alternative=plan;
                if (!value(row,"win_version").isEmpty())
                    alternative["win_version"]=value(row,"win_version");
                if (!value(row,"arch").isEmpty())
                    alternative["arch"]=value(row,"arch");
                const auto verbs=strings(proof["runtime_repairs"].toArray());
                if (!verbs.isEmpty() && std::all_of(verbs.cbegin(),verbs.cend(),[&](const auto &v){ return allowed.contains(v); }))
                    addRuntimeRepairs(alternative,verbs);
                const auto recipeText=value(row,"recipe_json");
                if (!recipeText.isEmpty() && recipeText!="{}") {
                    const auto checked=validateRecipe(parseJson(recipeText.toUtf8()).toObject(),allowed);
                    if (checked.ok && !checked.recipe.isEmpty())
                        alternative["recipe"]=checked.recipe;
                }
                cached=proof;
                resolved=alternative;
                break;
            }
        }
        const auto failed=previousFailure(sha,requested,plan,window,!cached.isEmpty());
        const auto previousStage=value(failed,"stage");
        const bool retryTrial=!failed.isEmpty() && previousStage!="install" && !previousStage.startsWith("formal_");
        if (!failed.isEmpty()) {
            publish("input_required","retry",{{"field","retry"},{"previous",failed}});
            const auto decision=receive("input")["payload"].toObject()["retry"].toBool();
            publish("input_received","retry",{{"retry",decision}});
            if (!decision)
                throw Cancelled{};
        }
        const auto reuse = [&](const QJsonObject &evidence,int attempt) {
            publish("tool","reuse_trial",{{"architecture",plan["arch"]},{"attempt",attempt}});
            publish("evidence","trial",{{"reused",true},{"attempt",attempt},{"arch",plan["arch"]},{"report",evidence}});
            return evidence;
        };
        if (!cached.isEmpty() && !retryTrial) {
            plan=resolved;
            return reuse(cached,0);
        }
        // L2 fast path: same verified (arch, framework, installer) peer -> AI checks arch & dependency consistency to skip pre-install trial.
        if (!retryTrial) {
            const auto fw=value(plan,"framework");
            const auto arch=value(plan,"arch");
            const auto inst=value(plan,"installer");
            if (!fw.isEmpty() && fw!="unknown" && !arch.isEmpty() && arch!="unknown" && !inst.isEmpty()) {
                const auto peer=audit->one(
                    "SELECT sha256, md5, arch, framework, installer, win_version, recipe_json, analysis_json, result_json "
                    "FROM verified_installations "
                    "WHERE sha256<>? AND arch=? AND framework=? AND installer=? "
                    "AND (json_extract(result_json,'$.formal_launch_verified')=1 OR json_extract(result_json,'$.seed_verified')=1) "
                    "ORDER BY created_at DESC LIMIT 1",{sha,arch,fw,inst});
                if (!peer.isEmpty()) {
                    const auto peerAnalysis=parseJson(value(peer,"analysis_json").toUtf8()).toObject();
                    const auto peerProof=parseJson(value(peer,"result_json").toUtf8()).toObject();
                    const auto peerRecipeText=value(peer,"recipe_json");
                    const auto peerRecipe=(!peerRecipeText.isEmpty() && peerRecipeText!="{}")
                        ? parseJson(peerRecipeText.toUtf8()).toObject() : QJsonObject{};
                    const QJsonObject facts{
                        {"target_arch",arch},{"target_framework",fw},{"target_installer",inst},
                        {"target_imports",plan["imports"]},{"target_dependencies",plan["dependencies"]},
                        {"peer_sha256",peer["sha256"]},{"peer_arch",peer["arch"]},{"peer_framework",peer["framework"]},
                        {"peer_installer",peer["installer"]},{"peer_win_version",peer["win_version"]},
                        {"peer_dependencies",peerAnalysis["dependencies"].isArray()?peerAnalysis["dependencies"]:peerProof["runtime_repairs"]},
                        {"peer_imports",peerAnalysis["imports"]},{"peer_recipe",peerRecipe}
                    };
                    try {
                        const auto decision=choose("verify_peer_match",facts,QJsonArray{"skip_trial_reuse_peer","run_trial"});
                        if (value(decision,"action")=="skip_trial_reuse_peer") {
                            const auto allowed=allowedRuntimes();
                            if (!value(peer,"win_version").isEmpty())
                                plan["win_version"]=value(peer,"win_version");
                            const auto peerVerbs=strings(peerProof["runtime_repairs"].toArray());
                            if (!peerVerbs.isEmpty() && std::all_of(peerVerbs.cbegin(),peerVerbs.cend(),[&](const auto &v){ return allowed.contains(v); }))
                                addRuntimeRepairs(plan,peerVerbs);
                            if (!peerRecipe.isEmpty()) {
                                const auto checked=validateRecipe(peerRecipe,allowed);
                                if (checked.ok && !checked.recipe.isEmpty())
                                    plan["recipe"]=checked.recipe;
                            }
                            QJsonObject peerEvidence{
                                {"mode","main"},{"peer_verified_reuse",true},{"peer_sha256",peer["sha256"]},
                                {"verified_arch",plan["arch"]},{"verified_windows",plan["win_version"]},
                                {"verified_environment",signatureFor(plan)},{"requested_environment",requested}
                            };
                            publish("tool","reuse_peer_trial",{{"peer_sha256",peer["sha256"]},{"arch",arch},{"framework",fw}});
                            publish("evidence","trial",{{"reused",true},{"peer_reuse",true},{"attempt",0},{"arch",plan["arch"]},{"report",peerEvidence}});
                            return peerEvidence;
                        }
                    } catch (const Error &) {
                        // Model unavailable or declined peer shortcut: proceed cleanly with standard isolated trial.
                    }
                }
            }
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
                throw Error(QStringLiteral("请选择当前任务提供的试装方案。"),1,{{"reason","task_reply_mismatch"}});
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
            try {
                evidence=runLocalModelTrial(file,plan,wine,window,extension,
                                            snapshotDir.isValid()?snapshotDir.path():QString{},reuseNextSnapshot,
                                            acceptInstallerLicense);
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
            auto reason=trialFailure(evidence,value(plan,"name"));
            if (reason.isEmpty() && !targetProof(window,evidence) && (window==DetectService || window==DetectComponent))
                reason=QStringLiteral("expected_state_unverified");
            if (reason.isEmpty() && window==DetectLogin && evidence["mode"]!="login")
                reason=QStringLiteral("login_controls_unverified");
            if (window==DetectLogin && installerRequiresStartupLogin(sha)
                    && (reason=="login_required_main_window" || reason=="login_controls_unverified"))
                reason=QStringLiteral("startup_account_login_required");
            if (reason.isEmpty()) {
                if (detectsWindow(window))
                    verifyReadiness("verify_trial",evidence);
                choose("record",{{"window_observed",evidence["window_observed"]==true},
                                 {"component_verified",componentProof(evidence)},{"background_verified",backgroundProof(evidence)},{"console_verified",consoleProof(evidence)},{"architecture",plan["arch"]}});
                evidence["requested_environment"]=requested;
                // Keep provisional proof in this task until the separate local installation is verified.
                verifiedTrialEnvironment=signature;
                audit->query("DELETE FROM installation_failures WHERE sha256=? AND environment=? AND stage NOT LIKE 'formal_%'",
                             {sha,requested});
                return evidence;
            }
            if (reason=="wine_unimplemented_api" || value(evidence,"failure_owner")=="wine_code") {
                const auto api=value(evidence,"wine_missing_api");
                const auto knownBug=value(evidence,"known_wine_bug");
                auto message=trialFailureMessage(reason);
                if (!api.isEmpty())
                    message+=QStringLiteral("接口 %1。").arg(api);
                else if (!knownBug.isEmpty())
                    message+=QStringLiteral(" 已识别 Wine 已知缺陷 %1（%2!%3）。")
                        .arg(knownBug,value(evidence,"fault_module"),value(evidence,"fault_symbol"));
                QJsonObject decision{{"reason",reason},{"failure_owner","wine_code"},{"failure_stage",evidence["failure_stage"]},
                    {"message",message},{"action","stop_trial"},{"decision_source","local_evidence"},{"attempt",attempt},
                    {"wine_missing_api",api},{"known_wine_bug",knownBug},
                    {"fault_module",evidence["fault_module"]},{"fault_symbol",evidence["fault_symbol"]},
                    {"fault_offset",evidence["fault_offset"]},{"fixme_stubs",evidence["fixme_stubs"]},
                    {"installer_log_evidence",evidence["installer_log_evidence"]}};
                dialogue("diagnose_trial","user",compact(decision));
                publish("diagnosis","diagnose_trial",decision);
                throw Error(message,1,{{"reason",reason},{"failure_owner","wine_code"},{"known_wine_bug",knownBug}});
            }
            if (reason=="first_run_input_required" || reason=="startup_account_login_required") {
                const auto message=trialFailureMessage(reason);
                QJsonObject decision{{"reason",reason},{"failure_owner","user_configuration"},{"failure_stage",evidence["failure_stage"]},
                    {"message",message},{"action","await_user_configuration"},{"decision_source","local_evidence"},{"attempt",attempt},
                    {"install_observation",evidence["install_observation"]}};
                dialogue("diagnose_trial","user",compact(decision));
                publish("diagnosis","diagnose_trial",decision);
                throw Error(message,1,{{"reason",reason}});
            }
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
            const auto framework=classicFrameworkVersion(installerLog);
            const bool offlineNativeFramework=offlineRepairs.contains("dotnet48") || offlineRepairs.contains("dotnet40");
            QJsonArray actions;
            if (!offlineRepairs.isEmpty())
                actions.append("retry_cached_runtime");
            const bool failedFramework=reason=="runtime_setup" && current.contains("dotnet48")
                && detail.contains("dotnet",Qt::CaseInsensitive);
            const bool managedStartup=(reason=="missing_runtime" && missing.contains("mscoree.dll"))
                || ((reason=="application_exited" || reason=="launch_error_log") && evidence["entry_managed"]==true);
            const bool monoStore=installerLog["msi_mono_certificate_store_unimplemented"]==true;
            const bool offlineMono=canReinstall && !monoStore && !offlineNativeFramework && !framework.startsWith("4.8")
                && !current.contains("wine-mono")
                && (failedFramework || managedStartup || reason=="installer_framework_missing"
                    || reason=="installer_msi_framework_required")
                && !cachedWineMono(wine).isEmpty();
            if (offlineMono)
                actions.append("retry_cached_mono");
            const auto candidateRecipes=suggestFrameworkRecipes(value(plan,"framework"),reason,evidence,
                                                                value(plan,"win_version"),triedRecipes);
            if (!candidateRecipes.isEmpty() && attempt<MaxTotalAttempts)
                actions.append("apply_recipe");
            const bool canSatisfyAssemblySupport=offlineMono && reason=="installer_msi_framework_required"
                && (framework=="2.0" || framework=="4.0");
            const auto owner=reason=="first_run_vault_creation"?QStringLiteral("user_configuration"):
                (reason=="windows_developer_mode_required" || (reason=="installer_windows_version_rejected"
                    && installerLog["installer_required_windows"]=="win10"))?QStringLiteral("container_configuration"):
                reason=="installer_msi_summary_invalid"?QStringLiteral("vendor_package"):
                (reason=="missing_runtime" || reason=="windows_java_runtime_missing" || reason=="missing_font_family" || reason=="installer_msi_framework_required"
                    || reason=="installer_msi_dependency_required" || reason=="local_packages_directory_missing"
                    || reason=="first_run_executable_required" || reason=="plugin_host_unavailable" || reason=="plugin_registration_unverified"
                    || (reason=="installer_host_application_required" && evidence["host_requirement"].isObject())
                    || reason=="webview2_runtime_candidate" || reason=="webview2_runtime_missing" || reason=="installer_framework_missing" || reason=="dotnet_host_missing" || reason=="installer_dotnet_download_failed"
                    || reason=="shader_compiler_resource_array" || reason=="installer_payload_unavailable")
                    ?QStringLiteral("container_dependency"):QStringLiteral("unknown");
            const bool timedOut=reason=="window_timeout" || reason=="installer_timeout";
            const bool canExtend=timedOut && extension==TrialExtension::None && canReinstall;
            if (canExtend)
                actions.append("retry_timeout");
            // NSIS uses exit code 2 for script aborts, including Win10 version checks or choices unavailable in silent mode.
            const bool abortedNsis=reason=="installer_failed" && plan["installer"]=="nsis" && evidence["exit_code"]==2;
            const bool nsisWin10First=abortedNsis && plan["win_version"]=="win7" && canReinstall;
            if (nsisWin10First)
                actions.append("retry_win10");
            const bool offerWizard=reason=="interactive_installer_window" || reason=="installer_license_required"
                || reason=="installer_prerequisite_unidentified"
                || reason=="installer_user_input_required" || abortedNsis
                || (reason=="installer_timeout" && plan["kind"]=="installer" && !canExtend);
            if (offerWizard)
                actions.append("open_interactive");
            if (canReinstall) {
                if (reason=="no_program_entry" && canTryX64 && plan["arch"]=="x86" && !wineRuntimeWow64())
                    actions.append("retry_x64");
                if (reason=="window_title_mismatch" && acceptanceTarget=="named_window" && !titles.isEmpty())
                    actions.append("confirm_window_title");
                const bool previousFrameworkRepair=reason=="installer_msi_framework_required" && current.contains("wine-mono");
                if (!nsisWin10First && plan["win_version"]=="win7" && (previousFrameworkRepair
                        || QStringList{"installer_failed","installer_timeout","installer_msi_windows_required","installer_windows_version_rejected","no_program_entry","window_timeout","application_error_window",
                                       "application_exited","launch_error_log","blank_window","startup_access_violation"}.contains(reason)))
                    actions.append("retry_win10");
            }
            if (!canSatisfyAssemblySupport && offlineRepairs.isEmpty())
                actions.append("stop_trial");
            auto message=trialFailureMessage(reason);
            const auto pluginHost=evidence["host_requirement"].toObject();
            if (!pluginHost.isEmpty())
                message+=QStringLiteral(" 已核对的宿主为 %1 %2（%3，最低 Windows 设置 %4）。")
                    .arg(value(evidence,"required_host_application"),value(pluginHost,"version"),
                         value(pluginHost,"arch"),value(pluginHost,"minimum_windows"));
            const auto archive=value(installerLog,"installer_payload_filename");
            if (reason=="installer_payload_unavailable" && !archive.isEmpty())
                message+=QStringLiteral(" 所需文件为 %1。").arg(archive);
            if (reason=="application_exited" && evidence["launch_exit_code"].isDouble()) {
                message=QStringLiteral("安装后的程序在显示目标窗口前退出，启动退出码 %1。")
                    .arg(evidence["launch_exit_code"].toInt());
                const auto observedExceptions=strings(evidence["startup_exception_codes"].toArray());
                if (!observedExceptions.isEmpty())
                    message+=QStringLiteral("Wine 启动日志记录异常码 %1。").arg(observedExceptions.join(QStringLiteral("、")));
            }
            if (installerLog["wine_powershell_stub_observed"]==true)
                message+=QStringLiteral(" 安装日志观察到 Wine PowerShell 桩实现，可能影响安装；请核对所需运行时，尚不能确定其为失败原因。 ");
            if (!dotnetHost.isEmpty())
                message+=QStringLiteral("应用宿主版本 %1，架构 %2。")
                    .arg(value(dotnetHost,"version"),value(dotnetHost,"arch"));
            if (reason=="runtime_setup" && (detail.contains("unable to resolve host",Qt::CaseInsensitive)
                    || detail.contains("read-only file system",Qt::CaseInsensitive)))
                message+=QStringLiteral("隔离环境未找到所需的离线运行库包。");
            const auto declaredHost=value(installerLog,"msi_declared_host_candidate");
            if (!declaredHost.isEmpty())
                message+=QStringLiteral("安装包属性声明可能需要宿主 %1（最低 %2，入口 %3）；请核实宿主版本和位宽。")
                    .arg(declaredHost,value(installerLog,"msi_declared_host_minimum"),value(installerLog,"msi_declared_host_executable"));
            const auto installerCodes=strings(installerLog["error_codes"].toArray());
            const auto msiAction=value(installerLog,"msi_failed_action");
            if (!installerCodes.isEmpty() && (reason=="installer_failed" || reason=="installer_network_unresolved"))
                message+=QStringLiteral("安装日志错误码 %1。").arg(installerCodes.join(", "));
            if (reason=="installer_failed" && !msiAction.isEmpty())
                message+=QStringLiteral("Windows Installer 操作 %1 返回 %2。").arg(msiAction)
                    .arg(installerLog["msi_action_result"].toInt());
            if (reason=="installer_failed" && installerLog.contains("msi_custom_action"))
                message+=QStringLiteral("详细 MSI 日志中的失败自定义操作为 %1，HRESULT 为 %2。")
                    .arg(value(installerLog,"msi_custom_action"),value(installerLog,"msi_custom_action_hresult"));
            if (reason=="installer_failed" && installerLog.contains("msi_custom_action_exception"))
                message+=QStringLiteral("安装中止前，自定义操作入口 %1 记录异常 %2。")
                    .arg(value(installerLog,"msi_custom_action_entry"),value(installerLog,"msi_custom_action_exception"));
            if (reason=="installer_host_application_required" && installerLog["required_host_application"]=="Internet Explorer")
                message+=QStringLiteral("安装器提示需 Internet Explorer %1 或更高版本。")
                    .arg(installerLog["installer_host_minimum_version"].toInt());
            if (reason=="installer_failed" && installerLog.contains("burn_apply_hresult")) {
                message+=QStringLiteral("引导器应用结果 %1。").arg(value(installerLog,"burn_apply_hresult"));
                if (installerLog.contains("burn_failed_package"))
                    message+=QStringLiteral("同一错误来自子包 %1。").arg(value(installerLog,"burn_failed_package"));
            }
            if (reason=="installer_failed" && installerLog.contains("msi_service_result")) {
                const auto service=value(installerLog,"msi_failed_service");
                const auto code=installerLog["msi_service_result"].toInt();
                message+=service.isEmpty() ? QStringLiteral("服务启动错误码 %1。").arg(code)
                    : QStringLiteral("服务 %1 启动失败，错误码 %2。").arg(service).arg(code);
            }
            QJsonObject facts{{"reason",reason},{"failure_stage",evidence["failure_stage"]},{"failure_owner",owner},
                {"architecture",plan["arch"]},{"installer",plan["installer"]},{"framework",plan["framework"]},
                {"attempt",attempt},{"attempt_limit",MaxTotalAttempts},{"install_attempts",installAttempts},
                {"snapshot_available",snapshotReady},{"candidate_recipes",candidateRecipes},
                {"fault_module",evidence["fault_module"]},{"fault_symbol",evidence["fault_symbol"]},
                {"fault_offset",evidence["fault_offset"]},{"fixme_stubs",evidence["fixme_stubs"]},
                {"installer_execution",evidence["installer_execution"]},
                {"install_observation",evidence["install_observation"]},
                {"installer_timeout_seconds",evidence["installer_timeout_seconds"]},{"startup_timeout_seconds",evidence["startup_timeout_seconds"]},
                {"installer_exit_code",evidence["exit_code"]},{"installer_native_exit_code",evidence["installer_native_exit_code"]},
                {"launch_exit_code",evidence["launch_exit_code"]},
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
                // Continue only with the recovery already justified by local evidence.
                const auto safe=actions.first().toString();
                const bool confirmedWin10=safe=="retry_win10" && ((reason=="installer_windows_version_rejected"
                    && installerLog["installer_required_windows"]=="win10") || nsisWin10First);
                const bool safeSnapshotRecipe=safe=="apply_recipe" && snapshotReady && !candidateRecipes.isEmpty()
                    && !recipeRequiresReinstall(plan["recipe"].toObject(),candidateRecipes.first().toObject()["recipe"].toObject());
                const bool safeWin10Recipe=safe=="apply_recipe" && canReinstall && !candidateRecipes.isEmpty()
                    && value(candidateRecipes.first().toObject(),"id")=="switch_win10";
                if (!confirmedWin10 && !safeSnapshotRecipe && !safeWin10Recipe && !QStringList{"retry_cached_runtime","retry_cached_mono","retry_timeout","open_interactive"}.contains(safe)) {
                    publish("diagnosis","diagnose_trial",{{"reason",reason},{"message",message},{"action","model_unavailable"},
                        {"failure_stage",evidence["failure_stage"]},{"installer_log_evidence",installerLog},
                        {"launch_exit_code",evidence["launch_exit_code"]},{"startup_exception_codes",evidence["startup_exception_codes"]}});
                    throw Error(message+QStringLiteral(" AI 未能给出有效的处理决定。"),1,{{"reason",reason}});
                }
                action=safe;
                if (safeSnapshotRecipe || safeWin10Recipe)
                    chosenRecipe=candidateRecipes.first().toObject()["recipe"].toObject();
                decisionSource="local_evidence";
                dialogue("diagnose_trial","user",compact(QJsonObject{{"decision_source",decisionSource},
                    {"action",action},{"attempt",attempt},{"reason",reason}}));
                publish("tool","diagnose_trial",{{"action",action},{"decision_source",decisionSource}});
            }
            publish("diagnosis","diagnose_trial",{{"reason",reason},{"failure_stage",evidence["failure_stage"]},{"failure_owner",owner},
                {"message",message},{"action",action},{"decision_source",decisionSource},{"attempt",attempt},
                {"installer_execution",evidence["installer_execution"]},
                {"installer_native_exit_code",evidence["installer_native_exit_code"]},
                {"launch_exit_code",evidence["launch_exit_code"]},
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
                    {"message",QStringLiteral("请从观察到的窗口中确认实际的登录窗口标题。")}});
                const auto corrected=requestedTitle(receive("input")["payload"].toObject()["ready_window"]);
                if (corrected.isEmpty() || detectsWindow(corrected) || corrected==window || !titles.contains(corrected))
                    throw Error(QStringLiteral("请从本次观察到的窗口中选择新的目标标题，然后重试。"),1,{{"reason","window_title_mismatch"}});
                window=corrected;
                publish("input_received","trial",{{"ready_window",window}});
            } else if (action=="apply_recipe") {
                if (chosenRecipe.isEmpty() && !candidateRecipes.isEmpty())
                    chosenRecipe=candidateRecipes.first().toObject()["recipe"].toObject();
                const auto checked=validateRecipe(chosenRecipe,allowedRuntimes());
                if (!checked.ok)
                    throw Error(QStringLiteral("AI 提出的修复配方未通过白名单校验。"),1,{{"reason","model_invalid_action"}});
                const auto previousRecipe=plan["recipe"].toObject();
                const auto nextRecipe=mergeRecipes(previousRecipe,checked.recipe);
                const auto fp=recipeFingerprint(nextRecipe);
                if (fp.isEmpty() || triedRecipes.contains(fp))
                    throw Error(message,1,{{"reason",reason}});
                triedRecipes.append(fp);
                const bool needsReinstall=recipeRequiresReinstall(previousRecipe,nextRecipe);
                if (needsReinstall) {
                    if (installAttempts>=MaxInstallAttempts)
                        throw Error(QStringLiteral("已达到隔离试装次数上限。"),1,{{"reason","retry_limit"}});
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
                throw Error(message,1,{{"reason",reason}});
            }
        }
        throw Error(QStringLiteral("已达到隔离试装次数上限。"),1,{{"reason","retry_limit"}});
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
        const auto response=frame(input);
        taskCancellationPoint();
        if (response.isEmpty() || (response["type"]=="cancel" && response["task_id"]==job))
            throw Cancelled{};
        if (response["type"]!=type || response["task_id"]!=job || !response["payload"].isObject())
            throw Error(QStringLiteral("任务回复类型或任务编号不匹配。"),1,{{"reason","task_reply_mismatch"}});
        return response;
    }

    QJsonObject choose(const QString &tool, const QJsonObject &facts = {},QJsonArray allowed = {})
    {
        taskCancellationPoint();
        if (allowed.isEmpty())
            allowed.append(tool);
        allowed.append("cancel");
        publish("progress",tool,{{"status","awaiting_model"}});
        QJsonObject turn{{"stage",tool},{"acceptance_target",acceptanceTarget},{"allowed_actions",allowed},{"evidence",facts}};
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
            throw Error(QStringLiteral("AI 返回了当前阶段不可用的工具。"),1,{{"reason","model_invalid_action"}});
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

int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output)
{
    return Session(paths,input,output).run();
}

}
