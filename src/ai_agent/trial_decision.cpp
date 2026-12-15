#include "taskstream.h"
#include "analysis.h"
#include "failuretaxonomy.h"
#include "readiness.h"
#include "trialrules.h"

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

} // namespace ExeHarbor
