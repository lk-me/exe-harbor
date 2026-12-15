#include "trialrules.h"
#include "analysis.h"
#include "readiness.h"

#include <QSet>
#include <QVector>
#include <algorithm>

namespace ExeHarbor {

namespace {

constexpr int MaxPredicateDepth = 16;

const QSet<QString> &allowedTrialActionNames()
{
    static const QSet<QString> actions{
        QStringLiteral("retry_cached_runtime"),
        QStringLiteral("retry_cached_mono"),
        QStringLiteral("apply_recipe"),
        QStringLiteral("retry_timeout"),
        QStringLiteral("retry_win10"),
        QStringLiteral("open_interactive"),
        QStringLiteral("retry_x64"),
        QStringLiteral("confirm_window_title"),
        QStringLiteral("stop_trial"),
        QStringLiteral("await_user_configuration")
    };
    return actions;
}

const QSet<QString> &allowedComparatorKeys()
{
    static const QSet<QString> ops{
        QStringLiteral("eq"),
        QStringLiteral("neq"),
        QStringLiteral("in"),
        QStringLiteral("not_in"),
        QStringLiteral("contains"),
        QStringLiteral("contains_ci"),
        QStringLiteral("not_contains"),
        QStringLiteral("truthy"),
        QStringLiteral("falsy")
    };
    return ops;
}

bool isValueTruthy(const QJsonValue &v)
{
    if (v.isUndefined() || v.isNull())
        return false;
    if (v.isBool())
        return v.toBool();
    if (v.isDouble())
        return v.toDouble() != 0.0;
    if (v.isString())
        return !v.toString().isEmpty();
    if (v.isArray())
        return !v.toArray().isEmpty();
    if (v.isObject())
        return !v.toObject().isEmpty();
    return false;
}

bool jsonValuesEqual(const QJsonValue &a, const QJsonValue &b)
{
    if (a.type() == b.type())
        return a == b;
    if (a.isDouble() && b.isDouble())
        return a.toDouble() == b.toDouble();
    return false;
}

bool arrayContainsValue(const QJsonArray &arr, const QJsonValue &needle, bool caseInsensitive)
{
    for (const auto &item : arr) {
        if (caseInsensitive && item.isString() && needle.isString()) {
            if (item.toString().compare(needle.toString(), Qt::CaseInsensitive) == 0)
                return true;
        } else if (jsonValuesEqual(item, needle)) {
            return true;
        }
    }
    return false;
}

bool valueContains(const QJsonValue &fieldVal, const QJsonValue &needle, bool caseInsensitive)
{
    if (fieldVal.isArray())
        return arrayContainsValue(fieldVal.toArray(), needle, caseInsensitive);
    if (fieldVal.isString() && needle.isString()) {
        const QString hay = fieldVal.toString();
        const QString sub = needle.toString();
        return !sub.isEmpty() && hay.contains(sub, caseInsensitive ? Qt::CaseInsensitive : Qt::CaseSensitive);
    }
    return false;
}

void validatePredicateAst(const QJsonValue &val, const QJsonObject &macros, const QString &path,
                          QSet<QString> &visitingMacros, QStringList &errors, int depth)
{
    if (depth > MaxPredicateDepth) {
        errors.append(QStringLiteral("%1: predicate depth exceeds %2").arg(path).arg(MaxPredicateDepth));
        return;
    }
    if (!val.isObject()) {
        errors.append(QStringLiteral("%1: predicate must be a JSON object").arg(path));
        return;
    }
    const QJsonObject obj = val.toObject();
    if (obj.isEmpty()) {
        errors.append(QStringLiteral("%1: empty predicate object").arg(path));
        return;
    }

    if (obj.contains(QStringLiteral("all"))) {
        if (obj.size() != 1 || !obj.value(QStringLiteral("all")).isArray()
                || obj.value(QStringLiteral("all")).toArray().isEmpty()) {
            errors.append(QStringLiteral("%1: 'all' must be the sole key with a non-empty array").arg(path));
            return;
        }
        const auto arr = obj.value(QStringLiteral("all")).toArray();
        for (int i = 0; i < arr.size(); ++i)
            validatePredicateAst(arr.at(i), macros, QStringLiteral("%1.all[%2]").arg(path).arg(i), visitingMacros, errors, depth + 1);
        return;
    }
    if (obj.contains(QStringLiteral("any"))) {
        if (obj.size() != 1 || !obj.value(QStringLiteral("any")).isArray()
                || obj.value(QStringLiteral("any")).toArray().isEmpty()) {
            errors.append(QStringLiteral("%1: 'any' must be the sole key with a non-empty array").arg(path));
            return;
        }
        const auto arr = obj.value(QStringLiteral("any")).toArray();
        for (int i = 0; i < arr.size(); ++i)
            validatePredicateAst(arr.at(i), macros, QStringLiteral("%1.any[%2]").arg(path).arg(i), visitingMacros, errors, depth + 1);
        return;
    }
    if (obj.contains(QStringLiteral("not"))) {
        if (obj.size() != 1 || !obj.value(QStringLiteral("not")).isObject()) {
            errors.append(QStringLiteral("%1: 'not' must be the sole key with a predicate object").arg(path));
            return;
        }
        validatePredicateAst(obj.value(QStringLiteral("not")), macros, path + QStringLiteral(".not"), visitingMacros, errors, depth + 1);
        return;
    }
    if (obj.contains(QStringLiteral("ref"))) {
        if (obj.size() != 1 || !obj.value(QStringLiteral("ref")).isString()
                || obj.value(QStringLiteral("ref")).toString().trimmed().isEmpty()) {
            errors.append(QStringLiteral("%1: 'ref' must be the sole key with a non-empty macro name").arg(path));
            return;
        }
        const QString name = obj.value(QStringLiteral("ref")).toString();
        if (!macros.contains(name)) {
            errors.append(QStringLiteral("%1: unknown macro ref '%2'").arg(path, name));
            return;
        }
        if (visitingMacros.contains(name)) {
            errors.append(QStringLiteral("%1: cyclic macro ref '%2'").arg(path, name));
            return;
        }
        visitingMacros.insert(name);
        validatePredicateAst(macros.value(name), macros, path + QStringLiteral("->") + name, visitingMacros, errors, depth + 1);
        visitingMacros.remove(name);
        return;
    }

    if (!obj.contains(QStringLiteral("field")) || !obj.value(QStringLiteral("field")).isString()
            || obj.value(QStringLiteral("field")).toString().trimmed().isEmpty()) {
        errors.append(QStringLiteral("%1: leaf predicate requires non-empty string 'field'").arg(path));
        return;
    }
    if (obj.size() != 2) {
        errors.append(QStringLiteral("%1: leaf predicate must have exactly 'field' and one comparator").arg(path));
        return;
    }
    QString op;
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        if (it.key() != QStringLiteral("field"))
            op = it.key();
    }
    if (!allowedComparatorKeys().contains(op)) {
        errors.append(QStringLiteral("%1: unknown comparator '%2'").arg(path, op));
        return;
    }
    const QJsonValue opVal = obj.value(op);
    if ((op == QStringLiteral("in") || op == QStringLiteral("not_in")) && !opVal.isArray())
        errors.append(QStringLiteral("%1: comparator '%2' requires an array").arg(path, op));
    if ((op == QStringLiteral("truthy") || op == QStringLiteral("falsy")) && !opVal.isBool())
        errors.append(QStringLiteral("%1: comparator '%2' requires a boolean").arg(path, op));
}

struct CompiledEarlyStopRule {
    QString id;
    int priority = 0;
    int index = 0;
    QJsonObject when;
    QString earlyAction;
    QString failureOwner;
    QString localFallbackAction;
};

struct CompiledOwnerRule {
    QString id;
    int priority = 0;
    int index = 0;
    QJsonObject when;
    QString owner;
};

struct CompiledRecipeRule {
    QString id;
    int priority = 0;
    int index = 0;
    QString summary;
    QJsonObject when;
    QJsonObject canonicalRecipe;
    QString fingerprint;
};

struct CompiledActionRule {
    QString id;
    int priority = 0;
    int index = 0;
    QJsonObject when;
    QString action;
    QStringList setFlags;
};

struct CompiledFallbackRule {
    QString id;
    int priority = 0;
    int index = 0;
    QJsonObject when;
    QString fallbackAction;
    bool useFirstRecipe = false;
};

struct CompiledTrialRules {
    int revision = 1;
    QJsonObject raw;
    QJsonObject macros;
    QVector<CompiledEarlyStopRule> earlyStopRules;
    QVector<CompiledOwnerRule> ownerRules;
    QVector<CompiledRecipeRule> recipeRules;
    QVector<CompiledActionRule> actionRules;
    QVector<CompiledFallbackRule> fallbackRules;
};

template <typename T>
void sortByPriority(QVector<T> &rules)
{
    std::sort(rules.begin(), rules.end(), [](const T &a, const T &b) {
        if (a.priority != b.priority)
            return a.priority < b.priority;
        return a.index < b.index;
    });
}

CompiledTrialRules compileTrialRules(const QJsonObject &doc, const QSet<QString> &allowedRuntimesSet)
{
    const auto validation = validateTrialRules(doc, allowedRuntimesSet);
    if (!validation.ok)
        throw Error(QStringLiteral("声明式试装规则表校验失败：%1").arg(validation.errors.join(QStringLiteral("; "))));

    CompiledTrialRules compiled;
    compiled.raw = doc;
    compiled.revision = doc.value(QStringLiteral("rules_revision")).toInt(1);
    compiled.macros = doc.value(QStringLiteral("macros")).toObject();

    int idx = 0;
    for (const auto &item : doc.value(QStringLiteral("early_stop_rules")).toArray()) {
        const auto obj = item.toObject();
        CompiledEarlyStopRule r;
        r.id = value(obj, "id");
        r.priority = obj.value(QStringLiteral("priority")).toInt();
        r.index = idx++;
        r.when = obj.value(QStringLiteral("when")).toObject();
        r.earlyAction = value(obj, "early_action");
        r.failureOwner = value(obj, "failure_owner");
        r.localFallbackAction = value(obj, "local_fallback_action");
        compiled.earlyStopRules.append(r);
    }
    sortByPriority(compiled.earlyStopRules);

    idx = 0;
    for (const auto &item : doc.value(QStringLiteral("owner_rules")).toArray()) {
        const auto obj = item.toObject();
        CompiledOwnerRule r;
        r.id = value(obj, "id");
        r.priority = obj.value(QStringLiteral("priority")).toInt();
        r.index = idx++;
        r.when = obj.value(QStringLiteral("when")).toObject();
        r.owner = value(obj, "owner");
        compiled.ownerRules.append(r);
    }
    sortByPriority(compiled.ownerRules);

    idx = 0;
    for (const auto &item : doc.value(QStringLiteral("recipe_rules")).toArray()) {
        const auto obj = item.toObject();
        const auto checked = validateRecipe(obj.value(QStringLiteral("recipe")).toObject(), allowedRuntimesSet);
        CompiledRecipeRule r;
        r.id = value(obj, "id");
        r.priority = obj.value(QStringLiteral("priority")).toInt();
        r.index = idx++;
        r.summary = value(obj, "summary");
        r.when = obj.value(QStringLiteral("when")).toObject();
        r.canonicalRecipe = checked.recipe;
        r.fingerprint = recipeFingerprint(checked.recipe);
        compiled.recipeRules.append(r);
    }
    sortByPriority(compiled.recipeRules);

    idx = 0;
    for (const auto &item : doc.value(QStringLiteral("action_rules")).toArray()) {
        const auto obj = item.toObject();
        CompiledActionRule r;
        r.id = value(obj, "id");
        r.priority = obj.value(QStringLiteral("priority")).toInt();
        r.index = idx++;
        r.when = obj.value(QStringLiteral("when")).toObject();
        r.action = value(obj, "action");
        r.setFlags = strings(obj.value(QStringLiteral("set_flags")).toArray());
        compiled.actionRules.append(r);
    }
    sortByPriority(compiled.actionRules);

    idx = 0;
    for (const auto &item : doc.value(QStringLiteral("fallback_rules")).toArray()) {
        const auto obj = item.toObject();
        CompiledFallbackRule r;
        r.id = value(obj, "id");
        r.priority = obj.value(QStringLiteral("priority")).toInt();
        r.index = idx++;
        r.when = obj.value(QStringLiteral("when")).toObject();
        r.fallbackAction = value(obj, "fallback_action");
        r.useFirstRecipe = obj.value(QStringLiteral("use_first_recipe")).toBool();
        compiled.fallbackRules.append(r);
    }
    sortByPriority(compiled.fallbackRules);

    return compiled;
}

const CompiledTrialRules &embeddedCompiledRules()
{
    static const CompiledTrialRules cached = []() {
        const auto raw = parseJson(readFile(QStringLiteral(":/exeharbor/trial-rules.json"))).toObject();
        return compileTrialRules(raw, allowedRuntimes());
    }();
    return cached;
}

QJsonArray evaluateCompiledRecipeRules(const CompiledTrialRules &compiled,
                                       const QString &framework, const QString &reason,
                                       const QJsonObject &evidence, const QString &currentWinVersion,
                                       const QStringList &triedFingerprints,
                                       const QHash<QString, RecipeEffectiveness> &stats)
{
    bool webviewObserved = evidence.value(QStringLiteral("webview2_process_observed")) == true;
    if (!webviewObserved) {
        const auto repairs = strings(evidence.value(QStringLiteral("runtime_repairs")).toArray());
        if (repairs.contains(QStringLiteral("webview2"), Qt::CaseInsensitive))
            webviewObserved = true;
    }
    if (!webviewObserved) {
        const auto logTail = value(evidence, "launch_log_tail");
        if (logTail.contains(QStringLiteral("EBWebView"), Qt::CaseInsensitive)
                || logTail.contains(QStringLiteral("msedgewebview2"), Qt::CaseInsensitive)
                || logTail.contains(QStringLiteral("WebView2"), Qt::CaseInsensitive))
            webviewObserved = true;
    }
    bool electronObserved = evidence.value(QStringLiteral("electron_observed")) == true;
    bool qtObserved = evidence.value(QStringLiteral("qt_observed")) == true;
    const auto addedPaths = strings(evidence.value(QStringLiteral("diff")).toObject().value(QStringLiteral("added")).toArray());
    if (!webviewObserved || !electronObserved || !qtObserved) {
        for (const auto &path : addedPaths) {
            if (!webviewObserved && (path.contains(QStringLiteral("EBWebView"), Qt::CaseInsensitive)
                    || path.contains(QStringLiteral("WebView2Loader"), Qt::CaseInsensitive)))
                webviewObserved = true;
            if (!electronObserved && (path.endsWith(QStringLiteral("app.asar"), Qt::CaseInsensitive)
                    || path.contains(QStringLiteral("LICENSE.electron.txt"), Qt::CaseInsensitive)
                    || path.contains(QStringLiteral("chrome_100_percent.pak"), Qt::CaseInsensitive)
                    || path.contains(QStringLiteral("v8_context_snapshot.bin"), Qt::CaseInsensitive)
                    || path.endsWith(QStringLiteral("libcef.dll"), Qt::CaseInsensitive)))
                electronObserved = true;
            if (!qtObserved && (path.endsWith(QStringLiteral("qwindows.dll"), Qt::CaseInsensitive)
                    || path.endsWith(QStringLiteral("Qt5Core.dll"), Qt::CaseInsensitive)
                    || path.endsWith(QStringLiteral("Qt6Core.dll"), Qt::CaseInsensitive)))
                qtObserved = true;
        }
    }
    if (!electronObserved) {
        const auto logTail = value(evidence, "launch_log_tail");
        if (logTail.contains(QStringLiteral("DevTools listening on"), Qt::CaseInsensitive)
                || logTail.contains(QStringLiteral("libcef"), Qt::CaseInsensitive)
                || logTail.contains(QStringLiteral("electron"), Qt::CaseInsensitive))
            electronObserved = true;
    }
    const QJsonObject facts{
        {QStringLiteral("framework"), framework},
        {QStringLiteral("installer"), value(evidence, "installer")},
        {QStringLiteral("exit_code"), evidence.value(QStringLiteral("exit_code")).toInt(-1)},
        {QStringLiteral("nsis_crc_mismatch"), evidence.value(QStringLiteral("nsis_crc_mismatch")) == true},
        {QStringLiteral("reason"), reason},
        {QStringLiteral("win_version"), currentWinVersion},
        {QStringLiteral("webview2_process_observed"), webviewObserved},
        {QStringLiteral("electron_observed"), electronObserved},
        {QStringLiteral("qt_observed"), qtObserved},
        {QStringLiteral("startup_exception_codes"), evidence.value(QStringLiteral("startup_exception_codes")).toArray()}
    };

    QJsonArray candidates;
    QSet<QString> seenFingerprints;
    for (const auto &rule : compiled.recipeRules) {
        if (rule.fingerprint.isEmpty() || triedFingerprints.contains(rule.fingerprint)
                || seenFingerprints.contains(rule.fingerprint))
            continue;
        if (!evaluateRulePredicate(rule.when, facts, compiled.macros))
            continue;
        seenFingerprints.insert(rule.fingerprint);
        candidates.append(QJsonObject{
            {QStringLiteral("id"), rule.id},
            {QStringLiteral("summary"), rule.summary},
            {QStringLiteral("fingerprint"), rule.fingerprint},
            {QStringLiteral("recipe"), rule.canonicalRecipe}
        });
    }
    return rankCandidateRecipes(candidates, stats);
}

TrialActionDecision evaluateCompiledActionRules(const CompiledTrialRules &compiled,
                                                const TrialActionInput &input)
{
    TrialActionDecision out;
    const auto &reason = input.reason;
    if (reason.isEmpty())
        return out;

    const auto &evidence = input.evidence;
    const auto &plan = input.plan;
    const auto installerLog = evidence.value(QStringLiteral("installer_log_evidence")).toObject();

    QJsonObject facts{
        {QStringLiteral("reason"), reason},
        {QStringLiteral("evidence_failure_owner"), value(evidence, "failure_owner")},
        {QStringLiteral("detail"), value(evidence, "detail")},
        {QStringLiteral("missing_dlls"), evidence.value(QStringLiteral("missing_dlls")).toArray()},
        {QStringLiteral("entry_managed"), evidence.value(QStringLiteral("entry_managed")) == true},
        {QStringLiteral("has_host_requirement"), evidence.value(QStringLiteral("host_requirement")).isObject()},
        {QStringLiteral("exit_code"), evidence.value(QStringLiteral("exit_code")).toInt(-1)},
        {QStringLiteral("nsis_crc_mismatch"),
         evidence.value(QStringLiteral("nsis_crc_mismatch")) == true
             || plan.value(QStringLiteral("nsis_crc_mismatch")) == true},
        {QStringLiteral("installer_required_windows"), value(installerLog, "installer_required_windows")},
        {QStringLiteral("mono_store"), installerLog.value(QStringLiteral("msi_mono_certificate_store_unimplemented")) == true},
        {QStringLiteral("classic_framework"), classicFrameworkVersion(installerLog)},
        {QStringLiteral("installer"), value(plan, "installer")},
        {QStringLiteral("framework"), value(plan, "framework")},
        {QStringLiteral("kind"), value(plan, "kind")},
        {QStringLiteral("arch"), value(plan, "arch")},
        {QStringLiteral("win_version"), value(plan, "win_version")},
        {QStringLiteral("current_verbs"), jsonArray(input.currentVerbs)},
        {QStringLiteral("offline_repairs"), jsonArray(input.offlineRepairs)},
        {QStringLiteral("has_offline_repairs"), !input.offlineRepairs.isEmpty()},
        {QStringLiteral("acceptance_target"), input.acceptanceTarget},
        {QStringLiteral("has_titles"), !input.titles.isEmpty()},
        {QStringLiteral("can_reinstall"), input.canReinstall},
        {QStringLiteral("can_attempt_more"), input.canAttemptMore},
        {QStringLiteral("extension_used"), input.extensionUsed},
        {QStringLiteral("cached_wine_mono_available"), input.cachedWineMonoAvailable},
        {QStringLiteral("can_try_x64"), input.canTryX64},
        {QStringLiteral("wine_wow64"), input.wineWow64},
        {QStringLiteral("snapshot_ready"), input.snapshotReady}
    };

    // 1. Early-stop rules short-circuit before recipe or retry evaluation.
    for (const auto &rule : compiled.earlyStopRules) {
        if (evaluateRulePredicate(rule.when, facts, compiled.macros)) {
            out.earlyStop = true;
            out.earlyAction = rule.earlyAction;
            out.failureOwner = rule.failureOwner;
            out.actions = QJsonArray{rule.earlyAction};
            out.localFallbackAction = rule.localFallbackAction;
            out.matchedRuleIds.append(rule.id);
            return out;
        }
    }

    // 2. Evaluate declarative recipe rules + empirical ranking (Step 4.3).
    QJsonObject recipeEvidence = evidence;
    if (!recipeEvidence.contains(QStringLiteral("installer")))
        recipeEvidence.insert(QStringLiteral("installer"), value(plan, "installer"));
    if (recipeEvidence.value(QStringLiteral("nsis_crc_mismatch")) != true
            && plan.value(QStringLiteral("nsis_crc_mismatch")) == true)
        recipeEvidence.insert(QStringLiteral("nsis_crc_mismatch"), true);
    if (recipeEvidence.value(QStringLiteral("webview2_process_observed")) != true
            && input.currentVerbs.contains(QStringLiteral("webview2"), Qt::CaseInsensitive))
        recipeEvidence.insert(QStringLiteral("webview2_process_observed"), true);
    out.candidateRecipes = evaluateCompiledRecipeRules(
        compiled, value(plan, "framework"), reason, recipeEvidence,
        value(plan, "win_version"), input.triedRecipes, input.recipeStats);
    facts.insert(QStringLiteral("has_candidate_recipes"), !out.candidateRecipes.isEmpty());

    // 3. Evaluate failure ownership rules (first match wins, default "unknown").
    out.failureOwner = QStringLiteral("unknown");
    for (const auto &rule : compiled.ownerRules) {
        if (evaluateRulePredicate(rule.when, facts, compiled.macros)) {
            out.failureOwner = rule.owner;
            out.matchedRuleIds.append(rule.id);
            break;
        }
    }

    // 4. Evaluate ordered action & derived-flag rules.
    QSet<QString> emittedActions;
    for (const auto &rule : compiled.actionRules) {
        if (!evaluateRulePredicate(rule.when, facts, compiled.macros))
            continue;
        out.matchedRuleIds.append(rule.id);
        for (const auto &flag : rule.setFlags) {
            facts.insert(QStringLiteral("flag_") + flag, true);
            if (flag == QStringLiteral("offline_mono"))
                out.offlineMono = true;
            else if (flag == QStringLiteral("can_satisfy_assembly_support"))
                out.canSatisfyAssemblySupport = true;
            else if (flag == QStringLiteral("can_extend"))
                out.canExtend = true;
            else if (flag == QStringLiteral("nsis_win10_first"))
                out.nsisWin10First = true;
            else if (flag == QStringLiteral("offer_wizard"))
                out.offerWizard = true;
        }
        if (!rule.action.isEmpty() && !emittedActions.contains(rule.action)) {
            emittedActions.insert(rule.action);
            out.actions.append(rule.action);
        }
    }

    // 5. Evaluate local fallback safety rules against the highest-priority action.
    if (!out.actions.isEmpty()) {
        const QString firstAction = out.actions.first().toString();
        facts.insert(QStringLiteral("first_action"), firstAction);
        const QJsonObject firstCand = out.candidateRecipes.isEmpty()
            ? QJsonObject{} : out.candidateRecipes.first().toObject();
        const QJsonObject firstRecipe = firstCand.value(QStringLiteral("recipe")).toObject();
        facts.insert(QStringLiteral("first_recipe_id"), value(firstCand, "id"));
        facts.insert(QStringLiteral("first_recipe_requires_reinstall"),
                     firstRecipe.isEmpty()
                         ? true
                         : recipeRequiresReinstall(plan.value(QStringLiteral("recipe")).toObject(), firstRecipe));

        for (const auto &rule : compiled.fallbackRules) {
            if (!evaluateRulePredicate(rule.when, facts, compiled.macros))
                continue;
            out.matchedRuleIds.append(rule.id);
            out.localFallbackAction = rule.fallbackAction == QStringLiteral("$first_action")
                ? firstAction : rule.fallbackAction;
            if (rule.useFirstRecipe && !firstRecipe.isEmpty()) {
                out.localFallbackRecipeId = value(firstCand, "id");
                out.localFallbackRecipe = firstRecipe;
            }
            break;
        }
    }

    return out;
}

} // namespace

TrialRulesValidation validateTrialRules(const QJsonObject &doc, const QSet<QString> &allowedRuntimesSet)
{
    TrialRulesValidation res;
    if (doc.value(QStringLiteral("schema_version")).toInt() != TrialRulesSchemaVersion)
        res.errors.append(QStringLiteral("schema_version must be %1").arg(TrialRulesSchemaVersion));
    if (doc.value(QStringLiteral("rules_revision")).toInt() < 1)
        res.errors.append(QStringLiteral("rules_revision must be >= 1"));

    const QJsonValue macrosVal = doc.value(QStringLiteral("macros"));
    QJsonObject macros;
    if (!macrosVal.isUndefined()) {
        if (!macrosVal.isObject()) {
            res.errors.append(QStringLiteral("macros must be a JSON object"));
        } else {
            macros = macrosVal.toObject();
            for (auto it = macros.constBegin(); it != macros.constEnd(); ++it) {
                QSet<QString> visiting{it.key()};
                validatePredicateAst(it.value(), macros, QStringLiteral("macros.") + it.key(), visiting, res.errors, 0);
            }
        }
    }

    QSet<QString> globalIds;
    auto checkRuleArray = [&](const QString &section, auto &&validateExtra) {
        if (!doc.value(section).isArray()) {
            res.errors.append(QStringLiteral("%1 must be an array").arg(section));
            return;
        }
        const auto arr = doc.value(section).toArray();
        for (int i = 0; i < arr.size(); ++i) {
            const QString path = QStringLiteral("%1[%2]").arg(section).arg(i);
            if (!arr.at(i).isObject()) {
                res.errors.append(path + QStringLiteral(": rule must be an object"));
                continue;
            }
            const QJsonObject obj = arr.at(i).toObject();
            const QString id = value(obj, "id").trimmed();
            if (id.isEmpty())
                res.errors.append(path + QStringLiteral(": missing non-empty 'id'"));
            else if (globalIds.contains(id))
                res.errors.append(QStringLiteral("%1: duplicate rule id '%2'").arg(path, id));
            else
                globalIds.insert(id);

            if (!obj.value(QStringLiteral("priority")).isDouble())
                res.errors.append(path + QStringLiteral(": missing numeric 'priority'"));

            QSet<QString> visiting;
            validatePredicateAst(obj.value(QStringLiteral("when")), macros, path + QStringLiteral(".when"), visiting, res.errors, 0);
            validateExtra(obj, path);
        }
    };

    checkRuleArray(QStringLiteral("early_stop_rules"), [&](const QJsonObject &obj, const QString &path) {
        const QString act = value(obj, "early_action");
        if (!allowedTrialActionNames().contains(act))
            res.errors.append(QStringLiteral("%1: invalid early_action '%2'").arg(path, act));
        if (value(obj, "failure_owner").isEmpty())
            res.errors.append(path + QStringLiteral(": missing failure_owner"));
        const QString fb = value(obj, "local_fallback_action");
        if (!allowedTrialActionNames().contains(fb))
            res.errors.append(QStringLiteral("%1: invalid local_fallback_action '%2'").arg(path, fb));
    });

    checkRuleArray(QStringLiteral("owner_rules"), [&](const QJsonObject &obj, const QString &path) {
        if (value(obj, "owner").isEmpty())
            res.errors.append(path + QStringLiteral(": missing owner"));
    });

    checkRuleArray(QStringLiteral("recipe_rules"), [&](const QJsonObject &obj, const QString &path) {
        if (value(obj, "summary").isEmpty())
            res.errors.append(path + QStringLiteral(": missing summary"));
        if (!obj.value(QStringLiteral("recipe")).isObject()) {
            res.errors.append(path + QStringLiteral(": missing recipe object"));
            return;
        }
        const auto checked = validateRecipe(obj.value(QStringLiteral("recipe")).toObject(), allowedRuntimesSet);
        if (!checked.ok || checked.recipe.isEmpty())
            res.errors.append(QStringLiteral("%1: invalid or empty recipe (%2)").arg(path, checked.rejected.join(QStringLiteral(","))));
    });

    checkRuleArray(QStringLiteral("action_rules"), [&](const QJsonObject &obj, const QString &path) {
        const QString act = value(obj, "action");
        const auto flagsVal = obj.value(QStringLiteral("set_flags"));
        if (!act.isEmpty() && !allowedTrialActionNames().contains(act))
            res.errors.append(QStringLiteral("%1: invalid action '%2'").arg(path, act));
        if (!flagsVal.isUndefined() && !flagsVal.isArray())
            res.errors.append(path + QStringLiteral(": set_flags must be an array"));
        if (act.isEmpty() && (!flagsVal.isArray() || flagsVal.toArray().isEmpty()))
            res.errors.append(path + QStringLiteral(": rule must specify action or non-empty set_flags"));
    });

    checkRuleArray(QStringLiteral("fallback_rules"), [&](const QJsonObject &obj, const QString &path) {
        const QString fb = value(obj, "fallback_action");
        if (fb != QStringLiteral("$first_action") && !allowedTrialActionNames().contains(fb))
            res.errors.append(QStringLiteral("%1: invalid fallback_action '%2'").arg(path, fb));
    });

    res.ok = res.errors.isEmpty();
    return res;
}

bool evaluateRulePredicate(const QJsonObject &predicate, const QJsonObject &facts,
                           const QJsonObject &macros, int depth)
{
    if (depth > MaxPredicateDepth || predicate.isEmpty())
        return false;

    if (predicate.contains(QStringLiteral("all"))) {
        const auto arr = predicate.value(QStringLiteral("all")).toArray();
        if (arr.isEmpty())
            return false;
        for (const auto &item : arr) {
            if (!item.isObject() || !evaluateRulePredicate(item.toObject(), facts, macros, depth + 1))
                return false;
        }
        return true;
    }
    if (predicate.contains(QStringLiteral("any"))) {
        const auto arr = predicate.value(QStringLiteral("any")).toArray();
        for (const auto &item : arr) {
            if (item.isObject() && evaluateRulePredicate(item.toObject(), facts, macros, depth + 1))
                return true;
        }
        return false;
    }
    if (predicate.contains(QStringLiteral("not"))) {
        const auto sub = predicate.value(QStringLiteral("not"));
        return sub.isObject() && !evaluateRulePredicate(sub.toObject(), facts, macros, depth + 1);
    }
    if (predicate.contains(QStringLiteral("ref"))) {
        const QString name = value(predicate, "ref");
        const auto target = macros.value(name);
        return target.isObject() && evaluateRulePredicate(target.toObject(), facts, macros, depth + 1);
    }

    const QString fieldName = value(predicate, "field");
    if (fieldName.isEmpty())
        return false;
    const QJsonValue fieldVal = facts.value(fieldName);

    if (predicate.contains(QStringLiteral("eq")))
        return jsonValuesEqual(fieldVal, predicate.value(QStringLiteral("eq")));
    if (predicate.contains(QStringLiteral("neq")))
        return !jsonValuesEqual(fieldVal, predicate.value(QStringLiteral("neq")));
    if (predicate.contains(QStringLiteral("in")))
        return arrayContainsValue(predicate.value(QStringLiteral("in")).toArray(), fieldVal, false);
    if (predicate.contains(QStringLiteral("not_in")))
        return !arrayContainsValue(predicate.value(QStringLiteral("not_in")).toArray(), fieldVal, false);
    if (predicate.contains(QStringLiteral("contains")))
        return valueContains(fieldVal, predicate.value(QStringLiteral("contains")), false);
    if (predicate.contains(QStringLiteral("contains_ci")))
        return valueContains(fieldVal, predicate.value(QStringLiteral("contains_ci")), true);
    if (predicate.contains(QStringLiteral("not_contains")))
        return !valueContains(fieldVal, predicate.value(QStringLiteral("not_contains")), false);
    if (predicate.contains(QStringLiteral("truthy")))
        return isValueTruthy(fieldVal) == predicate.value(QStringLiteral("truthy")).toBool();
    if (predicate.contains(QStringLiteral("falsy")))
        return (!isValueTruthy(fieldVal)) == predicate.value(QStringLiteral("falsy")).toBool();

    return false;
}

const QJsonObject &embeddedTrialRules()
{
    return embeddedCompiledRules().raw;
}

int trialRulesRevision()
{
    return embeddedCompiledRules().revision;
}

QJsonArray evaluateRecipeRules(const QString &framework, const QString &reason,
                               const QJsonObject &evidence, const QString &currentWinVersion,
                               const QStringList &triedFingerprints,
                               const QHash<QString, RecipeEffectiveness> &stats)
{
    return evaluateCompiledRecipeRules(embeddedCompiledRules(), framework, reason, evidence,
                                       currentWinVersion, triedFingerprints, stats);
}

QJsonArray evaluateRecipeRules(const QJsonObject &customRules,
                               const QString &framework, const QString &reason,
                               const QJsonObject &evidence, const QString &currentWinVersion,
                               const QStringList &triedFingerprints,
                               const QHash<QString, RecipeEffectiveness> &stats)
{
    const auto compiled = compileTrialRules(customRules, allowedRuntimes());
    return evaluateCompiledRecipeRules(compiled, framework, reason, evidence,
                                       currentWinVersion, triedFingerprints, stats);
}

TrialActionDecision evaluateTrialActionRules(const TrialActionInput &input)
{
    return evaluateCompiledActionRules(embeddedCompiledRules(), input);
}

TrialActionDecision evaluateTrialActionRules(const QJsonObject &customRules, const TrialActionInput &input)
{
    const auto compiled = compileTrialRules(customRules, allowedRuntimes());
    return evaluateCompiledActionRules(compiled, input);
}

} // namespace ExeHarbor
