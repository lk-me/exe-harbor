#include "replay.h"
#include "analysis.h"
#include "failuretaxonomy.h"
#include "recipe.h"
#include "taskstream.h"

#include <QElapsedTimer>
#include <QHash>
#include <QMap>
#include <QVector>
#include <algorithm>

namespace ExeHarbor {

namespace {

const QSet<QString> &externalBlockerOwners()
{
    static const QSet<QString> owners{
        QStringLiteral("wine_code"),
        QStringLiteral("external_host"),
        QStringLiteral("external_artifact"),
        QStringLiteral("package"),
        QStringLiteral("application"),
        QStringLiteral("user_configuration")
    };
    return owners;
}

QJsonObject parseObjectField(const QJsonValue &val)
{
    if (val.isObject())
        return val.toObject();
    if (val.isString()) {
        const auto s = val.toString().trimmed();
        if (s.startsWith('{')) {
            const auto doc = QJsonDocument::fromJson(s.toUtf8());
            if (doc.isObject())
                return doc.object();
        }
    }
    return {};
}

QJsonArray parseArrayField(const QJsonValue &val)
{
    if (val.isArray())
        return val.toArray();
    if (val.isString()) {
        const auto s = val.toString().trimmed();
        if (s.startsWith('[')) {
            const auto doc = QJsonDocument::fromJson(s.toUtf8());
            if (doc.isArray())
                return doc.array();
        }
    }
    return {};
}

QString normalizedExpectedOutcome(const QString &raw)
{
    if (raw == QStringLiteral("reused") || raw == QStringLiteral("ok"))
        return QStringLiteral("passed");
    return raw;
}

QJsonArray sortedCountArray(const QHash<QString, int> &counts, const QString &keyName)
{
    QVector<QPair<int, QString>> items;
    items.reserve(counts.size());
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
        items.append({it.value(), it.key()});
    std::sort(items.begin(), items.end(), [](const auto &a, const auto &b) {
        return a.first != b.first ? a.first > b.first : a.second < b.second;
    });
    QJsonArray out;
    for (const auto &item : items)
        out.append(QJsonObject{{keyName, item.second}, {QStringLiteral("count"), item.first}});
    return out;
}

double ratio(int num, int den)
{
    if (den <= 0)
        return 0.0;
    return qRound64((static_cast<double>(num) / static_cast<double>(den)) * 10000.0) / 10000.0;
}

QJsonArray recommendedOfflineActions(const QString &reason, const QString &owner,
                                     const QJsonObject &plan, const QJsonObject &report,
                                     const QStringList &repairs, const QJsonArray &candidateRecipes)
{
    if (reason.isEmpty())
        return {};
    if (reason == QStringLiteral("wine_unimplemented_api") || owner == QStringLiteral("wine_code"))
        return QJsonArray{QStringLiteral("stop_trial")};
    if (reason == QStringLiteral("first_run_input_required")
            || reason == QStringLiteral("startup_account_login_required"))
        return QJsonArray{QStringLiteral("await_user_configuration")};

    QJsonArray actions;
    if (!repairs.isEmpty())
        actions.append(QStringLiteral("retry_cached_runtime"));
    if (!candidateRecipes.isEmpty())
        actions.append(QStringLiteral("apply_recipe"));

    const auto instName = value(plan, "installer");
    const auto winVer = value(plan, "win_version");
    const int exitCode = report.value(QStringLiteral("exit_code")).toInt(-1);
    const bool abortedNsis = reason == QStringLiteral("installer_failed")
        && instName == QStringLiteral("nsis") && (exitCode == 2 || exitCode == 118);
    const bool abortedModern = reason == QStringLiteral("installer_failed") && (
        abortedNsis
        || ((instName == QStringLiteral("inno") || instName == QStringLiteral("inno-vscode")) && exitCode == 1)
        || (instName == QStringLiteral("wix") && exitCode == 1)
        || (instName == QStringLiteral("msi") && (exitCode == 1603 || exitCode == 67)));
    const bool timedOut = reason == QStringLiteral("window_timeout")
        || reason == QStringLiteral("installer_timeout");
    if (timedOut)
        actions.append(QStringLiteral("retry_timeout"));
    if (winVer == QStringLiteral("win7") && (abortedModern
            || QStringList{QStringLiteral("installer_failed"), QStringLiteral("installer_timeout"),
                           QStringLiteral("installer_msi_windows_required"),
                           QStringLiteral("installer_windows_version_rejected"),
                           QStringLiteral("no_program_entry"), QStringLiteral("window_timeout"),
                           QStringLiteral("application_error_window"), QStringLiteral("application_exited"),
                           QStringLiteral("launch_error_log"), QStringLiteral("blank_window"),
                           QStringLiteral("startup_access_violation")}.contains(reason))) {
        actions.append(QStringLiteral("retry_win10"));
    }
    if (reason == QStringLiteral("interactive_installer_window")
            || reason == QStringLiteral("installer_license_required")
            || reason == QStringLiteral("installer_prerequisite_unidentified")
            || reason == QStringLiteral("installer_user_input_required")
            || abortedNsis) {
        actions.append(QStringLiteral("open_interactive"));
    }
    if (actions.isEmpty())
        actions.append(QStringLiteral("stop_trial"));
    return actions;
}

} // namespace

QJsonObject evidenceBundleFromAttemptRow(const QJsonObject &row, const QJsonObject &plan)
{
    const auto sha = value(row, "sha256");
    const auto taskId = value(row, "task_id");
    const auto attemptId = jsonInt(row.value(QStringLiteral("id")), 0);
    const auto evidence = parseObjectField(row.value(QStringLiteral("evidence_json")));
    const auto recipe = parseObjectField(row.value(QStringLiteral("recipe_json")));
    const auto verbs = parseArrayField(row.value(QStringLiteral("runtime_verbs_json")));

    QString productName = value(plan, "name");
    if (productName.isEmpty())
        productName = value(evidence, "name");
    if (productName.isEmpty())
        productName = value(row, "sample");

    QJsonObject planObj{
        {QStringLiteral("name"), productName},
        {QStringLiteral("arch"), value(row, "arch").isEmpty() ? value(plan, "arch") : value(row, "arch")},
        {QStringLiteral("win_version"), value(row, "win_version").isEmpty() ? value(plan, "win_version") : value(row, "win_version")},
        {QStringLiteral("installer"), value(row, "installer").isEmpty() ? value(plan, "installer") : value(row, "installer")},
        {QStringLiteral("framework"), value(row, "framework").isEmpty() ? value(plan, "framework") : value(row, "framework")},
        {QStringLiteral("kind"), value(plan, "kind").isEmpty() ? QStringLiteral("installer") : value(plan, "kind")},
        {QStringLiteral("runtime_verbs"), verbs},
        {QStringLiteral("recipe"), recipe}
    };
    QJsonObject envObj{
        {QStringLiteral("wine_version"), value(row, "wine_version")},
        {QStringLiteral("wine_runtime"), value(row, "wine_runtime")},
        {QStringLiteral("environment"), value(row, "environment")},
        {QStringLiteral("rules_version"), row.value(QStringLiteral("rules_version")).toInt()},
        {QStringLiteral("expected_window"), QString()}
    };
    QJsonObject expectedObj{
        {QStringLiteral("outcome"), value(row, "outcome")},
        {QStringLiteral("failure_code"), value(row, "failure_code")},
        {QStringLiteral("failure_category"), value(row, "failure_category")},
        {QStringLiteral("failure_owner"), value(row, "failure_owner")}
    };

    const QString bundleId = attemptId > 0
        ? QStringLiteral("attempt-%1-%2").arg(attemptId).arg(sha.left(12))
        : (!taskId.isEmpty() ? taskId : sha);

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("format"), QStringLiteral("exeharbor.evidence_bundle.v1")},
        {QStringLiteral("bundle_id"), bundleId},
        {QStringLiteral("source"), QStringLiteral("attempts")},
        {QStringLiteral("stage"), value(row, "stage")},
        {QStringLiteral("sample"), productName},
        {QStringLiteral("sha256"), sha},
        {QStringLiteral("task_id"), taskId},
        {QStringLiteral("plan"), planObj},
        {QStringLiteral("environment"), envObj},
        {QStringLiteral("trial_report"), evidence},
        {QStringLiteral("expected"), expectedObj},
        {QStringLiteral("tried_recipes"), QJsonArray{}}
    };
}

QJsonObject evidenceBundleFromTaskExport(const QJsonObject &taskArtifact)
{
    if (taskArtifact.value(QStringLiteral("schema_version")).toInt() != 1)
        throw Error(QStringLiteral("任务导出文件的协议版本不受支持。"));
    const auto taskId = value(taskArtifact, "task_id");
    const int rulesVer = taskArtifact.value(QStringLiteral("rules_version")).toInt();
    const auto events = taskArtifact.value(QStringLiteral("events")).toArray();

    QString sha, sample, expectedWindow, wineVersion;
    QJsonObject planObj, trialReport, lastDiagnosis;
    QString finalOutcome, finalReason, finalOwner;

    for (const auto &item : events) {
        const auto ev = item.toObject();
        const auto type = value(ev, "type");
        const auto stage = value(ev, "stage");
        const auto payload = ev.value(QStringLiteral("payload")).toObject();
        if (type == QStringLiteral("accepted") && stage == QStringLiteral("start")) {
            sample = value(payload, "file");
            expectedWindow = value(payload, "expected_state");
            if (payload.value(QStringLiteral("require_login")).toBool())
                expectedWindow = QStringLiteral("login");
        } else if (type == QStringLiteral("evidence") && stage == QStringLiteral("fingerprint")) {
            if (!value(payload, "sha256").isEmpty())
                sha = value(payload, "sha256");
            if (!value(payload, "wine_version").isEmpty())
                wineVersion = value(payload, "wine_version");
            if (payload.value(QStringLiteral("plan")).isObject())
                planObj = payload.value(QStringLiteral("plan")).toObject();
        } else if (type == QStringLiteral("evidence") && stage == QStringLiteral("trial")) {
            if (payload.value(QStringLiteral("report")).isObject())
                trialReport = payload.value(QStringLiteral("report")).toObject();
            else
                trialReport = payload;
        } else if (type == QStringLiteral("diagnosis") && stage == QStringLiteral("diagnose_trial")) {
            lastDiagnosis = payload;
            if (!value(payload, "reason").isEmpty())
                finalReason = value(payload, "reason");
            if (!value(payload, "failure_owner").isEmpty())
                finalOwner = value(payload, "failure_owner");
        } else if (type == QStringLiteral("result") && stage == QStringLiteral("complete")) {
            finalOutcome = QStringLiteral("passed");
        } else if (type == QStringLiteral("error")) {
            if (finalOutcome.isEmpty())
                finalOutcome = QStringLiteral("failed");
            if (finalReason.isEmpty())
                finalReason = value(payload, "reason");
        }
    }

    if (finalOutcome.isEmpty())
        finalOutcome = (trialReport.value(QStringLiteral("status")).toString() == QStringLiteral("ok"))
            ? QStringLiteral("passed") : QStringLiteral("failed");
    if (sha.isEmpty())
        sha = value(planObj, "sha256");

    const auto info = finalReason.isEmpty() ? FailureInfo{} : failureInfo(finalReason);
    if (finalOwner.isEmpty() && !finalReason.isEmpty())
        finalOwner = info.owner;

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("format"), QStringLiteral("exeharbor.evidence_bundle.v1")},
        {QStringLiteral("bundle_id"), taskId.isEmpty() ? sha : taskId},
        {QStringLiteral("source"), QStringLiteral("task_export")},
        {QStringLiteral("stage"), QStringLiteral("trial")},
        {QStringLiteral("sample"), sample.isEmpty() ? value(planObj, "name") : sample},
        {QStringLiteral("sha256"), sha},
        {QStringLiteral("task_id"), taskId},
        {QStringLiteral("plan"), QJsonObject{
            {QStringLiteral("name"), value(planObj, "name").isEmpty() ? sample : value(planObj, "name")},
            {QStringLiteral("arch"), value(planObj, "arch")},
            {QStringLiteral("win_version"), value(planObj, "win_version")},
            {QStringLiteral("installer"), value(planObj, "installer")},
            {QStringLiteral("framework"), value(planObj, "framework")},
            {QStringLiteral("kind"), value(planObj, "kind").isEmpty() ? QStringLiteral("installer") : value(planObj, "kind")},
            {QStringLiteral("runtime_verbs"), jsonArray(runtimeVerbs(planObj))},
            {QStringLiteral("recipe"), planObj.value(QStringLiteral("recipe")).toObject()}
        }},
        {QStringLiteral("environment"), QJsonObject{
            {QStringLiteral("wine_version"), wineVersion},
            {QStringLiteral("rules_version"), rulesVer},
            {QStringLiteral("expected_window"), expectedWindow}
        }},
        {QStringLiteral("trial_report"), trialReport},
        {QStringLiteral("expected"), QJsonObject{
            {QStringLiteral("outcome"), finalOutcome},
            {QStringLiteral("failure_code"), finalOutcome == QStringLiteral("passed") ? QString() : finalReason},
            {QStringLiteral("failure_category"), finalOutcome == QStringLiteral("passed") ? QString() : info.category},
            {QStringLiteral("failure_owner"), finalOutcome == QStringLiteral("passed") ? QString() : finalOwner}
        }},
        {QStringLiteral("tried_recipes"), QJsonArray{}}
    };
}

QJsonObject exportEvidenceArchive(Database &db, const EvidenceExportFilter &filter)
{
    if (db.one(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='attempts'")).isEmpty()) {
        return QJsonObject{
            {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
            {QStringLiteral("format"), QStringLiteral("exeharbor.evidence_bundle.v1")},
            {QStringLiteral("generated_at"), now()},
            {QStringLiteral("rules_version"), RulesVersion},
            {QStringLiteral("taxonomy_revision"), failureTaxonomyRevision()},
            {QStringLiteral("count"), 0},
            {QStringLiteral("bundles"), QJsonArray{}}
        };
    }
    QStringList clauses;
    QVariantList args;
    if (!filter.sha256.isEmpty()) {
        clauses.append(QStringLiteral("sha256=?"));
        args.append(filter.sha256);
    }
    if (!filter.taskId.isEmpty()) {
        clauses.append(QStringLiteral("task_id=?"));
        args.append(filter.taskId);
    }
    if (!filter.stage.isEmpty()) {
        clauses.append(QStringLiteral("stage=?"));
        args.append(filter.stage);
    }
    if (filter.rulesVersion >= 0) {
        clauses.append(QStringLiteral("rules_version=?"));
        args.append(filter.rulesVersion);
    }
    QString sql = QStringLiteral("SELECT * FROM attempts");
    if (!clauses.isEmpty())
        sql += QStringLiteral(" WHERE ") + clauses.join(QStringLiteral(" AND "));
    sql += QStringLiteral(" ORDER BY id ASC");
    if (filter.limit > 0) {
        sql += QStringLiteral(" LIMIT ?");
        args.append(filter.limit);
    }

    const auto rows = db.all(sql, args);
    QHash<QString, QJsonObject> planCache;
    QJsonArray bundles;
    for (const auto &item : rows) {
        const auto row = item.toObject();
        const auto sha = value(row, "sha256");
        QJsonObject plan;
        if (!sha.isEmpty()) {
            const auto cached = planCache.constFind(sha);
            if (cached != planCache.constEnd()) {
                plan = cached.value();
            } else {
                const auto planRow = db.one(
                    QStringLiteral("SELECT p.plan_json FROM plans p JOIN binaries b ON b.id=p.binary_id "
                                   "WHERE b.sha256=? ORDER BY p.id DESC LIMIT 1"),
                    {sha});
                plan = parseObjectField(planRow.value(QStringLiteral("plan_json")));
                planCache.insert(sha, plan);
            }
        }
        bundles.append(evidenceBundleFromAttemptRow(row, plan));
    }

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("format"), QStringLiteral("exeharbor.evidence_bundle.v1")},
        {QStringLiteral("generated_at"), now()},
        {QStringLiteral("rules_version"), RulesVersion},
        {QStringLiteral("taxonomy_revision"), failureTaxonomyRevision()},
        {QStringLiteral("count"), bundles.size()},
        {QStringLiteral("bundles"), bundles}
    };
}

QJsonObject replayEvidenceBundle(const QJsonObject &bundle, const QSet<QString> &availableCache)
{
    if (bundle.value(QStringLiteral("schema_version")).toInt() != EvidenceBundleSchemaVersion)
        throw Error(QStringLiteral("证据包 schema_version 无效（需要版本 %1）。").arg(EvidenceBundleSchemaVersion));

    const auto bundleId = value(bundle, "bundle_id").isEmpty() ? value(bundle, "sha256") : value(bundle, "bundle_id");
    const auto sha = value(bundle, "sha256");
    const auto sample = value(bundle, "sample");
    const auto plan = bundle.value(QStringLiteral("plan")).toObject();
    const auto env = bundle.value(QStringLiteral("environment")).toObject();
    const auto expected = bundle.value(QStringLiteral("expected")).toObject();
    const auto report = bundle.contains(QStringLiteral("trial_report"))
        ? bundle.value(QStringLiteral("trial_report")).toObject()
        : bundle.value(QStringLiteral("evidence")).toObject();

    const QString productName = value(plan, "name").isEmpty() ? sample : value(plan, "name");
    const QString expectedWindow = value(env, "expected_window");
    const QString wineVersion = value(env, "wine_version");
    const QString arch = value(plan, "arch");
    const QString winVersion = value(plan, "win_version").isEmpty() ? QStringLiteral("win7") : value(plan, "win_version");
    const QString framework = value(plan, "framework");
    const QStringList triedRecipes = strings(bundle.value(QStringLiteral("tried_recipes")).toArray());

    // Pure classification using the exact live decision path.
    const QString replayedCode = classifyTrialFailure(report, productName, expectedWindow, sha);
    const bool passed = replayedCode.isEmpty();
    const QString replayedOutcome = passed ? QStringLiteral("passed") : QStringLiteral("failed");

    QString replayedCategory, replayedOwner, caseKey, message;
    bool retryable = false;
    QStringList desiredRepairs;
    QJsonArray candidateRecipes;
    QJsonArray candidateRecipeIds;
    QJsonArray actions;

    if (!passed) {
        const auto info = failureInfo(replayedCode);
        replayedCategory = info.category;
        const auto reportOwner = value(report, "failure_owner");
        replayedOwner = failureOwners().contains(reportOwner) ? reportOwner : info.owner;
        retryable = info.retryable;
        message = trialFailureMessage(replayedCode);
        const auto policy = installationCase(replayedCode);
        caseKey = value(policy, "case");
        if (caseKey.isEmpty())
            caseKey = replayedCategory;

        QJsonObject repairInput = report;
        if (value(repairInput, "reason").isEmpty())
            repairInput.insert(QStringLiteral("reason"), replayedCode);
        desiredRepairs = offlineStartupRepairsForCache(repairInput, arch, sha, wineVersion, availableCache, true);
        candidateRecipes = suggestFrameworkRecipes(framework, replayedCode, report, winVersion, triedRecipes);
        for (const auto &entry : candidateRecipes)
            candidateRecipeIds.append(value(entry.toObject(), "id"));
        actions = recommendedOfflineActions(replayedCode, replayedOwner, plan, report, desiredRepairs, candidateRecipes);
    }

    const QString expOutcome = normalizedExpectedOutcome(value(expected, "outcome"));
    const QString expCode = value(expected, "failure_code");
    const QString expOwner = value(expected, "failure_owner");

    QString regressionKind = QStringLiteral("none");
    bool matchesExpected = true;
    if (!expOutcome.isEmpty() && expOutcome != QStringLiteral("cancelled")) {
        if (expOutcome == QStringLiteral("passed") && replayedOutcome == QStringLiteral("failed")) {
            regressionKind = QStringLiteral("pass_to_fail");
            matchesExpected = false;
        } else if (expOutcome == QStringLiteral("failed") && replayedOutcome == QStringLiteral("passed")) {
            regressionKind = QStringLiteral("fail_to_pass");
            matchesExpected = false;
        } else if (expOutcome == QStringLiteral("failed") && replayedOutcome == QStringLiteral("failed")) {
            if (!expCode.isEmpty() && expCode != replayedCode) {
                regressionKind = QStringLiteral("reason_changed");
                matchesExpected = false;
            } else if (!expOwner.isEmpty() && failureOwners().contains(expOwner) && expOwner != replayedOwner) {
                regressionKind = QStringLiteral("owner_changed");
                matchesExpected = false;
            }
        }
    }

    return QJsonObject{
        {QStringLiteral("bundle_id"), bundleId},
        {QStringLiteral("sha256"), sha},
        {QStringLiteral("sample"), sample},
        {QStringLiteral("expected_outcome"), expOutcome},
        {QStringLiteral("expected_failure_code"), expCode},
        {QStringLiteral("replayed_outcome"), replayedOutcome},
        {QStringLiteral("replayed_failure_code"), replayedCode},
        {QStringLiteral("replayed_category"), replayedCategory},
        {QStringLiteral("replayed_owner"), replayedOwner},
        {QStringLiteral("retryable"), retryable},
        {QStringLiteral("case_key"), caseKey},
        {QStringLiteral("message"), message},
        {QStringLiteral("desired_repairs"), jsonArray(desiredRepairs)},
        {QStringLiteral("candidate_recipe_ids"), candidateRecipeIds},
        {QStringLiteral("candidate_recipes"), candidateRecipes},
        {QStringLiteral("actions"), actions},
        {QStringLiteral("matches_expected"), matchesExpected},
        {QStringLiteral("regression_kind"), regressionKind}
    };
}

QJsonObject replayEvidenceArchive(const QJsonObject &archive, const QSet<QString> &availableCache)
{
    QElapsedTimer timer;
    timer.start();

    QJsonArray bundles;
    if (archive.contains(QStringLiteral("bundles")) && archive.value(QStringLiteral("bundles")).isArray()) {
        if (archive.value(QStringLiteral("schema_version")).toInt() != EvidenceBundleSchemaVersion)
            throw Error(QStringLiteral("证据归档 schema_version 无效（需要版本 %1）。").arg(EvidenceBundleSchemaVersion));
        bundles = archive.value(QStringLiteral("bundles")).toArray();
    } else if (archive.contains(QStringLiteral("trial_report")) || archive.contains(QStringLiteral("evidence"))) {
        bundles.append(archive);
    } else {
        throw Error(QStringLiteral("证据归档缺少 bundles 数组或 trial_report 字段。"));
    }

    QJsonArray results;
    QJsonArray regressions;
    QJsonArray improvements;
    QHash<QString, int> byOwner, byCategory, byCode;
    int passed = 0;
    int failed = 0;
    int matched = 0;
    int passToFail = 0;
    int failToPass = 0;
    int reasonChanges = 0;
    int ownerChanges = 0;
    int externalBlocked = 0;

    for (const auto &item : bundles) {
        if (!item.isObject())
            throw Error(QStringLiteral("证据归档包含非 JSON 对象的条目。"));
        const auto verdict = replayEvidenceBundle(item.toObject(), availableCache);
        results.append(verdict);

        const auto outcome = value(verdict, "replayed_outcome");
        if (outcome == QStringLiteral("passed")) {
            ++passed;
        } else {
            ++failed;
            const auto owner = value(verdict, "replayed_owner");
            const auto cat = value(verdict, "replayed_category");
            const auto code = value(verdict, "replayed_failure_code");
            byOwner[owner] += 1;
            byCategory[cat] += 1;
            byCode[code] += 1;
            if (externalBlockerOwners().contains(owner))
                ++externalBlocked;
        }

        if (verdict.value(QStringLiteral("matches_expected")).toBool())
            ++matched;

        const auto kind = value(verdict, "regression_kind");
        if (kind == QStringLiteral("pass_to_fail")) {
            ++passToFail;
            regressions.append(verdict);
        } else if (kind == QStringLiteral("fail_to_pass")) {
            ++failToPass;
            improvements.append(verdict);
        } else if (kind == QStringLiteral("reason_changed")) {
            ++reasonChanges;
        } else if (kind == QStringLiteral("owner_changed")) {
            ++ownerChanges;
        }
    }

    const int total = results.size();
    const int solvableTotal = qMax(0, total - externalBlocked);

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("rules_version"), RulesVersion},
        {QStringLiteral("taxonomy_revision"), failureTaxonomyRevision()},
        {QStringLiteral("duration_ms"), static_cast<double>(timer.elapsed())},
        {QStringLiteral("total"), total},
        {QStringLiteral("passed"), passed},
        {QStringLiteral("failed"), failed},
        {QStringLiteral("overall_pass_rate"), ratio(passed, total)},
        {QStringLiteral("external_blocked"), externalBlocked},
        {QStringLiteral("solvable_total"), solvableTotal},
        {QStringLiteral("solvable_pass_rate"), ratio(passed, solvableTotal)},
        {QStringLiteral("matched_expected"), matched},
        {QStringLiteral("pass_to_fail_regressions"), passToFail},
        {QStringLiteral("fail_to_pass_improvements"), failToPass},
        {QStringLiteral("reason_changes"), reasonChanges},
        {QStringLiteral("owner_changes"), ownerChanges},
        {QStringLiteral("by_owner"), sortedCountArray(byOwner, QStringLiteral("owner"))},
        {QStringLiteral("by_category"), sortedCountArray(byCategory, QStringLiteral("category"))},
        {QStringLiteral("by_failure_code"), sortedCountArray(byCode, QStringLiteral("code"))},
        {QStringLiteral("regressions"), regressions},
        {QStringLiteral("improvements"), improvements},
        {QStringLiteral("results"), results}
    };
}

QJsonObject evaluateReplayGate(const QJsonObject &baselineReplay, const QJsonObject &candidateReplay)
{
    const auto baseResults = baselineReplay.value(QStringLiteral("results")).toArray();
    const auto candResults = candidateReplay.value(QStringLiteral("results")).toArray();
    if (baseResults.isEmpty() || candResults.isEmpty())
        throw Error(QStringLiteral("回归门禁需要包含非空 results 的基线与候选回放报告。"));

    const auto keyOf = [](const QJsonObject &entry) {
        const auto id = value(entry, "bundle_id");
        return id.isEmpty() ? value(entry, "sha256") : id;
    };

    QHash<QString, QJsonObject> candByKey;
    for (const auto &item : candResults) {
        const auto obj = item.toObject();
        const auto key = keyOf(obj);
        if (!key.isEmpty())
            candByKey.insert(key, obj);
    }

    QJsonArray passToFail, failToPass, missingPassed, reasonChanged, ownerChanged, recipeChanged, repairChanged;
    int baselinePassed = 0;
    int candidatePassed = 0;
    for (const auto &item : candResults) {
        if (value(item.toObject(), "replayed_outcome") == QStringLiteral("passed"))
            ++candidatePassed;
    }

    for (const auto &item : baseResults) {
        const auto base = item.toObject();
        const auto key = keyOf(base);
        const auto baseOutcome = value(base, "replayed_outcome");
        if (baseOutcome == QStringLiteral("passed"))
            ++baselinePassed;

        const auto found = candByKey.constFind(key);
        if (found == candByKey.constEnd()) {
            if (baseOutcome == QStringLiteral("passed")) {
                missingPassed.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sha256"), value(base, "sha256")},
                    {QStringLiteral("sample"), value(base, "sample")}
                });
            }
            continue;
        }
        const auto cand = found.value();
        const auto candOutcome = value(cand, "replayed_outcome");

        if (baseOutcome == QStringLiteral("passed") && candOutcome != QStringLiteral("passed")) {
            passToFail.append(QJsonObject{
                {QStringLiteral("bundle_id"), key},
                {QStringLiteral("sha256"), value(base, "sha256")},
                {QStringLiteral("sample"), value(base, "sample")},
                {QStringLiteral("candidate_failure_code"), value(cand, "replayed_failure_code")},
                {QStringLiteral("candidate_owner"), value(cand, "replayed_owner")}
            });
        } else if (baseOutcome != QStringLiteral("passed") && candOutcome == QStringLiteral("passed")) {
            failToPass.append(QJsonObject{
                {QStringLiteral("bundle_id"), key},
                {QStringLiteral("sha256"), value(base, "sha256")},
                {QStringLiteral("sample"), value(base, "sample")},
                {QStringLiteral("baseline_failure_code"), value(base, "replayed_failure_code")}
            });
        } else if (baseOutcome == QStringLiteral("failed") && candOutcome == QStringLiteral("failed")) {
            if (value(base, "replayed_failure_code") != value(cand, "replayed_failure_code")) {
                reasonChanged.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("from"), value(base, "replayed_failure_code")},
                    {QStringLiteral("to"), value(cand, "replayed_failure_code")}
                });
            }
            if (value(base, "replayed_owner") != value(cand, "replayed_owner")) {
                ownerChanged.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("from"), value(base, "replayed_owner")},
                    {QStringLiteral("to"), value(cand, "replayed_owner")}
                });
            }
            if (base.value(QStringLiteral("candidate_recipe_ids")).toArray()
                    != cand.value(QStringLiteral("candidate_recipe_ids")).toArray()) {
                recipeChanged.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("from"), base.value(QStringLiteral("candidate_recipe_ids")).toArray()},
                    {QStringLiteral("to"), cand.value(QStringLiteral("candidate_recipe_ids")).toArray()}
                });
            }
            if (base.value(QStringLiteral("desired_repairs")).toArray()
                    != cand.value(QStringLiteral("desired_repairs")).toArray()) {
                repairChanged.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("from"), base.value(QStringLiteral("desired_repairs")).toArray()},
                    {QStringLiteral("to"), cand.value(QStringLiteral("desired_repairs")).toArray()}
                });
            }
        }
    }

    const bool gatePassed = passToFail.isEmpty() && missingPassed.isEmpty();

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("gate_passed"), gatePassed},
        {QStringLiteral("baseline_rules_version"), baselineReplay.value(QStringLiteral("rules_version")).toInt()},
        {QStringLiteral("candidate_rules_version"), candidateReplay.value(QStringLiteral("rules_version")).toInt()},
        {QStringLiteral("baseline_total"), baseResults.size()},
        {QStringLiteral("candidate_total"), candResults.size()},
        {QStringLiteral("baseline_passed"), baselinePassed},
        {QStringLiteral("candidate_passed"), candidatePassed},
        {QStringLiteral("net_passed_delta"), candidatePassed - baselinePassed},
        {QStringLiteral("pass_to_fail_count"), passToFail.size()},
        {QStringLiteral("missing_passed_count"), missingPassed.size()},
        {QStringLiteral("fail_to_pass_count"), failToPass.size()},
        {QStringLiteral("reason_changed_count"), reasonChanged.size()},
        {QStringLiteral("owner_changed_count"), ownerChanged.size()},
        {QStringLiteral("recipe_changed_count"), recipeChanged.size()},
        {QStringLiteral("repair_changed_count"), repairChanged.size()},
        {QStringLiteral("pass_to_fail"), passToFail},
        {QStringLiteral("missing_passed"), missingPassed},
        {QStringLiteral("fail_to_pass"), failToPass},
        {QStringLiteral("reason_changed"), reasonChanged},
        {QStringLiteral("owner_changed"), ownerChanged},
        {QStringLiteral("recipe_changed"), recipeChanged},
        {QStringLiteral("repair_changed"), repairChanged}
    };
}

QString formatReplayGateSummary(const QJsonObject &gate)
{
    const bool ok = gate.value(QStringLiteral("gate_passed")).toBool();
    QStringList lines{
        QStringLiteral("回归门禁结果：%1").arg(ok ? QStringLiteral("PASS（已通过样本零回退）") : QStringLiteral("FAIL（检测到已通过样本回退！）")),
        QStringLiteral("基线通过：%1 / %2（rules v%3）")
            .arg(gate.value(QStringLiteral("baseline_passed")).toInt())
            .arg(gate.value(QStringLiteral("baseline_total")).toInt())
            .arg(gate.value(QStringLiteral("baseline_rules_version")).toInt()),
        QStringLiteral("候选通过：%1 / %2（rules v%3，净变化 %4）")
            .arg(gate.value(QStringLiteral("candidate_passed")).toInt())
            .arg(gate.value(QStringLiteral("candidate_total")).toInt())
            .arg(gate.value(QStringLiteral("candidate_rules_version")).toInt())
            .arg(gate.value(QStringLiteral("net_passed_delta")).toInt()),
        QStringLiteral("回退（pass→fail）：%1 | 缺失已通过样本：%2 | 新增通过（fail→pass）：%3")
            .arg(gate.value(QStringLiteral("pass_to_fail_count")).toInt())
            .arg(gate.value(QStringLiteral("missing_passed_count")).toInt())
            .arg(gate.value(QStringLiteral("fail_to_pass_count")).toInt()),
        QStringLiteral("故障码变化：%1 | 归属变化：%2 | 候选配方变化：%3 | 运行库修复变化：%4")
            .arg(gate.value(QStringLiteral("reason_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("owner_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("recipe_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("repair_changed_count")).toInt())
    };
    const auto p2f = gate.value(QStringLiteral("pass_to_fail")).toArray();
    for (int i = 0; i < p2f.size() && i < 20; ++i) {
        const auto item = p2f.at(i).toObject();
        lines.append(QStringLiteral("  [REGRESSION] %1 (%2) -> %3 [%4]")
            .arg(value(item, "sample"), value(item, "bundle_id"),
                 value(item, "candidate_failure_code"), value(item, "candidate_owner")));
    }
    return lines.join(QLatin1Char('\n'));
}

} // namespace ExeHarbor
