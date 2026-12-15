#include "replay.h"
#include "analysis.h"
#include "failuretaxonomy.h"
#include "lifecycle.h"
#include "recipe.h"
#include "taskstream.h"

#include <QElapsedTimer>
#include <QHash>
#include <QMap>
#include <QRegularExpression>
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

// G7: Privacy redaction for exported evidence bundles (reuses diagnostics redactLocalData + scrubs user paths).
QString scrubSensitivePaths(QString text)
{
    static const QRegularExpression unixHomeRe(QStringLiteral(R"(/(?:home|Users)/[^/\s"'`<>|;]+)"));
    static const QRegularExpression winUsersBackRe(
        QStringLiteral(R"(([A-Za-z]:\\+users\\+)([^\\\s"'`<>|;]+))"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression winUsersFwdRe(
        QStringLiteral(R"(([A-Za-z]:/+users/+)([^/\s"'`<>|;]+))"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression driveCUsersRe(
        QStringLiteral(R"((drive_c/users/)([^/\s"'`<>|;]+))"),
        QRegularExpression::CaseInsensitiveOption);
    text.replace(unixHomeRe, QStringLiteral("/home/user"));
    text.replace(winUsersBackRe, QStringLiteral("\\1user"));
    text.replace(winUsersFwdRe, QStringLiteral("\\1user"));
    text.replace(driveCUsersRe, QStringLiteral("\\1user"));
    return text;
}

QJsonValue redactEvidenceJson(const QJsonValue &input)
{
    const QJsonValue secretFree = redactLocalData(input);
    if (secretFree.isString())
        return scrubSensitivePaths(secretFree.toString());
    if (secretFree.isArray()) {
        QJsonArray out;
        for (const auto &item : secretFree.toArray())
            out.append(redactEvidenceJson(item));
        return out;
    }
    if (!secretFree.isObject())
        return secretFree;
    QJsonObject out;
    const auto obj = secretFree.toObject();
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        const auto lower = it.key().toLower();
        if (lower == QStringLiteral("wine_runtime") || lower == QStringLiteral("source_exe"))
            continue;
        out.insert(it.key(), redactEvidenceJson(it.value()));
    }
    return out;
}

QString deriveExpectedWindow(const QJsonObject &evidence, const QJsonObject &plan)
{
    const QString direct = value(evidence, "expected_window");
    if (!direct.isEmpty())
        return direct;
    const QString expState = value(plan, "expected_state");
    if (expState == QStringLiteral("service") || expState == QStringLiteral("component"))
        return expState;
    const QString mode = value(evidence, "mode");
    if (mode == QStringLiteral("login"))
        return QStringLiteral("login");
    if (mode == QStringLiteral("background") || value(evidence, "registration") == QStringLiteral("service"))
        return QStringLiteral("service");
    if (mode == QStringLiteral("component_registry") || mode == QStringLiteral("vulkan_runtime")
            || mode == QStringLiteral("vfw_codec") || mode == QStringLiteral("winmerge_plugin")
            || mode == QStringLiteral("shell_extension") || mode == QStringLiteral("native_messaging_host"))
        return QStringLiteral("component");
    return {};
}

QString hashedEnvSignature(const QString &rawEnv)
{
    if (rawEnv.isEmpty())
        return {};
    if (rawEnv.startsWith(QStringLiteral("env:")))
        return rawEnv;
    return QStringLiteral("env:") + digest(QJsonObject{{QStringLiteral("raw"), rawEnv}}).left(16);
}

} // namespace

QJsonObject evidenceBundleFromAttemptRow(const QJsonObject &row, const QJsonObject &plan)
{
    const auto sha = value(row, "sha256");
    const auto taskId = value(row, "task_id");
    const auto attemptId = jsonInt(row.value(QStringLiteral("id")), 0);
    const auto rawEvidence = parseObjectField(row.value(QStringLiteral("evidence_json")));
    const auto recipe = redactEvidenceJson(parseObjectField(row.value(QStringLiteral("recipe_json")))).toObject();
    const auto verbs = parseArrayField(row.value(QStringLiteral("runtime_verbs_json")));
    const bool evidenceTruncated = rawEvidence.value(QStringLiteral("evidence_truncated")).toBool();
    const QString expectedWindow = deriveExpectedWindow(rawEvidence, plan);
    const auto evidence = redactEvidenceJson(rawEvidence).toObject();

    QString productName = value(plan, "name");
    if (productName.isEmpty())
        productName = value(evidence, "name");
    if (productName.isEmpty())
        productName = value(row, "sample");
    productName = scrubSensitivePaths(productName);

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
        {QStringLiteral("environment_hash"), hashedEnvSignature(value(row, "environment"))},
        {QStringLiteral("rules_version"), row.value(QStringLiteral("rules_version")).toInt()},
        {QStringLiteral("expected_window"), expectedWindow}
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
        {QStringLiteral("synthesized"), false},
        {QStringLiteral("padded_fields"), QJsonArray{}},
        {QStringLiteral("evidence_truncated"), evidenceTruncated},
        {QStringLiteral("sample"), productName},
        {QStringLiteral("sha256"), sha},
        {QStringLiteral("task_id"), taskId},
        {QStringLiteral("attempt"), row.value(QStringLiteral("attempt")).toInt()},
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

    const bool truncated = trialReport.value(QStringLiteral("evidence_truncated")).toBool();
    const QString cleanSample = scrubSensitivePaths(sample.isEmpty() ? value(planObj, "name") : sample);
    const QJsonObject cleanReport = redactEvidenceJson(trialReport).toObject();
    const QJsonObject cleanRecipe = redactEvidenceJson(planObj.value(QStringLiteral("recipe")).toObject()).toObject();

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("format"), QStringLiteral("exeharbor.evidence_bundle.v1")},
        {QStringLiteral("bundle_id"), taskId.isEmpty() ? sha : taskId},
        {QStringLiteral("source"), QStringLiteral("task_export")},
        {QStringLiteral("stage"), QStringLiteral("trial")},
        {QStringLiteral("synthesized"), false},
        {QStringLiteral("padded_fields"), QJsonArray{}},
        {QStringLiteral("evidence_truncated"), truncated},
        {QStringLiteral("sample"), cleanSample},
        {QStringLiteral("sha256"), sha},
        {QStringLiteral("task_id"), taskId},
        {QStringLiteral("plan"), QJsonObject{
            {QStringLiteral("name"), scrubSensitivePaths(value(planObj, "name").isEmpty() ? sample : value(planObj, "name"))},
            {QStringLiteral("arch"), value(planObj, "arch")},
            {QStringLiteral("win_version"), value(planObj, "win_version")},
            {QStringLiteral("installer"), value(planObj, "installer")},
            {QStringLiteral("framework"), value(planObj, "framework")},
            {QStringLiteral("kind"), value(planObj, "kind").isEmpty() ? QStringLiteral("installer") : value(planObj, "kind")},
            {QStringLiteral("runtime_verbs"), jsonArray(runtimeVerbs(planObj))},
            {QStringLiteral("recipe"), cleanRecipe}
        }},
        {QStringLiteral("environment"), QJsonObject{
            {QStringLiteral("wine_version"), wineVersion},
            {QStringLiteral("rules_version"), rulesVer},
            {QStringLiteral("expected_window"), expectedWindow}
        }},
        {QStringLiteral("trial_report"), cleanReport},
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
    QHash<QString, QStringList> triedByTask;
    QJsonArray bundles;
    for (const auto &item : rows) {
        const auto row = item.toObject();
        const auto sha = value(row, "sha256");
        const auto taskId = value(row, "task_id");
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
        auto bundle = evidenceBundleFromAttemptRow(row, plan);
        const auto recipeObj = bundle.value(QStringLiteral("plan")).toObject()
            .value(QStringLiteral("recipe")).toObject();
        const auto fp = recipeObj.isEmpty() ? QString{} : recipeFingerprint(recipeObj);
        if (!taskId.isEmpty()) {
            auto &tried = triedByTask[taskId];
            if (!fp.isEmpty() && !tried.contains(fp))
                tried.append(fp);
            bundle.insert(QStringLiteral("tried_recipes"), jsonArray(tried));
        } else if (!fp.isEmpty()) {
            bundle.insert(QStringLiteral("tried_recipes"), QJsonArray{fp});
        }
        bundles.append(bundle);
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
    const auto stage = value(bundle, "stage");
    const auto source = value(bundle, "source");
    const auto plan = bundle.value(QStringLiteral("plan")).toObject();
    const auto env = bundle.value(QStringLiteral("environment")).toObject();
    const auto expected = bundle.value(QStringLiteral("expected")).toObject();
    const auto report = bundle.contains(QStringLiteral("trial_report"))
        ? bundle.value(QStringLiteral("trial_report")).toObject()
        : bundle.value(QStringLiteral("evidence")).toObject();

    const bool synthesized = bundle.contains(QStringLiteral("synthesized"))
        ? bundle.value(QStringLiteral("synthesized")).toBool()
        : (source == QStringLiteral("normalized_batch_result"));
    const QJsonArray paddedFields = bundle.value(QStringLiteral("padded_fields")).toArray();
    const bool authentic = !synthesized && paddedFields.isEmpty();

    const QString expOutcome = normalizedExpectedOutcome(value(expected, "outcome"));
    const QString expCode = value(expected, "failure_code");
    const QString expOwner = value(expected, "failure_owner");

    // G6: Skip non-trial, non-terminal, or truncated evidence instead of misclassifying as trial verdicts.
    QString skipReason;
    if (stage == QStringLiteral("formal"))
        skipReason = QStringLiteral("formal_stage");
    else if (expOutcome == QStringLiteral("cancelled") || expOutcome == QStringLiteral("interrupted"))
        skipReason = QStringLiteral("non_terminal_outcome");
    else if (bundle.value(QStringLiteral("evidence_truncated")).toBool()
             || report.value(QStringLiteral("evidence_truncated")).toBool())
        skipReason = QStringLiteral("evidence_truncated");

    if (!skipReason.isEmpty()) {
        return QJsonObject{
            {QStringLiteral("bundle_id"), bundleId},
            {QStringLiteral("sha256"), sha},
            {QStringLiteral("sample"), sample},
            {QStringLiteral("source"), source},
            {QStringLiteral("stage"), stage},
            {QStringLiteral("authentic"), false},
            {QStringLiteral("synthesized"), synthesized},
            {QStringLiteral("padded_fields"), paddedFields},
            {QStringLiteral("replay_skipped"), true},
            {QStringLiteral("skip_reason"), skipReason},
            {QStringLiteral("expected_outcome"), expOutcome},
            {QStringLiteral("expected_failure_code"), expCode},
            {QStringLiteral("replayed_outcome"), QStringLiteral("skipped")},
            {QStringLiteral("replayed_failure_code"), QString()},
            {QStringLiteral("replayed_category"), QString()},
            {QStringLiteral("replayed_owner"), QString()},
            {QStringLiteral("retryable"), false},
            {QStringLiteral("case_key"), QString()},
            {QStringLiteral("message"), QString()},
            {QStringLiteral("reason_passthrough"), false},
            {QStringLiteral("desired_repairs"), QJsonArray{}},
            {QStringLiteral("candidate_recipe_ids"), QJsonArray{}},
            {QStringLiteral("candidate_recipes"), QJsonArray{}},
            {QStringLiteral("actions"), QJsonArray{}},
            {QStringLiteral("local_fallback_action"), QString()},
            {QStringLiteral("local_fallback_recipe_id"), QString()},
            {QStringLiteral("matches_expected"), true},
            {QStringLiteral("regression_kind"), QStringLiteral("none")}
        };
    }

    const QString productName = value(plan, "name").isEmpty() ? sample : value(plan, "name");
    const QString expectedWindow = value(env, "expected_window");
    const QString wineVersion = value(env, "wine_version");
    const QString arch = value(plan, "arch");
    const QString winVersion = value(plan, "win_version").isEmpty() ? QStringLiteral("win7") : value(plan, "win_version");
    const QStringList triedRecipes = strings(bundle.value(QStringLiteral("tried_recipes")).toArray());
    const QStringList currentVerbs = strings(plan.value(QStringLiteral("runtime_verbs")).toArray());

    // Pure classification using the exact live decision path.
    const QString replayedCode = classifyTrialFailure(report, productName, expectedWindow, sha);
    const bool passed = replayedCode.isEmpty();
    const QString replayedOutcome = passed ? QStringLiteral("passed") : QStringLiteral("failed");

    QString replayedCategory, replayedOwner, caseKey, message;
    bool retryable = false;
    bool reasonPassthrough = false;
    QStringList desiredRepairs;
    QJsonArray candidateRecipes;
    QJsonArray candidateRecipeIds;
    QJsonArray actions;
    QStringList matchedRules;
    QString localFallbackAction;
    QString localFallbackRecipeId;

    if (!passed) {
        // G2: Detect whether trialFailure genuinely re-derived replayedCode or merely echoed report["reason"].
        if (value(report, "status") != QStringLiteral("ok") && !value(report, "reason").isEmpty()
                && value(report, "reason") == replayedCode) {
            QJsonObject stripped = report;
            stripped.remove(QStringLiteral("reason"));
            const QString withoutHint = classifyTrialFailure(stripped, productName, expectedWindow, sha);
            reasonPassthrough = (withoutHint != replayedCode);
        }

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
        const auto rawRepairs = offlineStartupRepairsForCache(repairInput, arch, sha, wineVersion, availableCache, true);
        for (const auto &v : rawRepairs)
            if (!currentVerbs.contains(v))
                desiredRepairs.append(v);

        // G3: Invoke the EXACT shared action selector used by live taskstream.cpp!
        QJsonObject normPlan = plan;
        normPlan.insert(QStringLiteral("win_version"), winVersion);
        TrialActionInput actionInput;
        actionInput.reason = replayedCode;
        actionInput.plan = normPlan;
        actionInput.evidence = report;
        actionInput.currentVerbs = currentVerbs;
        actionInput.offlineRepairs = desiredRepairs;
        actionInput.triedRecipes = triedRecipes;
        actionInput.titles = report.value(QStringLiteral("observed_window_titles")).toArray();
        actionInput.canReinstall = true;
        actionInput.canAttemptMore = true;
        actionInput.extensionUsed = false;
        actionInput.cachedWineMonoAvailable = availableCache.contains(QStringLiteral("*"))
            || availableCache.contains(QStringLiteral("wine-mono"));
        actionInput.canTryX64 = (arch == QStringLiteral("x86"));
        actionInput.wineWow64 = true;
        actionInput.snapshotReady = true;
        const auto actionDecision = selectTrialActions(actionInput);

        candidateRecipes = actionDecision.candidateRecipes;
        for (const auto &entry : candidateRecipes)
            candidateRecipeIds.append(value(entry.toObject(), "id"));
        actions = actionDecision.actions;
        matchedRules = actionDecision.matchedRuleIds;
        localFallbackAction = actionDecision.localFallbackAction;
        localFallbackRecipeId = actionDecision.localFallbackRecipeId;
    }

    QString regressionKind = QStringLiteral("none");
    bool matchesExpected = true;
    if (!expOutcome.isEmpty() && expOutcome != QStringLiteral("cancelled")
            && expOutcome != QStringLiteral("interrupted")) {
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
        {QStringLiteral("source"), source},
        {QStringLiteral("stage"), stage},
        {QStringLiteral("authentic"), authentic},
        {QStringLiteral("synthesized"), synthesized},
        {QStringLiteral("padded_fields"), paddedFields},
        {QStringLiteral("replay_skipped"), false},
        {QStringLiteral("skip_reason"), QString()},
        {QStringLiteral("expected_outcome"), expOutcome},
        {QStringLiteral("expected_failure_code"), expCode},
        {QStringLiteral("replayed_outcome"), replayedOutcome},
        {QStringLiteral("replayed_failure_code"), replayedCode},
        {QStringLiteral("replayed_category"), replayedCategory},
        {QStringLiteral("replayed_owner"), replayedOwner},
        {QStringLiteral("retryable"), retryable},
        {QStringLiteral("case_key"), caseKey},
        {QStringLiteral("message"), message},
        {QStringLiteral("reason_passthrough"), reasonPassthrough},
        {QStringLiteral("desired_repairs"), jsonArray(desiredRepairs)},
        {QStringLiteral("candidate_recipe_ids"), candidateRecipeIds},
        {QStringLiteral("candidate_recipes"), candidateRecipes},
        {QStringLiteral("actions"), actions},
        {QStringLiteral("matched_rules"), jsonArray(matchedRules)},
        {QStringLiteral("local_fallback_action"), localFallbackAction},
        {QStringLiteral("local_fallback_recipe_id"), localFallbackRecipeId},
        {QStringLiteral("matches_expected"), matchesExpected},
        {QStringLiteral("regression_kind"), regressionKind}
    };
}

QJsonObject replayEvidenceArchive(const QJsonObject &archive, const QSet<QString> &availableCache,
                                  const QString &archiveSha256)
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

    const QString boundArchiveSha = archiveSha256.isEmpty() ? digest(archive) : archiveSha256;

    QJsonArray results;
    QJsonArray regressions;
    QJsonArray improvements;
    QHash<QString, int> byOwner, byCategory, byCode, skippedByReason;
    int passed = 0;
    int failed = 0;
    int skipped = 0;
    int authenticTotal = 0;
    int authenticPassed = 0;
    int authenticFailed = 0;
    int synthesizedTotal = 0;
    int reclassifiedFailures = 0;
    int passthroughFailures = 0;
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

        if (verdict.value(QStringLiteral("replay_skipped")).toBool()) {
            ++skipped;
            skippedByReason[value(verdict, "skip_reason")] += 1;
            continue;
        }

        const bool isAuth = verdict.value(QStringLiteral("authentic")).toBool();
        if (isAuth)
            ++authenticTotal;
        else
            ++synthesizedTotal;

        const auto outcome = value(verdict, "replayed_outcome");
        if (outcome == QStringLiteral("passed")) {
            ++passed;
            if (isAuth) ++authenticPassed;
        } else {
            ++failed;
            if (isAuth) ++authenticFailed;
            if (verdict.value(QStringLiteral("reason_passthrough")).toBool())
                ++passthroughFailures;
            else
                ++reclassifiedFailures;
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

    const int evaluated = passed + failed;
    const int solvableTotal = qMax(0, evaluated - externalBlocked);

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("archive_sha256"), boundArchiveSha},
        {QStringLiteral("rules_version"), RulesVersion},
        {QStringLiteral("taxonomy_revision"), failureTaxonomyRevision()},
        {QStringLiteral("duration_ms"), static_cast<double>(timer.elapsed())},
        {QStringLiteral("total"), evaluated},
        {QStringLiteral("skipped"), skipped},
        {QStringLiteral("skipped_by_reason"), sortedCountArray(skippedByReason, QStringLiteral("reason"))},
        {QStringLiteral("passed"), passed},
        {QStringLiteral("failed"), failed},
        {QStringLiteral("authentic_total"), authenticTotal},
        {QStringLiteral("authentic_passed"), authenticPassed},
        {QStringLiteral("authentic_failed"), authenticFailed},
        {QStringLiteral("synthesized_total"), synthesizedTotal},
        {QStringLiteral("reclassified_failures"), reclassifiedFailures},
        {QStringLiteral("passthrough_failures"), passthroughFailures},
        {QStringLiteral("overall_pass_rate"), ratio(passed, evaluated)},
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

QJsonObject evaluateReplayGate(const QJsonObject &baselineReplay,
                               const QJsonObject &candidateReplay,
                               const ReplayGateOptions &options)
{
    const auto baseResults = baselineReplay.value(QStringLiteral("results")).toArray();
    const auto candResults = candidateReplay.value(QStringLiteral("results")).toArray();
    if (baseResults.isEmpty() || candResults.isEmpty())
        throw Error(QStringLiteral("回归门禁需要包含非空 results 的基线与候选回放报告。"));

    const QString baseArchiveSha = value(baselineReplay, "archive_sha256");
    const QString candArchiveSha = value(candidateReplay, "archive_sha256");
    const bool archiveHashMismatch = options.enforceArchiveHash
        && !baseArchiveSha.isEmpty() && !candArchiveSha.isEmpty()
        && baseArchiveSha != candArchiveSha;

    const auto keyOf = [](const QJsonObject &entry) {
        const auto id = value(entry, "bundle_id");
        return id.isEmpty() ? value(entry, "sha256") : id;
    };
    const auto isAuthenticEntry = [](const QJsonObject &entry) {
        return entry.contains(QStringLiteral("authentic"))
            ? entry.value(QStringLiteral("authentic")).toBool()
            : !entry.value(QStringLiteral("synthesized")).toBool();
    };

    QHash<QString, QJsonObject> candByKey;
    for (const auto &item : candResults) {
        const auto obj = item.toObject();
        const auto key = keyOf(obj);
        if (!key.isEmpty())
            candByKey.insert(key, obj);
    }

    QJsonArray passToFail, authenticPassToFail, failToPass, missingPassed, authenticMissingPassed;
    QJsonArray reasonChanged, ownerChanged, recipeChanged, repairChanged, actionChanged, fallbackActionChanged;
    int baselinePassed = 0;
    int baselineAuthenticPassed = 0;
    int candidatePassed = 0;
    int candidateAuthenticPassed = 0;
    for (const auto &item : candResults) {
        const auto obj = item.toObject();
        if (value(obj, "replayed_outcome") == QStringLiteral("passed")) {
            ++candidatePassed;
            if (isAuthenticEntry(obj))
                ++candidateAuthenticPassed;
        }
    }

    for (const auto &item : baseResults) {
        const auto base = item.toObject();
        const auto key = keyOf(base);
        const auto baseOutcome = value(base, "replayed_outcome");
        if (baseOutcome == QStringLiteral("skipped"))
            continue;
        const bool auth = isAuthenticEntry(base);
        if (baseOutcome == QStringLiteral("passed")) {
            ++baselinePassed;
            if (auth)
                ++baselineAuthenticPassed;
        }

        const auto found = candByKey.constFind(key);
        if (found == candByKey.constEnd()) {
            if (baseOutcome == QStringLiteral("passed")) {
                const QJsonObject entry{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sha256"), value(base, "sha256")},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("authentic"), auth}
                };
                missingPassed.append(entry);
                if (auth)
                    authenticMissingPassed.append(entry);
            }
            continue;
        }
        const auto cand = found.value();
        const auto candOutcome = value(cand, "replayed_outcome");

        if (baseOutcome == QStringLiteral("passed") && candOutcome != QStringLiteral("passed")) {
            const QJsonObject entry{
                {QStringLiteral("bundle_id"), key},
                {QStringLiteral("sha256"), value(base, "sha256")},
                {QStringLiteral("sample"), value(base, "sample")},
                {QStringLiteral("authentic"), auth},
                {QStringLiteral("candidate_failure_code"), value(cand, "replayed_failure_code")},
                {QStringLiteral("candidate_owner"), value(cand, "replayed_owner")}
            };
            passToFail.append(entry);
            if (auth)
                authenticPassToFail.append(entry);
        } else if (baseOutcome != QStringLiteral("passed") && candOutcome == QStringLiteral("passed")) {
            failToPass.append(QJsonObject{
                {QStringLiteral("bundle_id"), key},
                {QStringLiteral("sha256"), value(base, "sha256")},
                {QStringLiteral("sample"), value(base, "sample")},
                {QStringLiteral("authentic"), auth},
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
            // G3: Compare candidate action list & deterministic fallback action!
            if (base.value(QStringLiteral("actions")).toArray()
                    != cand.value(QStringLiteral("actions")).toArray()) {
                actionChanged.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("from"), base.value(QStringLiteral("actions")).toArray()},
                    {QStringLiteral("to"), cand.value(QStringLiteral("actions")).toArray()}
                });
            }
            if (value(base, "local_fallback_action") != value(cand, "local_fallback_action")) {
                fallbackActionChanged.append(QJsonObject{
                    {QStringLiteral("bundle_id"), key},
                    {QStringLiteral("sample"), value(base, "sample")},
                    {QStringLiteral("from"), value(base, "local_fallback_action")},
                    {QStringLiteral("to"), value(cand, "local_fallback_action")}
                });
            }
        }
    }

    const bool passRegressed = options.authenticOnlyForPassGate
        ? (!authenticPassToFail.isEmpty() || !authenticMissingPassed.isEmpty())
        : (!passToFail.isEmpty() || !missingPassed.isEmpty());
    const bool actionDrifted = options.enforceActionParity
        && (!actionChanged.isEmpty() || !fallbackActionChanged.isEmpty()
            || !recipeChanged.isEmpty() || !repairChanged.isEmpty());
    const bool ratchetRequired = options.enforceRatchet && !failToPass.isEmpty();
    const bool gatePassed = !archiveHashMismatch && !passRegressed && !actionDrifted && !ratchetRequired;

    QStringList failReasons;
    if (archiveHashMismatch) failReasons.append(QStringLiteral("archive_sha256_mismatch"));
    if (passRegressed) failReasons.append(QStringLiteral("pass_regression"));
    if (actionDrifted) failReasons.append(QStringLiteral("action_or_recipe_drift"));
    if (ratchetRequired) failReasons.append(QStringLiteral("ratchet_rebaseline_required"));

    return QJsonObject{
        {QStringLiteral("schema_version"), EvidenceBundleSchemaVersion},
        {QStringLiteral("gate_passed"), gatePassed},
        {QStringLiteral("gate_fail_reasons"), jsonArray(failReasons)},
        {QStringLiteral("archive_hash_mismatch"), archiveHashMismatch},
        {QStringLiteral("baseline_archive_sha256"), baseArchiveSha},
        {QStringLiteral("candidate_archive_sha256"), candArchiveSha},
        {QStringLiteral("ratchet_rebaseline_required"), ratchetRequired},
        {QStringLiteral("action_parity_failed"), actionDrifted},
        {QStringLiteral("authentic_only_pass_gate"), options.authenticOnlyForPassGate},
        {QStringLiteral("baseline_rules_version"), baselineReplay.value(QStringLiteral("rules_version")).toInt()},
        {QStringLiteral("candidate_rules_version"), candidateReplay.value(QStringLiteral("rules_version")).toInt()},
        {QStringLiteral("baseline_total"), baseResults.size()},
        {QStringLiteral("candidate_total"), candResults.size()},
        {QStringLiteral("baseline_passed"), baselinePassed},
        {QStringLiteral("baseline_authentic_passed"), baselineAuthenticPassed},
        {QStringLiteral("candidate_passed"), candidatePassed},
        {QStringLiteral("candidate_authentic_passed"), candidateAuthenticPassed},
        {QStringLiteral("net_passed_delta"), candidatePassed - baselinePassed},
        {QStringLiteral("pass_to_fail_count"), passToFail.size()},
        {QStringLiteral("authentic_pass_to_fail_count"), authenticPassToFail.size()},
        {QStringLiteral("missing_passed_count"), missingPassed.size()},
        {QStringLiteral("authentic_missing_passed_count"), authenticMissingPassed.size()},
        {QStringLiteral("fail_to_pass_count"), failToPass.size()},
        {QStringLiteral("reason_changed_count"), reasonChanged.size()},
        {QStringLiteral("owner_changed_count"), ownerChanged.size()},
        {QStringLiteral("recipe_changed_count"), recipeChanged.size()},
        {QStringLiteral("repair_changed_count"), repairChanged.size()},
        {QStringLiteral("action_changed_count"), actionChanged.size()},
        {QStringLiteral("fallback_action_changed_count"), fallbackActionChanged.size()},
        {QStringLiteral("pass_to_fail"), passToFail},
        {QStringLiteral("authentic_pass_to_fail"), authenticPassToFail},
        {QStringLiteral("missing_passed"), missingPassed},
        {QStringLiteral("authentic_missing_passed"), authenticMissingPassed},
        {QStringLiteral("fail_to_pass"), failToPass},
        {QStringLiteral("reason_changed"), reasonChanged},
        {QStringLiteral("owner_changed"), ownerChanged},
        {QStringLiteral("recipe_changed"), recipeChanged},
        {QStringLiteral("repair_changed"), repairChanged},
        {QStringLiteral("action_changed"), actionChanged},
        {QStringLiteral("fallback_action_changed"), fallbackActionChanged}
    };
}

QString formatReplayGateSummary(const QJsonObject &gate)
{
    const bool ok = gate.value(QStringLiteral("gate_passed")).toBool();
    const QStringList reasons = strings(gate.value(QStringLiteral("gate_fail_reasons")).toArray());
    QStringList lines{
        bi("回归门禁结果：%1", "Regression Gate Result: %1").arg(ok
            ? bi("PASS（原始已通过样本零回退，动作与配方选择一致）",
                 "PASS (zero regressions on authentic passing samples, action and recipe parity preserved)")
            : bi("FAIL（阻断项：%1）", "FAIL (blockers: %1)").arg(reasons.join(QStringLiteral(", ")))),
        bi("基线通过：%1 / %2（其中原始未修补通过 %3，rules v%4）",
           "Baseline passed: %1 / %2 (authentic %3, rules v%4)")
            .arg(gate.value(QStringLiteral("baseline_passed")).toInt())
            .arg(gate.value(QStringLiteral("baseline_total")).toInt())
            .arg(gate.value(QStringLiteral("baseline_authentic_passed")).toInt())
            .arg(gate.value(QStringLiteral("baseline_rules_version")).toInt()),
        bi("候选通过：%1 / %2（其中原始未修补通过 %3，rules v%4，净变化 %5）",
           "Candidate passed: %1 / %2 (authentic %3, rules v%4, net delta %5)")
            .arg(gate.value(QStringLiteral("candidate_passed")).toInt())
            .arg(gate.value(QStringLiteral("candidate_total")).toInt())
            .arg(gate.value(QStringLiteral("candidate_authentic_passed")).toInt())
            .arg(gate.value(QStringLiteral("candidate_rules_version")).toInt())
            .arg(gate.value(QStringLiteral("net_passed_delta")).toInt()),
        bi("回退（pass→fail）：总 %1 / 原始 %2 | 缺失已通过：总 %3 / 原始 %4 | 新增通过（fail→pass）：%5",
           "Regressions (pass->fail): total %1 / authentic %2 | Missing passed: total %3 / authentic %4 | Improvements (fail->pass): %5")
            .arg(gate.value(QStringLiteral("pass_to_fail_count")).toInt())
            .arg(gate.value(QStringLiteral("authentic_pass_to_fail_count")).toInt())
            .arg(gate.value(QStringLiteral("missing_passed_count")).toInt())
            .arg(gate.value(QStringLiteral("authentic_missing_passed_count")).toInt())
            .arg(gate.value(QStringLiteral("fail_to_pass_count")).toInt()),
        bi("故障码变化：%1 | 归属变化：%2 | 动作变化：%3 | 回退动作变化：%4 | 配方变化：%5 | 修复变化：%6",
           "Reason changes: %1 | Owner changes: %2 | Action changes: %3 | Fallback changes: %4 | Recipe changes: %5 | Repair changes: %6")
            .arg(gate.value(QStringLiteral("reason_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("owner_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("action_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("fallback_action_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("recipe_changed_count")).toInt())
            .arg(gate.value(QStringLiteral("repair_changed_count")).toInt())
    };
    if (gate.value(QStringLiteral("archive_hash_mismatch")).toBool()) {
        lines.append(QStringLiteral("  [ARCHIVE_MISMATCH] baseline=%1 candidate=%2")
            .arg(value(gate, "baseline_archive_sha256").left(16), value(gate, "candidate_archive_sha256").left(16)));
    }
    if (gate.value(QStringLiteral("ratchet_rebaseline_required")).toBool()) {
        lines.append(bi("  [RATCHET] 检测到 %1 个 fail→pass 改善，请执行 rebaseline 锁定新基线（避免后续再次退回失败）。",
                        "  [RATCHET] Detected %1 fail->pass improvement(s); run rebaseline to lock in the new baseline.")
            .arg(gate.value(QStringLiteral("fail_to_pass_count")).toInt()));
    }
    const auto p2f = gate.value(QStringLiteral("pass_to_fail")).toArray();
    for (int i = 0; i < p2f.size() && i < 20; ++i) {
        const auto item = p2f.at(i).toObject();
        lines.append(QStringLiteral("  [REGRESSION%1] %2 (%3) -> %4 [%5]")
            .arg(item.value(QStringLiteral("authentic")).toBool() ? QStringLiteral(":AUTH") : QStringLiteral(":SYNTH"),
                 value(item, "sample"), value(item, "bundle_id"),
                 value(item, "candidate_failure_code"), value(item, "candidate_owner")));
    }
    const auto actChg = gate.value(QStringLiteral("action_changed")).toArray();
    for (int i = 0; i < actChg.size() && i < 10; ++i) {
        const auto item = actChg.at(i).toObject();
        lines.append(QStringLiteral("  [ACTION_DRIFT] %1 (%2) %3 -> %4")
            .arg(value(item, "sample"), value(item, "bundle_id"),
                 compact(item.value(QStringLiteral("from")).toArray()),
                 compact(item.value(QStringLiteral("to")).toArray())));
    }
    return lines.join(QLatin1Char('\n'));
}

} // namespace ExeHarbor
