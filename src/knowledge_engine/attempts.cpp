#include "attempts.h"
#include "failuretaxonomy.h"

#include <QHash>
#include <QJsonDocument>
#include <QSet>
#include <QVector>
#include <algorithm>

namespace ExeHarbor {

namespace {

// A null QString binds as SQL NULL, which bypasses column defaults and violates NOT NULL.
QVariant text(const QString &value)
{
    return value.isNull() ? QStringLiteral("") : value;
}

double pctRatio(int num, int den)
{
    if (den <= 0)
        return 0.0;
    return qRound64((static_cast<double>(num) / static_cast<double>(den)) * 10000.0) / 10000.0;
}

const QSet<QString> &nonSolvableOwners()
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

struct PassFailCount {
    int passed = 0;
    int failed = 0;
    int cancelled = 0;
    int total() const { return passed + failed + cancelled; }
};

QJsonArray formatGroupTable(const QHash<QString, PassFailCount> &groups, const QString &keyName)
{
    QVector<QPair<QString, PassFailCount>> list;
    list.reserve(groups.size());
    for (auto it = groups.constBegin(); it != groups.constEnd(); ++it)
        list.append({it.key(), it.value()});
    std::sort(list.begin(), list.end(), [](const auto &a, const auto &b) {
        if (a.second.total() != b.second.total())
            return a.second.total() > b.second.total();
        return a.first < b.first;
    });
    QJsonArray out;
    for (const auto &item : list) {
        const int denom = item.second.passed + item.second.failed;
        out.append(QJsonObject{
            {keyName, item.first},
            {QStringLiteral("passed"), item.second.passed},
            {QStringLiteral("failed"), item.second.failed},
            {QStringLiteral("cancelled"), item.second.cancelled},
            {QStringLiteral("total"), item.second.total()},
            {QStringLiteral("pass_rate"), pctRatio(item.second.passed, denom)}
        });
    }
    return out;
}

}

QStringList attemptSources()
{
    return {QStringLiteral("task_stream"), QStringLiteral("cli")};
}

QStringList attemptStages()
{
    return {QStringLiteral("trial"), QStringLiteral("formal")};
}

QStringList attemptOutcomes()
{
    return {QStringLiteral("passed"), QStringLiteral("failed"), QStringLiteral("reused"),
            QStringLiteral("cancelled"), QStringLiteral("interrupted")};
}

QJsonObject boundedEvidence(const QJsonObject &evidence, int maximumBytes)
{
    if (maximumBytes <= 0)
        maximumBytes = AttemptEvidenceLimit;
    const auto bytes = [](const QJsonObject &object) { return compact(object).toUtf8().size(); };
    const auto total = bytes(evidence);
    if (total <= maximumBytes)
        return evidence;

    QVector<QPair<qsizetype, QString>> weights;
    for (auto it = evidence.begin(); it != evidence.end(); ++it)
        weights.append({QJsonDocument(QJsonArray{it.value()}).toJson(QJsonDocument::Compact).size(), it.key()});
    std::sort(weights.begin(), weights.end(), [](const auto &left, const auto &right) {
        return left.first != right.first ? left.first > right.first : left.second < right.second;
    });
    auto reduced = evidence;
    reduced["evidence_truncated"] = true;
    for (const auto &weight : weights) {
        reduced[weight.second] = QJsonObject{{"omitted_bytes", static_cast<double>(weight.first)}};
        if (bytes(reduced) <= maximumBytes)
            return reduced;
    }
    return {{"evidence_truncated", true}, {"omitted_bytes", static_cast<double>(total)}};
}

qint64 recordAttempt(Database &db, const AttemptRecord &record)
{
    if (!attemptSources().contains(record.source) || !attemptStages().contains(record.stage)
            || !attemptOutcomes().contains(record.outcome))
        throw Error(bi("安装尝试记录的来源、阶段或结果无效。", "Install attempt record has invalid source, stage, or outcome."));
    if (!isSha(record.sha256))
        throw Error(bi("安装尝试记录缺少有效的 SHA-256。", "Install attempt record is missing a valid SHA-256."));

    // Passed and reused attempts carry no failure; a failure without a code stays explicit.
    QString code;
    if (record.outcome == "failed")
        code = record.failureCode.isEmpty() ? QStringLiteral("unverified") : record.failureCode;
    else if (record.outcome == "cancelled")
        code = record.failureCode;
    QString category, owner;
    if (!code.isEmpty()) {
        const auto info = failureInfo(code);
        category = info.category;
        owner = failureOwners().contains(record.failureOwner) ? record.failureOwner : info.owner;
    }
    const double started = record.startedAt > 0 ? record.startedAt : now();
    const double finished = record.finishedAt >= started ? record.finishedAt : now();
    QStringList verbs = record.runtimeVerbs;
    verbs.sort();

    const auto inserted = db.query(
        "INSERT INTO attempts(task_id,source,sha256,stage,attempt,environment,wine_version,wine_runtime,win_version,"
        "arch,installer,framework,recipe_json,runtime_verbs_json,snapshot_reused,rules_version,outcome,failure_code,"
        "failure_category,failure_owner,taxonomy_revision,evidence_json,started_at,finished_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        {text(record.taskId), record.source, record.sha256, record.stage, record.attempt, text(record.environment),
         text(record.wineVersion), text(record.wineRuntime), text(record.winVersion), text(record.arch),
         text(record.installer), text(record.framework),
         compact(record.recipe), compact(jsonArray(verbs)), record.snapshotReused ? 1 : 0, record.rulesVersion,
         record.outcome, text(code), text(category), text(owner), failureTaxonomyRevision(),
         compact(boundedEvidence(record.evidence)), started, std::max(finished, started)});
    const auto id = inserted.lastInsertId().toLongLong();
    if (id > AttemptRetentionRows)
        db.query("DELETE FROM attempts WHERE id<=?", {id - AttemptRetentionRows});
    return id;
}

qint64 recordAttemptQuietly(Database *db, const AttemptRecord &record) noexcept
{
    if (!db)
        return -1;
    try {
        return recordAttempt(*db, record);
    } catch (...) {
        return -1;
    }
}

QJsonObject summarizeAttempts(Database &db, const AttemptsReportFilter &filter)
{
    const bool hasTable = !db.one(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='attempts'")).isEmpty();
    QJsonArray rows;
    if (hasTable) {
        QStringList clauses;
        QVariantList args;
        if (!filter.stage.isEmpty()) {
            clauses.append(QStringLiteral("stage=?"));
            args.append(filter.stage);
        }
        if (!filter.source.isEmpty()) {
            clauses.append(QStringLiteral("source=?"));
            args.append(filter.source);
        }
        if (!filter.wineVersion.isEmpty()) {
            clauses.append(QStringLiteral("wine_version=?"));
            args.append(filter.wineVersion);
        }
        if (filter.rulesVersion >= 0) {
            clauses.append(QStringLiteral("rules_version=?"));
            args.append(filter.rulesVersion);
        }
        if (filter.since > 0) {
            clauses.append(QStringLiteral("started_at>=?"));
            args.append(filter.since);
        }
        QString sql = QStringLiteral(
            "SELECT id,sha256,stage,source,wine_version,win_version,arch,installer,framework,"
            "recipe_json,rules_version,outcome,failure_code,failure_category,failure_owner "
            "FROM attempts");
        if (!clauses.isEmpty())
            sql += QStringLiteral(" WHERE ") + clauses.join(QStringLiteral(" AND "));
        sql += QStringLiteral(" ORDER BY id ASC");

        rows = db.all(sql, args);
    }

    int rawPassed = 0, rawFailed = 0, rawReused = 0, rawCancelled = 0, rawInterrupted = 0;
    // G8: Deduplicate per sha256 using the latest completed non-cancelled/non-interrupted attempt,
    // preferring trial stage when filter.stage is unset; never let a later cancellation erase a completed verdict.
    QHash<QString, QJsonObject> completedTrialBySha;
    QHash<QString, QJsonObject> completedFormalBySha;
    QHash<QString, QJsonObject> fallbackNonTerminalBySha;
    QSet<QString> seenShas;
    QHash<QString, int> ownerAttempts, categoryAttempts, codeAttempts;
    QHash<QString, PassFailCount> byRecipe;
    const QString recipeStageScope = filter.stage.isEmpty() ? QStringLiteral("trial") : filter.stage;

    for (const auto &item : rows) {
        const auto row = item.toObject();
        const auto sha = value(row, "sha256");
        const auto stage = value(row, "stage");
        const auto outcome = value(row, "outcome");
        if (outcome == QStringLiteral("passed"))
            ++rawPassed;
        else if (outcome == QStringLiteral("reused"))
            ++rawReused;
        else if (outcome == QStringLiteral("failed"))
            ++rawFailed;
        else if (outcome == QStringLiteral("cancelled"))
            ++rawCancelled;
        else if (outcome == QStringLiteral("interrupted"))
            ++rawInterrupted;

        const bool isCompleted = (outcome == QStringLiteral("passed")
                                  || outcome == QStringLiteral("reused")
                                  || outcome == QStringLiteral("failed"));
        if (!sha.isEmpty()) {
            seenShas.insert(sha);
            if (isCompleted) {
                if (stage == QStringLiteral("trial"))
                    completedTrialBySha.insert(sha, row);
                else
                    completedFormalBySha.insert(sha, row);
            } else {
                fallbackNonTerminalBySha.insert(sha, row);
            }
        }

        // G8: Avoid double-counting trial + formal in by_recipe when filter.stage is empty.
        if (stage == recipeStageScope) {
            const auto recipeKey = value(row, "recipe_json").isEmpty() ? QStringLiteral("{}") : value(row, "recipe_json");
            if (outcome == QStringLiteral("passed") || outcome == QStringLiteral("reused"))
                byRecipe[recipeKey].passed += 1;
            else if (outcome == QStringLiteral("failed"))
                byRecipe[recipeKey].failed += 1;
            else if (outcome == QStringLiteral("cancelled") || outcome == QStringLiteral("interrupted"))
                byRecipe[recipeKey].cancelled += 1;
        }

        if (outcome == QStringLiteral("failed")) {
            const auto owner = value(row, "failure_owner").isEmpty() ? QStringLiteral("unresolved") : value(row, "failure_owner");
            const auto cat = value(row, "failure_category").isEmpty() ? QStringLiteral("unclassified") : value(row, "failure_category");
            const auto code = value(row, "failure_code").isEmpty() ? QStringLiteral("unverified") : value(row, "failure_code");
            ownerAttempts[owner] += 1;
            categoryAttempts[cat] += 1;
            codeAttempts[code] += 1;
        }
    }

    QHash<QString, QJsonObject> latestBySha;
    for (const auto &sha : seenShas) {
        if (completedTrialBySha.contains(sha))
            latestBySha.insert(sha, completedTrialBySha.value(sha));
        else if (completedFormalBySha.contains(sha))
            latestBySha.insert(sha, completedFormalBySha.value(sha));
        else if (fallbackNonTerminalBySha.contains(sha))
            latestBySha.insert(sha, fallbackNonTerminalBySha.value(sha));
    }

    int samplePassed = 0, sampleFailed = 0, sampleCancelled = 0, externalBlockedSamples = 0;
    QHash<QString, int> ownerSamples, categorySamples, codeSamples;
    QHash<QString, PassFailCount> byInstaller, byFramework, byWine, byRules;

    for (auto it = latestBySha.constBegin(); it != latestBySha.constEnd(); ++it) {
        const auto row = it.value();
        const auto outcome = value(row, "outcome");
        const bool isPass = outcome == QStringLiteral("passed") || outcome == QStringLiteral("reused");
        const bool isFail = outcome == QStringLiteral("failed");

        const auto inst = value(row, "installer").isEmpty() ? QStringLiteral("unknown") : value(row, "installer");
        const auto fw = value(row, "framework").isEmpty() ? QStringLiteral("unknown") : value(row, "framework");
        const auto wine = value(row, "wine_version").isEmpty() ? QStringLiteral("unknown") : value(row, "wine_version");
        const auto rules = QStringLiteral("v%1").arg(row.value(QStringLiteral("rules_version")).toInt());

        auto tally = [&](QHash<QString, PassFailCount> &map, const QString &k) {
            if (isPass) map[k].passed += 1;
            else if (isFail) map[k].failed += 1;
            else map[k].cancelled += 1;
        };
        tally(byInstaller, inst);
        tally(byFramework, fw);
        tally(byWine, wine);
        tally(byRules, rules);

        if (isPass) {
            ++samplePassed;
        } else if (isFail) {
            ++sampleFailed;
            const auto owner = value(row, "failure_owner").isEmpty() ? QStringLiteral("unresolved") : value(row, "failure_owner");
            const auto cat = value(row, "failure_category").isEmpty() ? QStringLiteral("unclassified") : value(row, "failure_category");
            const auto code = value(row, "failure_code").isEmpty() ? QStringLiteral("unverified") : value(row, "failure_code");
            ownerSamples[owner] += 1;
            categorySamples[cat] += 1;
            codeSamples[code] += 1;
            if (nonSolvableOwners().contains(owner))
                ++externalBlockedSamples;
        } else {
            ++sampleCancelled;
        }
    }

    const int totalSamples = latestBySha.size();
    const int evaluatedSamples = samplePassed + sampleFailed;
    const int solvableSamples = qMax(0, evaluatedSamples - externalBlockedSamples);

    // Build sorted breakdown arrays
    auto buildOwnerArray = [&]() {
        QSet<QString> keys = QSet<QString>::fromList(ownerSamples.keys() + ownerAttempts.keys());
        QVector<QString> sorted = keys.values().toVector();
        std::sort(sorted.begin(), sorted.end(), [&](const QString &a, const QString &b) {
            if (ownerSamples.value(a) != ownerSamples.value(b))
                return ownerSamples.value(a) > ownerSamples.value(b);
            if (ownerAttempts.value(a) != ownerAttempts.value(b))
                return ownerAttempts.value(a) > ownerAttempts.value(b);
            return a < b;
        });
        QJsonArray arr;
        for (const auto &k : sorted) {
            arr.append(QJsonObject{
                {QStringLiteral("owner"), k},
                {QStringLiteral("samples"), ownerSamples.value(k)},
                {QStringLiteral("attempts"), ownerAttempts.value(k)},
                {QStringLiteral("solvable"), !nonSolvableOwners().contains(k)}
            });
        }
        return arr;
    };

    auto buildCategoryArray = [&]() {
        QSet<QString> keys = QSet<QString>::fromList(categorySamples.keys() + categoryAttempts.keys());
        QVector<QString> sorted = keys.values().toVector();
        std::sort(sorted.begin(), sorted.end(), [&](const QString &a, const QString &b) {
            if (categorySamples.value(a) != categorySamples.value(b))
                return categorySamples.value(a) > categorySamples.value(b);
            return a < b;
        });
        QJsonArray arr;
        for (const auto &k : sorted) {
            arr.append(QJsonObject{
                {QStringLiteral("category"), k},
                {QStringLiteral("samples"), categorySamples.value(k)},
                {QStringLiteral("attempts"), categoryAttempts.value(k)}
            });
        }
        return arr;
    };

    auto buildCodeArray = [&]() {
        QSet<QString> keys = QSet<QString>::fromList(codeSamples.keys() + codeAttempts.keys());
        QVector<QString> sorted = keys.values().toVector();
        std::sort(sorted.begin(), sorted.end(), [&](const QString &a, const QString &b) {
            if (codeSamples.value(a) != codeSamples.value(b))
                return codeSamples.value(a) > codeSamples.value(b);
            if (codeAttempts.value(a) != codeAttempts.value(b))
                return codeAttempts.value(a) > codeAttempts.value(b);
            return a < b;
        });
        QJsonArray arr;
        for (const auto &k : sorted) {
            const auto info = failureInfo(k);
            arr.append(QJsonObject{
                {QStringLiteral("code"), k},
                {QStringLiteral("category"), info.category},
                {QStringLiteral("owner"), info.owner},
                {QStringLiteral("retryable"), info.retryable},
                {QStringLiteral("samples"), codeSamples.value(k)},
                {QStringLiteral("attempts"), codeAttempts.value(k)}
            });
        }
        return arr;
    };

    return QJsonObject{
        {QStringLiteral("schema_version"), 1},
        {QStringLiteral("taxonomy_revision"), failureTaxonomyRevision()},
        {QStringLiteral("total_attempts"), rows.size()},
        {QStringLiteral("attempt_outcomes"), QJsonObject{
            {QStringLiteral("passed"), rawPassed},
            {QStringLiteral("reused"), rawReused},
            {QStringLiteral("failed"), rawFailed},
            {QStringLiteral("cancelled"), rawCancelled},
            {QStringLiteral("interrupted"), rawInterrupted}
        }},
        {QStringLiteral("methodology"), QJsonObject{
            {QStringLiteral("deduplication"), QStringLiteral("latest_completed_non_cancelled_prefer_trial")},
            {QStringLiteral("recipe_stage_scope"), recipeStageScope},
            {QStringLiteral("stage_filter"), filter.stage},
            {QStringLiteral("wine_version_filter"), filter.wineVersion},
            {QStringLiteral("rules_version_filter"), filter.rulesVersion}
        }},
        {QStringLiteral("total_samples"), totalSamples},
        {QStringLiteral("passed_samples"), samplePassed},
        {QStringLiteral("failed_samples"), sampleFailed},
        {QStringLiteral("cancelled_samples"), sampleCancelled},
        {QStringLiteral("overall_pass_rate"), pctRatio(samplePassed, evaluatedSamples)},
        {QStringLiteral("external_blocked_samples"), externalBlockedSamples},
        {QStringLiteral("solvable_samples"), solvableSamples},
        {QStringLiteral("solvable_pass_rate"), pctRatio(samplePassed, solvableSamples)},
        {QStringLiteral("by_owner"), buildOwnerArray()},
        {QStringLiteral("by_category"), buildCategoryArray()},
        {QStringLiteral("by_failure_code"), buildCodeArray()},
        {QStringLiteral("by_recipe"), formatGroupTable(byRecipe, QStringLiteral("recipe_json"))},
        {QStringLiteral("by_installer"), formatGroupTable(byInstaller, QStringLiteral("installer"))},
        {QStringLiteral("by_framework"), formatGroupTable(byFramework, QStringLiteral("framework"))},
        {QStringLiteral("by_wine_version"), formatGroupTable(byWine, QStringLiteral("wine_version"))},
        {QStringLiteral("by_rules_version"), formatGroupTable(byRules, QStringLiteral("rules_version"))}
    };
}

QString formatAttemptsReportMarkdown(const QJsonObject &report)
{
    const auto pct = [](double r) { return QString::number(r * 100.0, 'f', 1) + QLatin1Char('%'); };
    QStringList lines;
    lines << bi("# ExeHarbor 安装成功率与故障分布报表", "# ExeHarbor Install Pass Rate & Failure Distribution Report")
          << QString()
          << bi("> 去重口径：按 `sha256` 取最近一次已结束且非取消/中断的结果（未指定 `--stage` 时优先取 `trial` 阶段，避免最近取消吞掉历史结果，`by_recipe` 仅统计 `%1` 阶段防止试装与正式安装重复计次）。",
                "> Deduplication: picks the latest completed non-cancelled result per `sha256` (preferring `trial` when `--stage` is omitted so recent cancellations do not mask history; `by_recipe` counts `%1` only to avoid double-counting trial and formal runs).")
                .arg(report.value(QStringLiteral("methodology")).toObject().value(QStringLiteral("recipe_stage_scope")).toString(QStringLiteral("trial")))
          << QString()
          << bi("| 指标 | 数值 |", "| Metric | Value |")
          << QStringLiteral("| --- | --- |")
          << bi("| 总尝试次数 (`attempts`) | %1 |", "| Total attempts (`attempts`) | %1 |").arg(report.value(QStringLiteral("total_attempts")).toInt())
          << bi("| 去重样本数 (`sha256`) | %1 |", "| Unique samples (`sha256`) | %1 |").arg(report.value(QStringLiteral("total_samples")).toInt())
          << bi("| 通过样本数 | %1 |", "| Passed samples | %1 |").arg(report.value(QStringLiteral("passed_samples")).toInt())
          << bi("| 失败样本数（其中外部/非 ExeHarbor 阻塞） | %1（%2） |",
                "| Failed samples (external / non-ExeHarbor blockers) | %1 (%2) |")
                .arg(report.value(QStringLiteral("failed_samples")).toInt())
                .arg(report.value(QStringLiteral("external_blocked_samples")).toInt())
          << bi("| **总成功率** | **%1** |", "| **Overall pass rate** | **%1** |").arg(pct(report.value(QStringLiteral("overall_pass_rate")).toDouble()))
          << bi("| **可解决样本成功率**（排除 `wine_code`/外部/驱动/损坏包/人工配置） | **%1**（%2 / %3） |",
                "| **Solvable sample pass rate** (excluding `wine_code`/external/driver/corrupt/manual-input) | **%1** (%2 / %3) |")
                .arg(pct(report.value(QStringLiteral("solvable_pass_rate")).toDouble()))
                .arg(report.value(QStringLiteral("passed_samples")).toInt())
                .arg(report.value(QStringLiteral("solvable_samples")).toInt());

    const auto owners = report.value(QStringLiteral("by_owner")).toArray();
    if (!owners.isEmpty()) {
        lines << QString() << bi("## 按故障归属 (`failure_owner`)", "## By Failure Owner (`failure_owner`)")
              << bi("| 归属 | 样本数 | 失败尝试数 | 计入可解决分母 |", "| Owner | Samples | Failed Attempts | Solvable |")
              << QStringLiteral("| --- | --- | --- | --- |");
        for (const auto &v : owners) {
            const auto o = v.toObject();
            lines << QStringLiteral("| `%1` | %2 | %3 | %4 |")
                .arg(value(o, "owner"))
                .arg(o.value(QStringLiteral("samples")).toInt())
                .arg(o.value(QStringLiteral("attempts")).toInt())
                .arg(o.value(QStringLiteral("solvable")).toBool() ? bi("是", "Yes") : bi("否", "No"));
        }
    }

    const auto codes = report.value(QStringLiteral("by_failure_code")).toArray();
    if (!codes.isEmpty()) {
        lines << QString() << bi("## 高频故障码（Top 15）", "## Top Failure Codes (Top 15)")
              << bi("| 故障码 | 类别 | 归属 | 样本数 | 失败尝试数 |", "| Failure Code | Category | Owner | Samples | Failed Attempts |")
              << QStringLiteral("| --- | --- | --- | --- | --- |");
        for (int i = 0; i < codes.size() && i < 15; ++i) {
            const auto c = codes.at(i).toObject();
            lines << QStringLiteral("| `%1` | `%2` | `%3` | %4 | %5 |")
                .arg(value(c, "code"), value(c, "category"), value(c, "owner"))
                .arg(c.value(QStringLiteral("samples")).toInt())
                .arg(c.value(QStringLiteral("attempts")).toInt());
        }
    }

    const auto recipes = report.value(QStringLiteral("by_recipe")).toArray();
    if (!recipes.isEmpty()) {
        lines << QString() << bi("## 按配方成功率（Phase 4.3 排序数据）", "## Pass Rate by Recipe (Phase 4.3 Ranking)")
              << bi("| 配方 | 通过 | 失败 | 成功率 |", "| Recipe | Passed | Failed | Pass Rate |")
              << QStringLiteral("| --- | --- | --- | --- |");
        for (int i = 0; i < recipes.size() && i < 15; ++i) {
            const auto r = recipes.at(i).toObject();
            lines << QStringLiteral("| `%1` | %2 | %3 | %4 |")
                .arg(value(r, "recipe_json").left(96))
                .arg(r.value(QStringLiteral("passed")).toInt())
                .arg(r.value(QStringLiteral("failed")).toInt())
                .arg(pct(r.value(QStringLiteral("pass_rate")).toDouble()));
        }
    }
    return lines.join(QLatin1Char('\n'));
}

QHash<QString, RecipeEffectiveness> queryRecipeEffectiveness(
    Database &db, const QString &failureCode,
    const QString &installer, const QString &framework,
    const QString &wineVersion)
{
    QHash<QString, RecipeEffectiveness> result;
    if (failureCode.isEmpty())
        return result;
    try {
        if (db.one(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='attempts'")).isEmpty())
            return result;

        const auto rows = db.all(
            QStringLiteral(
                "SELECT a.recipe_json, a.outcome, a.installer, a.framework, a.wine_version "
                "FROM attempts a "
                "WHERE a.stage='trial' AND a.outcome IN ('passed','failed') "
                "  AND a.recipe_json <> '' AND a.recipe_json <> '{}' "
                "  AND ( "
                "    (a.task_id <> '' AND EXISTS ( "
                "       SELECT 1 FROM attempts f "
                "       WHERE f.stage='trial' AND f.outcome='failed' "
                "         AND f.task_id=a.task_id AND f.sha256=a.sha256 "
                "         AND f.failure_code=? AND f.id < a.id "
                "    )) "
                "    OR ( "
                "       EXISTS ( "
                "         SELECT 1 FROM attempts f "
                "         WHERE f.stage='trial' AND f.outcome='failed' "
                "           AND f.sha256=a.sha256 AND f.failure_code=? "
                "           AND (a.task_id = '' OR f.task_id <> a.task_id) "
                "       ) "
                "       AND (a.outcome='passed' OR a.failure_code='' OR a.failure_code=?) "
                "    ) "
                "  ) "
                "ORDER BY a.id ASC"),
            {failureCode, failureCode, failureCode});

        struct WeightedAccum {
            int passed = 0;
            int failed = 0;
            double weightedPassed = 0.0;
            double weightedFailed = 0.0;
            int bestTier = 99;
        };
        QHash<QString, WeightedAccum> acc;

        for (const auto &item : rows) {
            const auto row = item.toObject();
            const QByteArray rawJson = value(row, "recipe_json").toUtf8();
            QJsonParseError err{};
            const auto parsed = QJsonDocument::fromJson(rawJson, &err);
            if (err.error != QJsonParseError::NoError || !parsed.isObject() || parsed.object().isEmpty())
                continue;
            const QString fp = recipeFingerprint(parsed.object());
            if (fp.isEmpty())
                continue;

            const QString rowInst = value(row, "installer");
            const QString rowFw = value(row, "framework");
            const QString rowWine = value(row, "wine_version");
            const bool instMatch = !installer.isEmpty() && rowInst.compare(installer, Qt::CaseInsensitive) == 0;
            const bool fwMatch = !framework.isEmpty() && rowFw.compare(framework, Qt::CaseInsensitive) == 0;

            int tier = 4;
            double tierWeight = 0.3;
            if (instMatch && fwMatch) {
                tier = 1;
                tierWeight = 1.0;
            } else if (fwMatch) {
                tier = 2;
                tierWeight = 0.7;
            } else if (instMatch) {
                tier = 3;
                tierWeight = 0.5;
            }

            double wineWeight = 1.0;
            if (!wineVersion.isEmpty() && !rowWine.isEmpty())
                wineWeight = (rowWine == wineVersion) ? 1.25 : 0.75;

            const double w = tierWeight * wineWeight;
            auto &slot = acc[fp];
            slot.bestTier = qMin(slot.bestTier, tier);
            if (value(row, "outcome") == QStringLiteral("passed")) {
                slot.passed += 1;
                slot.weightedPassed += w;
            } else {
                slot.failed += 1;
                slot.weightedFailed += w;
            }
        }

        for (auto it = acc.constBegin(); it != acc.constEnd(); ++it) {
            const auto &s = it.value();
            const int total = s.passed + s.failed;
            if (total <= 0)
                continue;
            // Laplace-smoothed hierarchical score centered at neutral prior 0.5 (alpha=1, beta=1).
            const double smoothed = (s.weightedPassed + 1.0) / (s.weightedPassed + s.weightedFailed + 2.0);
            RecipeEffectiveness eff;
            eff.fingerprint = it.key();
            eff.passed = s.passed;
            eff.failed = s.failed;
            eff.rawPassRate = pctRatio(s.passed, total);
            eff.score = qRound64(smoothed * 10000.0) / 10000.0;
            eff.matchedTier = s.bestTier;
            eff.effectiveSamples = total;
            result.insert(it.key(), eff);
        }
    } catch (...) {
        // Pure advisory ranking: never fail an installation due to historical stats lookup.
        return {};
    }
    return result;
}

}
