#include "attempts.h"
#include "failuretaxonomy.h"

#include <QJsonDocument>
#include <QVector>
#include <algorithm>

namespace ExeHarbor {

namespace {

// A null QString binds as SQL NULL, which bypasses column defaults and violates NOT NULL.
QVariant text(const QString &value)
{
    return value.isNull() ? QStringLiteral("") : value;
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
    return {QStringLiteral("passed"), QStringLiteral("failed"), QStringLiteral("reused"), QStringLiteral("cancelled")};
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
        throw Error(QStringLiteral("安装尝试记录的来源、阶段或结果无效。"));
    if (!isSha(record.sha256))
        throw Error(QStringLiteral("安装尝试记录缺少有效的 SHA-256。"));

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

}
