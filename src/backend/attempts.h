#pragma once

#include "common.h"
#include "recipe.h"

namespace ExeHarbor {

// One trial or formal installation attempt, written to the attempts table.
struct AttemptRecord {
    QString taskId;
    QString source;          // task_stream | cli
    QString sha256;
    QString stage;           // trial | formal
    int attempt = 0;
    QString environment;     // environment signature used for proof reuse
    QString wineVersion;
    QString wineRuntime;
    QString winVersion;
    QString arch;
    QString installer;
    QString framework;
    QJsonObject recipe;
    QStringList runtimeVerbs;
    bool snapshotReused = false;
    int rulesVersion = 0;
    QString outcome;         // passed | failed | reused | cancelled
    QString failureCode;
    QString failureOwner;    // optional evidence override; must be a registered owner
    QJsonObject evidence;
    double startedAt = 0;
    double finishedAt = 0;
};

constexpr int AttemptEvidenceLimit = 32 * 1024;
constexpr int AttemptRetentionRows = 10000;

QStringList attemptSources();
QStringList attemptStages();
QStringList attemptOutcomes();

// Keeps the evidence under maximumBytes of compact JSON by replacing the largest
// top-level values with {"omitted_bytes":N}. The result is always valid JSON.
QJsonObject boundedEvidence(const QJsonObject &evidence, int maximumBytes = AttemptEvidenceLimit);

// Validates and inserts one row, resolving category and owner from the failure
// taxonomy, then prunes rows beyond AttemptRetentionRows. Throws Error on invalid
// input or SQLite failure; nothing is written when validation fails.
qint64 recordAttempt(Database &db, const AttemptRecord &record);

// Best-effort variant for installation paths: attempt logging must never change
// the installation result. Returns -1 when the row could not be written.
qint64 recordAttemptQuietly(Database *db, const AttemptRecord &record) noexcept;

struct AttemptsReportFilter {
    QString stage;
    QString source;
    QString wineVersion;
    int rulesVersion = -1;
    double since = 0;
};

// Step 2.4: Success-rate and failure-breakdown report directly from the attempts table,
// separating overall pass rate from ExeHarbor-solvable pass rate and recipe effectiveness.
QJsonObject summarizeAttempts(Database &db, const AttemptsReportFilter &filter = {});
QString formatAttemptsReportMarkdown(const QJsonObject &report);

// Step 4.3: Query empirical recipe effectiveness from the attempts table for a given
// (failure_code x installer x framework) signature with hierarchical fallback and Laplace smoothing.
// Safe on read-only legacy v3 databases (returns empty map without throwing).
QHash<QString, RecipeEffectiveness> queryRecipeEffectiveness(
    Database &db, const QString &failureCode,
    const QString &installer = {}, const QString &framework = {},
    const QString &wineVersion = {});

}
