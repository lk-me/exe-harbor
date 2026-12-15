#pragma once

#include "common.h"

#include <QSet>

namespace ExeHarbor {

constexpr int EvidenceBundleSchemaVersion = 1;

struct EvidenceExportFilter {
    QString sha256;
    QString taskId;
    QString stage;
    int rulesVersion = -1;
    int limit = 0; // 0 = all matching rows
};

// Step 2.1: Construct standardized schema_version=1 offline evidence bundles (privacy-redacted).
QJsonObject evidenceBundleFromAttemptRow(const QJsonObject &row, const QJsonObject &plan = {});
QJsonObject evidenceBundleFromTaskExport(const QJsonObject &taskArtifact);
QJsonObject exportEvidenceArchive(Database &db, const EvidenceExportFilter &filter = {});

// Step 2.2: Pure offline replay of trial failure classification, taxonomy routing,
// shared action selection (selectTrialActions), startup repair recommendations and framework recipes.
QJsonObject replayEvidenceBundle(const QJsonObject &bundle,
                                 const QSet<QString> &availableCache = {QStringLiteral("*")});
QJsonObject replayEvidenceArchive(const QJsonObject &archive,
                                  const QSet<QString> &availableCache = {QStringLiteral("*")},
                                  const QString &archiveSha256 = {});

// Step 2.3: Regression gate comparing a locked baseline replay report against a candidate.
struct ReplayGateOptions {
    bool enforceRatchet = true;            // Require rebaseline when fail->pass improvements occur
    bool enforceActionParity = true;       // Fail when shared action/fallback/recipe/repair selection drifts
    bool enforceArchiveHash = true;        // Fail when baseline and candidate come from different archives
    bool authenticOnlyForPassGate = true;  // Only count unpadded authentic bundles in pass-regression check
};

QJsonObject evaluateReplayGate(const QJsonObject &baselineReplay,
                               const QJsonObject &candidateReplay,
                               const ReplayGateOptions &options = {});
QString formatReplayGateSummary(const QJsonObject &gate);

} // namespace ExeHarbor
