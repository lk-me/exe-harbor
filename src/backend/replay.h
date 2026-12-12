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

// Step 2.1: Construct standardized schema_version=1 offline evidence bundles.
QJsonObject evidenceBundleFromAttemptRow(const QJsonObject &row, const QJsonObject &plan = {});
QJsonObject evidenceBundleFromTaskExport(const QJsonObject &taskArtifact);
QJsonObject exportEvidenceArchive(Database &db, const EvidenceExportFilter &filter = {});

// Step 2.2: Pure offline replay of trial failure classification, taxonomy routing,
// startup repair recommendations and framework recipe suggestions (zero Wine execution).
QJsonObject replayEvidenceBundle(const QJsonObject &bundle,
                                 const QSet<QString> &availableCache = {QStringLiteral("*")});
QJsonObject replayEvidenceArchive(const QJsonObject &archive,
                                  const QSet<QString> &availableCache = {QStringLiteral("*")});

// Step 2.3: Regression gate comparing a locked baseline replay report against a candidate.
// Fails the gate whenever any previously passing bundle regresses to failed or disappears.
QJsonObject evaluateReplayGate(const QJsonObject &baselineReplay, const QJsonObject &candidateReplay);
QString formatReplayGateSummary(const QJsonObject &gate);

} // namespace ExeHarbor
