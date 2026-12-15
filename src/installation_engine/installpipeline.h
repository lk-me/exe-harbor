#pragma once

#include "common.h"

namespace ExeHarbor {

// Phase 3.1: Ordered installation pipeline state machine stages.
enum class InstallStage {
    None = 0,
    Resolve,
    Plan,
    Approve,
    Trial,
    Provision,
    Formal,
    Verify,
    Register
};

QString installStageName(InstallStage stage);
InstallStage parseInstallStage(const QString &name);
QStringList allInstallStageNames();
int installStageOrder(InstallStage stage);

struct InstallCheckpoint {
    QString taskId;
    QString sha256;
    QString sourceExe;
    QString appid;
    QString status;              // running | interrupted | failed | cancelled | completed
    InstallStage currentStage = InstallStage::None;
    InstallStage lastCompletedStage = InstallStage::None;
    QStringList completedStages;
    QJsonObject state;
    QString errorMessage;
    int rulesVersion = RulesVersion;
    double createdAt = 0;
    double updatedAt = 0;

    bool isValid() const { return !taskId.isEmpty() && isSha(sha256); }
};

struct ResumeValidation {
    QString currentFileSha;
    QString expectedOrigin = QStringLiteral("cli"); // "cli" | "ai"
    QString expectedOptionsFingerprint;
    QString expectedPlanHash;
    QString currentWineVersion;
    int currentRulesVersion = RulesVersion;
    bool requiresTrial = false;
    QString currentTrialEnvSig;
    bool prefixInsideManagedRoot = true;
    bool prefixHealthy = false;
    bool entryInsidePrefix = true;
    bool entryExistsWithMatchingSha = false;
    bool explicitTaskResume = false;
};

struct ResumeDecision {
    bool canResume = false;
    bool rejected = false;
    InstallStage resumeStage = InstallStage::Resolve;
    QString reason;
};

// Pure decision function for Phase 3.2 task resume: validates origin, options fingerprint,
// plan hash, Wine/rules versions, trial completion, path containment and on-disk invariants.
ResumeDecision computeResumeStage(const InstallCheckpoint &checkpoint,
                                  const ResumeValidation &validation);

// Legacy convenience overload (kept for direct unit tests).
ResumeDecision computeResumeStage(const InstallCheckpoint &checkpoint,
                                  const QString &currentFileSha,
                                  bool prefixHealthy,
                                  bool entryExistsWithMatchingSha);

void saveInstallCheckpoint(Database &db, const InstallCheckpoint &checkpoint);
void saveInstallCheckpointQuietly(Database *db, const InstallCheckpoint &checkpoint) noexcept;
InstallCheckpoint loadInstallCheckpoint(Database &db, const QString &taskId);
InstallCheckpoint findResumableCheckpoint(Database &db, const QString &sha256,
                                          const QString &origin = QStringLiteral("cli"));
QJsonArray listInstallTasks(Database &db, const QString &statusFilter = {}, int limit = 50);
int pruneInstallTasks(Database &db, int keepTotal = 200, int keepCompletedPerSha = 3);
int pruneInstallTasksQuietly(Database *db, int keepTotal = 200, int keepCompletedPerSha = 3) noexcept;

} // namespace ExeHarbor
