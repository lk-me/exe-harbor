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

struct ResumeDecision {
    bool canResume = false;
    InstallStage resumeStage = InstallStage::Resolve;
    QString reason;
};

// Pure decision function for Phase 3.2 task resume: determines the exact stage to
// resume from based on the persisted checkpoint and current on-disk invariants.
ResumeDecision computeResumeStage(const InstallCheckpoint &checkpoint,
                                  const QString &currentFileSha,
                                  bool prefixHealthy,
                                  bool entryExistsWithMatchingSha);

void saveInstallCheckpoint(Database &db, const InstallCheckpoint &checkpoint);
void saveInstallCheckpointQuietly(Database *db, const InstallCheckpoint &checkpoint) noexcept;
InstallCheckpoint loadInstallCheckpoint(Database &db, const QString &taskId);
InstallCheckpoint findResumableCheckpoint(Database &db, const QString &sha256);
QJsonArray listInstallTasks(Database &db, const QString &statusFilter = {}, int limit = 50);

} // namespace ExeHarbor
