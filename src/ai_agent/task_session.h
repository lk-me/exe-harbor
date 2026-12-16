#pragma once

#include "attempts.h"
#include "model_client.h"

#include <QQueue>
#include <QTemporaryDir>
#include <memory>
#include <optional>

namespace ExeHarbor {

class TaskSession
{
public:
    TaskSession(const Paths &paths, QIODevice &input, QIODevice &output)
        : paths(paths), input(input), output(output) {}

    int run();

private:
    Paths paths;
    QIODevice &input;
    QIODevice &output;
    TaskModel model;
    TaskModel selfHealModel;
    std::optional<Database> audit;
    QQueue<QJsonObject> queuedFrames;
    QString job;
    QString stage = "start";
    int sequence = 0;
    QJsonArray conversation;
    QString acceptanceTarget;
    QJsonObject pendingProfile;
    QString failureSha;
    QString failureEnvironment;
    QString verifiedTrialEnvironment;
    std::unique_ptr<QTemporaryDir> verifiedSnapshotDir;
    QString verifiedSnapshotPath;
    QString activeSelfHealOverlay;
    QJsonObject verifiedSelfHealPatch;
    bool acceptInstallerLicense = false;

    bool pollInputCancelled();
    AttemptRecord attemptFor(const QString &attemptStage, const QString &sha, const QJsonObject &plan,
                             const QString &wine, const QString &environment, int attempt) const;
    void logAttempt(AttemptRecord record, const QString &outcome, const QString &code = {},
                    const QJsonObject &evidence = {}, const QString &owner = {});
    void diagnoseFormalFailure(const Error &error, QString failed);
    void saveTrial(const QString &sha, const QString &environment, const QJsonObject &evidence,
                   const QJsonObject &plan = {});
    void verifyReadiness(const QString &phase, const QJsonObject &report);
    QJsonObject previousFailure(const QString &sha, const QString &environment, const QJsonObject &plan,
                                const QString &window, bool hasProof);
    QJsonObject verifyTrial(const QString &file, const QString &sha, QJsonObject &plan, const QString &wine,
                            QString &window, const QJsonObject &compatibility, const QJsonObject &appDbOption,
                            bool retryConfirmedEarly = false);
    void publish(const QString &type, const QString &current, QJsonObject payload = {});
    QJsonObject receive(const QString &type);
    QJsonObject choose(const QString &tool, const QJsonObject &facts = {}, QJsonArray allowed = {});
    void dialogue(const QString &current, const QString &role, const QString &content);
};

} // namespace ExeHarbor
