#pragma once

#include "common.h"
#include "recipe.h"

namespace ExeHarbor {

struct TrialActionInput {
    QString reason;
    QJsonObject plan;
    QJsonObject evidence;
    QStringList currentVerbs;
    QStringList offlineRepairs;
    QStringList triedRecipes;
    QString acceptanceTarget;
    QJsonArray titles;
    QHash<QString, RecipeEffectiveness> recipeStats;
    bool canReinstall = true;
    bool canAttemptMore = true;
    bool extensionUsed = false;
    bool cachedWineMonoAvailable = false;
    bool canTryX64 = false;
    bool wineWow64 = true;
    bool snapshotReady = false;
};

struct TrialActionDecision {
    bool earlyStop = false;
    QString earlyAction;          // "stop_trial" | "await_user_configuration" | ""
    QString failureOwner;
    QJsonArray actions;
    QJsonArray candidateRecipes;
    QStringList matchedRuleIds;
    bool offlineMono = false;
    bool canSatisfyAssemblySupport = false;
    bool canExtend = false;
    bool nsisWin10First = false;
    bool offerWizard = false;
    QString localFallbackAction;
    QString localFallbackRecipeId;
    QJsonObject localFallbackRecipe;
};

QJsonObject installationCase(const QString &reason);
QString msiDiagnosisCode(const QJsonObject &log);
QString trialFailure(const QJsonObject &report, const QString &product);
QString classifyTrialFailure(const QJsonObject &report, const QString &product,
                             const QString &expectedWindow = {}, const QString &sha256 = {});
QString trialFailureMessage(const QString &reason);
TrialActionDecision selectTrialActions(const TrialActionInput &input);
int runTaskStream(const Paths &paths, QIODevice &input, QIODevice &output);

}
