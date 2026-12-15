#pragma once

#include "taskstream.h"

namespace ExeHarbor {

constexpr int TrialRulesSchemaVersion = 1;

struct TrialRulesValidation {
    bool ok = false;
    QStringList errors;
};

// Validates a declarative trial-rules JSON document (schema, macros, predicate AST,
// priorities, unique IDs, action names, and whitelisted recipes).
TrialRulesValidation validateTrialRules(const QJsonObject &doc, const QSet<QString> &allowedRuntimes);

// Evaluates a single declarative predicate AST node against a flat fact object and optional macros.
bool evaluateRulePredicate(const QJsonObject &predicate, const QJsonObject &facts,
                           const QJsonObject &macros = {}, int depth = 0);

// Returns the compiled/validated embedded trial-rules JSON document and revision.
const QJsonObject &embeddedTrialRules();
int trialRulesRevision();

// Evaluates recipe_rules (from embedded or custom rule document) and applies optional
// empirical recipe effectiveness ranking (Step 4.3).
QJsonArray evaluateRecipeRules(const QString &framework, const QString &reason,
                               const QJsonObject &evidence, const QString &currentWinVersion,
                               const QStringList &triedFingerprints,
                               const QHash<QString, RecipeEffectiveness> &stats = {});
QJsonArray evaluateRecipeRules(const QJsonObject &customRules,
                               const QString &framework, const QString &reason,
                               const QJsonObject &evidence, const QString &currentWinVersion,
                               const QStringList &triedFingerprints,
                               const QHash<QString, RecipeEffectiveness> &stats = {});

// Evaluates early_stop, owner, recipe, action, and fallback rules declaratively.
TrialActionDecision evaluateTrialActionRules(const TrialActionInput &input);
TrialActionDecision evaluateTrialActionRules(const QJsonObject &customRules, const TrialActionInput &input);

} // namespace ExeHarbor
