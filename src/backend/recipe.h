#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QSet>
#include <QString>
#include <QStringList>

namespace ExeHarbor {

struct RecipeValidation {
    bool ok = false;
    QJsonObject recipe;
    QStringList rejected;
};

// Step 4.3: Historical recipe effectiveness statistics aggregated from the attempts table.
struct RecipeEffectiveness {
    QString fingerprint;
    int passed = 0;
    int failed = 0;
    double rawPassRate = 0.0;
    double score = 0.5;          // Laplace-smoothed hierarchical score in [0, 1]
    int matchedTier = 0;         // 1=(code+installer+framework), 2=(code+framework), 3=(code+installer), 4=(code)
    int effectiveSamples = 0;    // total observations contributing to score
};

RecipeValidation validateRecipe(const QJsonObject &raw, const QSet<QString> &allowedRuntimes);
QString recipeFingerprint(const QJsonObject &recipe);
bool recipeRequiresReinstall(const QJsonObject &previous, const QJsonObject &next);
QJsonObject mergeRecipes(const QJsonObject &base, const QJsonObject &patch);
void applyRecipeToEnvironment(QProcessEnvironment &env, const QJsonObject &recipe);
void applyRecipeToEntryArguments(QStringList &arguments, const QJsonObject &recipe);
void applyRecipeToInstallerArguments(QStringList &arguments, const QJsonObject &recipe);
QJsonArray rankCandidateRecipes(const QJsonArray &candidates,
                                const QHash<QString, RecipeEffectiveness> &stats);
QJsonArray suggestFrameworkRecipes(const QString &framework, const QString &reason,
                                   const QJsonObject &evidence, const QString &currentWinVersion,
                                   const QStringList &triedFingerprints,
                                   const QHash<QString, RecipeEffectiveness> &stats = {});

} // namespace ExeHarbor
