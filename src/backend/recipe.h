#pragma once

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

RecipeValidation validateRecipe(const QJsonObject &raw, const QSet<QString> &allowedRuntimes);
QString recipeFingerprint(const QJsonObject &recipe);
bool recipeRequiresReinstall(const QJsonObject &previous, const QJsonObject &next);
QJsonObject mergeRecipes(const QJsonObject &base, const QJsonObject &patch);
void applyRecipeToEnvironment(QProcessEnvironment &env, const QJsonObject &recipe);
void applyRecipeToEntryArguments(QStringList &arguments, const QJsonObject &recipe);
QJsonArray suggestFrameworkRecipes(const QString &framework, const QString &reason,
                                   const QJsonObject &evidence, const QString &currentWinVersion,
                                   const QStringList &triedFingerprints);

} // namespace ExeHarbor
