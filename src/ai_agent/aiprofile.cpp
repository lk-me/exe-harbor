#include "aiprofile.h"
#include "analysis.h"

namespace ExeHarbor {
namespace {

QString profilePath(const Paths &paths) { return paths.config+"/ai-profile.json"; }

}

QJsonObject aiProfileStatus(const Paths &paths)
{
    const auto profile=readObject(profilePath(paths));
    const auto provider=value(profile,"provider");
    return {{"provider",provider=="ollama"?QStringLiteral("ollama"):QStringLiteral("deepseek")},
            {"models",profile["models"].toObject()},{"has_key",!value(profile,"deepseek_api_key").isEmpty()}};
}

QJsonObject resolveAiModel(const Paths &paths, QJsonObject model)
{
    const auto profile=readObject(profilePath(paths));
    const auto provider=value(model,"provider");
    auto name=value(model,"model").trimmed();
    if (name.isEmpty())
        name=profile["models"].toObject()[provider].toString();
    if (name.isEmpty())
        name=provider=="deepseek"?QStringLiteral("deepseek-flash"):modelName(paths);
    model["model"]=name;
    if (provider=="deepseek" && value(model,"api_key").isEmpty())
        model["api_key"]=profile["deepseek_api_key"];
    return model;
}

void rememberAiModel(const Paths &paths, const QString &provider, const QString &model, const QString &newKey)
{
    const FileLock lock(paths.config+"/ai-profile.lock");
    auto profile=readObject(profilePath(paths));
    auto models=profile["models"].toObject();
    models[provider]=model;
    profile["provider"]=provider;
    profile["models"]=models;
    if (provider=="deepseek" && !newKey.isEmpty())
        profile["deepseek_api_key"]=newKey;
    writeFile(profilePath(paths),compact(profile).toUtf8());
}

void forgetAiKey(const Paths &paths)
{
    const FileLock lock(paths.config+"/ai-profile.lock");
    auto profile=readObject(profilePath(paths));
    if (profile.contains("deepseek_api_key")) {
        profile.remove("deepseek_api_key");
        writeFile(profilePath(paths),compact(profile).toUtf8());
    }
}

}
