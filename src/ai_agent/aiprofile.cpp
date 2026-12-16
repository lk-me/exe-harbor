#include "aiprofile.h"
#include "analysis.h"

#include <QRegularExpression>
#include <QUrl>

namespace ExeHarbor {
namespace {

QString profilePath(const Paths &paths) { return paths.config + QStringLiteral("/ai-profile.json"); }

QString savedKeyForProvider(const QJsonObject &profile, const QString &providerId)
{
    const auto keys = profile.value(QStringLiteral("api_keys")).toObject();
    const QString direct = keys.value(providerId).toString().trimmed();
    if (!direct.isEmpty())
        return direct;
    if (providerId == QLatin1String("deepseek"))
        return value(profile, "deepseek_api_key").trimmed();
    return {};
}

QString savedBaseUrlForProvider(const QJsonObject &profile, const QString &providerId)
{
    return profile.value(QStringLiteral("base_urls")).toObject().value(providerId).toString().trimmed();
}

} // namespace

const QList<AiProviderSpec> &aiModelProviders()
{
    static const QList<AiProviderSpec> providers{
        {QStringLiteral("deepseek"), QStringLiteral("DeepSeek"), QStringLiteral("DeepSeek"),
         QStringLiteral("deepseek-chat"), QStringLiteral("https://api.deepseek.com/chat/completions"), true},
        {QStringLiteral("glm"), QStringLiteral("智谱 GLM"), QStringLiteral("Zhipu GLM"),
         QStringLiteral("glm-4-flash"), QStringLiteral("https://open.bigmodel.cn/api/paas/v4/chat/completions"), true},
        {QStringLiteral("qwen"), QStringLiteral("通义千问 (Qwen)"), QStringLiteral("Alibaba Qwen"),
         QStringLiteral("qwen-plus"), QStringLiteral("https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"), true},
        {QStringLiteral("hunyuan"), QStringLiteral("腾讯混元 (Hunyuan)"), QStringLiteral("Tencent Hunyuan"),
         QStringLiteral("hunyuan-turbos-latest"), QStringLiteral("https://api.hunyuan.cloud.tencent.com/v1/chat/completions"), true},
        {QStringLiteral("openai"), QStringLiteral("OpenAI (GPT)"), QStringLiteral("OpenAI (GPT)"),
         QStringLiteral("gpt-4o-mini"), QStringLiteral("https://api.openai.com/v1/chat/completions"), true},
        {QStringLiteral("gemini"), QStringLiteral("Google Gemini"), QStringLiteral("Google Gemini"),
         QStringLiteral("gemini-2.5-flash"), QStringLiteral("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"), true},
        {QStringLiteral("moonshot"), QStringLiteral("月之暗面 (Kimi)"), QStringLiteral("Moonshot (Kimi)"),
         QStringLiteral("moonshot-v1-8k"), QStringLiteral("https://api.moonshot.cn/v1/chat/completions"), true},
        {QStringLiteral("custom"), QStringLiteral("自定义 OpenAI 兼容"), QStringLiteral("Custom OpenAI-Compatible"),
         QString{}, QString{}, true},
        {QStringLiteral("ollama"), QStringLiteral("本机 Ollama"), QStringLiteral("Local Ollama"),
         QString{}, QString{}, false},
    };
    return providers;
}

const AiProviderSpec *findAiProvider(const QString &id)
{
    const QString key = id.trimmed().toLower();
    for (const auto &spec : aiModelProviders()) {
        if (spec.id == key)
            return &spec;
    }
    return nullptr;
}

bool isValidAiApiKey(const QString &key)
{
    static const QRegularExpression validKey(QStringLiteral("\\A[A-Za-z0-9._:+/=-]{1,512}\\z"));
    return validKey.match(key).hasMatch();
}

QString normalizeAiEndpointUrl(const QString &raw, QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty())
        return {};
    if (trimmed.size() > 512) {
        if (errorOut)
            *errorOut = bi("模型接口地址过长（最多 512 个字符）。", "Model endpoint URL is too long (max 512 characters).");
        return {};
    }
    for (const QChar ch : trimmed) {
        if (ch.isSpace() || ch.unicode() < 0x20) {
            if (errorOut)
                *errorOut = bi("模型接口地址不能包含空格或换行符。", "Model endpoint URL must not contain whitespace or line breaks.");
            return {};
        }
    }
    const QUrl parsed(trimmed, QUrl::StrictMode);
    const QString scheme = parsed.scheme().toLower();
    const QString host = parsed.host().toLower();
    const bool loopback = (host == QLatin1String("127.0.0.1") || host == QLatin1String("localhost"));
    if (!parsed.isValid() || host.isEmpty() || !parsed.userInfo().isEmpty()
            || (scheme != QLatin1String("https") && !(scheme == QLatin1String("http") && loopback))) {
        if (errorOut)
            *errorOut = bi("模型接口地址须为有效的 https:// 地址（本机调试允许 http://127.0.0.1 或 http://localhost）。",
                           "Model endpoint URL must be a valid https:// URL (http://127.0.0.1 or http://localhost allowed for local gateways).");
        return {};
    }
    QUrl normalized = parsed;
    QString path = normalized.path();
    while (path.endsWith(QLatin1Char('/')))
        path.chop(1);
    if (!path.endsWith(QStringLiteral("/chat/completions"), Qt::CaseInsensitive)) {
        if (path.isEmpty())
            path = QStringLiteral("/v1/chat/completions");
        else
            path += QStringLiteral("/chat/completions");
    }
    normalized.setPath(path);
    return normalized.toString(QUrl::FullyEncoded);
}

QString maskAiApiKey(const QString &raw)
{
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty())
        return {};
    if (trimmed.size() >= 12)
        return trimmed.left(3) + QStringLiteral("••••") + trimmed.right(4);
    return QStringLiteral("••••••••");
}

QJsonObject aiProfileStatus(const Paths &paths)
{
    const auto profile = readObject(profilePath(paths));
    const auto rawProvider = value(profile, "provider").trimmed().toLower();
    const auto *spec = findAiProvider(rawProvider);
    const QString activeProvider = spec ? spec->id : QStringLiteral("deepseek");
    const bool hasActiveKey = (spec && spec->requiresKey)
        ? !savedKeyForProvider(profile, activeProvider).isEmpty()
        : !savedKeyForProvider(profile, QStringLiteral("deepseek")).isEmpty();
    return {
        {QStringLiteral("provider"), activeProvider},
        {QStringLiteral("models"), profile.value(QStringLiteral("models")).toObject()},
        {QStringLiteral("has_key"), hasActiveKey},
    };
}

QJsonObject aiProfileDetails(const Paths &paths)
{
    const auto profile = readObject(profilePath(paths));
    const auto rawProvider = value(profile, "provider").trimmed().toLower();
    const auto *activeSpec = findAiProvider(rawProvider);
    const QString activeProvider = activeSpec ? activeSpec->id : QStringLiteral("deepseek");
    const auto models = profile.value(QStringLiteral("models")).toObject();
    const auto baseUrls = profile.value(QStringLiteral("base_urls")).toObject();

    QJsonObject hasKeys;
    QJsonObject keyHints;
    QJsonArray providersArr;
    for (const auto &spec : aiModelProviders()) {
        const QString savedKey = spec.requiresKey ? savedKeyForProvider(profile, spec.id) : QString{};
        const bool configured = !savedKey.isEmpty();
        const QString hint = maskAiApiKey(savedKey);
        if (spec.requiresKey) {
            hasKeys.insert(spec.id, configured);
            if (configured)
                keyHints.insert(spec.id, hint);
        }
        providersArr.append(QJsonObject{
            {QStringLiteral("id"), spec.id},
            {QStringLiteral("label_zh"), spec.labelZh},
            {QStringLiteral("label_en"), spec.labelEn},
            {QStringLiteral("default_model"), spec.defaultModel},
            {QStringLiteral("default_endpoint"), spec.defaultEndpoint},
            {QStringLiteral("requires_key"), spec.requiresKey},
            {QStringLiteral("has_key"), configured},
            {QStringLiteral("key_hint"), hint},
            {QStringLiteral("model"), models.value(spec.id).toString()},
            {QStringLiteral("base_url"), baseUrls.value(spec.id).toString()},
            {QStringLiteral("is_default"), spec.id == activeProvider},
        });
    }

    const bool hasActiveKey = (activeSpec && activeSpec->requiresKey)
        ? hasKeys.value(activeProvider).toBool()
        : hasKeys.value(QStringLiteral("deepseek")).toBool();

    return {
        {QStringLiteral("provider"), activeProvider},
        {QStringLiteral("models"), models},
        {QStringLiteral("base_urls"), baseUrls},
        {QStringLiteral("has_key"), hasActiveKey},
        {QStringLiteral("has_keys"), hasKeys},
        {QStringLiteral("key_hints"), keyHints},
        {QStringLiteral("providers"), providersArr},
    };
}

QJsonObject resolveAiModel(const Paths &paths, QJsonObject model)
{
    const auto profile = readObject(profilePath(paths));
    const QString provider = value(model, "provider").trimmed().toLower();
    const auto *spec = findAiProvider(provider);
    if (spec)
        model[QStringLiteral("provider")] = spec->id;

    QString name = value(model, "model").trimmed();
    if (name.isEmpty())
        name = profile.value(QStringLiteral("models")).toObject().value(provider).toString().trimmed();
    if (name.isEmpty()) {
        if (provider == QLatin1String("ollama"))
            name = modelName(paths);
        else if (spec && !spec->defaultModel.isEmpty())
            name = spec->defaultModel;
    }
    model[QStringLiteral("model")] = name;

    if (spec && spec->requiresKey) {
        if (value(model, "api_key").trimmed().isEmpty())
            model[QStringLiteral("api_key")] = savedKeyForProvider(profile, spec->id);
        QString endpoint = value(model, "base_url").trimmed();
        if (endpoint.isEmpty())
            endpoint = savedBaseUrlForProvider(profile, spec->id);
        if (endpoint.isEmpty())
            endpoint = spec->defaultEndpoint;
        if (!endpoint.isEmpty())
            model[QStringLiteral("base_url")] = endpoint;
    }
    return model;
}

void rememberAiModel(const Paths &paths, const QString &provider, const QString &model,
                     const QString &newKey, const QString &baseUrl)
{
    const auto *spec = findAiProvider(provider);
    const QString canonical = spec ? spec->id : provider.trimmed().toLower();
    const FileLock lock(paths.config + QStringLiteral("/ai-profile.lock"));
    auto profile = readObject(profilePath(paths));
    auto models = profile.value(QStringLiteral("models")).toObject();
    if (!model.trimmed().isEmpty())
        models[canonical] = model.trimmed();
    profile[QStringLiteral("provider")] = canonical;
    profile[QStringLiteral("models")] = models;

    const QString cleanKey = newKey.trimmed();
    if (spec && spec->requiresKey && !cleanKey.isEmpty()) {
        auto keys = profile.value(QStringLiteral("api_keys")).toObject();
        keys[canonical] = cleanKey;
        profile[QStringLiteral("api_keys")] = keys;
        if (canonical == QLatin1String("deepseek"))
            profile[QStringLiteral("deepseek_api_key")] = cleanKey;
    }
    const QString cleanUrl = baseUrl.trimmed();
    if (spec && spec->requiresKey && !cleanUrl.isEmpty() && cleanUrl != spec->defaultEndpoint) {
        auto urls = profile.value(QStringLiteral("base_urls")).toObject();
        urls[canonical] = cleanUrl;
        profile[QStringLiteral("base_urls")] = urls;
    }
    writeFile(profilePath(paths), compact(profile).toUtf8());
}

QJsonObject saveAiProviderConfig(const Paths &paths, const QJsonObject &specJson)
{
    const QString providerId = value(specJson, "provider").trimmed().toLower();
    const auto *spec = findAiProvider(providerId);
    if (!spec || !spec->requiresKey) {
        throw Error(bi("请选择支持的外部 AI 模型服务（如 DeepSeek、智谱 GLM、通义千问、腾讯混元、OpenAI GPT、Google Gemini、Kimi 或自定义接口）。",
                       "Please choose a supported external AI provider (DeepSeek, Zhipu GLM, Alibaba Qwen, Tencent Hunyuan, OpenAI GPT, Google Gemini, Kimi, or Custom)."),
                    2);
    }

    const QString newKey = value(specJson, "api_key").trimmed();
    const QString newModel = value(specJson, "model").trimmed();
    const QString newUrl = value(specJson, "base_url").trimmed();
    const bool setDefault = specJson.value(QStringLiteral("set_default")).toBool(false);

    if (!newKey.isEmpty() && !isValidAiApiKey(newKey)) {
        throw Error(bi("API Key 格式无效（仅允许可见 ASCII 字符，不能包含空格或换行，长度不超过 512）。",
                       "Invalid API Key format (printable ASCII characters without whitespace/newlines, max 512 chars)."),
                    2);
    }
    if (newModel.size() > 100) {
        throw Error(bi("模型名称过长（最多 100 个字符）。", "Model name is too long (max 100 characters)."), 2);
    }
    if (!newUrl.isEmpty()) {
        QString urlErr;
        if (normalizeAiEndpointUrl(newUrl, &urlErr).isEmpty())
            throw Error(urlErr, 2);
    }

    const FileLock lock(paths.config + QStringLiteral("/ai-profile.lock"));
    auto profile = readObject(profilePath(paths));
    const QString existingKey = savedKeyForProvider(profile, spec->id);
    if (newKey.isEmpty() && existingKey.isEmpty()) {
        throw Error(bi("请填写 %1 的 API Key。", "Please enter an API Key for %1.")
                        .arg(isChineseUi() ? spec->labelZh : spec->labelEn),
                    2);
    }
    if (spec->id == QLatin1String("custom") && newUrl.isEmpty() && savedBaseUrlForProvider(profile, spec->id).isEmpty()) {
        throw Error(bi("自定义 OpenAI 兼容服务必须填写接口地址（Base URL）。",
                       "Custom OpenAI-compatible provider requires an endpoint Base URL."),
                    2);
    }

    if (!newKey.isEmpty()) {
        auto keys = profile.value(QStringLiteral("api_keys")).toObject();
        keys[spec->id] = newKey;
        profile[QStringLiteral("api_keys")] = keys;
        if (spec->id == QLatin1String("deepseek"))
            profile[QStringLiteral("deepseek_api_key")] = newKey;
    }

    auto models = profile.value(QStringLiteral("models")).toObject();
    if (!newModel.isEmpty())
        models[spec->id] = newModel;
    else if (specJson.contains(QStringLiteral("model")) && newModel.isEmpty())
        models.remove(spec->id);
    profile[QStringLiteral("models")] = models;

    auto urls = profile.value(QStringLiteral("base_urls")).toObject();
    if (!newUrl.isEmpty() && newUrl != spec->defaultEndpoint)
        urls[spec->id] = newUrl;
    else if (specJson.contains(QStringLiteral("base_url")) && newUrl.isEmpty())
        urls.remove(spec->id);
    profile[QStringLiteral("base_urls")] = urls;

    if (setDefault || value(profile, "provider").isEmpty())
        profile[QStringLiteral("provider")] = spec->id;

    writeFile(profilePath(paths), compact(profile).toUtf8());
    return aiProfileDetails(paths);
}

QJsonObject setDefaultAiProvider(const Paths &paths, const QString &provider)
{
    const auto *spec = findAiProvider(provider);
    if (!spec)
        throw Error(bi("未知的 AI 模型服务：%1。", "Unknown AI provider: %1.").arg(provider), 2);
    const FileLock lock(paths.config + QStringLiteral("/ai-profile.lock"));
    auto profile = readObject(profilePath(paths));
    profile[QStringLiteral("provider")] = spec->id;
    writeFile(profilePath(paths), compact(profile).toUtf8());
    return aiProfileDetails(paths);
}

void forgetAiKey(const Paths &paths, const QString &provider)
{
    const QString target = provider.trimmed().isEmpty()
        ? QStringLiteral("deepseek")
        : provider.trimmed().toLower();
    const auto *spec = findAiProvider(target);
    if (!spec || !spec->requiresKey)
        throw Error(bi("未知或无需 API Key 的模型服务：%1。", "Unknown provider or provider does not use an API Key: %1.").arg(provider), 2);

    const FileLock lock(paths.config + QStringLiteral("/ai-profile.lock"));
    auto profile = readObject(profilePath(paths));
    bool changed = false;
    auto keys = profile.value(QStringLiteral("api_keys")).toObject();
    if (keys.contains(spec->id)) {
        keys.remove(spec->id);
        if (keys.isEmpty())
            profile.remove(QStringLiteral("api_keys"));
        else
            profile[QStringLiteral("api_keys")] = keys;
        changed = true;
    }
    if (spec->id == QLatin1String("deepseek") && profile.contains(QStringLiteral("deepseek_api_key"))) {
        profile.remove(QStringLiteral("deepseek_api_key"));
        changed = true;
    }
    if (changed)
        writeFile(profilePath(paths), compact(profile).toUtf8());
}

} // namespace ExeHarbor
