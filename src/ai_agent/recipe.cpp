#include "recipe.h"
#include "trialrules.h"
#include "common.h"

#include <QRegularExpression>
#include <QSet>
#include <QVector>
#include <algorithm>
#include <cmath>

namespace ExeHarbor {

namespace {

const QSet<QString> &allowedDllNames()
{
    static const QSet<QString> names{
        "d3d11", "d3d10", "d3d10_1", "d3d10core", "d3d9", "dxgi", "d2d1", "dwrite", "dcomp",
        "d3dcompiler_47", "d3dcompiler_43", "opengl32", "vulkan-1", "ole32", "oleaut32",
        "mshtml", "mscoree", "ucrtbase", "vcruntime140", "vcruntime140_1", "msvcp140",
        "winhttp", "wininet", "gdiplus", "comctl32", "riched20", "dbghelp", "concrt140",
        "mfplat", "mfreadwrite", "evr", "xaudio2_7"
    };
    return names;
}

const QSet<QString> &allowedDllModes()
{
    static const QSet<QString> modes{
        "", "b", "n", "b,n", "n,b", "builtin", "native", "builtin,native", "native,builtin"
    };
    return modes;
}

const QSet<QString> &allowedEnvKeys()
{
    static const QSet<QString> keys{
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        "ELECTRON_DISABLE_GPU",
        "QT_OPENGL",
        "QT_QUICK_BACKEND",
        "LIBGL_ALWAYS_SOFTWARE",
        "MESA_GL_VERSION_OVERRIDE",
        "GALLIUM_DRIVER",
        "WINE_D3D_CONFIG",
        "STAGING_SHARED_MEMORY",
        "WINE_FULLSCREEN_FSR",
        "DOTNET_EnableWriteXorExecute",
        "COMPlus_EnableWriteXorExecute",
        "JAVA_TOOL_OPTIONS"
    };
    return keys;
}

const QSet<QString> &allowedLaunchArgs()
{
    static const QSet<QString> args{
        "--disable-gpu",
        "--disable-gpu-compositing",
        "--disable-gpu-sandbox",
        "--no-sandbox",
        "--in-process-gpu",
        "--use-gl=angle",
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
        "--use-gl=swiftshader",
        "--disable-software-rasterizer",
        "--disable-dev-shm-usage",
        "--disable-features=RendererCodeIntegrity",
        "--disable-direct-composition",
        "--use-gl=disabled",
        "--enable-logging=stderr",
        "--software-rendering"
    };
    return args;
}

const QSet<QString> &allowedInstallerArgs()
{
    static const QSet<QString> args{
        "/NCRC",
        "/S",
        "/allusers",
        "/currentuser",
        "/VERYSILENT",
        "/SILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/SP-",
        "/LANG=english",
        "/qn",
        "/passive",
        "/norestart"
    };
    return args;
}

bool safeEnvValue(const QString &val)
{
    if (val.size() > 512)
        return false;
    for (const QChar ch : val) {
        if (ch.unicode() < 0x20 || ch == '\r' || ch == '\n')
            return false;
        if (ch == '`' || ch == '$' || ch == ';' || ch == '|' || ch == '&' || ch == '>' || ch == '<')
            return false;
    }
    return true;
}

QString normalizeDllName(QString name)
{
    name = name.trimmed().toLower();
    if (name.endsWith(".dll"))
        name.chop(4);
    return name;
}

QJsonObject canonicalizeRecipe(const QJsonObject &recipe)
{
    QJsonObject out;
    if (recipe.contains("win_version"))
        out["win_version"] = recipe["win_version"];
    if (recipe.contains("arch"))
        out["arch"] = recipe["arch"];
    if (recipe.contains("runtime_verbs")) {
        auto verbs = strings(recipe["runtime_verbs"].toArray());
        verbs.removeDuplicates();
        verbs.sort();
        if (!verbs.isEmpty())
            out["runtime_verbs"] = jsonArray(verbs);
    }
    if (recipe.contains("dll_overrides")) {
        const auto obj = recipe["dll_overrides"].toObject();
        QStringList keys = obj.keys();
        keys.sort();
        QJsonObject sorted;
        for (const auto &k : keys)
            sorted[k] = obj[k];
        if (!sorted.isEmpty())
            out["dll_overrides"] = sorted;
    }
    if (recipe.contains("env_vars")) {
        const auto obj = recipe["env_vars"].toObject();
        QStringList keys = obj.keys();
        keys.sort();
        QJsonObject sorted;
        for (const auto &k : keys)
            sorted[k] = obj[k];
        if (!sorted.isEmpty())
            out["env_vars"] = sorted;
    }
    if (recipe.contains("launch_args")) {
        auto args = strings(recipe["launch_args"].toArray());
        args.removeDuplicates();
        if (!args.isEmpty())
            out["launch_args"] = jsonArray(args);
    }
    if (recipe.contains("installer_args")) {
        auto args = strings(recipe["installer_args"].toArray());
        args.removeDuplicates();
        if (!args.isEmpty())
            out["installer_args"] = jsonArray(args);
    }
    if (recipe.contains("renderer") && recipe["renderer"].toString() != "default")
        out["renderer"] = recipe["renderer"];
    if (recipe["virtual_desktop"].toBool())
        out["virtual_desktop"] = true;
    if (recipe["auto_wizard"].toBool())
        out["auto_wizard"] = true;
    if (recipe.contains("network_policy") && recipe["network_policy"].toString() != "offline")
        out["network_policy"] = recipe["network_policy"];
    return out;
}

} // namespace

RecipeValidation validateRecipe(const QJsonObject &raw, const QSet<QString> &allowedRuntimes)
{
    RecipeValidation result;
    QJsonObject clean;

    if (raw.contains("win_version")) {
        const auto v = value(raw, "win_version").toLower();
        if (v == "win7" || v == "win10" || v == "win11")
            clean["win_version"] = v;
        else
            result.rejected.append("win_version:" + v);
    }

    if (raw.contains("arch")) {
        const auto a = value(raw, "arch").toLower();
        if (a == "x86" || a == "x64")
            clean["arch"] = a;
        else
            result.rejected.append("arch:" + a);
    }

    if (raw.contains("runtime_verbs") && raw["runtime_verbs"].isArray()) {
        QStringList verbs;
        for (const auto &item : raw["runtime_verbs"].toArray()) {
            const auto verb = item.toString().trimmed();
            if (verb.isEmpty())
                continue;
            if (allowedRuntimes.contains(verb) && !verbs.contains(verb))
                verbs.append(verb);
            else
                result.rejected.append("runtime_verb:" + verb);
        }
        if (!verbs.isEmpty())
            clean["runtime_verbs"] = jsonArray(verbs);
    }

    if (raw.contains("dll_overrides") && raw["dll_overrides"].isObject()) {
        QJsonObject overrides;
        const auto obj = raw["dll_overrides"].toObject();
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            const auto dll = normalizeDllName(it.key());
            const auto mode = it.value().toString().trimmed().toLower();
            if (allowedDllNames().contains(dll) && allowedDllModes().contains(mode))
                overrides[dll] = mode;
            else
                result.rejected.append("dll_override:" + it.key() + "=" + mode);
        }
        if (!overrides.isEmpty())
            clean["dll_overrides"] = overrides;
    }

    if (raw.contains("env_vars") && raw["env_vars"].isObject()) {
        QJsonObject vars;
        const auto obj = raw["env_vars"].toObject();
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            const auto key = it.key().trimmed();
            const auto val = it.value().toString();
            if (allowedEnvKeys().contains(key) && safeEnvValue(val))
                vars[key] = val;
            else
                result.rejected.append("env_var:" + key);
        }
        if (!vars.isEmpty())
            clean["env_vars"] = vars;
    }

    if (raw.contains("launch_args") && raw["launch_args"].isArray()) {
        QStringList args;
        for (const auto &item : raw["launch_args"].toArray()) {
            const auto arg = item.toString().trimmed();
            if (arg.isEmpty())
                continue;
            if (args.size() < 12 && allowedLaunchArgs().contains(arg) && !args.contains(arg))
                args.append(arg);
            else
                result.rejected.append("launch_arg:" + arg);
        }
        if (!args.isEmpty())
            clean["launch_args"] = jsonArray(args);
    }

    if (raw.contains("installer_args") && raw["installer_args"].isArray()) {
        QStringList args;
        for (const auto &item : raw["installer_args"].toArray()) {
            const auto arg = item.toString().trimmed();
            if (arg.isEmpty())
                continue;
            if (args.size() < 8 && allowedInstallerArgs().contains(arg) && !args.contains(arg))
                args.append(arg);
            else
                result.rejected.append("installer_arg:" + arg);
        }
        if (!args.isEmpty())
            clean["installer_args"] = jsonArray(args);
    }

    if (raw.contains("renderer")) {
        const auto r = value(raw, "renderer").toLower();
        if (r == "default" || r == "gdi" || r == "gl" || r == "vulkan" || r == "software") {
            if (r != "default")
                clean["renderer"] = r;
        } else {
            result.rejected.append("renderer:" + r);
        }
    }

    if (raw.contains("virtual_desktop")) {
        if (raw["virtual_desktop"].isBool()) {
            if (raw["virtual_desktop"].toBool())
                clean["virtual_desktop"] = true;
        } else {
            result.rejected.append("virtual_desktop");
        }
    }

    if (raw.contains("auto_wizard")) {
        if (raw["auto_wizard"].isBool()) {
            if (raw["auto_wizard"].toBool())
                clean["auto_wizard"] = true;
        } else {
            result.rejected.append("auto_wizard");
        }
    }

    if (raw.contains("network_policy")) {
        const auto np = value(raw, "network_policy").toLower();
        if (np == "offline" || np == "whitelist_download") {
            if (np != "offline")
                clean["network_policy"] = np;
        } else {
            result.rejected.append("network_policy:" + np);
        }
    }

    result.recipe = canonicalizeRecipe(clean);
    result.ok = !result.recipe.isEmpty();
    return result;
}

QString recipeFingerprint(const QJsonObject &recipe)
{
    const auto canonical = canonicalizeRecipe(recipe);
    if (canonical.isEmpty())
        return {};
    return digest(canonical);
}

bool recipeRequiresReinstall(const QJsonObject &previous, const QJsonObject &next)
{
    const auto a = canonicalizeRecipe(previous);
    const auto b = canonicalizeRecipe(next);
    if (value(a, "win_version") != value(b, "win_version"))
        return true;
    if (value(a, "arch") != value(b, "arch"))
        return true;
    if (a["runtime_verbs"].toArray() != b["runtime_verbs"].toArray())
        return true;
    if (a["auto_wizard"].toBool() != b["auto_wizard"].toBool())
        return true;
    if (a["installer_args"].toArray() != b["installer_args"].toArray())
        return true;
    if (value(a, "network_policy") != value(b, "network_policy"))
        return true;
    return false;
}

QJsonObject mergeRecipes(const QJsonObject &base, const QJsonObject &patch)
{
    QJsonObject merged = canonicalizeRecipe(base);
    const auto p = canonicalizeRecipe(patch);
    for (auto it = p.constBegin(); it != p.constEnd(); ++it) {
        if (it.key() == "runtime_verbs") {
            auto verbs = strings(merged["runtime_verbs"].toArray());
            for (const auto &v : strings(it.value().toArray()))
                if (!verbs.contains(v))
                    verbs.append(v);
            merged["runtime_verbs"] = jsonArray(verbs);
        } else if (it.key() == "dll_overrides" || it.key() == "env_vars") {
            auto obj = merged[it.key()].toObject();
            const auto patchObj = it.value().toObject();
            for (auto pit = patchObj.constBegin(); pit != patchObj.constEnd(); ++pit)
                obj[pit.key()] = pit.value();
            merged[it.key()] = obj;
        } else if (it.key() == "launch_args" || it.key() == "installer_args") {
            auto args = strings(merged[it.key()].toArray());
            for (const auto &a : strings(it.value().toArray()))
                if (!args.contains(a))
                    args.append(a);
            merged[it.key()] = jsonArray(args);
        } else {
            merged[it.key()] = it.value();
        }
    }
    return canonicalizeRecipe(merged);
}

void applyRecipeToEnvironment(QProcessEnvironment &env, const QJsonObject &recipe)
{
    if (recipe.isEmpty())
        return;

    const auto renderer = value(recipe, "renderer").toLower();
    if (renderer == "software") {
        env.insert("LIBGL_ALWAYS_SOFTWARE", QStringLiteral("1"));
        env.insert("WINE_D3D_CONFIG", QStringLiteral("renderer=gdi"));
    } else if (renderer == "gdi") {
        env.insert("WINE_D3D_CONFIG", QStringLiteral("renderer=gdi"));
    } else if (renderer == "gl") {
        env.insert("WINE_D3D_CONFIG", QStringLiteral("renderer=gl"));
    } else if (renderer == "vulkan") {
        env.insert("WINE_D3D_CONFIG", QStringLiteral("renderer=vulkan"));
    }

    const auto envVars = recipe["env_vars"].toObject();
    for (auto it = envVars.constBegin(); it != envVars.constEnd(); ++it) {
        if (allowedEnvKeys().contains(it.key()) && safeEnvValue(it.value().toString()))
            env.insert(it.key(), it.value().toString());
    }

    const auto dllOverrides = recipe["dll_overrides"].toObject();
    if (!dllOverrides.isEmpty()) {
        QStringList parts;
        const auto existing = env.value("WINEDLLOVERRIDES");
        if (!existing.isEmpty())
            parts.append(existing);
        for (auto it = dllOverrides.constBegin(); it != dllOverrides.constEnd(); ++it) {
            const auto dll = normalizeDllName(it.key());
            const auto mode = it.value().toString().trimmed().toLower();
            if (allowedDllNames().contains(dll) && allowedDllModes().contains(mode))
                parts.append(dll + "=" + mode);
        }
        env.insert("WINEDLLOVERRIDES", parts.join(';'));
    }
}

void applyRecipeToEntryArguments(QStringList &arguments, const QJsonObject &recipe)
{
    if (recipe.isEmpty())
        return;
    for (const auto &arg : strings(recipe["launch_args"].toArray())) {
        if (allowedLaunchArgs().contains(arg) && !arguments.contains(arg))
            arguments.append(arg);
    }
    if (recipe["virtual_desktop"].toBool() && !arguments.isEmpty() && arguments.first() != "explorer") {
        arguments.prepend(QStringLiteral("/desktop=ExeHarbor,1280x800"));
        arguments.prepend(QStringLiteral("explorer"));
    }
}

void applyRecipeToInstallerArguments(QStringList &arguments, const QJsonObject &recipe)
{
    if (recipe.isEmpty())
        return;
    const auto hasCaseInsensitive = [&](const QString &needle) {
        return std::any_of(arguments.cbegin(), arguments.cend(), [&](const QString &existing) {
            return existing.compare(needle, Qt::CaseInsensitive) == 0;
        });
    };
    for (const auto &arg : strings(recipe["installer_args"].toArray())) {
        if (!allowedInstallerArgs().contains(arg) || hasCaseInsensitive(arg))
            continue;
        if (arg.compare(QStringLiteral("/NCRC"), Qt::CaseInsensitive) == 0) {
            arguments.prepend(arg);
            continue;
        }
        // Keep NSIS /D=<dir> strictly as the final argument when present.
        int insertAt = arguments.size();
        for (int i = 0; i < arguments.size(); ++i) {
            if (arguments.at(i).startsWith(QStringLiteral("/D="))) {
                insertAt = i;
                break;
            }
        }
        arguments.insert(insertAt, arg);
    }
}

QJsonArray rankCandidateRecipes(const QJsonArray &candidates,
                                const QHash<QString, RecipeEffectiveness> &stats)
{
    if (candidates.isEmpty() || stats.isEmpty())
        return candidates;

    struct RankedItem {
        QJsonObject obj;
        double score = 0.5;
        int originalIndex = 0;
    };
    QVector<RankedItem> items;
    items.reserve(candidates.size());
    for (int i = 0; i < candidates.size(); ++i) {
        QJsonObject obj = candidates.at(i).toObject();
        const QString fp = value(obj, "fingerprint");
        double score = 0.5;
        const auto it = stats.constFind(fp);
        if (it != stats.constEnd() && it.value().effectiveSamples > 0) {
            score = it.value().score;
            obj.insert(QStringLiteral("historical_pass_rate"), it.value().rawPassRate);
            obj.insert(QStringLiteral("historical_passed"), it.value().passed);
            obj.insert(QStringLiteral("historical_failed"), it.value().failed);
            obj.insert(QStringLiteral("historical_score"), it.value().score);
            obj.insert(QStringLiteral("ranking_tier"), it.value().matchedTier);
        }
        items.append({obj, score, i});
    }
    std::stable_sort(items.begin(), items.end(), [](const RankedItem &a, const RankedItem &b) {
        if (std::abs(a.score - b.score) > 1e-6)
            return a.score > b.score;
        return a.originalIndex < b.originalIndex;
    });
    QJsonArray ranked;
    for (const auto &item : items)
        ranked.append(item.obj);
    return ranked;
}

QJsonArray suggestFrameworkRecipes(const QString &framework, const QString &reason,
                                   const QJsonObject &evidence, const QString &currentWinVersion,
                                   const QStringList &triedFingerprints,
                                   const QHash<QString, RecipeEffectiveness> &stats)
{
    return evaluateRecipeRules(framework, reason, evidence, currentWinVersion, triedFingerprints, stats);
}

} // namespace ExeHarbor
