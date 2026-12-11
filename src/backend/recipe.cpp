#include "recipe.h"
#include "common.h"

#include <QRegularExpression>
#include <QSet>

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
        } else if (it.key() == "launch_args") {
            auto args = strings(merged["launch_args"].toArray());
            for (const auto &a : strings(it.value().toArray()))
                if (!args.contains(a))
                    args.append(a);
            merged["launch_args"] = jsonArray(args);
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

QJsonArray suggestFrameworkRecipes(const QString &framework, const QString &reason,
                                   const QJsonObject &evidence, const QString &currentWinVersion,
                                   const QStringList &triedFingerprints)
{
    QJsonArray candidates;
    auto push = [&](const QString &id, const QString &summary, const QJsonObject &recipe) {
        const auto canonical = canonicalizeRecipe(recipe);
        const auto fp = recipeFingerprint(canonical);
        if (fp.isEmpty() || triedFingerprints.contains(fp))
            return;
        candidates.append(QJsonObject{
            {"id", id},
            {"summary", summary},
            {"fingerprint", fp},
            {"recipe", canonical}
        });
    };

    const auto fw = framework.toLower();
    const bool startupVisual = reason == "blank_window" || reason == "window_timeout"
        || reason == "launch_window_timeout" || reason == "startup_access_violation"
        || reason == "application_error_window";

    if (fw.contains("webview2") || fw.contains("tauri")
            || evidence["webview2_process_observed"] == true) {
        if (startupVisual) {
            push("webview2_software_nosandbox",
                 QStringLiteral("Disable WebView2 GPU, compositing, sandbox and renderer code integrity"),
                 QJsonObject{
                     {"env_vars", QJsonObject{
                         {"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                          "--disable-gpu --disable-gpu-compositing --disable-gpu-sandbox --no-sandbox --disable-features=RendererCodeIntegrity"},
                         {"LIBGL_ALWAYS_SOFTWARE", "1"}
                     }},
                     {"renderer", "software"}
                 });
            push("webview2_inprocess_virtual_desktop",
                 QStringLiteral("Run WebView2 with in-process GPU, SwiftShader ANGLE and virtual desktop"),
                 QJsonObject{
                     {"env_vars", QJsonObject{
                         {"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                          "--in-process-gpu --use-gl=angle --use-angle=swiftshader --no-sandbox --disable-features=RendererCodeIntegrity"}
                     }},
                     {"virtual_desktop", true}
                 });
        }
    }

    if (fw.contains("electron") || fw.contains("cef") || fw.contains("chromium")) {
        if (startupVisual) {
            push("electron_software_nosandbox",
                 QStringLiteral("Disable Chromium/Electron GPU acceleration and sandbox"),
                 QJsonObject{
                     {"env_vars", QJsonObject{
                         {"ELECTRON_DISABLE_GPU", "1"},
                         {"LIBGL_ALWAYS_SOFTWARE", "1"}
                     }},
                     {"launch_args", QJsonArray{"--disable-gpu", "--disable-gpu-compositing", "--no-sandbox"}},
                     {"renderer", "software"}
                 });
            push("electron_swiftshader_desktop",
                 QStringLiteral("Force SwiftShader ANGLE in virtual desktop"),
                 QJsonObject{
                     {"launch_args", QJsonArray{"--use-gl=angle", "--use-angle=swiftshader", "--in-process-gpu", "--no-sandbox"}},
                     {"virtual_desktop", true}
                 });
        }
    }

    if (fw.contains("qt")) {
        if (startupVisual) {
            push("qt_software_opengl",
                 QStringLiteral("Force Qt software OpenGL and Qt Quick software backend"),
                 QJsonObject{
                     {"env_vars", QJsonObject{
                         {"QT_OPENGL", "software"},
                         {"QT_QUICK_BACKEND", "software"},
                         {"LIBGL_ALWAYS_SOFTWARE", "1"}
                     }},
                     {"renderer", "software"}
                 });
        }
    }

    if (fw.contains("java")) {
        if (startupVisual) {
            push("java2d_noddraw_software",
                 QStringLiteral("Disable Java2D DirectDraw/D3D hardware pipeline and use software rendering"),
                 QJsonObject{
                     {"env_vars", QJsonObject{
                         {"JAVA_TOOL_OPTIONS", "-Dsun.java2d.d3d=false -Dsun.java2d.ddoffscreen=false -Dsun.java2d.noddraw=true"},
                         {"LIBGL_ALWAYS_SOFTWARE", "1"}
                     }},
                     {"renderer", "gdi"}
                 });
        }
    }

    if (reason == "blank_window") {
        push("generic_software_renderer",
             QStringLiteral("Force software OpenGL and GDI D3D renderer for blank window"),
             QJsonObject{
                 {"env_vars", QJsonObject{
                     {"LIBGL_ALWAYS_SOFTWARE", "1"},
                     {"ELECTRON_DISABLE_GPU", "1"},
                     {"QT_OPENGL", "software"},
                     {"QT_QUICK_BACKEND", "software"}
                 }},
                 {"launch_args", QJsonArray{"--disable-gpu", "--disable-gpu-compositing", "--no-sandbox"}},
                 {"renderer", "software"}
             });
        push("generic_virtual_desktop_gdi",
             QStringLiteral("Run in a 1280x800 Wine virtual desktop with GDI renderer"),
             QJsonObject{
                 {"renderer", "gdi"},
                 {"virtual_desktop", true}
             });
    } else if (reason == "window_timeout" || reason == "launch_window_timeout") {
        push("launch_virtual_desktop_software",
             QStringLiteral("Retry launch in Wine virtual desktop with software rendering"),
             QJsonObject{
                 {"renderer", "software"},
                 {"virtual_desktop", true}
             });
        push("generic_virtual_desktop_gdi",
             QStringLiteral("Run in a 1280x800 Wine virtual desktop with GDI renderer"),
             QJsonObject{
                 {"renderer", "gdi"},
                 {"virtual_desktop", true}
             });
    } else if (reason == "application_exited") {
        const auto exCodes = strings(evidence["startup_exception_codes"].toArray());
        if (exCodes.contains("0xe06d7363")) {
            push("cpp_exception_vcrun2022",
                 QStringLiteral("Install cached VC++ 2022 runtime for unhandled C++ exception (0xe06d7363)"),
                 QJsonObject{
                     {"runtime_verbs", QJsonArray{"vcrun2022"}}
                 });
        }
        push("launch_virtual_desktop_software",
             QStringLiteral("Retry launch in Wine virtual desktop with software rendering"),
             QJsonObject{
                 {"renderer", "software"},
                 {"virtual_desktop", true}
             });
    } else if (reason == "installer_timeout" || reason == "interactive_installer_window"
               || reason == "installer_failed") {
        push("installer_auto_wizard",
             QStringLiteral("Enable automated standard installer wizard button progression"),
             QJsonObject{
                 {"auto_wizard", true}
             });
    }

    if (currentWinVersion == "win7" && (startupVisual || reason == "installer_failed" || reason == "no_program_entry"
            || reason == "installer_timeout" || reason == "application_exited" || reason == "interactive_installer_window")) {
        push("switch_win10",
             QStringLiteral("Retry in a clean Windows 10 prefix"),
             QJsonObject{
                 {"win_version", "win10"}
             });
    }

    return candidates;
}

} // namespace ExeHarbor
