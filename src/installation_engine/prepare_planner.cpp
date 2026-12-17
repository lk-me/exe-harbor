#include "install_internal.h"
#include "analysis.h"
#include "dependency_installer.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "readiness.h"
#include "recipe.h"
#include "remote.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QSet>
#include <QStandardPaths>
#include <algorithm>
#include <optional>

namespace ExeHarbor {

Lifecycle::Lifecycle(const Paths &configured)
    : paths(configured), db((paths.ensure(), paths.database()),":/exeharbor/manager.sql"), wine(wineVersion())
{
    ensureKey(paths);
}

QJsonObject Lifecycle::prepare(const QString &source, const PrepareOptions &options)
{
    const auto path = absolutePath(source);
    if (!QFileInfo(path).isFile())
        throw Error(QStringLiteral("文件不存在 %1。").arg(path));
    const auto hash = sha256(path);
    if (!options.expectedSha.isEmpty() && hash != options.expectedSha)
        throw Error(QStringLiteral("安装文件在分析后已发生变化，请关闭向导并重新打开。"));
    const auto nativeHost=nativeWindowsHostRequirement(hash);
    if (!nativeHost.isEmpty()) {
        db.audit("analysis.native_windows_host",hash,nativeHost,"failed");
        throw Error(value(nativeHost,"message"),1,nativeHost);
    }

    const auto settings = provider(paths);
    const auto mode = value(settings, "provider");
    const auto url = value(settings, "url");
    const bool approved = !options.modelOperated && mode == "remote" && url == options.remoteUrl;
    const auto decorate = [&](QJsonObject response) {
        const auto current = provider(paths);
        response.insert("sha256",hash);
        response.insert("analysis_provider",current["provider"]);
        response.insert("remote_url",current["url"]);
        response.insert("remote_capabilities",current["capabilities"].toArray());
        if (!response.contains("remote_offer"))
            response.insert("remote_offer",QJsonValue::Null);
        return response;
    };
    const auto prepared = [&](const QJsonObject &plan, const QString &hit, qint64 planId,
                              const QString &notice = {}) {
        return decorate({{"appid",plan["appid"]},{"name",plan["name"]},{"hit",hit},{"plan",plan},
                         {"plan_id",double(planId)},{"analysis_notice",notice},{"app",QJsonValue::Null}});
    };
    const auto app = db.one("SELECT * FROM apps WHERE exe_sha256=? ORDER BY id DESC LIMIT 1",{hash});
    if (!app.isEmpty()) {
        try {
            const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
            if (QFileInfo(drivePath(validatedPrefix(paths,container),value(app,"entry"))).isFile())
                return decorate({{"appid",app["appid"]},{"name",app["name"]},{"hit","installed"},
                                 {"plan",QJsonObject{}},{"app",app}});
        } catch (const Error &) {}
    }
    auto binary = db.one("SELECT * FROM binaries WHERE sha256=?",{hash});
    const auto id = identifier(binary);
    auto version = installerWindowsVersion(hash,value(binary,"arch"));
    const auto fw = value(binary, "framework");
    if (version=="win7" && (value(binary,"installer")=="mozilla-sfx" || value(binary,"installer")=="inno-vscode"
            || value(binary,"installer")=="bandizip-setup" || value(binary,"installer")=="squirrel"
            || value(binary,"installer")=="autohotkey-setup"
            || fw=="Qt6" || fw=="Electron/CEF" || fw.startsWith("WebView2")
            || fw.startsWith(".NET Core") || fw.startsWith(".NET (Core")))
        version=QStringLiteral("win10");
    const auto remoteSource = "remote:" + digest(url.toUtf8());
    std::optional<bool> sevenZip,installBuilder,squirrelSetup,omahaSetup;
    std::optional<Analysis> nativePlan;
    const auto localRules = [&]() -> const Analysis & {
        if (!nativePlan)
            nativePlan=analyze(paths,path,false,false);
        return *nativePlan;
    };
    const auto outdated = [&](const QJsonObject &plan) {
        if (plan["installer_rules_revision"].toInt()<11
                && plan["evidence"].toArray().contains("installer:minimum-windows=win10")
                && version=="win7" && localRules().plan["win_version"]!="win10")
            return true;
        if (plan["installer"]=="nsis" && plan["installer_rules_revision"].toInt()<12
                && localRules().plan["nsis_crc_mismatch"]==true)
            return true;
        if (plan["installer_rules_revision"].toInt()<13 && localRules().plan["installer"]=="office-c2r")
            return true;
        if (plan["installer"]=="office-c2r" && plan["office_c2r"].toObject()!=localRules().plan["office_c2r"].toObject())
            return true;
        if (plan["application_windows"].toObject()!=installerApplicationWindows(hash))
            return true;
        if (!nativeMessagingContract(hash).isEmpty() && plan["readiness_hint"]!="native_messaging_host")
            return true;
        if (!reviewedManagedInstaller(hash).isEmpty()) {
            if (plan["installer_rules_revision"].toInt()<4)
                return true;
            const auto declaration=plan["managed_installer_framework"].toObject();
            if (declaration.isEmpty())
                return !QStandardPaths::findExecutable("7z").isEmpty();
            if (runtimeVerbs(plan).contains("dotnet48")!=cachedDotnet48())
                return true;
        }
        const auto profile=silentArguments("manifest-exe",hash);
        if (!profile.isEmpty()) {
            const auto architecture=installerTargetArchitecture(hash,value(plan,"arch"));
            const auto payload=installerCacheFor(hash,"installer-payload",architecture);
            const bool belowMinimum=plan["win_version"]=="win7" && installerWindowsVersion(hash,architecture)!=windowsVersion(architecture);
            return plan["installer"]!="manifest-exe" || plan["silent_args"]!=profile || !plan.contains("detected_installer")
                || plan["arch"]!=architecture || belowMinimum
                || (offlineRuntimeCatalog().value(payload).toObject().contains("inno_temporary_archive")
                    && plan["installer_rules_revision"].toInt()<10);
        }
        if (plan["installer_rules_revision"].toInt()<2 && (plan["installer"]=="nsis" || plan["installer"]=="none")) {
            if (!installBuilder.has_value()) installBuilder=isInstallBuilderInstaller(path);
            if (*installBuilder) return true;
        }
        if (plan["installer_rules_revision"].toInt()<3) {
            if (!squirrelSetup.has_value()) squirrelSetup=isSquirrelSetup(path);
            if (*squirrelSetup) return true;
        }
        if (plan["installer_rules_revision"].toInt()<5 && plan["installer"]=="nsis"
                && localRules().plan["installer"]!="nsis")
            return true;
        if (plan["installer_rules_revision"].toInt()<6 && plan["installer"]=="none") {
            if (!omahaSetup.has_value()) omahaSetup=isTaggedOmahaInstaller(path);
            if (*omahaSetup) return true;
        }
        if (plan["installer"]=="wix" && plan["installer_rules_revision"].toInt()<8) {
            const auto hint=localRules().plan.value("readiness_hint");
            if (hint=="msbuild_tools" || (hint=="framework_sdk" && plan["installer_rules_revision"].toInt()<7))
                return true;
        }
        if ((plan["readiness_hint"]=="framework_sdk" || plan["readiness_hint"]=="msbuild_tools")
                && runtimeVerbs(plan).contains("dotnet48")!=cachedDotnet48())
            return true;
        if (plan["installer"] != "none" && plan["installer"] != "7z-sfx")
            return false;
        if (plan["installer_rules_revision"].toInt()==InstallerRulesRevision && binary["installer"]==plan["installer"])
            return false;
        if (!sevenZip.has_value())
            sevenZip=isSevenZipInstaller(path);
        if (*sevenZip)
            return true;
        const auto detected=localRules().plan.value("installer");
        if (plan["installer"]=="none" && detected!="none")
            return true;
        return plan["installer"]=="7z-sfx" && (detected=="sfx-wrapper" || detected=="portable-python-sfx" || detected=="mozilla-sfx");
    };
    const auto legacyPeerPlan = [](const QJsonObject &plan) {
        // Early export formats kept the backend and evidence but dropped the boolean flag.
        return plan["peer_framework_hit"]==true || plan["backend"]=="rules+peer_framework"
            || plan["evidence"].toArray().contains(QStringLiteral("fingerprint:peer_framework_skip_rea"));
    };
    const auto exactPlan = [&](const QJsonObject &row) -> QJsonObject {
        if (row.isEmpty())
            return {};
        QJsonObject plan;
        try {
            plan=cachedPlan(row,path);
        } catch (const Error &) {
            return {};
        }
        if (plan["sha256"]!=hash || plan["schema_version"].toInt()!=1
                || !safeComponent(value(plan,"appid")) || value(plan,"name").isEmpty()
                || value(plan,"installer").isEmpty() || value(plan,"arch").isEmpty()
                || value(plan,"kind").isEmpty() || value(plan,"win_version").isEmpty()
                || !plan["dependencies"].isArray() || legacyPeerPlan(plan)
                || (row["source"]=="signature" && !plan["dependency_reuse"].isObject())
                || (plan["installer"]=="pyinstaller" && plan["kind"]=="archive") || outdated(plan))
            return {};
        if (row["source"]=="data_bundle") {
            const auto &local=localRules().plan;
            if (!reviewedManagedInstaller(hash).isEmpty() && plan["managed_installer_framework"]!=local["managed_installer_framework"])
                return {};
            for (const auto *key : {"sha256","size","arch","kind","installer","framework","win_version","imports","delay_imports"})
                if (plan.contains(key) && plan[key]!=local[key])
                    return {};
        }
        return plan;
    };
    if (options.reviewedPlan > 0) {
        auto stored = db.one("SELECT * FROM plans WHERE id=? AND binary_id=? AND windows_version=?",
                             {options.reviewedPlan,id,version});
        if (stored.isEmpty())
            stored = db.one("SELECT * FROM plans WHERE id=? AND binary_id=?", {options.reviewedPlan,id});
        if (stored.isEmpty())
            throw Error(QStringLiteral("已确认的安装计划不再可用，请重新打开向导。"));
        const auto plan=exactPlan(stored);
        if (plan.isEmpty())
            throw Error(QStringLiteral("已确认的安装计划不再可用，请重新打开向导。"));
        return prepared(plan,"sha256",options.reviewedPlan);
    }
    // A historical recipe can guide this file's trial only after exact binary identification.
    if (id) {
        const auto verified = db.one(
            "SELECT win_version, recipe_json, result_json, "
            "verified_entry, profile_entry, app_type, has_main_window "
            "FROM verified_installations "
            "WHERE sha256=? AND json_valid(result_json) "
            "AND (json_extract(result_json,'$.formal_launch_verified')=1 "
            "     OR json_extract(result_json,'$.formal_component_verified')=1 "
            "     OR json_extract(result_json,'$.seed_verified')=1) "
            "ORDER BY created_at DESC LIMIT 1",
            {hash});
        if (!verified.isEmpty()) {
            const auto row = db.one("SELECT * FROM plans WHERE binary_id=? AND COALESCE(source,'') NOT LIKE 'remote:%' "
                                    "AND COALESCE(source,'')<>'verified_recipe' ORDER BY id DESC LIMIT 1",{id});
            auto plan=exactPlan(row);
            if (plan.isEmpty()) {
                plan=localRules().plan;
                if (plan["sha256"]!=hash)
                    throw Error(QStringLiteral("安装文件在分析后已发生变化，请关闭向导并重新打开。"));
                db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) "
                    "VALUES(?,?,?,?,'local',?)",{id,field(plan,"win_version"),field(plan,"arch"),compact(plan),now()});
            }
            if (plan["win_version"]=="win7" && verified["win_version"]=="win10")
                plan["win_version"]="win10";
            const auto allowed=allowedRuntimes();
            const auto recipe=QJsonDocument::fromJson(value(verified,"recipe_json").toUtf8()).object();
            if (!recipe.isEmpty()) {
                const auto checked=validateRecipe(recipe,allowed);
                if (checked.ok && !checked.recipe.isEmpty())
                    plan["recipe"]=checked.recipe;
            }
            const auto proof=parseJson(value(verified,"result_json").toUtf8()).toObject();
            const auto repairs=strings(proof["runtime_repairs"].toArray());
            if (std::all_of(repairs.cbegin(),repairs.cend(),[&](const auto &verb){return allowed.contains(verb);}))
                addRuntimeRepairs(plan,repairs);
            const auto storedEntry = !value(verified, "verified_entry").isEmpty()
                ? value(verified, "verified_entry") : value(proof, "verified_entry");
            const auto storedProfileEntry = !value(verified, "profile_entry").isEmpty()
                ? value(verified, "profile_entry") : value(proof, "profile_entry");
            const auto classified = classifyAppType(
                value(proof, "mode"), value(proof, "expected_state"),
                value(proof, "mode") == "console",
                value(proof, "mode") == "background",
                proof["formal_component_verified"] == true);
            const auto appType = !value(verified, "app_type").isEmpty()
                ? value(verified, "app_type") : classified.first;
            const bool hasMainWindow = verified.value("has_main_window").isNull() || verified.value("has_main_window").isUndefined()
                ? classified.second : (verified["has_main_window"].toInt() != 0);
            if (!storedEntry.isEmpty())
                plan["verified_entry"] = storedEntry;
            if (!storedProfileEntry.isEmpty())
                plan["profile_entry"] = storedProfileEntry;
            if (!value(proof, "entry_sha256").isEmpty())
                plan["entry_sha256"] = value(proof, "entry_sha256");
            const QString storedResolvedName = value(proof, "resolved_name");
            if (!storedResolvedName.isEmpty() && !isInstallerLikeAppName(storedResolvedName))
                plan["resolved_name"] = storedResolvedName;
            const QString iconB64 = value(proof, "icon_png_base64");
            if (!iconB64.isEmpty()) {
                const QByteArray png = QByteArray::fromBase64(iconB64.toLatin1());
                if (!png.isEmpty())
                    cacheInstallerIconPng(paths, hash, png);
            }
            plan["app_type"] = appType;
            plan["has_main_window"] = hasMainWindow;
            plan["verified_cache_hit"] = true;
            // Approval refers to an immutable snapshot of the effective plan, including restored hints.
            // Paths and row annotations are rebound by cachedPlan when the same bytes move.
            auto snapshot=plan;
            for (const auto *key : {"source_exe","_plan_id","_source","_created_at"})
                snapshot.remove(key);
            const auto serialized=compact(snapshot);
            const QString matching=QStringLiteral("SELECT id FROM plans WHERE binary_id=? AND source='verified_recipe' "
                                                  "AND plan_json=? ORDER BY id DESC LIMIT 1");
            auto planId=identifier(db.one(matching,{id,serialized}));
            if (!planId) {
                // Serialize concurrent inserts through SQLite's single-writer statement.
                db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) "
                         "SELECT ?,?,?,?,'verified_recipe',? WHERE NOT EXISTS ("+matching+")",
                         {id,field(plan,"win_version"),field(plan,"arch"),serialized,now(),id,serialized});
                planId=identifier(db.one(matching,{id,serialized}));
            }
            plan=snapshot;
            plan["source_exe"]=path;
            auto res = prepared(plan,"sha256",planId);
            res["skip_analysis"] = true;
            res["skip_trial"] = true;
            return res;
        }
    }
    const QJsonObject priorFailure = (options.forceRetry || options.cacheOnly) ? QJsonObject{} : latestFileFailure(db, hash);
    if (id) {
        if (!options.modelOperated && mode == "remote" && (options.offerRemote || approved)) {
            const auto stored = db.one("SELECT * FROM plans WHERE binary_id=? AND windows_version=? AND source=? "
                                       "ORDER BY id DESC LIMIT 1",{id,version,remoteSource});
            const auto plan=exactPlan(stored);
            if (!plan.isEmpty()) {
                auto res = prepared(plan,"sha256",identifier(stored));
                res["skip_analysis"] = true;
                if (!priorFailure.isEmpty()) {
                    res["previous_failure"] = priorFailure;
                    res["skip_trial"] = true;
                }
                return res;
            }
        }
        // A static minimum OS can raise the effective target above the configured
        // default. Reuse only local evidence of that requirement, never an arbitrary
        // Win10 preference or a verified result from another environment.
        const auto stored = db.all("SELECT * FROM plans WHERE binary_id=? "
                                   "AND (windows_version=? OR (?='win7' AND windows_version='win10' AND source='local')) "
                                   "AND COALESCE(source,'') NOT LIKE 'remote:%' AND COALESCE(source,'')<>'verified_recipe' "
                                   "ORDER BY (windows_version=?) DESC,id DESC",{id,version,version,version});
        for (const auto &item : stored) {
            const auto row = item.toObject();
            const auto plan = exactPlan(row);
            if (row["windows_version"]!=version && (plan["win_version"]!="win10"
                    || !plan["evidence"].toArray().contains("installer:minimum-windows=win10")))
                continue;
            if (!plan.isEmpty()) {
                auto res = prepared(plan,"sha256",identifier(row));
                res["skip_analysis"] = true;
                if (!priorFailure.isEmpty()) {
                    res["previous_failure"] = priorFailure;
                    res["skip_trial"] = true;
                }
                return res;
            }
        }
    }
    if (!priorFailure.isEmpty()) {
        // Exact same file previously failed: skip heavy file analysis & silent trial until user confirms retry.
        auto fastPlan = localRules().plan;
        auto res = prepared(fastPlan, QStringLiteral("previous_failure"), 0);
        res["previous_failure"] = priorFailure;
        res["skip_analysis"] = true;
        res["skip_trial"] = true;
        return res;
    }
    if (mode == "remote" && options.offerRemote)
        return decorate({{"hit","remote_offer"},{"remote_offer",QJsonObject{{"url",url},
            {"size",double(QFileInfo(path).size())},{"retention_seconds",settings["retention_seconds"]}}}});

    QString notice;
    bool usedRemote = false;
    const auto &quick = localRules();
    const auto signature = requirementSignature(quick.plan);
    qint64 dependencyPlanId = 0;
    Analysis analysis = quick;
    if (!approved && !signature.isEmpty() && !isGenericInstallerShell(value(quick.plan,"installer"))) {
        const auto prior = db.one("SELECT p.* FROM plan_signatures s JOIN plans p ON p.id=s.plan_id "
            "WHERE s.signature=? AND p.source IN ('local','key_hash','data_bundle')",{signature});
        if (!prior.isEmpty()) {
            const auto stored = cachedPlan(prior,path);
            if (!legacyPeerPlan(stored) && requirementSignature(stored) == signature && stored["dependencies"].isArray()) {
                auto &plan = analysis.plan;
                auto dependencies = plan["dependencies"].toArray();
                QSet<QString> names;
                for (const auto &item : dependencies)
                    names.insert(value(item.toObject(),"name").toCaseFolded());
                for (const auto &item : stored["dependencies"].toArray()) {
                    const auto name = value(item.toObject(),"name").toCaseFolded();
                    if (!name.isEmpty() && !names.contains(name)) {
                        dependencies.append(item);
                        names.insert(name);
                        if (item.toObject()["source"] == "manual")
                            plan["needs_manual"] = true;
                    }
                }
                dependencyPlanId = identifier(prior);
                plan["dependency_reuse"] = QJsonObject{{"signature",signature},{"plan_id",double(dependencyPlanId)}};
                plan["dependencies"] = dependencies;
                auto notes = plan["notes"].toArray();
                notes.append(QStringLiteral("导入库签名命中，已复用本机记录的依赖清单。"));
                plan["notes"] = notes;
                plan["backend"] = "rules+signature";
                plan["confidence"] = qMin(0.7,plan["confidence"].toDouble());
            }
        }
    }
    if (!dependencyPlanId) {
        if (options.cacheOnly)
            return decorate({{"hit","miss"}});
        const bool requireRea = !options.noRea && options.modelOperated
            && QFileInfo(path).suffix().compare("exe",Qt::CaseInsensitive) == 0;
        if (requireRea && findRea(paths).isEmpty())
            throw Error(QStringLiteral("此 EXE 没有可复用的分析证据。请先部署 REA 和 Ghidra，再重试 AI 安装。"),1,{{"reason","analysis_tool_unavailable"}});
        if (!options.noRea && !approved && (options.modelOperated || mode!="offline"))
            analysis = analyze(paths,path,true,!options.modelOperated);
        const auto evidence = analysis.plan["evidence"].toArray();
        if (requireRea && !evidence.contains("rea:json") && !evidence.contains("rea:structure")
            && !evidence.contains("rea:pe-imports"))
            throw Error(QStringLiteral("REA 未返回此 EXE 的逆向证据，请检查 REA 和 Ghidra 的运行状态。"),1,{{"reason","analysis_evidence_missing"}});
        if (approved && value(analysis.plan,"sha256") == hash) {
            try {
                const auto remote = remoteAnalyze(paths,settings,analysis,wine);
                for (auto it=remote.begin();it!=remote.end();++it)
                    analysis.plan.insert(it.key(),it.value());
                usedRemote = true;
            } catch (const Error &error) {
                notice = QStringLiteral("远程分析失败，已改用本地分析。") + QString::fromUtf8(error.what());
                try { saveProvider(paths,{{"provider","local"},{"url",url}},settings); }
                catch (const Error &) { notice += QStringLiteral("本地模式设置保存失败。"); }
                analysis = analyze(paths,path,true);
            }
        }
        if (!options.remoteUrl.isEmpty() && !approved)
            notice = QStringLiteral("远程设置已更改，已改用本地分析。");
    }

    if (value(analysis.plan,"sha256") != hash)
        throw Error(QStringLiteral("安装文件在分析后已发生变化，请关闭向导并重新打开。"));

    auto record = analysis.binary;
    record.insert("created_at",now());
    QStringList columns, bindings, updates;
    QVariantList arguments;
    for (auto it=record.constBegin();it!=record.constEnd();++it) {
        columns.append(it.key());
        bindings.append("?");
        arguments.append(it.value().toVariant());
        if (it.key() != "sha256" && it.key() != "created_at")
            updates.append(it.key()+"=excluded."+it.key());
    }
    db.query("INSERT INTO binaries("+columns.join(',')+") VALUES("+bindings.join(',')+") "
             "ON CONFLICT(sha256) DO UPDATE SET "+updates.join(','),arguments);
    const auto binaryId = identifier(db.one("SELECT id FROM binaries WHERE sha256=?",{hash}));
    auto plan = analysis.plan;
    db.query("INSERT INTO analyses(binary_id,backend,model,result_json,confidence,created_at) VALUES(?,?,?,?,?,?)",
        {binaryId,field(plan,"backend"),field(plan,"model"),compact(plan),field(plan,"confidence"),now()});
    db.audit("analyze",value(plan,"appid"),{{"sha256",hash},{"hit",dependencyPlanId ? "signature" : "new"},{"backend",plan["backend"]},
                                             {"installer",plan["installer"]},{"framework",plan["framework"]}});
    const auto similar = db.one("SELECT p.* FROM binaries b JOIN plans p ON p.binary_id=b.id "
        "WHERE b.id<>? AND b.key_hash=? AND b.file_type=? AND b.installer=? AND b.framework=? "
        "AND p.windows_version=? AND p.arch=? AND COALESCE(p.source,'')<>'verified_recipe' ORDER BY p.id DESC LIMIT 1",
        {binaryId,field(record,"key_hash"),field(record,"file_type"),field(record,"installer"),
         field(record,"framework"),field(plan,"win_version"),field(plan,"arch")});
    if (!similar.isEmpty()) {
        auto notes = plan["notes"].toArray();
        notes.append(QStringLiteral("找到结构相同且目标配置一致的历史安装计划。"));
        QSet<QString> names;
        for (const auto &dep : plan["dependencies"].toArray())
            names.insert(value(dep.toObject(),"name"));
        QStringList hints;
        for (const auto &dep : cachedPlan(similar,path)["dependencies"].toArray()) {
            const auto name = value(dep.toObject(),"name");
            if (!name.isEmpty() && !names.contains(name))
                hints.append(name);
        }
        if (!hints.isEmpty())
            notes.append(QStringLiteral("历史计划中的其他依赖（仅供参考）：") + hints.join(", "));
        plan["notes"] = notes;
        db.audit("plan.similar",value(plan,"appid"),{{"previous_binary_id",similar["binary_id"]}});
    }
    const auto saved = db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) "
        "VALUES(?,?,?,?,?,?)",{binaryId,field(plan,"win_version"),field(plan,"arch"),
        compact(plan),dependencyPlanId ? "signature" : usedRemote ? remoteSource : similar.isEmpty() ? "local" : "key_hash",now()});
    const auto planId = saved.lastInsertId().toLongLong();
    if (dependencyPlanId) {
        db.audit("plan.signature",value(plan,"appid"),plan["dependency_reuse"].toObject());
    } else if (!signature.isEmpty() && !usedRemote && !isGenericInstallerShell(value(plan,"installer"))) {
        db.query("INSERT INTO plan_signatures(signature,plan_id,created_at) VALUES(?,?,?) "
                 "ON CONFLICT(signature) DO UPDATE SET plan_id=excluded.plan_id,created_at=excluded.created_at",
                 {signature,planId,now()});
    }
    return prepared(plan,dependencyPlanId ? "signature" : similar.isEmpty() ? "new" : "key_hash",planId,notice);
}


} // namespace ExeHarbor
