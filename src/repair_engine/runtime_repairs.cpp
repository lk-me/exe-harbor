#include "analysis_internal.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QVersionNumber>
#include <algorithm>

namespace ExeHarbor {

QSet<QString> allowedRuntimes()
{
    QSet<QString> runtimes{"dotnet40","dotnet48","wine-mono",
                           "dotnetdesktop6","dotnetdesktop8","dotnetdesktop9","dotnetdesktop10",
                           PowerShellRuntime,LocalPackagesFolder,DeveloperMode,"corefonts","d3dcompiler_47"};
    for (const auto &verb : offlineRuntimeCatalog().keys())
        if (const auto kind=offlineRuntimeCatalog().value(verb).toObject().value("kind").toString();
                kind!="user-bootstrap-cache" && kind!="console-bootstrap-cache" && kind!="installer-payload" && kind!="verification-host")
            runtimes.insert(verb);
    for (const auto &rule : runtimeRules())
        runtimes.insert(rule.verb);
    for (const auto &rule : fontRules())
        runtimes.insert(rule.verb);
    return runtimes;
}

QStringList runtimeHints(const QStringList &imports)
{
    QStringList names;
    for (const auto &rule : runtimeRules())
        if (std::any_of(rule.imports.begin(), rule.imports.end(), [&](const auto &dll) { return imports.contains(dll); }))
            names.append(rule.verb);
    return names;
}

namespace {

QStringList resolveOfflineStartupRepairs(const QJsonObject &failure,const QString &arch,const QString &sha256,
                                         const QString &wine,const QSet<QString> *availableCache,bool assumeWow64)
{
    const bool pure=availableCache!=nullptr;
    const bool wildcard=pure && availableCache->contains(QStringLiteral("*"));
    const bool wow64=pure?assumeWow64:wineRuntimeWow64();
    const auto hasOffline=[&](const QString &key) {
        if (pure)
            return wildcard || availableCache->contains(key);
        return !cachedOfflineRuntime(key).isEmpty();
    };
    const auto hasVerb=[&](const QString &verb) {
        if (pure)
            return wildcard || availableCache->contains(verb);
        if (verb=="d3dcompiler_47") return cachedShaderCompiler47();
        if (verb=="consolas") return cachedConsolas();
        if (verb=="dotnet48") return cachedDotnet48();
        if (verb=="dotnet40") return cachedDotnet40();
        if (verb=="wine-mono") return !cachedWineMono(wine).isEmpty();
        const auto cache=winetricksCache();
        if (cache.isEmpty()) return false;
        const QFileInfo folder(cache+'/'+runtimeCacheSubdirectory(verb));
        return !folder.isSymLink() && folder.isDir()
            && !QDir(folder.filePath()).entryList(QDir::Files|QDir::Readable|QDir::NoSymLinks).isEmpty();
    };

    const auto reason=value(failure,"reason");
    if (reason=="shader_compiler_resource_array" && (arch=="x64" || arch=="x86") && hasVerb("d3dcompiler_47"))
        return {"d3dcompiler_47"};
    if (reason=="installer_dotnet_download_failed") {
        const auto file=value(failure["installer_log_evidence"].toObject(),"inno_desktop_payload");
        const auto &catalog=offlineRuntimeCatalog();
        for (auto it=catalog.begin();it!=catalog.end();++it) {
            const auto profile=it.value().toObject();
            if (file==profile["filename"].toString() && strings(profile["frameworks"].toArray()).contains("Microsoft.WindowsDesktop.App")
                    && (profile["arch"]=="x86" || (profile["arch"]=="x64" && (arch=="x64" || wow64)))
                    && hasOffline(it.key()))
                return {it.key()};
        }
        return {};
    }
    if (reason=="windows_java_runtime_missing" && (arch=="x64" || wow64)
            && hasOffline("temurin-jre17-win64"))
        return {"temurin-jre17-win64"};
    if (reason=="missing_font_family" && failure["font_evidence"]=="directwrite_no_font") {
        if (value(failure,"font_family").compare("Consolas",Qt::CaseInsensitive)==0 && hasVerb("consolas"))
            return {"consolas"};
        return {};
    }
    if (reason=="missing_runtime" || reason=="missing_font_family") {
        const auto missing=strings(failure["missing_dlls"].toArray());
        QStringList found;
        if (reason=="missing_runtime") {
            const auto &catalog=offlineRuntimeCatalog();
            for (auto it=catalog.begin();it!=catalog.end();++it) {
                const auto profile=it.value().toObject();
                const auto provides=strings(profile["provides_dlls"].toArray());
                if (profile["kind"]=="msi" && (profile["arch"]==arch || (profile["arch"]=="x64" && arch=="x86" && wow64))
                        && std::any_of(provides.begin(),provides.end(),[&](const QString &dll) { return missing.contains(dll); })
                        && hasOffline(it.key()))
                    found.append(it.key());
            }
        }
        if (reason=="missing_font_family") {
            for (const auto &hint : strings(failure["font_runtime_hints"].toArray())) {
                if (offlineRuntimeCatalog().value(hint).toObject()["kind"]=="font-file" && hasOffline(hint))
                    found.append(hint);
            }
        }
        if ((!pure && winetricksCache().isEmpty()) || (reason=="missing_font_family" && !found.isEmpty()))
            return found;
        auto hints=runtimeHints(missing);
        if (reason=="missing_font_family") {
            hints=strings(failure["font_runtime_hints"].toArray());
            if (hints.isEmpty())
                hints.append("corefonts");
        }
        const auto allowed=allowedRuntimes();
        for (const auto &verb : hints) {
            if (!allowed.contains(verb) || offlineRuntimeCatalog().contains(verb))
                continue;
            if (hasVerb(verb))
                found.append(verb);
        }
        return found;
    }
    if (reason=="first_run_executable_required") {
        const auto &catalog=offlineRuntimeCatalog();
        for (auto it=catalog.begin();it!=catalog.end();++it) {
            const auto item=it.value().toObject();
            if (item["kind"]=="portable-companion" && item["consumers"].toObject().contains(sha256)
                    && value(item,"executable").compare(value(failure,"required_executable"),Qt::CaseInsensitive)==0
                    && hasOffline(it.key()))
                return {it.key()};
        }
    }
    if (reason=="managed_pipe_enumeration_failed" && hasVerb("dotnet48")) return {"dotnet48"};
    if (reason=="managed_field_missing" && failure["failure_stage"]=="startup"
            && failure["entry_managed"]==true && failure["managed_runtime"]=="wine-mono" && hasVerb("dotnet48"))
        return {"dotnet48"};
    if (reason=="windows_developer_mode_required") return {DeveloperMode};
    if (reason=="local_packages_directory_missing") return {LocalPackagesFolder};
    if ((reason=="webview2_runtime_candidate" || reason=="webview2_runtime_missing") && (arch=="x64" || arch=="unknown" || arch.isEmpty() || (arch=="x86" && wow64))
            && QVersionNumber::fromString(value(offlineRuntimeCatalog().value(WebView2Runtime).toObject(),"version")).majorVersion()
                >=failure["installer_log_evidence"].toObject()["burn_min_webview2_major"].toInt()
            && hasOffline(WebView2Runtime))
        return {WebView2Runtime};
    if (reason=="installer_msi_dependency_required") {
        QStringList repairs;
        const auto components=strings(failure["installer_log_evidence"].toObject()["msi_required_components"].toArray());
        if (components.contains(PowerShellRuntime))
            repairs.append(PowerShellRuntime);
        if (components.contains("vcruntime") && hasVerb("vcrun2022"))
            repairs.append("vcrun2022");
        return repairs;
    }
    if (reason=="installer_framework_missing" || reason=="installer_msi_framework_required" || reason=="managed_entry_framework_required") {
        const auto log=failure["installer_log_evidence"].toObject();
        const int modernMajor=log["modern_dotnet_major"].toInt();
        if (modernMajor>=6) {
            const auto verb=QStringLiteral("dotnetdesktop%1").arg(modernMajor);
            if (allowedRuntimes().contains(verb)
                    && (pure ? (wildcard || availableCache->contains(verb)) : !cachedDotnetDesktop(modernMajor,arch).isEmpty()))
                return {verb};
            return {};
        }
        if (reason=="installer_framework_missing" && log["msi_mono_certificate_store_unimplemented"]==true)
            return hasVerb("dotnet48")?QStringList{"dotnet48"}:QStringList{};
        const auto required=classicFrameworkVersion(log);
        const auto profile=installerProfiles().value(sha256).toObject();
        if (reason=="installer_framework_missing" && log["framework_installer_missing"]==true
                && profile["verified_framework_runtime"]=="wine-mono" && profile["framework_prerequisite"]==required
                && profile["architecture"]==arch && profile["verified_framework_wine"]==wine
                && profile["framework_payload"]==log["framework_payload"] && hasVerb("wine-mono"))
            return {"wine-mono"};
        if (required=="4.0" && profile["framework_prerequisite"]==required
                && profile["verified_framework_runtime"]=="dotnet48" && hasVerb("dotnet48"))
            return {"dotnet48"};
        if (required=="4.0" && hasVerb("dotnet40"))
            return {"dotnet40"};
        // The pinned Winetricks dotnet48 recipe also installs the full .NET 4.0 redistributable.
        const bool client40=required=="4.0" && (log["framework_client_profile"]==true
                || value(log,"framework_payload").startsWith("NetFx40",Qt::CaseInsensitive));
        return ((supportsDotnet48Repair(required) || client40) && hasVerb("dotnet48"))
            ?QStringList{"dotnet48"}:QStringList{};
    }
    if (reason!="dotnet_host_missing")
        return {};
    const auto host=failure["dotnet_host"].toObject();
    const auto hostArch=value(host,"arch");
    if (hostArch=="x64" && arch=="x86" && !wow64)
        return {};
    const auto frameworks=host["frameworks"].toArray();
    const auto &catalog=offlineRuntimeCatalog();
    QString selected;
    qsizetype selectedSize=0;
    for (auto item=catalog.begin();item!=catalog.end();++item) {
        const auto profile=item.value().toObject();
        if (profile["kind"]=="msi" || profile["arch"]!=hostArch)
            continue;
        const auto available=QVersionNumber::fromString(value(profile,"version"));
        const auto compatible=[&](const QString &version) {
            const auto minimum=QVersionNumber::fromString(version);
            return minimum.segmentCount()==3 && available.majorVersion()==minimum.majorVersion()
                && available.minorVersion()==minimum.minorVersion() && available>=minimum;
        };
        const auto provides=strings(profile["frameworks"].toArray());
        bool matches=!frameworks.isEmpty();
        for (const auto &requirement : frameworks) {
            const auto framework=requirement.toObject();
            matches &= provides.contains(value(framework,"name")) && compatible(value(framework,"version"));
        }
        if (frameworks.isEmpty())
            matches=provides.contains(QStringLiteral("Microsoft.NETCore.App")) && compatible(value(host,"version"));
        if (matches && (selected.isEmpty() || provides.size()<selectedSize) && hasOffline(item.key())) {
            selected=item.key();
            selectedSize=provides.size();
        }
    }
    return selected.isEmpty()?QStringList{}:QStringList{selected};
}

} // namespace

QStringList offlineStartupRepairs(const QJsonObject &failure,const QString &arch,const QString &sha256,
                                  const QString &wine)
{
    return resolveOfflineStartupRepairs(failure,arch,sha256,wine,nullptr,false);
}

QStringList offlineStartupRepairsForCache(const QJsonObject &failure,const QString &arch,const QString &sha256,
                                          const QString &wine,const QSet<QString> &availableCache,bool wow64)
{
    return resolveOfflineStartupRepairs(failure,arch,sha256,wine,&availableCache,wow64);
}

QString runtimeCacheSubdirectory(const QString &verb)
{
    for (const auto &rule : fontRules())
        if (verb==QLatin1String(rule.verb))
            return QString::fromLatin1(rule.cache);
    return verb;
}

QStringList runtimeVerbs(const QJsonObject &plan)
{
    QStringList results;
    const auto allowed = allowedRuntimes();
    for (const auto &item : plan["dependencies"].toArray()) {
        const auto dep = item.toObject();
        const auto source=value(dep,"source");
        if (source=="winetricks" || source=="wine-addon" || source=="offline-runtime" || source=="prefix-config") {
            const auto verb = value(dep, "name");
            const auto expected=verb=="wine-mono"?"wine-addon":offlineRuntimeCatalog().contains(verb)?"offline-runtime"
                :verb==PowerShellRuntime?"prefix-config":"winetricks";
            if (!allowed.contains(verb) || source!=expected)
                throw Error(QStringLiteral("依赖名不在白名单内。"));
            if (!results.contains(verb))
                results.append(verb);
        }
    }
    return results;
}

QStringList offlineAvailableRuntimeVerbs(const QJsonObject &plan)
{
    QStringList results;
    const QString cache = winetricksCache();
    for (const QString &verb : runtimeVerbs(plan)) {
        if (verb == QLatin1String("wine-mono")
                || offlineRuntimeCatalog().contains(verb)
                || verb == PowerShellRuntime
                || verb == DeveloperMode
                || verb == LocalPackagesFolder) {
            results.append(verb);
            continue;
        }
        if (cache.isEmpty())
            continue;
        const QFileInfo folder(cache + QLatin1Char('/') + runtimeCacheSubdirectory(verb));
        if (!folder.isSymLink() && folder.isDir()
                && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty()) {
            results.append(verb);
        }
    }
    return results;
}

void addRuntimeRepairs(QJsonObject &plan, const QStringList &verbs)
{
    if (verbs.isEmpty())
        return;
    auto present=runtimeVerbs(plan);
    auto dependencies=plan["dependencies"].toArray();
    const auto allowed=allowedRuntimes();
    auto selected=verbs;
    const int mono=verbs.lastIndexOf("wine-mono");
    const int native=qMax(verbs.lastIndexOf("dotnet40"),verbs.lastIndexOf("dotnet48"));
    QStringList replaced;
    if (mono>native) replaced=QStringList{"dotnet40","dotnet48"};
    else if (native>mono) replaced=QStringList{"wine-mono"};
    for (const auto &verb : replaced) {
        selected.removeAll(verb);
        present.removeAll(verb);
    }
    for (qsizetype index=dependencies.size();index>0;--index) {
        const auto item=dependencies[index-1].toObject();
        if ((item["source"]=="winetricks" || item["source"]=="wine-addon") && replaced.contains(value(item,"name")))
            dependencies.removeAt(index-1);
    }
    for (const auto &verb : selected) {
        if (!allowed.contains(verb))
            throw Error(QStringLiteral("修复使用的运行库不在白名单内。"));
        if (present.contains(verb))
            continue;
        if (verb=="wine-mono")
            dependencies.append(dependency(verb,"wine-addon",{},QStringLiteral("匹配 Wine 版本的离线 CLR"),"runtime",true));
        else if (offlineRuntimeCatalog().contains(verb))
            dependencies.append(dependency(verb,"offline-runtime",{},QStringLiteral("经官方摘要验证的 %1").arg(verb),"runtime",true));
        else if (verb==PowerShellRuntime)
            dependencies.append(dependency(verb,"prefix-config",{},
                QStringLiteral("验证 Windows PowerShell 能执行命令后注册 ShellIds 路径"),"runtime",true));
        else
            dependencies.append(dependency(verb,"winetricks","winetricks -q "+verb,
                QStringLiteral("试装运行时依赖修复"),"runtime",true));
        present.append(verb);
    }
    plan["dependencies"]=dependencies;
}

} // namespace ExeHarbor
