#include "registry_records.h"
#include "analysis.h"
#include "installer_runner.h"
#include "office_c2r.h"
#include "pluginhost.h"
#include "prefix_manager.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QRegularExpression>
#include <QThread>
#include <algorithm>

namespace ExeHarbor {

static QString decodeWineRegistryString(const QString &input)
{
    QString decoded;
    for (int i=0;i<input.size();++i) {
        if (input[i]=='\\' && i+1<input.size()) {
            const auto next=input[i+1];
            if (next=='\\' || next=='"') { decoded+=next; ++i; continue; }
            if (next=='x' && i+5<input.size()) {
                const auto digits=input.mid(i+2,4);
                static const QRegularExpression hex(QStringLiteral("^[0-9a-fA-F]{4}$"));
                bool valid=false;
                const auto code=digits.toUShort(&valid,16);
                if (valid && code && hex.match(digits).hasMatch()) { decoded+=QChar(code); i+=5; continue; }
            }
        }
        decoded+=input[i];
    }
    return decoded;
}

QStringList installationRecords(const QString &prefix,QMap<QString,QString> *productIcons)
{
    QStringList records;
    for (const auto *hive : {"system.reg","user.reg"}) {
        QFile file(prefix+'/'+hive);
        if (!file.open(QIODevice::ReadOnly))
            continue;
        QString name,icon;
        bool uninstall=false, command=false;
        const auto finish=[&] {
            if (uninstall && command && !name.isEmpty()) {
                records.append(digest(name.toCaseFolded().toUtf8()));
                if (productIcons && !icon.isEmpty())
                    productIcons->insert(icon,name);
            }
        };
        while (!file.atEnd() && file.pos()<16*1024*1024) {
            auto line=QString::fromUtf8(file.readLine(16384)).trimmed();
            if (line.startsWith('[')) {
                finish();
                line.replace("\\\\","/");
                uninstall=line.contains("/Microsoft/Windows/CurrentVersion/Uninstall/",Qt::CaseInsensitive);
                name.clear();
                icon.clear();
                command=false;
            } else if (uninstall && line.startsWith("\"DisplayName\"=\"",Qt::CaseInsensitive) && line.endsWith('"')) {
                name=decodeWineRegistryString(line.mid(15,line.size()-16)).trimmed();
            } else if (productIcons && uninstall && line.startsWith("\"DisplayIcon\"=\"",Qt::CaseInsensitive) && line.endsWith('"')) {
                auto value=line.mid(15,line.size()-16).trimmed();
                value.replace("\\\\","/").replace("\\\"","\"");
                static const QRegularExpression executable(R"icon(^"?(C:/[^"\r\n]+\.exe)"?(?:\s*,\s*-?[0-9]+)?$)icon",
                                                          QRegularExpression::CaseInsensitiveOption);
                const auto match=executable.match(value);
                if (match.hasMatch()) {
                    const auto relative=match.captured(1).mid(3).toLower();
                    if (QDir::cleanPath(relative)==relative && !relative.startsWith("../"))
                        icon="drive_c/"+relative;
                }
            } else if (uninstall && line.startsWith("\"UninstallString\"=\"",Qt::CaseInsensitive) && line.size()>20) {
                command=true;
            }
        }
        finish();
    }
    records.removeDuplicates();
    records.sort();
    return records;
}

QString controlPanelProgram(QString command)
{
    static const QRegularExpression executable(
        QStringLiteral(R"reg(^C:/(Program Files(?: \(x86\))?/[^"<>:|?*%\x00-\x1f]+\.exe)$)reg"),
        QRegularExpression::CaseInsensitiveOption);
    auto path=command.trimmed().replace('\\','/');
    if (path.startsWith('"') && path.endsWith('"'))
        path=path.mid(1,path.size()-2);
    const auto target=executable.match(path);
    if (!target.hasMatch() || QDir::cleanPath(path)!=path || path.contains(QStringLiteral(".exe "),Qt::CaseInsensitive))
        return {};
    return "drive_c/"+target.captured(1).toLower();
}

QMap<QString, QString> snapshot(const QString &root, int limit)
{
    QMap<QString, QString> result;
    QDirIterator walk(root + "/drive_c", QDir::Files | QDir::NoSymLinks | QDir::Hidden,
                      QDirIterator::Subdirectories);
    while (walk.hasNext() && result.size() < limit) {
        const auto path = walk.next();
        const auto info = walk.fileInfo();
        result.insert(QDir(root).relativeFilePath(path),
                      QString::number(info.size()) + ':' + QString::number(info.lastModified().toMSecsSinceEpoch()));
    }
    return result;
}

// Attribute an entryless installation only to a changed module in the OBS
// binary layout. An existing plug-in in a shared prefix belongs to its owner.
QJsonObject obsModuleEvidence(const Paths &paths,const QString &prefix,const QMap<QString,QString> &before,
                                    const QString &packageSha,const QProcessEnvironment &environment)
{
    if (before.isEmpty() || before.size()>=50000) return {};
    const auto files=snapshot(prefix);
    if (files.size()>=50000) return {};
    static const QRegularExpression layout(
        QStringLiteral(R"(^(drive_c/(?:Program Files|Program Files \(x86\))/[^/]+)/obs-plugins/(32|64)bit/[^/]+\.dll$)"),
        QRegularExpression::CaseInsensitiveOption);
    QJsonObject missing;
    for (auto it=files.cbegin();it!=files.cend();++it) {
        const auto match=layout.match(it.key());
        if (!match.hasMatch() || before.value(it.key())==it.value()) continue;
        const auto path=prefix+'/'+it.key();
        if (QFileInfo(path).canonicalFilePath()!=path || QFileInfo(path).size()>32*1024*1024) continue;
        QJsonObject plan;
        try { plan=analyze(paths,path,false,false).plan; }
        catch (const Error &) { continue; }
        const auto bits=match.captured(2);
        if (plan["module_interface"]!="obs_module" || plan["arch"]!=(bits=="64"?"x64":"x86")) continue;
        const auto bin=prefix+'/'+match.captured(1)+"/bin/"+bits+"bit/";
        const auto executable=bin+"obs"+bits+".exe";
        const auto core=bin+"obs.dll";
        const bool installed=QFileInfo(executable).canonicalFilePath()==executable && QFileInfo(executable).isFile()
            && QFileInfo(core).canonicalFilePath()==core && QFileInfo(core).isFile();
        QJsonObject evidence{{"reason",installed?"plugin_function_unverified":"installer_host_application_required"},
                {"required_host_application","OBS Studio"},{"probe_arch",plan["arch"]},
                {"plugin_sha256",plan["sha256"]},{"module_interface","obs_module"},{"host_files_present",installed}};
        const auto host=pluginHostEvidence(packageSha,value(plan,"sha256"),value(plan,"arch"),
                                           installed?executable:QString{},environment);
        for (auto field=host.constBegin();field!=host.constEnd();++field)
            evidence.insert(field.key(),field.value());
        if (!host.isEmpty()) return evidence;
        if (installed) return evidence;
        if (missing.isEmpty()) missing=evidence;
    }
    return missing;
}

QMap<QString, QString> registry(const QString &prefix)
{
    QMap<QString, QString> result;
    for (const QString &name : {QStringLiteral("system.reg"),QStringLiteral("user.reg"),QStringLiteral("userdef.reg")})
        if (QFileInfo(prefix + '/' + name).isFile())
            result.insert(name, sha256(prefix + '/' + name));
    return result;
}


QMap<QPair<QString,qint64>,DeclaredMsiEntry> msiDesktopEntries(const QString &prefix,const QJsonObject &plan)
{
    if (plan["installer"]!="msi")
        return {};
    const auto arch=archFor(plan);
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
    if (probe.isEmpty())
        return {};
    const auto env=wineEnv(prefix,arch);
    const auto wine=wineTool("wine",prefix);
    const auto source=command(wine,{"winepath.exe","-w",value(plan,"source_exe")},5000,env);
    if (source.exitCode!=0 || source.output.trimmed().isEmpty())
        return {};
    const auto data=command(wine,{probe,"--msi-desktop-entries",QString::fromUtf8(source.output).trimmed()},5000,env);
    QMap<QPair<QString,qint64>,DeclaredMsiEntry> desktopEntries;
    if (data.exitCode==0) {
        const auto entries=QJsonDocument::fromJson(data.output).object()["entries"].toArray();
        for (const auto &item : entries) {
            const auto entry=item.toObject();
            const auto key=qMakePair(value(entry,"name").toLower(),jsonInt(entry["size"]));
            auto &declared=desktopEntries[key];
            declared.priority=qMax(declared.priority,entry["priority"].toInt(40));
            const auto service=value(entry,"startup_service");
            if (!service.isEmpty()) declared.startupServices.insert(service);
        }
    }
    return desktopEntries;
}

bool installerMaintenanceEntry(const QString &base, const QString &target)
{
    static const QStringList excluded{"unins","uninstall","setup.exe","install.exe","update.exe",
                                      "vc_redist","vcredist_","msiexec","crashpad_handler","crashreporter"};
    const auto lower = base.toLower();
    if (!target.isEmpty() && target.contains(QStringLiteral("uninst"), Qt::CaseInsensitive)
            && !lower.startsWith(QStringLiteral("unins0")) && !lower.startsWith(QStringLiteral("uninstall"))) {
        // Product itself is an uninstaller tool (e.g., BCUninstaller.exe, GeekUninstaller.exe).
        static const QStringList nonUninst{"setup.exe","install.exe","update.exe",
                                           "vc_redist","vcredist_","msiexec","crashpad_handler","crashreporter"};
        return std::any_of(nonUninst.cbegin(), nonUninst.cend(), [&](const auto &name) { return lower.contains(name); });
    }
    return std::any_of(excluded.cbegin(),excluded.cend(),[&](const auto &name) { return lower.contains(name); });
}

QSet<QString> changedShortcutTargets(const QString &prefix,const QJsonObject &plan,const QMap<QString,QString> &files,
                                    const QMap<QString,QString> *previous)
{
    if (!previous)
        return {};
    static const QRegularExpression desktopLink(QStringLiteral("^drive_c/users/[^/]+/desktop/(?:[^/]+/){0,3}[^/]+\\.lnk$"),
                                                 QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression topMenuLink(
        QStringLiteral("^drive_c/(?:users/[^/]+/appdata/roaming|programdata)/microsoft/windows/start menu/programs/[^/]+\\.lnk$"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression menuLink(
        QStringLiteral("^drive_c/(?:users/[^/]+/appdata/roaming|programdata)/microsoft/windows/start menu/programs/(?!startup/).+\\.lnk$"),
        QRegularExpression::CaseInsensitiveOption);
    QStringList desktop, topMenu, menu;
    for (auto file=files.cbegin();file!=files.cend();++file) {
        if (previous->value(file.key())==file.value())
            continue;
        if (desktopLink.match(file.key()).hasMatch())
            desktop.append(windowsEntry(prefix,prefix+'/'+file.key()));
        else if (menuLink.match(file.key()).hasMatch()) {
            const auto winPath = windowsEntry(prefix,prefix+'/'+file.key());
            menu.append(winPath);
            if (topMenuLink.match(file.key()).hasMatch())
                topMenu.append(winPath);
        }
    }
    const auto &links = !desktop.isEmpty() ? desktop : (!topMenu.isEmpty() ? topMenu : menu);
    if (links.isEmpty() || links.size()>16)
        return {};
    const auto arch=archFor(plan);
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
    if (probe.isEmpty())
        return {};
    // Read the stored path only. Never resolve or execute the shortcut itself.
    const auto result=command(wineTool("wine",prefix),QStringList{probe,"--desktop-links"}+links,5000,wineEnv(prefix,arch));
    QSet<QString> targets;
    if (result.exitCode==0) {
        for (auto path : strings(QJsonDocument::fromJson(result.output).object()["targets"].toArray())) {
            path=path.replace('\\','/').toLower();
            if (path.startsWith("c:/") && QDir::cleanPath(path)==path && path.endsWith(".exe")
                    && !installerMaintenanceEntry(QFileInfo(path).fileName()))
                targets.insert("drive_c/"+path.mid(3));
        }
    }
    if (desktop.isEmpty() && targets.size()!=1)
        return {};
    return targets;
}

QSet<QString> registeredControlPanelEntries(const QString &prefix,const QString &arch)
{
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return {};
    const auto result=command(wineTool("wine",prefix),{probe,"--control-panel-commands"},5000,wineEnv(prefix,arch));
    if (result.exitCode!=0 || result.timedOut || result.output.size()>32768)
        return {};
    QSet<QString> targets;
    for (const auto &item : QJsonDocument::fromJson(result.output).array()) {
        const auto path=controlPanelProgram(item.toString());
        if (!path.isEmpty())
            targets.insert(path);
    }
    return targets;
}

QStringList entryCandidates(const QString &prefix,const QJsonObject &plan,const QMap<QString,QString> *previous,bool servicesFirst)
{
    const auto payload=offlineRuntimeCatalog().value(installerCacheFor(value(plan,"sha256"),"installer-payload",archFor(plan))).toObject();
    if (payload.contains("inno_temporary_archive")) {
        const auto entry=drivePath(prefix,prefix+"/drive_c/"+value(payload,"entry"));
        return !servicesFirst && QFileInfo(entry).isFile() && sha256(entry)==value(payload,"entry_sha256")
            ?QStringList{entry}:QStringList{};
    }
    if (plan["installer"]=="portable-python-sfx") {
        const auto root=portableSfxDirectory(prefix,value(plan,"sha256"));
        const auto entry=portableSfxEntry(prefix,root,plan["portable_distribution"].toObject());
        return servicesFirst || entry.isEmpty()?QStringList{}:QStringList{entry};
    }
    if (plan["installer"]=="office-c2r") {
        if (servicesFirst)
            return {};
        const auto c2r = plan["office_c2r"].toObject();
        const auto suite = findInstalledOfficeSuiteApps(prefix, value(c2r, "edition"), value(c2r, "product_id"));
        QStringList entries;
        for (const auto &app : suite)
            entries.append(app.entry);
        return entries;
    }
    if (plan["installer"]=="cabinet-setup") {
        const auto hash=value(plan,"sha256");
        const auto tool=cabinetTool(hash);
        if (!tool.isEmpty()) {
            const auto root=cabinetToolDirectory(prefix,hash);
            return matchesCabinetTool(root,tool)?QStringList{root+'/'+value(tool,"entry")}:QStringList{};
        }
    }
    // A reviewed OBS extension can ship a standalone controller. Starting the
    // controller cannot prove the OBS module loaded in its host.
    if (plan["installer"]=="inno" && !reviewedObsDirectory(value(plan,"sha256")).isEmpty()) return {};
    const auto bootstrap=installerCacheFor(value(plan,"sha256"),"user-bootstrap-cache");
    if (!bootstrap.isEmpty()) {
        const auto profile=offlineRuntimeCatalog().value(bootstrap).toObject();
        const auto root=userProfilePath(prefix,wineEnv(prefix,archFor(plan)),value(profile,"cache_root"));
        const auto product=drivePath(prefix,root+'/'+value(profile,"entry"));
        return QFileInfo(product).isFile()?QStringList{product}:QStringList{};
    }
    const auto target = value(plan,"name").toLower();
    static const QRegularExpression separator("[^\\p{L}\\p{N}]+");
    auto normalizedTarget=target;
    normalizedTarget.remove(separator);
    const bool sevenZip = plan["installer"] == "7zip";
    QList<QPair<int,QString>> ranked,desktopRanked,serviceRanked;
    const auto desktopEntries=msiDesktopEntries(prefix,plan);
    QMap<QString,QString> icons;
    if (previous)
        installationRecords(prefix,&icons);
    const auto files = snapshot(prefix);
    // A command suite may install a primary executable beside named subcommands.
    QSet<QString> suiteCommands;
    for (auto file=files.cbegin();file!=files.cend();++file) {
        const QFileInfo binary(file.key().toLower());
        if (binary.suffix()!="exe" || (previous && previous->value(file.key())==file.value())) continue;
        const auto stem=binary.completeBaseName();
        const auto dash=stem.indexOf('-');
        if (dash>=3) suiteCommands.insert(binary.path()+'/'+stem.left(dash)+".exe");
    }
    const bool hasGuiShortcut=std::any_of(desktopEntries.cbegin(),desktopEntries.cend(),
                                         [](const auto &entry) { return entry.priority>1; });
    const auto targets=hasGuiShortcut?QSet<QString>{}:changedShortcutTargets(prefix,plan,files,previous);
    const auto controlPanels=previous && !servicesFirst && !hasGuiShortcut
        ? registeredControlPanelEntries(prefix,archFor(plan)) : QSet<QString>{};
    for (auto file = files.cbegin(); file != files.cend(); ++file) {
        const auto relative = file.key().toLower();
        const auto base = QFileInfo(relative).fileName();
        if (relative.startsWith("drive_c/windows/") || installerCachePath(relative)
                || !base.endsWith(".exe") || bundledHelperEntry(base,target) || base.startsWith(QStringLiteral("卸载")) || base.startsWith(QStringLiteral("解除安裝"))
                || base.startsWith("wine") || base == "explorer.exe" || base=="helper.exe"
                || base=="releaselicense.exe" || base=="aipackagechainer.exe"
                || (sevenZip && base != "7zfm.exe")
                || (previous && previous->value(file.key()) == file.value()))
            continue;
        if (installerMaintenanceEntry(base, target))
            continue;
        const auto stem = QFileInfo(base).completeBaseName();
        auto normalizedStem=stem;
        normalizedStem.remove(separator);
        // Some packages append architecture to the main executable but not to the product name.
        static const QRegularExpression archSuffix(QStringLiteral("(?:x86|x64|32|64)$"));
        auto productStem=normalizedStem;
        productStem.remove(archSuffix);
        if (productStem.endsWith("launcher") && productStem.size()>=12)
            productStem.chop(8);
        const auto folder=QFileInfo(QFileInfo(relative).path()).fileName().remove(separator);
        const auto registeredName=icons.value(relative).toCaseFolded().remove(separator);
        const bool productIcon=registeredName.size()>=4 && normalizedTarget.contains(registeredName);
        const int priority=qMax(controlPanels.contains(relative)?24:(targets.contains(relative)?20:(productIcon?3:0)),
            desktopEntries.value(qMakePair(base,file.value().section(':',0,0).toLongLong())).priority);
        const auto fullPath = prefix + '/' + file.key();
        const bool consoleHelper = !servicesFirst && value(plan, "readiness_hint") != "pe_console_subsystem"
            && (stem.endsWith("-console") || stem.endsWith("_console") || stem == "console"
                || stem.endsWith("-cli") || stem.endsWith("_cli") || stem == "cli"
                || isConsoleExecutable(fullPath));
        const bool testOrToolHelper = stem.contains("testapp") || stem.endsWith("test")
            || relative.contains("/pkg/tool/") || relative.contains("/tools/");
        const bool backgroundDaemonHelper = !servicesFirst
            && (stem.endsWith(QStringLiteral("svr")) || stem.endsWith(QStringLiteral("srv"))
                || stem.endsWith(QStringLiteral("svc")) || stem.endsWith(QStringLiteral("service"))
                || stem.endsWith(QStringLiteral("daemon")) || stem.contains(QStringLiteral("crashdump"))
                || stem.contains(QStringLiteral("pluginhost")))
            && (normalizedTarget.isEmpty() || !normalizedTarget.contains(normalizedStem));
        const bool primaryBinDir = relative.contains("/bin/") && !relative.contains("/pkg/tool/");
        const int score = 32*priority + (suiteCommands.contains(relative)?3:0) + (stem == target ? 8 : stem.contains(target) ? 5 : 0)
            + (productStem.size()>=4 && normalizedTarget.contains(productStem)?4:0)
            + (!normalizedTarget.isEmpty() && productStem.size()>=3 && normalizedTarget.startsWith(productStem)?6:0)
            + (productStem.size()>=4 && folder==productStem?2:0)
            + (folder.size()>=4 && normalizedTarget.contains(folder)?3:0)
            + (relative.contains("program files") || relative.contains("/appdata/local/")?2:0)
            + (primaryBinDir ? 6 : 0)
            + (primaryBinDir && !normalizedTarget.isEmpty() && normalizedTarget.startsWith(stem) && stem.size() >= 2 ? 12 : 0)
            - (testOrToolHelper ? 18 : 0)
            - (backgroundDaemonHelper ? 20 : 0)
            - (consoleHelper ? 24 : 0);
        const auto candidate=qMakePair(score,fullPath);
        if (priority>1 && !consoleHelper) desktopRanked.append(candidate);
        else if (priority==1) serviceRanked.append(candidate);
        else ranked.append(candidate);
    }
    // When an MSI declares services without a desktop shortcut, prefer its unique
    // newly installed non-service image explicitly registered for user logon.
    if (previous && !servicesFirst && desktopRanked.isEmpty() && !serviceRanked.isEmpty()
            && !ranked.isEmpty() && ranked.size()<=32) {
        const auto arch=archFor(plan);
        const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
        if (!probe.isEmpty()) {
            QStringList args{probe,"--registered-run-entries"};
            for (const auto &candidate : ranked)
                args.append(windowsEntry(prefix,candidate.second));
            const auto commandResult=command(wineTool("wine",prefix),args,5000,wineEnv(prefix,arch));
            const auto matches=QJsonDocument::fromJson(commandResult.output).array();
            if (commandResult.exitCode==0 && !commandResult.timedOut && matches.size()==1) {
                const auto candidate=matches.first().toInt(-1);
                if (candidate>=0 && candidate<ranked.size())
                    desktopRanked.append(ranked.at(candidate));
            }
        }
    }
    // A helper's window is not proof that the package's desktop application starts.
    if (servicesFirst && !serviceRanked.isEmpty())
        ranked=std::move(serviceRanked);
    else if (!desktopRanked.isEmpty())
        ranked=std::move(desktopRanked);
    else if (!serviceRanked.isEmpty())
        ranked=std::move(serviceRanked);
    std::stable_sort(ranked.begin(),ranked.end(),[](const auto &a,const auto &b) { return a.first>b.first; });
    // Use PE version resources to break a tie between changed executables from the same installation.
    if (previous && ranked.size()>1 && ranked[0].first==ranked[1].first) {
        const auto arch=archFor(plan);
        const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
        QStringList arguments{probe,"--product-descriptions"};
        for (const auto &candidate:ranked) {
            if (candidate.first!=ranked.first().first || arguments.size()>18) break;
            arguments.append(windowsEntry(prefix,candidate.second));
        }
        if (!probe.isEmpty() && arguments.size()<=18) {
            const auto result=command(wineTool("wine",prefix),arguments,5000,wineEnv(prefix,arch));
            const auto descriptions=QJsonDocument::fromJson(result.output).array();
            int best=-1;
            for (int i=0;i<descriptions.size() && descriptions.size()==arguments.size()-2;++i) {
                auto description=descriptions[i].toString().trimmed();
                static const QRegularExpression abbreviation(R"(^(.+?)\s+\(([A-Z]{2,8})\)$)");
                const auto match=abbreviation.match(description);
                if (match.hasMatch()) {
                    QString initials;
                    for (const auto &word:match.captured(1).split(separator,QString::SkipEmptyParts))
                        initials+=word.at(0).toUpper();
                    if (initials==match.captured(2))
                        description=match.captured(1);
                }
                const auto name=description.toCaseFolded().remove(separator);
                const auto directory=QFileInfo(ranked[i].second).dir().dirName().toCaseFolded().remove(separator);
                if (name.size()>=4 && name==directory && normalizedTarget.contains(name)) {
                    if (best>=0) { best=-1; break; }
                    best=i;
                }
            }
            if (best>0) ranked.move(best,0);
        }
    }
    if (previous && !ranked.isEmpty()) {
        const auto product=squirrelProductEntry(ranked.first().second);
        const auto relative=QDir(prefix).relativeFilePath(product);
        if (!product.isEmpty() && files.contains(relative) && previous->value(relative)!=files.value(relative))
            ranked.prepend(qMakePair(ranked.first().first,product));
    }
    // A WoW64 dispatcher can exit after handing off to its installed native GUI.
    if (previous && !ranked.isEmpty() && wineRuntimeWow64(prefix)) {
        const auto launcher=ranked.first().second;
        const QFileInfo info(launcher);
        const auto relative=QDir(prefix).relativeFilePath(info.dir().filePath("x64/"+info.fileName()));
        for (auto it=files.cbegin();it!=files.cend();++it) {
            if (it.key().compare(relative,Qt::CaseInsensitive)!=0 || previous->value(it.key())==it.value())
                continue;
            const auto native=prefix+'/'+it.key();
            if (declaresWow64Entry(launcher,native))
                ranked.prepend(qMakePair(ranked.first().first,native));
            break;
        }
    }
    QStringList entries;
    for (const auto &item : ranked) {
        if (entries.size()==3)
            break;
        if (!entries.contains(item.second))
            entries.append(item.second);
    }
    if (entries.isEmpty() && previous && !servicesFirst) {
        static const QRegularExpression programRoot(QStringLiteral(R"(^drive_c/(?:program files(?: \(x86\))?/|users/[^/]+/appdata/local/programs/))"));
        for (auto file=files.cbegin();file!=files.cend();++file) {
            const auto path=file.key().toLower();
            if (!path.endsWith(".bat") || !programRoot.match(path).hasMatch()
                    || previous->value(file.key())==file.value() || installerCachePath(path))
                continue;
            const auto candidate=prefix+'/'+file.key();
            if (javaConsoleLauncher(candidate) || !javaGuiJar(candidate).isEmpty()) entries.append(candidate);
        }
        if (entries.size()>1) entries.clear();
    }
    return entries;
}

std::optional<QString> installRegisteredUserPayload(const QString &prefix,const QJsonObject &plan,
                                                       const QMap<QString,QString> &before)
{
    if (plan["installer"]!="msi") return std::nullopt;
    const auto current=snapshot(prefix);
    const bool hasNewMachineEntry=std::any_of(current.keyBegin(),current.keyEnd(),[&](const QString &key) {
        return key.contains(" Installer/",Qt::CaseInsensitive) && key.endsWith(".exe",Qt::CaseInsensitive)
            && current[key]!=before.value(key);
    });
    if (!hasNewMachineEntry) return std::nullopt;
    const auto arch=archFor(plan);
    const auto wine=wineTool("wine",prefix);
    const auto env=wineEnv(prefix,arch);
    static const QRegularExpression row(R"([ \t]+REG_(?:EXPAND_)?SZ[ \t]+([^\r\n]+))");
    QSet<QString> registered;
    for (const auto *view : {"/reg:32","/reg:64"}) {
        const auto output=command(wine,{"reg","query",R"(HKLM\Software\Microsoft\Windows\CurrentVersion\Run)",view},3500,env);
        if (output.exitCode!=0 || output.timedOut || output.output.size()>32768) continue;
        auto rows=row.globalMatch(QString::fromUtf8(output.output));
        while (rows.hasNext()) {
            const auto entry=squirrelMachineRun(rows.next().captured(1));
            if (entry.isEmpty()) continue;
            for (const auto *folder : {"Program Files (x86)","Program Files"}) {
                const auto relative=QStringLiteral("drive_c/")+folder+'/'+entry;
                const QFileInfo file(prefix+'/'+relative);
                if (current.contains(relative) && current[relative]!=before.value(relative)
                        && file.isFile() && file.canonicalFilePath()==file.absoluteFilePath())
                    registered.insert(file.absoluteFilePath());
            }
        }
    }
    if (registered.size()!=1) return std::nullopt;
    const QFileInfo machine(*registered.begin());
    const auto started=command(wine,{windowsEntry(prefix,machine.absoluteFilePath()),"--checkInstall"},90000,env,machine.absolutePath());
    if (started.timedOut || started.exitCode!=0) return QString{};
    const auto user=userProfilePath(prefix,env,"AppData/Local");
    static const QRegularExpression version(R"(^app-\d+\.\d+\.\d+(?:[.-][A-Za-z0-9.-]+)?$)");
    QElapsedTimer deadline;
    deadline.start();
    // The original machine installer may return before the current user's application is published.
    do {
        QStringList products;
        for (const auto &root : QDir(user).entryInfoList(QDir::Dirs|QDir::NoSymLinks|QDir::NoDotAndDotDot)) {
            const QDir package(root.absoluteFilePath());
            const QFileInfo updater(package.filePath("Update.exe"));
            if (!updater.isFile() || updater.isSymLink()
                    || QDir(package.filePath("packages")).entryList({"*-full.nupkg"},QDir::Files|QDir::NoSymLinks).isEmpty())
                continue;
            for (const auto &sub : package.entryInfoList({"app-*"},QDir::Dirs|QDir::NoSymLinks)) {
                if (!version.match(sub.fileName()).hasMatch()) continue;
                const QFileInfo entry(sub.absoluteFilePath()+'/'+machine.fileName());
                const auto key=QDir(prefix).relativeFilePath(entry.absoluteFilePath());
                const auto stamp=QString::number(entry.size())+':'+QString::number(entry.lastModified().toMSecsSinceEpoch());
                if (entry.isFile() && entry.size()>0 && entry.canonicalFilePath()==entry.absoluteFilePath()
                        && stamp!=before.value(key))
                    products.append(entry.absoluteFilePath());
            }
        }
        if (products.size()>1) return QString{};
        if (products.size()==1) return products.first();
        QThread::msleep(400);
    } while (deadline.elapsed()<12000);
    return QString{};
}

QStringList waitForInstalledEntries(const QString &prefix,const QJsonObject &plan,
                                    const QMap<QString,QString> *previous,bool servicesFirst)
{
    if (previous && !servicesFirst) {
        const auto installed=installRegisteredUserPayload(prefix,plan,*previous);
        if (installed.has_value()) return installed->isEmpty()?QStringList{}:QStringList{*installed};
    }
    // A successful bootstrapper may delegate file installation to a second process.
    QElapsedTimer elapsed;
    elapsed.start();
    auto entries=entryCandidates(prefix,plan,previous,servicesFirst);
    while (entries.isEmpty() && elapsed.elapsed()<12000) {
        QThread::msleep(600);
        entries=entryCandidates(prefix,plan,previous,servicesFirst);
    }
    return entries;
}

QString findEntry(const QString &prefix,const QJsonObject &plan,const QMap<QString,QString> *previous)
{
    return entryCandidates(prefix,plan,previous).value(0);
}

QString portableDestination(const QString &prefix,const QJsonObject &plan,const QString &source,bool unique)
{
    QString directory=value(plan,"name");
    directory.replace(QRegularExpression("[^\\p{L}\\p{N} ._-]"),"_");
    directory=directory.trimmed();
    if (!safeComponent(directory))
        directory="app";
    if (unique)
        directory+='-'+value(plan,"sha256").left(8);
    return prefix+"/drive_c/Program Files/"+directory+'/'+QFileInfo(source).fileName();
}

} // namespace ExeHarbor
