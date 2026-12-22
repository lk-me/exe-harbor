#include "dependency_installer.h"
#include "analysis.h"
#include "installer_runner.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QXmlStreamWriter>
#include <unistd.h>

namespace ExeHarbor {

void installCompanion(const QString &prefix,const QString &package,const QJsonObject &profile,
                      const QString &sha256,const QProcessEnvironment &environment)
{
    const auto settings=profile["consumers"].toObject().value(sha256).toObject();
    if (settings.isEmpty()) throw Error(QStringLiteral("当前安装包没有经过核对的外部程序配置。"));
    const auto user=checkedCommand(wineTool("wine",prefix),{"cmd","/d","/c","echo","%USERPROFILE%"},10000,environment).trimmed();
    static const QRegularExpression userProfile(R"(^C:\\users\\([^\\/:]+)$)",QRegularExpression::CaseInsensitiveOption);
    const auto match=userProfile.match(user);
    if (!match.hasMatch() || !safeComponent(match.captured(1))) throw Error(QStringLiteral("无法核实 Wine 用户目录。"));
    const auto home=drivePath(prefix,prefix+"/drive_c/users/"+match.captured(1));
    const auto destination=drivePath(prefix,home+"/ExeHarbor Tools/"+value(profile,"executable"));
    const auto content=readFile(package);
    if (QString::fromLatin1(QCryptographicHash::hash(content,QCryptographicHash::Sha512).toHex())!=value(profile,"sha512"))
        throw Error(QStringLiteral("外部程序文件校验失败。"));
    const auto config=drivePath(prefix,home+'/'+value(settings,"settings_name"));
    QByteArray xml;
    QXmlStreamWriter writer(&xml);
    writer.writeStartDocument();
    writer.writeStartElement(value(settings,"xml_root"));
    writer.writeTextElement(value(settings,"path_element"),windowsEntry(prefix,destination));
    writer.writeEndDocument();
    if ((QFileInfo::exists(config) && readFile(config)!=xml)
            || (QFileInfo::exists(destination) && readFile(destination)!=content))
        throw Error(QStringLiteral("已有外部程序或用户配置与本次计划不一致。"));
    makeDirectory(QFileInfo(destination).absolutePath());
    if (!QFileInfo::exists(destination)) writeFile(destination,content);
    if (!QFileInfo::exists(config)) writeFile(config,xml);
}

void installVerbGroup(const Paths &paths, const QString &prefix, const QString &arch,
                  const QStringList &verbs, int timeout, const QString &targetWindows,const QString &inputHash)
{
    if (verbs.isEmpty())
        return;
    auto environment=wineEnv(prefix,arch);
    auto winetricksVerbs=verbs;
    if (winetricksVerbs.removeAll(DeveloperMode)) {
        if (targetWindows!="win10")
            throw Error(QStringLiteral("开发者模式修复需要 Windows 10 前缀。"));
        QStringList args{"reg","add",R"(HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock)",
                         "/v","AllowDevelopmentWithoutDevLicense","/t","REG_DWORD","/d","1","/f"};
        if (arch=="x64" || wineRuntimeWow64(prefix))
            args.append("/reg:64");
        checkedCommand(wineTool("wine",prefix),args,10000,environment);
        appendLog(paths,"container.log","enabled developer mode in the Wine prefix\n");
    }
    if (winetricksVerbs.removeAll(LocalPackagesFolder)) {
        const auto wine=wineTool("wine",prefix);
        const auto folder=checkedCommand(wine,{"cmd","/d","/c","echo","%LOCALAPPDATA%"},10000,environment).trimmed();
        static const QRegularExpression profile(QStringLiteral(R"rx(^C:\\users\\[^\\/:]+\\AppData\\Local$)rx"),
                                                 QRegularExpression::CaseInsensitiveOption);
        if (!profile.match(folder).hasMatch()) throw Error(QStringLiteral("无法验证当前用户的 LocalAppData 路径。"));
        const auto parent=prefix+"/drive_c/"+folder.mid(3).replace('\\','/');
        const auto target=parent+"/Packages";
        if (QFileInfo(parent).canonicalFilePath()!=absolutePath(parent) || !containedPath(parent,prefix+"/drive_c")
                || !QFileInfo(parent).isDir() || QFileInfo(target).isSymLink()
                || (!QFileInfo(target).isDir() && !QDir(parent).mkdir("Packages")))
            throw Error(QStringLiteral("无法在当前前缀的 LocalAppData 中创建 Packages 目录。"));
        appendLog(paths,"container.log","verified LocalAppData Packages directory\n");
    }
    if (winetricksVerbs.removeAll("wine-mono")) {
        const auto tool=wineTool("wine",prefix);
        const auto version=checkedCommand(tool,{"--version"},15000,environment);
        const auto package=cachedWineMono(version);
        if (package.isEmpty())
            throw Error(QStringLiteral("未找到与当前 Wine 版本匹配且通过校验的离线 Mono 包。"));
        appendLog(paths,"container.log","Wine Mono: verified local MSI\n");
        const auto result=command(tool,{"msiexec","/i",package,"/qn","/norestart"},timeout*1000,environment);
        appendLog(paths,"container.log",result.output.right(4000)+result.error.right(4000));
        if (result.exitCode!=0)
            throw Error(QStringLiteral("离线 Wine Mono 安装失败。%1").arg(result.detail()));
    }
    for (const int major : {6, 8, 9, 10}) {
        const auto verb = QStringLiteral("dotnetdesktop%1").arg(major);
        if (!winetricksVerbs.removeAll(verb))
            continue;
        const auto package = cachedDotnetDesktop(major, arch);
        if (package.isEmpty())
            throw Error(QStringLiteral("未找到离线 .NET %1 Desktop Runtime 缓存包。").arg(major));
        const auto tool = wineTool("wine", prefix);
        appendLog(paths, "container.log", QStringLiteral(".NET %1 Desktop Runtime: %2\n").arg(major).arg(package).toUtf8());
        const auto result = command(tool, {package, "/install", "/quiet", "/norestart"}, timeout * 1000, environment);
        appendLog(paths, "container.log", result.output.right(4000) + result.error.right(4000));
        if (result.exitCode != 0)
            throw Error(QStringLiteral("离线 .NET %1 Desktop Runtime 安装失败。%2").arg(major).arg(result.detail()));
    }
    for (const auto &verb : offlineRuntimeCatalog().keys()) {
        if (!winetricksVerbs.removeAll(verb))
            continue;
        const auto package=cachedOfflineRuntime(verb);
        if (package.isEmpty())
            throw Error(QStringLiteral("缺少通过校验的离线运行库 %1。").arg(verb));
        const auto tool=wineTool("wine",prefix);
        const auto profile=offlineRuntimeCatalog().value(verb).toObject();
        if (profile["kind"]=="font-file") {
            const auto windows=prefix+"/drive_c/windows";
            const auto dirs=QDir(windows).entryList(QStringList{"[Ff][Oo][Nn][Tt][Ss]"},QDir::Dirs|QDir::NoSymLinks);
            if (dirs.size()!=1)
                throw Error(QStringLiteral("无法定位当前前缀的字体目录。"));
            const auto folder=windows+'/'+dirs.first();
            const auto font=value(profile,"windows_filename");
            if (QFileInfo(folder).canonicalFilePath()!=QFileInfo(prefix).canonicalFilePath()+folder.mid(prefix.size())
                    || QFileInfo(font).fileName()!=font)
                throw Error(QStringLiteral("字体目录或文件名无效。"));
            const auto existing=QDir(folder).entryList(QStringList{font},QDir::Files|QDir::System|QDir::Hidden);
            const auto destination=folder+'/'+(existing.isEmpty()?font:existing.first());
            if (existing.size()>1 || QFileInfo(destination).isSymLink()
                    || (!QFileInfo::exists(destination) && !QFile::copy(package,destination))
                    || sha256(destination)!=value(profile,"sha256"))
                throw Error(QStringLiteral("字体文件与计划不一致，保留现有文件。"));
            appendLog(paths,"container.log",(verb+": verified font file "+font+'\n').toUtf8());
            continue;
        }
        if (profile["kind"]=="portable-companion") {
            installCompanion(prefix,package,profile,inputHash,environment);
            continue;
        }
        if (profile["kind"]=="msi" || profile["kind"]=="webview2") {
            if (profile["kind"]=="webview2") {
                checkedCommand(tool,{package,"/silent","/install"},timeout*1000,environment);
                const auto receipt=checkedCommand(tool,{"reg","query",
                    R"(HKLM\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5})",
                    "/reg:32","/v","pv"},10000,environment);
                if (receipt.simplified().section(' ',-1)!=value(profile,"version"))
                    throw Error(QStringLiteral("未核实 WebView2 的 EdgeUpdate 注册版本。"));
            } else {
                QStringList arguments{"msiexec","/i",package,"/qn","/norestart"};
                if (verb=="temurin-jre17-win64")
                    arguments.append("ADDLOCAL=FeatureMain,FeatureEnvironment,FeatureJavaHome");
                checkedCommand(tool,arguments,timeout*1000,environment);
            }
            const auto expected=profile["installed_files"].toObject();
            for (auto file=expected.begin();file!=expected.end();++file) {
                const auto target=prefix+"/drive_c/"+file.key();
                if (!containedPath(target,prefix+"/drive_c") || !QFileInfo(target).isFile() || sha256(target)!=file.value().toString())
                    throw Error(QStringLiteral("运行库 %1 安装后的文件摘要不符：%2").arg(verb,file.key()));
            }
            appendLog(paths,"container.log",(verb+": verified dependency payloads\n").toUtf8());
            continue;
        }
        QStringList args{package,"/install","/quiet","/norestart"};
        QTemporaryFile diagnostic(prefix+"/drive_c/windows/temp/exeharbor-runtime-XXXXXX.log");
        if (diagnostic.open()) {
            args << "/log" << windowsEntry(prefix,diagnostic.fileName());
            diagnostic.close();
        }
        const auto result=command(tool,args,timeout*1000,environment);
        appendLog(paths,"container.log",QStringLiteral("%1 exit=%2\n").arg(verb).arg(result.exitCode).toUtf8()
            +result.output.right(4000)+result.error.right(4000));
        if (result.exitCode!=0) {
            QFile log(diagnostic.fileName());
            const auto status=log.open(QIODevice::ReadOnly)?installerLogEvidence(log.read(256*1024)):QJsonObject{};
            const auto codes=strings(status["error_codes"].toArray()).join(", ");
            appendLog(paths,"container.log",compact(status).toUtf8()+'\n');
            throw Error(QStringLiteral("离线 .NET 运行库安装失败，退出码 %1。%2 %3")
                .arg(result.exitCode).arg(codes,result.detail()));
        }
        const QString dotnet=profile["arch"]=="x86" && (wineRuntimeWow64(prefix) || arch!="x86")
            ?QStringLiteral(R"(C:\Program Files (x86)\dotnet\dotnet.exe)")
            :QStringLiteral(R"(C:\Program Files\dotnet\dotnet.exe)");
        const auto report=checkedCommand(tool,{dotnet,"--list-runtimes"},15000,environment);
        for (const auto &framework : strings(profile["frameworks"].toArray()))
            if (!report.contains(framework+' '+value(profile,"version")+' '))
                throw Error(QStringLiteral("安装后未检测到运行库 %1 (%2)。").arg(verb,framework));
    }
    if (winetricksVerbs.removeAll(PowerShellRuntime)) {
        const auto tool=wineTool("wine",prefix);
        const auto key=QStringLiteral(R"(HKLM\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell)");
        const bool win64=arch!="x86" || wineRuntimeWow64(prefix);
        // MSI 的 AppSearch 可能读取 32 位或 64 位注册表视图，两处都必须写入。
        const QList<QPair<QString,QString>> views=win64
            ? QList<QPair<QString,QString>>{
                  {QStringLiteral("64"),QStringLiteral(R"(C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe)")},
                  {QStringLiteral("32"),QStringLiteral(R"(C:\windows\syswow64\WindowsPowerShell\v1.0\powershell.exe)")}}
            : QList<QPair<QString,QString>>{
                  {QStringLiteral("32"),QStringLiteral(R"(C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe)")}};
        // Wine's built-in powershell.exe can exit zero without evaluating -Command.
        // Verify every advertised view before writing the first discovery key.
        for (const auto &view : views) {
            const auto script=QStringLiteral("[Console]::WriteLine(('Harbor' + (6 * 7)) + ':' + $PSVersionTable.PSVersion.Major)");
            const auto check=command(tool,{view.second,"-NoLogo","-NoProfile","-NonInteractive","-Command",script},15000,environment);
            static const QRegularExpression answer(QStringLiteral(R"(^Harbor42:[1-9][0-9]*$)"));
            if (check.exitCode!=0 || !answer.match(QString::fromUtf8(check.output).trimmed()).hasMatch())
                throw Error(QStringLiteral("容器的 %1 位 Windows PowerShell 未能执行命令，无法满足 MSI 前置条件。").arg(view.first),
                            1,{{"reason","powershell_engine_unavailable"},{"registry_view",view.first}});
        }
        for (const auto &view : views) {
            const auto reg=QStringLiteral("/reg:")+view.first;
            checkedCommand(tool,{"reg","add",key,"/v","Path","/t","REG_SZ","/d",view.second,"/f",reg},30000,environment);
            checkedCommand(tool,{"reg","add",key,"/v","ExecutionPolicy","/t","REG_SZ","/d","RemoteSigned","/f",reg},30000,environment);
        }
        appendLog(paths,"container.log","Windows PowerShell: registered ShellIds paths\n");
    }
    if (winetricksVerbs.isEmpty())
        return;
    if (winetricksVerbs.contains("d3dcompiler_47") && !cachedShaderCompiler47())
        throw Error(QStringLiteral("离线 D3DCompiler 47 的 32 位或 64 位 DLL 未通过 SHA-256 校验。"));
    if (winetricksVerbs.contains("dotnet40") && !cachedDotnet40())
        throw Error(QStringLiteral(".NET 4.0 Full 离线安装包未通过 SHA-256 校验。"));
    if (winetricksVerbs.contains("consolas") && !cachedConsolas())
        throw Error(QStringLiteral("Consolas 离线字体包未通过 SHA-256 校验。"));
    appendLog(paths, "container.log", ("winetricks: " + winetricksVerbs.join(' ') + '\n').toUtf8());
    if (!environment.contains("W_CACHE")) {
        const auto cache=winetricksCache();
        if (!cache.isEmpty())
            environment.insert("W_CACHE",cache);
    }
    const auto winetricks = winetricksPath();
    if (winetricks.isEmpty())
        throw Error(QStringLiteral("未找到内置或系统 winetricks。"));
    const auto result = command(winetricks, QStringList{"-q"} + winetricksVerbs, timeout * 1000, environment);
    appendLog(paths, "container.log", QStringLiteral("winetricks exit=%1 timeout=%2\n")
        .arg(result.exitCode).arg(result.timedOut?1:0).toUtf8()+result.output.right(4000)+result.error.right(4000));
    if (result.timedOut)
        throw Error(QStringLiteral("运行库安装超过 %1 秒。%2").arg(timeout).arg(result.detail()));
    if (result.exitCode != 0)
        throw Error(QStringLiteral("winetricks 失败。%1").arg(result.detail()));
    if (winetricksVerbs.contains("dotnet40") || winetricksVerbs.contains("dotnet48")) {
        // The native .NET recipe switches Wine to XP and then Windows 7 during setup.
        checkedCommand(wineTool("wine",prefix),{"winecfg","-v",targetWindows},30000,environment);
        appendLog(paths,"container.log",("restored Windows target after native .NET Framework: "+targetWindows+'\n').toUtf8());
    }
    if (winetricksVerbs.contains("dotnet40")) {
        const auto wine=wineTool("wine",prefix);
        const auto key=QStringLiteral(R"(HKLM\Software\Microsoft\NET Framework Setup\NDP\v4\Full)");
        for (const auto view : {"/reg:32","/reg:64"}) {
            const auto installed=checkedCommand(wine,{"reg","query",key,"/v","Install",view},15000,environment);
            if (installed.simplified().section(' ',-1)!="0x1") throw Error(QStringLiteral("未核实 .NET 4.0 Full 安装状态。"));
        }
        const auto help=checkedCommand(wine,{R"(C:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe)","/nologo","/?"},15000,environment);
        if (!help.contains("/moduleassemblyname",Qt::CaseInsensitive))
            throw Error(QStringLiteral(".NET 4.0 编译器未返回预期命令行帮助。"));
        appendLog(paths,"container.log","verified .NET 4.0 Full registry views and csc execution\n");
    }
}

void installVerbs(const Paths &paths,const QString &prefix,const QString &arch,
                  const QStringList &verbs,int timeout,const QString &targetWindows,const QString &inputHash)
{
    // Winetricks waits for all prefix processes when it switches Windows versions.
    // The Edge updater can stay running after the verified WebView2 installer returns.
    auto initial=verbs;
    const bool deferEdge=(verbs.contains("dotnet40") || verbs.contains("dotnet48"))
                         && initial.removeAll(WebView2Runtime)>0;
    installVerbGroup(paths,prefix,arch,initial,timeout,targetWindows,inputHash);
    if (deferEdge)
        installVerbGroup(paths,prefix,arch,{WebView2Runtime},timeout,targetWindows,inputHash);
}

QJsonArray reviewDependencies(const QJsonArray &items, const QString &arch)
{
    if (items.size() > 32)
        throw Error(QStringLiteral("本地依赖最多 32 项。"));
    QSet<QString> seen;
    QJsonArray result;
    for (const auto &item : items) {
        const auto supplied = item.toObject();
        auto dep = inspectDependency(value(supplied,"path"));
        if (value(dep,"sha256") != value(supplied,"sha256"))
            throw Error(QStringLiteral("依赖文件在确认后已发生变化。"));
        const auto args = supplied.value("args").toArray();
        if ((supplied.contains("args") && !supplied.value("args").isArray()) || args.size() > 64)
            throw Error(QStringLiteral("依赖安装参数无效。"));
        for (const auto &arg : args) {
            const auto text = arg.toString();
            if (text.isEmpty() || text.size() > 4096 || std::any_of(text.begin(),text.end(),[](QChar ch) {
                    return ch.unicode() < 32;
                }))
                throw Error(QStringLiteral("依赖安装参数无效。"));
        }
        const auto kind = value(dep, "kind");
        const auto actual = value(dep, "arch");
        if ((kind == "dll" && (actual != arch || !args.isEmpty())) || (actual == "x64" && arch == "x86"))
            throw Error(QStringLiteral("依赖架构与目标容器不兼容。"));
        const auto key = kind == "dll" ? value(dep, "name").toCaseFolded() : value(dep, "sha256");
        if (seen.contains(key))
            throw Error(QStringLiteral("依赖文件重复或 DLL 同名。"));
        seen.insert(key);
        dep.insert("args", args);
        dep.insert("interactive", kind != "dll" && args.isEmpty());
        result.append(dep);
    }
    return result;
}

void verifiedCopy(const QString &source, const QString &target, const QString &hash)
{
    makeDirectory(QFileInfo(target).absolutePath());
    QFile input(source);
    QSaveFile output(target);
    if (!input.open(QIODevice::ReadOnly) || !output.open(QIODevice::WriteOnly))
        throw Error(QStringLiteral("无法复制制品。"));
    QCryptographicHash digest(QCryptographicHash::Sha256);
    while (!input.atEnd()) {
        const auto chunk = input.read(1024*1024);
        if (chunk.isEmpty() || output.write(chunk) != chunk.size())
            throw Error(QStringLiteral("复制制品失败。"));
        digest.addData(chunk);
    }
    if (QString::fromLatin1(digest.result().toHex()) != hash || !output.commit())
        throw Error(QStringLiteral("制品复制或 SHA-256 校验失败。"));
}

void stagePortableExecutable(const QString &source, const QString &target, const QString &hash, bool copyBundleDir)
{
    if (!copyBundleDir) {
        verifiedCopy(source, target, hash);
        return;
    }
    const QFileInfo srcInfo(source);
    const QString srcRoot = srcInfo.canonicalPath();
    if (srcRoot.isEmpty() || !QFileInfo(srcRoot).isDir() || QFileInfo(srcRoot).isSymLink())
        throw Error(QStringLiteral("绿色应用目录无效。"));
    const QString dstRoot = QFileInfo(target).absolutePath();
    makeDirectory(dstRoot);
    const QString dstRootCanon = QFileInfo(dstRoot).canonicalFilePath();
    if (dstRootCanon.isEmpty())
        throw Error(QStringLiteral("无法准备绿色应用目标目录。"));

    constexpr int MaxBundleFiles = 50000;
    constexpr qint64 MaxBundleBytes = 4LL * 1024 * 1024 * 1024;
    int copiedFiles = 0;
    qint64 copiedBytes = 0;

    QDirIterator it(srcRoot, QDir::Files | QDir::Hidden | QDir::NoDotAndDotDot | QDir::NoSymLinks,
                    QDirIterator::Subdirectories);
    const QDir srcDir(srcRoot);
    while (it.hasNext()) {
        it.next();
        const QFileInfo fi = it.fileInfo();
        if (fi.isSymLink() || !fi.isFile())
            continue;
        const QString canonFile = fi.canonicalFilePath();
        if (canonFile.isEmpty() || !containedPath(canonFile, srcRoot, true))
            continue;
        const QString rel = srcDir.relativeFilePath(canonFile);
        if (rel.isEmpty() || rel.startsWith(QLatin1Char('/')) || rel.split(QLatin1Char('/')).contains(QStringLiteral("..")))
            continue;
        ++copiedFiles;
        copiedBytes += fi.size();
        if (copiedFiles > MaxBundleFiles || copiedBytes > MaxBundleBytes)
            throw Error(QStringLiteral("绿色应用目录超出安全大小或文件数上限。"));
        const QString dstFile = QDir::cleanPath(dstRootCanon + QLatin1Char('/') + rel);
        if (!containedPath(dstFile, dstRootCanon, true))
            continue;
        makeDirectory(QFileInfo(dstFile).absolutePath());
        if (QFileInfo::exists(dstFile))
            QFile::remove(dstFile);
        if (!QFile::copy(canonFile, dstFile))
            throw Error(QStringLiteral("无法复制绿色应用文件：%1").arg(rel));
    }
    if (!QFileInfo(target).isFile() || QFileInfo(target).isSymLink() || sha256(target) != hash)
        throw Error(QStringLiteral("绿色应用目录复制后入口 SHA-256 校验失败。"));
}

QString cachedDependency(const Paths &paths, const QJsonObject &dep)
{
    return paths.root + "/dep_artifacts/" + value(dep, "sha256") + '.' + value(dep, "kind");
}

void cacheDependencies(Database &db, const Paths &paths, const QJsonArray &items)
{
    const auto store = paths.root + "/dep_artifacts";
    if (QFileInfo(store).isSymLink())
        throw Error(QStringLiteral("本地制品目录不能是符号链接。"));
    for (const auto &entry : items) {
        const auto dep = entry.toObject();
        const auto cache = cachedDependency(paths, dep);
        const FileLock lock(cache + ".lock");
        const auto hash = value(dep,"sha256");
        if (QFileInfo(cache).isSymLink() || !QFileInfo(cache).isFile() || sha256(cache) != hash)
            verifiedCopy(value(dep,"path"), cache, hash);
        db.query("INSERT INTO dep_artifacts(sha256,name,kind,arch,size,local_path,created_at) VALUES(?,?,?,?,?,?,?) "
                 "ON CONFLICT(sha256) DO UPDATE SET local_path=excluded.local_path",
                 {hash,field(dep,"name"),field(dep,"kind"),field(dep,"arch"),field(dep,"size"),cache,now()});
    }
}

QJsonArray applyDependencies(Database &db, const Paths &paths, const QString &prefix, const QJsonObject &plan,
                              const QJsonArray &items, const QString &phase, int timeout,
                              const QString &entry, qint64 containerId)
{
    QJsonArray results;
    const auto app = value(plan,"appid");
    for (const auto &item : items) {
        const auto dep = item.toObject();
        const auto kind = value(dep,"kind");
        if ((kind == "dll") != !entry.isEmpty())
            continue;
        auto report = dep;
        report.insert("origin","user");
        report.insert("provider","local");
        report.insert("phase",phase);
        report.insert("prefix",prefix);
        report.insert("container_id",containerId ? QJsonValue(containerId) : QJsonValue(QJsonValue::Null));
        try {
            const auto cached = cachedDependency(paths, dep);
            const auto hash = value(dep,"sha256");
            if (QFileInfo(cached).isSymLink() || sha256(cached) != hash)
                throw Error(QStringLiteral("缓存依赖摘要不符。"));
            if (kind == "dll") {
                const auto folder = QFileInfo(drivePath(prefix, entry)).absolutePath();
                const auto name = value(dep,"name");
                auto target = folder + '/' + name;
                bool found = false;
                const auto files = QDir(folder).entryInfoList(QDir::Files | QDir::Hidden | QDir::NoDotAndDotDot);
                for (const auto &file : files) {
                    if (file.fileName().compare(name,Qt::CaseInsensitive) != 0)
                        continue;
                    if (found || file.isSymLink() || sha256(file.filePath()) != hash)
                        throw Error(QStringLiteral("应用目录已有同名 DLL。"));
                    found = true;
                    target = file.filePath();
                }
                if (!found) {
                    QTemporaryDir transaction(folder + "/.dep-XXXXXX");
                    if (!transaction.isValid())
                        throw Error(QStringLiteral("无法暂存 DLL。"));
                    const auto temporary = transaction.filePath("library");
                    verifiedCopy(cached, temporary, hash);
                    if (::link(QFile::encodeName(temporary), QFile::encodeName(target)) != 0)
                        throw Error(QStringLiteral("无法发布 DLL，目标可能已经存在。"));
                }
                report.insert("status", found ? "reused" : "copied");
                report.insert("destination", target);
            } else {
                const auto result = runInstaller(paths,prefix,archFor(plan),cached,kind,strings(dep["args"].toArray()),timeout);
                report.insert("exit_code",result.process.exitCode);
                if (result.nativeExit>=0)
                    report["installer_native_exit_code"]=result.nativeExit;
                if (result.needsRestart()) {
                    finishInstallerRestart(paths,prefix,archFor(plan),result);
                    report["installer_restart"]="completed";
                } else {
                    failInstaller(result.process,result.nativeExit);
                }
                report.insert("status","installed");
            }
        } catch (const Error &error) {
            report.insert("status","failed");
            report.insert("error",QString::fromUtf8(error.what()));
            db.audit("deps.custom.install",app,report,"failed");
            throw;
        }
        db.audit("deps.custom.install",app,report);
        results.append(report);
    }
    return results;
}

} // namespace ExeHarbor
