#include "pluginhost.h"
#include "analysis.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDirIterator>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QThread>
#include <QtEndian>

namespace ExeHarbor {

QJsonObject winMergeContract(const QString &digest)
{
    static const auto contracts=parseJson(readFile(":/exeharbor/winmerge-contracts.json")).toObject();
    return contracts.value(digest).toObject();
}

QJsonObject pluginHostEvidence(const QString &packageSha,const QString &moduleSha,const QString &arch,
                              const QString &hostExecutable,const QProcessEnvironment &environment)
{
    static const auto contracts=parseJson(readFile(":/exeharbor/plugin-host-contracts.json")).toObject();
    const auto contract=contracts.value(packageSha).toObject();
    if (contract.isEmpty() || contract["module_sha256"]!=moduleSha || contract["arch"]!=arch) return {};

    QJsonObject host{{"version",contract["host_version"]},{"arch",arch},{"minimum_windows",contract["minimum_windows"]},
        {"source",contract["host_source"]},{"installer_sha256",contract["host_installer_sha256"]},
        {"function_probe",contract["function_probe"]}};
    const auto evidence=[&](const QString &reason,const QString &state) {
        host["state"]=state;
        return QJsonObject{{"reason",reason},{"host_requirement",host}};
    };

    const auto prefix=environment.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    const QFileInfo executable(hostExecutable);
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c" || !containedPath(hostExecutable,drive)
            || executable.canonicalFilePath()!=hostExecutable || !executable.isFile())
        return evidence("installer_host_application_required","missing");
    if (sha256(hostExecutable)!=value(contract,"host_entry_sha256"))
        return evidence("plugin_host_unavailable","different_host_binary");

    const auto module=executable.absolutePath()+'/'+value(contract,"com_server");
    const QFileInfo file(module);
    if (file.canonicalFilePath()!=module || !file.isFile() || sha256(module)!=value(contract,"com_server_sha256"))
        return evidence("plugin_registration_unverified","com_server_unverified");

    const auto key=QStringLiteral("HKCR\\CLSID\\")+value(contract,"com_class")+"\\InprocServer32";
    const auto expected=windowsEntry(prefix,module);
    const auto wine=wineTool("wine",prefix);
    static const QRegularExpression server(R"([ \t]REG_SZ[ \t]+(C:\\[^\r\n]+))",QRegularExpression::CaseInsensitiveOption);
    // NSIS may return while its separate registration process is still running.
    for (int attempt=0;attempt<3;++attempt) {
        const auto result=command(wine,{"reg","query",key,"/ve",arch=="x64"?"/reg:64":"/reg:32"},1800,environment);
        const auto registered=server.match(QString::fromUtf8(result.output)).captured(1).trimmed();
        if (result.exitCode==0 && !result.timedOut && !registered.isEmpty()) {
            if (registered.compare(expected,Qt::CaseInsensitive)!=0)
                return evidence("plugin_registration_unverified","different_com_server");
            return evidence("plugin_function_unverified","registered");
        }
        if (attempt<2) QThread::msleep(400);
    }
    return evidence("plugin_registration_unverified","registration_unobserved");
}

QJsonObject nativeMessagingReceipt(const QString &digest)
{
    const auto contract=nativeMessagingContract(digest);
    if (contract.isEmpty()) return {};
    return {{"mode","native_messaging_host"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",QJsonArray{QJsonObject{{"name",contract["entry"]},{"sha256",contract["entry_sha256"]}}}},
            {"native_messaging",QJsonObject{{"browser",contract["browser"]},{"host",contract["host"]},
                 {"origin",contract["origin"]},{"transport","stdio"},{"registry_view",32},{"response","json_parse_error"}}}};
}

bool nativeMessagingParseError(const QByteArray &response)
{
    if (response.size()<5 || response.size()>16384
            || qFromLittleEndian<quint32>(response.constData())!=quint32(response.size()-4))
        return false;
    QJsonParseError error{};
    const auto report=QJsonDocument::fromJson(response.mid(4),&error).object();
    const auto diagnostic=value(report,"Exception");
    return error.error==QJsonParseError::NoError && report["IsSuccess"]==false
        && diagnostic.contains("LineNumber:") && diagnostic.contains("BytePositionInLine:");
}

QJsonObject inspectNativeMessagingHost(const QString &digest,const QProcessEnvironment &environment)
{
    const auto contract=nativeMessagingContract(digest);
    const QJsonObject registrationFailure{{"reason","native_messaging_registration_unverified"}};
    const QJsonObject protocolFailure{{"reason","native_messaging_protocol_unverified"}};
    const auto browser=value(contract,"browser");
    const auto vendor=browser=="chrome"?QStringLiteral("Google\\Chrome"):
        browser=="edge"?QStringLiteral("Microsoft\\Edge"):QString{};
    const auto host=value(contract,"host");
    static const QRegularExpression hostName(R"(\A[a-z0-9_]+(?:\.[a-z0-9_]+)+\z)");
    if (vendor.isEmpty() || !hostName.match(host).hasMatch()) return registrationFailure;
    const auto prefix=environment.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return registrationFailure;
    const auto wine=wineTool("wine",prefix);
    const auto key=QStringLiteral("HKCU\\Software\\")+vendor+"\\NativeMessagingHosts\\"+host;
    const auto registration=command(wine,{"reg","query",key,"/ve","/reg:32"},8000,environment);
    static const QRegularExpression registryPath(R"([ \t]REG_SZ[ \t]+(C:\\[^\r\n]+))",QRegularExpression::CaseInsensitiveOption);
    const auto path=registryPath.match(QString::fromUtf8(registration.output)).captured(1).trimmed().replace('\\','/');
    if (registration.exitCode!=0 || registration.timedOut || path.isEmpty() || QDir::cleanPath(path)!=path)
        return registrationFailure;
    const auto manifest=drive+path.mid(2);
    const QFileInfo file(manifest);
    if (!containedPath(manifest,drive) || file.canonicalFilePath()!=manifest || !file.isFile() || file.size()>8192)
        return registrationFailure;
    auto manifestText=readFile(manifest,8192);
    if (manifestText.startsWith("\xef\xbb\xbf")) manifestText.remove(0,3);
    const auto data=QJsonDocument::fromJson(manifestText).object();
    const auto entry=file.absolutePath()+'/'+value(contract,"entry");
    if (data["name"]!=host || data["type"]!="stdio" || data["allowed_origins"]!=QJsonArray{contract["origin"]}
            || QFileInfo(entry).canonicalFilePath()!=entry || !QFileInfo(entry).isFile()
            || value(data,"path").compare(windowsEntry(prefix,entry),Qt::CaseInsensitive)!=0
            || sha256(entry)!=value(contract,"entry_sha256"))
        return registrationFailure;

    // Invalid JSON reaches the framing/parser code and cannot enter the publisher's action handler.
    QProcess process;
    auto logging=environment;
    logging.insert("WINEDEBUG","-all,err+module,err+mscoree");
    process.setProcessEnvironment(logging);
    process.setWorkingDirectory(file.absolutePath());
    process.start(wine,{entry});
    if (!process.waitForStarted(5000)) return protocolFailure;
    process.write(QByteArray::fromHex("010000007b"));
    process.closeWriteChannel();
    if (!process.waitForFinished(10000)) {
        process.kill();
        process.waitForFinished(2000);
        return protocolFailure;
    }
    if (process.exitStatus()!=QProcess::NormalExit || process.exitCode()!=0) {
        const auto failure=launchFailure(process.readAllStandardError(),entry,prefix);
        return failure.isEmpty()?protocolFailure:failure;
    }
    return nativeMessagingParseError(process.readAllStandardOutput())?nativeMessagingReceipt(digest):protocolFailure;
}

static QJsonObject expectedPlugin(const QString &digest)
{
    const auto contract=winMergeContract(digest);
    if (contract.isEmpty()) return {};
    const auto host=offlineRuntimeCatalog().value(value(contract,"host")).toObject();
    const QJsonObject file{{"path","%APPDATA%/WinMerge/MergePlugins/"+value(contract,"driver")},
                           {"sha256",contract["driver_sha256"]},{"arch","x64"}};
    return {{"mode","winmerge_plugin"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",QJsonArray{file}},{"host_profile",contract["host"]},{"host_sha256",host["entry_sha256"]},
            {"unpacked_markers",contract["markers"]},{"baseline_has_markers",false},{"plugin_loaded",true}};
}

bool winMergeProof(const QJsonObject &proof)
{
    const auto expected=expectedPlugin(value(proof,"package_sha256"));
    if (expected.isEmpty()) return false;
    for (auto it=expected.begin();it!=expected.end();++it)
        if (proof.value(it.key())!=it.value()) return false;
    return true;
}

static bool treeInventory(const QString &root,QMap<QString,QString> &files)
{
    if (QFileInfo(root).canonicalFilePath()!=root || !QFileInfo(root).isDir()) return false;
    QDirIterator it(root,QDir::AllEntries|QDir::Hidden|QDir::System|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        const auto file=it.fileInfo();
        if (file.isSymLink() || file.canonicalFilePath()!=file.absoluteFilePath()) return false;
        if (file.isDir()) continue;
        if (!file.isFile() || files.size()>=3000 || file.size()>128*1024*1024) return false;
        files.insert(QDir(root).relativeFilePath(file.filePath()),sha256(file.filePath()));
    }
    return !files.isEmpty();
}

// Stage the pinned portable distribution outside the user's existing WinMerge installation.
static QString installHost(const QString &drive,const QString &profileName)
{
    const auto host=offlineRuntimeCatalog().value(profileName).toObject();
    const auto archive=cachedOfflineRuntime(profileName);
    if (archive.isEmpty()) return {};
    QTemporaryDir staging(drive+"/.exeharbor-host-XXXXXX");
    if (!staging.isValid()) return {};
    const auto copy=staging.filePath("host.zip");
    if (!QFile::copy(archive,copy) || sha256(copy)!=value(host,"sha256")
            || command("unzip",{"-qo",copy,"-d",staging.path()},60000).exitCode!=0) return {};
    const auto fresh=staging.filePath("WinMerge");
    if (sha256(fresh+'/'+value(host,"entry"))!=value(host,"entry_sha256")) return {};
    const auto target=drive+"/ExeHarbor-"+profileName;
    if (QFileInfo::exists(target) || QFileInfo(target).isSymLink()) {
        QMap<QString,QString> wanted,installed;
        if (!treeInventory(fresh,wanted) || !treeInventory(target,installed) || wanted!=installed) return {};
    } else if (!QDir().rename(fresh,target)) return {};
    return target+'/'+value(host,"entry");
}

QJsonObject inspectWinMergePlugin(const QString &digest,const QProcessEnvironment &environment)
{
    const auto contract=winMergeContract(digest);
    if (contract.isEmpty()) return {};
    const auto profile=value(contract,"host");
    const auto failure=[&](const QString &reason) {
        return QJsonObject{{"reason",reason},{"required_host_application","WinMerge x64"},{"host_profile",profile}};
    };
    const auto prefix=environment.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return failure("component_evidence_missing");
    const auto wine=wineTool("wine",prefix);
    const auto roaming=command(wine,{"cmd","/d","/c","echo %APPDATA%"},10000,environment);
    const auto appData=QString::fromUtf8(roaming.output).trimmed().replace('\\','/');
    static const QRegularExpression userDir("^C:/users/[^/:\\\\\\r\\n]+/AppData/Roaming$",QRegularExpression::CaseInsensitiveOption);
    if (roaming.exitCode!=0 || !userDir.match(appData).hasMatch()) return failure("component_evidence_missing");
    const auto dll=drive+appData.mid(2)+"/WinMerge/MergePlugins/"+value(contract,"driver");
    if (QFileInfo(dll).canonicalFilePath()!=dll || !QFileInfo(dll).isFile() || sha256(dll)!=value(contract,"driver_sha256"))
        return failure("component_evidence_missing");
    const auto host=installHost(drive,profile);
    if (host.isEmpty()) return failure("plugin_host_unavailable");
    QTemporaryDir working(drive+"/.exeharbor-compare-XXXXXX");
    if (!working.isValid()) return failure("plugin_function_unverified");
    QStringList inputs;
    for (const auto &item : contract["inputs"].toArray()) {
        const auto path=working.filePath(QString::number(inputs.size())+'.'+value(contract,"extension"));
        writeFile(path,QByteArray::fromHex(item.toString().toLatin1()));
        inputs.append(windowsEntry(prefix,path));
    }
    auto debug=environment;
    debug.insert("WINEDEBUG","-all,+loaddll");
    const auto markers=strings(contract["markers"].toArray());
    const auto module=windowsEntry(prefix,dll)+'"';
    for (bool enabled : {false,true}) {
        const auto report=working.filePath(enabled?"unpacked.html":"baseline.html");
        QStringList args{windowsEntry(prefix,host),"/noprefs","/noninteractive","/enableexitcode","/cfg","Settings/PluginsEnabled=1"};
        if (enabled) args << "/unpacker" << QFileInfo(dll).completeBaseName();
        const auto result=command(wine,args+inputs+QStringList{"/or",windowsEntry(prefix,report)},45000,debug);
        const QFileInfo html(report);
        // WinMerge returns 1 for these two deliberately different inputs.
        if (result.timedOut || result.exitCode!=1 || html.canonicalFilePath()!=report || !html.isFile()
                || html.size()<=0 || html.size()>2*1024*1024) return failure("plugin_function_unverified");
        auto text=QString::fromUtf8(readFile(report));
        static const QRegularExpression tags("<[^>]+>");
        text.remove(tags).replace("&nbsp;"," ").replace(QChar(0xa0),' ');
        for (const auto &marker : markers)
            if (text.contains(marker)!=enabled) return failure("plugin_function_unverified");
        if (enabled) {
            bool loaded=false;
            for (const auto &line : result.error.split('\n')) {
                if (line.contains("loaddll:") && QString::fromUtf8(line).replace("\\\\","\\").contains(module,Qt::CaseInsensitive)) {
                    loaded=true;
                    break;
                }
            }
            if (!loaded) return failure("plugin_function_unverified");
        }
    }
    return expectedPlugin(digest);
}

}
