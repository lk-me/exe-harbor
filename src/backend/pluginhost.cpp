#include "pluginhost.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDirIterator>
#include <QRegularExpression>
#include <QTemporaryDir>

namespace ExeHarbor {

QJsonObject winMergeContract(const QString &digest)
{
    static const auto contracts=parseJson(readFile(":/exeharbor/winmerge-contracts.json")).toObject();
    return contracts.value(digest).toObject();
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
