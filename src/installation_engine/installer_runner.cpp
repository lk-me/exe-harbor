#include "installer_runner.h"
#include "analysis.h"
#include "office_c2r.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "readiness.h"
#include "recipe.h"
#include "registry_records.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QThread>
#include <unistd.h>

namespace ExeHarbor {

QByteArray boundedInstallerLog(const QString &path)
{
    const QFileInfo file(path);
    if (path.isEmpty() || !file.isFile() || file.canonicalFilePath()!=path || file.size()>128*1024) return {};
    QFile input(path);
    return input.open(QIODevice::ReadOnly)?input.read(128*1024):QByteArray{};
}


// Only review-pinned package members can be published as a runnable tool.
bool matchesCabinetTool(const QString &root,const QJsonObject &tool)
{
    const QFileInfo dir(root);
    if (!dir.isDir() || dir.canonicalFilePath()!=root) return false;
    const auto files=tool["files"].toObject();
    if (!files.contains(value(tool,"entry"))) return false;
    for (auto it=files.begin();it!=files.end();++it) {
        const auto path=root+'/'+it.key();
        const QFileInfo file(path);
        if (!file.isFile() || file.canonicalFilePath()!=path || sha256(path)!=it.value().toString()) return false;
    }
    return true;
}

QString cabinetToolDirectory(const QString &prefix,const QString &digest)
{
    return drivePath(prefix,prefix+"/drive_c/ExeHarbor-Tool-"+digest);
}

bool safeArchiveMember(const QString &member)
{
    const auto parts=member.split('/');
    return std::all_of(parts.cbegin(),parts.cend(),[](const auto &part) {
        return safeComponent(part) && !part.startsWith('-') && !part.contains(':') && !part.contains('*')
            && !part.contains('?') && !part.contains('[') && !part.contains(']');
    });
}

QString installerPrefixArch(const QString &prefix,const QString &arch)
{
    return wineRuntimeWow64(prefix)?QStringLiteral("x64"):arch;
}

QString installerRunLogFamily(const QString &installer,const QString &hash,const QString &prefix,
                              const QString &arch,bool autoWizard)
{
    if (!autoWizard && embeddedInstaller(hash,installerPrefixArch(prefix,arch))["kind"]=="msi")
        return QStringLiteral("msi");
    return installerLogFamily(installer,hash);
}

QString stageEmbeddedMsi(const QString &file,const QString &hash,const QTemporaryDir &work,const QJsonObject &profile)
{
    const auto member=value(profile,"member");
    const auto rejected=Error(QStringLiteral("原包中的内置 MSI 未通过摘要校验。"),1,
                              {{"reason","installer_payload_unverified"}});
    const auto format=value(profile,"format");
    const auto filename=value(profile,"filename");
    static const QRegularExpression cabinetKey(QStringLiteral(R"(\Aa[0-9]{1,8}\z)"));
    const bool namedCabinetMember=format=="cab" && cabinetKey.match(member).hasMatch()
        && safeArchiveMember(filename) && QFileInfo(filename).fileName()==filename;
    if ((format!="rar" && format!="cab") || !safeArchiveMember(member)
            || !(filename.isEmpty()?member:filename).endsWith(".msi",Qt::CaseInsensitive)
            || (!filename.isEmpty() && !namedCabinetMember))
        throw rejected;
    const auto tool=format=="cab"?QStringLiteral("7z"):QStringLiteral("unar");
    if (QStandardPaths::findExecutable(tool).isEmpty())
        throw Error(QStringLiteral("缺少解包工具 %1，无法提取已审阅的内置 MSI。").arg(tool),1,
                    {{"reason","installer_archive_tool_unavailable"}});
    const auto source=work.filePath("source.exe");
    const auto output=work.filePath("payload");
    if (!QFile::copy(file,source) || sha256(source)!=hash) throw rejected;
    makeDirectory(output);
    QStringList arguments{"-f","-o",output,source,member};
    if (format=="cab") {
        const auto cabinet=profile["cabinet"].toObject();
        const auto offset=jsonInt(cabinet["offset"],-1);
        const auto size=jsonInt(cabinet["size"],-1);
        QFile wrapper(source);
        if (offset<0 || size<36 || size>128*1024*1024 || !wrapper.open(QIODevice::ReadOnly)
                || offset>wrapper.size() || size>wrapper.size()-offset || !wrapper.seek(offset))
            throw rejected;
        const auto bytes=wrapper.read(size);
        if (bytes.size()!=size || !bytes.startsWith("MSCF")
                || qFromLittleEndian<quint32>(bytes.constData()+8)!=size || digest(bytes)!=value(cabinet,"sha256"))
            throw rejected;
        const auto path=work.filePath("source.cab");
        writeFile(path,bytes);
        arguments=QStringList{"x","-y","-spd","-o"+output,"--",path,member};
    }
    const auto extracted=command(tool,arguments,30000);
    const auto msi=output+'/'+member;
    const QFileInfo verified(msi);
    if (extracted.timedOut || extracted.exitCode!=0 || !verified.isFile() || verified.canonicalFilePath()!=msi
            || sha256(msi)!=value(profile,"sha256")) throw rejected;
    if (filename.isEmpty())
        return msi;
    const auto named=output+'/'+filename;
    if (!QFile::rename(msi,named)) throw rejected;
    return named;
}

QString stageEmbeddedBatch(const QString &file, const QTemporaryDir &work, const QJsonObject &profile)
{
    const auto members=profile["files"].toObject();
    const auto entry=value(profile,"member");
    const auto reject=[] {
        return Error(QStringLiteral("原包中的内置安装脚本或配套文件未通过摘要校验。"),1,
                     {{"reason","installer_payload_unverified"}});
    };
    if (!members.contains(entry) || !entry.endsWith(".bat",Qt::CaseInsensitive)) throw reject();
    for (auto it=members.begin();it!=members.end();++it) {
        if (!safeArchiveMember(it.key())) throw reject();
        const auto extracted=command("7z",{"x","-so","-spd","--",file,it.key()},30000);
        if (extracted.exitCode!=0 || extracted.timedOut || digest(extracted.output)!=it.value().toString())
            throw reject();
        const auto path=work.filePath(it.key());
        makeDirectory(QFileInfo(path).absolutePath());
        writeFile(path,extracted.output);
    }
    return work.filePath(entry);
}

QString portableSfxDirectory(const QString &prefix,const QString &hash)
{
    return drivePath(prefix,prefix+"/drive_c/Program Files/ExeHarbor-Portable-"+hash.left(16));
}

QString portableSfxEntry(const QString &prefix,const QString &root,const QJsonObject &distribution)
{
    const auto relative=value(distribution,"entry");
    const auto expected=value(distribution,"entry_sha256");
    const auto path=root+'/'+relative;
    const QFileInfo info(path);
    if (!isSha(expected) || relative.isEmpty() || !containedPath(path,root,true) || !containedPath(path,prefix,true)
            || !info.isFile() || info.size()>2*1024*1024 || info.canonicalFilePath()!=path || sha256(path)!=expected)
        return {};
    return path;
}

InstallerRun runInstaller(const Paths &paths, const QString &prefix, const QString &arch,
                          const QString &file, const QString &installer, const QStringList &args,
                          int timeout, bool trace, bool autoWizard,
                          const QString &diagnosticLog, bool acceptLicense, const QString &installerSha,
                          const QJsonObject &expectedPayload, const QString &version,
                          const QJsonObject &recipe)
{
    const auto wine = wineTool("wine",prefix);
    auto environment = wineEnv(prefix,arch,trace);
    if (!trace)
        environment.insert("WINEDEBUG","-all,err+module,err+msi,err+mscoree,fixme+powershell");
    if (!recipe.isEmpty())
        applyRecipeToEnvironment(environment, recipe);
    if (installer=="portable-python-sfx") {
        const QJsonObject failure{{"reason","installer_payload_unverified"}};
        const auto plan=analyze(paths,file,false,false).plan;
        const auto distribution=plan["portable_distribution"].toObject();
        if (autoWizard || args!=QStringList{"-y"} || sha256(file)!=installerSha
                || plan["installer"]!=installer || distribution.isEmpty())
            throw Error(QStringLiteral("无法核实便携工具包的原始载荷。"),1,failure);
        const QJsonObject receipt{{"profile","portable-python-sfx"},{"arch",distribution["arch"]},
                                  {"entry_sha256",distribution["entry_sha256"]}};
        if (!expectedPayload.isEmpty() && expectedPayload!=receipt)
            throw Error(QStringLiteral("便携工具包的入口摘要与试装记录不一致。"),1,failure);
        const auto target=portableSfxDirectory(prefix,installerSha);
        if (QFileInfo::exists(target) || QFileInfo(target).isSymLink())
            throw Error(QStringLiteral("便携工具包的目标目录已经存在。"),1,failure);
        QTemporaryDir extraction(drivePath(prefix,prefix+"/drive_c/.exeharbor-portable-XXXXXX"));
        if (!extraction.isValid())
            throw Error(QStringLiteral("无法创建便携工具包解包目录。"),1,failure);
        InstallerRun result;
        result.process=command(wine,{file,"-y","-o"+windowsEntry(prefix,extraction.path())},timeout*1000,environment);
        if (result.process.exitCode!=0 || result.process.timedOut)
            return result;
        QDirIterator members(extraction.path(),QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System,
                             QDirIterator::Subdirectories);
        while (members.hasNext()) {
            members.next();
            if (members.fileInfo().isSymLink())
                throw Error(QStringLiteral("便携工具包的解包目录包含符号链接。"),1,failure);
        }
        if (portableSfxEntry(prefix,extraction.path(),distribution).isEmpty()
                || !QDir().rename(extraction.path(),target))
            throw Error(QStringLiteral("便携工具包解包后未核实与原包一致的入口。"),1,failure);
        extraction.setAutoRemove(false);
        result.installerPayload=receipt;
        return result;
    }
    if (installer == QLatin1String("office-c2r")) {
        const auto c2r = detectOfficeC2rPackage(file);
        if (!c2r.valid)
            throw Error(bi("未检测到完整的 Microsoft Office Click-to-Run 离线安装目录（缺少 Office/Data 数据流或引导程序）。",
                           "Incomplete Microsoft Office Click-to-Run offline layout (missing Office/Data streams or bootstrapper)."),
                        1, {{QStringLiteral("reason"), QStringLiteral("office_c2r_media_invalid")}});
        const QJsonObject receipt{
            {QStringLiteral("profile"), QStringLiteral("office-c2r")},
            {QStringLiteral("product_id"), c2r.productId},
            {QStringLiteral("channel"), c2r.channel},
            {QStringLiteral("edition"), c2r.edition},
            {QStringLiteral("language"), c2r.language},
            {QStringLiteral("build"), c2r.build}
        };
        if (!expectedPayload.isEmpty() && expectedPayload != receipt)
            throw Error(bi("正式安装的 Office 离线包信息与试装记录不一致。",
                           "Formal Office Click-to-Run package metadata does not match trial receipt."),
                        1, {{QStringLiteral("reason"), QStringLiteral("installer_payload_unverified")}});

        QTemporaryDir work(drivePath(prefix, prefix + QStringLiteral("/drive_c/.exeharbor-c2r-XXXXXX")));
        if (!work.isValid())
            throw Error(bi("无法创建 Office Click-to-Run 临时配置目录。",
                           "Cannot create temporary Office Click-to-Run configuration directory."));
        const QString logDir = work.filePath(QStringLiteral("logs"));
        makeDirectory(logDir);

        // Expose offline Office media inside drive_c via a short-lived symlink so ODT never trips on Z:\ or non-ASCII paths.
        const QString srcLink = drivePath(prefix, prefix + QStringLiteral("/drive_c/.exeharbor-c2r-src"));
        struct SymlinkGuard {
            QString path;
            bool owned = false;
            ~SymlinkGuard() {
                if (owned && !path.isEmpty())
                    ::unlink(QFile::encodeName(path).constData());
            }
        } linkGuard{srcLink, false};
        const QFileInfo existingLink(srcLink);
        if (existingLink.isSymLink())
            ::unlink(QFile::encodeName(srcLink).constData());
        else if (existingLink.exists())
            throw Error(bi("容器内已存在非符号链接的临时路径 .exeharbor-c2r-src，已中止安装。",
                           "Unexpected non-symlink path .exeharbor-c2r-src already exists in container."));
        if (::symlink(QFile::encodeName(c2r.mediaRoot).constData(), QFile::encodeName(srcLink).constData()) != 0)
            throw Error(bi("无法在容器内挂载 Office 离线源目录符号链接。",
                           "Failed to stage offline Office media symlink inside container."));
        linkGuard.owned = true;

        QString xmlError;
        const QString xmlText = buildOfficeC2rConfigXml(c2r, QStringLiteral("C:\\.exeharbor-c2r-src"),
                                                        windowsEntry(prefix, logDir), &xmlError);
        if (xmlText.isEmpty())
            throw Error(xmlError.isEmpty()
                            ? bi("生成 Office ODT 配置文件失败。", "Failed to build Office ODT configuration XML.")
                            : xmlError,
                        1, {{QStringLiteral("reason"), QStringLiteral("office_c2r_config_invalid")}});
        const QString configPath = work.filePath(QStringLiteral("config.xml"));
        writeFile(configPath, xmlText.toUtf8());

        // Resolve bootstrapper inside pure-ASCII C:\ paths so non-ASCII host paths (e.g. ~/下载/...) never break ODT.
        QString bootWin;
        if (containedPath(c2r.bootstrapper, c2r.mediaRoot, true)) {
            QString relBoot = QDir(c2r.mediaRoot).relativeFilePath(c2r.bootstrapper);
            relBoot.replace(QLatin1Char('/'), QLatin1Char('\\'));
            bootWin = QStringLiteral("C:\\.exeharbor-c2r-src\\") + relBoot;
        } else {
            const QString stagedBoot = work.filePath(QStringLiteral("setup.exe"));
            if (!QFile::copy(c2r.bootstrapper, stagedBoot))
                throw Error(bi("无法复制 Office ODT 安装引导程序到容器临时目录。",
                               "Failed to copy Office ODT bootstrapper into container staging directory."));
            bootWin = windowsEntry(prefix, stagedBoot);
        }
        const QString cfgWin = windowsEntry(prefix, configPath);
        if (bootWin.isEmpty() || cfgWin.isEmpty())
            throw Error(bi("无法转换 Office 安装引导器的 Wine 路径。",
                           "Failed to translate Office bootstrapper path for Wine."));

        const QStringList c2rCmd{bootWin, QStringLiteral("/configure"), cfgWin};
        appendLog(paths, QStringLiteral("container.log"),
                  QStringLiteral("office-c2r: product=%1 edition=%2 lang=%3 build=%4\nwine %5\n")
                      .arg(c2r.productId, c2r.edition, c2r.language, c2r.build, c2rCmd.join(QLatin1Char(' '))).toUtf8());

        const int effectiveTimeoutSec = qMax(timeout, 900);
        QElapsedTimer totalTimer;
        totalTimer.start();

        InstallerRun result;
        result.process = command(wine, c2rCmd, effectiveTimeoutSec * 1000, environment, work.path());
        appendLog(paths, QStringLiteral("container.log"),
                  QStringLiteral("office-c2r bootstrapper exit=%1 timeout=%2 elapsed=%3ms\n")
                      .arg(result.process.exitCode).arg(result.process.timedOut ? 1 : 0)
                      .arg(totalTimer.elapsed()).toUtf8()
                  + result.process.output.right(4096) + '\n' + result.process.error.right(4096) + '\n');

        // Wait for asynchronous Office Click-to-Run workers if bootstrapper returned while C2R is still streaming/integrating.
        // Exclude the resident ClickToRunSvc ("OfficeClickToRun.exe /service"), which never exits on its own.
        if (!result.process.timedOut && result.process.exitCode == 0) {
            const auto isC2rActive = [&]() -> bool {
                for (const auto &proc : runningProcessesInPrefix(prefix)) {
                    if (isOfficeC2rWorkerProcess(proc.exeNameLower, proc.cmdLineLower))
                        return true;
                }
                return false;
            };
            const qint64 maxWaitMs = qint64(effectiveTimeoutSec) * 1000;
            QElapsedTimer idleAfterExit;
            int stableSuitePolls = 0;
            int lastSuiteCount = -1;
            while (totalTimer.elapsed() < maxWaitMs) {
                taskCancellationPoint();
                const bool active = isC2rActive();
                const auto suite = findInstalledOfficeSuiteApps(prefix, c2r.edition, c2r.productId);
                if (!active && !suite.isEmpty()) {
                    if (suite.size() == lastSuiteCount)
                        ++stableSuitePolls;
                    else {
                        lastSuiteCount = suite.size();
                        stableSuitePolls = 1;
                    }
                    if (stableSuitePolls >= 2)
                        break;
                } else {
                    stableSuitePolls = 0;
                    lastSuiteCount = -1;
                }
                if (!active) {
                    if (!idleAfterExit.isValid())
                        idleAfterExit.start();
                    else if (idleAfterExit.elapsed() >= 15000)
                        break;
                } else {
                    idleAfterExit.invalidate();
                }
                QThread::msleep(2000);
            }
            // Flush Wine registry hives cleanly before snapshotting / verifying.
            command(wineTool("wineserver", prefix), {QStringLiteral("-k")}, 15000, environment);
            command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 15000, environment);
        }

        const auto installedSuite = findInstalledOfficeSuiteApps(prefix, c2r.edition, c2r.productId);
        if (result.process.timedOut || result.process.exitCode != 0 || installedSuite.isEmpty()) {
            QString logSummary = summarizeOfficeC2rLogs(logDir);
            if (logSummary.isEmpty()) {
                QStringList fallbackTempDirs{prefix + QStringLiteral("/drive_c/windows/Temp")};
                const QDir usersDir(prefix + QStringLiteral("/drive_c/users"));
                for (const QFileInfo &u : usersDir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks))
                    fallbackTempDirs.append(u.absoluteFilePath() + QStringLiteral("/AppData/Local/Temp"));
                for (const QString &tmpDir : fallbackTempDirs) {
                    logSummary = summarizeOfficeC2rLogs(tmpDir);
                    if (!logSummary.isEmpty())
                        break;
                }
            }
            if (!logSummary.isEmpty()) {
                result.process.error += QByteArray("\n--- Office Click-to-Run Logs ---\n") + logSummary.toUtf8();
                appendLog(paths, QStringLiteral("container.log"),
                          QByteArray("office-c2r log summary:\n") + logSummary.toUtf8() + '\n');
            }
            if (!result.process.timedOut && result.process.exitCode == 0 && installedSuite.isEmpty())
                result.process.exitCode = 1;
            return result;
        }

        // Best-effort suppression of Office 16.0 WebView2 first-run privacy popups (verified on Word/Excel/PowerPoint 2024).
        const QString firstRunRegPath = work.filePath(QStringLiteral("office-firstrun.reg"));
        writeFile(firstRunRegPath, officeC2rFirstRunRegContent().toUtf8());
        const QString firstRunRegWin = windowsEntry(prefix, firstRunRegPath);
        if (!firstRunRegWin.isEmpty()) {
            const auto regRes = command(wine, {QStringLiteral("regedit"), firstRunRegWin}, 30000, environment, work.path());
            command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 15000, environment);
            if (regRes.timedOut || regRes.exitCode != 0)
                appendLog(paths, QStringLiteral("container.log"),
                          QStringLiteral("office-c2r first-run regedit warning: exit=%1 timeout=%2\n")
                              .arg(regRes.exitCode).arg(regRes.timedOut ? 1 : 0).toUtf8());
        }

        result.nativeExit = 0;
        result.installerPayload = receipt;
        appendLog(paths, QStringLiteral("container.log"),
                  QStringLiteral("office-c2r completed cleanly: %1 suite apps found\n").arg(installedSuite.size()).toUtf8());
        return result;
    }
    const auto payloadArch=installerPrefixArch(prefix,arch);
    const auto embedded=!autoWizard?embeddedInstaller(installerSha,payloadArch):QJsonObject{};
    const bool embeddedBatch=value(embedded,"kind")=="batch";
    const bool embeddedMsi=value(embedded,"kind")=="msi";
    auto installerFile=file;
    auto installerArgs=args;
    QJsonObject payloadReceipt;
    std::unique_ptr<QTemporaryDir> embeddedWork;
    if (!embedded.isEmpty()) {
        embeddedWork=std::make_unique<QTemporaryDir>(drivePath(prefix,prefix+"/drive_c/.exeharbor-child-XXXXXX"));
        if (!embeddedWork->isValid() || sha256(file)!=installerSha)
            throw Error(QStringLiteral("无法校验内置安装器的原始安装包。"),1,{{"reason","installer_payload_unverified"}});
        if (embeddedBatch) {
            installerFile=stageEmbeddedBatch(file,*embeddedWork,embedded);
            const auto env=embedded["environment"].toObject();
            for (auto it=env.begin();it!=env.end();++it) environment.insert(it.key(),it.value().toString());
        } else if (embeddedMsi) {
            installerFile=stageEmbeddedMsi(file,installerSha,*embeddedWork,embedded);
        } else {
            const auto member=value(embedded,"member");
            installerFile=embeddedWork->filePath(QFileInfo(member).fileName());
            const auto extracted=command("7z",{"e","-y","-spd","-o"+embeddedWork->path(),"--",file,member},30000);
            const QFileInfo validated(installerFile);
            if (extracted.exitCode!=0 || !validated.isFile() || validated.canonicalFilePath()!=installerFile
                    || sha256(installerFile)!=value(embedded,"sha256"))
                throw Error(QStringLiteral("原包中的内置安装器未通过摘要校验。"),1,{{"reason","installer_payload_unverified"}});
        }
        installerArgs=strings(embedded["arguments"].toArray());
        const auto receiptProfile=embeddedBatch?"embedded-batch-installer":embeddedMsi?"embedded-msi-installer":"embedded-installer";
        payloadReceipt={{"profile",receiptProfile},
                        {"sha256",embeddedBatch?digest(embedded):value(embedded,"sha256")},{"arch",payloadArch}};
        if (embeddedMsi && embedded["format"]=="cab")
            payloadReceipt["cabinet_sha256"]=embedded["cabinet"].toObject()["sha256"];
        if (!embedded["omitted_optional_components"].toArray().isEmpty())
            payloadReceipt["omitted_optional_components"]=embedded["omitted_optional_components"];
        appendLog(paths,"container.log","embedded installer verified against the original package\n");
    }
    const bool msi=installer=="msi" || embeddedMsi;
    QString nsisDestination;
    if (!msi && !autoWizard && !embeddedBatch
            && std::any_of(installerArgs.begin(),installerArgs.end(),[](const QString &item) { return item.startsWith("/D="); })) {
        const auto package=installer=="nsis"?QJsonObject{{"installer","nsis"}}:analyze(paths,installerFile,false,false).plan;
        if (package["installer"]=="nsis" || package["detected_installer"]=="nsis") {
            for (const auto &arg : std::as_const(installerArgs)) {
                if (!arg.startsWith("/D="))
                    continue;
                if (!nsisDestination.isEmpty())
                    throw Error(QStringLiteral("NSIS 只接受一个安装目录参数。"));
                nsisDestination=arg;
            }
            installerArgs.removeAll(nsisDestination);
        }
    }
    const auto payloadKey=installerCacheFor(installerSha,"installer-payload",payloadArch);
    const auto payload=offlineRuntimeCatalog().value(payloadKey).toObject();
    const auto temporaryArchive=value(payload,"inno_temporary_archive");
    const bool vendorFullInstaller=payload["delivery"]=="vendor_full_installer";
    const bool setupWrapper=!embeddedBatch && (installer=="manifest-exe" || installer=="installshield" || installer=="wix"
        || !temporaryArchive.isEmpty()
        || installer=="sse-setup" || !embedded.isEmpty() || !nsisDestination.isEmpty());
    const auto probe=msi || setupWrapper || autoWizard
        ?windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"))
        :QString{};
    const bool nativeSetup=(msi || setupWrapper) && !probe.isEmpty();
    if (!nsisDestination.isEmpty() && !nativeSetup)
        throw Error(QStringLiteral("指定 NSIS 安装目录需要 Windows 安装探针。"));
    QStringList commandLine=msi?QStringList{"msiexec","/i",installerFile}:QStringList{installerFile};
    if (embeddedBatch) commandLine=QStringList{"cmd.exe","/d","/c",windowsEntry(prefix,installerFile)};
    if (autoWizard || nativeSetup) {
        if (probe.isEmpty())
            throw Error(QStringLiteral("缺少自动操作安装向导所需的 Windows 窗口探针。"));
        const auto target=checkedCommand(wine,{"winepath.exe","-w",installerFile},10000,environment);
        if (target.isEmpty())
            throw Error(QStringLiteral("无法转换安装程序的 Wine 路径。"));
        if (autoWizard)
            commandLine=QStringList{probe,acceptLicense?"--drive-wizard-with-license":"--drive-wizard",target};
        else if (!nsisDestination.isEmpty())
            commandLine=QStringList{probe,"--run-nsis-destination",target};
        else
            commandLine=QStringList{probe,msi?(acceptLicense?"--run-msi-with-license":"--run-msi"):"--run-exe",target};
    }
    const auto relative=installer=="inno"?reviewedObsDirectory(installerSha):QString{};
    QString hostDirectory;
    if (!relative.isEmpty())
        hostDirectory=windowsEntry(prefix,drivePath(prefix,prefix+"/drive_c/"+relative));
    const auto tool=installer=="cabinet-setup"?cabinetTool(installerSha):QJsonObject{};
    std::unique_ptr<QTemporaryDir> extraction;
    if (!tool.isEmpty()) {
        extraction=std::make_unique<QTemporaryDir>(drivePath(prefix,prefix+"/drive_c/.exeharbor-cab-XXXXXX"));
        if (!extraction->isValid()) throw Error(QStringLiteral("无法创建工具包解包目录。"));
    }
    const auto visual=autoWizard && !msi && !extraction && hostDirectory.isEmpty()
        ?reviewedVisualWizard(installerSha):QJsonObject{};
    if (!visual.isEmpty()) {
        if (sha256(installerFile)!=installerSha)
            throw Error(QStringLiteral("无法校验已审阅自绘向导的原始安装包。"),1,
                        {{"reason","installer_payload_unverified"}});
        commandLine[1]=acceptLicense?"--drive-reviewed-visual-wizard-with-license":"--drive-reviewed-visual-wizard";
        commandLine << value(visual,"window_title") << value(visual,"owner") << value(visual,"geometry");
        commandLine << strings(visual["samples"].toArray());
    } else if (autoWizard) {
        if (extraction) commandLine << "--extract-directory" << windowsEntry(prefix,extraction->path());
        if (!hostDirectory.isEmpty()) commandLine << "--inno-directory" << hostDirectory;
        if (msi) {
            commandLine << "--msi";
            if (!diagnosticLog.isEmpty())
                commandLine << windowsEntry(prefix,diagnosticLog);
        }
    } else {
        commandLine << installerArgs;
        if (extraction) commandLine << "/extract:"+windowsEntry(prefix,extraction->path());
        if (!hostDirectory.isEmpty()) commandLine << "/DIR="+hostDirectory;
        if (msi && !installerArgs.contains("/norestart",Qt::CaseInsensitive))
            commandLine << "/norestart";
    }
    if (!diagnosticLog.isEmpty() && !autoWizard) {
        const auto log=windowsEntry(prefix,diagnosticLog);
        const auto family=msi?QStringLiteral("msi"):installerLogFamily(installer,installerSha);
        if (family=="inno")
            commandLine << "/LOG="+log;
        else if (family=="installshield")
            commandLine << "/debuglog"+log;
        else if (family=="wix")
            commandLine << "/log" << log;
        else
            commandLine << (msi?QStringLiteral("/L*V"):QStringLiteral("-l")) << log;
    }
    // Stage the same reviewed offline artifact in both phases.
    std::unique_ptr<QTemporaryDir> payloadWork;
    if (!autoWizard && embedded.isEmpty() && !payloadKey.isEmpty()) {
        const auto source=cachedOfflineRuntime(payloadKey);
        if (source.isEmpty() && (payload["offline_required"]==true || !temporaryArchive.isEmpty() || vendorFullInstaller))
            throw Error(QStringLiteral("缺少经过校验的安装器载荷 %1。").arg(value(payload,"filename")),1,
                {{"reason","installer_payload_unavailable"},{"installer_payload_filename",payload["filename"]}});
        if (!source.isEmpty()) {
            payloadWork=std::make_unique<QTemporaryDir>(drivePath(prefix,prefix+"/drive_c/.exeharbor-payload-XXXXXX"));
            const auto copy=payloadWork->filePath(value(payload,"filename"));
            if (!payloadWork->isValid() || !QFile::copy(source,copy) || sha256(copy)!=value(payload,"sha256"))
                throw Error(QStringLiteral("无法校验当前前缀中的安装器离线包。"));
            payloadReceipt={{"profile",payloadKey},{"sha256",payload["sha256"]},{"arch",payload["arch"]}};
            if (vendorFullInstaller) {
                const auto filename=value(payload,"filename");
                if (installer!="manifest-exe" || !nativeSetup || !nsisDestination.isEmpty() || !safeComponent(filename)
                        || !filename.endsWith(".exe",Qt::CaseInsensitive) || sha256(installerFile)!=installerSha)
                    throw Error(QStringLiteral("无法校验厂商完整安装包与原引导包的对应关系。"),1,
                                {{"reason","installer_payload_unverified"}});
                if (!trace && expectedPayload.isEmpty())
                    throw Error(QStringLiteral("请在 AI 安装向导中完成厂商完整安装包的试装，再确认正式安装。"),1,
                                {{"reason","installer_payload_approval_required"},{"installer_payload_filename",filename}});
                commandLine[2]=windowsEntry(prefix,copy);
                payloadReceipt["delivery"]=payload["delivery"];
                payloadReceipt["filename"]=filename;
            } else if (temporaryArchive.isEmpty()) {
                commandLine << value(payload,"argument")+windowsEntry(prefix,copy);
            } else {
                if (!nativeSetup || installerLogFamily(installer,installerSha)!="inno"
                        || sha256(installerFile)!=installerSha || !safeComponent(temporaryArchive)
                        || !QDir(payloadWork->path()).mkdir("temp"))
                    throw Error(QStringLiteral("无法准备已审阅的 Inno 临时归档。"),1,{{"reason","installer_payload_unverified"}});
                commandLine[1]="--run-inno-offline";
                commandLine.insert(3,windowsEntry(prefix,payloadWork->filePath("temp")));
                commandLine.insert(4,windowsEntry(prefix,copy));
                commandLine.insert(5,temporaryArchive);
                payloadReceipt["delivery"]="inno_temp_archive";
                payloadReceipt["version"]=payload["version"];
            }
            appendLog(paths,"container.log",(payloadKey+": verified offline installer payload\n").toUtf8());
        }
    }
    if (!expectedPayload.isEmpty() && expectedPayload!=payloadReceipt)
        throw Error(QStringLiteral("正式安装的离线包与已验收的试装回执不一致。"));
    const auto bootstrap=installerCacheFor(installerSha,"user-bootstrap-cache");
    const auto profile=offlineRuntimeCatalog().value(bootstrap).toObject();
    QString cacheRoot;
    std::unique_ptr<QTemporaryDir> cacheWork;
    if (!profile.isEmpty()) {
        cacheRoot=userProfilePath(prefix,environment,value(profile,"cache_root"));
        const auto package=cachedOfflineRuntime(bootstrap);
        if (!package.isEmpty()) {
            cacheWork=std::make_unique<QTemporaryDir>(drivePath(prefix,prefix+"/drive_c/.exeharbor-cache-XXXXXX"));
            if (!cacheWork->isValid()) throw Error(QStringLiteral("无法创建离线引导临时目录。"));
            prepareBootstrapCache(prefix,package,cacheWork->path(),cacheRoot,environment);
            appendLog(paths,"container.log",(bootstrap+": verified offline bootstrap cache\n").toUtf8());
        }
    }
    if (!nsisDestination.isEmpty())
        commandLine << nsisDestination;
    appendLog(paths, "container.log", ("wine " + commandLine.join(' ') + '\n').toUtf8());
    const auto edgeLogPath=prefix+"/drive_c/ProgramData/Microsoft/EdgeUpdate/Log/MicrosoftEdgeUpdate.log";
    QString userLog;
    const auto relativeLog=installerUserLog(installerSha);
    if (!relativeLog.isEmpty()) {
        try {
            userLog=userProfilePath(prefix,environment,relativeLog);
        } catch (const Error &) {
            // An unavailable or redirected user directory is not diagnostic evidence.
        }
    }
    const auto previousLog=boundedInstallerLog(userLog);
    const bool newEdgeLog=!QFileInfo::exists(edgeLogPath);
    const auto workingDirectory=embeddedBatch?embeddedWork->path():(hostDirectory.isEmpty()?QString{}:drivePath(prefix));
    auto result=command(wine,commandLine,timeout * 1000,environment,workingDirectory);
    if (payloadReceipt.value("delivery")=="inno_temp_archive" && result.exitCode==0
            && !QRegularExpression(R"((?:^|\n)exeharbor inno archive staged\r?\n)").match(QString::fromUtf8(result.output)).hasMatch())
        throw Error(QStringLiteral("未观察到原安装器接收已校验的离线归档。"),1,{{"reason","installer_payload_unverified"}});
    result.output=redactPowerShellArguments(result.output);
    result.error=redactPowerShellArguments(result.error);
    bool webViewDnsFailure=false;
    if (newEdgeLog && (result.timedOut || result.exitCode!=0)) {
        const QFileInfo log(edgeLogPath);
        QFile input(edgeLogPath);
        if (log.isFile() && log.canonicalFilePath()==edgeLogPath && input.open(QIODevice::ReadOnly))
            webViewDnsFailure=webViewBootstrapDnsFailure(input.read(1024*1024));
    }
    appendLog(paths,"container.log",QStringLiteral("wine exit=%1 timeout=%2\n").arg(result.exitCode)
        .arg(result.timedOut ? 1 : 0).toUtf8()+result.output.right(4096)+'\n'+result.error.right(4096)+'\n');
    const auto nativeExit=(nativeSetup || autoWizard)?nativeInstallerExit(result):-1;
    // A Windows failure such as 0x80070000 can otherwise look like POSIX success.
    if (nativeExit>0 && result.exitCode==0)
        result.exitCode=-1;
    const auto burnFailure=installerLogFamily(installer,installerSha)=="wix" && !result.timedOut
        ?burnApplyFailure(readInstallerLog(diagnosticLog,{})):QJsonObject{};
    if (!burnFailure.isEmpty() && result.exitCode==0)
        result.exitCode=-1;
    QJsonObject bootstrapEvidence;
    if (!profile.isEmpty() && !result.timedOut && result.exitCode==0) {
        verifyBootstrap(prefix,cacheRoot,profile,environment);
        bootstrapEvidence={{"profile",bootstrap},{"product_entry",profile["entry"]},
            {"verified_requirements",profile["requirements"]},{"offline_cache_used",bool(cacheWork)}};
        appendLog(paths,"container.log",(bootstrap+": verified installed environment\n").toUtf8());
    }
    QJsonObject runtimeFile;
    if (!result.timedOut && result.exitCode==0 && (nativeExit==0 || nativeExit==-1)) {
        if (extraction) {
            const auto target=cabinetToolDirectory(prefix,installerSha);
            const QDir extracted(extraction->path());
            const auto members=extracted.entryList(QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System);
            if (members.size()!=tool["files"].toObject().size() || !matchesCabinetTool(extraction->path(),tool))
                throw Error(QStringLiteral("解包结果与已核对的原始载荷不符。"),1,{{"reason","installer_payload_unverified"}});
            if (!QFileInfo::exists(target) && QDir().rename(extraction->path(),target))
                extraction->setAutoRemove(false);
            if (!matchesCabinetTool(target,tool))
                throw Error(QStringLiteral("目标目录已有不同的工具文件。"),1,{{"reason","installer_payload_unverified"}});
        }
        runtimeFile=repairBundledRuntimeFile(installerSha,prefix,arch,environment);
        if (!runtimeFile.isEmpty()) appendLog(paths,"container.log",compact(runtimeFile).toUtf8()+'\n');
    }
    const bool windowsRejected=!userLog.isEmpty() && !result.timedOut && result.exitCode!=0
        && installerRejectedWin7(previousLog,boundedInstallerLog(userLog));
    QJsonObject childMsiFailure;
    if (embeddedMsi && !result.timedOut && result.exitCode!=0 && nativeExit!=3010 && nativeExit!=1641) {
        childMsiFailure=installerLogEvidence(readInstallerLog(diagnosticLog,"msi"),result.output+'\n'+result.error,false);
        addMsiFailureEvidence(childMsiFailure,installerFile,prefix,arch,version,nativeExit,result.exitCode);
    }
    return {std::move(result),nativeExit,bootstrapEvidence,runtimeFile,payloadReceipt,webViewDnsFailure,windowsRejected,burnFailure,childMsiFailure};
}

void finishInstallerRestart(const Paths &paths,const QString &prefix,const QString &arch,const InstallerRun &run)
{
    const auto env=wineEnv(prefix,arch);
    appendLog(paths,"container.log",QStringLiteral("Windows Installer exit=%1, completing prefix restart\n")
        .arg(run.nativeExit).toUtf8());
    if (run.nativeExit==3010)
        checkedCommand(wineTool("wineboot",prefix),{"--restart"},15000,env);
    checkedCommand(wineTool("wineserver",prefix),{"-w"},15000,env);
}

QByteArray readInstallerLog(const QString &logPath,const QString &installer)
{
    QByteArray installerLogData;
    if (!logPath.isEmpty() && !QFileInfo(logPath).isSymLink()) {
        QFile log(logPath);
        if (log.open(QIODevice::ReadOnly)) {
            constexpr qint64 limit=256*1024;
            installerLogData=log.read(limit);
            if (log.size()>limit) {
                // Keep the BOM and code-unit alignment while sampling the final status.
                const auto tailStart=(qMax(limit,log.size()-limit)/4)*4;
                if (log.seek(tailStart))
                    installerLogData+=log.read(limit);
            }
        }
        if (installer=="wix") {
            // Burn 把每个内嵌 MSI 的日志写在引导日志同目录，启动条件失败的证据只在子日志里。
            const auto utf8=[](const QByteArray &bytes) {
                return decodeAutoText(bytes).toUtf8();
            };
            installerLogData=utf8(installerLogData);
            const QFileInfo main(logPath);
            const auto children=QDir(main.absolutePath()).entryInfoList(
                {main.completeBaseName()+"_*.log"},
                QDir::Files|QDir::Readable|QDir::NoSymLinks,QDir::Name);
            int merged=0;
            for (const auto &child : children) {
                if (merged>=12 || child.fileName().contains("rollback",Qt::CaseInsensitive))
                    continue;
                QFile part(child.filePath());
                if (part.open(QIODevice::ReadOnly)) {
                    constexpr qint64 half=128*1024;
                    auto bytes=part.read(2*half);
                    if (part.size()>2*half && part.seek(((qMax(half,part.size()-half))/4)*4))
                        bytes=bytes.left(half)+part.read(half);
                    installerLogData+="\n\f\n"+utf8(bytes);
                    ++merged;
                }
            }
        }
    }
    return installerLogData;
}

void addWebViewInstallerEvidence(QJsonObject &evidence,const QString &path,const QString &installer,
                                 const QString &prefix,int exitCode)
{
    // NSIS exit 2 covers many script aborts. Inspect only the named Tauri bootstrap plugins.
    if (exitCode!=2 || QFileInfo(path).suffix().compare("exe",Qt::CaseInsensitive)!=0
            || (installer!="nsis" && installer!="manifest-exe")) return;
    const QDir runtime(prefix+"/drive_c/Program Files (x86)/Microsoft/EdgeWebView/Application");
    for (const auto &version : runtime.entryList(QDir::Dirs|QDir::NoDotAndDotDot))
        if (QFileInfo(runtime.filePath(version+"/msedgewebview2.exe")).isFile()) return;
    const auto listing=command("7z",{"l","-ba","--",path,"$PLUGINSDIR/nsis_tauri_utils.dll","$PLUGINSDIR/NSISdl.dll"},6000);
    if (listing.exitCode==0 && listing.output.contains("$PLUGINSDIR/nsis_tauri_utils.dll")
            && listing.output.contains("$PLUGINSDIR/NSISdl.dll"))
        evidence["tauri_webview2_bootstrap"]=true;
}

void addMsiFailureEvidence(QJsonObject &installerEvidence,const QString &file,const QString &prefix,
                           const QString &arch,const QString &version,qint64 nativeExit,int unixExit)
{
    const auto env=wineEnv(prefix,arch);
    // Older probes can only supply the POSIX low byte.
    const bool invalidSummary=nativeExit>=0?nativeExit==1620:unixExit==(1620 & 0xff);
    const bool failedConditions=installerEvidence["msi_failed_action"]=="LaunchConditions";
    const auto failedAction=value(installerEvidence,"msi_failed_action");
    const auto actionResult=installerEvidence["msi_action_result"].toInt();
    const bool failedCustomAction=!failedAction.isEmpty() && !failedConditions && !invalidSummary
        && (actionResult==1603 || actionResult==1627);
    if (invalidSummary || failedConditions || failedCustomAction) {
        const auto wine=wineTool("wine",prefix);
        const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
        const auto path=command(wine,{"winepath.exe","-w",file},5000,env);
        if (!probe.isEmpty() && path.exitCode==0 && !path.output.trimmed().isEmpty()) {
            if (failedCustomAction) {
                const auto report=command(wine,{probe,"--msi-webview-bootstrap",QString::fromUtf8(path.output).trimmed(),failedAction},5000,env);
                if (!report.timedOut && report.exitCode==0 && QJsonDocument::fromJson(report.output).object()["msi_webview2_bootstrap"]==true)
                    installerEvidence["msi_webview2_bootstrap"]=true;
                // CLR loading can fail before LaunchConditions runs. Inspect the original
                // package for its declared framework before choosing a runtime.
                if (installerEvidence.value("custom_action_clr_missing")!=true)
                    return;
            }
            const auto flag=invalidSummary?QStringLiteral("--msi-summary"):QStringLiteral("--msi-launch-conditions");
            const auto report=command(wine,{probe,flag,QString::fromUtf8(path.output).trimmed()},5000,env);
            if (report.exitCode==0) {
                const auto package=QJsonDocument::fromJson(report.output).object();
                if (invalidSummary) {
                    for (auto it=package.constBegin();it!=package.constEnd();++it)
                        installerEvidence.insert(it.key(),it.value());
                } else {
                    const auto conditions=package["conditions"].toArray();
                    const auto framework=requiredMsiFramework(conditions,installerEvidence["msi_framework_releases"].toObject(),
                                                              value(installerEvidence,"vsd_framework_version"));
                    if (!framework.isEmpty())
                        installerEvidence["msi_required_framework"]=framework;
                    else if (conditions.contains("AI_DETECTED_DOTNET_VERSION >= AI_REQUIRED_DOTNET_VERSION")) {
                        const auto declared=value(installerEvidence,"advanced_framework_version");
                        if (!declared.isEmpty())
                            installerEvidence["msi_required_framework"]=declared;
                    }
                    const auto components=requiredMsiComponents(conditions);
                    if (!components.isEmpty())
                        installerEvidence["msi_required_components"]=jsonArray(components);
                    if (version=="win7" && (package["win10_candidate"]==true || requiresNewerMsiWindows(conditions)))
                        installerEvidence["msi_required_windows"]="win10";
                }
            }
        }
    }
}

void failInstaller(const CommandResult &result,qint64 nativeExit)
{
    if (result.timedOut && result.output.lastIndexOf("wizard paused=manual_input")>
                           result.output.lastIndexOf("wizard resumed"))
        throw Error(QStringLiteral("安装向导在时限内仍在等待确认安装选项、协议或输入。"));
    if (result.timedOut)
        throw Error(QStringLiteral("安装程序执行超时。"));
    if (result.exitCode != 0)
        throw Error(QStringLiteral("安装程序退出码 %1。\n%2").arg(nativeExit>=0?nativeExit:result.exitCode).arg(result.detail()));
}

} // namespace ExeHarbor
