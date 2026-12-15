#include "readiness_internal.h"
#include "analysis.h"
#include "pluginhost.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QXmlStreamReader>
#include <algorithm>

namespace ExeHarbor {

// The contract is bound to the input digest and to the drivers produced by an
// offline installation into a clean prefix. Each supported host must load them.
QJsonObject codecContract(const QString &digest)
{
    static const auto catalog=QJsonDocument::fromJson(readFile(":/exeharbor/vfw-contracts.json")).object();
    return catalog.value(digest).toObject();
}

static QJsonObject codecReceipt(const QString &digest)
{
    const auto contract=codecContract(digest);
    if (contract.isEmpty()) return {};
    QJsonArray files;
    for (const QString arch : {QStringLiteral("x86"),QStringLiteral("x64")}) {
        const auto directory=arch=="x86"?QStringLiteral("syswow64"):QStringLiteral("system32");
        files.append(QJsonObject{{"arch",arch},{"path","windows/"+directory+'/'+value(contract,"driver")},
                                 {"sha256",contract[arch]}});
    }
    return {{"mode","vfw_codec"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",files},{"activated_handlers",contract["handlers"]},
            {"lossless_bgr24",contract["lossless_bgr24"]},{"decoded_bytes",1536}};
}

static QJsonObject inspectCodec(const QString &digest,const QProcessEnvironment &env)
{
    const auto receipt=codecReceipt(digest);
    if (receipt.isEmpty()) return {};
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return {};
    const auto contract=codecContract(digest);
    for (const auto &item : receipt["installed_files"].toArray()) {
        const auto file=item.toObject();
        const auto path=drive+'/'+value(file,"path");
        const QFileInfo module(path);
        if (!module.isFile() || module.canonicalFilePath()!=path || sha256(path)!=value(file,"sha256")) return {};
        const auto probe=windowProbePath(value(file,"arch"));
        if (probe.isEmpty()) return {};
        const QStringList args{probe,"--verify-vfw",value(contract,"driver"),value(contract,"lossless_bgr24")};
        const auto checked=command(wineTool("wine",prefix),args+strings(contract["handlers"].toArray()),30000,env);
        if (checked.timedOut || checked.exitCode!=0) return {};
    }
    return receipt;
}

QJsonObject shellExtensionContract(const QString &digest)
{
    static const auto catalog=parseJson(readFile(":/exeharbor/shell-contracts.json")).toObject();
    return catalog.value(digest).toObject();
}

static QJsonObject shellReceipt(const QString &digest)
{
    const auto contract=shellExtensionContract(digest);
    if (contract.isEmpty()) return {};
    static const auto fixtureSha=sha256(":/exeharbor/fixtures/shell-preview.ora");
    static const auto legacyFixtureSha=sha256(":/exeharbor/fixtures/shell-preview.pspimage");
    const bool legacy=contract["thumbnail_interface"]=="iextractimage";
    QJsonObject handlers{{"thumbnail",contract["thumbnail"]}};
    if (legacy) handlers["thumbnail_interface"]=contract["thumbnail_interface"];
    else handlers["properties"]=contract["properties"];
    const QJsonObject sample{{"sha256",legacy?legacyFixtureSha:fixtureSha},{"width",32},{"height",16},
        {"left_rgb",legacy?"d72825":"c92a25"},{"right_rgb","21af47"}};
    return {{"mode","shell_extension"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",contract["files"]},{"shell_handlers",handlers},{"shell_fixture",sample}};
}

static QJsonObject inspectShellExtension(const QString &digest,const QProcessEnvironment &env)
{
    const auto receipt=shellReceipt(digest);
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    const QJsonObject incomplete{{"reason","component_evidence_missing"}};
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return incomplete;
    QTemporaryDir work(drive+"/.exeharbor-shell-XXXXXX");
    if (!work.isValid()) return incomplete;
    const auto handlers=receipt["shell_handlers"].toObject();
    const bool legacy=handlers["thumbnail_interface"]=="iextractimage";
    const auto document=work.filePath(legacy?"preview.pspimage":"preview.ora");
    const auto fixture=legacy?":/exeharbor/fixtures/shell-preview.pspimage":":/exeharbor/fixtures/shell-preview.ora";
    if (!QFile::copy(fixture,document)) return incomplete;
    for (const auto &item : receipt["installed_files"].toArray()) {
        const auto file=item.toObject();
        const auto path=drive+'/'+value(file,"path");
        const QFileInfo module(path);
        if (!module.isFile() || module.canonicalFilePath()!=path || sha256(path)!=value(file,"sha256")) return incomplete;
        const auto arch=value(file,"arch");
        const auto probe=windowProbePath(arch);
        if (probe.isEmpty()) return {{"reason","window_probe_unavailable"}};
        QStringList args{probe,legacy?"--verify-shell-legacy":"--verify-shell",windowsEntry(prefix,document),
                         windowsEntry(prefix,path),value(handlers,"thumbnail")};
        if (!legacy) args.append(value(handlers,"properties"));
        const auto checked=command(wineTool("wine",prefix),args,30000,env);
        if (checked.timedOut || checked.exitCode!=0)
            return {{"reason","shell_handler_unverified"},{"probe_arch",arch},{"probe_exit",checked.exitCode}};
    }
    return receipt;
}

static QJsonObject vulkanReceipt(const QString &digest)
{
    const auto contract=vulkanContract(digest);
    if (contract.isEmpty()) return {};
    return {{"mode","vulkan_runtime"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",contract["files"]},{"loader_api_version",contract["api_version"]},
            {"device_enumeration",QJsonArray{"x86","x64"}}};
}

static QJsonObject inspectVulkanRuntime(const QString &digest,const QProcessEnvironment &env)
{
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    const auto receipt=vulkanReceipt(digest);
    const QJsonObject incomplete{{"reason","component_evidence_missing"}};
    if (receipt.isEmpty() || drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return incomplete;
    QMap<QString,QString> utilities;
    for (const auto &item : receipt["installed_files"].toArray()) {
        const auto file=item.toObject();
        const auto path=drive+'/'+value(file,"path");
        const QFileInfo info(path);
        if (!info.isFile() || info.canonicalFilePath()!=path || sha256(path)!=file["sha256"].toString()) return incomplete;
        if (info.fileName()=="vulkaninfo.exe") utilities.insert(value(file,"arch"),path);
    }
    auto native=env;
    const auto overrides=native.value("WINEDLLOVERRIDES");
    native.insert("WINEDLLOVERRIDES",overrides+(overrides.isEmpty()?"":";")+"vulkan-1=n");
    const auto wine=wineTool("wine",prefix);
    const auto version=value(receipt,"loader_api_version");
    static const QRegularExpression summaryVersion(R"((?:^|\n)Vulkan Instance Version\s*:\s*([0-9]+\.[0-9]+\.[0-9]+)[ \t\r]*(?:\n|$))");
    static const QRegularExpression device(R"((?:^|\n)[ \t]*deviceName[ \t]*=[ \t]*\S)");
    for (const auto &arch : {QStringLiteral("x86"),QStringLiteral("x64")}) {
        const auto probe=windowProbePath(arch);
        if (probe.isEmpty()) return {{"reason","window_probe_unavailable"},{"probe_arch",arch}};
        if (!utilities.contains(arch)) return incomplete;
        const auto checked=command(wine,{probe,"--verify-vulkan"},30000,native);
        if (checked.timedOut || checked.exitCode!=0 || checked.output.trimmed()!=version.toLatin1())
            return {{"reason","vulkan_runtime_unverified"},{"probe_arch",arch},{"probe_step","loader"},{"probe_exit",checked.exitCode}};
        const auto report=command(wine,{utilities[arch],"--summary"},30000,env);
        const auto output=QString::fromUtf8(report.output);
        if (report.timedOut || report.exitCode!=0 || summaryVersion.match(output).captured(1)!=version || !device.match(output).hasMatch())
            return {{"reason","vulkan_runtime_unverified"},{"probe_arch",arch},{"probe_step","publisher_tool"},{"probe_exit",report.exitCode}};
    }
    return receipt;
}

bool componentProof(const QJsonObject &proof)
{
    if (proof["mode"]=="winmerge_plugin") return winMergeProof(proof);
    if (proof["mode"]=="native_messaging_host") {
        const auto expected=nativeMessagingReceipt(value(proof,"package_sha256"));
        if (expected.isEmpty()) return false;
        for (auto it=expected.begin();it!=expected.end();++it)
            if (proof.value(it.key())!=it.value()) return false;
        return true;
    }
    if (proof["mode"]=="vulkan_runtime" || proof["mode"]=="vfw_codec" || proof["mode"]=="shell_extension") {
        const auto sha=value(proof,"package_sha256");
        const auto expected=proof["mode"]=="vulkan_runtime"?vulkanReceipt(sha):
            proof["mode"]=="shell_extension"?shellReceipt(sha):codecReceipt(sha);
        if (expected.isEmpty()) return false;
        for (auto it=expected.begin();it!=expected.end();++it)
            if (proof.value(it.key())!=it.value()) return false;
        return true;
    }
    static const QRegularExpression guid(QStringLiteral(R"(^\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$)"),
                                         QRegularExpression::CaseInsensitiveOption);
    if (proof.contains("msbuild_tools")) {
        const auto tools=proof["msbuild_tools"].toObject();
        const auto products=tools["products"].toArray();
        const auto hashes=tools["entry_sha256"].toObject();
        static const QRegularExpression version(R"(\A14\.[0-9]{1,5}\.[0-9]{1,8}\z)");
        QSet<QString> codes;
        for (const auto &item : products) {
            if (!guid.match(item.toString()).hasMatch()) return false;
            codes.insert(item.toString().toLower());
        }
        return proof["mode"]=="component_registry" && proof["declared_entry_scan"]==true
            && guid.match(value(proof,"product_code")).hasMatch() && !value(proof,"product_name").isEmpty()
            && version.match(value(tools,"version")).hasMatch() && hashes.size()==2
            && isSha(value(hashes,"x86")) && isSha(value(hashes,"x64"))
            && products.size()==4 && codes.size()==4 && proof["installed_files"].toArray().size()==2;
    }
    const auto sdk=proof["framework_sdk"].toObject();
    if (!sdk.isEmpty()) {
        const auto hashes=sdk["reference_sha256"].toObject();
        return proof["mode"]=="component_registry" && proof["declared_entry_scan"]==true
            && guid.match(value(proof,"product_code")).hasMatch() && !value(proof,"product_name").isEmpty()
            && supportsDotnet48Repair(value(sdk,"target_framework"))
            && guid.match(value(sdk,"sdk_product")).hasMatch() && guid.match(value(sdk,"targeting_pack_product")).hasMatch()
            && sdk["sdk_product"]!=sdk["targeting_pack_product"]
            && hashes.size()==3 && isSha(value(hashes,"mscorlib.dll")) && isSha(value(hashes,"System.dll"))
            && isSha(value(hashes,"FrameworkList.xml")) && proof["installed_files"].toArray().size()==3
            && (sdk["verified_compilers"]==QJsonArray{"x86"} || sdk["verified_compilers"]==QJsonArray{"x86","x64"});
    }
    return proof["mode"]=="component_registry" && proof["declared_entry_scan"]==true && guid.match(value(proof,"product_code")).hasMatch()
        && !value(proof,"product_name").isEmpty() && !proof["installed_files"].toArray().isEmpty();
}

static bool readCabinet(const QStringList &arguments,QTemporaryFile &output,qint64 limit)
{
    if (!output.open())
        return false;
    QProcess unpack;
    unpack.setStandardOutputFile(output.fileName());
    unpack.setStandardErrorFile(QProcess::nullDevice());
    unpack.setStandardInputFile(QProcess::nullDevice());
    QStringList options{"--fsize="+QString::number(limit),"--cpu=5","--","cabextract"};
    unpack.start("prlimit",options+arguments);
    if (!unpack.waitForFinished(7000)) {
        unpack.kill();
        unpack.waitForFinished(2000);
        return false;
    }
    return unpack.exitStatus()==QProcess::NormalExit && unpack.exitCode()==0 && output.size()>0 && output.size()<=limit;
}

QJsonObject burnDevelopmentBundle(QIODevice &manifest)
{
    QXmlStreamReader xml(&manifest);
    if (!xml.readNextStartElement() || xml.name()!=QLatin1String("BurnManifest"))
        return {};
    QString bundle, name, version;
    QMap<QString,QPair<QString,QString>> products;
    static const QRegularExpression display(R"rx(\AMicrosoft \.NET Framework ([0-9.]{3,8}) Developer Pack\z)rx",
                                            QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression guid(R"rx(\A\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\z)rx",
                                         QRegularExpression::CaseInsensitiveOption);
    while (xml.readNextStartElement()) {
        if (xml.name()==QLatin1String("Registration")) {
            if (!bundle.isEmpty())
                return {};
            bundle=xml.attributes().value("Id").toString().toLower();
            while (xml.readNextStartElement()) {
                if (xml.name()==QLatin1String("Arp") && xml.attributes().value("Publisher")==QLatin1String("Microsoft Corporation")) {
                    if (!name.isEmpty())
                        return {};
                    name=xml.attributes().value("DisplayName").toString();
                    version=display.match(name).captured(1);
                }
                xml.skipCurrentElement();
            }
        } else if (xml.name()==QLatin1String("Chain")) {
            while (xml.readNextStartElement()) {
                const auto fields=xml.attributes();
                if (xml.name()==QLatin1String("MsiPackage")) {
                    const auto id=fields.value("Id").toString().toLower();
                    const auto code=fields.value("ProductCode").toString().toLower();
                    if (products.size()>=32 || products.contains(id) || !guid.match(code).hasMatch())
                        return {};
                    products.insert(id,{code,fields.value("Version").toString()});
                }
                xml.skipCurrentElement();
            }
        } else {
            xml.skipCurrentElement();
        }
    }
    if (xml.hasError() || !guid.match(bundle).hasMatch())
        return {};
    const auto sdk=products.value("netfxsdk").first;
    const auto targeting=products.value("netfx_"+QString(version).remove('.')+"mtpack.msi").first;
    if (supportsDotnet48Repair(version) && !sdk.isEmpty() && !targeting.isEmpty() && sdk!=targeting)
        return {{"product_code",bundle},{"product_name",name},{"target_framework",version},
                {"sdk_product",sdk},{"targeting_pack_product",targeting},{"readiness_hint","framework_sdk"}};

    static const QRegularExpression buildTools(R"rx(\AMicrosoft Build Tools [0-9]{4}\z)rx");
    static const QRegularExpression buildVersion(R"rx(\A14\.[0-9]{1,5}\.[0-9]{1,8}\z)rx");
    const auto msbuildVersion=products.value("msi_buildtools_msbuild_x86").second;
    if (!buildTools.match(name).hasMatch() || !buildVersion.match(msbuildVersion).hasMatch() || products.size()!=4)
        return {};
    QJsonObject byArch;
    QSet<QString> seenProducts;
    for (const auto &arch : {QStringLiteral("x86"),QStringLiteral("amd64")}) {
        QJsonArray codes;
        for (const auto &id : {"msi_buildtools_msbuild_","msi_buildtools_msbuild_res_"}) {
            const auto product=products.value(id+arch);
            if (product.second!=msbuildVersion || seenProducts.contains(product.first))
                return {};
            seenProducts.insert(product.first);
            codes.append(product.first);
        }
        byArch[arch=="amd64"?QStringLiteral("x64"):arch]=codes;
    }
    return {{"product_code",bundle},{"product_name",name},{"msbuild_version",msbuildVersion},
            {"msbuild_products",byArch},{"readiness_hint","msbuild_tools"}};
}

QJsonObject developmentBundleInstaller(const QString &source)
{
    QTemporaryFile manifest;
    if (!readCabinet({"-q","-p","-F","0",source},manifest,2*1024*1024))
        return {};
    return burnDevelopmentBundle(manifest);
}

static QJsonObject inspectFrameworkSdk(QJsonObject bundle,const QString &wine,const QString &probe,
                                       const QProcessEnvironment &env)
{
    const auto prefix=env.value("WINEPREFIX");
    const auto target=value(bundle,"target_framework");
    const auto failed=[] { return QJsonObject{{"reason","framework_sdk_unverified"}}; };
    for (const auto key : {"sdk_product","targeting_pack_product"}) {
        const auto check=command(wine,{probe,"--registered-product-id",value(bundle,key)},10000,env);
        if (check.exitCode!=0 || check.timedOut)
            return failed();
    }
    const auto registration=command(wine,{"reg","query",
        QStringLiteral(R"(HKLM\SOFTWARE\Microsoft\Microsoft SDKs\NETFXSDK\)")+target,"/reg:32"},10000,env);
    if (registration.exitCode!=0 || registration.timedOut)
        return failed();
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c")
        return failed();
    const auto references=drive+"/Program Files (x86)/Reference Assemblies/Microsoft/Framework/.NETFramework/v"+target;
    const auto valid=[&](const QString &file) {
        const QFileInfo info(file);
        return containedPath(file,drive) && info.canonicalFilePath()==file && info.isFile() && info.size()>0;
    };
    const auto core=references+"/mscorlib.dll";
    const auto system=references+"/System.dll";
    const auto frameworkList=references+"/RedistList/FrameworkList.xml";
    QJsonObject hashes;
    QStringList files;
    for (const auto &file : {core,system,frameworkList}) {
        if (!valid(file) || QFileInfo(file).size()>64*1024*1024)
            return failed();
        hashes.insert(QFileInfo(file).fileName(),sha256(file));
        files.append(QDir(prefix).relativeFilePath(file));
    }
    QTemporaryDir workspace(drive+"/windows/temp/exeharbor-sdk-XXXXXX");
    if (!workspace.isValid())
        return failed();
    const auto source=workspace.filePath("VerifyTarget.cs");
    writeFile(source,"using System; class VerifyTarget { static void Main() { "
              "Console.WriteLine(\"EXEHARBOR_FRAMEWORK_SDK:\" + new Uri(\"https://example.invalid/\").Host.Length); } }\n");
    QJsonArray compilers;
    const auto candidates=env.value("WINEARCH")=="win32" ? QStringList{"Framework"} : QStringList{"Framework","Framework64"};
    for (const auto &framework : candidates) {
        const auto compiler=drive+"/windows/Microsoft.NET/"+framework+"/v4.0.30319/csc.exe";
        const auto program=workspace.filePath(framework+".exe");
        if (!valid(compiler))
            return failed();
        const auto compile=command(wine,{windowsEntry(prefix,compiler),"/nologo","/noconfig","/nostdlib","/target:exe",
            "/reference:"+windowsEntry(prefix,core),"/reference:"+windowsEntry(prefix,system),
            "/out:"+windowsEntry(prefix,program),windowsEntry(prefix,source)},30000,env);
        if (compile.exitCode!=0 || compile.timedOut || !valid(program))
            return failed();
        const auto run=command(wine,{windowsEntry(prefix,program)},15000,env);
        if (run.exitCode!=0 || run.timedOut || run.output.trimmed()!="EXEHARBOR_FRAMEWORK_SDK:15")
            return failed();
        compilers.append(framework=="Framework"?"x86":"x64");
    }
    const QJsonObject proof{{"target_framework",target},{"sdk_product",bundle["sdk_product"]},
        {"targeting_pack_product",bundle["targeting_pack_product"]},{"reference_sha256",hashes},{"verified_compilers",compilers}};
    return {{"mode","component_registry"},{"product_code",bundle["product_code"]},{"product_name",bundle["product_name"]},
            {"declared_entry_scan",true},{"framework_sdk",proof},{"installed_files",jsonArray(files)}};
}

static QJsonObject inspectMsbuildTools(const QJsonObject &bundle,const QString &wine,const QString &probe,
                                     const QProcessEnvironment &env)
{
    const auto unverified=[](const QString &step) {
        return QJsonObject{{"reason","msbuild_tools_unverified"},{"probe_step",step}};
    };
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c")
        return unverified("prefix");
    const auto version=value(bundle,"msbuild_version");
    const auto toolset=version.section('.',0,1);
    const auto productsByArch=bundle["msbuild_products"].toObject();
    QTemporaryDir workspace(drive+"/windows/temp/exeharbor-msbuild-XXXXXX");
    if (!workspace.isValid())
        return unverified("workspace");
    const auto project=workspace.filePath("Verify.proj");
    const auto marker=workspace.filePath("result.txt");
    writeFile(project,QStringLiteral(
        R"xml(<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003" ToolsVersion="%1">
<Target Name="Verify"><WriteLinesToFile File="%2" Lines="EXEHARBOR_MSBUILD:15" Overwrite="true" /></Target>
</Project>)xml").arg(toolset,windowsEntry(prefix,marker).toHtmlEscaped()).toUtf8());
    QJsonArray products;
    QJsonObject hashes;
    QStringList entries;
    for (const auto &arch : {QStringLiteral("x86"),QStringLiteral("x64")}) {
        for (const auto &item : productsByArch[arch].toArray()) {
            const auto registration=command(wine,{probe,"--registered-product-id",item.toString()},10000,env);
            if (registration.exitCode!=0 || registration.timedOut)
                return unverified("msi_registration_"+arch);
            products.append(item);
        }
        const auto view=arch=="x86"?QStringLiteral("/reg:32"):QStringLiteral("/reg:64");
        const auto registry=command(wine,{"reg","query",QStringLiteral(R"(HKLM\SOFTWARE\Microsoft\MSBuild\ToolsVersions\)")+toolset,
            "/v","MSBuildToolsPath",view},10000,env);
        static const QRegularExpression path(R"rx((?:^|\n)[ \t]*MSBuildToolsPath[ \t]+REG_SZ[ \t]+C:\\([^\r\n]+)[ \t\r]*(?:\n|$))rx",
                                              QRegularExpression::CaseInsensitiveOption);
        const auto folder=path.match(QString::fromLocal8Bit(registry.output)).captured(1).trimmed().replace('\\','/');
        if (registry.exitCode!=0 || registry.timedOut || folder.isEmpty())
            return unverified("msbuild_registry_"+arch);
        auto file=drive;
        const auto parts=(folder+"/MSBuild.exe").split('/',QString::SkipEmptyParts);
        for (const auto &part : parts) {
            QString match;
            for (const auto &candidate : QDir(file).entryList(QDir::AllEntries|QDir::NoDotAndDotDot|QDir::NoSymLinks)) {
                if (candidate.compare(part,Qt::CaseInsensitive)!=0)
                    continue;
                if (!match.isEmpty())
                    return unverified("msbuild_entry_"+arch);
                match=candidate;
            }
            if (match.isEmpty())
                return unverified("msbuild_entry_"+arch);
            file+='/'+match;
        }
        const QFileInfo entry(file);
        if (!containedPath(file,drive) || entry.canonicalFilePath()!=file || !entry.isFile()
                || entry.size()<=0 || entry.size()>64*1024*1024)
            return unverified("msbuild_entry_"+arch);
        const auto program=windowsEntry(prefix,file);
        const auto reported=command(wine,{program,"/nologo","/version"},20000,env);
        const auto buildVersion=QString::fromUtf8(reported.output).trimmed();
        if (reported.exitCode!=0 || reported.timedOut || (buildVersion!=version && buildVersion!=version+".0"))
            return unverified("msbuild_version_"+arch);
        if (QFileInfo::exists(marker) && !QFile::remove(marker))
            return unverified("project_cleanup");
        const auto build=command(wine,{program,windowsEntry(prefix,project),"/t:Verify","/nologo","/v:q","/nr:false"},30000,env);
        QFile output(marker);
        if (build.exitCode!=0 || build.timedOut || !output.open(QIODevice::ReadOnly)
                || output.read(128).trimmed()!="EXEHARBOR_MSBUILD:15")
            return unverified("build_result_"+arch);
        hashes[arch]=sha256(file);
        entries.append(QDir(prefix).relativeFilePath(file));
    }
    if (entries.first()==entries.last())
        return unverified("distinct_entries");
    return {{"mode","component_registry"},{"product_code",bundle["product_code"]},{"product_name",bundle["product_name"]},
            {"declared_entry_scan",true},{"installed_files",jsonArray(entries)},
            {"msbuild_tools",QJsonObject{{"version",version},{"products",products},{"entry_sha256",hashes}}}};
}

// A registered MSI can retain Wine's preinstalled copy of a versioned system DLL.
// Recover only a publisher file bound to the original package and the selected Wine build.
QJsonObject repairBundledRuntimeFile(const QString &installerSha,const QString &prefix,const QString &arch,const QProcessEnvironment &env)
{
    const auto profile=bundledRuntimeFile(installerSha);
    if (profile.isEmpty()) return {};
    const auto runtime=wineRuntimeDirectory(prefix);
    if (runtime.isEmpty()) return {};
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return {};
    const auto target=drive+'/'+value(profile,"destination");
    const auto cabinet=drive+'/'+value(profile,"cabinet");
    if (!containedPath(target,drive) || QFileInfo(target).canonicalFilePath()!=target
            || !QFileInfo(target).isFile() || QFileInfo(target).size()>128*1024*1024) return {};
    const auto previous=sha256(target);
    if (previous==value(profile,"sha256")) return {};
    const auto builtin=runtime+'/'+wineRuntimeLibrary()+'/'+value(profile,"wine_machine")+'/'+QFileInfo(target).fileName();
    QFile reference(builtin);
    if (!reference.open(QIODevice::ReadOnly) || !reference.peek(512).contains("Wine builtin DLL")
            || reference.size()!=QFileInfo(target).size() || sha256(builtin)!=previous) return {};
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty() || command(wineTool("wine",prefix),{probe,"--registered-product",
            value(profile,"product_code"),value(profile,"product_name")},5000,env).exitCode!=0)
        return {};
    if (!containedPath(cabinet,drive) || QFileInfo(cabinet).canonicalFilePath()!=cabinet
            || !QFileInfo(cabinet).isFile() || QFileInfo(cabinet).size()>128*1024*1024
            || sha256(cabinet)!=value(profile,"cabinet_sha256"))
        throw Error(QStringLiteral("运行库已登记，但原安装器缓存的 CAB 缺失或摘要不符。"));
    const auto bytes=jsonInt(profile["bytes"]);
    QTemporaryFile extracted;
    if (bytes<=0 || bytes>32*1024*1024 || !readCabinet({"-q","-p","-F",value(profile,"member"),cabinet},extracted,bytes)
            || extracted.size()!=bytes || sha256(extracted.fileName())!=value(profile,"sha256") || !extracted.seek(0))
        throw Error(QStringLiteral("原安装包中的运行库文件未通过完整性核验。"));
    const auto data=extracted.readAll();
    QSaveFile replace(target);
    replace.setDirectWriteFallback(false);
    if (data.size()!=bytes || !replace.open(QIODevice::WriteOnly) || replace.write(data)!=bytes
            || QFileInfo(target).canonicalFilePath()!=target || sha256(target)!=previous || !replace.commit())
        throw Error(QStringLiteral("无法在当前 Wine 前缀内还原经核验的运行库文件。"));
    return {{"reason","msi_builtin_payload_conflict"},{"file",QFileInfo(target).fileName()},
            {"previous_sha256",previous},{"installed_sha256",profile["sha256"]},{"product_code",profile["product_code"]}};
}

// Burn stores its chain manifest as file 0 in its first cabinet. Never execute the bundle to read it.
QJsonObject burnComponentChain(QIODevice &manifest,const QString &processor,const QByteArray &bundleLog)
{
    const QString log=decodeAutoText(bundleLog);
    static const QRegularExpression omittedPackage(
        R"(\bi201: Planned package: ([A-Za-z0-9_.-]{1,128}), state: Absent, default requested: Absent, ba requested: Absent, execute: None,)");
    QSet<QString> omitted;
    for (auto matches=omittedPackage.globalMatch(log);matches.hasNext();)
        omitted.insert(matches.next().captured(1));
    QXmlStreamReader xml(&manifest);
    QString code,name;
    QStringList products,excluded;
    QSet<QString> processorVariables;
    if (!xml.readNextStartElement() || xml.name()!=QLatin1String("BurnManifest"))
        return {};
    while (!xml.atEnd()) {
        xml.readNext();
        if (xml.isDTD())
            return {};
        if (!xml.isStartElement())
            continue;
        const auto tag=xml.name();
        const auto fields=xml.attributes();
        if (tag==QLatin1String("RegistrySearch") && fields.value("Root")==QLatin1String("HKLM")
                && fields.value("Key").compare(QLatin1String("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"),Qt::CaseInsensitive)==0
                && fields.value("Value").compare(QLatin1String("PROCESSOR_ARCHITECTURE"),Qt::CaseInsensitive)==0
                && fields.value("Type")==QLatin1String("value") && fields.value("Condition").isEmpty())
            processorVariables.insert(fields.value("Variable").toString());
        else if (tag==QLatin1String("Registration"))
            code=fields.value("Id").toString();
        else if (tag==QLatin1String("Arp"))
            name=fields.value("DisplayName").toString();
        else if (tag==QLatin1String("Chain")) {
            while (xml.readNextStartElement()) {
                if (xml.name()!=QLatin1String("MsiPackage"))
                    return {};
                const auto package=xml.attributes();
                const auto id=package.value("ProductCode").toString();
                if (id.size()!=38 || products.size()+excluded.size()>=32 || products.contains(id) || excluded.contains(id))
                    return {};
                static const QRegularExpression exactProcessor(
                    R"burn(^([A-Za-z_][A-Za-z0-9_]{0,79})\s*=\s*"(ARM64|AMD64|x86)"$)burn");
                const auto match=exactProcessor.match(package.value("InstallCondition").trimmed().toString());
                if (QStringList{"AMD64","ARM64","x86"}.contains(processor,Qt::CaseInsensitive)
                        && omitted.contains(package.value("Id").toString())
                        && match.hasMatch() && processorVariables.contains(match.captured(1))
                        && match.captured(2).compare(processor,Qt::CaseInsensitive)!=0)
                    excluded.append(id);
                else
                    products.append(id);
                // RelatedPackage describes upgrade relationships inside this MSI.
                xml.skipCurrentElement();
            }
        }
    }
    if (xml.hasError() || name.isEmpty() || name.size()>250 || products.isEmpty())
        return {};
    if (code.isEmpty() && products.size()==1)
        code=products.first();
    return {{"product_code",code},{"product_name",name},{"products",jsonArray(products)},{"architecture_exclusions",jsonArray(excluded)}};
}

QJsonObject inspectInstallerComponent(const QString &source,const QString &installer,const QString &arch,
                                      const QProcessEnvironment &environment,const QString &sourceSha,const QByteArray &bundleLog)
{
    const auto prefix=environment.value("WINEPREFIX");
    if (const auto host=nativeMessagingContract(sourceSha); !host.isEmpty())
        return host["installer"]==installer?inspectNativeMessagingHost(sourceSha,environment)
            :QJsonObject{{"reason","native_messaging_registration_unverified"}};
    if (!vulkanContract(sourceSha).isEmpty()) return inspectVulkanRuntime(sourceSha,environment);
    const auto shell=shellExtensionContract(sourceSha);
    if (!shell.isEmpty()) {
        const auto expected=shell["installer"].toString("nsis");
        return installer==expected?inspectShellExtension(sourceSha,environment):QJsonObject{{"reason","component_evidence_missing"}};
    }
    if (!winMergeContract(sourceSha).isEmpty())
        return installer=="inno"?inspectWinMergePlugin(sourceSha,environment):QJsonObject{{"reason","component_evidence_missing"}};
    if (!codecContract(sourceSha).isEmpty()) {
        const auto verified=installer=="inno"?inspectCodec(sourceSha,environment):QJsonObject{};
        return verified.isEmpty()?QJsonObject{{"reason","component_evidence_missing"}}:verified;
    }
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return {};
    const auto wine=wineTool("wine",prefix);
    const auto inspect=[&](const QString &operation,const QString &argument) {
        const auto report=command(wine,{probe,operation,argument},15000,environment);
        const auto evidence=QJsonDocument::fromJson(report.output).object();
        return report.exitCode==0 && componentProof(evidence)?evidence:QJsonObject{};
    };
    if (installer=="msi") {
        const auto path=command(wine,{"winepath.exe","-w",source},5000,environment);
        if (path.exitCode!=0 || path.output.trimmed().isEmpty())
            return {};
        return inspect("--installed-msi-component",QString::fromUtf8(path.output).trimmed());
    }
    if (installer=="manifest-exe") {
        const auto payload=bundledComponentMsi(sourceSha);
        if (payload.isEmpty())
            return {};
        QTemporaryFile metadata(prefix+"/drive_c/windows/temp/exeharbor-msi-XXXXXX.msi");
        if (!readCabinet({"-q","-p","-F",value(payload,"member"),source},metadata,32*1024*1024)
                || sha256(metadata.fileName())!=value(payload,"sha256"))
            return {};
        return inspect("--installed-msi-component",windowsEntry(prefix,metadata.fileName()));
    }
    if (installer=="iexpress" || installer=="cabinet-setup") {
        QTemporaryFile listing;
        if (!readCabinet({"-l",source},listing,64*1024))
            return {};
        QString package;
        static const QRegularExpression member(QStringLiteral(R"(^[a-zA-Z0-9_. -]{1,120}\.(msi|cab|cat)$)"),
                                                QRegularExpression::CaseInsensitiveOption);
        for (const auto &line : listing.readAll().split('\n')) {
            const auto columns=line.split('|');
            if (columns.size()!=3 || columns[0].trimmed().isEmpty() || !std::isdigit(static_cast<unsigned char>(columns[0].trimmed()[0])))
                continue;
            const auto file=QString::fromLatin1(columns[2]).trimmed();
            const auto match=member.match(file);
            if (!match.hasMatch())
                return {};
            if (match.captured(1).compare("msi",Qt::CaseInsensitive)==0) {
                if (!package.isEmpty())
                    return {};
                package=file;
            }
        }
        QTemporaryFile metadata(prefix+"/drive_c/windows/temp/exeharbor-msi-XXXXXX.msi");
        if (package.isEmpty() || !readCabinet({"-q","-p","-F",package,source},metadata,32*1024*1024))
            return {};
        return inspect("--installed-msi-component",windowsEntry(prefix,metadata.fileName()));
    }
    if (installer!="wix")
        return {};
    QTemporaryFile manifest;
    if (!readCabinet({"-q","-p","-F","0",source},manifest,2*1024*1024))
        return {};
    const auto development=burnDevelopmentBundle(manifest);
    if (development["readiness_hint"]=="framework_sdk")
        return inspectFrameworkSdk(development,wine,probe,environment);
    if (development["readiness_hint"]=="msbuild_tools")
        return inspectMsbuildTools(development,wine,probe,environment);
    if (!manifest.seek(0))
        return {};
    const auto query=command(wine,{"reg","query",R"(HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment)",
                                  "/v","PROCESSOR_ARCHITECTURE"},5000,environment);
    static const QRegularExpression processorValue(
        R"((?:^|\n)[ \t]*PROCESSOR_ARCHITECTURE[ \t]+REG_SZ[ \t]+(AMD64|ARM64|x86)[ \t\r]*(?:\n|$))",
        QRegularExpression::CaseInsensitiveOption);
    const auto processor=query.exitCode==0?processorValue.match(QString::fromUtf8(query.output)).captured(1):QString{};
    auto proof=burnComponentChain(manifest,processor,bundleLog);
    const auto products=strings(proof["products"].toArray());
    QStringList files;
    int keys=0,registryFiles=0,payload=0;
    bool complete=!products.isEmpty();
    for (const auto &product : products) {
        const auto item=inspect("--installed-msi-product",product);
        if (value(item,"product_code").compare(product,Qt::CaseInsensitive)!=0)
            return {};
        files.append(strings(item["installed_files"].toArray()));
        complete=complete && targetProof(DetectComponent,item);
        keys+=item["verified_key_files"].toInt();
        registryFiles+=item["verified_registry_files"].toInt();
        payload+=item["verified_payload_files"].toInt();
    }
    files.removeDuplicates();
    files.sort();
    proof["mode"]="component_registry";
    proof["declared_entry_scan"]=!products.isEmpty();
    if (complete) {
        proof["verified_product_count"]=products.size();
        proof["verified_key_files"]=keys;
        if (registryFiles) proof["verified_registry_files"]=registryFiles;
        proof["verified_payload_files"]=payload;
    }
    proof["installed_files"]=jsonArray(files);
    return componentProof(proof)?proof:QJsonObject{};
}

} // namespace ExeHarbor
