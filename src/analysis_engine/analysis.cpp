#include "analysis_internal.h"
#include "office_c2r.h"
#include "pluginhost.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QVersionNumber>
#include <algorithm>
#include <cstring>

namespace ExeHarbor {

QJsonObject dependency(const QString &name, const QString &source, const QString &command,
                       const QString &reason, const QString &kind, bool required)
{
    return {{"name",name},{"source",source},{"install_cmd",command},{"reason",reason},
            {"kind",kind},{"required",required},{"version",QString{}},
            {"silent_args",source == "winetricks" ? QStringLiteral("-q") : QString{}}};
}

void addHint(QJsonObject &plan, const QString &name, const QString &reason, const QString &kind)
{
    auto deps = plan["dependencies"].toArray();
    for (const auto &item : deps)
        if (value(item.toObject(), "name").compare(name, Qt::CaseInsensitive) == 0)
            return;
    deps.append(dependency(name, "manual", {}, reason, kind, false));
    plan.insert("dependencies", deps);
    plan.insert("needs_manual", true);
}

static QJsonObject managedInstallerFramework(const QString &source,const QString &hash,const QString &installer)
{
    const auto profile=reviewedManagedInstaller(hash);
    if (value(profile,"installer")!=installer || profile.isEmpty()) return {};
    const auto member=value(profile,"entry");
    const auto entryDigest=value(profile,"entry_sha256");
    const auto configDigest=value(profile,"configuration_sha256");
    static const QRegularExpression pathPattern(QStringLiteral(R"(\A(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+\.exe\z)"));
    if (!pathPattern.match(member).hasMatch() || member.split('/').contains("..")
            || !isSha(entryDigest) || !isSha(configDigest) || QStandardPaths::findExecutable("7z").isEmpty())
        return {};
    QTemporaryDir workspace;
    if (!workspace.isValid()) return {};
    const auto package=workspace.filePath("installer.exe");
    try {
        if (!QFile::copy(source,package) || sha256(package)!=hash) return {};
        const auto config=command("7z",{"x","-so","-spd","--",package,member+".config"},20000);
        if (config.timedOut || config.exitCode!=0 || config.output.size()>64*1024
                || digest(config.output)!=configDigest)
            return {};
        const auto version=declaredClassicFramework(config.output);
        if (version.isEmpty()) return {};
        const auto entry=command("7z",{"x","-so","-spd","--",package,member},20000);
        if (entry.timedOut || entry.exitCode!=0 || entry.output.size()>16*1024*1024 || digest(entry.output)!=entryDigest)
            return {};
        const auto entryPath=workspace.filePath("product.exe");
        writeFile(entryPath,entry.output);
        if (!isManagedExecutable(entryPath)) return {};
        return {{"framework_version",version},{"entry_sha256",entryDigest},{"configuration_sha256",configDigest}};
    } catch (const Error &) {
        return {};
    }
}

struct InnerPayloadInfo {
    QString arch;
    QString framework;
    QStringList markers;
    QStringList bundledFonts;
};

static InnerPayloadInfo inspectInnerPayload(const QString &path, const QString &installer,
                                            const QString &currentArch, const QString &currentRuntime)
{
    InnerPayloadInfo info{currentArch, currentRuntime, {}, {}};
    static const QSet<QString> inspectableInstallers{
        "nsis", "inno", "inno-vscode", "msi", "wix", "burn", "squirrel", "7z-sfx", "sfx-wrapper",
        "mozilla-sfx", "winrar-sfx", "autohotkey-setup", "bandizip-setup", "sumatrapdf-installer",
        "manifest-exe", "7zip", "cabinet-setup"
    };
    const bool isContainer = inspectableInstallers.contains(installer) || path.endsWith(".msi", Qt::CaseInsensitive);
    const bool genericRuntime = currentRuntime.isEmpty() || currentRuntime == "unknown"
        || currentRuntime == "Win32/C++" || currentRuntime == QStringLiteral("Win32 安装器");
    if (!isContainer && !genericRuntime)
        return info;

    QString listing;
    if (isContainer) {
        const auto sevenZip = QStandardPaths::findExecutable(QStringLiteral("7z"));
        if (!sevenZip.isEmpty()) {
            const auto listed = command(sevenZip, {QStringLiteral("l"), QStringLiteral("-ba"), path}, 6000);
            if (!listed.timedOut && listed.exitCode == 0) {
                listing = QString::fromUtf8(listed.output).toLower();
                static const QRegularExpression fontEntryRx(QStringLiteral(R"(([^/\r\n\\]+\.(?:ttf|ttc|otf))\b)"));
                auto it = fontEntryRx.globalMatch(listing);
                while (it.hasNext()) {
                    const auto fname = it.next().captured(1).trimmed();
                    if (!fname.isEmpty() && !info.bundledFonts.contains(fname))
                        info.bundledFonts.append(fname);
                }
                info.bundledFonts.sort();
            }
        }
    }

    QByteArray rawHead;
    QFile file(path);
    if (file.open(QIODevice::ReadOnly))
        rawHead = file.read(2 * 1024 * 1024);

    QByteArray u16Stripped;
    u16Stripped.reserve(rawHead.size() / 2);
    for (qsizetype i = 0; i < rawHead.size(); i += 2)
        u16Stripped.append(rawHead.at(i));

    const QString full = listing + '\n'
        + QString::fromLatin1(rawHead.constData(), rawHead.size()).toLower() + '\n'
        + QString::fromLatin1(u16Stripped.constData(), u16Stripped.size()).toLower();

    // MSI/WiX architecture detection when PE header is absent.
    if ((installer == "msi" || installer == "wix" || path.endsWith(".msi", Qt::CaseInsensitive))
            && (info.arch.isEmpty() || info.arch == "unknown")) {
        if (full.contains("x64;") || full.contains("amd64;"))
            info.arch = QStringLiteral("x64");
        else if (full.contains("intel;"))
            info.arch = QStringLiteral("x86");
    }

    // Mozilla 7-Zip SFX (Firefox/Thunderbird): outer stub is 32-bit, inspect inner core executable PE header for real arch.
    if (installer == "mozilla-sfx") {
        const auto sevenZip = QStandardPaths::findExecutable(QStringLiteral("7z"));
        if (!sevenZip.isEmpty()) {
            for (const QString &member : {QStringLiteral("core/firefox.exe"), QStringLiteral("core/thunderbird.exe")}) {
                if (!listing.contains(member))
                    continue;
                const auto extracted = command(sevenZip, {QStringLiteral("e"), QStringLiteral("-so"), path, member}, 10000);
                if (!extracted.timedOut && extracted.exitCode == 0 && extracted.output.size() >= 256
                        && extracted.output.startsWith("MZ")) {
                    const quint32 peOff = qFromLittleEndian<quint32>(
                        reinterpret_cast<const uchar *>(extracted.output.constData() + 0x3c));
                    if (peOff + 6 <= quint32(extracted.output.size())
                            && extracted.output.mid(peOff, 4) == QByteArray("PE\0\0", 4)) {
                        const quint16 mach = qFromLittleEndian<quint16>(
                            reinterpret_cast<const uchar *>(extracted.output.constData() + peOff + 4));
                        if (mach == 0x8664) {
                            info.arch = QStringLiteral("x64");
                            info.markers.append(member + QStringLiteral(":x64"));
                            break;
                        } else if (mach == 0x014c) {
                            info.arch = QStringLiteral("x86");
                            info.markers.append(member + QStringLiteral(":x86"));
                            break;
                        }
                    }
                }
            }
        }
    }

    // Strict unambiguous inner framework markers only (avoid short 2-3 char false positives).
    if (genericRuntime) {
        if (full.contains("webview2loader.dll") || full.contains("msedgewebview2.exe")
                || full.contains("nsis_tauri_utils") || full.contains("microsoftedgewebview2setup")) {
            info.framework = QStringLiteral("WebView2/Tauri");
            info.markers.append(full.contains("nsis_tauri_utils")
                                    ? QStringLiteral("nsis_tauri_utils")
                                    : QStringLiteral("webview2loader.dll"));
        } else if (listing.contains("app.asar") || full.contains("electron.exe")
                || full.contains("libcef.dll") || full.contains("chrome_elf.dll")) {
            info.framework = QStringLiteral("Electron/CEF");
            info.markers.append(QStringLiteral("electron/cef"));
        } else if (full.contains("qt6core.dll") || full.contains("qt6widgets.dll")) {
            info.framework = QStringLiteral("Qt6");
            info.markers.append(QStringLiteral("qt6core.dll"));
        } else if (full.contains("qt5core.dll") || full.contains("qt5widgets.dll")) {
            info.framework = QStringLiteral("Qt5");
            info.markers.append(QStringLiteral("qt5core.dll"));
        } else if (full.contains("coreclr.dll") || full.contains(".runtimeconfig.json")
                || full.contains("hostfxr.dll")) {
            info.framework = QStringLiteral(".NET (Core/5+)");
            info.markers.append(QStringLiteral("coreclr/hostfxr"));
        } else if (full.contains("mscoree.dll") || full.contains("system.windows.forms")
                || full.contains("presentationframework")) {
            info.framework = QStringLiteral(".NET Framework");
            info.markers.append(QStringLiteral("mscoree/netfx"));
        } else if (full.contains("jvm.dll") || full.contains("javaw.exe") || listing.contains(".jar")) {
            info.framework = QStringLiteral("Java");
            info.markers.append(QStringLiteral("java"));
        } else if (listing.contains("python3") && listing.contains(".pyd")) {
            info.framework = QStringLiteral("Python");
            info.markers.append(QStringLiteral("python"));
        } else if (listing.contains("wxmsw") || listing.contains("wxbase")) {
            info.framework = QStringLiteral("wxWidgets");
            info.markers.append(QStringLiteral("wxwidgets"));
        } else if (full.contains("libgtk-3") || full.contains("libgtk-4")) {
            info.framework = QStringLiteral("GTK");
            info.markers.append(QStringLiteral("gtk"));
        } else if (full.contains("msvbvm60.dll")) {
            info.framework = QStringLiteral("VB6");
            info.markers.append(QStringLiteral("msvbvm60.dll"));
        }
    }
    info.markers.removeDuplicates();
    info.markers.sort();
    return info;
}

Analysis analyze(const Paths &paths, const QString &source, bool enriched, bool useModel)
{
    const QString path = absolutePath(source);
    const Image image(path);
    const auto hash = sha256(path);
    const auto suffix = QFileInfo(path).suffix().toLower();
    const auto name = QFileInfo(path).completeBaseName();
    auto slug = name.toLower();
    slug.replace(QRegularExpression("[^a-z0-9._-]+"), "-");
    slug.remove(QRegularExpression("^[._-]+|[._-]+$"));
    if (slug.isEmpty())
        slug = "app";

    auto archive = QHash<QString,QString>{{"zip","zip"},{"7z","7z"},{"rar","rar"},{"gz","gz"},{"tgz","gz"},{"tar","tar"},{"xz","xz"},{"txz","xz"},{"bz2","bzip2"},{"tbz2","bzip2"}}.value(suffix);
    for (const auto &magic : QList<QPair<QByteArray,QString>>{{"504b0304","zip"},{"377abcaf271c","7z"},
            {"526172211a07","rar"},{"1f8b","gzip"},{"fd377a585a00","xz"},{"425a68","bzip2"}}) {
        const auto bytes = QByteArray::fromHex(magic.first);
        if (image.slice(0, bytes.size()) == bytes)
            archive = magic.second;
    }
    const auto nt = image.header();
    const bool pe = nt && archive.isEmpty();
    if (!pe && archive.isEmpty() && !(suffix == "msi" && image.slice(0, 8) == oleMagic()))
        throw Error(QStringLiteral("无法识别的文件类型（仅支持 PE / MSI / 常见压缩包）。"));

    QJsonArray deps, notes, evidence, sectionsJson;
    QString arch = "unknown", subsystem = "unknown", runtime = "unknown";
    QStringList libraries, delayedLibraries, runtimeLibraries, signatures, sectionNames;
    QJsonObject structure{{"sha256",hash}};
    QJsonObject binary;
    QJsonObject portableDistribution;
    bool importsComplete = false;
    bool obsModule=false;
    const auto blob=pe ? featureStrings(image) : QString{};
    const bool squirrelBundle=pe && embeddedSquirrelInstaller(image);
    if (squirrelBundle)
        evidence.append("installer:squirrel-embedded-bundle");
    QString installer = squirrelBundle ? QStringLiteral("squirrel")
                      : pe && sevenZipInstaller(image) ? QStringLiteral("7zip")
                      : archive.isEmpty() ? installerType(suffix,blob) : archive;
    if (pe && installer=="none" && taggedOmahaInstaller(image)) {
        installer=QStringLiteral("omaha");
        evidence.append("installer:omaha-certificate-tag");
    }
    if (pe) {
        const auto option = nt + 24;
        const auto optionSize = image.number<quint16>(nt + 20);
        const auto magic = image.number<quint16>(option);
        const bool plus = magic == 0x20b;
        const quint64 directory = option + (plus ? 112 : 96);
        if ((!plus && magic != 0x10b) || optionSize < (plus ? 112 : 96) || !image.has(option, optionSize))
            throw Error(QStringLiteral("PE 可选头不完整。"));
        const auto dataDirectory = [&](int index) -> quint32 {
            return directory + (index + 1) * 8 <= option + optionSize
                && quint32(index) < image.number<quint32>(directory - 4)
                ? image.number<quint32>(directory + index * 8) : 0;
        };
        arch = machine(image.number<quint16>(nt + 4));
        subsystem = QHash<quint16,QString>{{1,"native"},{2,"gui"},{3,"console"},
                                          {9,"windows-ce"},{10,"efi-app"}}
            .value(image.number<quint16>(option + 68), "unknown");
        QVector<Section> sections;
        quint64 sectionEnd=0;
        for (quint16 index = 0; index < image.number<quint16>(nt + 6); ++index) {
            const auto offset = option + optionSize + index * 40;
            if (!image.has(offset, 40))
                break;
            const auto label = image.cString(offset, 8);
            const Section section{image.number<quint32>(offset + 12), image.number<quint32>(offset + 8),
                                  image.number<quint32>(offset + 20), image.number<quint32>(offset + 16)};
            sections.append(section);
            sectionEnd=std::max(sectionEnd,section.offset+section.rawSize);
            sectionNames.append(label.toLower());
            sectionsJson.append(QJsonObject{{"name",label},{"va",double(section.address)},
                {"vsize",double(section.size)},{"raw_size",double(section.rawSize)},{"raw_ptr",double(section.offset)},
                {"characteristics",double(image.number<quint32>(offset+36))},
                {"entropy",image.entropy(section.offset,section.rawSize)}});
        }
        if (installer=="7z-sfx" && embeddedSfxWrapper(image,sectionEnd)) {
            installer="sfx-wrapper";
            if (silentArguments("manifest-exe",hash).isEmpty())
                notes.append(QStringLiteral("7z 载荷位于 PE 节内。需要确认外层安装器的参数或进入交互向导。"));
        } else if (installer=="7z-sfx") {
            portableDistribution=portablePythonArchive(path,image,sectionEnd);
            if (!portableDistribution.isEmpty())
                installer="portable-python-sfx";
        }
        const auto locate = [&](quint64 rva) -> quint64 {
            for (const auto &section : sections)
                if (rva >= section.address && rva - section.address < section.rawSize)
                    return section.offset + (rva - section.address);
            return 0;
        };
        const auto importRva = dataDirectory(1);
        const auto start = locate(importRva);
        const auto delayRva = dataDirectory(13);
        const auto delayStart = locate(delayRva);
        const auto imageBase = plus ? image.number<quint64>(option+24) : image.number<quint32>(option+28);
        bool delayComplete = !delayRva;
        for (int index = 0; delayStart && index < 4096; ++index) {
            const auto descriptor = delayStart + index * 32;
            if (!image.has(descriptor,32))
                break;
            const auto address = image.number<quint32>(descriptor+4);
            if (!address) {
                delayComplete = image.slice(descriptor,32) == QByteArray(32,'\0');
                break;
            }
            const bool relative = image.number<quint32>(descriptor) & 1;
            if (!relative && address < imageBase)
                break;
            const auto offset = locate(relative ? address : address-imageBase);
            const auto name = offset ? image.cString(offset).toLower() : QString{};
            if (name.isEmpty())
                break;
            delayedLibraries.append(name);
        }
        importsComplete = !importRva && delayComplete;
        const int stride = plus ? 8 : 4;
        const quint64 ordinal = quint64(1) << (plus ? 63 : 31);
        QMap<QString,QStringList> importedFunctions;
        for (int index = 0; start && index < 4096; ++index) {
            const auto descriptor = start + index * 20;
            if (!image.has(descriptor, 20))
                break;
            const auto nameOffset = locate(image.number<quint32>(descriptor + 12));
            const auto library = nameOffset ? image.cString(nameOffset).toLower() : QString{};
            if (library.isEmpty()) {
                importsComplete = delayComplete && image.slice(descriptor,20) == QByteArray(20,'\0');
                break;
            }
            libraries.append(library);
            auto thunk = image.number<quint32>(descriptor);
            if (!thunk)
                thunk = image.number<quint32>(descriptor + 16);
            const auto pointers = locate(thunk);
            if (!pointers)
                continue;
            auto &functions=importedFunctions[library];
            for (int function = 0; function < 2048; ++function) {
                const auto offset = pointers + stride * function;
                const quint64 reference = plus ? image.number<quint64>(offset) : image.number<quint32>(offset);
                if (!reference)
                    break;
                const quint64 hint = locate(reference & 0x7fffffff);
                const QString label = reference & ordinal
                    ? "#" + QString::number(reference & 0xffff)
                    : hint ? image.cString(hint + 2) : QString{};
                functions.append(label);
                signatures.append(library + '!' + label.toLower());
            }
        }
        libraries.removeDuplicates();
        libraries.sort();
        delayedLibraries.removeDuplicates();
        delayedLibraries.sort();
        runtimeLibraries = libraries;
        if (delayComplete) {
            runtimeLibraries.append(delayedLibraries);
            runtimeLibraries.removeDuplicates();
        }
        if ((image.number<quint16>(nt+22)&0x2000) && runtimeLibraries.contains("obs.dll")) {
            const auto exports=locate(dataDirectory(0));
            if (exports && image.has(exports,40)) {
                const auto count=image.number<quint32>(exports+24);
                const auto names=locate(image.number<quint32>(exports+32));
                if (names && count<=8192 && image.has(names,quint64(count)*4)) {
                    QSet<QString> needed{"obs_module_load","obs_module_ver","obs_module_set_pointer"};
                    for (quint32 index=0;index<count && !needed.isEmpty();++index)
                        needed.remove(image.cString(locate(image.number<quint32>(names+quint64(index)*4)),64));
                    obsModule=needed.isEmpty();
                }
            }
        }
        signatures.removeDuplicates();
        signatures.sort();
        sectionNames.sort();
        runtime = framework(dataDirectory(14), runtimeLibraries, blob, deps, notes);
        if (squirrelBundle && blob.contains("failed to install the .net framework")
                && blob.contains("try installing .net 4.5 or higher manually")) {
            evidence.append("installer:squirrel-classic-framework");
            if (!std::any_of(deps.begin(),deps.end(),[](const QJsonValue &item) {
                    return item.toObject()["name"]=="dotnet48";
                }))
                deps.append(dependency("dotnet48","winetricks","dotnet48",
                    QStringLiteral("Squirrel 引导程序明确要求经典 .NET Framework 4.5 或更高"),"runtime",true));
        }
        if (runtime == "Win32/C++" && runtimeLibraries.isEmpty()
                && QStringList{"nsis","inno","installshield","msi","wix","omaha"}.contains(installer))
            runtime = QStringLiteral("Win32 安装器");
        for (const auto &verb : runtimeHints(runtimeLibraries)) {
            const auto rule = std::find_if(std::begin(runtimeRules()), std::end(runtimeRules()),
                                           [&](const auto &entry) { return verb == entry.verb; });
            deps.append(dependency(verb, "winetricks", "winetricks -q " + verb, rule->description, "runtime", true));
        }
        if (runtimeLibraries.contains("webview2loader.dll") || blob.contains("webview2")) {
            deps.append(dependency("Microsoft Edge WebView2 Runtime","manual",{},QStringLiteral("需手动安装"),"runtime",false));
            if (runtime == "Win32/C++" || runtime == "Win32 安装器")
                runtime = blob.contains("tauri") ? QStringLiteral("WebView2/Tauri") : QStringLiteral("WebView2");
        } else if (runtime == "Win32/C++" || runtime == "Win32 安装器") {
            if (runtimeLibraries.contains("libcef.dll") || blob.contains("app.asar") || blob.contains("electron"))
                runtime = QStringLiteral("Electron/CEF");
            else if (runtimeLibraries.contains("qt6core.dll") || runtimeLibraries.contains("qt5core.dll"))
                runtime = QStringLiteral("Qt");
            else if (runtimeLibraries.contains("jvm.dll") || blob.contains("javaw.exe"))
                runtime = QStringLiteral("Java");
        }
        structure = {{"machine",arch},{"subsystem",subsystem},{"pe32_plus",plus},{"dotnet",bool(dataDirectory(14))},
                     {"resources",bool(dataDirectory(2))},{"sections",jsonArray(sectionNames)},{"imports",jsonArray(signatures)},
                     {"framework",runtime},{"installer",installer},{"dep_profile",QString{}}};
        QJsonObject importsJson;
        for (auto it=importedFunctions.begin();it!=importedFunctions.end();++it) {
            it.value().sort();
            importsJson.insert(it.key(),jsonArray(it.value()));
        }
        const auto overlayOffset=sectionEnd && sectionEnd<image.size() ? sectionEnd : 0;
        const auto overlaySize=overlayOffset ? image.size()-overlayOffset : 0;
        const auto timestamp=double(image.number<quint32>(nt+8));
        const auto entry=double(image.number<quint32>(option+16));
        const bool resources=dataDirectory(2), signature=dataDirectory(4), dotnet=dataDirectory(14);
        const QJsonObject raw{{"path",path},{"sha256",hash},{"size",double(image.size())},{"machine",arch},
            {"subsystem",subsystem},{"timestamp",timestamp},{"characteristics",int(image.number<quint16>(nt+22))},
            {"entry_point_rva",entry},{"image_base",double(plus?image.number<quint64>(option+24):image.number<quint32>(option+28))},
            {"pe32_plus",plus},{"sections",sectionsJson},{"imports",importsJson},{"has_resources",resources},
            {"has_signature",signature},{"is_dotnet",dotnet},{"overlay_offset",double(overlayOffset)},
            {"overlay_size",double(overlaySize)},{"warnings",QJsonArray{}}};
        binary = {{"pe_machine",arch},{"pe_subsystem",subsystem},{"pe_timestamp",timestamp},{"entry_point",entry},
                  {"sections_json",compact(sectionsJson)},{"imports_hash",digest(importsJson)},{"authenticode",int(signature)},
                  {"resources_hash",digest(QJsonObject{{"resources",resources},{"signature",signature},{"overlay",double(overlaySize)}})},
                  {"overlay_json",compact(QJsonObject{{"offset",double(overlayOffset)},{"size",double(overlaySize)}})},
                  {"raw_json",compact(raw)}};
        evidence.append("pe:machine=" + arch + ",subsystem=" + subsystem);
    }
    if (!archive.isEmpty()) {
        structure.insert("archive", archive);
        evidence.append("magic:" + archive);
    }
    const auto innerPayload = inspectInnerPayload(path, installer, arch, runtime);
    if (innerPayload.arch != arch && !innerPayload.arch.isEmpty()) {
        arch = innerPayload.arch;
        evidence.append("payload:arch=" + arch);
    }
    if (innerPayload.framework != runtime && !innerPayload.framework.isEmpty()) {
        runtime = innerPayload.framework;
        evidence.append("payload:framework=" + runtime);
        structure.insert("framework", runtime);
    }
    if (!innerPayload.markers.isEmpty())
        structure.insert("payload_markers", jsonArray(innerPayload.markers));
    auto fontProfile = detectRequiredFonts(path, installer, runtimeLibraries);
    if (!innerPayload.bundledFonts.isEmpty())
        fontProfile.insert("bundled_font_files", jsonArray(innerPayload.bundledFonts));
    const auto detectedFonts = strings(fontProfile["required_fonts"].toArray());
    if (!detectedFonts.isEmpty())
        evidence.append("fonts:required=" + detectedFonts.join(','));
    if (fontProfile["uses_printing"].toBool())
        evidence.append("fonts:printing_api");
    if (!innerPayload.bundledFonts.isEmpty())
        evidence.append("fonts:bundled=" + innerPayload.bundledFonts.join(','));
    const auto detectedInstaller=installer;
    OfficeC2rPackage officeC2r;
    if (pe && installer != QLatin1String("cabinet-setup") && silentArguments("manifest-exe", hash).isEmpty()) {
        officeC2r = detectOfficeC2rPackage(path, blob);
        if (officeC2r.valid) {
            installer = QStringLiteral("office-c2r");
            structure.insert(QStringLiteral("installer"), installer);
            deps = QJsonArray{};
            evidence.append(QStringLiteral("office:product=") + officeC2r.productId);
            evidence.append(QStringLiteral("office:edition=") + officeC2r.edition);
            evidence.append(QStringLiteral("office:lang=") + officeC2r.language);
            if (!officeC2r.build.isEmpty())
                evidence.append(QStringLiteral("office:build=") + officeC2r.build);
            notes.append(bi("已识别 Microsoft Office Click-to-Run 离线安装包（%1，%2 位，语言 %3），将通过独立容器与离线配置静默安装 Word / Excel / PowerPoint。",
                            "Detected Microsoft Office Click-to-Run offline package (%1, %2-bit, language %3); will silently install Word / Excel / PowerPoint into a dedicated container.")
                             .arg(officeC2r.productId, officeC2r.edition, officeC2r.language));
        }
    }
    if (pe && !officeC2r.valid && !silentArguments("manifest-exe",hash).isEmpty()) {
        installer="manifest-exe";
        const auto profile=installerProfiles().value(hash).toObject();
        const auto source=value(profile,"source");
        evidence.append(source=="installer-help"?"installer-help:sha256":
                        source=="publisher-documentation"?"publisher-docs:sha256":
                        source=="verified-embedded-msi"?"installer:verified-embedded-msi-profile":"winget:sha256");
    }
    if (installer != "none")
        evidence.append("installer:" + installer);
    evidence.append("framework:" + runtime);
    const bool extraction = !archive.isEmpty() || installer == "7z-sfx";
    const QString kind = extraction ? "archive" : (installer=="none" || installer=="pyinstaller")?"executable":"installer";
    const bool manual = std::any_of(deps.begin(), deps.end(), [](const auto &entry) {
        return value(entry.toObject(), "source") == "manual";
    });
    auto targetArch=pe && installer=="manifest-exe" ? installerTargetArchitecture(hash,arch) : arch;
    if (installer=="portable-python-sfx")
        targetArch=value(portableDistribution,"arch");
    if (officeC2r.valid)
        targetArch = QStringLiteral("x64");
    if (targetArch!=arch)
        evidence.append("installer:payload-architecture="+targetArch);
    auto targetWindows=installerWindowsVersion(hash,targetArch);
    if (officeC2r.valid)
        targetWindows = QStringLiteral("win10");
    if (targetWindows=="win7") {
        bool needWin10 = (installer=="mozilla-sfx" || installer=="inno-vscode"
                          || installer=="bandizip-setup" || installer=="squirrel"
                          || installer=="autohotkey-setup");
        if (!needWin10 && pe) {
            const auto optOff = nt + 24;
            const quint16 majorOs = image.number<quint16>(optOff + 40);
            const quint16 majorSub = image.number<quint16>(optOff + 48);
            if (majorOs >= 10 || majorSub >= 10)
                needWin10 = true;
        }
        if (!needWin10 && !blob.isEmpty()) {
            // NSIS, among others, declares both Win7 and Win10 compatibility.
            // Do not treat that list as a minimum OS requirement.
            const auto win10Only = [](const auto &data) {
                return data.contains("8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a")
                    && !data.contains("35138b9a-5d96-4fbd-8e2d-a2440225f93a");
            };
            bool hasWin10Guid = win10Only(blob);
            if (!hasWin10Guid && pe && image.size() > 2 * 1024 * 1024) {
                const quint64 tailSize = std::min<quint64>(image.size(), 512 * 1024);
                const auto tail = image.slice(image.size() - tailSize, tailSize).toLower();
                hasWin10Guid = win10Only(tail);
            }
            if (hasWin10Guid
                    || blob.contains("windows 10 or later") || blob.contains("windows 10 or newer")
                    || blob.contains("windows 10 or higher") || blob.contains("requires windows 10")
                    || blob.contains("supported on windows 10") || blob.contains("windows 8 or later")
                    || blob.contains("versionnt >= 1000") || blob.contains("versionnt >= 603"))
                needWin10 = true;
        }
        if (!needWin10 && !pe && suffix == "msi") {
            const auto msiHead = image.slice(0, std::min<quint64>(image.size(), 4 * 1024 * 1024)).toLower();
            if (msiHead.contains("windows 10") || msiHead.contains("versionnt >= 603") || msiHead.contains("versionnt >= 1000")
                    || msiHead.contains("versionnt>=603") || msiHead.contains("versionnt>=1000"))
                needWin10 = true;
        }
        // Modern frameworks (Qt6, Electron/CEF, WebView2/Tauri, .NET Core/5+) dropped Windows 7 support.
        if (!needWin10 && (runtime == "Qt6" || runtime == "Electron/CEF"
                || runtime.startsWith("WebView2") || runtime.startsWith(".NET Core")
                || runtime.startsWith(".NET (Core")))
            needWin10 = true;
        if (needWin10)
            targetWindows=QStringLiteral("win10");
    }
    bool truncatedInstaller = false;
    quint64 expectedInstallerSize = 0;
    if (pe) {
        const auto optOff = nt + 24;
        const quint16 magic = image.number<quint16>(optOff);
        const auto ddOff = optOff + (magic == 0x20b ? 112 : 96);
        const auto certOff = image.number<quint32>(ddOff + 4 * 8);
        const auto certSz = image.number<quint32>(ddOff + 4 * 8 + 4);
        if (certOff > 0 && certSz > 0) {
            const quint64 expectedEnd = quint64(certOff) + quint64(certSz);
            if (image.size() + 65536 < expectedEnd) {
                truncatedInstaller = true;
                expectedInstallerSize = expectedEnd;
                evidence.append(QStringLiteral("integrity:truncated_pe=%1/%2").arg(image.size()).arg(expectedEnd));
                notes.append(QStringLiteral("检测到安装文件下载不完整（实际 %1 MB，签名表预期 %2 MB），请重新下载完整安装包。")
                    .arg(double(image.size()) / (1024.0 * 1024.0), 0, 'f', 1)
                    .arg(double(expectedEnd) / (1024.0 * 1024.0), 0, 'f', 1));
            }
        }
    }
    const bool nsisCrcMismatch = (installer == QLatin1String("nsis") && !truncatedInstaller && detectNsisCrcMismatch(path));
    const bool peChecksumMismatch = (nsisCrcMismatch && pe && detectPeChecksumMismatch(path));
    if (nsisCrcMismatch) {
        evidence.append(QStringLiteral("nsis:crc_mismatch"));
        if (peChecksumMismatch) {
            evidence.append(QStringLiteral("integrity:pe_checksum_mismatch"));
            notes.append(QStringLiteral("检测到安装包 NSIS 内嵌 CRC32 与 PE 校验和均不一致，文件已损坏或传输不完整，请重新获取完整安装包。"));
        } else {
            notes.append(QStringLiteral("检测到 NSIS 安装包内嵌 CRC32 校验与数据段不一致，安装包可能已损坏或不完整。"));
        }
    }
    if (targetWindows!=windowsVersion(targetArch)) evidence.append("installer:minimum-windows="+targetWindows);
    const auto fileMd5 = md5(path);
    const QString effectiveName = officeC2r.valid ? officeC2r.displayName : name;
    QString effectiveSlug = slug;
    if (officeC2r.valid) {
        effectiveSlug = QStringLiteral("office-") + officeC2r.productId.toLower();
        effectiveSlug.replace(QRegularExpression(QStringLiteral("[^a-z0-9._-]+")), QStringLiteral("-"));
        effectiveSlug.remove(QRegularExpression(QStringLiteral("^[._-]+|[._-]+$")));
        if (effectiveSlug.isEmpty())
            effectiveSlug = QStringLiteral("office");
    }
    QJsonObject plan{{"schema_version",1},{"appid",effectiveSlug+'-'+hash.left(8)},{"name",effectiveName},{"sha256",hash},{"md5",fileMd5},
        {"size",double(image.size())},{"source_exe",path},{"win_version",targetWindows},{"arch",targetArch},
        {"kind",kind},{"installer",installer},{"framework",runtime},{"silent_args",silentArguments(installer,hash)},
        {"dependencies",deps},{"imports",jsonArray(libraries)},{"notes",notes},{"evidence",evidence},
        {"confidence",pe ? (libraries.isEmpty() ? .6 : .85) : .4},
        {"backend","rules"},{"installer_rules_revision",InstallerRulesRevision},{"ai_rules_revision",RulesVersion},{"needs_extraction",extraction},{"needs_manual",manual || extraction},
        {"required_fonts",fontProfile["required_fonts"]},{"font_profile",fontProfile}};
    if (officeC2r.valid)
        plan.insert(QStringLiteral("office_c2r"), officeC2r.toJson());
    if (nsisCrcMismatch)
        plan["nsis_crc_mismatch"] = true;
    if (peChecksumMismatch)
        plan["pe_checksum_mismatch"] = true;
    if (truncatedInstaller) {
        plan["truncated_installer"] = true;
        plan["expected_size"] = double(expectedInstallerSize);
    }
    if (installer=="portable-python-sfx")
        plan["portable_distribution"]=portableDistribution;
    if (pe && kind == QLatin1String("executable") && (installer == QLatin1String("none") || installer == QLatin1String("pyinstaller"))) {
        const QString parentCanon = QFileInfo(path).canonicalPath();
        auto isGenericRoot = [](const QString &dir) -> bool {
            if (dir.isEmpty() || dir == QLatin1String("/") || dir == QLatin1String("/tmp")
                    || dir == QLatin1String("/var/tmp") || dir == QLatin1String("/input"))
                return true;
            QSet<QString> roots;
            auto addRoot = [&](const QString &p) {
                const QString c = QFileInfo(p).canonicalFilePath();
                if (!c.isEmpty()) roots.insert(c);
            };
            const QString home = QDir::homePath();
            addRoot(home);
            addRoot(qEnvironmentVariable("HOME"));
            for (auto loc : {QStandardPaths::DesktopLocation, QStandardPaths::DownloadLocation,
                             QStandardPaths::DocumentsLocation, QStandardPaths::TempLocation,
                             QStandardPaths::HomeLocation})
                addRoot(QStandardPaths::writableLocation(loc));
            for (const auto *sub : {"Desktop", "Downloads", "Documents", "桌面", "下载", "文档"})
                addRoot(home + QLatin1Char('/') + QString::fromUtf8(sub));
            return roots.contains(dir);
        };
        if (!parentCanon.isEmpty() && !QFileInfo(parentCanon).isSymLink() && !isGenericRoot(parentCanon)) {
            QSet<QString> siblingDlls;
            for (const QFileInfo &fi : QDir(parentCanon).entryInfoList(QDir::Files | QDir::Hidden | QDir::NoSymLinks)) {
                if (!fi.isSymLink() && fi.fileName().endsWith(QStringLiteral(".dll"), Qt::CaseInsensitive))
                    siblingDlls.insert(fi.fileName().toLower());
            }
            int matchedSiblingDlls = 0;
            if (!siblingDlls.isEmpty()) {
                QSet<QString> seen;
                for (const QString &dll : libraries + delayedLibraries) {
                    const QString low = dll.toLower();
                    if (!seen.contains(low) && siblingDlls.contains(low)) {
                        seen.insert(low);
                        ++matchedSiblingDlls;
                    }
                }
            }
            if (matchedSiblingDlls > 0) {
                constexpr int MaxBundleFiles = 50000;
                constexpr qint64 MaxBundleBytes = 4LL * 1024 * 1024 * 1024;
                int fileCount = 0;
                qint64 totalBytes = 0;
                bool withinLimits = true;
                QDirIterator bit(parentCanon, QDir::Files | QDir::Hidden | QDir::NoSymLinks, QDirIterator::Subdirectories);
                while (bit.hasNext()) {
                    bit.next();
                    totalBytes += bit.fileInfo().size();
                    if (++fileCount > MaxBundleFiles || totalBytes > MaxBundleBytes) {
                        withinLimits = false;
                        break;
                    }
                }
                if (withinLimits && fileCount > 1) {
                    plan["portable_bundle"] = true;
                    plan["portable_bundle_bytes"] = double(totalBytes);
                    plan["portable_bundle_files"] = fileCount;
                    plan["portable_bundle_sibling_dlls"] = matchedSiblingDlls;
                    evidence.append(QStringLiteral("portable:bundle-dir=%1dlls,%2files").arg(matchedSiblingDlls).arg(fileCount));
                    plan["evidence"] = evidence;
                }
            }
        }
    }
    const auto applicationWindows=installerApplicationWindows(hash);
    if (!applicationWindows.isEmpty())
        plan["application_windows"]=applicationWindows;
    if (const auto declared=managedInstallerFramework(path,hash,detectedInstaller); !declared.isEmpty()) {
        plan["managed_installer_framework"]=declared;
        evidence.append("installer:embedded-managed-config="+value(declared,"framework_version"));
        plan["evidence"]=evidence;
        if (cachedDotnet48())
            addRuntimeRepairs(plan,{"dotnet48"});
    }
    const auto development=installer=="wix"?developmentBundleInstaller(path):QJsonObject{};
    if (const auto host=nativeMessagingContract(hash); !host.isEmpty()) {
        plan["readiness_hint"]="native_messaging_host";
        addRuntimeRepairs(plan,{value(host,"runtime")});
    } else if (!development.isEmpty()) {
        plan["readiness_hint"]=development["readiness_hint"];
        if (cachedDotnet48())
            addRuntimeRepairs(plan,{"dotnet48"});
    } else if (!reviewedObsDirectory(hash).isEmpty() && installer=="inno")
        plan["readiness_hint"]="obs_module";
    else if (!vulkanContract(hash).isEmpty())
        plan["readiness_hint"]="vulkan_runtime";
    else if (!shellExtensionContract(hash).isEmpty())
        plan["readiness_hint"]="shell_extension";
    else if (!winMergeContract(hash).isEmpty())
        plan["readiness_hint"]="winmerge_plugin";
    else if (!codecContract(hash).isEmpty())
        plan["readiness_hint"]="vfw_codec";
    else if (!bundledComponentMsi(hash).isEmpty())
        plan["readiness_hint"]="pinned_component_msi";
    else if (kind=="executable" && (signatures.contains("advapi32.dll!startservicectrldispatcherw")
            || signatures.contains("advapi32.dll!startservicectrldispatchera")))
        plan["readiness_hint"]="pe_service_dispatcher";
    else if (kind=="executable" && subsystem=="console")
        plan["readiness_hint"]="pe_console_subsystem";
    if (installer=="manifest-exe") {
        plan["detected_installer"]=detectedInstaller;
        const auto profile=installerProfiles().value(hash).toObject();
        const auto prerequisite=value(profile,"framework_prerequisite");
        if (profile["source"]=="verified-embedded-msi" && profile["verified_framework_runtime"]=="dotnet48"
                && supportsDotnet48Repair(prerequisite)) {
            addRuntimeRepairs(plan,{"dotnet48"});
            auto notesForPlan=plan["notes"].toArray();
            notesForPlan.append(QStringLiteral("原安装引导器要求 .NET Framework %1，安装前先准备 .NET Framework 4.8。").arg(prerequisite));
            for (const auto &candidate : profile["embedded_installers"].toObject()) {
                const auto omitted=strings(candidate.toObject()["omitted_optional_components"].toArray());
                if (!omitted.isEmpty())
                    notesForPlan.append(QStringLiteral("使用已核验的核心 MSI 时不安装可选组件 %1。").arg(omitted.join("、")));
            }
            plan["notes"]=notesForPlan;
        }
    }
    if (obsModule) plan["module_interface"]="obs_module";
    if (importsComplete)
        plan["delay_imports"] = jsonArray(delayedLibraries);
    if (!pe && suffix == "msi") {
        structure = QJsonObject{{"kind","msi"},{"installer",installer},{"arch",targetArch},
                                {"framework",runtime},{"name",name.toLower()},
                                {"payload_markers",jsonArray(innerPayload.markers)}};
    }
    binary.insert("key_hash", digest(structure));
    for (const auto &key : {"sha256","md5","size","framework","installer","arch","ai_rules_revision"})
        binary.insert(key, plan[key]);
    binary.insert("file_type", kind);
    binary.insert("compression_format",kind=="archive"?installer:QString{});
    binary.insert("path", path);
    Analysis result{plan, binary, runtimeLibraries};
    if (pe && enriched)
        enrich(paths, path, result, useModel);
    return result;
}

QJsonObject inspectDependency(const QString &source, qint64 maximum)
{
    const auto path = absolutePath(source);
    const QFileInfo info(path);
    const auto name = info.fileName();
    const auto kind = info.suffix().toLower();
    static const QRegularExpression invalid(QStringLiteral("[\\\\/:*?\"<>|\\x00-\\x1f\\x7f]"));
    static const QRegularExpression reserved(QStringLiteral("^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])$"),
                                              QRegularExpression::CaseInsensitiveOption);
    if (!info.isFile() || !QStringList{"dll","exe","msi"}.contains(kind) || invalid.match(name).hasMatch()
            || reserved.match(name.section('.',0,0).trimmed()).hasMatch() || (maximum >= 0 && info.size() > maximum))
        throw Error(QStringLiteral("依赖文件、名称或大小无效。"));
    Image image(path);
    QString arch = "unknown";
    QStringList args;
    if (kind == "msi") {
        if (image.slice(0, 8) != oleMagic())
            throw Error(QStringLiteral("文件没有 Windows Installer 所需的复合文档头。"));
        args = QStringList{"/qn","/norestart"};
    } else {
        const auto header = image.header();
        arch = machine(image.number<quint16>(header + 4));
        const auto flag = image.number<quint16>(header + 22);
        const auto magic = image.number<quint16>(header + 24);
        const auto optional = image.number<quint16>(header + 20);
        if (!header || (arch != "x86" && arch != "x64")
                || magic != (arch == "x86" ? 0x10b : 0x20b) || !(flag & 2)
                || bool(flag & 0x2000) != (kind == "dll")
                || optional < (arch == "x86" ? 96 : 112) || !image.has(header + 24, optional))
            throw Error(QStringLiteral("PE 映像类型与扩展名不一致或映像无效。"));
    }
    return {{"path",path},{"name",name},{"kind",kind},{"sha256",sha256(path)},{"size",double(image.size())},
            {"arch",arch},{"args",jsonArray(args)},{"interactive",kind != "dll" && args.isEmpty()}};
}

bool isSupportedPackageArchive(const QString &path)
{
    const QString lower = QFileInfo(path).fileName().toLower();
    for (const auto *ext : {".tar.xz", ".txz", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar", ".zip", ".7z"}) {
        if (lower.endsWith(QLatin1String(ext)))
            return true;
    }
    return false;
}

QString resolveArchivePackageSource(const Paths &paths, const QString &inputPath, QString *archiveLabel)
{
    if (archiveLabel)
        archiveLabel->clear();
    if (!isSupportedPackageArchive(inputPath))
        return inputPath;
    const QString absArchive = absolutePath(inputPath);
    const QFileInfo arcInfo(absArchive);
    if (!arcInfo.isFile())
        throw Error(bi("找不到指定的压缩包文件：%1", "Archive file not found: %1").arg(absArchive));

    const QString arcHash = sha256(absArchive);
    const QString baseCache = paths.cache + QStringLiteral("/extracted-archives");
    makeDirectory(baseCache);
    const QString cacheDir = baseCache + QLatin1Char('/') + arcHash.left(16);
    const QString markerPath = cacheDir + QStringLiteral("/.exeharbor-archive-sha256");

    FileLock lock(baseCache + QLatin1Char('/') + arcHash.left(16) + QStringLiteral(".lock"));
    const bool cacheReady = QFileInfo(cacheDir).isDir() && !QFileInfo(cacheDir).isSymLink()
        && QFileInfo(markerPath).isFile()
        && QString::fromUtf8(readFile(markerPath, 128)).trimmed() == arcHash;

    if (!cacheReady) {
        QTemporaryDir stage(baseCache + QStringLiteral("/stage-XXXXXX"));
        if (!stage.isValid())
            throw Error(bi("无法创建压缩包解压临时目录。", "Failed to create temporary archive extraction directory."));
        const QString lower = arcInfo.fileName().toLower();
        CommandResult ext;
        if (lower.endsWith(QStringLiteral(".tar.xz")) || lower.endsWith(QStringLiteral(".txz"))
                || lower.endsWith(QStringLiteral(".tar.gz")) || lower.endsWith(QStringLiteral(".tgz"))
                || lower.endsWith(QStringLiteral(".tar.bz2")) || lower.endsWith(QStringLiteral(".tbz2"))
                || lower.endsWith(QStringLiteral(".tar"))) {
            ext = command(QStringLiteral("tar"),
                          {QStringLiteral("--no-same-owner"), QStringLiteral("--no-same-permissions"),
                           QStringLiteral("-xf"), absArchive, QStringLiteral("-C"), stage.path()},
                          300000);
        } else {
            const QString sevenZip = QStandardPaths::findExecutable(QStringLiteral("7z"));
            if (!sevenZip.isEmpty()) {
                ext = command(sevenZip,
                              {QStringLiteral("x"), QStringLiteral("-y"), QStringLiteral("-spd"),
                               QStringLiteral("-o") + stage.path(), QStringLiteral("--"), absArchive},
                              300000);
            } else if (lower.endsWith(QStringLiteral(".zip"))) {
                ext = command(QStringLiteral("unzip"),
                              {QStringLiteral("-q"), QStringLiteral("-o"), absArchive, QStringLiteral("-d"), stage.path()},
                              300000);
            } else {
                throw Error(bi("解压 %1 需要安装 7z 工具。", "Extracting %1 requires the 7z utility.").arg(arcInfo.fileName()));
            }
        }
        if (ext.timedOut || ext.exitCode != 0)
            throw Error(bi("解压压缩包失败：%1", "Failed to extract archive: %1").arg(arcInfo.fileName()));

        const QString stageCanon = QFileInfo(stage.path()).canonicalFilePath();
        constexpr int MaxArchiveFiles = 50000;
        constexpr qint64 MaxArchiveBytes = 4LL * 1024 * 1024 * 1024;
        int fileCount = 0;
        qint64 totalBytes = 0;
        QDirIterator it(stageCanon, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                        QDirIterator::Subdirectories);
        while (it.hasNext()) {
            it.next();
            const QFileInfo fi = it.fileInfo();
            if (fi.isSymLink()) {
                const QString targetCanon = fi.canonicalFilePath();
                if (targetCanon.isEmpty() || !containedPath(targetCanon, stageCanon, true))
                    throw Error(bi("压缩包包含指向目录外部的符号链接，已拒绝解压。",
                                   "Archive contains a symlink escaping the extraction directory and was rejected."));
                continue;
            }
            if (fi.isFile()) {
                totalBytes += fi.size();
                if (++fileCount > MaxArchiveFiles || totalBytes > MaxArchiveBytes)
                    throw Error(bi("压缩包解压后体积或文件数超出安全上限。",
                                   "Extracted archive exceeds safe file count or size limits."));
            }
        }
        if (QFileInfo::exists(cacheDir) && !QFileInfo(cacheDir).isSymLink())
            QDir(cacheDir).removeRecursively();
        if (!QDir().rename(stage.path(), cacheDir))
            throw Error(bi("无法提交解压后的压缩包缓存目录。", "Failed to commit extracted archive cache directory."));
        stage.setAutoRemove(false);
        writeFile(markerPath, arcHash.toUtf8() + '\n');
    }

    // Derive archive base stem (e.g. Photoshop.tar.xz -> photoshop)
    QString archiveStem = arcInfo.fileName();
    for (const auto *ext : {".tar.xz", ".txz", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar", ".zip", ".7z"}) {
        if (archiveStem.endsWith(QLatin1String(ext), Qt::CaseInsensitive)) {
            archiveStem.chop(int(std::strlen(ext)));
            break;
        }
    }
    static const QRegularExpression nonAlnum(QStringLiteral("[^\\p{L}\\p{N}]+"));
    const QString normArcStem = archiveStem.toLower().remove(nonAlnum);

    auto isNoisyArchiveExe = [](const QString &baseLower) -> bool {
        static const QStringList noisy{
            QStringLiteral("unins"), QStringLiteral("uninstall"), QStringLiteral("crash"),
            QStringLiteral("logtransport"), QStringLiteral("sniffer"), QStringLiteral("vcredist"),
            QStringLiteral("vc_redist"), QStringLiteral("dxsetup"), QStringLiteral("helper"),
            QStringLiteral("updater"), QStringLiteral("droplet"), QStringLiteral("pluginhost"),
            QStringLiteral("cloudsvr"), QStringLiteral("report"), QStringLiteral("feedback"),
        };
        for (const QString &tok : noisy)
            if (baseLower.contains(tok))
                return true;
        return baseLower.endsWith(QStringLiteral("svr.exe"))
            || baseLower.endsWith(QStringLiteral("srv.exe"))
            || baseLower.endsWith(QStringLiteral("svc.exe"))
            || baseLower.endsWith(QStringLiteral("service.exe"))
            || baseLower.endsWith(QStringLiteral("daemon.exe"));
    };

    const QString cacheCanon = QFileInfo(cacheDir).canonicalFilePath();
    const QDir rootDir(cacheCanon);
    QList<QPair<int, QString>> candidates;
    QDirIterator walk(cacheCanon, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (walk.hasNext()) {
        walk.next();
        const QFileInfo fi = walk.fileInfo();
        const QString suf = fi.suffix().toLower();
        if (suf != QLatin1String("exe") && suf != QLatin1String("msi"))
            continue;
        const QString baseLower = fi.fileName().toLower();
        if (suf == QLatin1String("exe") && isNoisyArchiveExe(baseLower))
            continue;
        const QString rel = rootDir.relativeFilePath(fi.canonicalFilePath());
        const int depth = rel.count(QLatin1Char('/'));
        const QString stemNorm = fi.completeBaseName().toLower().remove(nonAlnum);

        int score = 0;
        if (depth <= 1) score += 35;
        else if (depth == 2) score += 15;
        if (!normArcStem.isEmpty() && !stemNorm.isEmpty()) {
            if (stemNorm == normArcStem) score += 50;
            else if (normArcStem.startsWith(stemNorm) || stemNorm.startsWith(normArcStem)) score += 30;
            else if (normArcStem.contains(stemNorm) || stemNorm.contains(normArcStem)) score += 15;
        }
        if (depth <= 1 && (suf == QLatin1String("msi") || baseLower == QLatin1String("setup.exe")
                           || baseLower == QLatin1String("install.exe") || baseLower.contains(QStringLiteral("setup"))))
            score += 35;
        if (suf == QLatin1String("exe")) {
            if (!isConsoleExecutable(fi.canonicalFilePath()))
                score += 20;
            else
                score -= 20;
            const QStringList imps = executableImportLibraries(fi.canonicalFilePath());
            QSet<QString> sibDlls;
            for (const QFileInfo &sfi : QDir(fi.canonicalPath()).entryInfoList(QDir::Files | QDir::NoSymLinks))
                if (sfi.fileName().endsWith(QStringLiteral(".dll"), Qt::CaseInsensitive))
                    sibDlls.insert(sfi.fileName().toLower());
            for (const QString &imp : imps) {
                if (sibDlls.contains(imp.toLower())) {
                    score += 20;
                    break;
                }
            }
        }
        if (fi.size() >= 1024 * 1024)
            score += 5;
        candidates.append(qMakePair(score, fi.canonicalFilePath()));
    }
    if (candidates.isEmpty())
        throw Error(bi("压缩包「%1」内未找到可安装的 Windows 程序（.exe / .msi）。",
                       "No installable Windows executable (.exe / .msi) was found inside archive '%1'.").arg(arcInfo.fileName()));
    std::stable_sort(candidates.begin(), candidates.end(), [](const auto &a, const auto &b) {
        if (a.first != b.first) return a.first > b.first;
        return a.second.size() < b.second.size();
    });
    if (archiveLabel)
        *archiveLabel = arcInfo.fileName();
    return candidates.first().second;
}

} // namespace ExeHarbor
