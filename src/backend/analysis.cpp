#include "analysis.h"
#include "network.h"
#include "readiness.h"
#include "pluginhost.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QVersionNumber>
#include <QtEndian>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <sys/stat.h>
#include <zlib.h>

namespace ExeHarbor {
namespace {

const QByteArray Ole = QByteArray::fromHex("d0cf11e0a1b11ae1");
const QRegularExpression DllName(QStringLiteral("\\A[a-z0-9_.+-]{1,76}\\.dll\\z"));

struct RuntimeRule {
    QStringList imports;
    QString verb;
    QString description;
};

const RuntimeRule Rules[] = {
    {{"vcruntime140.dll","vcruntime140_1.dll","msvcp140.dll","concrt140.dll","mfc140.dll","mfc140u.dll"},
     "vcrun2022", "Visual C++ 2015-2022"},
    {{"msvcr120.dll","msvcp120.dll","mfc120.dll"}, "vcrun2013", "Visual C++ 2013"},
    {{"msvcr110.dll","msvcp110.dll"}, "vcrun2012", "Visual C++ 2012"},
    {{"msvcr100.dll","msvcp100.dll"}, "vcrun2010", "Visual C++ 2010"},
    {{"msvcr90.dll","msvcp90.dll"}, "vcrun2008", "Visual C++ 2008"},
    {{"msvcr80.dll","msvcp80.dll"}, "vcrun2005", "Visual C++ 2005"},
    {{"mfc42.dll","mfc42u.dll"}, "vcrun6sp6", "Visual C++ 6 SP6 (MFC)"},
    {{"msvbvm60.dll"}, "vb6run", "VB6"},
    {{"d3dx9_24.dll","d3dx9_43.dll","d3dx9_31.dll"}, "d3dx9", "DirectX 9"},
    {{"d3dcompiler_43.dll"}, "d3dcompiler_43", "DirectX Shader Compiler"},
    {{"xinput1_3.dll"}, "xinput", "XInput"},
    {{"msxml3.dll","msxml6.dll"}, "msxml6", "MSXML"},
};

struct FontRule {
    const char *family;
    const char *verb;
    const char *cache;
};

constexpr FontRule FontRules[] = {
    {"arial","arial","corefonts"}, {"courier new","courier","corefonts"},
    {"times new roman","times","corefonts"}, {"trebuchet ms","trebuchet","corefonts"},
    {"verdana","verdana","corefonts"}, {"tahoma","tahoma","tahoma"},
    {"consolas","consolas","PowerPointViewer"},
};

class Image
{
public:
    explicit Image(const QString &path) : file(path)
    {
        if (!file.open(QIODevice::ReadOnly) || file.size() <= 0)
            throw Error(QStringLiteral("不是可读取的文件。"));
        bytes = file.map(0, file.size());
        if (!bytes)
            throw Error(QStringLiteral("无法读取二进制映像。"));
    }
    ~Image() { file.unmap(bytes); }

    bool has(quint64 at, quint64 count) const
    {
        return at <= quint64(file.size()) && count <= quint64(file.size()) - at;
    }
    template<typename T> T number(quint64 at) const
    {
        return has(at, sizeof(T)) ? qFromLittleEndian<T>(bytes + at) : 0;
    }
    QByteArray slice(quint64 at, qsizetype size) const
    {
        return has(at, size) ? QByteArray(reinterpret_cast<const char *>(bytes + at), size) : QByteArray{};
    }
    QString cString(quint64 at, qsizetype maximum = 256) const
    {
        if (!at || !has(at, 1))
            return {};
        auto raw = slice(at, std::min(qint64(maximum), file.size() - qint64(at)));
        const auto end = raw.indexOf('\0');
        if (end >= 0)
            raw.truncate(end);
        return QString::fromLatin1(raw);
    }
    quint64 size() const { return file.size(); }
    double entropy(quint64 offset, quint64 length) const
    {
        if (!has(offset,1) || !length)
            return 0;
        length=std::min(length,size()-offset);
        std::array<quint64,256> counts{};
        for (quint64 index=0;index<length;++index)
            ++counts[bytes[offset+index]];
        double result=0;
        for (const auto count : counts) {
            if (count) {
                const double probability=double(count)/double(length);
                result-=probability*std::log2(probability);
            }
        }
        return std::round(result*10000)/10000;
    }
    quint64 header() const
    {
        const quint64 nt = number<quint32>(60);
        return slice(0, 2) == "MZ" && nt >= 64 && has(nt, 24) && slice(nt, 4) == QByteArray("PE\0\0", 4)
            ? nt : 0;
    }

private:
    QFile file;
    uchar *bytes = nullptr;
};

QString machine(quint16 id)
{
    return QHash<quint16, QString>{{0x14c,"x86"},{0x8664,"x64"},{0x1c0,"arm"},
                                  {0x1c4,"armv7"},{0xaa64,"arm64"}}.value(id, "unknown");
}

struct Section {
    quint64 address, size, offset, rawSize;
};

bool sevenZipInstaller(const Image &image)
{
    if (!image.header())
        return false;
    const auto stub=image.slice(0,std::min<quint64>(image.size(),256*1024)).toLower();
    return stub.contains("7-zip.7-zip.7zipinstall")
        && (stub.contains("7zfm.exe") || stub.contains(QByteArrayLiteral("7\0z\0f\0m\0.\0e\0x\0e\0")));
}

bool taggedOmahaInstaller(const Image &image)
{
    static const auto marker=QByteArrayLiteral("Gact2.0Omaha");
    const auto header=image.header();
    if (!header) return false;
    const auto optional=header+24;
    const auto magic=image.number<quint16>(optional);
    const auto directories=optional+(magic==0x20b?112:96);
    const auto security=directories+4*8;
    if ((magic!=0x10b && magic!=0x20b) || security+8>optional+image.number<quint16>(header+20)
            || image.number<quint32>(directories-4)<5)
        return false;
    const auto offset=image.number<quint32>(security);
    const auto size=image.number<quint32>(security+4);
    if (!offset || size<8 || size>1024*1024 || !image.has(offset,size)
            || !image.slice(0,std::min<quint64>(offset,256*1024)).contains(marker))
        return false;
    const auto certificateSize=image.number<quint32>(offset);
    if (certificateSize<8 || certificateSize>size || image.number<quint16>(offset+6)!=2)
        return false;
    // The Omaha tag is an identity hint in a WIN_CERTIFICATE record, not proof of trust.
    const auto certificate=image.slice(quint64(offset)+8,certificateSize-8);
    const auto tag=certificate.indexOf(marker);
    if (tag<0 || tag+marker.size()+2>certificate.size()) return false;
    const auto lengthAt=tag+marker.size();
    const auto length=qFromBigEndian<quint16>(certificate.constData()+lengthAt);
    if (length>4096 || length>certificate.size()-lengthAt-2) return false;
    static const QRegularExpression appId(QStringLiteral(
        R"((?:\A|&)appguid=\{[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\}(?:&|\z))"),
        QRegularExpression::CaseInsensitiveOption);
    const auto certSlice = certificate.mid(lengthAt+2,length);
    return appId.match(QString::fromLatin1(certSlice.constData(), certSlice.size())).hasMatch();
}

bool squirrelZipDirectory(const Image &image,quint64 begin,quint64 end)
{
    constexpr quint64 eocdSize=22, centralHeader=46, localHeader=30;
    if (end<begin || end-begin<eocdSize || !image.has(begin,end-begin))
        return false;
    const auto tailStart=end-std::min<quint64>(end-begin,1024*1024);
    const auto tail=image.slice(tailStart,end-tailStart);
    const auto endSignature=QByteArray::fromHex("504b0506");
    for (auto at=tail.indexOf(endSignature);at>=0;at=tail.indexOf(endSignature,at+1)) {
        const auto record=tailStart+at;
        if (end-record<eocdSize || image.number<quint16>(record+4) || image.number<quint16>(record+6)
                || image.number<quint16>(record+20)>end-record-eocdSize)
            continue;
        const auto count=image.number<quint16>(record+10);
        const auto size=image.number<quint32>(record+12);
        const auto offset=image.number<quint32>(record+16);
        if (count<3 || count>32 || count!=image.number<quint16>(record+8)
                || size>record-begin || offset>record-begin-size)
            continue;
        const auto directory=record-size;
        const auto archive=directory-offset;
        if (image.number<quint32>(archive)!=0x04034b50)
            continue;
        quint64 position=directory;
        QSet<QByteArray> names, payloads;
        int packages=0;
        quint16 processed=0;
        for (;processed<count;++processed) {
            if (record-position<centralHeader || image.number<quint32>(position)!=0x02014b50)
                break;
            const auto length=image.number<quint16>(position+28);
            const auto itemSize=centralHeader+length+image.number<quint16>(position+30)+image.number<quint16>(position+32);
            const auto localOffset=image.number<quint32>(position+42);
            if (!length || length>256 || itemSize>record-position || localOffset>directory-archive
                    || directory-archive-localOffset<localHeader)
                break;
            const auto name=image.slice(position+centralHeader,length);
            const auto local=archive+localOffset;
            const auto dataOffset=localHeader+image.number<quint16>(local+26)+image.number<quint16>(local+28);
            const auto compressed=image.number<quint32>(position+20);
            if (image.number<quint32>(local)!=0x04034b50 || image.number<quint16>(local+26)!=length
                    || dataOffset>directory-local || compressed>directory-local-dataOffset
                    || image.slice(local+localHeader,length)!=name || names.contains(name)
                    || (image.number<quint16>(position+8)&1) || (image.number<quint16>(local+6)&1))
                break;
            names.insert(name);
            if (compressed && !name.contains('/') && !name.contains('\\') && name.endsWith("-full.nupkg"))
                ++packages;
            if (compressed)
                payloads.insert(name);
            position+=itemSize;
        }
        if (processed==count && position==record && packages==1 && payloads.contains("Update.exe") && payloads.contains("RELEASES"))
            return true;
    }
    return false;
}

bool embeddedSquirrelInstaller(const Image &image)
{
    const auto nt=image.header();
    if (!nt)
        return false;
    const auto stub=image.slice(0,std::min<quint64>(image.size(),256*1024)).toLower();
    if (!stub.contains("squirrel") && !stub.contains(QByteArrayLiteral("s\0q\0u\0i\0r\0r\0e\0l\0")))
        return false;
    const auto sectionTable=nt+24+image.number<quint16>(nt+20);
    quint64 sectionEnd=sectionTable;
    for (quint16 index=0;index<image.number<quint16>(nt+6);++index) {
        const auto section=sectionTable+index*40;
        if (!image.has(section,40))
            return false;
        const auto start=image.number<quint32>(section+20);
        const auto size=image.number<quint32>(section+16);
        if (!image.has(start,size))
            return false;
        sectionEnd=std::max(sectionEnd,quint64(start)+size);
        if (image.cString(section,8)==".rsrc" && squirrelZipDirectory(image,start,quint64(start)+size))
            return true;
    }
    return squirrelZipDirectory(image,sectionEnd,image.size());
}

bool embeddedSfxWrapper(const Image &image,quint64 sectionEnd)
{
    if (!sectionEnd || sectionEnd>image.size())
        return false;
    const auto magic=QByteArray::fromHex("377abcaf271c");
    const auto prefix=image.slice(0,std::min<quint64>(image.size(),4*1024*1024));
    bool embedded=false;
    for (qsizetype offset=prefix.indexOf(magic);offset>=0;offset=prefix.indexOf(magic,offset+1)) {
        constexpr quint64 startHeaderSize=32;
        if (!image.has(offset,startHeaderSize))
            continue;
        const auto header=image.slice(offset+12,20);
        const auto crc=crc32(0,reinterpret_cast<const Bytef *>(header.constData()),20);
        if (crc!=image.number<quint32>(offset+8))
            continue;
        const auto nextOffset=image.number<quint64>(offset+12);
        const auto nextSize=image.number<quint64>(offset+20);
        const auto origin=quint64(offset)+startHeaderSize;
        if (!nextSize || !image.has(origin,nextOffset) || !image.has(origin+nextOffset,nextSize))
            continue;
        if (quint64(offset)>=sectionEnd) {
            // A configured 7-Zip SFX may launch a vendor bootstrapper after extraction.
            constexpr auto begin=";!@Install@!UTF-8!";
            constexpr auto end=";!@InstallEnd@!";
            const auto length=quint64(offset)-sectionEnd;
            if (!length || length>65536) return false;
            const auto config=image.slice(sectionEnd,length).trimmed();
            return config.startsWith(begin) && config.endsWith(end)
                && (config.contains("\nRunProgram=\"") || config.contains("\nExecuteFile=\""));
        }
        if (origin+nextOffset<=sectionEnd && nextSize<=sectionEnd-(origin+nextOffset))
            embedded=true;
    }
    return embedded;
}

bool plainSfxArchive(const Image &image,quint64 offset)
{
    constexpr quint64 headerSize=32;
    if (!offset || !image.has(offset,headerSize) || image.slice(offset,6)!=QByteArray::fromHex("377abcaf271c"))
        return false;
    const auto start=image.slice(offset+12,20);
    if (crc32(0,reinterpret_cast<const Bytef *>(start.constData()),20)!=image.number<quint32>(offset+8))
        return false;
    const auto origin=offset+headerSize;
    const auto displacement=image.number<quint64>(offset+12);
    const auto size=image.number<quint64>(offset+20);
    if (!size || size>2*1024*1024 || !image.has(origin,displacement)
            || size!=image.size()-origin-displacement)
        return false;
    const auto index=image.slice(origin+displacement,size);
    return crc32(0,reinterpret_cast<const Bytef *>(index.constData()),index.size())==image.number<quint32>(offset+28);
}

bool boundedSevenZip(const QStringList &arguments,QTemporaryFile &output,qint64 limit)
{
    if (!output.open())
        return false;
    QProcess process;
    process.setStandardInputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    process.setStandardOutputFile(output.fileName());
    process.start("prlimit",QStringList{"--fsize="+QString::number(limit),"--cpu=12","--","7z"}+arguments);
    if (!process.waitForFinished(15000)) {
        process.kill();
        process.waitForFinished(2000);
        return false;
    }
    return process.exitStatus()==QProcess::NormalExit && process.exitCode()==0 && output.size()>0 && output.size()<=limit;
}

QJsonObject portablePythonArchive(const QString &source,const Image &image,quint64 sectionEnd)
{
    if (!plainSfxArchive(image,sectionEnd))
        return {};
    QTemporaryFile listing;
    if (!boundedSevenZip({"l","-slt","-ba","--",source},listing,8*1024*1024))
        return {};
    QSet<QString> files;
    QStringList interpreters;
    static const QRegularExpression path(R"rx(\A(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/){1,6}python\.exe\z)rx",
                                         QRegularExpression::CaseInsensitiveOption);
    for (const auto &line : listing.readAll().split('\n')) {
        if (!line.startsWith("Path = "))
            continue;
        const auto member=QString::fromUtf8(line.mid(7)).trimmed();
        const auto folded=member.toCaseFolded();
        if (files.contains(folded))
            return {};
        files.insert(folded);
        if (path.match(member).hasMatch())
            interpreters.append(member);
    }
    QStringList candidates;
    for (const auto &member : interpreters) {
        const auto parent=QFileInfo(member.toCaseFolded()).path();
        if (files.contains(parent+"/lib/os.py") && files.contains(parent+"/python3.dll"))
            candidates.append(member);
    }
    if (candidates.size()!=1)
        return {};
    QTemporaryFile interpreter;
    if (!boundedSevenZip({"x","-so","-spd","--",source,candidates.first()},interpreter,2*1024*1024)
            || !isConsoleExecutable(interpreter.fileName()))
        return {};
    const Image binary(interpreter.fileName());
    const auto target=machine(binary.number<quint16>(binary.header()+4));
    if (target!="x86" && target!="x64")
        return {};
    return {{"entry",candidates.first()},{"arch",target},{"entry_sha256",sha256(interpreter.fileName())}};
}

QString featureStrings(const Image &image)
{
    const auto raw = image.slice(0, std::min<quint64>(image.size(), 4 * 1024 * 1024));
    QString result = QString::fromLatin1(raw.constData(), raw.size()).toLower();
    QString wide;
    for (int parity : {0, 1}) {
        wide.clear();
        for (int offset = parity; offset + 1 < raw.size(); offset += 2) {
            const char ch = raw[offset];
            wide.append(raw[offset + 1] == '\0' && ch >= 32 && ch <= 126
                        ? QLatin1Char(ch) : QLatin1Char('\n'));
        }
        result += wide.toLower();
    }
    return result;
}

QJsonObject dependency(const QString &name, const QString &source, const QString &command,
                       const QString &reason, const QString &kind, bool required)
{
    return {{"name",name},{"source",source},{"install_cmd",command},{"reason",reason},
            {"kind",kind},{"required",required},{"version",QString{}},
            {"silent_args",source == "winetricks" ? QStringLiteral("-q") : QString{}}};
}

const QJsonObject &installerProfiles()
{
    static const auto profiles=parseJson(readFile(":/exeharbor/installer-profiles.json")).toObject();
    return profiles;
}

bool installBuilderMarkers(const QString &blob)
{
    return blob.contains("bitrock-lzma-") && blob.contains("::bitrock::sha2::");
}

QString installerType(const QString &suffix, const QString &blob)
{
    if (suffix == "msi")
        return "msi";
    if (installBuilderMarkers(blob))
        return "installbuilder";
    if (blob.contains("<description>sse sfx</description>") && blob.contains("ssesetup.com"))
        return "sse-setup";
    if (blob.contains("wextract.exe") && blob.contains("win32 cabinet self-extractor"))
        return "iexpress";
    if (blob.contains("idc_eulacheck") && blob.contains("/extract:") && blob.contains("/quiet"))
        return "cabinet-setup";
    if (blob.contains("inno setup") || blob.contains("innosetup"))
        return blob.contains("visual studio code") ? QStringLiteral("inno-vscode") : QStringLiteral("inno");
    static const QRegularExpression nsisToken(R"((?<![a-z0-9])nsis(?![a-z0-9]))");
    if (blob.contains("nullsoft") || nsisToken.match(blob).hasMatch())
        return "nsis";
    if (blob.contains(";!@install@!utf-8!") && blob.contains("runprogram=\"setup")
            && (blob.contains("title=\"mozilla firefox") || blob.contains("title=\"mozilla thunderbird")
                || blob.contains("title=\"firefox")))
        return "mozilla-sfx";
    if (blob.contains(";!@install@!utf-8!")
            && (blob.contains("runprogram=\"") || blob.contains("executefile=\"")))
        return "sfx-wrapper";
    if (blob.contains("rar!\x1a\x07") && blob.contains("winrar")
            && (blob.contains("winrar.exe") || blob.contains("uninstall.exe") || blob.contains("rarreg")))
        return "winrar-sfx";
    if (blob.contains("autohotkey") && blob.contains("/silent") && blob.contains("install.ahk"))
        return "autohotkey-setup";
    if (blob.contains("bandizip") && blob.contains("bandisoft") && !blob.contains("inno setup"))
        return "bandizip-setup";
    if (blob.contains("sumatrapdf") && blob.contains("-install") && blob.contains("-with-filter"))
        return "sumatrapdf-installer";
    const QList<QPair<QStringList, QString>> types = {
        {{"installshield"},"installshield"}, {{"wixbundle","wix toolset"},"wix"},
        {{"squirrel"},"squirrel"}, {{"pyinstaller"},"pyinstaller"},
        {{"7-zip sfx","7z sfx"},"7z-sfx"},
    };
    for (const auto &type : types)
        for (const auto &marker : type.first)
            if (blob.contains(marker))
                return type.second;
    return "none";
}

QString framework(bool clr, const QStringList &imports, const QString &blob,
                  QJsonArray &deps, QJsonArray &notes)
{
    if (clr || imports.contains("mscoree.dll")) {
        if (blob.contains("hostfxr.dll") || blob.contains("hostpolicy.dll") || blob.contains(".net core")) {
            notes.append(QStringLiteral("检测到 .NET Core/5+ 宿主，通常随程序分发。"));
            return ".NET Core/5+";
        }
        const auto match = QRegularExpression("\\.net framework ([0-9.]+)").match(blob);
        deps.append(dependency("dotnet48", "winetricks", "dotnet48", "CLR/mscoree", "runtime", true));
        return ".NET Framework " + (match.hasMatch() ? match.captured(1) : QStringLiteral("4.x"));
    }
    if ((imports.contains("libegl.dll") && imports.contains("libglesv2.dll"))
            || blob.contains("app.asar") || blob.contains("electron"))
        return "Electron/CEF";
    if (imports.contains("qt5core.dll") || imports.contains("qt6core.dll"))
        return imports.contains("qt5core.dll") ? "Qt5" : "Qt6";
    if (imports.contains("unityplayer.dll") || blob.contains("unityplayer.dll"))
        return "Unity";
    if (imports.contains("jvm.dll"))
        return "Java";
    if (imports.contains("msvbvm60.dll"))
        return "VB6";
    for (const auto &name : imports)
        if (name.startsWith("borlndmm") || name.startsWith("rtl"))
            return "Delphi/C++Builder";
    if (imports.contains("mfc140.dll") || imports.contains("mfc120.dll") || imports.contains("mfc100.dll"))
        return "MFC/C++";
    return "Win32/C++";
}

const QString ReaRelativePath = QStringLiteral("/npm/node_modules/.bin/rea");

QString bundledAnalysisDirectory()
{
#ifdef EXEHARBOR_BUNDLED_ANALYSIS
    const QString directory=QStringLiteral(EXEHARBOR_BUNDLED_ANALYSIS);
    if (QFileInfo(directory+ReaRelativePath).isExecutable())
        return directory;
#endif
    return {};
}

QProcessEnvironment reaEnvironment(const QString &runtime = {})
{
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert("NO_COLOR", "1");
    if (!runtime.isEmpty()) {
        const auto config = readObject(runtime + "/runtime.json");
        const QDir directory(runtime);
        env.insert("JAVA_HOME", directory.absoluteFilePath(value(config, "java_home")));
        env.insert("GHIDRA_INSTALL_DIR", directory.absoluteFilePath(value(config, "ghidra")));
        env.insert("PATH", directory.absoluteFilePath(value(config, "node_bin")) + ':' + env.value("PATH"));
    }
    if (env.contains("GHIDRA_INSTALL_DIR") && !env.contains("REA_ANALYSIS_PROVIDER"))
        env.insert("REA_ANALYSIS_PROVIDER", "ghidra");
    return env;
}

QJsonObject reaResult(const QString &binary, const QStringList &args, int timeout,
                      const QProcessEnvironment &env)
{
    const auto result = command(binary, args, timeout, env);
    if (result.exitCode != 0)
        return {};
    const auto data = result.output.trimmed();
    for (const auto &candidate : {data, data.mid(data.indexOf('{'), data.lastIndexOf('}') - data.indexOf('{') + 1)}) {
        try { return parseJson(candidate).toObject(); } catch (const Error &) {}
    }
    return {};
}

// REA 对原生 PE 的 analyze 只返回结构概览（节区/函数数/字符串数），不含导入导出与字符串内容。
QJsonObject structureFacts(const QJsonObject &parsed)
{
    if (parsed.isEmpty() || !parsed.contains("procedure_count"))
        return {};
    const auto segments = parsed["segments"].toArray();
    QStringList names;
    QStringList suspicious;
    QJsonArray layout;
    qint64 codeBytes = 0;
    static const QRegularExpression packedName(
        QStringLiteral("^(upx|aspack|mpress|petite|themida|vmp|enigma|\\.packed)"),
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &item : segments) {
        const auto segment = item.toObject();
        const QString name = value(segment, "name");
        if (name.isEmpty())
            continue;
        names.append(name);
        layout.append(QJsonObject{{"name", name}, {"length", segment["length"].toInt()}});
        if (name.compare(QLatin1String(".text"), Qt::CaseInsensitive) == 0)
            codeBytes = segment["length"].toInt();
        if (packedName.match(name).hasMatch())
            suspicious.append(QStringLiteral("异常节 ") + name);
    }
    const int procedures = parsed["procedure_count"].toInt();
    const int strings = parsed["string_count"].toInt();
    if (procedures <= 0)
        suspicious.append(QStringLiteral("未识别到函数"));
    else if (codeBytes >= 16 * 1024 && procedures < 5)
        suspicious.append(QStringLiteral("代码段 %1 字节仅 %2 个函数").arg(codeBytes).arg(procedures));
    if (strings <= 0)
        suspicious.append(QStringLiteral("无可读字符串"));
    return QJsonObject{
        {"image_base", value(parsed, "image_base")},
        {"segment_count", segments.size()},
        {"procedure_count", procedures},
        {"string_count", strings},
        {"sections", jsonArray(names)},
        {"layout", layout},
        {"packed", !suspicious.isEmpty()},
        {"packed_reason", suspicious.join(QStringLiteral("；"))},
    };
}

void enrich(const Paths &paths, const QString &path, Analysis &result, bool useModel)
{
    auto &plan = result.plan;
    auto evidence = plan["evidence"].toArray();
    auto imports = result.imports;
    const QString rea = findRea(paths);
    if (!rea.isEmpty()) {
        const auto env = reaCommandEnvironment(paths,rea);
        QStringList arguments = splitCommandLine(qEnvironmentVariable(
            "EXE_MANAGER_REA_ARGS", QStringLiteral("analyze {file} --json")));
        for (auto &argument : arguments)
            argument.replace("{file}", path);
        const auto report = reaResult(rea, arguments, 600000, env);
        if (!report.isEmpty()) {
            const auto facts = structureFacts(report.value("normalized_result").toObject());
            if (!facts.isEmpty()) {
                plan.insert("backend", "rea+rules");
                evidence.append("rea:structure");
                plan.insert("structure_facts", facts);
                if (facts.value("packed").toBool())
                    addHint(plan, "packed",
                            QStringLiteral("REA 结构特征疑似加壳：") + facts.value("packed_reason").toString(),
                            "structure");
            }
        }
        QStringList delayed;
        int staticCount = 0;
        bool inspected = false;
        const auto parsed = reaResult(rea, {"inspect-pe-imports", path, "--json"}, 30000, env)
            .value("normalized_result").toObject();
        if (parsed.value("imports").isArray() && parsed.value("delay_imports").isArray()) {
            inspected = true;
            plan.insert("backend", "rea+rules");
            evidence.append("rea:pe-imports");
            for (const QString field : {QStringLiteral("imports"), QStringLiteral("delay_imports")}) {
                for (const auto &item : parsed[field].toArray()) {
                    const QString name = value(item.toObject(), "name").toLower();
                    if (!DllName.match(name).hasMatch())
                        continue;
                    imports.append(name);
                    if (field == "imports")
                        ++staticCount;
                    else
                        delayed.append(name);
                    if (field == "delay_imports")
                        addHint(plan, name, QStringLiteral("REA 检测到延迟加载，需确认"), "dll");
                }
            }
        }
        int exports = -1;
        const auto exported = reaResult(rea, {"inspect-native-exports", path, "--json"}, 30000, env)
            .value("normalized_result").toObject();
        if (exported.value("exports").isArray()) {
            inspected = true;
            plan.insert("backend", "rea+rules");
            evidence.append("rea:exports");
            exports = exported["exports"].toArray().size();
            plan.insert("rea_exports", QJsonObject{{"count", exports}});
        }
        if (inspected) {
            delayed.removeDuplicates();
            delayed.sort();
            const QString summary = QStringLiteral("静态导入 %1 个 DLL，延迟加载 %2 个，导出 %3")
                                        .arg(staticCount).arg(delayed.size())
                                        .arg(exports < 0 ? QStringLiteral("不可用") : QString::number(exports));
            plan.insert("rea_evidence", QJsonObject{{"dlls", jsonArray(delayed)}, {"summary", summary}});
        }
    }
    const auto model = useModel ? modelName(paths) : QString{};
    if (!model.isEmpty()) {
        imports.removeDuplicates();
        imports.sort();
        imports = imports.mid(0, 100);
        QStringList validImports;
        for (const auto &name : imports)
            if (DllName.match(name).hasMatch())
                validImports.append(name);
        QStringList names;
        for (const auto &item : plan["dependencies"].toArray())
            names.append(value(item.toObject(), "name").toLower());
        names.sort();
        auto runtimes = allowedRuntimes().values();
        runtimes.sort();
        const auto reaObject = plan["rea_evidence"].toObject();
        const auto reaNames = strings(reaObject["dlls"].toArray());
        const auto facts = plan["structure_facts"].toObject();
        const auto report = modelSuggestions(paths, model, {
            {"architecture",plan["arch"]},{"installer",plan["installer"]},{"framework",plan["framework"]},
            {"imports",jsonArray(validImports)},{"identified_dependencies",jsonArray(names)},
            {"known_runtimes",jsonArray(runtimes)},{"rea_used",value(plan,"backend").startsWith("rea")},
            {"rea_detected",jsonArray(reaNames)},{"rea_summary",value(reaObject,"summary")},
            {"procedure_count",facts["procedure_count"]},{"string_count",facts["string_count"]},
            {"packed",facts["packed"]},
        });
        if (report.isEmpty()) {
            auto notes = plan["notes"].toArray();
            notes.append(QStringLiteral("本机模型不可用，继续采用现有分析结果。"));
            plan.insert("notes", notes);
        } else {
            plan.insert("backend", value(plan, "backend") + "+ollama");
            plan.insert("model", model);
            evidence.append("ollama:dependency-suggestions");
            for (const auto &name : strings(report["dlls_to_confirm"].toArray()))
                if (validImports.contains(name) || reaNames.contains(name))
                    addHint(plan, name, QStringLiteral("本机模型基于逆向证据建议检查，需确认"));
            for (const auto &name : strings(report["runtime_hints"].toArray()))
                if (runtimes.contains(name))
                    addHint(plan, name, QStringLiteral("本机模型建议检查，需确认"));
        }
    }
    plan.insert("evidence", evidence);
}

}

QString silentArguments(const QString &installer, const QString &sha256)
{
    if (installer=="manifest-exe") {
        return value(installerProfiles().value(sha256).toObject(),"silent");
    }
    return QHash<QString,QString>{{"installbuilder","--mode unattended --unattendedmodeui none"},{"nsis","/S"},{"iexpress","/Q"},{"cabinet-setup","/quiet"},{"sse-setup","/SILENT"},{"7zip","/S"},{"mozilla-sfx","/S"},{"winrar-sfx","/S"},{"autohotkey-setup","/silent"},{"bandizip-setup","/S"},{"sumatrapdf-installer","-install -s"},{"inno","/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"},{"inno-vscode","/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /CURRENTUSER /MERGETASKS=!runcode"},
        {"installshield","/s /v\"/qn\""},{"msi","/qn /norestart"},{"wix","/quiet"},{"squirrel","--silent"},{"portable-python-sfx","-y"}}
        .value(installer);
}

QJsonObject reviewedManagedInstaller(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_managed_installer"].toObject();
}

QJsonObject reviewedStartupData(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_startup_data"].toObject();
}

QJsonObject reviewedStartupGuide(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_startup_guide"].toObject();
}

QJsonObject reviewedVisualWizard(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_visual_wizard"].toObject();
}

QJsonObject cabinetTool(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["cabinet_tool"].toObject();
}

QJsonObject embeddedInstaller(const QString &sha256, const QString &arch)
{
    return installerProfiles().value(sha256).toObject()["embedded_installers"].toObject()[arch].toObject();
}

QJsonObject bundledRuntimeFile(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["runtime_file"].toObject();
}

QString installerUserLog(const QString &digest)
{
    return value(installerProfiles().value(digest).toObject(),"installer_user_log");
}

QString reviewedObsDirectory(const QString &digest)
{
    return value(installerProfiles().value(digest).toObject(),"inno_obs_directory");
}

QJsonObject vulkanContract(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["vulkan_runtime"].toObject();
}

QJsonObject bundledComponentMsi(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["component_msi"].toObject();
}

QString installerLogFamily(const QString &installer, const QString &sha256)
{
    const auto family = installer == "manifest-exe"
        ? value(installerProfiles().value(sha256).toObject(), "log_family")
        : installer;
    if (family == "wix" || family == "inno" || family == "inno-vscode" || family == "installshield" || (family == "msi" && installer == "msi"))
        return family == "inno-vscode" ? QStringLiteral("inno") : family;
    return {};
}

QString installerTargetArchitecture(const QString &sha256,const QString &bootstrapArch)
{
    const auto profile=installerProfiles().value(sha256).toObject();
    if (bootstrapArch=="x86" && profile["payload_architecture"]=="x64" && !value(profile,"silent").isEmpty())
        return QStringLiteral("x64");
    return bootstrapArch;
}

QString installerWindowsVersion(const QString &sha256, const QString &arch)
{
    const auto configured=windowsVersion(arch);
    const auto minimum=value(installerProfiles().value(sha256).toObject(),"minimum_windows");
    return configured=="win7" && minimum=="win10"?minimum:configured;
}

bool installerRequiresStartupLogin(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["startup_requires_login"]==true;
}

QJsonObject installerApplicationWindows(const QString &sha256)
{
    const auto profile=installerProfiles().value(sha256).toObject()["application_windows"].toObject();
    static const QRegularExpression name(R"(\A[A-Za-z0-9][A-Za-z0-9 _.-]{0,100}\.exe\z)",
                                         QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression digestPattern(R"(\A[0-9a-f]{64}\z)");
    if (profile["version"]!="winxp" || !name.match(value(profile,"entry")).hasMatch()
            || !digestPattern.match(value(profile,"entry_sha256")).hasMatch())
        return {};
    return profile;
}

QJsonObject nativeMessagingContract(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["native_messaging"].toObject();
}

QJsonObject nativeWindowsHostRequirement(const QString &sha256)
{
    const auto operation=value(installerProfiles().value(sha256).toObject(),"native_windows_operation");
    QString message;
    if (operation=="windows_feature_upgrade")
        message=QStringLiteral("此安装包执行 Windows 功能更新，需要原生 Windows 系统。");
    else if (operation=="windows_subsystem_for_linux")
        message=QStringLiteral("此程序需要 Windows 的 WSL 和已注册的 Linux 发行版。");
    if (message.isEmpty())
        return {};
    return {{"reason","native_windows_host_required"},{"failure_owner","external_host"},
            {"native_windows_operation",operation},{"sha256",sha256},
            {"message",message}};
}

QString installerFrameworkPrerequisite(const QString &sha256)
{
    return value(installerProfiles().value(sha256).toObject(),"framework_prerequisite");
}

QStringList installerArguments(const QJsonObject &plan)
{
    if (plan["installer"]=="manifest-exe")
        return splitCommandLine(silentArguments("manifest-exe",value(plan,"sha256")));
    return value(plan, "silent_args").split(' ', QString::SkipEmptyParts);
}

QSet<QString> allowedRuntimes()
{
    QSet<QString> runtimes{"dotnet40","dotnet48","wine-mono",
                           "dotnetdesktop6","dotnetdesktop8","dotnetdesktop9","dotnetdesktop10",
                           PowerShellRuntime,LocalPackagesFolder,DeveloperMode,"corefonts","d3dcompiler_47"};
    for (const auto &verb : offlineRuntimeCatalog().keys())
        if (const auto kind=offlineRuntimeCatalog().value(verb).toObject().value("kind").toString();
                kind!="user-bootstrap-cache" && kind!="console-bootstrap-cache" && kind!="installer-payload" && kind!="verification-host")
            runtimes.insert(verb);
    for (const auto &rule : Rules)
        runtimes.insert(rule.verb);
    for (const auto &rule : FontRules)
        runtimes.insert(rule.verb);
    return runtimes;
}

QStringList runtimeHints(const QStringList &imports)
{
    QStringList names;
    for (const auto &rule : Rules)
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

QStringList declaredFontFileRepairs(const QString &path)
{
    QStringList matches;
    const auto &catalog=offlineRuntimeCatalog();
    try {
        const Image image(path);
        if (!image.header()) return {};
        for (auto it=catalog.begin();it!=catalog.end();++it) {
            const auto profile=it.value().toObject();
            if (profile["kind"]!="font-file") continue;
            const auto name=QStringLiteral("c:\\windows\\fonts\\")+value(profile,"windows_filename");
            const auto ascii=name.toLatin1();
            QByteArray wide;
            for (const auto ch : ascii) wide.append(ch).append('\0');
            const quint64 limit=std::min<quint64>(64*1024*1024,image.size());
            constexpr quint64 step=256*1024;
            for (quint64 at=0;at<limit;at+=step) {
                const auto block=image.slice(at,std::min<quint64>(step+wide.size()-1,limit-at)).toLower();
                if (block.contains(ascii) || block.contains(wide)) {
                    matches.append(it.key());
                    break;
                }
            }
        }
    } catch (const Error &) {
        return {};
    }
    return matches;
}

QStringList fontRuntimeHints(const QString &path)
{
    try {
        const Image image(path);
        const auto strings=featureStrings(image);
        QStringList hints;
        for (const auto &rule : FontRules) {
            const QRegularExpression family(QStringLiteral("\\b%1\\b").arg(QString::fromLatin1(rule.family)));
            if (family.match(strings).hasMatch())
                hints.append(QString::fromLatin1(rule.verb));
        }
        return hints;
    } catch (const Error &) {
        return {};
    }
}

namespace {

QByteArray utf16LeBytes(const QString &text)
{
    QByteArray out;
    out.reserve(text.size() * 2);
    for (const QChar ch : text) {
        const quint16 unit = ch.unicode();
        out.append(char(unit & 0xFF));
        out.append(char((unit >> 8) & 0xFF));
    }
    return out;
}

QByteArray readPeResourceSection(const Image &image, quint64 maxBytes = 8 * 1024 * 1024)
{
    const auto nt = image.header();
    if (!nt)
        return {};
    const auto sections = image.number<quint16>(nt + 6);
    const auto optionalSize = image.number<quint16>(nt + 20);
    const auto table = nt + 24 + optionalSize;
    for (quint16 index = 0; index < sections; ++index) {
        const auto offset = table + quint64(index) * 40;
        if (!image.has(offset, 40))
            break;
        const auto name = image.cString(offset, 8).toLower();
        if (name == QLatin1String(".rsrc")) {
            const auto rawSize = image.number<quint32>(offset + 16);
            const auto rawPtr = image.number<quint32>(offset + 20);
            if (rawSize > 0 && rawPtr > 0 && image.has(rawPtr, 1))
                return image.slice(rawPtr, std::min<quint64>(rawSize, maxBytes));
        }
    }
    return {};
}

QString extractAsciiAndUtf16LatinLower(const QByteArray &raw)
{
    QString result = QString::fromLatin1(raw.constData(), raw.size()).toLower();
    QString wide;
    wide.reserve(raw.size() / 2);
    for (int parity : {0, 1}) {
        wide.clear();
        for (int offset = parity; offset + 1 < raw.size(); offset += 2) {
            const char ch = raw[offset];
            wide.append(raw[offset + 1] == '\0' && ch >= 32 && ch <= 126
                        ? QLatin1Char(ch) : QLatin1Char('\n'));
        }
        result += QLatin1Char('\n');
        result += wide.toLower();
    }
    return result;
}

struct RequiredFontDescriptor {
    const char *canonical;
    const char *category;     // "cjk", "latin", "printing", "symbol", "barcode"
    const char *runtimeHint;  // e.g. "corefonts", "tahoma", "consolas", "cjkfonts", or ""
    const char *latinPattern; // lowercase regex (nullptr if none)
    const char *utf8Aliases;  // pipe-separated UTF-8 CJK aliases (nullptr if none)
};

constexpr RequiredFontDescriptor RequiredFontCatalog[] = {
    // Chinese & CJK UI / official printing fonts
    {"SimSun",          "cjk",      "cjkfonts",  R"(\bsimsun\b|simsun\.ttc)",           "宋体"},
    {"NSimSun",         "cjk",      "cjkfonts",  R"(\bnsimsun\b)",                      "新宋体"},
    {"Microsoft YaHei", "cjk",      "cjkfonts",  R"(microsoft yahei|msyh\.tt[cf])",     "微软雅黑"},
    {"SimHei",          "cjk",      "cjkfonts",  R"(\bsimhei\b|simhei\.ttf)",           "黑体"},
    {"KaiTi",           "printing", "cjkfonts",  R"(\bkaiti\b|kaiti_gb2312|simkai\.ttf)","楷体"},
    {"FangSong",        "printing", "cjkfonts",  R"(\bfangsong\b|fangsong_gb2312|simfang\.ttf)","仿宋"},
    {"STSong",          "printing", "cjkfonts",  R"(\bstsong\b)",                       "华文宋体"},
    {"DengXian",        "cjk",      "cjkfonts",  R"(\bdengxian\b|deng\.ttf)",           "等线"},
    {"MingLiU",         "cjk",      "cjkfonts",  R"(\bp?mingliu\b)",                    "細明體|新細明體"},
    {"YouYuan",         "cjk",      "cjkfonts",  R"(\byouyuan\b|simyou\.ttf)",          "幼圆"},
    {"LiSu",            "printing", "cjkfonts",  R"(\blisu\b|simli\.ttf)",              "隶书"},
    // Latin UI & office / printing fonts
    {"Arial",           "latin",    "corefonts", R"(\barial\b|arial\.ttf)",             nullptr},
    {"Times New Roman", "printing", "corefonts", R"(times new roman|times\.ttf)",       nullptr},
    {"Courier New",     "printing", "corefonts", R"(courier new|cour\.ttf)",            nullptr},
    {"Calibri",         "latin",    "",          R"(\bcalibri\b|calibri\.ttf)",         nullptr},
    {"Cambria",         "printing", "",          R"(\bcambria\b|cambria\.tt[cf])",      nullptr},
    {"Consolas",        "printing", "consolas",  R"(\bconsolas\b|consola\.ttf)",        nullptr},
    {"Segoe UI",        "latin",    "",          R"(segoe ui|segoeui\.ttf)",            nullptr},
    {"Tahoma",          "latin",    "tahoma",    R"(\btahoma\b|tahoma\.ttf)",           nullptr},
    {"Verdana",         "latin",    "corefonts", R"(\bverdana\b|verdana\.ttf)",         nullptr},
    {"Trebuchet MS",    "latin",    "corefonts", R"(trebuchet ms|trebuc\.ttf)",         nullptr},
    {"Comic Sans MS",   "latin",    "corefonts", R"(comic sans ms|comic\.ttf)",         nullptr},
    {"Microsoft Sans Serif","latin","",          R"(microsoft sans serif|micross\.ttf)",nullptr},
    {"MS Shell Dlg",    "latin",    "",          R"(ms shell dlg(?:\s*2)?)",            nullptr},
    // Symbol & barcode printing fonts
    {"Wingdings",       "symbol",   "",          R"(\bwingdings\b|wingding\.ttf)",      nullptr},
    {"Webdings",        "symbol",   "corefonts", R"(\bwebdings\b|webdings\.ttf)",       nullptr},
    {"Symbol",          "symbol",   "",          R"(symbol\.ttf)",                      nullptr},
    {"Barcode Font",    "barcode",  "",          R"(free 3 of 9|code\s*39\s*barcode|code\s*128\s*barcode|idautomation)", nullptr},
};

}

QJsonObject detectRequiredFonts(const QString &path, const QString &installer, const QStringList &imports)
{
    Q_UNUSED(installer);
    QStringList requiredFonts;
    QStringList categories;
    QStringList hints;
    bool usesPrinting = false;

    for (const auto &lib : imports) {
        if (lib.compare(QLatin1String("winspool.drv"), Qt::CaseInsensitive) == 0)
            usesPrinting = true;
    }

    try {
        const Image image(path);
        QList<QByteArray> chunks;
        chunks.append(image.slice(0, std::min<quint64>(image.size(), 4 * 1024 * 1024)));
        if (image.header()) {
            const auto rsrc = readPeResourceSection(image, 8 * 1024 * 1024);
            if (!rsrc.isEmpty())
                chunks.append(rsrc);
        }

        QString latinBlob;
        for (const auto &chunk : chunks) {
            latinBlob += extractAsciiAndUtf16LatinLower(chunk);
            latinBlob += QLatin1Char('\n');
        }

        if (!usesPrinting) {
            if (latinBlob.contains(QLatin1String("winspool.drv"))
                    || latinBlob.contains(QLatin1String("printdlgw"))
                    || latinBlob.contains(QLatin1String("printdlga"))
                    || latinBlob.contains(QLatin1String("startdocw"))
                    || latinBlob.contains(QLatin1String("pagesetupdlgw"))) {
                usesPrinting = true;
            }
        }

        for (const auto &desc : RequiredFontCatalog) {
            bool matched = false;
            if (desc.latinPattern) {
                const QRegularExpression rx(QString::fromLatin1(desc.latinPattern));
                if (rx.match(latinBlob).hasMatch())
                    matched = true;
            }
            if (!matched && desc.utf8Aliases) {
                const auto aliases = QString::fromUtf8(desc.utf8Aliases).split(QLatin1Char('|'), QString::SkipEmptyParts);
                for (const auto &alias : aliases) {
                    const auto utf8 = alias.toUtf8();
                    const auto utf16 = utf16LeBytes(alias);
                    for (const auto &chunk : chunks) {
                        if (chunk.contains(utf8) || chunk.contains(utf16)) {
                            matched = true;
                            break;
                        }
                    }
                    if (matched)
                        break;
                }
            }
            if (matched) {
                const auto canonical = QString::fromLatin1(desc.canonical);
                if (!requiredFonts.contains(canonical))
                    requiredFonts.append(canonical);
                const auto cat = QString::fromLatin1(desc.category);
                if (!categories.contains(cat))
                    categories.append(cat);
                if (cat == QLatin1String("printing") || canonical == QLatin1String("SimSun")
                        || canonical == QLatin1String("NSimSun") || canonical == QLatin1String("SimHei")) {
                    if (!categories.contains(QStringLiteral("cjk")) && (canonical == QLatin1String("KaiTi")
                            || canonical == QLatin1String("FangSong") || canonical == QLatin1String("STSong")
                            || canonical == QLatin1String("LiSu")))
                        categories.append(QStringLiteral("cjk"));
                }
                if (desc.runtimeHint && desc.runtimeHint[0] != '\0') {
                    const auto hint = QString::fromLatin1(desc.runtimeHint);
                    if (!hints.contains(hint))
                        hints.append(hint);
                }
            }
        }
    } catch (const Error &) {
        return {};
    }

    if (usesPrinting && !categories.contains(QStringLiteral("printing")))
        categories.append(QStringLiteral("printing"));
    requiredFonts.sort();
    categories.sort();
    hints.sort();
    return QJsonObject{
        {"required_fonts", jsonArray(requiredFonts)},
        {"categories", jsonArray(categories)},
        {"runtime_hints", jsonArray(hints)},
        {"uses_printing", usesPrinting}
    };
}

bool referencesDirectWrite(const QString &path)
{
    try {
        const Image image(path);
        return image.header() && featureStrings(image).contains("dwrite.dll");
    } catch (const Error &) {
        return false;
    }
}

QString runtimeCacheSubdirectory(const QString &verb)
{
    for (const auto &rule : FontRules)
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

bool isInstallBuilderInstaller(const QString &path)
{
    const Image image(path);
    return image.header() && installBuilderMarkers(featureStrings(image));
}

bool isSquirrelSetup(const QString &path)
{
    return QFileInfo(path).suffix().compare("exe",Qt::CaseInsensitive)==0 && embeddedSquirrelInstaller(Image(path));
}

bool detectNsisCrcMismatch(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return false;
    const qint64 signedSize = file.size();
    if (signedSize < 512 + 32)
        return false;
    const quint64 fileSize = static_cast<quint64>(signedSize);

    const quint64 scanLen = std::min<quint64>(fileSize, 512ULL * 1024ULL);
    const QByteArray head = file.read(static_cast<qint64>(scanLen));
    const auto *base = reinterpret_cast<const unsigned char *>(head.constData());
    const auto *end = base + static_cast<size_t>(head.size());
    const quint64 headLen = static_cast<quint64>(head.size());

    static const unsigned char kNsisSig[16] = {
        0xef, 0xbe, 0xad, 0xde,
        'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'
    };

    quint64 nsisOff = 0;
    quint32 flags = 0;
    quint32 dataLen = 0;
    bool found = false;
    for (quint64 off = 512; headLen >= off && (headLen - off) >= 28; off += 512) {
        const auto *ptr = base + static_cast<size_t>(off);
        if (static_cast<size_t>(end - ptr) < 28)
            break;
        if (std::memcmp(ptr + 4, kNsisSig, sizeof(kNsisSig)) == 0) {
            flags = qFromLittleEndian<quint32>(ptr);
            const quint32 hdrLen = qFromLittleEndian<quint32>(ptr + 20);
            dataLen = qFromLittleEndian<quint32>(ptr + 24);
            if (hdrLen >= 28 && dataLen >= 32 && fileSize >= off && (fileSize - off) >= quint64(dataLen)) {
                nsisOff = off;
                found = true;
                break;
            }
        }
    }
    if (!found)
        return false;
    // FH_FLAGS_NO_CRC (0x4): installer explicitly disables NSIS CRC self-check.
    if ((flags & 0x4u) != 0)
        return false;

    const quint64 crcPos = nsisOff + quint64(dataLen) - 4;
    if (crcPos < 512 || fileSize < 4 || crcPos > fileSize - 4)
        return false;

    if (!file.seek(static_cast<qint64>(crcPos)))
        return false;
    unsigned char storedBuf[4] = {};
    if (file.read(reinterpret_cast<char *>(storedBuf), 4) != 4)
        return false;
    const quint32 storedCrc = qFromLittleEndian<quint32>(storedBuf);

    if (!file.seek(0))
        return false;
    uLong crc0 = crc32(0L, Z_NULL, 0);
    uLong crc512 = crc32(0L, Z_NULL, 0);
    unsigned char chunk[65536];
    quint64 pos = 0;
    while (pos < crcPos) {
        const quint64 remain = crcPos - pos;
        const qint64 want = static_cast<qint64>(std::min<quint64>(remain, sizeof(chunk)));
        const qint64 got = file.read(reinterpret_cast<char *>(chunk), want);
        if (got <= 0)
            return false;
        const quint64 ugot = static_cast<quint64>(got);
        crc0 = crc32(crc0, chunk, static_cast<uInt>(ugot));
        if (pos >= 512) {
            crc512 = crc32(crc512, chunk, static_cast<uInt>(ugot));
        } else if (ugot > 512 - pos) {
            const quint64 skip = 512 - pos;
            crc512 = crc32(crc512, chunk + skip, static_cast<uInt>(ugot - skip));
        }
        pos += ugot;
    }
    return (static_cast<quint32>(crc512 & 0xffffffffUL) != storedCrc)
        && (static_cast<quint32>(crc0 & 0xffffffffUL) != storedCrc);
}

bool detectPeChecksumMismatch(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return false;
    const qint64 signedSize = file.size();
    if (signedSize < 0x80 || signedSize > 0xffffffffLL)
        return false;
    const quint64 fileSize = static_cast<quint64>(signedSize);

    unsigned char dos[64] = {};
    if (file.read(reinterpret_cast<char *>(dos), sizeof(dos)) != qint64(sizeof(dos)))
        return false;
    if (dos[0] != 'M' || dos[1] != 'Z')
        return false;
    const quint64 peOff = quint64(qFromLittleEndian<quint32>(dos + 0x3c));
    if (peOff > fileSize || fileSize - peOff < 24 + 68)
        return false;

    if (!file.seek(static_cast<qint64>(peOff)))
        return false;
    unsigned char peHdr[24 + 68] = {};
    if (file.read(reinterpret_cast<char *>(peHdr), sizeof(peHdr)) != qint64(sizeof(peHdr)))
        return false;
    if (peHdr[0] != 'P' || peHdr[1] != 'E' || peHdr[2] != 0 || peHdr[3] != 0)
        return false;
    const quint16 optSize = qFromLittleEndian<quint16>(peHdr + 20);
    const quint16 magic = qFromLittleEndian<quint16>(peHdr + 24);
    if (optSize < 68 || (magic != 0x10bu && magic != 0x20bu))
        return false;
    const quint32 storedChecksum = qFromLittleEndian<quint32>(peHdr + 24 + 64);
    if (storedChecksum == 0)
        return false;

    const quint64 csumOff = peOff + 24 + 64;
    if (!file.seek(0))
        return false;
    unsigned char chunk[65536];
    quint64 pos = 0;
    quint32 sum = 0;
    quint8 lowByte = 0;
    while (pos < fileSize) {
        const quint64 remain = fileSize - pos;
        const qint64 want = static_cast<qint64>(std::min<quint64>(remain, sizeof(chunk)));
        const qint64 got = file.read(reinterpret_cast<char *>(chunk), want);
        if (got <= 0)
            return false;
        const quint64 ugot = static_cast<quint64>(got);
        for (quint64 i = 0; i < ugot; ++i) {
            const quint8 b = (pos >= csumOff && pos < csumOff + 4) ? 0u : chunk[i];
            if ((pos & 1u) == 0u) {
                lowByte = b;
            } else {
                sum += quint32(lowByte) | (quint32(b) << 8);
                sum = (sum & 0xffffu) + (sum >> 16);
            }
            ++pos;
        }
    }
    if ((pos & 1u) != 0u) {
        sum += quint32(lowByte);
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    const quint32 computed = static_cast<quint32>((quint64(sum) + fileSize) & 0xffffffffULL);
    return computed != storedChecksum;
}

bool isTaggedOmahaInstaller(const QString &path)
{
    return taggedOmahaInstaller(Image(path));
}

bool isSevenZipInstaller(const QString &path)
{
    return sevenZipInstaller(Image(path));
}

bool isManagedExecutable(const QString &path)
{
    try {
        const Image image(path);
        const auto header=image.header();
        if (!header || (image.number<quint16>(header+22)&0x2000))
            return false;
        const auto optional=header+24;
        const auto magic=image.number<quint16>(optional);
        const auto directories=optional+(magic==0x20b?112:96);
        const auto clr=directories+14*8;
        const auto size=image.number<quint16>(header+20);
        return (magic==0x10b || magic==0x20b) && clr+8<=optional+size && image.has(optional,size)
            && image.number<quint32>(directories-4)>14
            && image.number<quint32>(clr)!=0 && image.number<quint32>(clr+4)>=72;
    } catch (const Error &) {
        return false;
    }
}

QStringList executableImportLibraries(const QString &path)
{
    QStringList libraries;
    try {
        const Image image(path);
        const auto header = image.header();
        if (!header)
            return {};
        const auto sectionCount = image.number<quint16>(header + 6);
        const auto optSize = image.number<quint16>(header + 20);
        const auto option = header + 24;
        const auto magic = image.number<quint16>(option);
        if ((magic != 0x10b && magic != 0x20b) || !image.has(option, optSize))
            return {};
        const bool plus = (magic == 0x20b);
        const auto dirs = option + (plus ? 112 : 96);
        if (dirs + 16 > option + optSize || image.number<quint32>(dirs - 4) < 2)
            return {};
        const auto importRva = image.number<quint32>(dirs + 8);
        if (!importRva)
            return {};
        struct Sec { quint64 va, rawSize, rawOff; };
        QList<Sec> sections;
        const auto secTable = option + optSize;
        for (int i = 0; i < sectionCount && i < 256; ++i) {
            const auto off = secTable + quint64(i) * 40;
            if (!image.has(off, 40))
                break;
            sections.append({image.number<quint32>(off + 12), image.number<quint32>(off + 16), image.number<quint32>(off + 20)});
        }
        const auto locate = [&](quint64 rva) -> quint64 {
            for (const auto &s : sections)
                if (rva >= s.va && rva - s.va < s.rawSize)
                    return s.rawOff + (rva - s.va);
            return 0;
        };
        const auto start = locate(importRva);
        for (int i = 0; start && i < 4096; ++i) {
            const auto desc = start + quint64(i) * 20;
            if (!image.has(desc, 20))
                break;
            const auto nameOff = locate(image.number<quint32>(desc + 12));
            const auto lib = nameOff ? image.cString(nameOff).toLower() : QString{};
            if (lib.isEmpty())
                break;
            if (!libraries.contains(lib))
                libraries.append(lib);
        }
    } catch (const Error &) {
        return {};
    }
    return libraries;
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

bool declaresWow64Entry(const QString &launcher,const QString &candidate)
{
    const QFileInfo source(launcher),target(candidate);
    const auto relative=source.dir().relativeFilePath(target.absoluteFilePath());
    if (relative.compare("x64/"+source.fileName(),Qt::CaseInsensitive)!=0
            || target.canonicalFilePath()!=target.absoluteFilePath() || source.canonicalFilePath()!=source.absoluteFilePath())
        return false;
    try {
        const Image wrapper(launcher),native(candidate);
        const auto executable=[](const Image &image,quint16 cpu,quint16 magic) {
            const auto h=image.header();
            return h && image.has(h+24,70) && image.number<quint16>(h+4)==cpu
                && (image.number<quint16>(h+22)&0x2002)==2 && image.number<quint16>(h+24)==magic
                && image.number<quint16>(h+24+68)==2;
        };
        if (!executable(wrapper,0x14c,0x10b) || !executable(native,0x8664,0x20b))
            return false;
        const auto data=wrapper.slice(0,qMin<quint64>(wrapper.size(),4*1024*1024));
        const auto path=QString(relative).replace('/','\\');
        const QByteArray wide(reinterpret_cast<const char *>(path.utf16()),path.size()*2);
        const auto folded=data.toLower();
        return data.contains("IsWow64Process") && (data.contains("ShellExecute") || data.contains("CreateProcess"))
            && (folded.contains('\0'+path.toLatin1().toLower()+'\0')
                || folded.contains(QByteArray(2,'\0')+wide.toLower()+QByteArray(2,'\0')));
    } catch (const Error &) {
        return false;
    }
}

QString squirrelProductEntry(const QString &launcher)
{
    const QFileInfo stub(launcher);
    const auto root=stub.dir();
    if (stub.canonicalFilePath()!=stub.absoluteFilePath() || !QFileInfo(root.filePath("Update.exe")).isFile()
            || !QFileInfo(root.filePath("packages/RELEASES")).isFile())
        return {};
    const auto versions=root.entryInfoList({"app-*"},QDir::Dirs|QDir::NoDotAndDotDot);
    static const QRegularExpression version(R"(^app-[0-9]+(?:\.[0-9]+){1,3}(?:-[a-zA-Z0-9.-]+)?$)");
    if (versions.size()!=1 || !version.match(versions.first().fileName()).hasMatch()) return {};
    const QFileInfo product(QDir(versions.first().absoluteFilePath()).filePath(stub.fileName()));
    if (!product.isFile() || product.canonicalFilePath()!=product.absoluteFilePath()) return {};
    try {
        const Image wrapper(launcher),target(product.absoluteFilePath());
        const auto header=target.header();
        if (!wrapper.header() || !header || (target.number<quint16>(header+22)&0x2002)!=2) return {};
        const auto data=wrapper.slice(0,qMin<quint64>(wrapper.size(),2*1024*1024));
        if (data.contains("StubExecutable.pdb") && data.contains(QByteArrayLiteral("\\\0a\0p\0p\0-\0*\0")))
            return product.absoluteFilePath();
    } catch (const Error &) {}
    return {};
}

bool isConsoleExecutable(const QString &path)
{
    try {
        const Image image(path);
        const auto header=image.header();
        const auto magic=image.number<quint16>(header+24);
        const auto optionalSize=image.number<quint16>(header+20);
        return header && !(image.number<quint16>(header+22)&0x2000)
            && (magic==0x10b || magic==0x20b) && optionalSize>=70 && image.has(header+24,optionalSize)
            && image.number<quint16>(header+24+68)==3;
    } catch (const Error &) {
        return false;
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

    auto archive = QHash<QString,QString>{{"zip","zip"},{"7z","7z"},{"rar","rar"},{"gz","gz"},{"tar","tar"}}.value(suffix);
    for (const auto &magic : QList<QPair<QByteArray,QString>>{{"504b0304","zip"},{"377abcaf271c","7z"},
            {"526172211a07","rar"},{"1f8b","gzip"}}) {
        const auto bytes = QByteArray::fromHex(magic.first);
        if (image.slice(0, bytes.size()) == bytes)
            archive = magic.second;
    }
    const auto nt = image.header();
    const bool pe = nt && archive.isEmpty();
    if (!pe && archive.isEmpty() && !(suffix == "msi" && image.slice(0, 8) == Ole))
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
            const auto rule = std::find_if(std::begin(Rules), std::end(Rules),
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
    if (pe && !silentArguments("manifest-exe",hash).isEmpty()) {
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
    if (targetArch!=arch)
        evidence.append("installer:payload-architecture="+targetArch);
    auto targetWindows=installerWindowsVersion(hash,targetArch);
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
    QJsonObject plan{{"schema_version",1},{"appid",slug+'-'+hash.left(8)},{"name",name},{"sha256",hash},{"md5",fileMd5},
        {"size",double(image.size())},{"source_exe",path},{"win_version",targetWindows},{"arch",targetArch},
        {"kind",kind},{"installer",installer},{"framework",runtime},{"silent_args",silentArguments(installer,hash)},
        {"dependencies",deps},{"imports",jsonArray(libraries)},{"notes",notes},{"evidence",evidence},
        {"confidence",pe ? (libraries.isEmpty() ? .6 : .85) : .4},
        {"backend","rules"},{"installer_rules_revision",InstallerRulesRevision},{"ai_rules_revision",RulesVersion},{"needs_extraction",extraction},{"needs_manual",manual || extraction},
        {"required_fonts",fontProfile["required_fonts"]},{"font_profile",fontProfile}};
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

QString findRea(const Paths &paths)
{
    if (qEnvironmentVariableIsSet("EXE_MANAGER_REA"))
        return QStandardPaths::findExecutable(qEnvironmentVariable("EXE_MANAGER_REA"));
    const auto bundled=bundledAnalysisDirectory();
    if (!bundled.isEmpty())
        return bundled+ReaRelativePath;
    const auto managed=paths.root+"/analysis-runtime"+ReaRelativePath;
    return QFileInfo(managed).isExecutable() ? managed : QStandardPaths::findExecutable("rea");
}

QProcessEnvironment reaCommandEnvironment(const Paths &paths, const QString &rea)
{
    for (const auto &candidate : {bundledAnalysisDirectory(), paths.root+"/analysis-runtime"}) {
        if (!candidate.isEmpty() && rea==candidate+ReaRelativePath)
            return reaEnvironment(candidate);
    }
    return reaEnvironment();
}

QString modelName(const Paths &paths)
{
    return (qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_MODEL") ? qEnvironmentVariable("EXEHARBOR_OLLAMA_MODEL")
        : value(readObject(paths.config + "/ollama.json"), "model")).trimmed();
}

QJsonObject modelSuggestions(const Paths &paths, const QString &model, const QJsonObject &evidence, int timeoutMs)
{
    const int port = qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_PORT") ? qEnvironmentVariableIntValue("EXEHARBOR_OLLAMA_PORT")
        : readObject(paths.config + "/ollama.json").value("port").toInt(11434);
    if (port < 1 || port > 65535)
        return {};
    QJsonObject context = evidence;
    QJsonArray dllCandidates = context["imports"].toArray();
    for (const auto &item : context["rea_detected"].toArray())
        if (!dllCandidates.contains(item))
            dllCandidates.append(item);
    context.insert("imports", dllCandidates);
    QJsonObject properties;
    QJsonArray fields;
    for (const auto &pair : QList<QPair<QString,QString>>{{"dlls_to_confirm","imports"},{"runtime_hints","known_runtimes"}}) {
        const auto candidates = context[pair.second].toArray();
        QJsonObject items{{"type","string"}};
        if (!candidates.isEmpty())
            items.insert("enum", candidates);
        properties.insert(pair.first,QJsonObject{{"type","array"},{"items",items},
                                                  {"maxItems",qMin(8,int(candidates.size()))}});
        fields.append(pair.first);
    }
    QJsonObject payload{{"model",model},{"stream",false},
        {"messages",QJsonArray{QJsonObject{{"role","system"},{"content","Return only observed DLL names and allowed runtime identifiers. Names in rea_detected are delay-load entries reported by REA; keep one only when the evidence supports it. packed=true means REA structure facts suggest packing, so prefer no runtime hint."}},
                               QJsonObject{{"role","user"},{"content",compact(context)}}}},
        {"format",QJsonObject{{"type","object"},{"properties",properties},{"required",fields},{"additionalProperties",false}}},
        {"options",QJsonObject{{"temperature",0},{"num_predict",256}}}};
    try {
        const auto reply = http(QUrl(QString("http://127.0.0.1:%1/api/chat").arg(port)), "POST",
                                compact(payload).toUtf8(), {{"Content-Type","application/json"}}, timeoutMs, 65536);
        if (reply.status != 200)
            return {};
        const auto report = parseJson(reply.body).toObject()["message"].toObject();
        const auto result = parseJson(value(report, "content").toUtf8()).toObject();
        if (result.value("dlls_to_confirm").isArray() && result.value("runtime_hints").isArray())
            return result;
    } catch (const Error &) {}
    return {};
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
        if (image.slice(0, 8) != Ole)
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

QJsonObject setupAnalysis(const Paths &paths, const QString &ghidra, const QString &archive)
{
    const auto runtime = paths.root + "/analysis-runtime";
    const auto bundled=bundledAnalysisDirectory();
    if (!bundled.isEmpty() && ghidra.isEmpty() && archive.isEmpty()) {
        checkedCommand(bundled+ReaRelativePath, {"doctor","--provider","ghidra","--json"}, 180000, reaEnvironment(bundled));
        return {{"path",bundled},{"ready",true}};
    }
    const auto &rea=ReaRelativePath;
    const FileLock lock(paths.root + "/.analysis-setup.lock");
    if (!QFileInfo(runtime).isDir()) {
        const auto node = QStandardPaths::findExecutable("node");
        const auto npm = QStandardPaths::findExecutable("npm");
        auto java = qEnvironmentVariable("JAVA_HOME");
        const auto javac = java.isEmpty() ? QStandardPaths::findExecutable("javac") : java + "/bin/javac";
        if (node.isEmpty() || npm.isEmpty() || javac.isEmpty())
            throw Error(QStringLiteral("请准备 Node.js、npm 和 64 位 JDK 25 或更新版本。"));
        const auto javaVersion = QRegularExpression("^javac (\\d+)").match(checkedCommand(javac, {"--version"}, 10000));
        const auto nodeVersion = QRegularExpression("^v(\\d+)\\.(\\d+)\\.(\\d+)$")
            .match(checkedCommand(node, {"--version"}, 10000));
        const int major = nodeVersion.captured(1).toInt();
        const int minorPatch = nodeVersion.captured(2).toInt()*1000 + nodeVersion.captured(3).toInt();
        if (javaVersion.captured(1).toInt() < 25 || !((major == 22 && minorPatch >= 23004)
                || (major == 24 && minorPatch >= 22001) || (major == 26 && minorPatch >= 12001) || major > 26))
            throw Error(QStringLiteral("Node.js 或 JDK 版本不符合 REA/Ghidra 要求。"),1,{{"reason","analysis_tool_unavailable"}});
        if (java.isEmpty())
            java = QFileInfo(QFileInfo(javac).canonicalFilePath()).absoluteDir().absoluteFilePath("..");
        QTemporaryDir temporary(paths.root + "/.analysis-setup-XXXXXX");
        if (!temporary.isValid())
            throw Error(QStringLiteral("无法创建分析部署临时目录。"));
        const auto stage = temporary.filePath("bundle");
        makeDirectory(stage);
        auto ghidraFolder = ghidra.isEmpty() ? QStringLiteral("ghidra_12.2_PUBLIC") : absolutePath(ghidra);
        if (ghidra.isEmpty()) {
            const auto release = archive.isEmpty() ? temporary.filePath("ghidra.zip") : absolutePath(archive);
            if (archive.isEmpty())
                checkedCommand("curl", {"--fail","--location","--max-time","600","--max-filesize","569712708",
                    "--output",release,"https://github.com/NationalSecurityAgency/ghidra/releases/download/"
                    "Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"}, 610000);
            if (QFileInfo(release).size() != 569712708 || sha256(release) !=
                    "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67")
                throw Error(QStringLiteral("Ghidra 发布包的 SHA-256 或文件大小不符。"));
            checkedCommand("unzip", {"-q",release,"-d",stage}, 600000);
        }
        if (!QFileInfo(QDir(stage).absoluteFilePath(ghidraFolder + "/support/analyzeHeadless")).isFile())
            throw Error(QStringLiteral("找不到 Ghidra 的 support/analyzeHeadless。"));
        writeFile(stage + "/runtime.json", compact(QJsonObject{{"node_bin",QFileInfo(node).absolutePath()},
                  {"java_home",java},{"ghidra",ghidraFolder}}).toUtf8());
        auto env = reaEnvironment(stage);
        env.insert("npm_config_cache", temporary.filePath("npm-cache"));
        checkedCommand(npm, {"install","--prefix",stage+"/npm","--no-audit","--no-fund","--engine-strict","rea-agents@6.10.1"},
                       600000, env);
        checkedCommand(stage + rea, {"doctor","--provider","ghidra","--json"}, 180000, env);
        if (!QDir().rename(stage, runtime))
            throw Error(QStringLiteral("无法发布分析运行时。"));
    } else {
        checkedCommand(runtime + rea, {"doctor","--provider","ghidra","--json"}, 180000, reaEnvironment(runtime));
    }
    return {{"path",runtime},{"ready",true}};
}

}
