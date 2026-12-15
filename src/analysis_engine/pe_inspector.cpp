#include "analysis_internal.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryFile>
#include <QtEndian>
#include <algorithm>
#include <cstring>
#include <zlib.h>

namespace ExeHarbor {

const QVector<RuntimeRule> &runtimeRules()
{
    static const QVector<RuntimeRule> rules = {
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
    return rules;
}

const QVector<FontRule> &fontRules()
{
    static const QVector<FontRule> rules = {
        {"arial","arial","corefonts"}, {"courier new","courier","corefonts"},
        {"times new roman","times","corefonts"}, {"trebuchet ms","trebuchet","corefonts"},
        {"verdana","verdana","corefonts"}, {"tahoma","tahoma","tahoma"},
        {"consolas","consolas","PowerPointViewer"},
    };
    return rules;
}

QString machine(quint16 id)
{
    return QHash<quint16, QString>{{0x14c,"x86"},{0x8664,"x64"},{0x1c0,"arm"},
                                  {0x1c4,"armv7"},{0xaa64,"arm64"}}.value(id, "unknown");
}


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
        for (const auto &rule : fontRules()) {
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

} // namespace ExeHarbor
