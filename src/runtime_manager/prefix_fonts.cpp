#include "lifecycle.h"
#include "prefix_manager.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QtEndian>
#include <algorithm>

namespace ExeHarbor {

namespace {

QString escapeRegString(QString text)
{
    text.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
    text.replace(QLatin1Char('"'), QStringLiteral("\\\""));
    return text;
}

QString encodeRegMultiSz(const QStringList &items)
{
    QByteArray utf16;
    for (const auto &item : items) {
        for (const QChar ch : item) {
            const quint16 unit = ch.unicode();
            utf16.append(char(unit & 0xFF));
            utf16.append(char((unit >> 8) & 0xFF));
        }
        utf16.append('\0');
        utf16.append('\0');
    }
    utf16.append('\0');
    utf16.append('\0');
    QStringList hexBytes;
    hexBytes.reserve(utf16.size());
    for (unsigned char byte : utf16)
        hexBytes.append(QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')));
    return QStringLiteral("hex(7):") + hexBytes.join(QLatin1Char(','));
}

QByteArray toUtf16LeWithBom(const QString &text)
{
    QByteArray out;
    out.reserve(text.size() * 2 + 2);
    out.append(char(0xFF));
    out.append(char(0xFE));
    for (const QChar ch : text) {
        const quint16 unit = ch.unicode();
        out.append(char(unit & 0xFF));
        out.append(char((unit >> 8) & 0xFF));
    }
    return out;
}

QString locatePrefixFontsDir(const QString &prefix)
{
    const QString windows = prefix + QStringLiteral("/drive_c/windows");
    const auto dirs = QDir(windows).entryList(QStringList{QStringLiteral("[Ff][Oo][Nn][Tt][Ss]")},
                                              QDir::Dirs | QDir::NoSymLinks);
    if (!dirs.isEmpty())
        return windows + QLatin1Char('/') + dirs.first();
    const QString created = windows + QStringLiteral("/Fonts");
    makeDirectory(created);
    return created;
}

}

QString buildPrefixFontsRegistry(const QString &fontsDir)
{
    const QStringList filters{QStringLiteral("*.ttf"), QStringLiteral("*.TTF"),
                              QStringLiteral("*.ttc"), QStringLiteral("*.TTC"),
                              QStringLiteral("*.otf"), QStringLiteral("*.OTF")};
    QMap<QString, QString> present;
    for (const auto &info : QDir(fontsDir).entryInfoList(filters, QDir::Files | QDir::Readable, QDir::Name))
        present.insert(info.fileName().toLower(), info.fileName());
    if (present.isEmpty())
        return {};

    auto hasAny = [&](std::initializer_list<const char *> names) -> QString {
        for (const char *name : names) {
            const auto key = QString::fromLatin1(name).toLower();
            if (present.contains(key))
                return present.value(key);
        }
        return {};
    };

    const bool hasSimSun = !hasAny({"simsun.ttc", "simsun.ttf"}).isEmpty();
    const bool hasMsyh = !hasAny({"msyh.ttc", "msyh.ttf"}).isEmpty();
    const bool hasSimHei = !hasAny({"simhei.ttf"}).isEmpty();
    const bool hasKaiTi = !hasAny({"simkai.ttf", "kaiti.ttf"}).isEmpty();
    const bool hasFangSong = !hasAny({"simfang.ttf", "fangsong.ttf"}).isEmpty();
    const bool hasDengXian = !hasAny({"deng.ttf", "dengxian.ttf"}).isEmpty();
    const bool hasArial = !hasAny({"arial.ttf"}).isEmpty();
    const bool hasTimes = !hasAny({"times.ttf"}).isEmpty();
    const bool hasCourier = !hasAny({"cour.ttf"}).isEmpty();
    const bool hasCalibri = !hasAny({"calibri.ttf"}).isEmpty();
    const bool hasCambria = !hasAny({"cambria.ttc", "cambria.ttf"}).isEmpty();
    const bool hasConsolas = !hasAny({"consola.ttf"}).isEmpty();
    const bool hasSegoeUi = !hasAny({"segoeui.ttf"}).isEmpty();
    const bool hasTahoma = !hasAny({"tahoma.ttf"}).isEmpty();
    const bool hasVerdana = !hasAny({"verdana.ttf"}).isEmpty();
    const bool hasGeorgia = !hasAny({"georgia.ttf"}).isEmpty();
    const bool hasTrebuchet = !hasAny({"trebuc.ttf"}).isEmpty();
    const bool hasComic = !hasAny({"comic.ttf"}).isEmpty();
    const QString mdl2File = hasAny({"segmdl2.ttf", "exeharbor-segoe-mdl2.ttf"});
    const QString fluentFile = hasAny({"segoeicons.ttf", "exeharbor-segoe-fluent.ttf"});
    const bool hasMdl2 = !mdl2File.isEmpty();
    const bool hasFluent = !fluentFile.isEmpty();

    QString cjkSans;
    if (hasMsyh) cjkSans = QStringLiteral("Microsoft YaHei");
    else if (present.contains(QStringLiteral("notosanscjk-regular.ttc"))) cjkSans = QStringLiteral("Noto Sans CJK SC");
    else if (present.contains(QStringLiteral("wqy-zenhei.ttc"))) cjkSans = QStringLiteral("WenQuanYi Zen Hei");
    else if (present.contains(QStringLiteral("wqy-microhei.ttc"))) cjkSans = QStringLiteral("WenQuanYi Micro Hei");

    QString cjkSerif;
    if (hasSimSun) cjkSerif = QStringLiteral("SimSun");
    else if (present.contains(QStringLiteral("notoserifcjk-regular.ttc"))) cjkSerif = QStringLiteral("Noto Serif CJK SC");
    else cjkSerif = cjkSans;

    QString latinSans;
    if (present.contains(QStringLiteral("liberationsans-regular.ttf"))) latinSans = QStringLiteral("Liberation Sans");
    else if (present.contains(QStringLiteral("dejavusans.ttf"))) latinSans = QStringLiteral("DejaVu Sans");
    else latinSans = cjkSans;

    QString latinSerif;
    if (present.contains(QStringLiteral("liberationserif-regular.ttf"))) latinSerif = QStringLiteral("Liberation Serif");
    else if (present.contains(QStringLiteral("dejavuserif.ttf"))) latinSerif = QStringLiteral("DejaVu Serif");
    else latinSerif = cjkSerif;

    QString latinMono;
    if (present.contains(QStringLiteral("liberationmono-regular.ttf"))) latinMono = QStringLiteral("Liberation Mono");
    else if (present.contains(QStringLiteral("dejavusansmono.ttf"))) latinMono = QStringLiteral("DejaVu Sans Mono");
    else latinMono = latinSans;

    static const QMap<QString, QString> knownDisplayNames{
        {QStringLiteral("simsun.ttc"), QStringLiteral("SimSun & NSimSun (TrueType)")},
        {QStringLiteral("simsun.ttf"), QStringLiteral("SimSun (TrueType)")},
        {QStringLiteral("msyh.ttc"), QStringLiteral("Microsoft YaHei & Microsoft YaHei UI (TrueType)")},
        {QStringLiteral("msyh.ttf"), QStringLiteral("Microsoft YaHei (TrueType)")},
        {QStringLiteral("msyhbd.ttc"), QStringLiteral("Microsoft YaHei Bold & Microsoft YaHei UI Bold (TrueType)")},
        {QStringLiteral("msyhbd.ttf"), QStringLiteral("Microsoft YaHei Bold (TrueType)")},
        {QStringLiteral("simhei.ttf"), QStringLiteral("SimHei (TrueType)")},
        {QStringLiteral("simkai.ttf"), QStringLiteral("KaiTi (TrueType)")},
        {QStringLiteral("simfang.ttf"), QStringLiteral("FangSong (TrueType)")},
        {QStringLiteral("deng.ttf"), QStringLiteral("DengXian (TrueType)")},
        {QStringLiteral("arial.ttf"), QStringLiteral("Arial (TrueType)")},
        {QStringLiteral("arialbd.ttf"), QStringLiteral("Arial Bold (TrueType)")},
        {QStringLiteral("ariali.ttf"), QStringLiteral("Arial Italic (TrueType)")},
        {QStringLiteral("arialbi.ttf"), QStringLiteral("Arial Bold Italic (TrueType)")},
        {QStringLiteral("times.ttf"), QStringLiteral("Times New Roman (TrueType)")},
        {QStringLiteral("timesbd.ttf"), QStringLiteral("Times New Roman Bold (TrueType)")},
        {QStringLiteral("timesi.ttf"), QStringLiteral("Times New Roman Italic (TrueType)")},
        {QStringLiteral("timesbi.ttf"), QStringLiteral("Times New Roman Bold Italic (TrueType)")},
        {QStringLiteral("cour.ttf"), QStringLiteral("Courier New (TrueType)")},
        {QStringLiteral("courbd.ttf"), QStringLiteral("Courier New Bold (TrueType)")},
        {QStringLiteral("calibri.ttf"), QStringLiteral("Calibri (TrueType)")},
        {QStringLiteral("cambria.ttc"), QStringLiteral("Cambria & Cambria Math (TrueType)")},
        {QStringLiteral("consola.ttf"), QStringLiteral("Consolas (TrueType)")},
        {QStringLiteral("segoeui.ttf"), QStringLiteral("Segoe UI (TrueType)")},
        {QStringLiteral("tahoma.ttf"), QStringLiteral("Tahoma (TrueType)")},
        {QStringLiteral("verdana.ttf"), QStringLiteral("Verdana (TrueType)")},
        {QStringLiteral("wingding.ttf"), QStringLiteral("Wingdings (TrueType)")},
        {QStringLiteral("symbol.ttf"), QStringLiteral("Symbol (TrueType)")},
        {QStringLiteral("segmdl2.ttf"), QStringLiteral("Segoe MDL2 Assets (TrueType)")},
        {QStringLiteral("segoeicons.ttf"), QStringLiteral("Segoe Fluent Icons (TrueType)")},
        {QStringLiteral("exeharbor-segoe-mdl2.ttf"), QStringLiteral("Segoe MDL2 Assets (TrueType)")},
        {QStringLiteral("exeharbor-segoe-fluent.ttf"), QStringLiteral("Segoe Fluent Icons (TrueType)")},
        {QStringLiteral("notosanscjk-regular.ttc"), QStringLiteral("Noto Sans CJK SC (TrueType)")},
        {QStringLiteral("notosanscjk-bold.ttc"), QStringLiteral("Noto Sans CJK SC Bold (TrueType)")},
        {QStringLiteral("notoserifcjk-regular.ttc"), QStringLiteral("Noto Serif CJK SC (TrueType)")},
        {QStringLiteral("notoserifcjk-bold.ttc"), QStringLiteral("Noto Serif CJK SC Bold (TrueType)")},
        {QStringLiteral("wqy-zenhei.ttc"), QStringLiteral("WenQuanYi Zen Hei (TrueType)")},
        {QStringLiteral("wqy-microhei.ttc"), QStringLiteral("WenQuanYi Micro Hei (TrueType)")},
        {QStringLiteral("liberationsans-regular.ttf"), QStringLiteral("Liberation Sans (TrueType)")},
        {QStringLiteral("liberationsans-bold.ttf"), QStringLiteral("Liberation Sans Bold (TrueType)")},
        {QStringLiteral("liberationsans-italic.ttf"), QStringLiteral("Liberation Sans Italic (TrueType)")},
        {QStringLiteral("liberationsans-bolditalic.ttf"), QStringLiteral("Liberation Sans Bold Italic (TrueType)")},
        {QStringLiteral("liberationserif-regular.ttf"), QStringLiteral("Liberation Serif (TrueType)")},
        {QStringLiteral("liberationserif-bold.ttf"), QStringLiteral("Liberation Serif Bold (TrueType)")},
        {QStringLiteral("liberationserif-italic.ttf"), QStringLiteral("Liberation Serif Italic (TrueType)")},
        {QStringLiteral("liberationserif-bolditalic.ttf"), QStringLiteral("Liberation Serif Bold Italic (TrueType)")},
        {QStringLiteral("liberationmono-regular.ttf"), QStringLiteral("Liberation Mono (TrueType)")},
        {QStringLiteral("liberationmono-bold.ttf"), QStringLiteral("Liberation Mono Bold (TrueType)")},
        {QStringLiteral("dejavusans.ttf"), QStringLiteral("DejaVu Sans (TrueType)")},
        {QStringLiteral("dejavusans-bold.ttf"), QStringLiteral("DejaVu Sans Bold (TrueType)")},
        {QStringLiteral("dejavuserif.ttf"), QStringLiteral("DejaVu Serif (TrueType)")},
        {QStringLiteral("dejavusansmono.ttf"), QStringLiteral("DejaVu Sans Mono (TrueType)")},
    };

    QStringList lines;
    lines << QStringLiteral("Windows Registry Editor Version 5.00") << QString();

    lines << QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts]");
    for (auto it = present.constBegin(); it != present.constEnd(); ++it) {
        const auto displayName = knownDisplayNames.value(
            it.key(), QFileInfo(it.value()).completeBaseName() + QStringLiteral(" (TrueType)"));
        lines << QStringLiteral("\"%1\"=\"%2\"").arg(escapeRegString(displayName), escapeRegString(it.value()));
    }
    lines << QString();

    // 32-bit DirectWrite apps under WoW64 (especially on LoongArch64 + WowBox64) read WOW6432Node\Fonts.
    lines << QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Fonts]");
    for (auto it = present.constBegin(); it != present.constEnd(); ++it) {
        const auto displayName = knownDisplayNames.value(
            it.key(), QFileInfo(it.value()).completeBaseName() + QStringLiteral(" (TrueType)"));
        lines << QStringLiteral("\"%1\"=\"%2\"").arg(escapeRegString(displayName), escapeRegString(it.value()));
    }
    lines << QString();

    QMap<QString, QString> substitutes;
    auto addSub = [&](const QString &from, const QString &to) {
        if (!from.isEmpty() && !to.isEmpty() && from != to)
            substitutes.insert(from, to);
    };

    if (!cjkSerif.isEmpty()) {
        if (hasSimSun) {
            addSub(QStringLiteral("宋体"), QStringLiteral("SimSun"));
            addSub(QStringLiteral("新宋体"), QStringLiteral("NSimSun"));
        } else {
            addSub(QStringLiteral("SimSun"), cjkSerif);
            addSub(QStringLiteral("宋体"), cjkSerif);
            addSub(QStringLiteral("NSimSun"), cjkSerif);
            addSub(QStringLiteral("新宋体"), cjkSerif);
        }
        if (hasKaiTi) {
            addSub(QStringLiteral("楷体"), QStringLiteral("KaiTi"));
            addSub(QStringLiteral("KaiTi_GB2312"), QStringLiteral("KaiTi"));
        } else {
            addSub(QStringLiteral("KaiTi"), cjkSerif);
            addSub(QStringLiteral("楷体"), cjkSerif);
            addSub(QStringLiteral("KaiTi_GB2312"), cjkSerif);
        }
        if (hasFangSong) {
            addSub(QStringLiteral("仿宋"), QStringLiteral("FangSong"));
            addSub(QStringLiteral("FangSong_GB2312"), QStringLiteral("FangSong"));
        } else {
            addSub(QStringLiteral("FangSong"), cjkSerif);
            addSub(QStringLiteral("仿宋"), cjkSerif);
            addSub(QStringLiteral("FangSong_GB2312"), cjkSerif);
        }
        addSub(QStringLiteral("STSong"), cjkSerif);
        addSub(QStringLiteral("华文宋体"), cjkSerif);
        addSub(QStringLiteral("STFangsong"), cjkSerif);
        addSub(QStringLiteral("STKaiti"), cjkSerif);
        addSub(QStringLiteral("MingLiU"), cjkSerif);
        addSub(QStringLiteral("PMingLiU"), cjkSerif);
    }

    if (!cjkSans.isEmpty()) {
        if (hasMsyh) {
            addSub(QStringLiteral("微软雅黑"), QStringLiteral("Microsoft YaHei"));
        } else {
            addSub(QStringLiteral("Microsoft YaHei"), cjkSans);
            addSub(QStringLiteral("微软雅黑"), cjkSans);
            addSub(QStringLiteral("Microsoft YaHei UI"), cjkSans);
        }
        if (hasSimHei) {
            addSub(QStringLiteral("黑体"), QStringLiteral("SimHei"));
        } else {
            addSub(QStringLiteral("SimHei"), cjkSans);
            addSub(QStringLiteral("黑体"), cjkSans);
        }
        if (hasDengXian) {
            addSub(QStringLiteral("等线"), QStringLiteral("DengXian"));
        } else {
            addSub(QStringLiteral("DengXian"), cjkSans);
            addSub(QStringLiteral("等线"), cjkSans);
        }
        addSub(QStringLiteral("STHeiti"), cjkSans);
        addSub(QStringLiteral("MS Shell Dlg"), cjkSans);
        addSub(QStringLiteral("MS Shell Dlg 2"), cjkSans);
    }

    if (!latinSans.isEmpty()) {
        if (!hasArial) {
            addSub(QStringLiteral("Arial"), latinSans);
            addSub(QStringLiteral("Helvetica"), latinSans);
        }
        if (!hasCalibri) addSub(QStringLiteral("Calibri"), latinSans);
        if (!hasSegoeUi) addSub(QStringLiteral("Segoe UI"), latinSans);
        if (!hasTahoma) addSub(QStringLiteral("Tahoma"), latinSans);
        if (!hasVerdana) addSub(QStringLiteral("Verdana"), latinSans);
        if (!hasTrebuchet) addSub(QStringLiteral("Trebuchet MS"), latinSans);
        if (!hasComic) addSub(QStringLiteral("Comic Sans MS"), latinSans);
    }
    if (!latinSerif.isEmpty()) {
        if (!hasTimes) {
            addSub(QStringLiteral("Times New Roman"), latinSerif);
            addSub(QStringLiteral("Times"), latinSerif);
        }
        if (!hasCambria) addSub(QStringLiteral("Cambria"), latinSerif);
        if (!hasGeorgia) addSub(QStringLiteral("Georgia"), latinSerif);
    }
    if (!latinMono.isEmpty()) {
        if (!hasCourier) {
            addSub(QStringLiteral("Courier New"), latinMono);
            addSub(QStringLiteral("Courier"), latinMono);
        }
        if (!hasConsolas) addSub(QStringLiteral("Consolas"), latinMono);
    }
    if (hasMdl2 && !hasFluent)
        addSub(QStringLiteral("Segoe Fluent Icons"), QStringLiteral("Segoe MDL2 Assets"));
    else if (hasFluent && !hasMdl2)
        addSub(QStringLiteral("Segoe MDL2 Assets"), QStringLiteral("Segoe Fluent Icons"));
    if (hasMdl2)
        addSub(QStringLiteral("SegMDL2"), QStringLiteral("Segoe MDL2 Assets"));

    if (!substitutes.isEmpty()) {
        lines << QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes]");
        for (auto it = substitutes.constBegin(); it != substitutes.constEnd(); ++it)
            lines << QStringLiteral("\"%1\"=\"%2\"").arg(escapeRegString(it.key()), escapeRegString(it.value()));
        lines << QString();
    }

    QStringList linkChain;
    auto addLink = [&](const QString &fileKey, const QString &face) {
        if (present.contains(fileKey))
            linkChain.append(present.value(fileKey) + QLatin1Char(',') + face);
    };
    addLink(QStringLiteral("msyh.ttc"), QStringLiteral("Microsoft YaHei"));
    addLink(QStringLiteral("msyh.ttf"), QStringLiteral("Microsoft YaHei"));
    addLink(QStringLiteral("simsun.ttc"), QStringLiteral("SimSun"));
    addLink(QStringLiteral("simsun.ttf"), QStringLiteral("SimSun"));
    addLink(QStringLiteral("notosanscjk-regular.ttc"), QStringLiteral("Noto Sans CJK SC"));
    addLink(QStringLiteral("notoserifcjk-regular.ttc"), QStringLiteral("Noto Serif CJK SC"));
    addLink(QStringLiteral("wqy-zenhei.ttc"), QStringLiteral("WenQuanYi Zen Hei"));
    addLink(QStringLiteral("wqy-microhei.ttc"), QStringLiteral("WenQuanYi Micro Hei"));
    addLink(QStringLiteral("liberationsans-regular.ttf"), QStringLiteral("Liberation Sans"));
    addLink(QStringLiteral("dejavusans.ttf"), QStringLiteral("DejaVu Sans"));
    if (hasFluent)
        linkChain.append(fluentFile + QLatin1Char(',') + QStringLiteral("Segoe Fluent Icons"));
    if (hasMdl2)
        linkChain.append(mdl2File + QLatin1Char(',') + QStringLiteral("Segoe MDL2 Assets"));

    if (!linkChain.isEmpty()) {
        const auto encoded = encodeRegMultiSz(linkChain);
        lines << QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink]");
        for (const char *baseFace : {"Tahoma", "Microsoft Sans Serif", "Segoe UI", "Arial",
                                     "Lucida Sans Unicode", "Times New Roman", "Courier New",
                                     "Consolas", "Calibri", "SimSun", "Microsoft YaHei"}) {
            lines << QStringLiteral("\"%1\"=%2").arg(QString::fromLatin1(baseFace), encoded);
        }
        lines << QString();
    }

    return lines.join(QStringLiteral("\r\n"));
}

static void seedWinetricksCachedFonts(const QString &fontsDir, QSet<QString> &existingLower, QStringList &copied)
{
    if (qEnvironmentVariable("EXE_MANAGER_FONTS_NO_SYSTEM") == QLatin1String("1"))
        return;
    const auto cabextract = QStandardPaths::findExecutable(QStringLiteral("cabextract"));
    if (cabextract.isEmpty())
        return;
    const auto cache = winetricksCache();
    if (cache.isEmpty() || !QFileInfo(cache).isDir())
        return;

    auto copyExtractedFonts = [&](const QString &dirPath) {
        QDirIterator it(dirPath, {QStringLiteral("*.ttf"), QStringLiteral("*.TTF"),
                                  QStringLiteral("*.ttc"), QStringLiteral("*.TTC"),
                                  QStringLiteral("*.otf"), QStringLiteral("*.OTF")},
                        QDir::Files | QDir::Readable, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QFileInfo info(it.next());
            const auto lower = info.fileName().toLower();
            if (existingLower.contains(lower))
                continue;
            const auto dst = fontsDir + QLatin1Char('/') + lower;
            if (QFile::copy(info.absoluteFilePath(), dst)) {
                existingLower.insert(lower);
                copied.append(lower);
            }
        }
    };

    // 1. PowerPointViewer cache contains genuine Consolas / Calibri / Cambria TrueType fonts
    //    needed by DirectWrite applications (e.g. Alacritty, WPF, Office tools).
    if (!existingLower.contains(QStringLiteral("consola.ttf"))) {
        const auto ppv = cache + QStringLiteral("/PowerPointViewer/PowerPointViewer.exe");
        if (QFileInfo(ppv).isFile()) {
            QTemporaryDir tmp;
            if (tmp.isValid()) {
                const auto stage1 = command(cabextract, {QStringLiteral("-q"), QStringLiteral("-L"),
                                                         QStringLiteral("-F"), QStringLiteral("ppviewer.cab"),
                                                         QStringLiteral("-d"), tmp.path(), ppv}, 20000);
                const auto innerCab = tmp.filePath(QStringLiteral("ppviewer.cab"));
                if (stage1.exitCode == 0 && QFileInfo(innerCab).isFile()) {
                    const auto innerDir = tmp.filePath(QStringLiteral("fonts"));
                    makeDirectory(innerDir);
                    command(cabextract, {QStringLiteral("-q"), QStringLiteral("-L"),
                                         QStringLiteral("-F"), QStringLiteral("*.[tT][tT][fFcC]"),
                                         QStringLiteral("-d"), innerDir, innerCab}, 20000);
                    copyExtractedFonts(innerDir);
                }
            }
        }
    }

    // 2. corefonts cache (Arial, Times New Roman, Courier New, Verdana, Georgia, Trebuchet, etc.).
    if (!existingLower.contains(QStringLiteral("arial.ttf"))
            || !existingLower.contains(QStringLiteral("cour.ttf"))
            || !existingLower.contains(QStringLiteral("times.ttf"))) {
        const auto coreDir = cache + QStringLiteral("/corefonts");
        if (QFileInfo(coreDir).isDir()) {
            QTemporaryDir tmp;
            if (tmp.isValid()) {
                const auto archives = QDir(coreDir).entryInfoList(
                    {QStringLiteral("*.exe"), QStringLiteral("*.EXE")}, QDir::Files | QDir::Readable);
                for (const auto &archive : archives) {
                    command(cabextract, {QStringLiteral("-q"), QStringLiteral("-L"),
                                         QStringLiteral("-F"), QStringLiteral("*.[tT][tT][fFcC]"),
                                         QStringLiteral("-d"), tmp.path(), archive.absoluteFilePath()}, 15000);
                }
                copyExtractedFonts(tmp.path());
            }
        }
    }
}

QJsonObject seedPrefixFonts(const QString &prefix, const QString &arch, bool applyRegistry)
{
    QJsonObject report{{"seeded", false}, {"copied_count", 0}, {"registry_applied", false}};
    if (prefix.isEmpty() || !QFileInfo(prefix + QStringLiteral("/drive_c")).isDir())
        return report;
    const QString markerV3 = prefix + QStringLiteral("/.exeharbor-fonts-seeded-v3");
    const QString markerV4 = prefix + QStringLiteral("/.exeharbor-fonts-seeded-v4");
    if (applyRegistry && QFileInfo(markerV4).isFile()) {
        report["seeded"] = true;
        report["skipped_existing"] = true;
        return report;
    }

    const auto fontsDir = locatePrefixFontsDir(prefix);
    QSet<QString> existingLower;
    for (const auto &entry : QDir(fontsDir).entryList(QDir::Files | QDir::Readable))
        existingLower.insert(entry.toLower());

    QStringList copied;
    const bool incrementalV3Upgrade = applyRegistry && QFileInfo(markerV3).isFile();
    if (incrementalV3Upgrade) {
        // Already seeded under v3: only inject newly bundled fonts (e.g. Segoe MDL2 / Fluent icon fonts)
        // without re-copying heavy system CJK fonts or re-extracting winetricks caches.
        const QString bundled = bundledFontsDirectory();
        if (!bundled.isEmpty() && QFileInfo(bundled).isDir()) {
            const QStringList filters{QStringLiteral("*.ttf"), QStringLiteral("*.TTF"),
                                      QStringLiteral("*.ttc"), QStringLiteral("*.TTC"),
                                      QStringLiteral("*.otf"), QStringLiteral("*.OTF")};
            for (const auto &info : QDir(bundled).entryInfoList(filters, QDir::Files | QDir::Readable, QDir::Name)) {
                const auto lower = info.fileName().toLower();
                if (existingLower.contains(lower))
                    continue;
                const auto dst = fontsDir + QLatin1Char('/') + info.fileName();
                if (QFile::copy(info.absoluteFilePath(), dst)) {
                    existingLower.insert(lower);
                    copied.append(info.fileName());
                }
            }
        }
        if (copied.isEmpty()) {
            QFile done(markerV4);
            if (done.open(QIODevice::WriteOnly | QIODevice::Truncate))
                done.write("v4\n");
            report["seeded"] = true;
            report["skipped_existing"] = true;
            return report;
        }
    } else {
        const auto sources = collectSeedFontFiles();
        for (const auto &src : sources) {
            const QFileInfo info(src);
            const auto lower = info.fileName().toLower();
            if (existingLower.contains(lower))
                continue;
            const auto dst = fontsDir + QLatin1Char('/') + info.fileName();
            if (QFile::copy(src, dst)) {
                existingLower.insert(lower);
                copied.append(info.fileName());
            }
        }
        seedWinetricksCachedFonts(fontsDir, existingLower, copied);
    }
    if (existingLower.isEmpty())
        return report;

    report["fonts_dir"] = fontsDir;
    report["copied_count"] = copied.size();
    report["copied_files"] = jsonArray(copied);
    report["total_fonts"] = existingLower.size();

    const auto regContent = buildPrefixFontsRegistry(fontsDir);
    if (applyRegistry && !regContent.isEmpty()) {
        const auto tempDir = prefix + QStringLiteral("/drive_c/windows/temp");
        makeDirectory(tempDir);
        const auto regPath = tempDir + QStringLiteral("/exeharbor-fonts.reg");
        QFile regFile(regPath);
        if (regFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            regFile.write(toUtf16LeWithBom(regContent));
            regFile.close();
            const auto env = wineEnv(prefix, arch);
            const auto regRes = command(wineTool(QStringLiteral("wine"), prefix),
                                        {QStringLiteral("regedit"), QStringLiteral("/S"),
                                         QStringLiteral("C:\\windows\\temp\\exeharbor-fonts.reg")},
                                        30000, env);
            QFile::remove(regPath);
            report["registry_applied"] = (regRes.exitCode == 0);
            if (regRes.exitCode == 0) {
                for (const QString &markerPath : {markerV3, markerV4}) {
                    QFile done(markerPath);
                    if (done.open(QIODevice::WriteOnly | QIODevice::Truncate))
                        done.write("v4\n");
                }
            }
        }
    }
    report["seeded"] = !existingLower.isEmpty();
    return report;
}

} // namespace ExeHarbor
