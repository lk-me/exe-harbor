#include "lifecycle.h"
#include "office_c2r.h"
#include "packager.h"
#include "prefix_manager.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QTemporaryDir>
#include <QtEndian>
#include <algorithm>
#include <utility>

namespace ExeHarbor {
namespace {

QString entryString(QString text)
{
    return text.replace("\\", "\\\\").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
}

QString argument(QString text)
{
    text.replace('%', "%%");
    if (text.isEmpty() || text.contains(QRegularExpression("[\\s\"'\\\\><~|&;$*?#()`]+"))) {
        text.replace("\\", "\\\\").replace("\"", "\\\"").replace("$", "\\$").replace("`", "\\`");
        text = '"' + text + '"';
    }
    return entryString(text);
}

constexpr auto Executable = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
    | QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther;
constexpr auto DesktopData = QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther;
const auto PngSignature=QByteArray::fromHex("89504e470d0a1a0a");

QByteArray iconPng(const QString &ico,const QTemporaryDir &work)
{
    const auto bytes=readFile(ico,4*1024*1024);
    if (bytes.size()<6 || qFromLittleEndian<quint16>(bytes.constData()+2)!=1) return {};
    const int count=qFromLittleEndian<quint16>(bytes.constData()+4);
    const int imageStart=6+16*count;
    if (count==0 || count>256 || imageStart>bytes.size()) return {};
    struct Variant { int score; int directory; quint32 start, length; };
    QList<Variant> variants;
    for (int index=0; index<count; ++index) {
        const auto offset=6+16*index;
        const auto *row=bytes.constData()+offset;
        const auto length=qFromLittleEndian<quint32>(row+8);
        const auto start=qFromLittleEndian<quint32>(row+12);
        if (start<quint32(imageStart) || quint64(start)+length>quint64(bytes.size()) || length==0) continue;
        const int width=row[0]?static_cast<unsigned char>(row[0]):256;
        const int height=row[1]?static_cast<unsigned char>(row[1]):256;
        variants.append({width*height*64+qMin<int>(32,qFromLittleEndian<quint16>(row+6)),offset,start,length});
    }
    std::stable_sort(variants.begin(),variants.end(),[](const Variant &a,const Variant &b) { return a.score>b.score; });
    for (const auto &variant : std::as_const(variants)) {
        const auto data=bytes.mid(variant.start,variant.length);
        if (data.startsWith(PngSignature)) {
            if (data.size()>=33 && qFromBigEndian<quint32>(data.constData()+16)<=256
                    && qFromBigEndian<quint32>(data.constData()+20)<=256) return data;
            continue;
        }
        const auto single=work.filePath("single.ico");
        const auto png=work.filePath("app.png");
        QByteArray header=bytes.left(6)+bytes.mid(variant.directory,16);
        qToLittleEndian<quint16>(1,header.data()+4);
        qToLittleEndian<quint32>(22,header.data()+18);
        writeFile(single,header+data);
        QFile::remove(png);
        const auto converted=command("icotool",{"--extract","--output="+png,"--",single},5000);
        if (converted.exitCode!=0 || !QFileInfo(png).isFile()) continue;
        const auto image=readFile(png,1024*1024);
        if (image.startsWith(PngSignature)) return image;
    }
    return {};
}

QString executableIcon(const Paths &paths, const QString &id, const QString &entry,
                       const QString &installerSha = {}, const QByteArray &preloadedIconPng = {})
{
    const auto iconPath = paths.root + "/apps/" + id + "/icon.png";
    const auto fallback = [&] {
        // 1. Prefer preloaded icon bytes captured during preinstall or restored from DB.
        QByteArray cached;
        if (preloadedIconPng.startsWith(PngSignature) && preloadedIconPng.size() <= 256 * 1024)
            cached = preloadedIconPng;
        else if (isSha(installerSha))
            cached = loadCachedInstallerIconPng(paths, installerSha);
        if (!cached.isEmpty()) {
            try {
                if (!QFileInfo(iconPath).isSymLink()) {
                    writeFile(iconPath, cached, DesktopData);
                    return iconPath;
                }
            } catch (const Error &) {}
        }
        // 2. Preserve an existing valid PNG icon already present for this app instead of wiping it.
        const QFileInfo existingInfo(iconPath);
        if (existingInfo.isFile() && !existingInfo.isSymLink() && existingInfo.size() > 8 && existingInfo.size() <= 256 * 1024) {
            try {
                if (readFile(iconPath, 16).startsWith(PngSignature))
                    return iconPath;
            } catch (const Error &) {}
        }
        QFile::remove(iconPath);
        return QStringLiteral("application-x-executable");
    };
    const QByteArray image = extractExecutableIconPng(entry);
    if (image.isEmpty())
        return fallback();
    try {
        writeFile(iconPath, image, DesktopData);
        if (isSha(installerSha))
            cacheInstallerIconPng(paths, installerSha, image);
        return iconPath;
    } catch (const Error &) {
        return fallback();
    }
}

QString buildDesktopEntryContent(const Paths &paths, const QString &id, const QString &name, const QString &entry, bool terminal,
                                 const QString &installerSha = {}, const QByteArray &preloadedIconPng = {})
{
    const auto launcher = qEnvironmentVariable("EXE_MANAGER_CMD");
    QStringList process = launcher.isEmpty() ? QStringList{QCoreApplication::applicationFilePath()}
                                            : splitCommandLine(launcher);
    const auto executable=process.isEmpty()?QString{}:process.first();
    if (executable.isEmpty())
        throw Error(bi("找不到应用快捷方式的启动入口。", "Cannot locate launcher executable for application shortcut."));
    if (!qEnvironmentVariableIsEmpty("EXE_MANAGER_HOME"))
        process << "--home" << paths.root;
    process << "run" << "--exact" << (terminal?QStringLiteral("--console"):QStringLiteral("--verify-window")) << "--" << id;
    for (auto &part : process)
        part = argument(part);
    return QString("[Desktop Entry]\nType=Application\nName=%1\nExec=%2\nTryExec=%4\n"
                   "Terminal=%5\nIcon=%6\nCategories=Utility;\n"
                   "X-EXE-Manager-AppId=%3\n").arg(entryString(name),process.join(' '),id,entryString(executable),
                                                   terminal?QStringLiteral("true"):QStringLiteral("false"),
                                                   entryString(executableIcon(paths,id,entry,installerSha,preloadedIconPng)));
}

bool hasCjkCharacters(const QString &text)
{
    for (const QChar ch : text) {
        const ushort u = ch.unicode();
        if ((u >= 0x4E00 && u <= 0x9FFF) || (u >= 0x3400 && u <= 0x4DBF) || (u >= 0xF900 && u <= 0xFAFF))
            return true;
    }
    return false;
}

bool isGenericAppName(const QString &text)
{
    static const QSet<QString> genericNames{
        QStringLiteral("setup"), QStringLiteral("installer"), QStringLiteral("install"),
        QStringLiteral("application"), QStringLiteral("app"), QStringLiteral("program"),
        QStringLiteral("launcher"), QStringLiteral("bootstrapper"), QStringLiteral("stub"),
        QStringLiteral("main"), QStringLiteral("client"), QStringLiteral("start"),
        QStringLiteral("run"), QStringLiteral("windows"), QStringLiteral("microsoft"),
        QStringLiteral("mozilla"), QStringLiteral("google"), QStringLiteral("update"),
        QStringLiteral("updater"), QStringLiteral("helper"), QStringLiteral("uninstaller"),
        QStringLiteral("uninstall"), QStringLiteral("7z"), QStringLiteral("7z sfx"),
        QStringLiteral("7zs.sfx"), QStringLiteral("nsis"), QStringLiteral("inno setup"),
        QStringLiteral("installshield"), QStringLiteral("nullsoft"), QStringLiteral("sfx"),
    };
    return genericNames.contains(text.trimmed().toLower());
}

bool isGenericInstallFolder(const QString &dirName)
{
    static const QSet<QString> genericDirs{
        QStringLiteral("drive_c"), QStringLiteral("program files"), QStringLiteral("program files (x86)"),
        QStringLiteral("programdata"), QStringLiteral("windows"), QStringLiteral("system32"),
        QStringLiteral("syswow64"), QStringLiteral("bin"), QStringLiteral("app"),
        QStringLiteral("application"), QStringLiteral("apps"), QStringLiteral("client"),
        QStringLiteral("core"), QStringLiteral("dist"), QStringLiteral("release"),
        QStringLiteral("portable"), QStringLiteral("local"), QStringLiteral("roaming"),
        QStringLiteral("appdata"), QStringLiteral("programs"), QStringLiteral("temp"),
        QStringLiteral("users"), QStringLiteral("public"), QStringLiteral("desktop"),
        QStringLiteral("documents"), QStringLiteral("downloads"), QStringLiteral("x64"),
        QStringLiteral("x86"), QStringLiteral("win64"), QStringLiteral("win32"),
    };
    return genericDirs.contains(dirName.trimmed().toLower());
}

QString localizeWellKnownAppName(const QString &name, const QString &entry)
{
    const QString trimmed = name.trimmed();
    const QString lower = trimmed.toLower();
    const QString exeStem = QFileInfo(entry).completeBaseName().trimmed().toLower();

    // Preserve authentic localized Chinese product names read from registry/PE.
    if (hasCjkCharacters(trimmed))
        return trimmed;

    if (lower == QLatin1String("firefox developer edition") || lower == QLatin1String("mozilla firefox developer edition"))
        return bi("火狐浏览器开发者版", "Firefox Developer Edition");
    if (lower == QLatin1String("firefox nightly") || lower == QLatin1String("mozilla firefox nightly"))
        return bi("火狐浏览器 Nightly", "Firefox Nightly");
    if (lower == QLatin1String("firefox") || lower == QLatin1String("mozilla firefox")
            || (exeStem == QLatin1String("firefox") && (trimmed.isEmpty() || lower.contains(QLatin1String("firefox")))))
        return bi("火狐浏览器", "Mozilla Firefox");

    if (lower == QLatin1String("chrome") || lower == QLatin1String("google chrome")
            || (exeStem == QLatin1String("chrome") && (trimmed.isEmpty() || lower.contains(QLatin1String("chrome")))))
        return bi("谷歌浏览器", "Google Chrome");

    if (lower == QLatin1String("msedge") || lower == QLatin1String("edge") || lower == QLatin1String("microsoft edge")
            || (exeStem == QLatin1String("msedge") && (trimmed.isEmpty() || lower.contains(QLatin1String("edge")))))
        return bi("Edge 浏览器", "Microsoft Edge");

    if (lower == QLatin1String("thunderbird") || lower == QLatin1String("mozilla thunderbird")
            || (exeStem == QLatin1String("thunderbird") && (trimmed.isEmpty() || lower.contains(QLatin1String("thunderbird")))))
        return bi("雷鸟邮件", "Mozilla Thunderbird");

    if (lower == QLatin1String("wechat") || lower == QLatin1String("weixin")
            || ((exeStem == QLatin1String("wechat") || exeStem == QLatin1String("weixin"))
                && (trimmed.isEmpty() || lower == QLatin1String("wechat") || lower == QLatin1String("weixin"))))
        return bi("微信", "WeChat");

    if (lower == QLatin1String("vlc") || lower == QLatin1String("vlc media player"))
        return bi("VLC 媒体播放器", "VLC media player");

    if (const QString officeName = officeSuiteDisplayName(entry, trimmed); !officeName.isEmpty())
        return officeName;

    return trimmed;
}

QString readShortcutAppId(const QString &desktopPath)
{
    const QFileInfo info(desktopPath);
    if (!info.isFile() || info.isSymLink())
        return {};
    try {
        const QString content = QString::fromUtf8(readFile(desktopPath, 64 * 1024));
        static const QRegularExpression re(QStringLiteral(R"((?m)^X-EXE-Manager-AppId=(.+)$)"));
        const auto m = re.match(content);
        return m.hasMatch() ? m.captured(1).trimmed() : QString{};
    } catch (const Error &) {
        return {};
    }
}

void removeLegacyShortcutIfDifferent(const Paths &paths, const QString &id, const QString &currentFilename)
{
    if (!safeComponent(id))
        return;
    const QString legacy = QStringLiteral("exe-manager-") + id + QStringLiteral(".desktop");
    if (legacy == currentFilename)
        return;
    QFile::remove(paths.applications() + QLatin1Char('/') + legacy);
    QFile::remove(paths.desktop() + QLatin1Char('/') + legacy);
}

}

bool isInstallerLikeAppName(const QString &name)
{
    const QString s = name.trimmed();
    if (s.isEmpty())
        return true;
    static const QRegularExpression wordRx(
        QStringLiteral(R"((?:^|[\s._-])(?:setup|installer|install|webinstaller|websetup|bootstrapper|stub|downloader|uninst|uninstall|unins000)(?:$|[\s._\d-]))"),
        QRegularExpression::CaseInsensitiveOption);
    if (wordRx.match(s).hasMatch())
        return true;
    // CamelCase installer filenames such as ChromeSetup, WeChatSetup, NppInstaller
    static const QRegularExpression camelRx(
        QStringLiteral(R"([A-Za-z0-9](?:UserSetup|WebSetup|Setup|Installer)(?:$|[\s._\d-]))"));
    if (camelRx.match(s).hasMatch())
        return true;
    static const QRegularExpression zhRx(
        QStringLiteral(R"((?:安装包|安装程序|安装向导|安装器|卸载程序))"));
    if (zhRx.match(s).hasMatch())
        return true;
    static const QRegularExpression releaseFileRx(
        QStringLiteral(R"((?:_|-)v?\d+(?:\.\d+){1,3}(?:_|-)(?:x64|x86|amd64|win64|win32|arm64))"),
        QRegularExpression::CaseInsensitiveOption);
    return releaseFileRx.match(s).hasMatch();
}

QString sanitizeAppDisplayName(const QString &raw, bool stripInstallerNoise)
{
    QString s = raw;
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\t'), QLatin1Char(' '));
    s = s.simplified();
    if (s.isEmpty())
        return {};

    // Strip executable/shortcut extensions if present.
    static const QRegularExpression extRx(QStringLiteral(R"(\.(?:exe|msi|lnk|msix|appx)$)"),
                                          QRegularExpression::CaseInsensitiveOption);
    s.remove(extRx);
    s = s.simplified();

    // Strip trailing parenthetical/bracketed architecture, bitness, or locale metadata.
    static const QRegularExpression trailingParenRx(
        QStringLiteral(R"(\s*[\(\[]\s*(?:(?:x64|x86|x86_64|amd64|arm64|win64|win32|64-?bit|32-?bit|zh-?cn|zh-?tw|en-?us|en-?gb|esr|msi|machine|user|current\s+user|all\s+users)(?:[\s,/+-]+)?)+[\)\]]\s*$)"),
        QRegularExpression::CaseInsensitiveOption);
    for (int i = 0; i < 3; ++i) {
        const QString next = s.trimmed().remove(trailingParenRx).trimmed();
        if (next == s)
            break;
        s = next;
    }

    if (stripInstallerNoise) {
        // Strip CamelCase suffixes like ChromeSetup -> Chrome, VSCodeUserSetup -> VSCode
        static const QRegularExpression camelSuffixRx(
            QStringLiteral(R"((?<=[A-Za-z0-9])(?:UserSetup|WebSetup|OnlineSetup|OfflineSetup|Setup|Installer)(?=$|[\s._\d-]))"));
        s.replace(camelSuffixRx, QStringLiteral(" "));
        // Strip standalone installer/package words and Chinese installer labels
        static const QRegularExpression installerTokensRx(
            QStringLiteral(R"((?:^|[\s._-])(?:setup|installer|install|webinstaller|websetup|bootstrapper|stub|downloader|offline|online|full|portable|x64|x86|x86_64|amd64|win64|win32|arm64)(?=$|[\s._-]))"),
            QRegularExpression::CaseInsensitiveOption);
        s.replace(installerTokensRx, QStringLiteral(" "));
        static const QRegularExpression zhInstallerRx(
            QStringLiteral(R"((?:离线安装包|在线安装包|官方安装包|安装包|安装程序|安装向导|安装器|安装版|绿色版|官方版))"));
        s.replace(zhInstallerRx, QStringLiteral(" "));
        s.replace(QLatin1Char('_'), QLatin1Char(' '));
        s = s.simplified();
    }

    // Strip trailing dotted version numbers (preserving leading brand digits like "7-Zip" or "360").
    static const QRegularExpression trailingVersionRx(
        QStringLiteral(R"((?:[\s._-]+)v?\d+\.\d+(?:\.\d+){0,2}(?:[-._]?(?:rc|beta|alpha|esr|sp|build|final|release)\d*)?(?:[-._][A-Za-z0-9]+)*$)"),
        QRegularExpression::CaseInsensitiveOption);
    if (s.contains(QLatin1Char(' ')) || s.contains(QLatin1Char('-')) || s.contains(QLatin1Char('_'))) {
        const QString withoutVer = QString(s).remove(trailingVersionRx).trimmed();
        if (!withoutVer.isEmpty())
            s = withoutVer;
    }

    // Repeat trailing parenthetical cleanup in case version sat after parentheses.
    for (int i = 0; i < 2; ++i) {
        const QString next = s.trimmed().remove(trailingParenRx).trimmed();
        if (next == s)
            break;
        s = next;
    }

    static const QRegularExpression edgePunctRx(QStringLiteral(R"(^[\s._-]+|[\s._-]+$)"));
    s.remove(edgePunctRx);
    s = s.simplified();

    if (s.isEmpty() || isGenericAppName(s))
        return {};
    // Reject pure numeric/version strings.
    static const QRegularExpression pureNumRx(QStringLiteral(R"(^v?\d+(?:[._-]\d+)*$)"),
                                              QRegularExpression::CaseInsensitiveOption);
    if (pureNumRx.match(s).hasMatch())
        return {};
    return s;
}

QString resolveInstalledAppDisplayName(const QString &prefix, const QString &installDir,
                                       const QString &entry, const QString &fallbackName)
{
    if (!entry.isEmpty()) {
        const QString officeSuiteName = officeSuiteDisplayName(entry, fallbackName + QLatin1Char(' ') + installDir);
        if (!officeSuiteName.isEmpty())
            return officeSuiteName;
    }
    const QString effectiveInstallDir = !installDir.isEmpty()
        ? installDir
        : (entry.isEmpty() ? QString{} : QFileInfo(entry).absolutePath());

    QString regCandidate;
    if (!prefix.isEmpty() && !entry.isEmpty()) {
        const auto regMeta = extractWineRegistryMetadata(prefix, effectiveInstallDir, entry, fallbackName);
        if (regMeta.found && !regMeta.displayName.isEmpty()) {
            const QString cleaned = sanitizeAppDisplayName(regMeta.displayName, false);
            if (!cleaned.isEmpty() && !isInstallerLikeAppName(cleaned))
                regCandidate = cleaned;
        }
    }

    QString peCandidate;
    if (!entry.isEmpty() && QFileInfo(entry).isFile()) {
        const auto peMeta = extractPeVersionInfo(entry);
        if (peMeta.found) {
            for (const QString &fieldVal : {peMeta.productName, peMeta.fileDescription}) {
                const QString cleaned = sanitizeAppDisplayName(fieldVal, false);
                if (!cleaned.isEmpty() && !isInstallerLikeAppName(cleaned)) {
                    peCandidate = cleaned;
                    break;
                }
            }
        }
    }

    QString chosen;
    if (!regCandidate.isEmpty() && !peCandidate.isEmpty()) {
        if (isChineseUi() && hasCjkCharacters(peCandidate) && !hasCjkCharacters(regCandidate))
            chosen = peCandidate;
        else
            chosen = regCandidate;
    } else if (!regCandidate.isEmpty()) {
        chosen = regCandidate;
    } else if (!peCandidate.isEmpty()) {
        chosen = peCandidate;
    }

    if (chosen.isEmpty() && !fallbackName.isEmpty() && !isInstallerLikeAppName(fallbackName)) {
        const QString cleanedFallback = sanitizeAppDisplayName(fallbackName, false);
        if (!cleanedFallback.isEmpty())
            chosen = cleanedFallback;
    }

    if (chosen.isEmpty() && !entry.isEmpty()) {
        // Walk up to 2 parent folders of entry to locate a meaningful product folder name
        // (e.g. "Mozilla Firefox/firefox.exe" or "Google/Chrome/Application/chrome.exe").
        QDir dir = QFileInfo(entry).absoluteDir();
        for (int depth = 0; depth < 3; ++depth) {
            const QString dirName = dir.dirName();
            if (!dirName.isEmpty() && !isGenericInstallFolder(dirName)) {
                const QString cleaned = sanitizeAppDisplayName(dirName, true);
                if (!cleaned.isEmpty() && !isInstallerLikeAppName(cleaned)) {
                    chosen = cleaned;
                    break;
                }
            }
            if (!dir.cdUp())
                break;
        }
        if (chosen.isEmpty()) {
            const QString exeClean = sanitizeAppDisplayName(QFileInfo(entry).completeBaseName(), true);
            if (!exeClean.isEmpty() && !isInstallerLikeAppName(exeClean))
                chosen = exeClean;
        }
    }

    if (chosen.isEmpty() && !fallbackName.isEmpty()) {
        const QString stripped = sanitizeAppDisplayName(fallbackName, true);
        if (!stripped.isEmpty())
            chosen = stripped;
    }

    if (chosen.isEmpty() && !entry.isEmpty())
        chosen = QFileInfo(entry).completeBaseName().trimmed();
    if (chosen.isEmpty())
        chosen = fallbackName.trimmed().isEmpty() ? QStringLiteral("Application") : fallbackName.trimmed();

    return localizeWellKnownAppName(chosen, entry);
}

QString desktopShortcutFilename(const Paths &paths, const QString &id,
                                const QString &name, const QString &entry)
{
    QString stem = sanitizeAppDisplayName(name, true);
    if (stem.isEmpty() && !entry.isEmpty())
        stem = sanitizeAppDisplayName(QFileInfo(entry).completeBaseName(), true);
    if (stem.isEmpty()) {
        QString cleanedId = id;
        static const QRegularExpression hashTailRx(QStringLiteral(R"(-[0-9a-f]{8}$)"),
                                                   QRegularExpression::CaseInsensitiveOption);
        cleanedId.remove(hashTailRx);
        stem = sanitizeAppDisplayName(cleanedId, true);
    }

    // Keep Unicode letters (including Chinese), digits, dots, pluses, and hyphens.
    static const QRegularExpression unsafeCharsRx(
        QStringLiteral(R"([^\p{L}\p{N}.+-]+)"),
        QRegularExpression::UseUnicodePropertiesOption);
    stem.replace(unsafeCharsRx, QStringLiteral("-"));
    // Defense-in-depth: strip any residual setup/installer/wine tokens.
    static const QRegularExpression residualNoiseRx(
        QStringLiteral(R"((?:^|-)(?:setup|installer|install|exe-manager)(?=-|$))"),
        QRegularExpression::CaseInsensitiveOption);
    stem.replace(residualNoiseRx, QStringLiteral("-"));
    static const QRegularExpression multiHyphenRx(QStringLiteral(R"(-{2,})"));
    stem.replace(multiHyphenRx, QStringLiteral("-"));
    static const QRegularExpression edgeCharsRx(QStringLiteral(R"(^[.-]+|[.-]+$)"));
    stem.remove(edgeCharsRx);
    if (stem.endsWith(QStringLiteral("-wine"), Qt::CaseInsensitive))
        stem.chop(5);
    stem.remove(edgeCharsRx);

    if (stem.size() > 64) {
        stem = stem.left(64);
        stem.remove(edgeCharsRx);
    }
    if (stem.isEmpty() || stem == QLatin1String(".") || stem == QLatin1String(".."))
        stem = QStringLiteral("app");

    const QString baseCandidate = stem + QStringLiteral("-wine.desktop");
    const auto ownedByOther = [&](const QString &filename) -> bool {
        for (const QString &dir : {paths.applications(), paths.desktop()}) {
            const QString owner = readShortcutAppId(dir + QLatin1Char('/') + filename);
            if (!owner.isEmpty() && owner != id)
                return true;
        }
        return false;
    };
    if (!ownedByOther(baseCandidate))
        return baseCandidate;

    const QString disambiguator = digest(id.toUtf8()).left(6);
    return stem + QLatin1Char('-') + disambiguator + QStringLiteral("-wine.desktop");
}

QString registerMime(const Paths &paths, const QString &gui)
{
    if (!QFileInfo(gui).isExecutable())
        throw Error(bi("找不到 ExeHarbor 桌面程序，请先用 CMake 构建。", "ExeHarbor desktop application not found; build it with CMake first."), 2);
    const auto executable=absolutePath(gui);
    auto content=QString::fromUtf8(readFile(":/exeharbor/exe-manager.desktop"));
    const auto types=content.section("\nMimeType=",1,1).section('\n',0,0).split(';',QString::SkipEmptyParts);
    content.replace("\nExec=exeharbor ","\nExec="+argument(executable)+' ');
    content.replace("\nTryExec=exeharbor\n","\nTryExec="+entryString(executable)+'\n');

    const auto applications=paths.applications();
    const auto theme=QFileInfo(applications).absolutePath()+"/icons/hicolor/";
    writeFile(theme+"scalable/apps/exeharbor.svg",readFile(":/exeharbor/exeharbor.svg"),DesktopData);
    writeFile(theme+"128x128/apps/exeharbor.png",readFile(":/exeharbor/exeharbor.png"),DesktopData);
    const auto entry=applications+"/exe-manager.desktop";
    writeFile(entry,content.toUtf8(),DesktopData);

    const FileLock lock(paths.mimeapps() + ".exeharbor.lock");
    QStringList lines = QFileInfo::exists(paths.mimeapps())
        ? QString::fromUtf8(readFile(paths.mimeapps())).split('\n') : QStringList{};
    for (const QString &section : {QStringLiteral("[Default Applications]"), QStringLiteral("[Added Associations]")}) {
        auto first = lines.indexOf(section);
        if (first < 0) {
            lines << QString{} << section;
            first = lines.size() - 1;
        }
        for (const auto &type : types) {
            bool updated = false;
            auto index = first + 1;
            for (; index < lines.size() && !lines[index].trimmed().startsWith('['); ++index) {
                const auto key = lines[index].section('=', 0, 0).trimmed();
                if (key != type)
                    continue;
                auto previous = lines[index].section('=', 1).trimmed().split(';', QString::SkipEmptyParts);
                previous.removeAll("exe-manager.desktop");
                previous.prepend("exe-manager.desktop");
                lines[index] = type + '=' + previous.join(';') + ';';
                updated = true;
                break;
            }
            if (!updated)
                lines.insert(index, type + "=exe-manager.desktop;");
        }
    }
    writeFile(paths.mimeapps(), lines.join('\n').toUtf8() + '\n');
    return entry;
}

QByteArray extractExecutableIconPng(const QString &entry)
{
    if (!entry.endsWith(".exe", Qt::CaseInsensitive) || !QFileInfo(entry).isFile())
        return {};
    QTemporaryDir work;
    if (!work.isValid())
        return {};
    const auto groups = command("wrestool", {"--list", "--type=14", "--", entry}, 5000);
    static const QRegularExpression group(R"((?:^|\n)--type=14 --name=([^\r\n]+?) --language=(\d+)\b)");
    const auto first = group.match(QString::fromUtf8(groups.output));
    if (groups.exitCode != 0 || !first.hasMatch())
        return {};
    const auto ico = work.filePath("app.ico");
    auto name = first.captured(1);
    if (name.size() > 1 && (name.front() == '\'' || name.front() == '"') && name.back() == name.front())
        name = name.mid(1, name.size() - 2);
    const auto extracted = command("wrestool", {"--extract", "--type=14", "--name=" + name,
        "--language=" + first.captured(2), "--output=" + ico, "--", entry}, 6000);
    if (extracted.exitCode != 0 || !QFileInfo(ico).isFile())
        return {};
    try {
        const auto image = iconPng(ico, work);
        if (image.isEmpty() || !image.startsWith(PngSignature) || image.size() > 256 * 1024)
            return {};
        return image;
    } catch (const Error &) {
        return {};
    }
}

QString cachedInstallerIconPath(const Paths &paths, const QString &sha)
{
    if (!isSha(sha) || paths.cache.isEmpty())
        return {};
    return paths.cache + QStringLiteral("/icons/") + sha + QStringLiteral(".png");
}

bool cacheInstallerIconPng(const Paths &paths, const QString &sha, const QByteArray &png)
{
    const QString target = cachedInstallerIconPath(paths, sha);
    if (target.isEmpty() || png.isEmpty() || !png.startsWith(PngSignature) || png.size() > 256 * 1024)
        return false;
    if (QFileInfo(target).isSymLink())
        return false;
    try {
        writeFile(target, png, DesktopData);
        return true;
    } catch (const Error &) {
        return false;
    }
}

QByteArray loadCachedInstallerIconPng(const Paths &paths, const QString &sha)
{
    const QString target = cachedInstallerIconPath(paths, sha);
    if (target.isEmpty())
        return {};
    const QFileInfo info(target);
    if (!info.isFile() || info.isSymLink() || info.size() <= 8 || info.size() > 256 * 1024)
        return {};
    try {
        const QByteArray bytes = readFile(target, 256 * 1024);
        return bytes.startsWith(PngSignature) ? bytes : QByteArray{};
    } catch (const Error &) {
        return {};
    }
}

QString appShortcut(const Paths &paths, const QString &id, const QString &name, const QString &entry, bool terminal,
                    const QString &installerSha, const QByteArray &preloadedIconPng)
{
    const auto filename = desktopShortcutFilename(paths, id, name, entry);
    const auto content = buildDesktopEntryContent(paths, id, name, entry, terminal, installerSha, preloadedIconPng);
    const auto path = paths.applications() + '/' + filename;
    writeFile(path, content.toUtf8(), Executable);
    removeLegacyShortcutIfDifferent(paths, id, filename);
    try {
        const auto desktop=paths.desktop()+'/'+filename;
        writeFile(desktop,content.toUtf8(),Executable);
        if (qEnvironmentVariableIsSet("DBUS_SESSION_BUS_ADDRESS"))
            command("gio",{"set","--type=string",desktop,"metadata::trusted","true"},2000);
    } catch (const Error &) {}
    return path;
}

QString sendAppToDesktop(const Paths &paths, const QString &id, const QString &name, const QString &entry, bool terminal,
                         const QString &installerSha, const QByteArray &preloadedIconPng)
{
    const auto filename = desktopShortcutFilename(paths, id, name, entry);
    const auto content = buildDesktopEntryContent(paths, id, name, entry, terminal, installerSha, preloadedIconPng);
    // Keep applications menu entry updated in sync too.
    try {
        writeFile(paths.applications() + '/' + filename, content.toUtf8(), Executable);
        removeLegacyShortcutIfDifferent(paths, id, filename);
    } catch (const Error &) {}
    const auto desktopDir = paths.desktop();
    makeDirectory(desktopDir);
    const auto desktop = desktopDir + '/' + filename;
    writeFile(desktop, content.toUtf8(), Executable);
    if (qEnvironmentVariableIsSet("DBUS_SESSION_BUS_ADDRESS"))
        command("gio", {"set", "--type=string", desktop, "metadata::trusted", "true"}, 2000);
    return desktop;
}

}
