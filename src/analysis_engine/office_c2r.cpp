#include "office_c2r.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <algorithm>

namespace ExeHarbor {
namespace {

QStringList defaultOfficeExcludeApps()
{
    return {
        QStringLiteral("Access"),
        QStringLiteral("Groove"),
        QStringLiteral("Lync"),
        QStringLiteral("OneDrive"),
        QStringLiteral("OneNote"),
        QStringLiteral("Outlook"),
        QStringLiteral("Publisher"),
        QStringLiteral("Teams")
    };
}

bool validXmlToken(const QString &value, int maxLen = 64)
{
    if (value.isEmpty() || value.size() > maxLen)
        return false;
    static const QRegularExpression rx(QStringLiteral(R"(\A[A-Za-z0-9][A-Za-z0-9._-]*\z)"));
    return rx.match(value).hasMatch();
}

bool validWindowsPathAttr(const QString &value)
{
    if (value.size() < 3 || value.size() > 260)
        return false;
    for (const QChar ch : value) {
        const ushort u = ch.unicode();
        if (u < 0x20 || ch == QLatin1Char('<') || ch == QLatin1Char('>')
                || ch == QLatin1Char('"') || ch == QLatin1Char('\'')
                || ch == QLatin1Char('&'))
            return false;
    }
    return value[0].isLetter() && value[1] == QLatin1Char(':')
        && (value[2] == QLatin1Char('\\') || value[2] == QLatin1Char('/'));
}

QString findCaseInsensitiveChild(const QString &dirPath, const QString &name, bool wantDir)
{
    const QDir dir(dirPath);
    if (!dir.exists())
        return {};
    const auto filter = (wantDir ? QDir::Dirs : QDir::Files) | QDir::NoDotAndDotDot;
    for (const QFileInfo &info : dir.entryInfoList(filter)) {
        if (info.fileName().compare(name, Qt::CaseInsensitive) == 0)
            return info.absoluteFilePath();
    }
    return {};
}

QString readPeFeatureBlob(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    // Office ODT / Setup32.exe binaries are ~7 MB; read up to 12 MB so .rdata strings past 4 MB are never missed.
    const qint64 sz = f.size();
    QByteArray raw = f.read(std::min<qint64>(sz, 12 * 1024 * 1024));
    QString result = QString::fromLatin1(raw.constData(), raw.size()).toLower();
    QString wide;
    for (int parity : {0, 1}) {
        wide.clear();
        wide.reserve(raw.size() / 2);
        for (qsizetype i = parity; i + 1 < raw.size(); i += 2) {
            const char ch = raw.at(i);
            wide.append(raw.at(i + 1) == '\0' && ch >= 32 && ch <= 126
                        ? QLatin1Char(ch) : QLatin1Char('\n'));
        }
        result += wide.toLower();
    }
    return result;
}

struct MediaDataInfo {
    bool valid = false;
    QString build;
    bool hasX86 = false;
    bool hasX64 = false;
    QStringList x86Languages;
    QStringList x64Languages;
    QString ffnRoot;
};

MediaDataInfo inspectOfficeDataDir(const QString &mediaRoot)
{
    MediaDataInfo info;
    const QString officeDir = findCaseInsensitiveChild(mediaRoot, QStringLiteral("Office"), true);
    if (officeDir.isEmpty())
        return info;
    const QString dataDir = findCaseInsensitiveChild(officeDir, QStringLiteral("Data"), true);
    if (dataDir.isEmpty())
        return info;

    const QDir data(dataDir);
    const QStringList entries = data.entryList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot);
    QStringList buildDirs;
    static const QRegularExpression buildRx(QStringLiteral(R"(\A16\.0\.\d+\.\d+\z)"));
    for (const QString &e : entries) {
        const QString lower = e.toLower();
        if (lower.startsWith(QStringLiteral("v32")) && lower.endsWith(QStringLiteral(".cab")))
            info.hasX86 = true;
        else if (lower.startsWith(QStringLiteral("v64")) && lower.endsWith(QStringLiteral(".cab")))
            info.hasX64 = true;
        else if (buildRx.match(e).hasMatch() && QFileInfo(data.filePath(e)).isDir())
            buildDirs.append(e);
    }
    if (buildDirs.isEmpty())
        return info;

    std::sort(buildDirs.begin(), buildDirs.end());
    info.build = buildDirs.last();
    const QDir buildDir(data.filePath(info.build));
    static const QRegularExpression streamLangRx(
        QStringLiteral(R"(\Astream\.(x86|x64)\.([a-z]{2,3}-[a-z]{2,4}(?:-[a-z]{2,4})?)\.dat\z)"),
        QRegularExpression::CaseInsensitiveOption);

    bool hasAnyStream = false;
    for (const QFileInfo &fi : buildDir.entryInfoList(QDir::Files | QDir::NoDotAndDotDot)) {
        const QString lower = fi.fileName().toLower();
        if (lower == QLatin1String("stream.x86.x-none.dat") || lower == QLatin1String("i320.cab")) {
            info.hasX86 = true;
            hasAnyStream = true;
        } else if (lower == QLatin1String("stream.x64.x-none.dat") || lower == QLatin1String("i640.cab")) {
            info.hasX64 = true;
            hasAnyStream = true;
        }
        const auto m = streamLangRx.match(lower);
        if (m.hasMatch()) {
            const QString archTag = m.captured(1).toLower();
            const QString langTag = m.captured(2).toLower();
            if (langTag == QLatin1String("x-none"))
                continue;
            hasAnyStream = true;
            if (archTag == QLatin1String("x86")) {
                info.hasX86 = true;
                if (!info.x86Languages.contains(langTag))
                    info.x86Languages.append(langTag);
            } else if (archTag == QLatin1String("x64")) {
                info.hasX64 = true;
                if (!info.x64Languages.contains(langTag))
                    info.x64Languages.append(langTag);
            }
        }
    }
    info.x86Languages.sort();
    info.x64Languages.sort();

    if (!hasAnyStream || (!info.hasX86 && !info.hasX64))
        return info;

    // Optional FFNRoot inspection from v32.cab / v64.cab (bounded, non-fatal if cabextract absent).
    const QString cabExtract = QStandardPaths::findExecutable(QStringLiteral("cabextract"));
    if (!cabExtract.isEmpty()) {
        QString cabPath = findCaseInsensitiveChild(dataDir, QStringLiteral("v32.cab"), false);
        if (cabPath.isEmpty())
            cabPath = findCaseInsensitiveChild(dataDir, QStringLiteral("v64.cab"), false);
        if (!cabPath.isEmpty() && QFileInfo(cabPath).size() < 2 * 1024 * 1024) {
            QTemporaryDir tmp;
            if (tmp.isValid()) {
                const auto res = command(cabExtract, {QStringLiteral("-q"), QStringLiteral("-d"), tmp.path(), cabPath}, 5000);
                if (!res.timedOut && res.exitCode == 0) {
                    const QString descPath = findCaseInsensitiveChild(tmp.path(), QStringLiteral("VersionDescriptor.xml"), false);
                    if (!descPath.isEmpty()) {
                        const QString xml = QString::fromUtf8(readFile(descPath, 256 * 1024));
                        static const QRegularExpression ffnRx(
                            QStringLiteral(R"rx(FFNRoot\s*=\s*"([0-9a-fA-F-]{36})")rx"));
                        const auto fm = ffnRx.match(xml);
                        if (fm.hasMatch())
                            info.ffnRoot = fm.captured(1).toLower();
                    }
                }
            }
        }
    }

    info.valid = true;
    return info;
}

struct OdtXmlHints {
    bool valid = false;
    QString xmlPath;
    QString productId;
    QString channel;
    QString edition;
    QString language;
    QStringList excludeApps;
};

OdtXmlHints parseOdtConfigXml(const QString &xmlPath)
{
    OdtXmlHints out;
    const QFileInfo fi(xmlPath);
    if (!fi.isFile() || fi.size() <= 0 || fi.size() > 256 * 1024)
        return out;
    QString text;
    try {
        text = QString::fromUtf8(readFile(xmlPath, 256 * 1024));
    } catch (const Error &) {
        return out;
    }
    // Strip XML comments so commented templates like configuration-Office365-x64.xml don't match comments.
    static const QRegularExpression commentRx(QStringLiteral(R"(<!--[\s\S]*?-->)"));
    text.remove(commentRx);
    if (!text.contains(QStringLiteral("<Configuration"), Qt::CaseInsensitive)
            || !text.contains(QStringLiteral("<Add"), Qt::CaseInsensitive))
        return out;

    static const QRegularExpression prodRx(QStringLiteral(R"rx(<Product\b[^>]*\bID\s*=\s*"([^"]+)")rx"),
                                           QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression langRx(QStringLiteral(R"rx(<Language\b[^>]*\bID\s*=\s*"([^"]+)")rx"),
                                           QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression edRx(QStringLiteral(R"rx(<Add\b[^>]*\bOfficeClientEdition\s*=\s*"(32|64)")rx"),
                                         QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression chRx(QStringLiteral(R"rx(<Add\b[^>]*\bChannel\s*=\s*"([^"]+)")rx"),
                                         QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression exRx(QStringLiteral(R"rx(<ExcludeApp\b[^>]*\bID\s*=\s*"([^"]+)")rx"),
                                         QRegularExpression::CaseInsensitiveOption);

    const auto pm = prodRx.match(text);
    if (!pm.hasMatch() || !validXmlToken(pm.captured(1)))
        return out;

    out.valid = true;
    out.xmlPath = fi.canonicalFilePath().isEmpty() ? fi.absoluteFilePath() : fi.canonicalFilePath();
    out.productId = pm.captured(1);
    const auto lm = langRx.match(text);
    if (lm.hasMatch() && validXmlToken(lm.captured(1)))
        out.language = lm.captured(1).toLower();
    const auto em = edRx.match(text);
    if (em.hasMatch())
        out.edition = em.captured(1);
    const auto cm = chRx.match(text);
    if (cm.hasMatch() && validXmlToken(cm.captured(1)))
        out.channel = cm.captured(1);
    auto it = exRx.globalMatch(text);
    while (it.hasNext()) {
        const QString id = it.next().captured(1);
        if (validXmlToken(id) && !out.excludeApps.contains(id))
            out.excludeApps.append(id);
    }
    return out;
}

QString pickPreferredLanguage(const QStringList &langs, const QString &preferred)
{
    if (!preferred.isEmpty()) {
        for (const QString &l : langs)
            if (l.compare(preferred, Qt::CaseInsensitive) == 0)
                return l;
    }
    for (const QString &candidate : {QStringLiteral("zh-cn"), QStringLiteral("en-us")}) {
        for (const QString &l : langs)
            if (l.compare(candidate, Qt::CaseInsensitive) == 0)
                return l;
    }
    return langs.isEmpty() ? QStringLiteral("zh-cn") : langs.first();
}

QString inferOfficeProductId(const QString &mediaRoot, const MediaDataInfo &data, QString &channelOut)
{
    const QString lowerPath = mediaRoot.toLower();
    // FFNRoot GUIDs published by Microsoft Click-to-Run:
    //   5030841d-c919-4594-8d2d-84ae4f96e58e => PerpetualVL2024 (Office LTSC 2024)
    //   f2e724c1-748f-4b47-8fb8-8e0d210e9208 => PerpetualVL2021 (Office LTSC 2021)
    //   492350f6-3a01-4f97-b9c0-c7c6ddf67d60 => Current Channel (Retail)
    if (data.ffnRoot == QLatin1String("5030841d-c919-4594-8d2d-84ae4f96e58e")
            || lowerPath.contains(QStringLiteral("ltsc2024"))
            || lowerPath.contains(QStringLiteral("proplus2024volume"))) {
        channelOut = QStringLiteral("PerpetualVL2024");
        return QStringLiteral("ProPlus2024Volume");
    }
    if (data.ffnRoot == QLatin1String("f2e724c1-748f-4b47-8fb8-8e0d210e9208")
            || lowerPath.contains(QStringLiteral("ltsc2021"))
            || lowerPath.contains(QStringLiteral("proplus2021volume"))) {
        channelOut = QStringLiteral("PerpetualVL2021");
        return QStringLiteral("ProPlus2021Volume");
    }
    if (lowerPath.contains(QStringLiteral("homebusiness2024")))
        return QStringLiteral("HomeBusiness2024Retail");
    if (lowerPath.contains(QStringLiteral("home2024")) || lowerPath.contains(QStringLiteral("homestudent2024")))
        return QStringLiteral("Home2024Retail");
    if (lowerPath.contains(QStringLiteral("proplus2021")))
        return QStringLiteral("ProPlus2021Retail");
    if (lowerPath.contains(QStringLiteral("proplus2019")))
        return QStringLiteral("ProPlus2019Retail");

    // Infer version year from Click-to-Run 16.0.<build> when folder name is generic (e.g. iso-extracted).
    const int majorBuild = data.build.section(QLatin1Char('.'), 2, 2).toInt();
    if (majorBuild >= 17900 || lowerPath.contains(QStringLiteral("2024")))
        return QStringLiteral("ProPlus2024Retail");
    if (majorBuild >= 14300)
        return QStringLiteral("ProPlus2021Retail");
    return QStringLiteral("ProPlus2024Retail");
}

QString officeYearLabel(const QString &hint)
{
    if (hint.contains(QStringLiteral("2024")))
        return QStringLiteral("2024");
    if (hint.contains(QStringLiteral("2021")))
        return QStringLiteral("2021");
    if (hint.contains(QStringLiteral("2019")))
        return QStringLiteral("2019");
    return {};
}

QString formatOfficeDisplayName(const QString &productId)
{
    const QString year = officeYearLabel(productId);
    if (productId.contains(QStringLiteral("Volume"), Qt::CaseInsensitive) && !year.isEmpty())
        return QStringLiteral("Microsoft Office LTSC %1").arg(year);
    if (!year.isEmpty())
        return QStringLiteral("Microsoft Office %1").arg(year);
    return QStringLiteral("Microsoft Office");
}

bool isClickToRunExecutableBlob(const QString &blob, bool requireOdtConfigure)
{
    if (blob.isEmpty())
        return false;
    const bool hasC2r = blob.contains(QStringLiteral("clicktorun"))
        || blob.contains(QStringLiteral("office\\setup32.exe"))
        || blob.contains(QStringLiteral("office\\setup64.exe"));
    if (!hasC2r)
        return false;
    if (requireOdtConfigure) {
        return blob.contains(QStringLiteral("running odt configure mode"))
            || (blob.contains(QStringLiteral("/configure")) && blob.contains(QStringLiteral("allowcdnfallback")));
    }
    return true;
}

QString findSiblingOdtSetup(const QString &mediaRoot)
{
    const QString parent = QFileInfo(mediaRoot).absolutePath();
    for (const QString &candDir : {mediaRoot + QStringLiteral("/odt"), parent + QStringLiteral("/odt")}) {
        const QString exe = findCaseInsensitiveChild(candDir, QStringLiteral("setup.exe"), false);
        if (!exe.isEmpty() && isClickToRunExecutableBlob(readPeFeatureBlob(exe), true))
            return exe;
    }
    return {};
}

} // namespace

QJsonObject OfficeC2rPackage::toJson() const
{
    if (!valid)
        return {};
    QJsonObject obj{
        {QStringLiteral("media_root"), mediaRoot},
        {QStringLiteral("bootstrapper"), bootstrapper},
        {QStringLiteral("product_id"), productId},
        {QStringLiteral("channel"), channel},
        {QStringLiteral("edition"), edition},
        {QStringLiteral("language"), language},
        {QStringLiteral("build"), build},
        {QStringLiteral("display_name"), displayName},
        {QStringLiteral("exclude_apps"), jsonArray(excludeApps)}
    };
    if (!sourceXmlPath.isEmpty())
        obj.insert(QStringLiteral("source_xml_path"), sourceXmlPath);
    return obj;
}

OfficeC2rPackage OfficeC2rPackage::fromJson(const QJsonObject &obj)
{
    OfficeC2rPackage pkg;
    if (obj.isEmpty())
        return pkg;
    pkg.mediaRoot = value(obj, "media_root");
    pkg.bootstrapper = value(obj, "bootstrapper");
    pkg.productId = value(obj, "product_id");
    pkg.channel = value(obj, "channel");
    pkg.edition = value(obj, "edition");
    pkg.language = value(obj, "language");
    pkg.build = value(obj, "build");
    pkg.displayName = value(obj, "display_name");
    pkg.excludeApps = strings(obj.value(QStringLiteral("exclude_apps")).toArray());
    pkg.sourceXmlPath = value(obj, "source_xml_path");
    pkg.valid = !pkg.mediaRoot.isEmpty() && !pkg.bootstrapper.isEmpty()
        && validXmlToken(pkg.productId)
        && (pkg.edition == QLatin1String("32") || pkg.edition == QLatin1String("64"))
        && validXmlToken(pkg.language);
    return pkg;
}

OfficeC2rPackage detectOfficeC2rPackage(const QString &sourcePath, const QString &peBlob)
{
    OfficeC2rPackage pkg;
    const QFileInfo srcInfo(sourcePath);
    if (!srcInfo.isFile() || srcInfo.suffix().compare(QStringLiteral("exe"), Qt::CaseInsensitive) != 0)
        return pkg;

    const QString canonicalSrc = srcInfo.canonicalFilePath().isEmpty()
        ? srcInfo.absoluteFilePath() : srcInfo.canonicalFilePath();
    const QString dirPath = QFileInfo(canonicalSrc).absolutePath();
    const QString fileNameLower = QFileInfo(canonicalSrc).fileName().toLower();
    const QString dirNameLower = QFileInfo(dirPath).fileName().toLower();

    QString mediaRoot;
    QString preferredBootstrapper;
    OdtXmlHints xmlHints;

    const auto matchesBlob = [&](bool requireOdt) -> bool {
        if (!peBlob.isEmpty() && isClickToRunExecutableBlob(peBlob.toLower(), requireOdt))
            return true;
        return isClickToRunExecutableBlob(readPeFeatureBlob(canonicalSrc), requireOdt);
    };

    // Case A: Root Click-to-Run Setup.exe beside Office/Data/
    const MediaDataInfo directMedia = inspectOfficeDataDir(dirPath);
    if (directMedia.valid) {
        if (matchesBlob(false)) {
            mediaRoot = dirPath;
            if (matchesBlob(true))
                preferredBootstrapper = canonicalSrc;
        }
    }

    // Case B: Office/Setup32.exe or Office/Setup64.exe inside <mediaRoot>/Office/
    if (mediaRoot.isEmpty() && dirNameLower == QLatin1String("office")
            && (fileNameLower == QLatin1String("setup32.exe") || fileNameLower == QLatin1String("setup64.exe")
                || fileNameLower == QLatin1String("setup.exe"))) {
        const QString parentDir = QFileInfo(dirPath).absolutePath();
        const MediaDataInfo parentMedia = inspectOfficeDataDir(parentDir);
        if (parentMedia.valid) {
            if (matchesBlob(true)) {
                mediaRoot = parentDir;
                preferredBootstrapper = canonicalSrc;
            }
        }
    }

    // Case C: ODT setup.exe with sibling config*.xml and adjacent offline Office/Data media
    if (mediaRoot.isEmpty() && (fileNameLower == QLatin1String("setup.exe") || fileNameLower.contains(QStringLiteral("odt")))) {
        if (matchesBlob(true)) {
            // Check sibling ODT XML files (preferring 32-bit x86 configs first).
            const QDir dir(dirPath);
            QStringList xmlFiles = dir.entryList({QStringLiteral("*.xml")}, QDir::Files | QDir::NoDotAndDotDot);
            std::sort(xmlFiles.begin(), xmlFiles.end(), [](const QString &a, const QString &b) {
                auto rank = [](const QString &name) {
                    const QString l = name.toLower();
                    if (l.contains(QStringLiteral("x86")) && l.contains(QStringLiteral("ltsc"))) return 0;
                    if (l.contains(QStringLiteral("x86"))) return 1;
                    if (l.contains(QStringLiteral("2024"))) return 2;
                    if (l.contains(QStringLiteral("x64"))) return 3;
                    return 4;
                };
                const int ra = rank(a), rb = rank(b);
                return ra != rb ? ra < rb : a < b;
            });
            for (const QString &xf : xmlFiles) {
                const auto parsed = parseOdtConfigXml(dir.filePath(xf));
                if (parsed.valid) {
                    xmlHints = parsed;
                    break;
                }
            }

            // Search adjacent directories for offline Office/Data media.
            const QString parentDir = QFileInfo(dirPath).absolutePath();
            QStringList candidateRoots;
            for (const QString &sub : {QStringLiteral("ProPlus2024Retail"), QStringLiteral("iso-extracted"),
                                       QStringLiteral("ltsc2024-src"), QStringLiteral("office2024"),
                                       QStringLiteral("Office2024")}) {
                candidateRoots.append(parentDir + QLatin1Char('/') + sub);
                candidateRoots.append(dirPath + QLatin1Char('/') + sub);
            }
            for (const QFileInfo &subDir : QDir(parentDir).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                if (!candidateRoots.contains(subDir.absoluteFilePath()))
                    candidateRoots.append(subDir.absoluteFilePath());
            }
            for (const QString &cand : candidateRoots) {
                if (!QFileInfo(cand).isDir())
                    continue;
                const auto mi = inspectOfficeDataDir(cand);
                if (!mi.valid)
                    continue;
                // If XML explicitly selects LTSC Volume, prefer matching volume media if available.
                if (xmlHints.valid && xmlHints.productId.contains(QStringLiteral("Volume"), Qt::CaseInsensitive)) {
                    if (mi.ffnRoot == QLatin1String("5030841d-c919-4594-8d2d-84ae4f96e58e")
                            || cand.toLower().contains(QStringLiteral("ltsc"))) {
                        mediaRoot = QFileInfo(cand).canonicalFilePath();
                        preferredBootstrapper = canonicalSrc;
                        break;
                    }
                    if (mediaRoot.isEmpty()) {
                        mediaRoot = QFileInfo(cand).canonicalFilePath();
                        preferredBootstrapper = canonicalSrc;
                    }
                    continue;
                }
                mediaRoot = QFileInfo(cand).canonicalFilePath();
                preferredBootstrapper = canonicalSrc;
                break;
            }
        }
    }

    if (mediaRoot.isEmpty())
        return pkg;

    const MediaDataInfo data = inspectOfficeDataDir(mediaRoot);
    if (!data.valid)
        return pkg;

    // Prefer 32-bit Office client edition on Wine WoW64 when 32-bit streams exist (proven stable).
    QString edition;
    if (fileNameLower == QLatin1String("setup64.exe") && data.hasX64 && !data.hasX86)
        edition = QStringLiteral("64");
    else if (xmlHints.valid && xmlHints.edition == QLatin1String("64") && data.hasX64 && !data.hasX86)
        edition = QStringLiteral("64");
    else if (data.hasX86)
        edition = QStringLiteral("32");
    else if (data.hasX64)
        edition = QStringLiteral("64");
    else
        return pkg;

    const QString officeDir = findCaseInsensitiveChild(mediaRoot, QStringLiteral("Office"), true);
    QString bootstrapper = preferredBootstrapper;
    if (bootstrapper.isEmpty()) {
        const QString targetSetup = (edition == QLatin1String("32"))
            ? QStringLiteral("Setup32.exe") : QStringLiteral("Setup64.exe");
        const QString bundled = findCaseInsensitiveChild(officeDir, targetSetup, false);
        if (!bundled.isEmpty() && isClickToRunExecutableBlob(readPeFeatureBlob(bundled), true))
            bootstrapper = bundled;
    }
    if (bootstrapper.isEmpty())
        bootstrapper = findSiblingOdtSetup(mediaRoot);
    if (bootstrapper.isEmpty()) {
        const QString fallbackSetup = (edition == QLatin1String("32"))
            ? QStringLiteral("Setup64.exe") : QStringLiteral("Setup32.exe");
        const QString bundled = findCaseInsensitiveChild(officeDir, fallbackSetup, false);
        if (!bundled.isEmpty() && isClickToRunExecutableBlob(readPeFeatureBlob(bundled), true))
            bootstrapper = bundled;
    }
    if (bootstrapper.isEmpty())
        return pkg;

    const QFileInfo bootInfo(bootstrapper);
    if (!bootInfo.isFile())
        return pkg;

    QString channel;
    QString productId = inferOfficeProductId(mediaRoot, data, channel);
    if (xmlHints.valid && !xmlHints.productId.isEmpty()) {
        // Keep XML productId only if it matches the media's Retail vs Volume channel, or if media FFNRoot wasn't read.
        const bool mediaIsVolume = data.ffnRoot == QLatin1String("5030841d-c919-4594-8d2d-84ae4f96e58e")
            || data.ffnRoot == QLatin1String("f2e724c1-748f-4b47-8fb8-8e0d210e9208");
        const bool xmlIsVolume = xmlHints.productId.contains(QStringLiteral("Volume"), Qt::CaseInsensitive);
        if (data.ffnRoot.isEmpty() || mediaIsVolume == xmlIsVolume) {
            productId = xmlHints.productId;
            if (!xmlHints.channel.isEmpty())
                channel = xmlHints.channel;
        }
    }

    const QStringList availableLangs = (edition == QLatin1String("32") && !data.x86Languages.isEmpty())
        ? data.x86Languages
        : (!data.x64Languages.isEmpty() ? data.x64Languages : data.x86Languages);
    const QString language = pickPreferredLanguage(availableLangs, xmlHints.language);
    if (!validXmlToken(productId) || !validXmlToken(language)
            || (!channel.isEmpty() && !validXmlToken(channel)))
        return pkg;

    pkg.valid = true;
    pkg.mediaRoot = QFileInfo(mediaRoot).canonicalFilePath().isEmpty()
        ? QFileInfo(mediaRoot).absoluteFilePath() : QFileInfo(mediaRoot).canonicalFilePath();
    pkg.bootstrapper = bootInfo.canonicalFilePath().isEmpty()
        ? bootInfo.absoluteFilePath() : bootInfo.canonicalFilePath();
    pkg.productId = productId;
    pkg.channel = channel;
    pkg.edition = edition;
    pkg.language = language;
    pkg.build = data.build;
    pkg.displayName = formatOfficeDisplayName(productId);
    pkg.excludeApps = (xmlHints.valid && !xmlHints.excludeApps.isEmpty())
        ? xmlHints.excludeApps : defaultOfficeExcludeApps();
    if (xmlHints.valid)
        pkg.sourceXmlPath = xmlHints.xmlPath;
    return pkg;
}

QString buildOfficeC2rConfigXml(const OfficeC2rPackage &pkg,
                                const QString &sourcePathWin,
                                const QString &logDirWin,
                                QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    const auto fail = [&](const QString &msg) -> QString {
        if (errorOut)
            *errorOut = msg;
        return {};
    };
    if (!pkg.valid)
        return fail(QStringLiteral("Office Click-to-Run 配置对象无效。"));
    if (pkg.edition != QLatin1String("32") && pkg.edition != QLatin1String("64"))
        return fail(QStringLiteral("无效的 Office 架构版本（仅支持 32 或 64）。"));
    if (!validXmlToken(pkg.productId))
        return fail(QStringLiteral("无效的 Office Product ID。"));
    if (!pkg.channel.isEmpty() && !validXmlToken(pkg.channel))
        return fail(QStringLiteral("无效的 Office Channel 标识。"));
    if (!validXmlToken(pkg.language))
        return fail(QStringLiteral("无效的 Office 语言标识。"));
    if (!validWindowsPathAttr(sourcePathWin))
        return fail(QStringLiteral("无效的 Office 离线源 Windows 路径。"));
    if (!logDirWin.isEmpty() && !validWindowsPathAttr(logDirWin))
        return fail(QStringLiteral("无效的 Office 日志 Windows 路径。"));
    for (const QString &app : pkg.excludeApps) {
        if (!validXmlToken(app))
            return fail(QStringLiteral("无效的 ExcludeApp 项。"));
    }

    QString xml;
    xml += QStringLiteral("<Configuration>\n");
    xml += QStringLiteral("  <Add SourcePath=\"%1\" OfficeClientEdition=\"%2\"").arg(sourcePathWin, pkg.edition);
    if (!pkg.channel.isEmpty())
        xml += QStringLiteral(" Channel=\"%1\"").arg(pkg.channel);
    xml += QStringLiteral(" AllowCdnFallback=\"FALSE\">\n");
    xml += QStringLiteral("    <Product ID=\"%1\">\n").arg(pkg.productId);
    xml += QStringLiteral("      <Language ID=\"%1\" />\n").arg(pkg.language);
    for (const QString &app : pkg.excludeApps)
        xml += QStringLiteral("      <ExcludeApp ID=\"%1\" />\n").arg(app);
    xml += QStringLiteral("    </Product>\n");
    xml += QStringLiteral("  </Add>\n");
    xml += QStringLiteral("  <Display Level=\"None\" AcceptEULA=\"TRUE\" />\n");
    xml += QStringLiteral("  <Updates Enabled=\"FALSE\" />\n");
    if (!logDirWin.isEmpty())
        xml += QStringLiteral("  <Logging Level=\"Standard\" Path=\"%1\" />\n").arg(logDirWin);
    xml += QStringLiteral("</Configuration>\n");
    return xml;
}

QString officeSuiteDisplayName(const QString &entry, const QString &contextHint)
{
    const QString stem = QFileInfo(entry).completeBaseName().trimmed().toLower();
    const QString year = officeYearLabel(contextHint);
    const auto withYear = [&](const QString &base) {
        return year.isEmpty() ? base : (base + QLatin1Char(' ') + year);
    };
    if (stem == QLatin1String("winword"))
        return withYear(QStringLiteral("Microsoft Word"));
    if (stem == QLatin1String("excel"))
        return withYear(QStringLiteral("Microsoft Excel"));
    if (stem == QLatin1String("powerpnt"))
        return withYear(QStringLiteral("Microsoft PowerPoint"));
    return {};
}

QList<OfficeSuiteApp> findInstalledOfficeSuiteApps(const QString &prefix,
                                                   const QString &editionHint,
                                                   const QString &productHint)
{
    QList<OfficeSuiteApp> found;
    if (prefix.isEmpty())
        return found;
    const QString driveC = prefix + QStringLiteral("/drive_c");
    if (!QFileInfo(driveC).isDir())
        return found;

    QStringList officeRoots;
    const QString pf86 = driveC + QStringLiteral("/Program Files (x86)/Microsoft Office/root/Office16");
    const QString pf64 = driveC + QStringLiteral("/Program Files/Microsoft Office/root/Office16");
    if (editionHint == QLatin1String("64"))
        officeRoots << pf64 << pf86;
    else
        officeRoots << pf86 << pf64;

    struct SuiteSpec {
        const char *exe;
        const char *suffix;
    };
    static const SuiteSpec specs[] = {
        {"WINWORD.EXE", "word"},
        {"EXCEL.EXE", "excel"},
        {"POWERPNT.EXE", "powerpoint"}
    };

    QStringList seenSuffixes;
    for (const QString &root : officeRoots) {
        const QFileInfo rootInfo(root);
        if (!rootInfo.isDir() || rootInfo.isSymLink() || !containedPath(root, driveC, true))
            continue;
        for (const auto &spec : specs) {
            const QString suffix = QString::fromLatin1(spec.suffix);
            if (seenSuffixes.contains(suffix))
                continue;
            const QString exePath = findCaseInsensitiveChild(root, QString::fromLatin1(spec.exe), false);
            if (exePath.isEmpty())
                continue;
            const QFileInfo fi(exePath);
            if (!fi.isFile() || fi.isSymLink() || fi.size() <= 0 || !containedPath(exePath, driveC, true))
                continue;
            seenSuffixes.append(suffix);
            found.append(OfficeSuiteApp{
                suffix,
                officeSuiteDisplayName(exePath, productHint),
                fi.canonicalFilePath().isEmpty() ? fi.absoluteFilePath() : fi.canonicalFilePath()
            });
        }
    }
    return found;
}

QString summarizeOfficeC2rLogs(const QString &logDir)
{
    const QFileInfo dirInfo(logDir);
    if (logDir.isEmpty() || !dirInfo.isDir() || dirInfo.isSymLink())
        return {};
    const QDir dir(logDir);
    const auto files = dir.entryInfoList({QStringLiteral("*.log")}, QDir::Files | QDir::NoSymLinks, QDir::Time);
    QStringList lines;
    int inspected = 0;
    for (const QFileInfo &fi : files) {
        if (inspected >= 4)
            break;
        ++inspected;
        QFile f(fi.absoluteFilePath());
        if (!f.open(QIODevice::ReadOnly))
            continue;
        const qint64 sz = f.size();
        const qint64 readLen = std::min<qint64>(sz, 256 * 1024);
        if (sz > readLen)
            f.seek(sz - readLen);
        const QString text = decodeAutoText(f.read(readLen));
        const QStringList rawLines = text.split(QLatin1Char('\n'), QString::SkipEmptyParts);
        QStringList interesting;
        for (const QString &ln : rawLines) {
            const QString t = ln.trimmed();
            if (t.contains(QStringLiteral("Error"), Qt::CaseInsensitive)
                    || t.contains(QStringLiteral("Fail"), Qt::CaseInsensitive)
                    || t.contains(QStringLiteral("Exception"), Qt::CaseInsensitive)
                    || t.contains(QStringLiteral("ExitCode"), Qt::CaseInsensitive)
                    || t.contains(QStringLiteral("Prereq"), Qt::CaseInsensitive)) {
                interesting.append(t.left(240));
            }
        }
        const int keep = std::min<int>(interesting.size(), 8);
        if (keep > 0) {
            lines.append(QStringLiteral("[%1]").arg(fi.fileName()));
            for (int i = interesting.size() - keep; i < interesting.size(); ++i)
                lines.append(interesting.at(i));
        }
    }
    return lines.join(QLatin1Char('\n')).left(4096);
}

bool isOfficeC2rWorkerProcess(const QString &exeNameLower, const QString &cmdLineLower)
{
    const QString name = exeNameLower.trimmed().toLower();
    if (name == QLatin1String("officec2rclient.exe")
            || name == QLatin1String("integratedoffice.exe")
            || name == QLatin1String("integrator.exe")
            || name == QLatin1String("setup32.exe")
            || name == QLatin1String("setup64.exe"))
        return true;
    if (name == QLatin1String("officeclicktorun.exe")) {
        static const QRegularExpression serviceSwitchRx(
            QStringLiteral(R"rx((?:^|\s)[/-]service(?=$|\s))rx"),
            QRegularExpression::CaseInsensitiveOption);
        return !serviceSwitchRx.match(cmdLineLower).hasMatch();
    }
    return false;
}

QString officeC2rFirstRunRegContent()
{
    return QStringLiteral(
        "Windows Registry Editor Version 5.00\r\n"
        "\r\n"
        "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\FirstRun]\r\n"
        "\"BootedRTM\"=dword:00000001\r\n"
        "\"disablemovie\"=dword:00000001\r\n"
        "\r\n"
        "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Common\\General]\r\n"
        "\"ShownFirstRunOptin\"=dword:00000001\r\n"
        "\"ShownFileFmtPrompt\"=dword:00000001\r\n"
        "\"OptInDisable\"=dword:00000001\r\n"
        "\r\n"
        "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Common\\Privacy]\r\n"
        "\"NoticeShown\"=dword:00000001\r\n"
        "\r\n"
        "[HKEY_CURRENT_USER\\Software\\Policies\\Microsoft\\Office\\16.0\\Common\\Privacy]\r\n"
        "\"DisconnectedState\"=dword:00000002\r\n"
        "\"UserContentDisabled\"=dword:00000002\r\n"
        "\"DownloadContentDisabled\"=dword:00000002\r\n"
        "\"ControllerConnectedServicesEnabled\"=dword:00000002\r\n");
}

} // namespace ExeHarbor
