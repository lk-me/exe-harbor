#include "suite_discovery.h"
#include "analysis.h"
#include "office_c2r.h"
#include "packager.h"
#include "prefix_manager.h"
#include "readiness.h"
#include "registry_records.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QRegularExpression>
#include <QtEndian>

#include <algorithm>
#include <cstring>
#include <sys/stat.h>

namespace ExeHarbor {

namespace {

constexpr qint64 MaxLnkBytes = 256 * 1024;
constexpr qint64 MaxRegistryScanBytes = 64 * 1024 * 1024;
constexpr quint32 LnkHeaderSize = 0x0000004Cu;
constexpr quint32 LnkFlagHasIdList      = 0x00000001u;
constexpr quint32 LnkFlagHasLinkInfo    = 0x00000002u;
constexpr quint32 LnkFlagHasName        = 0x00000004u;
constexpr quint32 LnkFlagHasRelPath     = 0x00000008u;
constexpr quint32 LnkFlagHasWorkingDir  = 0x00000010u;
constexpr quint32 LnkFlagHasArguments   = 0x00000020u;
constexpr quint32 LnkFlagHasIconLoc     = 0x00000040u;
constexpr quint32 LnkFlagIsUnicode      = 0x00000080u;
constexpr quint32 LinkInfoFlagLocalBase = 0x00000001u;
constexpr quint32 ExtraBlockEnvSig      = 0xA0000001u;

template <typename T>
bool readLeBounded(const QByteArray &blob, quint64 pos, quint64 end, T &out)
{
    out = T{};
    if (end > quint64(blob.size()) || pos > end || end - pos < sizeof(T))
        return false;
    T raw{};
    std::memcpy(&raw, blob.constData() + pos, sizeof(T));
    out = qFromLittleEndian(raw);
    return true;
}

QString readCStringBounded(const QByteArray &blob, quint64 start, quint64 end)
{
    if (end > quint64(blob.size()) || start >= end)
        return {};
    quint64 p = start;
    while (p < end && blob.at(int(p)) != '\0')
        ++p;
    const QByteArray raw = blob.mid(int(start), int(p - start));
    // Prefer UTF-8 if valid, fallback to Latin1.
    const QString utf8 = QString::fromUtf8(raw);
    return utf8.contains(QChar::ReplacementCharacter) ? QString::fromLatin1(raw) : utf8;
}

QString readUtf16ZBounded(const QByteArray &blob, quint64 start, quint64 end)
{
    if (end > quint64(blob.size()) || start >= end)
        return {};
    QString out;
    quint64 p = start;
    while (end - p >= 2u) {
        quint16 cu = 0;
        if (!readLeBounded(blob, p, end, cu))
            break;
        p += 2u;
        if (cu == 0)
            break;
        out.append(QChar(cu));
        if (out.size() > 2048)
            break;
    }
    return out;
}

bool readLnkCountedString(const QByteArray &blob, quint64 &pos, quint64 end, bool isUnicode, QString &out)
{
    out.clear();
    quint16 count = 0;
    if (!readLeBounded(blob, pos, end, count))
        return false;
    pos += 2u;
    const quint64 byteLen = isUnicode ? quint64(count) * 2u : quint64(count);
    if (end - pos < byteLen)
        return false;
    if (isUnicode) {
        out.reserve(count);
        for (quint16 i = 0; i < count; ++i) {
            quint16 cu = 0;
            if (!readLeBounded(blob, pos + quint64(i) * 2u, end, cu)) {
                out.clear();
                return false;
            }
            out.append(QChar(cu));
        }
    } else {
        const QByteArray raw = blob.mid(int(pos), int(byteLen));
        const QString utf8 = QString::fromUtf8(raw);
        out = utf8.contains(QChar::ReplacementCharacter) ? QString::fromLatin1(raw) : utf8;
    }
    pos += byteLen;
    while (!out.isEmpty() && out.back() == QChar(0))
        out.chop(1);
    return true;
}

QString expandWindowsEnvVars(QString path, const QString &userName)
{
    if (!path.contains(QLatin1Char('%')))
        return path;
    const QString user = !userName.isEmpty() ? userName : QStringLiteral("user");
    const QList<QPair<QString, QString>> vars{
        {QStringLiteral("%programfiles(x86)%"), QStringLiteral("C:\\Program Files (x86)")},
        {QStringLiteral("%programfiles%"), QStringLiteral("C:\\Program Files")},
        {QStringLiteral("%programw6432%"), QStringLiteral("C:\\Program Files")},
        {QStringLiteral("%commonprogramfiles(x86)%"), QStringLiteral("C:\\Program Files (x86)\\Common Files")},
        {QStringLiteral("%commonprogramfiles%"), QStringLiteral("C:\\Program Files\\Common Files")},
        {QStringLiteral("%programdata%"), QStringLiteral("C:\\ProgramData")},
        {QStringLiteral("%allusersprofile%"), QStringLiteral("C:\\ProgramData")},
        {QStringLiteral("%localappdata%"), QStringLiteral("C:\\users\\%1\\AppData\\Local").arg(user)},
        {QStringLiteral("%appdata%"), QStringLiteral("C:\\users\\%1\\AppData\\Roaming").arg(user)},
        {QStringLiteral("%userprofile%"), QStringLiteral("C:\\users\\%1").arg(user)},
        {QStringLiteral("%systemdrive%"), QStringLiteral("C:")},
        {QStringLiteral("%systemroot%"), QStringLiteral("C:\\windows")},
        {QStringLiteral("%windir%"), QStringLiteral("C:\\windows")},
    };
    for (const auto &kv : vars) {
        int idx = 0;
        while ((idx = path.indexOf(kv.first, idx, Qt::CaseInsensitive)) >= 0) {
            path.replace(idx, kv.first.size(), kv.second);
            idx += kv.second.size();
        }
    }
    return path;
}

QString resolveRelativeWindowsPath(const QString &baseDirWin, const QString &relWin)
{
    QString base = baseDirWin;
    QString rel = relWin;
    base.replace(QLatin1Char('\\'), QLatin1Char('/'));
    rel.replace(QLatin1Char('\\'), QLatin1Char('/'));
    if (rel.size() >= 2 && rel[1] == QLatin1Char(':'))
        return relWin;
    if (base.size() < 2 || base[1] != QLatin1Char(':'))
        return {};
    const QString drive = base.left(2);
    QStringList stack = base.mid(2).split(QLatin1Char('/'), QString::SkipEmptyParts);
    for (const QString &seg : rel.split(QLatin1Char('/'), QString::SkipEmptyParts)) {
        if (seg == QStringLiteral("."))
            continue;
        if (seg == QStringLiteral("..")) {
            if (stack.isEmpty())
                return {};
            stack.removeLast();
            continue;
        }
        stack.append(seg);
    }
    return drive + QLatin1Char('\\') + stack.join(QLatin1Char('\\'));
}

QString decodeRegEscapes(const QString &raw)
{
    QString out;
    out.reserve(raw.size());
    for (int i = 0; i < raw.size(); ++i) {
        if (raw[i] == QLatin1Char('\\') && i + 1 < raw.size()) {
            const QChar next = raw[++i];
            if (next == QLatin1Char('n')) out.append(QLatin1Char('\n'));
            else if (next == QLatin1Char('r')) out.append(QLatin1Char('\r'));
            else if (next == QLatin1Char('t')) out.append(QLatin1Char('\t'));
            else if (next == QLatin1Char('x') && raw.size() - i > 4) {
                const QString hex = raw.mid(i + 1, 4);
                bool allHex = true;
                for (const QChar hx : hex) {
                    const ushort u = hx.unicode();
                    if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F'))) {
                        allHex = false;
                        break;
                    }
                }
                bool ok = false;
                const uint code = allHex ? hex.toUInt(&ok, 16) : 0u;
                if (allHex && ok && code != 0) {
                    out.append(QChar(code));
                    i += 4;
                } else {
                    out.append(next);
                }
            } else {
                out.append(next);
            }
        } else {
            out.append(raw[i]);
        }
    }
    return out;
}

QString detectPrefixUserName(const QString &prefix)
{
    const QDir usersDir(prefix + QStringLiteral("/drive_c/users"));
    if (!usersDir.exists())
        return QStringLiteral("user");
    const QString envUser = qEnvironmentVariable("USER").trimmed();
    if (!envUser.isEmpty() && safeComponent(envUser) && QFileInfo(usersDir.filePath(envUser)).isDir())
        return envUser;
    for (const QString &u : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        if (u.compare(QStringLiteral("Public"), Qt::CaseInsensitive) == 0
                || u.compare(QStringLiteral("Default"), Qt::CaseInsensitive) == 0
                || u.compare(QStringLiteral("Default User"), Qt::CaseInsensitive) == 0
                || u.compare(QStringLiteral("All Users"), Qt::CaseInsensitive) == 0)
            continue;
        if (safeComponent(u))
            return u;
    }
    return QStringLiteral("user");
}

// Resolves a Windows path like "C:\Program Files\App\foo.exe" case-insensitively inside prefix/drive_c.
QString resolveWindowsExeInPrefix(const QString &prefix, QString winPath, const QString &userName)
{
    winPath = expandWindowsEnvVars(winPath.trimmed(), userName);
    if (winPath.startsWith(QLatin1Char('"')) && winPath.endsWith(QLatin1Char('"')) && winPath.size() >= 2)
        winPath = winPath.mid(1, winPath.size() - 2).trimmed();
    winPath.replace(QLatin1Char('\\'), QLatin1Char('/'));
    if (winPath.startsWith(QStringLiteral("/?" "?/"), Qt::CaseInsensitive)
            || winPath.startsWith(QStringLiteral("//?/"), Qt::CaseInsensitive))
        winPath = winPath.mid(4);
    if (!winPath.startsWith(QStringLiteral("c:/"), Qt::CaseInsensitive))
        return {};
    const QString relRaw = winPath.mid(3);
    QStringList comps;
    for (const QString &seg : relRaw.split(QLatin1Char('/'), QString::SkipEmptyParts)) {
        if (seg == QStringLiteral("."))
            continue;
        if (seg == QStringLiteral("..")) {
            if (comps.isEmpty())
                return {};
            comps.removeLast();
            continue;
        }
        for (const QChar ch : seg) {
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f)
                return {};
        }
        comps.append(seg);
    }
    if (comps.isEmpty())
        return {};

    const QString driveC = QDir::cleanPath(prefix + QStringLiteral("/drive_c"));
    QString cur = driveC;
    for (const QString &want : comps) {
        const QString direct = cur + QLatin1Char('/') + want;
        struct stat st{};
        if (::stat(QFile::encodeName(direct).constData(), &st) == 0) {
            cur = direct;
            continue;
        }
        QString matched;
        const QDir dir(cur);
        if (!dir.exists())
            return {};
        for (const QString &e : dir.entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
            if (e.compare(want, Qt::CaseInsensitive) == 0) {
                matched = e;
                break;
            }
        }
        if (matched.isEmpty())
            return {};
        cur = cur + QLatin1Char('/') + matched;
    }
    const QFileInfo fi(cur);
    if (!fi.isFile() || !containedPath(cur, driveC))
        return {};
    return QDir::cleanPath(cur);
}

// Splits a Windows registry shell command like:
//   "C:\Program Files\LibreOffice\program\soffice.exe" --writer "%1"
// into targetExe and fixed launch arguments (stripping %1 / %* / %L / %V / /dde placeholders).
bool splitWindowsCommand(const QString &rawCmd, QString &exeOut, QString &argsOut)
{
    exeOut.clear();
    argsOut.clear();
    const QString s = rawCmd.trimmed();
    if (s.isEmpty())
        return false;

    int restPos = 0;
    if (s.startsWith(QLatin1Char('"'))) {
        const int close = s.indexOf(QLatin1Char('"'), 1);
        if (close <= 1)
            return false;
        exeOut = s.mid(1, close - 1).trimmed();
        restPos = close + 1;
    } else {
        const int exeIdx = s.indexOf(QStringLiteral(".exe"), 0, Qt::CaseInsensitive);
        if (exeIdx < 0)
            return false;
        int end = exeIdx + 4;
        if (end < s.size() && !s.at(end).isSpace() && s.at(end) != QLatin1Char(','))
            return false;
        exeOut = s.left(end).trimmed();
        restPos = end;
    }

    if (!exeOut.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) {
        exeOut.clear();
        return false;
    }

    const QString tail = s.mid(restPos).trimmed();
    if (!tail.isEmpty()) {
        QStringList cleanArgs;
        const QStringList tokens = splitCommandLine(tail);
        for (const QString &tok : tokens) {
            const QString t = tok.trimmed();
            if (t.isEmpty())
                continue;
            // Drop shell open placeholders like %1, %*, %L, %V, %D, %U, %F, /dde, -o
            if (t == QStringLiteral("%1") || t == QStringLiteral("%*")
                    || t.compare(QStringLiteral("%L"), Qt::CaseInsensitive) == 0
                    || t.compare(QStringLiteral("%V"), Qt::CaseInsensitive) == 0
                    || t.compare(QStringLiteral("%D"), Qt::CaseInsensitive) == 0
                    || t.compare(QStringLiteral("%U"), Qt::CaseInsensitive) == 0
                    || t.compare(QStringLiteral("%F"), Qt::CaseInsensitive) == 0
                    || t.compare(QStringLiteral("/dde"), Qt::CaseInsensitive) == 0
                    || t.contains(QStringLiteral("%1")) || t.contains(QStringLiteral("%*")))
                continue;
            cleanArgs.append(t);
        }
        argsOut = cleanArgs.join(QLatin1Char(' '));
    }
    return true;
}

QString sanitizeLaunchArgs(const QString &rawArgs)
{
    const QString trimmed = rawArgs.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 240)
        return {};
    for (const QChar ch : trimmed) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7f)
            return {};
    }
    QStringList kept;
    for (const QString &tok : splitCommandLine(trimmed)) {
        const QString t = tok.trimmed();
        if (t.isEmpty())
            continue;
        if (t.contains(QStringLiteral("%1")) || t.contains(QStringLiteral("%*"))
                || t.compare(QStringLiteral("%L"), Qt::CaseInsensitive) == 0
                || t.compare(QStringLiteral("%V"), Qt::CaseInsensitive) == 0
                || t.compare(QStringLiteral("/dde"), Qt::CaseInsensitive) == 0)
            continue;
        kept.append(t);
    }
    return kept.join(QLatin1Char(' '));
}

bool isAlternateModeArgs(const QString &args)
{
    if (args.isEmpty())
        return false;
    const QString lower = args.toLower();
    static const QStringList modeFlags{
        QStringLiteral("--safe-mode"), QStringLiteral("-safe-mode"), QStringLiteral("/safe"),
        QStringLiteral("--incognito"), QStringLiteral("--private"), QStringLiteral("-private"),
        QStringLiteral("--private-window"), QStringLiteral("-private-window"),
        QStringLiteral("--profilemanager"), QStringLiteral("-profilemanager"),
        QStringLiteral("--headless"), QStringLiteral("--uninstall"), QStringLiteral("/uninstall"),
        QStringLiteral("--repair"), QStringLiteral("/repair"), QStringLiteral("--update"),
        QStringLiteral("--reset"), QStringLiteral("--diagnostic"), QStringLiteral("--help"),
    };
    for (const QString &flag : modeFlags) {
        if (lower.contains(flag))
            return true;
    }
    return false;
}

bool isBuiltinOrHelperExecutable(const QString &entryRelLower)
{
    if (entryRelLower.startsWith(QStringLiteral("drive_c/windows/"))
            || entryRelLower.startsWith(QStringLiteral("drive_c/program files/internet explorer/"))
            || entryRelLower.startsWith(QStringLiteral("drive_c/program files (x86)/internet explorer/"))
            || installerCachePath(entryRelLower))
        return true;

    const QString base = QFileInfo(entryRelLower).fileName().toLower();
    if (!base.endsWith(QStringLiteral(".exe")))
        return true;
    if (installerMaintenanceEntry(base) || bundledHelperEntry(base, QString()))
        return true;

    static const QSet<QString> exactHelpers{
        QStringLiteral("iexplore.exe"), QStringLiteral("wordpad.exe"), QStringLiteral("notepad.exe"),
        QStringLiteral("write.exe"), QStringLiteral("explorer.exe"), QStringLiteral("cmd.exe"),
        QStringLiteral("powershell.exe"), QStringLiteral("wscript.exe"), QStringLiteral("cscript.exe"),
        QStringLiteral("rundll32.exe"), QStringLiteral("regedit.exe"), QStringLiteral("hh.exe"),
        QStringLiteral("msiexec.exe"), QStringLiteral("wmplayer.exe"), QStringLiteral("winebrowser.exe"),
        QStringLiteral("setlang.exe"), QStringLiteral("appvlp.exe"), QStringLiteral("appvshnotify.exe"),
        QStringLiteral("sdxhelper.exe"), QStringLiteral("msoadfsb.exe"), QStringLiteral("msoasb.exe"),
        QStringLiteral("msohtmed.exe"), QStringLiteral("msoxmled.exe"), QStringLiteral("skypeserver.exe"),
        QStringLiteral("officeclicktorun.exe"), QStringLiteral("integratedoffice.exe"),
        QStringLiteral("ospprearm.exe"), QStringLiteral("migwiz.exe"), QStringLiteral("helper.exe"),
        QStringLiteral("releaselicense.exe"), QStringLiteral("aipackagechainer.exe"),
        QStringLiteral("uninstall.exe"), QStringLiteral("uninstaller.exe"), QStringLiteral("updater.exe"),
        QStringLiteral("crashhandler.exe"), QStringLiteral("crashreporter.exe"), QStringLiteral("bugreport.exe"),
        QStringLiteral("feedback.exe"), QStringLiteral("telemetry.exe"), QStringLiteral("elevate.exe"),
        QStringLiteral("wermgr.exe"), QStringLiteral("werfault.exe"), QStringLiteral("gacutil.exe"),
        QStringLiteral("ngen.exe"), QStringLiteral("regsvr32.exe"), QStringLiteral("regasm.exe"),
    };
    if (exactHelpers.contains(base))
        return true;

    if (base.startsWith(QStringLiteral("wine"))
            || base.startsWith(QStringLiteral("unins"))
            || base.startsWith(QStringLiteral("卸载"))
            || base.startsWith(QStringLiteral("解除安裝")))
        return true;

    static const QStringList helperSubstrings{
        QStringLiteral("crashpad"), QStringLiteral("crashreport"), QStringLiteral("crashhandler"),
        QStringLiteral("bugreport"), QStringLiteral("updater"), QStringLiteral("autoupdate"),
        QStringLiteral("telemetry"), QStringLiteral("vc_redist"), QStringLiteral("vcredist"),
        QStringLiteral("clicktorun"), QStringLiteral("uninst"),
    };
    for (const QString &sub : helperSubstrings) {
        if (base.contains(sub))
            return true;
    }
    return false;
}

bool isNoiseShortcutName(const QString &name)
{
    const QString lower = name.trimmed().toLower();
    if (lower.isEmpty())
        return true;
    static const QStringList noisePhrases{
        QStringLiteral("uninstall"), QStringLiteral("remove "), QStringLiteral("repair "),
        QStringLiteral("modify "), QStringLiteral("update "), QStringLiteral("check for update"),
        QStringLiteral("readme"), QStringLiteral("read me"), QStringLiteral("release notes"),
        QStringLiteral("changelog"), QStringLiteral("change log"), QStringLiteral("license"),
        QStringLiteral("licence"), QStringLiteral("eula"), QStringLiteral("manual"),
        QStringLiteral("documentation"), QStringLiteral("user guide"), QStringLiteral("website"),
        QStringLiteral("web site"), QStringLiteral("homepage"), QStringLiteral("home page"),
        QStringLiteral("visit "), QStringLiteral("donate"), QStringLiteral("bug report"),
        QStringLiteral("safe mode"), QStringLiteral("language preference"), QStringLiteral("language setting"),
        QStringLiteral("command prompt"), QStringLiteral("developer prompt"), QStringLiteral("diagnostic"),
        QStringLiteral("troubleshoot"), QStringLiteral("about "),
        QStringLiteral("卸载"), QStringLiteral("解除安装"), QStringLiteral("解除安裝"),
        QStringLiteral("修复"), QStringLiteral("更新"), QStringLiteral("升级"),
        QStringLiteral("说明"), QStringLiteral("自述"), QStringLiteral("帮助"),
        QStringLiteral("手册"), QStringLiteral("文档"), QStringLiteral("官网"),
        QStringLiteral("官方网站"), QStringLiteral("主页"), QStringLiteral("许可"),
        QStringLiteral("语言首选项"), QStringLiteral("首选项"), QStringLiteral("安全模式"),
        QStringLiteral("命令行提示符"), QStringLiteral("诊断"), QStringLiteral("故障排除"),
    };
    for (const QString &p : noisePhrases) {
        if (lower.contains(p))
            return true;
    }
    if (lower == QStringLiteral("help") || lower.endsWith(QStringLiteral(" help"))
            || lower == QStringLiteral("repair") || lower == QStringLiteral("update")
            || lower == QStringLiteral("register") || lower == QStringLiteral("activate"))
        return true;
    return false;
}

bool isToolsSubfolderPath(const QString &menuSubdirLower)
{
    if (menuSubdirLower.isEmpty())
        return false;
    static const QStringList toolMarkers{
        QStringLiteral("tools"), QStringLiteral("utilities"), QStringLiteral("utility"),
        QStringLiteral("diagnostics"), QStringLiteral("administrative"), QStringLiteral("samples"),
        QStringLiteral("sdk"), QStringLiteral("docs"), QStringLiteral("documentation"),
        QStringLiteral("help"), QStringLiteral("maintenance"), QStringLiteral("configuration"),
        QStringLiteral("工具"), QStringLiteral("辅助"), QStringLiteral("维护"), QStringLiteral("诊断"),
        QStringLiteral("配置"), QStringLiteral("文档"), QStringLiteral("帮助"),
    };
    for (const QString &seg : menuSubdirLower.split(QLatin1Char('/'), QString::SkipEmptyParts)) {
        for (const QString &m : toolMarkers) {
            if (seg.contains(m))
                return true;
        }
    }
    return false;
}

// Extracts top-level product directory anchor inside drive_c (e.g. "drive_c/program files (x86)/microsoft office"
// or "drive_c/users/loongson/appdata/local/kingsoft").
QString productRootAnchorLower(const QString &entryRelLower)
{
    const QStringList parts = entryRelLower.split(QLatin1Char('/'), QString::SkipEmptyParts);
    if (parts.size() < 2 || parts.first() != QLatin1String("drive_c"))
        return {};
    if ((parts[1] == QLatin1String("program files") || parts[1] == QLatin1String("program files (x86)")
            || parts[1] == QLatin1String("programdata")) && parts.size() >= 3) {
        return parts[0] + QLatin1Char('/') + parts[1] + QLatin1Char('/') + parts[2];
    }
    if (parts[1] == QLatin1String("users") && parts.size() >= 6 && parts[3] == QLatin1String("appdata")) {
        if (parts[4] == QLatin1String("local") && parts[5] == QLatin1String("programs") && parts.size() >= 7)
            return parts.mid(0, 7).join(QLatin1Char('/'));
        return parts.mid(0, 6).join(QLatin1Char('/'));
    }
    return parts[0] + QLatin1Char('/') + parts[1];
}

QString slugifySuiteSuffix(const QString &raw, const QString &fallbackExe)
{
    auto cleanSlug = [](QString s) {
        s = s.trimmed().toLower();
        s.replace(QRegularExpression(QStringLiteral("[^a-z0-9]+")), QStringLiteral("-"));
        s.remove(QRegularExpression(QStringLiteral("^-+|-+$")));
        if (s.size() > 32)
            s = s.left(32).remove(QRegularExpression(QStringLiteral("-+$")));
        return s;
    };
    QString out = cleanSlug(raw);
    if (out.size() < 2)
        out = cleanSlug(QFileInfo(fallbackExe).completeBaseName());
    if (out.size() < 2)
        out = QStringLiteral("app");
    return out;
}

QString cleanDisplayName(const QString &raw, const QString &entryPath)
{
    QString s = raw.trimmed();
    s.replace(QLatin1Char('\n'), QLatin1Char(' ')).replace(QLatin1Char('\r'), QLatin1Char(' '));
    s = s.simplified();
    if (s.endsWith(QStringLiteral(".lnk"), Qt::CaseInsensitive)
            || s.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive))
        s.chop(4);
    s = s.trimmed();
    if (!s.isEmpty())
        return s;
    const auto pe = extractPeVersionInfo(entryPath);
    if (!pe.fileDescription.trimmed().isEmpty())
        return pe.fileDescription.trimmed();
    if (!pe.productName.trimmed().isEmpty())
        return pe.productName.trimmed();
    return QFileInfo(entryPath).completeBaseName();
}

} // namespace

ParsedWindowsLnk parseWindowsLnkBytes(const QByteArray &blob,
                                      const QString &lnkDirWindows,
                                      const QString &userName,
                                      QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    auto fail = [&](const QString &msg) -> ParsedWindowsLnk {
        if (errorOut)
            *errorOut = msg;
        return ParsedWindowsLnk{};
    };

    if (blob.size() < int(LnkHeaderSize) || blob.size() > MaxLnkBytes)
        return fail(QStringLiteral("Windows .lnk size out of bounds (%1 bytes).").arg(blob.size()));

    const quint64 end = quint64(blob.size());
    quint32 headerSize = 0;
    if (!readLeBounded(blob, 0, end, headerSize) || headerSize != LnkHeaderSize)
        return fail(QStringLiteral("Invalid Windows .lnk header size."));

    // Verify LinkCLSID == {00021401-0000-0000-C000-000000000046}
    static const unsigned char expectedClsid[16] = {
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
    };
    if (std::memcmp(blob.constData() + 4, expectedClsid, 16) != 0)
        return fail(QStringLiteral("Invalid Windows .lnk CLSID."));

    quint32 linkFlags = 0;
    if (!readLeBounded(blob, 20, end, linkFlags))
        return fail(QStringLiteral("Truncated Windows .lnk LinkFlags."));

    quint64 pos = LnkHeaderSize;

    // 1. Optional LinkTargetIDList
    if (linkFlags & LnkFlagHasIdList) {
        quint16 idListSize = 0;
        if (!readLeBounded(blob, pos, end, idListSize))
            return fail(QStringLiteral("Truncated .lnk LinkTargetIDList header."));
        pos += 2u;
        if (end - pos < quint64(idListSize))
            return fail(QStringLiteral("Truncated .lnk LinkTargetIDList payload."));
        pos += quint64(idListSize);
    }

    // 2. Optional LinkInfo
    QString localBasePath;
    QString commonPathSuffix;
    if (linkFlags & LnkFlagHasLinkInfo) {
        const quint64 liStart = pos;
        quint32 liSize = 0;
        quint32 liHeaderSize = 0;
        quint32 liFlags = 0;
        if (!readLeBounded(blob, liStart, end, liSize)
                || liSize < 0x1Cu || end - liStart < quint64(liSize))
            return fail(QStringLiteral("Invalid or truncated .lnk LinkInfo block."));
        const quint64 liEnd = liStart + quint64(liSize);
        if (!readLeBounded(blob, liStart + 4u, liEnd, liHeaderSize)
                || liHeaderSize < 0x1Cu || liHeaderSize > liSize
                || !readLeBounded(blob, liStart + 8u, liEnd, liFlags))
            return fail(QStringLiteral("Truncated .lnk LinkInfo header."));

        if (liFlags & LinkInfoFlagLocalBase) {
            if (liHeaderSize >= 0x24u) {
                quint32 localBaseUnicodeOff = 0;
                quint32 commonSuffixUnicodeOff = 0;
                if (readLeBounded(blob, liStart + 0x1Cu, liEnd, localBaseUnicodeOff)
                        && localBaseUnicodeOff > 0 && localBaseUnicodeOff < liSize) {
                    localBasePath = readUtf16ZBounded(blob, liStart + quint64(localBaseUnicodeOff), liEnd);
                }
                if (readLeBounded(blob, liStart + 0x20u, liEnd, commonSuffixUnicodeOff)
                        && commonSuffixUnicodeOff > 0 && commonSuffixUnicodeOff < liSize) {
                    commonPathSuffix = readUtf16ZBounded(blob, liStart + quint64(commonSuffixUnicodeOff), liEnd);
                }
            }
            if (localBasePath.isEmpty()) {
                quint32 localBaseOff = 0;
                if (readLeBounded(blob, liStart + 0x10u, liEnd, localBaseOff)
                        && localBaseOff > 0 && localBaseOff < liSize) {
                    localBasePath = readCStringBounded(blob, liStart + quint64(localBaseOff), liEnd);
                }
            }
            if (commonPathSuffix.isEmpty()) {
                quint32 commonSuffixOff = 0;
                if (readLeBounded(blob, liStart + 0x18u, liEnd, commonSuffixOff)
                        && commonSuffixOff > 0 && commonSuffixOff < liSize) {
                    commonPathSuffix = readCStringBounded(blob, liStart + quint64(commonSuffixOff), liEnd);
                }
            }
        }
        pos = liEnd;
    }

    // 3. Optional StringData (strict MS-SHLLINK order)
    const bool isUnicode = (linkFlags & LnkFlagIsUnicode) != 0;
    QString description, relPath, workingDir, arguments, iconLocation;
    if ((linkFlags & LnkFlagHasName) && !readLnkCountedString(blob, pos, end, isUnicode, description))
        return fail(QStringLiteral("Truncated .lnk NAME_STRING."));
    if ((linkFlags & LnkFlagHasRelPath) && !readLnkCountedString(blob, pos, end, isUnicode, relPath))
        return fail(QStringLiteral("Truncated .lnk RELATIVE_PATH."));
    if ((linkFlags & LnkFlagHasWorkingDir) && !readLnkCountedString(blob, pos, end, isUnicode, workingDir))
        return fail(QStringLiteral("Truncated .lnk WORKING_DIR."));
    if ((linkFlags & LnkFlagHasArguments) && !readLnkCountedString(blob, pos, end, isUnicode, arguments))
        return fail(QStringLiteral("Truncated .lnk COMMAND_LINE_ARGUMENTS."));
    if ((linkFlags & LnkFlagHasIconLoc) && !readLnkCountedString(blob, pos, end, isUnicode, iconLocation))
        return fail(QStringLiteral("Truncated .lnk ICON_LOCATION."));

    // 4. Optional ExtraData blocks (extract EnvironmentVariableDataBlock 0xA0000001 if present)
    QString envTargetPath;
    while (end - pos >= 4u) {
        quint32 blkSize = 0;
        if (!readLeBounded(blob, pos, end, blkSize) || blkSize < 4u)
            break; // Terminal block (blkSize < 4) or end of ExtraData
        if (end - pos < quint64(blkSize))
            break;
        const quint64 blkEnd = pos + quint64(blkSize);
        if (blkSize >= 8u) {
            quint32 sig = 0;
            if (readLeBounded(blob, pos + 4u, blkEnd, sig) && sig == ExtraBlockEnvSig && blkSize >= 788u) {
                // EnvironmentVariableDataBlock: 4B size + 4B sig + 260B TargetAnsi + 520B TargetUnicode
                const QString uTarget = readUtf16ZBounded(blob, pos + 268u, blkEnd).trimmed();
                const QString aTarget = readCStringBounded(blob, pos + 8u, pos + 268u).trimmed();
                envTargetPath = !uTarget.isEmpty() ? uTarget : aTarget;
            }
        }
        pos = blkEnd;
    }

    QString targetPath;
    if (!localBasePath.isEmpty()) {
        targetPath = localBasePath;
        if (!commonPathSuffix.isEmpty()) {
            if (!targetPath.endsWith(QLatin1Char('\\')) && !commonPathSuffix.startsWith(QLatin1Char('\\')))
                targetPath.append(QLatin1Char('\\'));
            targetPath.append(commonPathSuffix);
        }
    } else if (!envTargetPath.isEmpty()) {
        targetPath = expandWindowsEnvVars(envTargetPath, userName);
    } else if (!relPath.isEmpty()) {
        targetPath = resolveRelativeWindowsPath(lnkDirWindows, relPath);
    }

    if (targetPath.trimmed().isEmpty())
        return fail(QStringLiteral("No resolvable target path in Windows .lnk."));

    ParsedWindowsLnk res;
    res.valid = true;
    res.targetPath = expandWindowsEnvVars(targetPath.trimmed(), userName);
    res.arguments = arguments.trimmed();
    res.workingDir = expandWindowsEnvVars(workingDir.trimmed(), userName);
    res.description = description.trimmed();
    res.iconLocation = expandWindowsEnvVars(iconLocation.trimmed(), userName);
    return res;
}

ParsedWindowsLnk parseWindowsLnkFile(const QString &lnkPath, const QString &prefix, QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    const QFileInfo fi(lnkPath);
    if (!fi.isFile() || fi.isSymLink() || fi.size() < int(LnkHeaderSize) || fi.size() > MaxLnkBytes) {
        if (errorOut)
            *errorOut = QStringLiteral("Invalid or inaccessible .lnk file: %1").arg(lnkPath);
        return ParsedWindowsLnk{};
    }
    QFile f(lnkPath);
    if (!f.open(QIODevice::ReadOnly)) {
        if (errorOut)
            *errorOut = QStringLiteral("Failed to open .lnk file: %1").arg(lnkPath);
        return ParsedWindowsLnk{};
    }
    const QByteArray raw = f.read(MaxLnkBytes + 1);
    if (raw.size() > MaxLnkBytes) {
        if (errorOut)
            *errorOut = QStringLiteral(".lnk file exceeds maximum allowed size.");
        return ParsedWindowsLnk{};
    }
    QString lnkDirWin;
    QString userName;
    if (!prefix.isEmpty()) {
        userName = detectPrefixUserName(prefix);
        const QString driveC = QDir::cleanPath(prefix + QStringLiteral("/drive_c"));
        const QString dirAbs = QDir::cleanPath(fi.absolutePath());
        if (dirAbs.startsWith(driveC + QLatin1Char('/'))) {
            QString rel = dirAbs.mid(driveC.size() + 1);
            rel.replace(QLatin1Char('/'), QLatin1Char('\\'));
            lnkDirWin = QStringLiteral("C:\\") + rel;
        }
    }
    return parseWindowsLnkBytes(raw, lnkDirWin, userName, errorOut);
}

QList<RegistryLaunchEntry> scanRegistryLaunchEntries(const QString &prefix)
{
    QList<RegistryLaunchEntry> entries;
    if (prefix.isEmpty())
        return entries;

    static const QRegularExpression appPathsRe(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?Microsoft\\\\Windows\\\\CurrentVersion\\\\App Paths\\\\([^\\\]]+)\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression uninstallRe(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\([^\\\]]+)\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression regAppsRe(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?RegisteredApplications\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression clientsCmdRe(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?Clients\\\\([^\\\]]+)\\\\([^\\\]]+)\\\\shell\\\\open\\\\command\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression clientsRootRe(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?Clients\\\\([^\\\]]+)\\\\([^\\\]]+)\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression clientsCapRe(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?Clients\\\\([^\\\]]+)\\\\([^\\\]]+)\\\\Capabilities\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression classesAppCmdRe(
        QStringLiteral(R"(^\[Software\\\\Classes\\\\Applications\\\\([^\\\]]+)\\\\shell\\\\open\\\\command\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression defaultStrRe(QStringLiteral(R"rx(^@="(.*)"\s*$)rx"));
    static const QRegularExpression namedStrRe(QStringLiteral(R"rx(^"([^"]+)"="(.*)"\s*$)rx"));
    static const QRegularExpression dwordRe(QStringLiteral(R"rx(^"([^"]+)"=dword:([0-9a-fA-F]{1,8})\s*$)rx"));

    QSet<QString> registeredCapabilitiesPaths;
    QHash<QString, QString> clientDisplayNames;
    struct ClientCmd {
        QString clientId;
        QString category;
        QString rawName;
        QString targetPath;
        QString args;
    };
    QList<ClientCmd> clientCmds;

    enum SectionKind { None, AppPaths, Uninstall, RegisteredApps, ClientsCmd, ClientsRoot, ClientsCap, ClassesAppCmd };

    for (const auto *hive : {"system.reg", "user.reg"}) {
        QFile f(prefix + QLatin1Char('/') + QLatin1String(hive));
        if (!f.open(QIODevice::ReadOnly))
            continue;

        SectionKind kind = None;
        QString secKey;
        QString secCategory;
        QString uninstName, uninstIcon;
        bool uninstSystemComp = false;
        bool uninstIsPatch = false;

        auto flushUninstall = [&] {
            if (kind != Uninstall || uninstSystemComp || uninstIsPatch || uninstName.isEmpty() || uninstIcon.isEmpty())
                return;
            // Strip optional ",0" / ",-101" icon index suffix
            QString iconExe = uninstIcon.trimmed();
            const int comma = iconExe.lastIndexOf(QLatin1Char(','));
            if (comma > 0) {
                bool okIdx = false;
                iconExe.mid(comma + 1).trimmed().toInt(&okIdx);
                if (okIdx)
                    iconExe = iconExe.left(comma).trimmed();
            }
            if (iconExe.startsWith(QLatin1Char('"')) && iconExe.endsWith(QLatin1Char('"')) && iconExe.size() >= 2)
                iconExe = iconExe.mid(1, iconExe.size() - 2).trimmed();
            if (!iconExe.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive))
                return;
            RegistryLaunchEntry e;
            e.source = QStringLiteral("registry_uninstall");
            e.keyId = QStringLiteral("uninstall:") + secKey.toLower();
            e.displayName = uninstName;
            e.targetPath = iconExe;
            entries.append(e);
        };

        while (!f.atEnd() && f.pos() < MaxRegistryScanBytes) {
            const QString line = QString::fromUtf8(f.readLine(32768)).trimmed();
            if (line.isEmpty() || line.startsWith(QLatin1Char('#')) || line.startsWith(QLatin1Char(';')))
                continue;
            if (line.startsWith(QLatin1Char('['))) {
                flushUninstall();
                kind = None;
                secKey.clear();
                secCategory.clear();
                uninstName.clear();
                uninstIcon.clear();
                uninstSystemComp = false;
                uninstIsPatch = false;

                if (const auto m = appPathsRe.match(line); m.hasMatch()) {
                    kind = AppPaths;
                    secKey = decodeRegEscapes(m.captured(1)).trimmed();
                } else if (const auto m = uninstallRe.match(line); m.hasMatch()) {
                    kind = Uninstall;
                    secKey = decodeRegEscapes(m.captured(1)).trimmed();
                } else if (regAppsRe.match(line).hasMatch()) {
                    kind = RegisteredApps;
                } else if (const auto m = clientsCmdRe.match(line); m.hasMatch()) {
                    kind = ClientsCmd;
                    secCategory = decodeRegEscapes(m.captured(1)).trimmed();
                    secKey = decodeRegEscapes(m.captured(2)).trimmed();
                } else if (const auto m = clientsCapRe.match(line); m.hasMatch()) {
                    kind = ClientsCap;
                    secCategory = decodeRegEscapes(m.captured(1)).trimmed();
                    secKey = decodeRegEscapes(m.captured(2)).trimmed();
                } else if (const auto m = clientsRootRe.match(line); m.hasMatch()) {
                    kind = ClientsRoot;
                    secCategory = decodeRegEscapes(m.captured(1)).trimmed();
                    secKey = decodeRegEscapes(m.captured(2)).trimmed();
                } else if (const auto m = classesAppCmdRe.match(line); m.hasMatch()) {
                    kind = ClassesAppCmd;
                    secKey = decodeRegEscapes(m.captured(1)).trimmed();
                }
                continue;
            }

            if (kind == None)
                continue;

            if (kind == AppPaths) {
                const auto m = defaultStrRe.match(line);
                if (m.hasMatch()) {
                    QString exe, args;
                    const QString rawVal = decodeRegEscapes(m.captured(1)).trimmed();
                    if (splitWindowsCommand(rawVal, exe, args)) {
                        RegistryLaunchEntry e;
                        e.source = QStringLiteral("registry_app_paths");
                        e.keyId = QStringLiteral("app_paths:") + secKey.toLower();
                        e.targetPath = exe;
                        e.arguments = args;
                        entries.append(e);
                    }
                }
            } else if (kind == Uninstall) {
                if (const auto m = namedStrRe.match(line); m.hasMatch()) {
                    const QString k = m.captured(1);
                    const QString v = decodeRegEscapes(m.captured(2)).trimmed();
                    if (k.compare(QStringLiteral("DisplayName"), Qt::CaseInsensitive) == 0)
                        uninstName = v;
                    else if (k.compare(QStringLiteral("DisplayIcon"), Qt::CaseInsensitive) == 0)
                        uninstIcon = v;
                    else if (k.compare(QStringLiteral("ParentKeyName"), Qt::CaseInsensitive) == 0 && !v.isEmpty())
                        uninstIsPatch = true;
                } else if (const auto dm = dwordRe.match(line); dm.hasMatch()) {
                    if (dm.captured(1).compare(QStringLiteral("SystemComponent"), Qt::CaseInsensitive) == 0
                            && dm.captured(2).toUInt(nullptr, 16) != 0u)
                        uninstSystemComp = true;
                }
            } else if (kind == RegisteredApps) {
                if (const auto m = namedStrRe.match(line); m.hasMatch()) {
                    QString capPath = decodeRegEscapes(m.captured(2)).trimmed().toLower();
                    capPath.replace(QLatin1Char('\\'), QLatin1Char('/'));
                    if (!capPath.isEmpty())
                        registeredCapabilitiesPaths.insert(capPath);
                }
            } else if (kind == ClientsRoot) {
                if (const auto m = defaultStrRe.match(line); m.hasMatch()) {
                    const QString friendly = decodeRegEscapes(m.captured(1)).trimmed();
                    const QString cid = (secCategory + QLatin1Char('/') + secKey).toLower();
                    if (!friendly.isEmpty() && !clientDisplayNames.contains(cid))
                        clientDisplayNames.insert(cid, friendly);
                }
            } else if (kind == ClientsCap) {
                if (const auto m = namedStrRe.match(line); m.hasMatch()) {
                    if (m.captured(1).compare(QStringLiteral("ApplicationName"), Qt::CaseInsensitive) == 0) {
                        const QString friendly = decodeRegEscapes(m.captured(2)).trimmed();
                        const QString cid = (secCategory + QLatin1Char('/') + secKey).toLower();
                        if (!friendly.isEmpty() && !friendly.startsWith(QLatin1Char('@')))
                            clientDisplayNames.insert(cid, friendly);
                    }
                }
            } else if (kind == ClientsCmd) {
                if (const auto m = defaultStrRe.match(line); m.hasMatch()) {
                    QString exe, args;
                    if (splitWindowsCommand(decodeRegEscapes(m.captured(1)), exe, args)) {
                        const QString cid = (secCategory + QLatin1Char('/') + secKey).toLower();
                        clientCmds.append(ClientCmd{cid, secCategory, secKey, exe, args});
                    }
                }
            } else if (kind == ClassesAppCmd) {
                if (const auto m = defaultStrRe.match(line); m.hasMatch()) {
                    QString exe, args;
                    if (splitWindowsCommand(decodeRegEscapes(m.captured(1)), exe, args)) {
                        RegistryLaunchEntry e;
                        e.source = QStringLiteral("registry_classes_app");
                        e.keyId = QStringLiteral("classes_app:") + secKey.toLower();
                        e.targetPath = exe;
                        e.arguments = args;
                        entries.append(e);
                    }
                }
            }
        }
        flushUninstall();
    }

    for (const ClientCmd &cc : clientCmds) {
        const QString capKey = QStringLiteral("software/clients/") + cc.clientId + QStringLiteral("/capabilities");
        const bool isRegistered = registeredCapabilitiesPaths.contains(capKey);
        RegistryLaunchEntry e;
        e.source = isRegistered ? QStringLiteral("registry_registered_app") : QStringLiteral("registry_clients");
        e.keyId = QStringLiteral("clients:") + cc.clientId;
        e.displayName = clientDisplayNames.value(cc.clientId, cc.rawName);
        e.targetPath = cc.targetPath;
        e.arguments = cc.args;
        entries.append(e);
    }

    return entries;
}

QSet<QString> snapshotRegistryLaunchKeys(const QString &prefix)
{
    QSet<QString> keys;
    for (const auto &e : scanRegistryLaunchEntries(prefix)) {
        if (!e.keyId.isEmpty())
            keys.insert(e.keyId);
    }
    return keys;
}

QList<DiscoveredSuiteApp> discoverInstalledSuiteApps(const QString &prefix,
                                                     const SuiteDiscoveryOptions &options)
{
    QList<DiscoveredSuiteApp> results;
    if (prefix.isEmpty() || !QFileInfo(prefix + QStringLiteral("/drive_c")).isDir())
        return results;

    const QString userName = detectPrefixUserName(prefix);
    const QDir prefixDir(prefix);
    const QString primaryClean = options.primaryEntry.isEmpty() ? QString() : QDir::cleanPath(options.primaryEntry);
    const QString primaryRelLower = primaryClean.isEmpty() ? QString() : prefixDir.relativeFilePath(primaryClean).toLower();
    const QString primaryArgsNorm = sanitizeLaunchArgs(options.primaryLaunchArgs).toLower();
    const QString primaryAnchor = productRootAnchorLower(primaryRelLower);
    const bool primaryIsConsole = !primaryClean.isEmpty() && QFileInfo(primaryClean).isFile() && isConsoleExecutable(primaryClean);

    const bool strictFileDiff = options.prefixExistedBeforeInstall
        && options.beforeFiles != nullptr && !options.beforeFiles->isEmpty();
    const bool strictRegDiff = options.prefixExistedBeforeInstall
        && options.beforeRegistryKeys != nullptr;

    QMap<QString, QString> currentFiles;
    if (strictFileDiff)
        currentFiles = snapshot(prefix);

    auto isEntryNewOrChanged = [&](const QString &relPath) -> bool {
        if (!strictFileDiff)
            return true;
        return options.beforeFiles->value(relPath) != currentFiles.value(relPath);
    };

    struct Aggregated {
        QString entry;
        QString entryRel;
        QString launchArgs;
        QString displayName;
        int namePriority = 0; // higher wins: office_c2r(50) > desktop_lnk(40) > start_menu_lnk(35) > reg(25) > pe(10)
        int score = 0;
        bool hasShortcutSignal = false;
        bool fromDesktopShortcut = false;
        QStringList sources;
        bool isPrimary = false;
    };
    QHash<QString, Aggregated> byKey; // key = entryRelLower + "|" + launchArgsLower

    auto makeKey = [](const QString &relLower, const QString &args) {
        return relLower + QLatin1Char('|') + args.trimmed().toLower();
    };

    auto addSignal = [&](const QString &resolvedExe,
                         const QString &rawArgs,
                         const QString &candName,
                         int namePriority,
                         int scoreDelta,
                         const QString &sourceTag,
                         bool isShortcut,
                         bool isDesktop) {
        const QString cleanExe = QDir::cleanPath(resolvedExe);
        const QString rel = prefixDir.relativeFilePath(cleanExe);
        const QString relLower = rel.toLower();
        if (!relLower.startsWith(QStringLiteral("drive_c/")) || isBuiltinOrHelperExecutable(relLower))
            return;

        const QString cleanArgs = sanitizeLaunchArgs(rawArgs);
        if (isAlternateModeArgs(cleanArgs))
            return;

        const bool isConsole = isConsoleExecutable(cleanExe);
        if (isConsole && !primaryIsConsole && !isDesktop)
            return;

        const QString key = makeKey(relLower, cleanArgs);
        const bool isPrimary = (!primaryRelLower.isEmpty() && relLower == primaryRelLower
                                && cleanArgs.toLower() == primaryArgsNorm);
        // Never steal an entry already owned by another unrelated app in a shared container!
        if (!isPrimary && (options.existingDbEntriesLower.contains(key)
                           || (cleanArgs.isEmpty() && options.existingDbEntriesLower.contains(relLower))))
            return;

        auto &agg = byKey[key];
        if (agg.entry.isEmpty()) {
            agg.entry = cleanExe;
            agg.entryRel = rel;
            agg.launchArgs = cleanArgs;
            agg.isPrimary = isPrimary;
        }
        if (!agg.sources.contains(sourceTag)) {
            agg.sources.append(sourceTag);
            agg.score += scoreDelta;
        }
        if (isShortcut)
            agg.hasShortcutSignal = true;
        if (isDesktop)
            agg.fromDesktopShortcut = true;

        const QString trimmedName = candName.trimmed();
        if (!trimmedName.isEmpty() && !isNoiseShortcutName(trimmedName) && namePriority > agg.namePriority) {
            agg.displayName = trimmedName;
            agg.namePriority = namePriority;
        }
    };

    // 0. Seed primary entry so it is always recognized and deduplicated cleanly.
    if (!primaryClean.isEmpty() && QFileInfo(primaryClean).isFile() && primaryRelLower.startsWith(QStringLiteral("drive_c/"))) {
        const QString pKey = makeKey(primaryRelLower, primaryArgsNorm);
        Aggregated &pAgg = byKey[pKey];
        pAgg.entry = primaryClean;
        pAgg.entryRel = prefixDir.relativeFilePath(primaryClean);
        pAgg.launchArgs = sanitizeLaunchArgs(options.primaryLaunchArgs);
        pAgg.displayName = options.primaryName;
        pAgg.namePriority = 45;
        pAgg.score = 100;
        pAgg.isPrimary = true;
        pAgg.sources.append(QStringLiteral("primary"));
    }

    // 1. Scan Windows Desktop & Start Menu shortcuts (.lnk) across all user profiles & ProgramData
    static const QRegularExpression desktopLnkRe(
        QStringLiteral(R"(^drive_c/users/[^/]+/desktop/(?:[^/]+/){0,3}[^/]+\.lnk$)"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression startMenuLnkRe(
        QStringLiteral(R"(^drive_c/(?:users/[^/]+/appdata/roaming|programdata)/microsoft/windows/start menu/programs/(?!startup/)(.+)\.lnk$)"),
        QRegularExpression::CaseInsensitiveOption);

    struct ShortcutScanRoot {
        QString dir;
        bool isDesktop;
    };
    QList<ShortcutScanRoot> lnkRoots;
    lnkRoots.append({prefix + QStringLiteral("/drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs"), false});
    const QDir usersDir(prefix + QStringLiteral("/drive_c/users"));
    if (usersDir.exists()) {
        for (const QString &u : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) {
            lnkRoots.append({usersDir.filePath(u + QStringLiteral("/Desktop")), true});
            lnkRoots.append({usersDir.filePath(u + QStringLiteral("/AppData/Roaming/Microsoft/Windows/Start Menu/Programs")), false});
        }
    }

    for (const auto &root : lnkRoots) {
        if (!QFileInfo(root.dir).isDir())
            continue;
        QDirIterator it(root.dir, {QStringLiteral("*.lnk")}, QDir::Files | QDir::NoSymLinks | QDir::Hidden,
                        QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QString lnkAbs = it.next();
            const QString lnkRel = prefixDir.relativeFilePath(lnkAbs);
            const QString lnkRelLower = lnkRel.toLower();

            bool isDesktop = false;
            QString menuSubdirLower;
            if (desktopLnkRe.match(lnkRelLower).hasMatch()) {
                isDesktop = true;
            } else if (const auto mm = startMenuLnkRe.match(lnkRelLower); mm.hasMatch()) {
                const QString inner = mm.captured(1);
                const int slash = inner.lastIndexOf(QLatin1Char('/'));
                if (slash > 0)
                    menuSubdirLower = inner.left(slash);
            } else {
                continue;
            }

            const QString shortcutTitle = QFileInfo(lnkAbs).completeBaseName().trimmed();
            if (isNoiseShortcutName(shortcutTitle))
                continue;

            const auto parsed = parseWindowsLnkFile(lnkAbs, prefix);
            if (!parsed.valid)
                continue;

            const QString resolvedExe = resolveWindowsExeInPrefix(prefix, parsed.targetPath, userName);
            if (resolvedExe.isEmpty())
                continue;

            const QString targetRel = prefixDir.relativeFilePath(resolvedExe);
            if (strictFileDiff && !isEntryNewOrChanged(lnkRel) && !isEntryNewOrChanged(targetRel))
                continue;

            const bool inToolsSubdir = !isDesktop && isToolsSubfolderPath(menuSubdirLower);
            const int pts = isDesktop ? 50 : (inToolsSubdir ? 12 : 40);
            const QString tag = isDesktop ? QStringLiteral("desktop_lnk")
                : (inToolsSubdir ? QStringLiteral("start_menu_tools_lnk") : QStringLiteral("start_menu_lnk"));
            addSignal(resolvedExe, parsed.arguments, shortcutTitle, isDesktop ? 40 : 35, pts, tag, true, isDesktop);
        }
    }

    // 2. Scan Windows Registry launch registrations (App Paths, RegisteredApplications + Clients, Uninstall, Classes\Applications)
    for (const auto &reg : scanRegistryLaunchEntries(prefix)) {
        const QString resolvedExe = resolveWindowsExeInPrefix(prefix, reg.targetPath, userName);
        if (resolvedExe.isEmpty())
            continue;
        const QString targetRel = prefixDir.relativeFilePath(resolvedExe);
        const QString targetRelLower = targetRel.toLower();

        if (strictRegDiff) {
            const bool keyIsNew = !options.beforeRegistryKeys->contains(reg.keyId);
            const bool fileIsNew = strictFileDiff && isEntryNewOrChanged(targetRel);
            if (!keyIsNew && !fileIsNew)
                continue;
        }

        // Locality guard for registry-only entries: require same product root anchor when primary is known
        // (unless already corroborated by a shortcut from Step 1).
        const QString regArgs = sanitizeLaunchArgs(reg.arguments);
        const QString key = makeKey(targetRelLower, regArgs);
        const bool alreadyHasShortcut = byKey.contains(key) && byKey.value(key).hasShortcutSignal;
        const QString targetAnchor = productRootAnchorLower(targetRelLower);
        const bool sameProductTree = primaryAnchor.isEmpty()
            || (!targetAnchor.isEmpty() && targetAnchor == primaryAnchor);
        if (!alreadyHasShortcut && !sameProductTree)
            continue;

        int pts = 20;
        if (reg.source == QLatin1String("registry_registered_app"))
            pts = 35;
        else if (reg.source == QLatin1String("registry_clients"))
            pts = 30;
        else if (reg.source == QLatin1String("registry_uninstall"))
            pts = 20; // DisplayIcon is corroborating metadata, never standalone proof of a second suite app
        else if (reg.source == QLatin1String("registry_app_paths"))
            pts = sameProductTree ? 40 : 25;
        else if (reg.source == QLatin1String("registry_classes_app"))
            pts = 20;

        addSignal(resolvedExe, regArgs, reg.displayName, 25, pts, reg.source, false, false);
    }

    // 3. Optional Office Click-to-Run display-name enrichment (keeps polished "Microsoft Word 2024" naming)
    if (options.installerKind == QLatin1String("office-c2r")) {
        const auto c2r = options.plan.value(QStringLiteral("office_c2r")).toObject();
        const QString productHint = !value(c2r, "product_id").isEmpty() ? value(c2r, "product_id") : options.primaryName;
        for (const auto &app : findInstalledOfficeSuiteApps(prefix, value(c2r, "edition"), productHint)) {
            if (!QFileInfo(app.entry).isFile())
                continue;
            addSignal(app.entry, QString(), app.displayName, 50, 45, QStringLiteral("office_c2r_suite"), false, false);
        }
    }

    // 4. Filter by confidence threshold (score >= 35), handle dispatcher-argument sanity, sort, and deduplicate slugs.
    // Count distinct shortcut-backed argument variants per executable so a single-app shortcut passing one flag
    // (e.g. "MyApp.lnk" -> myapp.exe --enable-foo) does not spawn a duplicate companion beside primary myapp.exe,
    // whereas a true multi-app dispatcher (e.g. soffice.exe --writer / --calc, ksolaunch.exe /wps / /et / /wpp)
    // with >= 2 distinct shortcut variants is preserved as distinct suite apps!
    QHash<QString, int> shortcutArgVariantsByExe;
    for (auto it = byKey.cbegin(); it != byKey.cend(); ++it) {
        const Aggregated &agg = it.value();
        if (agg.hasShortcutSignal && !agg.launchArgs.isEmpty())
            shortcutArgVariantsByExe[agg.entryRel.toLower()] += 1;
    }

    constexpr int MinCompanionScore = 35;
    QList<Aggregated> accepted;
    for (auto it = byKey.begin(); it != byKey.end(); ++it) {
        Aggregated &agg = it.value();
        if (!agg.isPrimary && agg.score < MinCompanionScore)
            continue;
        if (!agg.isPrimary && !agg.launchArgs.isEmpty()) {
            if (!agg.hasShortcutSignal)
                continue;
            const QString relLower = agg.entryRel.toLower();
            if (relLower == primaryRelLower && shortcutArgVariantsByExe.value(relLower) < 2)
                continue;
        }
        agg.displayName = cleanDisplayName(agg.displayName, agg.entry);
        if (!agg.isPrimary && isNoiseShortcutName(agg.displayName))
            continue;
        accepted.append(agg);
    }

    std::stable_sort(accepted.begin(), accepted.end(), [](const Aggregated &a, const Aggregated &b) {
        if (a.isPrimary != b.isPrimary) return a.isPrimary > b.isPrimary;
        if (a.score != b.score) return a.score > b.score;
        return a.displayName.compare(b.displayName, Qt::CaseInsensitive) < 0;
    });

    const auto normalizeProductBaseName = [](QString name) -> QString {
        static const QRegularExpression trailingMeta(
            QStringLiteral(R"(\s*(?:\(\s*(?:v?\d+\.\d+(?:\.\d+)*|(?:32|64)-?bit|x(?:86|64))\s*\)|v?\d+\.\d+(?:\.\d+)+)\s*$)"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression nonAlnum(QStringLiteral(R"([^\p{L}\p{N}]+)"));
        QString prev;
        while (name != prev) {
            prev = name;
            name.remove(trailingMeta);
            name = name.trimmed();
        }
        name = name.toCaseFolded();
        name.remove(nonAlnum);
        return name;
    };

    struct EmittedKey {
        QString normName;
        QString dirLower;
        QString anchor;
    };
    QList<EmittedKey> emitted;

    const int cap = std::max(1, options.maxApps);
    QSet<QString> usedSlugs;
    for (const auto &agg : accepted) {
        if (results.size() >= cap)
            break;
        const QString normName = normalizeProductBaseName(agg.displayName);
        const QString relLower = agg.entryRel.toLower();
        const QString dirLower = QFileInfo(relLower).path().toLower();
        const QString anchor = productRootAnchorLower(relLower);
        if (!agg.isPrimary && !normName.isEmpty()
                && (agg.launchArgs.isEmpty() || shortcutArgVariantsByExe.value(relLower) < 2)) {
            bool duplicateOfExisting = false;
            for (const auto &ex : emitted) {
                if (ex.normName != normName)
                    continue;
                const bool sameTree = (!anchor.isEmpty() && anchor == ex.anchor)
                    || dirLower == ex.dirLower
                    || ex.dirLower.startsWith(dirLower + QLatin1Char('/'))
                    || dirLower.startsWith(ex.dirLower + QLatin1Char('/'));
                if (sameTree) {
                    duplicateOfExisting = true;
                    break;
                }
            }
            if (duplicateOfExisting)
                continue;
        }
        emitted.append({normName, dirLower, anchor});

        QString baseSlug = slugifySuiteSuffix(agg.displayName, agg.entry);
        if (!agg.launchArgs.isEmpty() && usedSlugs.contains(baseSlug)) {
            const QString argSlug = slugifySuiteSuffix(agg.launchArgs, QString());
            if (!argSlug.isEmpty() && argSlug != QStringLiteral("app") && !baseSlug.endsWith(QLatin1Char('-') + argSlug))
                baseSlug = (baseSlug + QLatin1Char('-') + argSlug).left(32).remove(QRegularExpression(QStringLiteral("-+$")));
        }
        QString slug = baseSlug;
        int n = 2;
        while (usedSlugs.contains(slug))
            slug = QStringLiteral("%1-%2").arg(baseSlug).arg(n++);
        usedSlugs.insert(slug);

        const bool isConsole = isConsoleExecutable(agg.entry);
        DiscoveredSuiteApp item;
        item.entry = agg.entry;
        item.entryRel = agg.entryRel;
        item.launchArgs = agg.launchArgs;
        item.displayName = agg.displayName;
        item.slug = slug;
        item.appType = isConsole ? QStringLiteral("console") : QStringLiteral("gui");
        item.hasMainWindow = !isConsole;
        item.score = agg.score;
        item.sources = agg.sources;
        item.isPrimary = agg.isPrimary;
        results.append(item);
    }

    return results;
}

QJsonArray discoveredSuiteAppsToJson(const QList<DiscoveredSuiteApp> &apps)
{
    QJsonArray out;
    for (const auto &a : apps) {
        out.append(QJsonObject{
            {QStringLiteral("entry"), a.entry},
            {QStringLiteral("entry_rel"), a.entryRel},
            {QStringLiteral("launch_args"), a.launchArgs},
            {QStringLiteral("display_name"), a.displayName},
            {QStringLiteral("slug"), a.slug},
            {QStringLiteral("app_type"), a.appType},
            {QStringLiteral("has_main_window"), a.hasMainWindow},
            {QStringLiteral("score"), a.score},
            {QStringLiteral("sources"), QJsonArray::fromStringList(a.sources)},
            {QStringLiteral("is_primary"), a.isPrimary},
        });
    }
    return out;
}

} // namespace ExeHarbor
