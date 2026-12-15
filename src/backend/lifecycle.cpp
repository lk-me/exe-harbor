#include "lifecycle.h"
#include "attempts.h"
#include "failuretaxonomy.h"
#include "installpipeline.h"
#include "remote.h"
#include "readiness.h"
#include "recipe.h"
#include "browserreadiness.h"
#include "pluginhost.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>
#include <QSaveFile>
#include <QXmlStreamWriter>
#include <QSet>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QTemporaryDir>
#include <QUuid>
#include <QTemporaryFile>
#include <QThread>
#include <QtEndian>
#include <algorithm>
#include <memory>
#include <optional>
#include <signal.h>
#include <unistd.h>

namespace ExeHarbor {

QString appShortcut(const Paths &,const QString &,const QString &,const QString &,bool terminal);

namespace {

QVariant field(const QJsonObject &object, const char *name)
{
    return object.value(QLatin1String(name)).toVariant();
}

qint64 identifier(const QJsonObject &object, const char *name = "id")
{
    return field(object, name).toLongLong();
}

bool safeComponent(const QString &value)
{
    return !value.isEmpty() && value != "." && value != ".." && !value.contains('/') && !value.contains('\\')
        && !value.contains(QChar(0));
}

QString prefixPath(const Paths &paths, const QString &id, const QString &version, const QString &arch)
{
    if (!safeComponent(id) || !safeComponent(version) || !QStringList{"x86","x64"}.contains(arch))
        throw Error(QStringLiteral("容器路径无效。"));
    return paths.containers() + '/' + id + '/' + version + '-' + arch;
}

QString applicationLockPath(const Paths &paths, const QString &id)
{
    const auto encoded=compact(QJsonArray{id}).toUtf8();
    return paths.root+"/locks/managed-"+digest(encoded.mid(1,encoded.size()-2));
}

QString validatedPrefix(const Paths &paths, const QJsonObject &record)
{
    if (record.isEmpty())
        throw Error(QStringLiteral("容器记录缺失。"));
    const auto appid = value(record, "appid");
    const auto winVer = value(record, "win_version");
    const auto arch = value(record, "arch");
    const auto prefix = prefixPath(paths, appid, winVer, arch);
    const auto root = QFileInfo(paths.containers()).canonicalFilePath();
    const auto parent = QFileInfo(QFileInfo(prefix).absolutePath()).canonicalFilePath();
    const auto canonical = QFileInfo(prefix).canonicalFilePath();
    const auto expected = root + prefix.mid(paths.containers().size());
    const auto stored = absolutePath(value(record, "path"));
    const auto expectedSuffix = QStringLiteral("/containers/%1/%2-%3").arg(appid, winVer, arch);
    const bool migratedMatch = stored != prefix && stored.endsWith(expectedSuffix)
        && QFileInfo(prefix).isDir() && !QFileInfo(prefix).isSymLink();
    if ((stored != prefix && !migratedMatch) || QFileInfo(prefix).isSymLink()
            || (!parent.isEmpty() && parent != QFileInfo(expected).absolutePath())
            || (!canonical.isEmpty() && canonical != expected))
        throw Error(QStringLiteral("容器路径超出 ExeHarbor 管理范围。"));
    return prefix;
}

QString relocateDriveSubpath(const QString &prefix, const QString &input)
{
    if (prefix.isEmpty() || input.isEmpty())
        return input;
    const auto drive = prefix + "/drive_c";
    const auto cleaned = absolutePath(input);
    if (containedPath(cleaned, drive, true))
        return cleaned;
    const int marker = cleaned.indexOf(QStringLiteral("/drive_c/"));
    if (marker >= 0) {
        const QString rel = cleaned.mid(marker + QStringLiteral("/drive_c/").size());
        if (!rel.isEmpty() && !rel.startsWith('/') && !rel.split('/').contains(QStringLiteral("..")))
            return QDir::cleanPath(drive + '/' + rel);
    }
    return cleaned;
}

QString drivePath(const QString &prefix, const QString &input = {})
{
    const auto drive = prefix + "/drive_c";
    const auto path = input.isEmpty() ? drive : absolutePath(input);
    if (!containedPath(path, drive, true) || QFileInfo(drive).isSymLink()
            || path.mid(drive.size() + 1).section('/',0,0).compare("windows", Qt::CaseInsensitive) == 0)
        throw Error(QStringLiteral("路径超出应用容器的可管理范围。"));
    const auto canonical = QFileInfo(prefix).canonicalFilePath();
    for (QString part = path; containedPath(part, drive, true); part = QFileInfo(part).absolutePath()) {
        const QFileInfo info(part);
        if (info.isSymLink() || (info.exists() && info.canonicalFilePath() != canonical + part.mid(prefix.size())))
            throw Error(QStringLiteral("路径包含跳出应用容器的链接。"));
    }
    return path;
}

QString archFor(const QJsonObject &plan)
{
    auto arch = value(plan, "arch");
    return arch == "unknown" || arch.isEmpty() ? QStringLiteral("x64") : arch;
}

QProcessEnvironment wineEnv(const QString &prefix, const QString &arch, bool trace = false)
{
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert("WINEPREFIX", prefix);
    QString debugChannels = trace ? QStringLiteral("-all,trace+loaddll,err+module,err+msi,err+mscoree,err+winediag,warn+seh")
                                  : env.value("WINEDEBUG", QStringLiteral("-all"));
    if (trace) {
        const QString extraDebug = qEnvironmentVariable("EXEHARBOR_SELF_HEAL_WINEDEBUG").trimmed();
        static const QRegularExpression validDebug(QStringLiteral("\\A[A-Za-z0-9_,+-]{1,128}\\z"));
        if (!extraDebug.isEmpty() && validDebug.match(extraDebug).hasMatch())
            debugChannels += QLatin1Char(',') + extraDebug;
    }
    env.insert("WINEDEBUG", debugChannels);
    auto overrides=env.value("WINEDLLOVERRIDES");
    if (!overrides.contains("winemenubuilder",Qt::CaseInsensitive)) {
        if (!overrides.isEmpty())
            overrides+=';';
        env.insert("WINEDLLOVERRIDES",overrides+"winemenubuilder.exe=");
    }
    // New prefixes use win64 even for 32-bit installers. Wine requires existing prefixes to keep their architecture.
    Q_UNUSED(arch);
    env.insert("WINEARCH",winePrefixArchitecture(prefix));
    const auto directory=wineRuntimeDirectory(prefix);
    if (!directory.isEmpty()) {
        const auto loader=directory+"/bin/wine";
        env.insert("WINE",loader);
        env.insert("WINELOADER",loader);
        env.insert("WINESERVER",directory+"/bin/wineserver");
        env.remove("WINEDLLPATH");
    }
    return env;
}

void appendLog(const Paths &paths, const QString &filename, const QByteArray &data)
{
    QFile file(paths.logs() + '/' + filename);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Append) || file.write(data) != data.size())
        throw Error(QStringLiteral("无法写入运行日志。"));
}

bool healthy(const QString &prefix)
{
    return QFileInfo(prefix + "/system.reg").isFile() && QFileInfo(prefix + "/drive_c").isDir();
}

bool savePrefixSnapshot(const QString &prefix, const QString &snapshotPath,
                        const QString &installerSha, const QMap<QString, QString> &before,
                        const QMap<QString, QString> &beforeRegistry, const QStringList &beforeRecords)
{
    if (snapshotPath.isEmpty() || !healthy(prefix))
        return false;
    const auto metaPath = snapshotPath + ".meta.json";
    if (QFileInfo(metaPath).exists() && !QFile::remove(metaPath))
        return false;
    if (!QDir(snapshotPath).removeRecursively())
        return false;
    makeDirectory(QFileInfo(snapshotPath).absolutePath());
    const auto copied = command("cp", {"-a", "--reflink=auto", prefix, snapshotPath}, 120000);
    if (copied.exitCode != 0 || !healthy(snapshotPath))
        return false;
    const auto encode = [](const QMap<QString, QString> &map) {
        QJsonObject object;
        for (auto it = map.cbegin(); it != map.cend(); ++it)
            object.insert(it.key(), it.value());
        return object;
    };
    const QJsonObject meta{{"sha256", installerSha}, {"before", encode(before)},
                           {"before_registry", encode(beforeRegistry)}, {"before_records", jsonArray(beforeRecords)}};
    const auto data = QJsonDocument(meta).toJson(QJsonDocument::Compact);
    QSaveFile metaFile(metaPath);
    return metaFile.open(QIODevice::WriteOnly) && metaFile.write(data) == data.size() && metaFile.commit();
}

bool restorePrefixSnapshot(const QString &snapshotPath, const QString &prefix,
                           const QString &installerSha, const QString &portableEntry,
                           QMap<QString, QString> &before, QMap<QString, QString> &beforeRegistry,
                           QStringList &beforeRecords)
{
    if (snapshotPath.isEmpty() || !healthy(snapshotPath))
        return false;
    QFile metaFile(snapshotPath + ".meta.json");
    if (!metaFile.open(QIODevice::ReadOnly))
        return false;
    const auto meta = QJsonDocument::fromJson(metaFile.readAll()).object();
    if (!isSha(installerSha) || meta["sha256"] != installerSha || !meta["before"].isObject()
            || !meta["before_registry"].isObject() || !meta["before_records"].isArray())
        return false;
    const auto registryBaseline = meta["before_registry"].toObject();
    if (!isSha(value(registryBaseline,"system.reg")))
        return false;
    for (const auto &hash : registryBaseline)
        if (!isSha(hash.toString()))
            return false;
    const auto files = meta["before"].toObject();
    const auto records = meta["before_records"].toArray();
    for (const auto &file : files)
        if (!file.isString())
            return false;
    for (const auto &record : records)
        if (!record.isString())
            return false;
    // Copy into the empty trial directory. A failed restore must not contaminate a fresh install.
    const auto copied = command("cp", {"-a", "--reflink=auto", snapshotPath + "/.", prefix}, 120000);
    bool restored = copied.exitCode == 0 && healthy(prefix);
    if (restored && !portableEntry.isEmpty()) {
        try {
            const auto executable = drivePath(prefix, portableEntry);
            restored = QFileInfo(executable).isFile() && sha256(executable) == installerSha;
        } catch (const Error &) { restored = false; }
    }
    if (!restored) {
        if (!QDir(prefix).removeRecursively())
            throw Error(QStringLiteral("无法清理未完整恢复的试装前缀。"));
        makeDirectory(prefix);
        return false;
    }
    const auto decode = [](const QJsonObject &object, QMap<QString, QString> &map) {
        for (auto it = object.begin(); it != object.end(); ++it)
            map.insert(it.key(), it.value().toString());
    };
    decode(files, before);
    decode(registryBaseline, beforeRegistry);
    beforeRecords = strings(records);
    return true;
}

void initialize(const QString &prefix, const QString &arch, const QString &version)
{
    makeDirectory(prefix);
    const auto env = wineEnv(prefix, arch);
    auto boot=env;
    boot.insert("WINEDLLOVERRIDES",env.value("WINEDLLOVERRIDES")+";mscoree,mshtml=");
    checkedCommand(wineTool("wineboot",prefix), {"--init"}, 600000, boot);
    checkedCommand(wineTool("wineserver",prefix), {"-w"}, 60000, env);
    if (!healthy(prefix))
        throw Error(QStringLiteral("Wine 前缀初始化不完整。"));
    checkedCommand(wineTool("wine",prefix), {"reg","add",R"(HKCU\Software\Wine)","/v","Version","/d",version,"/f"}, 120000, env);
    seedPrefixFonts(prefix, arch, true);
    // Wine can flush the initialized prefix and registry after the command exits.
    checkedCommand(wineTool("wineserver",prefix), {"-w"}, 60000, env);
}

bool running(const QString &prefix, const QString &arch)
{
    return healthy(prefix) && command(wineTool("wineserver",prefix), {"-w"}, 250, wineEnv(prefix, arch)).timedOut;
}

struct PrefixProcess {
    qint64 pid = 0;
    qint64 ppid = 0;
    QString exeNameLower;
    QString driveCRelLower;
};

bool isWineInfrastructureExe(const QString &lowerName)
{
    static const QSet<QString> infra{
        QStringLiteral("wineserver"), QStringLiteral("wine"), QStringLiteral("wine64"),
        QStringLiteral("wine-preloader"), QStringLiteral("wine64-preloader"),
        QStringLiteral("wineboot.exe"), QStringLiteral("services.exe"),
        QStringLiteral("winedevice.exe"), QStringLiteral("plugplay.exe"),
        QStringLiteral("svchost.exe"), QStringLiteral("rpcss.exe"),
        QStringLiteral("explorer.exe"), QStringLiteral("conhost.exe"),
        QStringLiteral("tabtip.exe"), QStringLiteral("winemenubuilder.exe"),
        QStringLiteral("tasklist.exe"), QStringLiteral("taskkill.exe"),
        QStringLiteral("rundll32.exe"), QStringLiteral("msiexec.exe"),
        QStringLiteral("cmd.exe"), QStringLiteral("start.exe"),
        QStringLiteral("reg.exe"), QStringLiteral("regedit.exe"),
        QStringLiteral("winebrowser.exe"), QStringLiteral("winecfg.exe"),
        QStringLiteral("rpcss"), QStringLiteral("conhost")
    };
    return lowerName.isEmpty() || infra.contains(lowerName);
}

QString normalizePrefixPath(const QString &path)
{
    if (path.isEmpty())
        return {};
    const QString canon = QFileInfo(path).canonicalFilePath();
    return canon.isEmpty() ? QDir::cleanPath(QFileInfo(path).absoluteFilePath()) : canon;
}

QString extractExecutableToken(QString cmd)
{
    cmd = cmd.trimmed();
    if (cmd.isEmpty())
        return {};
    if (cmd.startsWith(QLatin1Char('"'))) {
        const int close = cmd.indexOf(QLatin1Char('"'), 1);
        if (close > 1)
            return cmd.mid(1, close - 1).trimmed();
        cmd = cmd.mid(1).trimmed();
    } else if (cmd.startsWith(QLatin1Char('\''))) {
        const int close = cmd.indexOf(QLatin1Char('\''), 1);
        if (close > 1)
            return cmd.mid(1, close - 1).trimmed();
        cmd = cmd.mid(1).trimmed();
    }
    static const QRegularExpression winExeRe(
        QStringLiteral(R"(^(.*?\.(?:exe|bat|cmd|com))(?=$|[\s"']))"),
        QRegularExpression::CaseInsensitiveOption);
    const auto match = winExeRe.match(cmd);
    if (match.hasMatch())
        return match.captured(1).trimmed();
    return cmd;
}

QString extractExeBaseLower(const QString &rawArg)
{
    QString arg = extractExecutableToken(rawArg);
    if (arg.startsWith(QStringLiteral("\\\\?\\")))
        arg = arg.mid(4);
    const int sep = std::max(arg.lastIndexOf(QLatin1Char('\\')), arg.lastIndexOf(QLatin1Char('/')));
    return (sep >= 0 ? arg.mid(sep + 1) : arg).trimmed().toLower();
}

QString extractDriveCRelLower(const QString &rawArg, const QString &canonicalPrefix)
{
    QString arg = extractExecutableToken(rawArg);
    if (arg.startsWith(QStringLiteral("\\\\?\\")))
        arg = arg.mid(4);
    if (arg.size() >= 3 && (arg[0] == QLatin1Char('c') || arg[0] == QLatin1Char('C'))
            && arg[1] == QLatin1Char(':')
            && (arg[2] == QLatin1Char('\\') || arg[2] == QLatin1Char('/'))) {
        QString rel = QDir::cleanPath(arg.mid(3).replace(QLatin1Char('\\'), QLatin1Char('/'))).toLower();
        while (rel.startsWith(QLatin1Char('/')))
            rel.remove(0, 1);
        return (rel.isEmpty() || rel == QStringLiteral(".") || rel.startsWith(QStringLiteral("..")))
            ? QString{} : rel;
    }
    if (arg.size() >= 3 && (arg[0] == QLatin1Char('z') || arg[0] == QLatin1Char('Z'))
            && arg[1] == QLatin1Char(':')
            && (arg[2] == QLatin1Char('\\') || arg[2] == QLatin1Char('/'))) {
        arg = QLatin1Char('/') + arg.mid(3).replace(QLatin1Char('\\'), QLatin1Char('/'));
    }
    if (arg.startsWith(QLatin1Char('/')) && !canonicalPrefix.isEmpty()) {
        const QString driveC = canonicalPrefix + QStringLiteral("/drive_c");
        const QString cleanArg = QDir::cleanPath(arg);
        if (cleanArg.startsWith(driveC + QLatin1Char('/'))) {
            const QString rel = cleanArg.mid(driveC.size() + 1).toLower();
            return (rel.isEmpty() || rel == QStringLiteral(".") || rel.startsWith(QStringLiteral("..")))
                ? QString{} : rel;
        }
    }
    return {};
}

QList<PrefixProcess> runningProcessesInPrefix(const QString &prefix)
{
    QList<PrefixProcess> result;
    const QString targetPrefix = normalizePrefixPath(prefix);
    if (targetPrefix.isEmpty())
        return result;

    const qint64 selfPid = static_cast<qint64>(::getpid());
    const QDir procDir(QStringLiteral("/proc"));
    const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    auto isWineLauncherBin = [](const QString &b) {
        return b == QStringLiteral("wine") || b == QStringLiteral("wine64")
            || b == QStringLiteral("wine-preloader") || b == QStringLiteral("wine64-preloader");
    };

    for (const QString &pidStr : entries) {
        bool ok = false;
        const qint64 pid = pidStr.toLongLong(&ok);
        if (!ok || pid <= 0 || pid == selfPid)
            continue;

        QFile envFile(QStringLiteral("/proc/%1/environ").arg(pidStr));
        if (!envFile.open(QIODevice::ReadOnly))
            continue;
        const QByteArray envBytes = envFile.read(256 * 1024);
        QString procPrefix;
        for (const QByteArray &kv : envBytes.split('\0')) {
            if (kv.startsWith("WINEPREFIX=")) {
                procPrefix = QString::fromUtf8(kv.mid(11));
                break;
            }
        }
        if (procPrefix.isEmpty() || normalizePrefixPath(procPrefix) != targetPrefix)
            continue;

        qint64 ppid = 0;
        QFile statFile(QStringLiteral("/proc/%1/stat").arg(pidStr));
        if (statFile.open(QIODevice::ReadOnly)) {
            const QByteArray statBytes = statFile.read(512);
            const int rparen = statBytes.lastIndexOf(')');
            if (rparen >= 0 && rparen + 2 < statBytes.size()) {
                const char state = statBytes.at(rparen + 2);
                if (state == 'Z' || state == 'X' || state == 'x')
                    continue;
                const QList<QByteArray> tailFields = statBytes.mid(rparen + 2).trimmed().split(' ');
                if (tailFields.size() >= 2) {
                    bool ppidOk = false;
                    const qint64 parsedPpid = tailFields.at(1).toLongLong(&ppidOk);
                    if (ppidOk && parsedPpid > 0)
                        ppid = parsedPpid;
                }
            }
        }

        QFile cmdFile(QStringLiteral("/proc/%1/cmdline").arg(pidStr));
        QList<QByteArray> rawArgs;
        if (cmdFile.open(QIODevice::ReadOnly)) {
            const QByteArray cmdBytes = cmdFile.read(64 * 1024);
            for (const QByteArray &part : cmdBytes.split('\0')) {
                if (!part.isEmpty())
                    rawArgs.append(part);
            }
        }
        if (rawArgs.isEmpty())
            continue;

        QString candidate = QString::fromUtf8(rawArgs.first());
        QString baseLower = extractExeBaseLower(candidate);
        if (baseLower == QStringLiteral("wineserver"))
            continue;

        if (isWineLauncherBin(baseLower)) {
            QString foundArg;
            for (int i = 1; i < rawArgs.size(); ++i) {
                const QString arg = QString::fromUtf8(rawArgs.at(i));
                const QString argBase = extractExeBaseLower(arg);
                if (isWineLauncherBin(argBase) || arg.startsWith(QLatin1Char('-')))
                    continue;
                foundArg = arg;
                break;
            }
            if (foundArg.isEmpty())
                continue;
            candidate = foundArg;
            baseLower = extractExeBaseLower(candidate);
        }

        if (isWineInfrastructureExe(baseLower))
            continue;

        PrefixProcess proc;
        proc.pid = pid;
        proc.ppid = ppid;
        proc.exeNameLower = baseLower;
        proc.driveCRelLower = extractDriveCRelLower(candidate, targetPrefix);
        result.append(proc);
    }
    return result;
}

QString driveCRelativeLower(const QString &prefix, const QString &path)
{
    if (prefix.isEmpty() || path.isEmpty())
        return {};
    const QString norm = normalizePrefixPath(path);
    const QString canonDriveC = normalizePrefixPath(prefix) + QStringLiteral("/drive_c/");
    if (norm.startsWith(canonDriveC))
        return norm.mid(canonDriveC.size()).toLower();
    const QString absDriveC = QDir::cleanPath(QFileInfo(prefix).absoluteFilePath()) + QStringLiteral("/drive_c/");
    const QString absPath = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    if (absPath.startsWith(absDriveC))
        return absPath.mid(absDriveC.size()).toLower();
    return {};
}

QString specificAppDirRelLower(const QString &prefix, const QString &installDir)
{
    QString dirRel = driveCRelativeLower(prefix, installDir);
    if (dirRel.isEmpty() || dirRel == QStringLiteral(".")
            || dirRel == QStringLiteral("program files")
            || dirRel == QStringLiteral("program files (x86)")
            || dirRel == QStringLiteral("users")
            || dirRel == QStringLiteral("programdata")
            || dirRel == QStringLiteral("windows")
            || dirRel == QStringLiteral("windows/system32")) {
        return {};
    }
    if (dirRel.startsWith(QStringLiteral("users/"))) {
        const QStringList segs = dirRel.split(QLatin1Char('/'), QString::SkipEmptyParts);
        if (segs.size() <= 4 || segs.last() == QStringLiteral("programs")
                || segs.last() == QStringLiteral("desktop")
                || segs.last() == QStringLiteral("local")
                || segs.last() == QStringLiteral("roaming")) {
            return {};
        }
    }
    return dirRel;
}

QSet<qint64> matchingAppPidsInPrefix(const QList<PrefixProcess> &procs, const QString &prefix,
                                     const QString &entry, const QString &installDir,
                                     const QSet<QString> &peerEntryRels = {},
                                     const QSet<QString> &peerDirRels = {},
                                     const QSet<QString> &peerExeBases = {})
{
    QSet<qint64> matched;
    if (procs.isEmpty() || entry.isEmpty())
        return matched;
    const QString entryBase = QFileInfo(entry).fileName().toLower();
    if (entryBase.isEmpty() || isWineInfrastructureExe(entryBase))
        return matched;

    const QString entryRel = driveCRelativeLower(prefix, entry);
    const QString dirRel = specificAppDirRelLower(prefix, installDir);
    auto belongsToPeerDir = [&](const QString &relPath) {
        if (relPath.isEmpty())
            return false;
        if (peerEntryRels.contains(relPath))
            return true;
        for (const QString &peerDir : peerDirRels) {
            if (peerDir.isEmpty())
                continue;
            // If peerDir is disjoint from dirRel or more specific than dirRel, protect it.
            if ((dirRel.isEmpty() || peerDir != dirRel)
                    && (relPath == peerDir || relPath.startsWith(peerDir + QLatin1Char('/')))) {
                if (dirRel.isEmpty() || peerDir.size() > dirRel.size() || !dirRel.startsWith(peerDir + QLatin1Char('/')))
                    return true;
            }
        }
        return false;
    };

    for (const auto &p : procs) {
        if (p.pid <= 0)
            continue;
        if (!p.driveCRelLower.isEmpty() && !entryRel.isEmpty()) {
            if (p.driveCRelLower == entryRel) {
                matched.insert(p.pid);
                continue;
            }
            if (!dirRel.isEmpty() && !belongsToPeerDir(p.driveCRelLower)
                    && p.driveCRelLower.startsWith(dirRel + QLatin1Char('/'))) {
                matched.insert(p.pid);
            }
            continue;
        }
        if (p.exeNameLower == entryBase && !peerExeBases.contains(entryBase))
            matched.insert(p.pid);
    }

    // Include descendant helper processes spawned by matched PIDs inside the same prefix,
    // while strictly excluding sibling apps.
    bool grew = !matched.isEmpty();
    for (int iter = 0; grew && iter < procs.size(); ++iter) {
        grew = false;
        for (const auto &p : procs) {
            if (p.pid <= 0 || matched.contains(p.pid) || p.ppid <= 0 || !matched.contains(p.ppid))
                continue;
            if (!p.driveCRelLower.isEmpty() && belongsToPeerDir(p.driveCRelLower))
                continue;
            if (p.driveCRelLower.isEmpty() && peerExeBases.contains(p.exeNameLower))
                continue;
            matched.insert(p.pid);
            grew = true;
        }
    }
    return matched;
}

bool isAppRunningInPrefix(const QList<PrefixProcess> &procs, const QString &prefix,
                          const QString &entry, const QString &installDir,
                          const QSet<QString> &peerEntryRels = {},
                          const QSet<QString> &peerDirRels = {})
{
    if (procs.isEmpty() || entry.isEmpty())
        return false;
    return !matchingAppPidsInPrefix(procs, prefix, entry, installDir, peerEntryRels, peerDirRels).isEmpty();
}

void stop(const QString &prefix, const QString &arch)
{
    if (!running(prefix, arch))
        return;
    const auto env = wineEnv(prefix, arch);
    try { checkedCommand(wineTool("wineserver",prefix), {"-k"}, 15000, env); }
    catch (const Error &) { if (running(prefix, arch)) throw; }
    checkedCommand(wineTool("wineserver",prefix), {"-w"}, 15000, env);
}

void installCompanion(const QString &prefix,const QString &package,const QJsonObject &profile,
                      const QString &sha256,const QProcessEnvironment &environment)
{
    const auto settings=profile["consumers"].toObject().value(sha256).toObject();
    if (settings.isEmpty()) throw Error(QStringLiteral("当前安装包没有经过核对的外部程序配置。"));
    const auto user=checkedCommand(wineTool("wine",prefix),{"cmd","/d","/c","echo","%USERPROFILE%"},10000,environment).trimmed();
    static const QRegularExpression userProfile(R"(^C:\\users\\([^\\/:]+)$)",QRegularExpression::CaseInsensitiveOption);
    const auto match=userProfile.match(user);
    if (!match.hasMatch() || !safeComponent(match.captured(1))) throw Error(QStringLiteral("无法核实 Wine 用户目录。"));
    const auto home=drivePath(prefix,prefix+"/drive_c/users/"+match.captured(1));
    const auto destination=drivePath(prefix,home+"/ExeHarbor Tools/"+value(profile,"executable"));
    const auto content=readFile(package);
    if (QString::fromLatin1(QCryptographicHash::hash(content,QCryptographicHash::Sha512).toHex())!=value(profile,"sha512"))
        throw Error(QStringLiteral("外部程序文件校验失败。"));
    const auto config=drivePath(prefix,home+'/'+value(settings,"settings_name"));
    QByteArray xml;
    QXmlStreamWriter writer(&xml);
    writer.writeStartDocument();
    writer.writeStartElement(value(settings,"xml_root"));
    writer.writeTextElement(value(settings,"path_element"),windowsEntry(prefix,destination));
    writer.writeEndDocument();
    if ((QFileInfo::exists(config) && readFile(config)!=xml)
            || (QFileInfo::exists(destination) && readFile(destination)!=content))
        throw Error(QStringLiteral("已有外部程序或用户配置与本次计划不一致。"));
    makeDirectory(QFileInfo(destination).absolutePath());
    if (!QFileInfo::exists(destination)) writeFile(destination,content);
    if (!QFileInfo::exists(config)) writeFile(config,xml);
}

void installVerbGroup(const Paths &paths, const QString &prefix, const QString &arch,
                  const QStringList &verbs, int timeout, const QString &targetWindows,const QString &inputHash)
{
    if (verbs.isEmpty())
        return;
    auto environment=wineEnv(prefix,arch);
    auto winetricksVerbs=verbs;
    if (winetricksVerbs.removeAll(DeveloperMode)) {
        if (targetWindows!="win10")
            throw Error(QStringLiteral("开发者模式修复需要 Windows 10 前缀。"));
        QStringList args{"reg","add",R"(HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock)",
                         "/v","AllowDevelopmentWithoutDevLicense","/t","REG_DWORD","/d","1","/f"};
        if (arch=="x64" || wineRuntimeWow64(prefix))
            args.append("/reg:64");
        checkedCommand(wineTool("wine",prefix),args,10000,environment);
        appendLog(paths,"container.log","enabled developer mode in the Wine prefix\n");
    }
    if (winetricksVerbs.removeAll(LocalPackagesFolder)) {
        const auto wine=wineTool("wine",prefix);
        const auto folder=checkedCommand(wine,{"cmd","/d","/c","echo","%LOCALAPPDATA%"},10000,environment).trimmed();
        static const QRegularExpression profile(QStringLiteral(R"rx(^C:\\users\\[^\\/:]+\\AppData\\Local$)rx"),
                                                 QRegularExpression::CaseInsensitiveOption);
        if (!profile.match(folder).hasMatch()) throw Error(QStringLiteral("无法验证当前用户的 LocalAppData 路径。"));
        const auto parent=prefix+"/drive_c/"+folder.mid(3).replace('\\','/');
        const auto target=parent+"/Packages";
        if (QFileInfo(parent).canonicalFilePath()!=absolutePath(parent) || !containedPath(parent,prefix+"/drive_c")
                || !QFileInfo(parent).isDir() || QFileInfo(target).isSymLink()
                || (!QFileInfo(target).isDir() && !QDir(parent).mkdir("Packages")))
            throw Error(QStringLiteral("无法在当前前缀的 LocalAppData 中创建 Packages 目录。"));
        appendLog(paths,"container.log","verified LocalAppData Packages directory\n");
    }
    if (winetricksVerbs.removeAll("wine-mono")) {
        const auto tool=wineTool("wine",prefix);
        const auto version=checkedCommand(tool,{"--version"},15000,environment);
        const auto package=cachedWineMono(version);
        if (package.isEmpty())
            throw Error(QStringLiteral("未找到与当前 Wine 版本匹配且通过校验的离线 Mono 包。"));
        appendLog(paths,"container.log","Wine Mono: verified local MSI\n");
        const auto result=command(tool,{"msiexec","/i",package,"/qn","/norestart"},timeout*1000,environment);
        appendLog(paths,"container.log",result.output.right(4000)+result.error.right(4000));
        if (result.exitCode!=0)
            throw Error(QStringLiteral("离线 Wine Mono 安装失败。%1").arg(result.detail()));
    }
    for (const int major : {6, 8, 9, 10}) {
        const auto verb = QStringLiteral("dotnetdesktop%1").arg(major);
        if (!winetricksVerbs.removeAll(verb))
            continue;
        const auto package = cachedDotnetDesktop(major, arch);
        if (package.isEmpty())
            throw Error(QStringLiteral("未找到离线 .NET %1 Desktop Runtime 缓存包。").arg(major));
        const auto tool = wineTool("wine", prefix);
        appendLog(paths, "container.log", QStringLiteral(".NET %1 Desktop Runtime: %2\n").arg(major).arg(package).toUtf8());
        const auto result = command(tool, {package, "/install", "/quiet", "/norestart"}, timeout * 1000, environment);
        appendLog(paths, "container.log", result.output.right(4000) + result.error.right(4000));
        if (result.exitCode != 0)
            throw Error(QStringLiteral("离线 .NET %1 Desktop Runtime 安装失败。%2").arg(major).arg(result.detail()));
    }
    for (const auto &verb : offlineRuntimeCatalog().keys()) {
        if (!winetricksVerbs.removeAll(verb))
            continue;
        const auto package=cachedOfflineRuntime(verb);
        if (package.isEmpty())
            throw Error(QStringLiteral("缺少通过校验的离线运行库 %1。").arg(verb));
        const auto tool=wineTool("wine",prefix);
        const auto profile=offlineRuntimeCatalog().value(verb).toObject();
        if (profile["kind"]=="font-file") {
            const auto windows=prefix+"/drive_c/windows";
            const auto dirs=QDir(windows).entryList(QStringList{"[Ff][Oo][Nn][Tt][Ss]"},QDir::Dirs|QDir::NoSymLinks);
            if (dirs.size()!=1)
                throw Error(QStringLiteral("无法定位当前前缀的字体目录。"));
            const auto folder=windows+'/'+dirs.first();
            const auto font=value(profile,"windows_filename");
            if (QFileInfo(folder).canonicalFilePath()!=QFileInfo(prefix).canonicalFilePath()+folder.mid(prefix.size())
                    || QFileInfo(font).fileName()!=font)
                throw Error(QStringLiteral("字体目录或文件名无效。"));
            const auto existing=QDir(folder).entryList(QStringList{font},QDir::Files|QDir::System|QDir::Hidden);
            const auto destination=folder+'/'+(existing.isEmpty()?font:existing.first());
            if (existing.size()>1 || QFileInfo(destination).isSymLink()
                    || (!QFileInfo::exists(destination) && !QFile::copy(package,destination))
                    || sha256(destination)!=value(profile,"sha256"))
                throw Error(QStringLiteral("字体文件与计划不一致，保留现有文件。"));
            appendLog(paths,"container.log",(verb+": verified font file "+font+'\n').toUtf8());
            continue;
        }
        if (profile["kind"]=="portable-companion") {
            installCompanion(prefix,package,profile,inputHash,environment);
            continue;
        }
        if (profile["kind"]=="msi" || profile["kind"]=="webview2") {
            if (profile["kind"]=="webview2") {
                checkedCommand(tool,{package,"/silent","/install"},timeout*1000,environment);
                const auto receipt=checkedCommand(tool,{"reg","query",
                    R"(HKLM\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5})",
                    "/reg:32","/v","pv"},10000,environment);
                if (receipt.simplified().section(' ',-1)!=value(profile,"version"))
                    throw Error(QStringLiteral("未核实 WebView2 的 EdgeUpdate 注册版本。"));
            } else {
                QStringList arguments{"msiexec","/i",package,"/qn","/norestart"};
                if (verb=="temurin-jre17-win64")
                    arguments.append("ADDLOCAL=FeatureMain,FeatureEnvironment,FeatureJavaHome");
                checkedCommand(tool,arguments,timeout*1000,environment);
            }
            const auto expected=profile["installed_files"].toObject();
            for (auto file=expected.begin();file!=expected.end();++file) {
                const auto target=prefix+"/drive_c/"+file.key();
                if (!containedPath(target,prefix+"/drive_c") || !QFileInfo(target).isFile() || sha256(target)!=file.value().toString())
                    throw Error(QStringLiteral("运行库 %1 安装后的文件摘要不符：%2").arg(verb,file.key()));
            }
            appendLog(paths,"container.log",(verb+": verified dependency payloads\n").toUtf8());
            continue;
        }
        QStringList args{package,"/install","/quiet","/norestart"};
        QTemporaryFile diagnostic(prefix+"/drive_c/windows/temp/exeharbor-runtime-XXXXXX.log");
        if (diagnostic.open()) {
            args << "/log" << windowsEntry(prefix,diagnostic.fileName());
            diagnostic.close();
        }
        const auto result=command(tool,args,timeout*1000,environment);
        appendLog(paths,"container.log",QStringLiteral("%1 exit=%2\n").arg(verb).arg(result.exitCode).toUtf8()
            +result.output.right(4000)+result.error.right(4000));
        if (result.exitCode!=0) {
            QFile log(diagnostic.fileName());
            const auto status=log.open(QIODevice::ReadOnly)?installerLogEvidence(log.read(256*1024)):QJsonObject{};
            const auto codes=strings(status["error_codes"].toArray()).join(", ");
            appendLog(paths,"container.log",compact(status).toUtf8()+'\n');
            throw Error(QStringLiteral("离线 .NET 运行库安装失败，退出码 %1。%2 %3")
                .arg(result.exitCode).arg(codes,result.detail()));
        }
        const QString dotnet=profile["arch"]=="x86" && (wineRuntimeWow64(prefix) || arch!="x86")
            ?QStringLiteral(R"(C:\Program Files (x86)\dotnet\dotnet.exe)")
            :QStringLiteral(R"(C:\Program Files\dotnet\dotnet.exe)");
        const auto report=checkedCommand(tool,{dotnet,"--list-runtimes"},15000,environment);
        for (const auto &framework : strings(profile["frameworks"].toArray()))
            if (!report.contains(framework+' '+value(profile,"version")+' '))
                throw Error(QStringLiteral("安装后未检测到运行库 %1 (%2)。").arg(verb,framework));
    }
    if (winetricksVerbs.removeAll(PowerShellRuntime)) {
        const auto tool=wineTool("wine",prefix);
        const auto key=QStringLiteral(R"(HKLM\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell)");
        const bool win64=arch!="x86" || wineRuntimeWow64(prefix);
        // MSI 的 AppSearch 可能读取 32 位或 64 位注册表视图，两处都必须写入。
        const QList<QPair<QString,QString>> views=win64
            ? QList<QPair<QString,QString>>{
                  {QStringLiteral("64"),QStringLiteral(R"(C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe)")},
                  {QStringLiteral("32"),QStringLiteral(R"(C:\windows\syswow64\WindowsPowerShell\v1.0\powershell.exe)")}}
            : QList<QPair<QString,QString>>{
                  {QStringLiteral("32"),QStringLiteral(R"(C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe)")}};
        // Wine's built-in powershell.exe can exit zero without evaluating -Command.
        // Verify every advertised view before writing the first discovery key.
        for (const auto &view : views) {
            const auto script=QStringLiteral("[Console]::WriteLine(('Harbor' + (6 * 7)) + ':' + $PSVersionTable.PSVersion.Major)");
            const auto check=command(tool,{view.second,"-NoLogo","-NoProfile","-NonInteractive","-Command",script},15000,environment);
            static const QRegularExpression answer(QStringLiteral(R"(^Harbor42:[1-9][0-9]*$)"));
            if (check.exitCode!=0 || !answer.match(QString::fromUtf8(check.output).trimmed()).hasMatch())
                throw Error(QStringLiteral("容器的 %1 位 Windows PowerShell 未能执行命令，无法满足 MSI 前置条件。").arg(view.first),
                            1,{{"reason","powershell_engine_unavailable"},{"registry_view",view.first}});
        }
        for (const auto &view : views) {
            const auto reg=QStringLiteral("/reg:")+view.first;
            checkedCommand(tool,{"reg","add",key,"/v","Path","/t","REG_SZ","/d",view.second,"/f",reg},30000,environment);
            checkedCommand(tool,{"reg","add",key,"/v","ExecutionPolicy","/t","REG_SZ","/d","RemoteSigned","/f",reg},30000,environment);
        }
        appendLog(paths,"container.log","Windows PowerShell: registered ShellIds paths\n");
    }
    if (winetricksVerbs.isEmpty())
        return;
    if (winetricksVerbs.contains("d3dcompiler_47") && !cachedShaderCompiler47())
        throw Error(QStringLiteral("离线 D3DCompiler 47 的 32 位或 64 位 DLL 未通过 SHA-256 校验。"));
    if (winetricksVerbs.contains("dotnet40") && !cachedDotnet40())
        throw Error(QStringLiteral(".NET 4.0 Full 离线安装包未通过 SHA-256 校验。"));
    if (winetricksVerbs.contains("consolas") && !cachedConsolas())
        throw Error(QStringLiteral("Consolas 离线字体包未通过 SHA-256 校验。"));
    appendLog(paths, "container.log", ("winetricks: " + winetricksVerbs.join(' ') + '\n').toUtf8());
    if (!environment.contains("W_CACHE")) {
        const auto cache=winetricksCache();
        if (!cache.isEmpty())
            environment.insert("W_CACHE",cache);
    }
    const auto winetricks = winetricksPath();
    if (winetricks.isEmpty())
        throw Error(QStringLiteral("未找到内置或系统 winetricks。"));
    const auto result = command(winetricks, QStringList{"-q"} + winetricksVerbs, timeout * 1000, environment);
    appendLog(paths, "container.log", QStringLiteral("winetricks exit=%1 timeout=%2\n")
        .arg(result.exitCode).arg(result.timedOut?1:0).toUtf8()+result.output.right(4000)+result.error.right(4000));
    if (result.timedOut)
        throw Error(QStringLiteral("运行库安装超过 %1 秒。%2").arg(timeout).arg(result.detail()));
    if (result.exitCode != 0)
        throw Error(QStringLiteral("winetricks 失败。%1").arg(result.detail()));
    if (winetricksVerbs.contains("dotnet40") || winetricksVerbs.contains("dotnet48")) {
        // The native .NET recipe switches Wine to XP and then Windows 7 during setup.
        checkedCommand(wineTool("wine",prefix),{"winecfg","-v",targetWindows},30000,environment);
        appendLog(paths,"container.log",("restored Windows target after native .NET Framework: "+targetWindows+'\n').toUtf8());
    }
    if (winetricksVerbs.contains("dotnet40")) {
        const auto wine=wineTool("wine",prefix);
        const auto key=QStringLiteral(R"(HKLM\Software\Microsoft\NET Framework Setup\NDP\v4\Full)");
        for (const auto view : {"/reg:32","/reg:64"}) {
            const auto installed=checkedCommand(wine,{"reg","query",key,"/v","Install",view},15000,environment);
            if (installed.simplified().section(' ',-1)!="0x1") throw Error(QStringLiteral("未核实 .NET 4.0 Full 安装状态。"));
        }
        const auto help=checkedCommand(wine,{R"(C:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe)","/nologo","/?"},15000,environment);
        if (!help.contains("/moduleassemblyname",Qt::CaseInsensitive))
            throw Error(QStringLiteral(".NET 4.0 编译器未返回预期命令行帮助。"));
        appendLog(paths,"container.log","verified .NET 4.0 Full registry views and csc execution\n");
    }
}

void installVerbs(const Paths &paths,const QString &prefix,const QString &arch,
                  const QStringList &verbs,int timeout,const QString &targetWindows,const QString &inputHash)
{
    // Winetricks waits for all prefix processes when it switches Windows versions.
    // The Edge updater can stay running after the verified WebView2 installer returns.
    auto initial=verbs;
    const bool deferEdge=(verbs.contains("dotnet40") || verbs.contains("dotnet48"))
                         && initial.removeAll(WebView2Runtime)>0;
    installVerbGroup(paths,prefix,arch,initial,timeout,targetWindows,inputHash);
    if (deferEdge)
        installVerbGroup(paths,prefix,arch,{WebView2Runtime},timeout,targetWindows,inputHash);
}

QString userProfilePath(const QString &prefix,const QProcessEnvironment &env,const QString &relative)
{
    const auto home=checkedCommand(wineTool("wine",prefix),{"cmd","/d","/c","echo","%USERPROFILE%"},10000,env).trimmed();
    static const QRegularExpression localUser(QStringLiteral(R"rx(^C:\\users\\([^\\/:\r\n]+)$)rx"),QRegularExpression::CaseInsensitiveOption);
    const auto user=localUser.match(home);
    if (!user.hasMatch() || !safeComponent(user.captured(1)))
        throw Error(QStringLiteral("无法识别当前前缀的用户目录。"));
    return drivePath(prefix,prefix+"/drive_c/users/"+user.captured(1)+'/'+relative);
}

void prepareBootstrapCache(const QString &prefix,const QString &package,const QString &work,
                           const QString &root,QProcessEnvironment &env)
{
    checkedCommand("tar",{"--no-same-owner","--no-same-permissions","-xf",package,"-C",work},60000);
    const auto cache=work+"/cache";
    if (!QFileInfo(cache).isDir() || !QFileInfo(work+"/wheels").isDir())
        throw Error(QStringLiteral("离线引导缓存缺少目录。"));
    QDirIterator files(cache,QDir::Files|QDir::Hidden|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
    while (files.hasNext()) {
        const auto source=files.next();
        const auto target=drivePath(prefix,root+'/'+QDir(cache).relativeFilePath(source));
        if (files.fileInfo().isSymLink() || !files.fileInfo().isFile())
            throw Error(QStringLiteral("离线引导缓存的文件类型无效。"));
        if (QFileInfo::exists(target)) {
            if (!QFileInfo(target).isFile() || sha256(target)!=sha256(source))
                throw Error(QStringLiteral("当前用户缓存与已校验的离线依赖不一致。"));
            continue;
        }
        makeDirectory(QFileInfo(target).absolutePath());
        if (!QFile::rename(source,target))
            throw Error(QStringLiteral("无法写入当前容器的离线引导依赖。"));
    }
    const auto wheelPath=windowsEntry(prefix,work+"/wheels");
    // These settings reach the current bootstrapper and its children only.
    const auto config=work+"/uv.toml";
    writeFile(config,"no-index = true\nfind-links = ['"+wheelPath.toUtf8()+"']\n");
    env.insert("UV_CONFIG_FILE",windowsEntry(prefix,config));
    env.insert("UV_NO_INDEX","true");
    env.insert("UV_FIND_LINKS",wheelPath);
}

void verifyBootstrap(const QString &prefix,const QString &root,const QJsonObject &profile,const QProcessEnvironment &env)
{
    const auto entry=drivePath(prefix,root+'/'+value(profile,"entry"));
    const auto interpreter=drivePath(prefix,root+'/'+value(profile,"python"));
    if (!QFileInfo(entry).isFile() || !QFileInfo(interpreter).isFile())
        throw Error(QStringLiteral("安装器退出，但未生成产品入口或内部运行环境。"));
    // Check the product's own interpreter. A bootstrapper can return zero despite a failed child installer.
    const auto script=QStringLiteral("import importlib.metadata as m,json,sys; expected=json.loads(sys.argv[1]); "
                                     "sys.exit(0 if all(m.version(k)==v for k,v in expected.items()) else 1)");
    const auto packages=profile["requirements"].toObject();
    if (packages.isEmpty() || command(wineTool("wine",prefix),{windowsEntry(prefix,interpreter),"-I","-c",script,compact(packages)},30000,env).exitCode!=0)
        throw Error(QStringLiteral("安装器退出，但产品内部依赖未通过版本校验。"));
}

QByteArray boundedInstallerLog(const QString &path)
{
    const QFileInfo file(path);
    if (path.isEmpty() || !file.isFile() || file.canonicalFilePath()!=path || file.size()>128*1024) return {};
    QFile input(path);
    return input.open(QIODevice::ReadOnly)?input.read(128*1024):QByteArray{};
}

QByteArray readInstallerLog(const QString &logPath,const QString &installer);
void addMsiFailureEvidence(QJsonObject &installerEvidence,const QString &file,const QString &prefix,
                           const QString &arch,const QString &version,qint64 nativeExit,int unixExit);

struct InstallerRun {
    CommandResult process;
    qint64 nativeExit=-1;
    QJsonObject bootstrapEvidence;
    QJsonObject runtimeFile;
    QJsonObject installerPayload;

    bool webViewDnsFailure=false;
    bool windowsRejected=false;

    QJsonObject burnFailure;
    QJsonObject childMsiFailure;

    bool needsRestart() const { return burnFailure.isEmpty() && (nativeExit==3010 || nativeExit==1641); }
};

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
                              const QString &arch,bool autoWizard = false)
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
                          int timeout, bool trace = false, bool autoWizard = false,
                          const QString &diagnosticLog = {}, bool acceptLicense = false, const QString &installerSha = {},
                          const QJsonObject &expectedPayload = {}, const QString &version = {})
{
    const auto wine = wineTool("wine",prefix);
    auto environment = wineEnv(prefix,arch,trace);
    if (!trace)
        environment.insert("WINEDEBUG","-all,err+module,err+msi,err+mscoree,fixme+powershell");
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

void detached(const Paths &paths, const QString &program, const QStringList &args,
              const QString &log, const QProcessEnvironment &env = QProcessEnvironment::systemEnvironment(),
              const QString &directory = {})
{
    QProcess process;
    process.setProgram(program);
    process.setArguments(args);
    process.setProcessEnvironment(env);
    process.setWorkingDirectory(directory);
    process.setStandardInputFile(QProcess::nullDevice());
    process.setStandardOutputFile(paths.logs() + '/' + log, QIODevice::Append);
    process.setStandardErrorFile(paths.logs() + '/' + log, QIODevice::Append);
    if (!process.startDetached())
        throw Error(QStringLiteral("无法启动 %1。%2").arg(program, process.errorString()));
}

QMap<QString, QString> snapshot(const QString &root, int limit = 50000)
{
    QMap<QString, QString> result;
    QDirIterator walk(root + "/drive_c", QDir::Files | QDir::NoSymLinks | QDir::Hidden,
                      QDirIterator::Subdirectories);
    while (walk.hasNext() && result.size() < limit) {
        const auto path = walk.next();
        const auto info = walk.fileInfo();
        result.insert(QDir(root).relativeFilePath(path),
                      QString::number(info.size()) + ':' + QString::number(info.lastModified().toMSecsSinceEpoch()));
    }
    return result;
}

// Attribute an entryless installation only to a changed module in the OBS
// binary layout. An existing plug-in in a shared prefix belongs to its owner.
static QJsonObject obsModuleEvidence(const Paths &paths,const QString &prefix,const QMap<QString,QString> &before,
                                    const QString &packageSha,const QProcessEnvironment &environment)
{
    if (before.isEmpty() || before.size()>=50000) return {};
    const auto files=snapshot(prefix);
    if (files.size()>=50000) return {};
    static const QRegularExpression layout(
        QStringLiteral(R"(^(drive_c/(?:Program Files|Program Files \(x86\))/[^/]+)/obs-plugins/(32|64)bit/[^/]+\.dll$)"),
        QRegularExpression::CaseInsensitiveOption);
    QJsonObject missing;
    for (auto it=files.cbegin();it!=files.cend();++it) {
        const auto match=layout.match(it.key());
        if (!match.hasMatch() || before.value(it.key())==it.value()) continue;
        const auto path=prefix+'/'+it.key();
        if (QFileInfo(path).canonicalFilePath()!=path || QFileInfo(path).size()>32*1024*1024) continue;
        QJsonObject plan;
        try { plan=analyze(paths,path,false,false).plan; }
        catch (const Error &) { continue; }
        const auto bits=match.captured(2);
        if (plan["module_interface"]!="obs_module" || plan["arch"]!=(bits=="64"?"x64":"x86")) continue;
        const auto bin=prefix+'/'+match.captured(1)+"/bin/"+bits+"bit/";
        const auto executable=bin+"obs"+bits+".exe";
        const auto core=bin+"obs.dll";
        const bool installed=QFileInfo(executable).canonicalFilePath()==executable && QFileInfo(executable).isFile()
            && QFileInfo(core).canonicalFilePath()==core && QFileInfo(core).isFile();
        QJsonObject evidence{{"reason",installed?"plugin_function_unverified":"installer_host_application_required"},
                {"required_host_application","OBS Studio"},{"probe_arch",plan["arch"]},
                {"plugin_sha256",plan["sha256"]},{"module_interface","obs_module"},{"host_files_present",installed}};
        const auto host=pluginHostEvidence(packageSha,value(plan,"sha256"),value(plan,"arch"),
                                           installed?executable:QString{},environment);
        for (auto field=host.constBegin();field!=host.constEnd();++field)
            evidence.insert(field.key(),field.value());
        if (!host.isEmpty()) return evidence;
        if (installed) return evidence;
        if (missing.isEmpty()) missing=evidence;
    }
    return missing;
}

QMap<QString, QString> registry(const QString &prefix)
{
    QMap<QString, QString> result;
    for (const QString &name : {QStringLiteral("system.reg"),QStringLiteral("user.reg"),QStringLiteral("userdef.reg")})
        if (QFileInfo(prefix + '/' + name).isFile())
            result.insert(name, sha256(prefix + '/' + name));
    return result;
}

struct DeclaredMsiEntry {
    int priority=0;
    QSet<QString> startupServices;
};

QMap<QPair<QString,qint64>,DeclaredMsiEntry> msiDesktopEntries(const QString &prefix,const QJsonObject &plan)
{
    if (plan["installer"]!="msi")
        return {};
    const auto arch=archFor(plan);
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
    if (probe.isEmpty())
        return {};
    const auto env=wineEnv(prefix,arch);
    const auto wine=wineTool("wine",prefix);
    const auto source=command(wine,{"winepath.exe","-w",value(plan,"source_exe")},5000,env);
    if (source.exitCode!=0 || source.output.trimmed().isEmpty())
        return {};
    const auto data=command(wine,{probe,"--msi-desktop-entries",QString::fromUtf8(source.output).trimmed()},5000,env);
    QMap<QPair<QString,qint64>,DeclaredMsiEntry> desktopEntries;
    if (data.exitCode==0) {
        const auto entries=QJsonDocument::fromJson(data.output).object()["entries"].toArray();
        for (const auto &item : entries) {
            const auto entry=item.toObject();
            const auto key=qMakePair(value(entry,"name").toLower(),jsonInt(entry["size"]));
            auto &declared=desktopEntries[key];
            declared.priority=qMax(declared.priority,entry["priority"].toInt(40));
            const auto service=value(entry,"startup_service");
            if (!service.isEmpty()) declared.startupServices.insert(service);
        }
    }
    return desktopEntries;
}

bool installerMaintenanceEntry(const QString &base, const QString &target = {})
{
    static const QStringList excluded{"unins","uninstall","setup.exe","install.exe","update.exe",
                                      "vc_redist","vcredist_","msiexec","crashpad_handler","crashreporter"};
    const auto lower = base.toLower();
    if (!target.isEmpty() && target.contains(QStringLiteral("uninst"), Qt::CaseInsensitive)
            && !lower.startsWith(QStringLiteral("unins0")) && !lower.startsWith(QStringLiteral("uninstall"))) {
        // Product itself is an uninstaller tool (e.g., BCUninstaller.exe, GeekUninstaller.exe).
        static const QStringList nonUninst{"setup.exe","install.exe","update.exe",
                                           "vc_redist","vcredist_","msiexec","crashpad_handler","crashreporter"};
        return std::any_of(nonUninst.cbegin(), nonUninst.cend(), [&](const auto &name) { return lower.contains(name); });
    }
    return std::any_of(excluded.cbegin(),excluded.cend(),[&](const auto &name) { return lower.contains(name); });
}

QSet<QString> changedShortcutTargets(const QString &prefix,const QJsonObject &plan,const QMap<QString,QString> &files,
                                    const QMap<QString,QString> *previous)
{
    if (!previous)
        return {};
    static const QRegularExpression desktopLink(QStringLiteral("^drive_c/users/[^/]+/desktop/(?:[^/]+/){0,3}[^/]+\\.lnk$"),
                                                 QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression menuLink(
        QStringLiteral("^drive_c/(?:users/[^/]+/appdata/roaming|programdata)/microsoft/windows/start menu/programs/(?!startup/).+\\.lnk$"),
        QRegularExpression::CaseInsensitiveOption);
    QStringList desktop,menu;
    for (auto file=files.cbegin();file!=files.cend();++file) {
        if (previous->value(file.key())==file.value())
            continue;
        if (desktopLink.match(file.key()).hasMatch())
            desktop.append(windowsEntry(prefix,prefix+'/'+file.key()));
        else if (menuLink.match(file.key()).hasMatch())
            menu.append(windowsEntry(prefix,prefix+'/'+file.key()));
    }
    const auto &links=desktop.isEmpty()?menu:desktop;
    if (links.isEmpty() || links.size()>16)
        return {};
    const auto arch=archFor(plan);
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
    if (probe.isEmpty())
        return {};
    // Read the stored path only. Never resolve or execute the shortcut itself.
    const auto result=command(wineTool("wine",prefix),QStringList{probe,"--desktop-links"}+links,5000,wineEnv(prefix,arch));
    QSet<QString> targets;
    if (result.exitCode==0) {
        for (auto path : strings(QJsonDocument::fromJson(result.output).object()["targets"].toArray())) {
            path=path.replace('\\','/').toLower();
            if (path.startsWith("c:/") && QDir::cleanPath(path)==path && path.endsWith(".exe")
                    && !installerMaintenanceEntry(QFileInfo(path).fileName()))
                targets.insert("drive_c/"+path.mid(3));
        }
    }
    if (desktop.isEmpty() && targets.size()!=1)
        return {};
    return targets;
}

QSet<QString> registeredControlPanelEntries(const QString &prefix,const QString &arch)
{
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return {};
    const auto result=command(wineTool("wine",prefix),{probe,"--control-panel-commands"},5000,wineEnv(prefix,arch));
    if (result.exitCode!=0 || result.timedOut || result.output.size()>32768)
        return {};
    QSet<QString> targets;
    for (const auto &item : QJsonDocument::fromJson(result.output).array()) {
        const auto path=controlPanelProgram(item.toString());
        if (!path.isEmpty())
            targets.insert(path);
    }
    return targets;
}

QStringList entryCandidates(const QString &prefix,const QJsonObject &plan,const QMap<QString,QString> *previous,bool servicesFirst=false)
{
    const auto payload=offlineRuntimeCatalog().value(installerCacheFor(value(plan,"sha256"),"installer-payload",archFor(plan))).toObject();
    if (payload.contains("inno_temporary_archive")) {
        const auto entry=drivePath(prefix,prefix+"/drive_c/"+value(payload,"entry"));
        return !servicesFirst && QFileInfo(entry).isFile() && sha256(entry)==value(payload,"entry_sha256")
            ?QStringList{entry}:QStringList{};
    }
    if (plan["installer"]=="portable-python-sfx") {
        const auto root=portableSfxDirectory(prefix,value(plan,"sha256"));
        const auto entry=portableSfxEntry(prefix,root,plan["portable_distribution"].toObject());
        return servicesFirst || entry.isEmpty()?QStringList{}:QStringList{entry};
    }
    if (plan["installer"]=="cabinet-setup") {
        const auto hash=value(plan,"sha256");
        const auto tool=cabinetTool(hash);
        if (!tool.isEmpty()) {
            const auto root=cabinetToolDirectory(prefix,hash);
            return matchesCabinetTool(root,tool)?QStringList{root+'/'+value(tool,"entry")}:QStringList{};
        }
    }
    // A reviewed OBS extension can ship a standalone controller. Starting the
    // controller cannot prove the OBS module loaded in its host.
    if (plan["installer"]=="inno" && !reviewedObsDirectory(value(plan,"sha256")).isEmpty()) return {};
    const auto bootstrap=installerCacheFor(value(plan,"sha256"),"user-bootstrap-cache");
    if (!bootstrap.isEmpty()) {
        const auto profile=offlineRuntimeCatalog().value(bootstrap).toObject();
        const auto root=userProfilePath(prefix,wineEnv(prefix,archFor(plan)),value(profile,"cache_root"));
        const auto product=drivePath(prefix,root+'/'+value(profile,"entry"));
        return QFileInfo(product).isFile()?QStringList{product}:QStringList{};
    }
    const auto target = value(plan,"name").toLower();
    static const QRegularExpression separator("[^\\p{L}\\p{N}]+");
    auto normalizedTarget=target;
    normalizedTarget.remove(separator);
    const bool sevenZip = plan["installer"] == "7zip";
    QList<QPair<int,QString>> ranked,desktopRanked,serviceRanked;
    const auto desktopEntries=msiDesktopEntries(prefix,plan);
    QMap<QString,QString> icons;
    if (previous)
        installationRecords(prefix,&icons);
    const auto files = snapshot(prefix);
    // A command suite may install a primary executable beside named subcommands.
    QSet<QString> suiteCommands;
    for (auto file=files.cbegin();file!=files.cend();++file) {
        const QFileInfo binary(file.key().toLower());
        if (binary.suffix()!="exe" || (previous && previous->value(file.key())==file.value())) continue;
        const auto stem=binary.completeBaseName();
        const auto dash=stem.indexOf('-');
        if (dash>=3) suiteCommands.insert(binary.path()+'/'+stem.left(dash)+".exe");
    }
    const bool hasGuiShortcut=std::any_of(desktopEntries.cbegin(),desktopEntries.cend(),
                                         [](const auto &entry) { return entry.priority>1; });
    const auto targets=hasGuiShortcut?QSet<QString>{}:changedShortcutTargets(prefix,plan,files,previous);
    const auto controlPanels=previous && !servicesFirst && !hasGuiShortcut
        ? registeredControlPanelEntries(prefix,archFor(plan)) : QSet<QString>{};
    for (auto file = files.cbegin(); file != files.cend(); ++file) {
        const auto relative = file.key().toLower();
        const auto base = QFileInfo(relative).fileName();
        if (relative.startsWith("drive_c/windows/") || installerCachePath(relative)
                || !base.endsWith(".exe") || bundledHelperEntry(base,target) || base.startsWith(QStringLiteral("卸载")) || base.startsWith(QStringLiteral("解除安裝"))
                || base.startsWith("wine") || base == "explorer.exe" || base=="helper.exe"
                || base=="releaselicense.exe" || base=="aipackagechainer.exe"
                || (sevenZip && base != "7zfm.exe")
                || (previous && previous->value(file.key()) == file.value()))
            continue;
        if (installerMaintenanceEntry(base, target))
            continue;
        const auto stem = QFileInfo(base).completeBaseName();
        auto normalizedStem=stem;
        normalizedStem.remove(separator);
        // Some packages append architecture to the main executable but not to the product name.
        static const QRegularExpression archSuffix(QStringLiteral("(?:x86|x64|32|64)$"));
        auto productStem=normalizedStem;
        productStem.remove(archSuffix);
        if (productStem.endsWith("launcher") && productStem.size()>=12)
            productStem.chop(8);
        const auto folder=QFileInfo(QFileInfo(relative).path()).fileName().remove(separator);
        const auto registeredName=icons.value(relative).toCaseFolded().remove(separator);
        const bool productIcon=registeredName.size()>=4 && normalizedTarget.contains(registeredName);
        const int priority=qMax(controlPanels.contains(relative)?24:(targets.contains(relative)?20:(productIcon?3:0)),
            desktopEntries.value(qMakePair(base,file.value().section(':',0,0).toLongLong())).priority);
        const auto fullPath = prefix + '/' + file.key();
        const bool consoleHelper = !servicesFirst && value(plan, "readiness_hint") != "pe_console_subsystem"
            && (stem.endsWith("-console") || stem.endsWith("_console") || stem == "console"
                || stem.endsWith("-cli") || stem.endsWith("_cli") || stem == "cli"
                || isConsoleExecutable(fullPath));
        const bool testOrToolHelper = stem.contains("testapp") || stem.endsWith("test")
            || relative.contains("/pkg/tool/") || relative.contains("/tools/");
        const bool primaryBinDir = relative.contains("/bin/") && !relative.contains("/pkg/tool/");
        const int score = 32*priority + (suiteCommands.contains(relative)?3:0) + (stem == target ? 8 : stem.contains(target) ? 5 : 0)
            + (productStem.size()>=4 && normalizedTarget.contains(productStem)?4:0)
            + (productStem.size()>=4 && folder==productStem?2:0)
            + (folder.size()>=4 && normalizedTarget.contains(folder)?3:0)
            + (relative.contains("program files") || relative.contains("/appdata/local/")?2:0)
            + (primaryBinDir ? 6 : 0)
            + (primaryBinDir && !normalizedTarget.isEmpty() && normalizedTarget.startsWith(stem) && stem.size() >= 2 ? 12 : 0)
            - (testOrToolHelper ? 18 : 0)
            - (consoleHelper ? 24 : 0);
        const auto candidate=qMakePair(score,fullPath);
        if (priority>1 && !consoleHelper) desktopRanked.append(candidate);
        else if (priority==1) serviceRanked.append(candidate);
        else ranked.append(candidate);
    }
    // When an MSI declares services without a desktop shortcut, prefer its unique
    // newly installed non-service image explicitly registered for user logon.
    if (previous && !servicesFirst && desktopRanked.isEmpty() && !serviceRanked.isEmpty()
            && !ranked.isEmpty() && ranked.size()<=32) {
        const auto arch=archFor(plan);
        const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
        if (!probe.isEmpty()) {
            QStringList args{probe,"--registered-run-entries"};
            for (const auto &candidate : ranked)
                args.append(windowsEntry(prefix,candidate.second));
            const auto commandResult=command(wineTool("wine",prefix),args,5000,wineEnv(prefix,arch));
            const auto matches=QJsonDocument::fromJson(commandResult.output).array();
            if (commandResult.exitCode==0 && !commandResult.timedOut && matches.size()==1) {
                const auto candidate=matches.first().toInt(-1);
                if (candidate>=0 && candidate<ranked.size())
                    desktopRanked.append(ranked.at(candidate));
            }
        }
    }
    // A helper's window is not proof that the package's desktop application starts.
    if (servicesFirst && !serviceRanked.isEmpty())
        ranked=std::move(serviceRanked);
    else if (!desktopRanked.isEmpty())
        ranked=std::move(desktopRanked);
    else if (!serviceRanked.isEmpty())
        ranked=std::move(serviceRanked);
    std::stable_sort(ranked.begin(),ranked.end(),[](const auto &a,const auto &b) { return a.first>b.first; });
    // Use PE version resources to break a tie between changed executables from the same installation.
    if (previous && ranked.size()>1 && ranked[0].first==ranked[1].first) {
        const auto arch=archFor(plan);
        const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
        QStringList arguments{probe,"--product-descriptions"};
        for (const auto &candidate:ranked) {
            if (candidate.first!=ranked.first().first || arguments.size()>18) break;
            arguments.append(windowsEntry(prefix,candidate.second));
        }
        if (!probe.isEmpty() && arguments.size()<=18) {
            const auto result=command(wineTool("wine",prefix),arguments,5000,wineEnv(prefix,arch));
            const auto descriptions=QJsonDocument::fromJson(result.output).array();
            int best=-1;
            for (int i=0;i<descriptions.size() && descriptions.size()==arguments.size()-2;++i) {
                auto description=descriptions[i].toString().trimmed();
                static const QRegularExpression abbreviation(R"(^(.+?)\s+\(([A-Z]{2,8})\)$)");
                const auto match=abbreviation.match(description);
                if (match.hasMatch()) {
                    QString initials;
                    for (const auto &word:match.captured(1).split(separator,QString::SkipEmptyParts))
                        initials+=word.at(0).toUpper();
                    if (initials==match.captured(2))
                        description=match.captured(1);
                }
                const auto name=description.toCaseFolded().remove(separator);
                const auto directory=QFileInfo(ranked[i].second).dir().dirName().toCaseFolded().remove(separator);
                if (name.size()>=4 && name==directory && normalizedTarget.contains(name)) {
                    if (best>=0) { best=-1; break; }
                    best=i;
                }
            }
            if (best>0) ranked.move(best,0);
        }
    }
    if (previous && !ranked.isEmpty()) {
        const auto product=squirrelProductEntry(ranked.first().second);
        const auto relative=QDir(prefix).relativeFilePath(product);
        if (!product.isEmpty() && files.contains(relative) && previous->value(relative)!=files.value(relative))
            ranked.prepend(qMakePair(ranked.first().first,product));
    }
    // A WoW64 dispatcher can exit after handing off to its installed native GUI.
    if (previous && !ranked.isEmpty() && wineRuntimeWow64(prefix)) {
        const auto launcher=ranked.first().second;
        const QFileInfo info(launcher);
        const auto relative=QDir(prefix).relativeFilePath(info.dir().filePath("x64/"+info.fileName()));
        for (auto it=files.cbegin();it!=files.cend();++it) {
            if (it.key().compare(relative,Qt::CaseInsensitive)!=0 || previous->value(it.key())==it.value())
                continue;
            const auto native=prefix+'/'+it.key();
            if (declaresWow64Entry(launcher,native))
                ranked.prepend(qMakePair(ranked.first().first,native));
            break;
        }
    }
    QStringList entries;
    for (const auto &item : ranked) {
        if (entries.size()==3)
            break;
        if (!entries.contains(item.second))
            entries.append(item.second);
    }
    if (entries.isEmpty() && previous && !servicesFirst) {
        static const QRegularExpression programRoot(QStringLiteral(R"(^drive_c/(?:program files(?: \(x86\))?/|users/[^/]+/appdata/local/programs/))"));
        for (auto file=files.cbegin();file!=files.cend();++file) {
            const auto path=file.key().toLower();
            if (!path.endsWith(".bat") || !programRoot.match(path).hasMatch()
                    || previous->value(file.key())==file.value() || installerCachePath(path))
                continue;
            const auto candidate=prefix+'/'+file.key();
            if (javaConsoleLauncher(candidate) || !javaGuiJar(candidate).isEmpty()) entries.append(candidate);
        }
        if (entries.size()>1) entries.clear();
    }
    return entries;
}

std::optional<QString> installRegisteredUserPayload(const QString &prefix,const QJsonObject &plan,
                                                       const QMap<QString,QString> &before)
{
    if (plan["installer"]!="msi") return std::nullopt;
    const auto current=snapshot(prefix);
    const bool hasNewMachineEntry=std::any_of(current.keyBegin(),current.keyEnd(),[&](const QString &key) {
        return key.contains(" Installer/",Qt::CaseInsensitive) && key.endsWith(".exe",Qt::CaseInsensitive)
            && current[key]!=before.value(key);
    });
    if (!hasNewMachineEntry) return std::nullopt;
    const auto arch=archFor(plan);
    const auto wine=wineTool("wine",prefix);
    const auto env=wineEnv(prefix,arch);
    static const QRegularExpression row(R"([ \t]+REG_(?:EXPAND_)?SZ[ \t]+([^\r\n]+))");
    QSet<QString> registered;
    for (const auto *view : {"/reg:32","/reg:64"}) {
        const auto output=command(wine,{"reg","query",R"(HKLM\Software\Microsoft\Windows\CurrentVersion\Run)",view},3500,env);
        if (output.exitCode!=0 || output.timedOut || output.output.size()>32768) continue;
        auto rows=row.globalMatch(QString::fromUtf8(output.output));
        while (rows.hasNext()) {
            const auto entry=squirrelMachineRun(rows.next().captured(1));
            if (entry.isEmpty()) continue;
            for (const auto *folder : {"Program Files (x86)","Program Files"}) {
                const auto relative=QStringLiteral("drive_c/")+folder+'/'+entry;
                const QFileInfo file(prefix+'/'+relative);
                if (current.contains(relative) && current[relative]!=before.value(relative)
                        && file.isFile() && file.canonicalFilePath()==file.absoluteFilePath())
                    registered.insert(file.absoluteFilePath());
            }
        }
    }
    if (registered.size()!=1) return std::nullopt;
    const QFileInfo machine(*registered.begin());
    const auto started=command(wine,{windowsEntry(prefix,machine.absoluteFilePath()),"--checkInstall"},90000,env,machine.absolutePath());
    if (started.timedOut || started.exitCode!=0) return QString{};
    const auto user=userProfilePath(prefix,env,"AppData/Local");
    static const QRegularExpression version(R"(^app-\d+\.\d+\.\d+(?:[.-][A-Za-z0-9.-]+)?$)");
    QElapsedTimer deadline;
    deadline.start();
    // The original machine installer may return before the current user's application is published.
    do {
        QStringList products;
        for (const auto &root : QDir(user).entryInfoList(QDir::Dirs|QDir::NoSymLinks|QDir::NoDotAndDotDot)) {
            const QDir package(root.absoluteFilePath());
            const QFileInfo updater(package.filePath("Update.exe"));
            if (!updater.isFile() || updater.isSymLink()
                    || QDir(package.filePath("packages")).entryList({"*-full.nupkg"},QDir::Files|QDir::NoSymLinks).isEmpty())
                continue;
            for (const auto &sub : package.entryInfoList({"app-*"},QDir::Dirs|QDir::NoSymLinks)) {
                if (!version.match(sub.fileName()).hasMatch()) continue;
                const QFileInfo entry(sub.absoluteFilePath()+'/'+machine.fileName());
                const auto key=QDir(prefix).relativeFilePath(entry.absoluteFilePath());
                const auto stamp=QString::number(entry.size())+':'+QString::number(entry.lastModified().toMSecsSinceEpoch());
                if (entry.isFile() && entry.size()>0 && entry.canonicalFilePath()==entry.absoluteFilePath()
                        && stamp!=before.value(key))
                    products.append(entry.absoluteFilePath());
            }
        }
        if (products.size()>1) return QString{};
        if (products.size()==1) return products.first();
        QThread::msleep(400);
    } while (deadline.elapsed()<12000);
    return QString{};
}

QStringList waitForInstalledEntries(const QString &prefix,const QJsonObject &plan,
                                    const QMap<QString,QString> *previous,bool servicesFirst=false)
{
    if (previous && !servicesFirst) {
        const auto installed=installRegisteredUserPayload(prefix,plan,*previous);
        if (installed.has_value()) return installed->isEmpty()?QStringList{}:QStringList{*installed};
    }
    // A successful bootstrapper may delegate file installation to a second process.
    QElapsedTimer elapsed;
    elapsed.start();
    auto entries=entryCandidates(prefix,plan,previous,servicesFirst);
    while (entries.isEmpty() && elapsed.elapsed()<12000) {
        QThread::msleep(600);
        entries=entryCandidates(prefix,plan,previous,servicesFirst);
    }
    return entries;
}

void verifyMsiStartupServices(QJsonObject &readiness,const QString &entry,const QString &prefix,const QJsonObject &plan,
                              const QMap<QString,QString> &before)
{
    if (plan["installer"]!="msi" || !backgroundProof(readiness) || readiness.value("registration")!="run")
        return;
    const auto declared=msiDesktopEntries(prefix,plan);
    if (std::none_of(declared.cbegin(),declared.cend(),[](const auto &item) { return !item.startupServices.isEmpty(); }))
        return;
    const auto files=snapshot(prefix);
    QMap<QString,QSet<QString>> services;
    for (auto file=files.cbegin();file!=files.cend();++file) {
        const auto relative=file.key().toLower();
        if (before.value(file.key())==file.value() || relative.startsWith("drive_c/windows/") || installerCachePath(relative))
            continue;
        const auto key=qMakePair(QFileInfo(relative).fileName(),file.value().section(':',0,0).toLongLong());
        const auto declaredFile=declared.constFind(key);
        if (declaredFile==declared.cend() || declaredFile->startupServices.isEmpty())
            continue;
        const auto path=drivePath(prefix,prefix+'/'+file.key());
        for (const auto &service : declaredFile->startupServices)
            services[service].insert(path);
    }
    const auto arch=archFor(plan);
    const auto env=wineEnv(prefix,arch);
    QJsonArray receipts;
    bool ready=true;
    for (auto service=services.cbegin();service!=services.cend();++service) {
        QJsonObject receipt{{"name",service.key()},{"ready",false}};
        if (service->size()==1) {
            const auto path=*service->cbegin();
            const auto proof=inspectBackground(path,arch,env,true);
            receipt["entry_sha256"]=sha256(path);
            receipt["ready"]=backgroundProof(proof) && value(proof,"service").compare(service.key(),Qt::CaseInsensitive)==0;
            for (const auto *field : {"service_state","service_exit"})
                if (proof.contains(field)) receipt[field]=proof[field];
        }
        ready&=receipt["ready"].toBool();
        receipts.append(receipt);
    }
    if (receipts.isEmpty()) return;
    readiness["startup_services"]=receipts;
    if (!ready) {
        readiness.remove("mode");
        readiness["reason"]="companion_service_not_running";
        return;
    }
    const auto current=inspectBackground(entry,arch,env);
    if (!backgroundProof(current) || current["registration"]!="run") {
        readiness.remove("mode");
        readiness["registered_process"]=false;
        readiness["reason"]="application_exited";
    }
}

QString findEntry(const QString &prefix,const QJsonObject &plan,const QMap<QString,QString> *previous=nullptr)
{
    return entryCandidates(prefix,plan,previous).value(0);
}

QString portableDestination(const QString &prefix,const QJsonObject &plan,const QString &source,bool unique)
{
    QString directory=value(plan,"name");
    directory.replace(QRegularExpression("[^\\p{L}\\p{N} ._-]"),"_");
    directory=directory.trimmed();
    if (!safeComponent(directory))
        directory="app";
    if (unique)
        directory+='-'+value(plan,"sha256").left(8);
    return prefix+"/drive_c/Program Files/"+directory+'/'+QFileInfo(source).fileName();
}

bool visibleApplicationWindow(const QString &entry, const QString &title, const QProcessEnvironment &env,
                              bool verifyPrefix, QStringList *observed = nullptr)
{
    const auto titlePattern=observed?QStringLiteral("([^\\r\\n]*?)"):
        QStringLiteral("(%1)").arg(QRegularExpression::escape(title));
    const QRegularExpression window(QStringLiteral("^\\s*(0x[0-9a-f]+) \\\"%1\\\"[ \\t]*:[ \\t]*\\(([^\\r\\n]*?)\\)[ \\t]+")
        .arg(titlePattern),QRegularExpression::MultilineOption);
    const auto image='"'+QFileInfo(entry).fileName()+'"';
    const auto tree=command("xwininfo",{"-root","-tree"},1000,env);
    auto matches=window.globalMatch(QString::fromUtf8(tree.output));
    while (matches.hasNext()) {
        const auto match=matches.next();
        const auto id=match.captured(1);
        const auto properties=command("xprop",{"-id",id,"WM_CLASS","_NET_WM_PID"},1000,env);
        if (properties.exitCode!=0 || (!QString::fromUtf8(properties.output).contains(image,Qt::CaseInsensitive)
                && !match.captured(3).contains(image,Qt::CaseInsensitive)))
            continue;
        if (verifyPrefix) {
            static const QRegularExpression owner(QStringLiteral("_NET_WM_PID\\(CARDINAL\\) = ([1-9][0-9]*)"));
            const auto pid=owner.match(QString::fromUtf8(properties.output));
            if (!pid.hasMatch())
                continue;
            QFile process("/proc/"+pid.captured(1)+"/environ");
            if (!process.open(QIODevice::ReadOnly) || !process.read(128*1024).split('\0').contains(
                    "WINEPREFIX="+env.value("WINEPREFIX").toUtf8()))
                continue;
        }
        const auto details=command("xwininfo",{"-id",id,"-stats"},1000,env);
        if (!details.output.contains("Map State: IsViewable"))
            continue;
        const auto actual=match.captured(2);
        if (actual==title)
            return true;
        if (observed && !actual.isEmpty() && actual.size()<=160
                && !observed->contains(actual) && observed->size()<8
                && std::all_of(actual.begin(),actual.end(),[](QChar c) { return c.isPrint(); }))
            observed->append(actual);
    }
    return false;
}

struct WindowObservation {
    bool disqualifying=false;
    QSet<QString> setupWindows;
    qint64 backgroundSince=-1;
    qint64 readySince=-1;
    int readySamples=0;
    QString lastReadyWindow;
    QJsonObject counts;

    void observe(const QJsonObject &report,qint64 elapsed)
    {
        const auto state=value(report,"reason").isEmpty()?value(report,"mode"):value(report,"reason");
        counts[state]=counts[state].toInt()+1;
        const auto w=report["window"].toObject();
        if ((state=="main" || state=="login") && !w.isEmpty()) {
            const auto identity=state+'\n'+value(w,"title")+'\n'+value(w,"observation_window");
            if (identity!=lastReadyWindow || readySince<0) {
                lastReadyWindow=identity;
                readySince=elapsed;
                readySamples=0;
            }
            ++readySamples;
        } else {
            readySince=-1;
            readySamples=0;
        }
        const auto windows=report["windows"].toArray();
        // Require a continuous sequence of valid snapshots with no product window to accept.
        // An informational page can coexist with a separately verified background registration.
        const bool informationOnly=report["reason"]=="information_window_only";
        for (const auto &item : windows) {
            const auto w=item.toObject();
            const bool blocked=w["error"]==true || w["blank"]==true || w["login_hint"]==true
                || w["password"]==true || w["server"]==true;
            if (installerWindow(w)) {
                const auto identity=value(w,"observation_window");
                if (blocked || identity.isEmpty())
                    disqualifying=true;
                else
                    setupWindows.insert(identity);
            } else if (blocked || (w["loading"]!=true && report["mode"]!="main" && !informationOnly)) {
                disqualifying=true;
            }
        }
        if (report["windows"].isArray() && (informationOnly || (report["reason"]=="window_timeout" && windows.isEmpty()))) {
            if (backgroundSince<0) backgroundSince=elapsed;
        } else {
            backgroundSince=-1;
        }
    }

    bool stable(QJsonObject &report,qint64 elapsed) const
    {
        const bool login=report["mode"]=="login";
        const auto duration=elapsed-readySince;
        if (readySince<0 || readySamples<2 || (!login && elapsed<5500) || duration<(login?1000:2500))
            return false;
        auto window=report["window"].toObject();
        window["stable_ms"]=duration;
        window["stable_samples"]=readySamples;
        report["window"]=window;
        return true;
    }

    bool permitsBackground(qint64 elapsed,const ReadinessActions &actions) const
    {
        const bool setupComplete=setupWindows.isEmpty()
            || (actions.guideComplete && setupWindows.size()==1 && setupWindows.contains(actions.guideWindow));
        return setupComplete && !disqualifying && backgroundSince>=0 && elapsed-backgroundSince>=5000;
    }
};

QByteArray startupLogSample(QFile &file,qint64 limit=16*1024)
{
    file.seek(0);
    if (file.size()<=limit)
        return file.read(limit);
    auto text=file.read(limit/2);
    file.seek(file.size()-limit/2);
    return text+"\n[...]\n"+file.read(limit/2);
}

QByteArray extractFocusedSelfHealTrace(QFile &errors, QFile &output, int maxBytes = 14000)
{
    auto readTail = [](QFile &f, qint64 cap) -> QByteArray {
        const qint64 sz = f.size();
        if (sz <= 0 || cap <= 0)
            return {};
        const qint64 start = sz > cap ? (sz - cap) : 0;
        if (!f.seek(start))
            return {};
        return f.read(sz - start);
    };
    auto isVerboseTraceNoise = [](const QByteArray &ln) -> bool {
        if (ln.contains("trace:virtual:dump_view") && !ln.contains("View:"))
            return true;
        if (ln.contains("trace:seh:dump_unwind_info") || ln.contains("trace:seh:dwarf_virtual_unwind"))
            return true;
        if (ln.contains(":Call ") || ln.contains(":Ret  ")) {
            static const char *const RelayNoise[] = {
                "RtlTryAcquireSRWLock", "RtlAcquireSRWLock", "RtlReleaseSRWLock",
                "RtlEnterCriticalSection", "RtlLeaveCriticalSection", "RtlTryEnterCriticalSection",
                "RtlWakeAllConditionVariable", "RtlWakeConditionVariable",
                "FlsGetValue", "RtlFlsGetValue", "TlsGetValue", "GetLastError",
                "RtlAllocateHeap", "RtlFreeHeap", "RtlSizeHeap", "RtlReAllocateHeap",
                "HeapAlloc", "HeapFree", "QueryPerformanceCounter", "RtlQueryPerformanceCounter",
                "GetTickCount", "NtQuerySystemTime", "RtlSystemTimeToLocalTime",
                "RtlTimeToTimeFields", "GetLocalTime",
            };
            for (const char *tok : RelayNoise) {
                if (ln.contains(tok))
                    return true;
            }
        }
        return false;
    };
    const QByteArray errData = readTail(errors, 4 * 1024 * 1024);
    const QByteArray outData = readTail(output, 256 * 1024);
    const QList<QByteArray> lines = errData.split('\n');
    int primaryAnchor = -1;
    int secondaryAnchor = -1;
    for (int i = 0; i < lines.size(); ++i) {
        const QByteArray &ln = lines.at(i);
        if (primaryAnchor < 0 && (ln.contains("FATAL:") || ln.contains("Unhandled page fault")
                || ln.contains("Unhandled exception") || ln.contains("Unimplemented function")
                || ln.contains("wine: Call from") || ln.contains("Assertion failed")
                || ln.contains("assertion failed"))) {
            primaryAnchor = i;
            break;
        }
        if (secondaryAnchor < 0 && (ln.contains("EXCEPTION_BREAKPOINT")
                || ln.contains("EXCEPTION_ACCESS_VIOLATION")
                || ln.contains("STATUS_ASSERTION_FAILURE"))) {
            secondaryAnchor = i;
        }
    }
    const int anchor = primaryAnchor >= 0 ? primaryAnchor : secondaryAnchor;
    QByteArray focused;
    if (anchor >= 0 && anchor < lines.size()) {
        QList<QByteArray> preLines;
        preLines.reserve(180);
        for (int i = anchor - 1; i >= 0 && preLines.size() < 180; --i) {
            const QByteArray &ln = lines.at(i);
            if (!isVerboseTraceNoise(ln))
                preLines.append(ln);
        }
        for (int i = preLines.size() - 1; i >= 0; --i) {
            focused += preLines.at(i);
            focused += '\n';
        }
        focused += lines.at(anchor);
        focused += '\n';
        int postCount = 0;
        for (int i = anchor + 1; i < lines.size() && postCount < 25; ++i) {
            const QByteArray &ln = lines.at(i);
            if (!isVerboseTraceNoise(ln)) {
                focused += ln;
                focused += '\n';
                ++postCount;
            }
        }
        if (focused.size() > maxBytes)
            focused = focused.right(maxBytes);
    } else {
        QList<QByteArray> tailLines;
        tailLines.reserve(200);
        for (int i = lines.size() - 1; i >= 0 && tailLines.size() < 200; --i) {
            const QByteArray &ln = lines.at(i);
            if (!isVerboseTraceNoise(ln))
                tailLines.append(ln);
        }
        for (int i = tailLines.size() - 1; i >= 0; --i) {
            focused += tailLines.at(i);
            focused += '\n';
        }
        if (focused.size() > maxBytes)
            focused = focused.right(maxBytes);
    }
    if (!outData.trimmed().isEmpty()) {
        const QByteArray outTail = outData.trimmed().right(1200);
        if (!focused.contains(outTail.left(80))) {
            focused += "\n--- stdout ---\n";
            focused += outTail;
        }
    }
    return focused.trimmed().right(maxBytes);
}

void refineDirectWriteFailure(QJsonObject &failure,QFile &log,bool traced)
{
    if (!traced || failure.value("reason")!="launch_error_log" || failure.value("exception_code")!="0x0eedfade")
        return;
    // SEH unwinding can emit enough detail to separate the lookup from the final debugger message.
    const auto font=directWriteFontFailure(QString::fromUtf8(startupLogSample(log,2*1024*1024)));
    if (!font.isEmpty())
        failure=font;
}

bool missingJavaGuiRuntime(const QString &entry,const QString &arch,const QProcessEnvironment &env)
{
    if (javaGuiJar(entry).isEmpty()) return false;
    const auto prefix=env.value("WINEPREFIX");
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    return !probe.isEmpty() && command(wineTool("wine",prefix),{probe,"--java-gui-availability"},5000,env).exitCode==3;
}

void applyRecipeWebView2Policy(const QString &prefix, const QString &entry,
                               const QProcessEnvironment &env, const QJsonObject &recipe)
{
    const auto args = value(recipe["env_vars"].toObject(), "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").trimmed();
    if (args.isEmpty() || prefix.isEmpty())
        return;
    const QString key = QStringLiteral("HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments");
    QStringList names{QStringLiteral("*")};
    const auto exeName = QFileInfo(entry).fileName();
    if (!exeName.isEmpty() && !names.contains(exeName, Qt::CaseInsensitive))
        names.append(exeName);
    auto regEnv = env;
    regEnv.insert("WINEDEBUG", "-all");
    const bool hasSysWow64 = QDir(prefix + QStringLiteral("/drive_c/windows/syswow64")).exists();
    QList<QStringList> views{QStringList{}};
    if (hasSysWow64)
        views.append(QStringList{QStringLiteral("/reg:32")});
    for (const auto &viewArgs : views) {
        for (const auto &name : names) {
            QStringList regArgs{QStringLiteral("reg"), QStringLiteral("add"), key,
                                QStringLiteral("/v"), name, QStringLiteral("/t"), QStringLiteral("REG_SZ"),
                                QStringLiteral("/d"), args, QStringLiteral("/f")};
            regArgs.append(viewArgs);
            QProcess reg;
            reg.setProcessEnvironment(regEnv);
            reg.start(wineTool("wine", prefix), regArgs);
            if (!reg.waitForFinished(10000)) {
                reg.kill();
                reg.waitForFinished(2000);
            }
        }
    }
}

QJsonObject observeTrialWindow(const QString &entry,const QString &title,const QString &arch,const QProcessEnvironment &env,
                               int deadline,const QString &installerSha,bool traceMono,const QJsonObject &plan,
                               const QMap<QString,QString> &before)
{
    // Windows apps under Wine can expect inherited standard error to be a file or console.
    const auto prefix=env.value("WINEPREFIX");
    const bool automatic=detectsWindow(title);
    if (missingJavaGuiRuntime(entry,arch,env)) return {{"reason","windows_java_runtime_missing"}};
    QTemporaryFile errors(prefix+"/.trial-stderr-XXXXXX");
    QTemporaryFile output(prefix+"/.trial-stdout-XXXXXX");
    if (!errors.open() || !output.open())
        return {{"reason","launch_unavailable"}};
    const auto launchLog=[&] {
        QByteArray log;
        for (auto *stream : {&errors,&output}) {
            log+=startupLogSample(*stream)+'\n';
        }
        return log;
    };
    QProcess application;
    auto logging=env;
    const bool managed=isManagedExecutable(entry);
    const bool traceDirectWrite=!managed && automatic && referencesDirectWrite(entry);
    const bool managedEventLog=managed || declaresDesktopDotnet(entry,prefix);
    QByteArray debug=managedEventLog
        ? "-all,err+module,err+mscoree,warn+seh,err+eventlog" : "-all,err+module,err+mscoree,warn+seh";
    if (managed && traceMono && automatic)
        debug+=",trace+loaddll";
    if (traceDirectWrite)
        debug+=",trace+dwrite,trace+seh";
    const QString extraSelfHealDebug = qEnvironmentVariable("EXEHARBOR_SELF_HEAL_WINEDEBUG").trimmed();
    static const QRegularExpression validSelfHealDebug(QStringLiteral("\\A[A-Za-z0-9_,+-]{1,128}\\z"));
    const bool hasSelfHealDebug = !extraSelfHealDebug.isEmpty() && validSelfHealDebug.match(extraSelfHealDebug).hasMatch();
    if (hasSelfHealDebug)
        debug += ',' + extraSelfHealDebug.toLatin1();
    logging.insert("WINEDEBUG",QString::fromLatin1(debug));
    const auto activeRecipe=plan["recipe"].toObject();
    applyRecipeToEnvironment(logging,activeRecipe);
    applyRecipeWebView2Policy(prefix,entry,logging,activeRecipe);
    auto launchArgs=entryArguments(prefix,entry);
    applyRecipeToEntryArguments(launchArgs,activeRecipe);
    if (hasSelfHealDebug && extraSelfHealDebug.contains(QStringLiteral("server"))) {
        // Wine's +server channel is only activated when ntdll's start_server(TRUE) spawns a fresh
        // wineserver -d that inherits this process's stderr; stop any lingering silent wineserver first.
        command(wineTool("wineserver", prefix), {QStringLiteral("-k")}, 10000, env);
        command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 10000, env);
    }
    application.setProcessEnvironment(logging);
    application.setWorkingDirectory(QFileInfo(entry).absolutePath());
    application.setStandardInputFile(QProcess::nullDevice());
    application.setStandardOutputFile(output.fileName());
    application.setStandardErrorFile(errors.fileName());
    application.start(wineTool("wine",prefix),launchArgs);
    if (!application.waitForStarted(5000))
        return {{"reason","launch_unavailable"}};
    QElapsedTimer wait;
    wait.start();
    bool observed = false;
    QStringList titles;
    QJsonObject readiness;
    WindowObservation observation;
    ReadinessActions actions{installerSha,{},{}};
    QByteArray startup;
    QJsonObject failure;
    while (wait.elapsed()<deadline && !observed) {
        taskCancellationPoint();
        if (automatic) {
            startup=launchLog();
            failure=launchFailure(startup,entry,prefix);
            if (!failure.isEmpty())
                break;
            readiness=inspectReadiness(entry,arch,env,&actions);
            observation.observe(readiness,wait.elapsed());
            observed=(title!=DetectLogin || readiness["mode"]=="login") && observation.stable(readiness,wait.elapsed());
            const auto reason=value(readiness,"reason");
            if (reason=="application_error_window" || reason=="managed_entry_framework_required" || reason=="webview2_runtime_missing"
                    || reason=="first_run_vault_creation" || reason=="first_run_input_required")
                break;
        } else {
            observed=visibleApplicationWindow(entry,title,env,false,&titles);
        }
        if (!observed && (application.state()==QProcess::NotRunning || application.waitForFinished(200)))
            QThread::msleep(200);
    }
    const bool exited=application.state()==QProcess::NotRunning;
    const int exitCode=application.exitCode();
    if (automatic) {
        startup=launchLog();
        failure=launchFailure(startup,entry,prefix);
        refineDirectWriteFailure(failure,errors,traceDirectWrite);
        if (managed && traceMono && failure.value("reason")=="managed_field_missing"
                && errors.seek(0) && wineMonoLoadedForEntry(errors.read(128*1024),entry))
            failure["managed_runtime"]="wine-mono";
    }
    if (title==DetectWindow && observation.permitsBackground(wait.elapsed(),actions) && failure.isEmpty()) {
        const auto background=inspectBackground(entry,arch,env);
        if ((backgroundProof(background) && (!actions.guideComplete || background["registration"]=="tray"))
                || background["reason"]=="service_not_running")
            readiness=background;
    }
    if (actions.guideComplete && (observed || backgroundProof(readiness)))
        readiness["reviewed_startup_guide_steps"]=actions.guideSteps;
    verifyMsiStartupServices(readiness,entry,prefix,plan,before);
    command(wineTool("wineserver",prefix),{"-k"},15000,env);
    if (!application.waitForFinished(2000) && application.state()!=QProcess::NotRunning) {
        application.kill();
        application.waitForFinished(2000);
    }
    if (automatic) {
        readiness["window_observed"]=observed && failure.isEmpty();
        if (!failure.isEmpty()) {
            for (auto it=failure.constBegin();it!=failure.constEnd();++it)
                readiness.insert(it.key(),it.value());
        }
        else if (!observed && title==DetectLogin && readiness["mode"]=="main")
            readiness["reason"]="login_required_main_window";
        else if (!observed && exited && readiness["reason"]=="window_timeout" && readiness["windows"].toArray().isEmpty())
            readiness["reason"]="application_exited";
        if (exited)
            readiness["launch_exit_code"]=exitCode;
        if (readiness["window_observed"]!=true) {
            readiness["launch_log_tail"]=hasSelfHealDebug
                ? QString::fromUtf8(extractFocusedSelfHealTrace(errors, output, 14000))
                : QString::fromUtf8(startup).trimmed().right(1200);
            if (readiness["reason"]=="application_exited") {
                const auto codes=startupExceptionCodes(startup);
                if (!codes.isEmpty())
                    readiness["startup_exception_codes"]=jsonArray(codes);
            }
        }
        const auto jar=javaGuiJar(entry);
        if (readiness["window_observed"]==true && !jar.isEmpty()) readiness["java_jar_sha256"]=sha256(jar);
        if (readiness["window_observed"]==true && !actions.selectedData.isEmpty())
            readiness["selected_startup_data"]=actions.selectedData;
        return readiness;
    }
    if (observed)
        return {{"window_observed",true}};
    const auto log=launchLog();
    static const QRegularExpression missing(QStringLiteral(R"rea(\bLibrary ([A-Za-z0-9_.+-]{1,76}\.dll)\b[^\r\n]*\bnot found\b)rea"),
                                            QRegularExpression::CaseInsensitiveOption);
    QStringList dlls;
    auto matches=missing.globalMatch(QString::fromUtf8(log));
    while (matches.hasNext() && dlls.size()<16) {
        const auto name=matches.next().captured(1).toLower();
        if (!dlls.contains(name))
            dlls.append(name);
    }
    const bool errorDialog=!titles.isEmpty() && std::all_of(titles.begin(),titles.end(),[](const QString &name) {
        return name.compare("Error",Qt::CaseInsensitive)==0 || name==QStringLiteral("错误");
    });
    const QString reason=!dlls.isEmpty()?QStringLiteral("missing_runtime"):errorDialog?QStringLiteral("application_error_window"):
        !titles.isEmpty()?QStringLiteral("window_title_mismatch"):exited?QStringLiteral("application_exited"):QStringLiteral("window_timeout");
    return {{"reason",reason},{"observed_window_titles",jsonArray(titles)},{"missing_dlls",jsonArray(dlls)},
            {"launch_log_tail",QString::fromUtf8(log).trimmed().right(1200)},
            {"launch_exit_code",exited?QJsonValue(exitCode):QJsonValue(QJsonValue::Null)}};
}

QJsonObject observeRegisteredPythonLauncher(const QString &entry,QProcessEnvironment env)
{
    const auto prefix=env.value("WINEPREFIX");
    const auto wine=wineTool("wine",prefix);
    const auto target=windowsEntry(prefix,entry);
    bool registered=false;
    for (const auto *hive : {"HKCU","HKLM"}) {
        for (const auto *bitness : {"/reg:32","/reg:64"}) {
            const auto key=QString::fromLatin1(hive)+R"(\Software\Python\PyLauncher)";
            const auto query=command(wine,{"reg","query",key,"/ve",bitness},3000,env);
            if (query.exitCode!=0 || query.timedOut) continue;
            for (const auto &line : QString::fromUtf8(query.output).split('\n')) {
                const auto start=line.indexOf("REG_SZ");
                if (start>=0 && line.mid(start+6).trimmed().compare(target,Qt::CaseInsensitive)==0)
                    registered=true;
            }
            if (registered) break;
        }
        if (registered) break;
    }
    const auto fixture=windowProbePath("x86");
    if (!registered || fixture.isEmpty()) return {};
    const auto temp=QFileInfo(prefix+"/drive_c/windows/temp").canonicalFilePath();
    if (temp.isEmpty() || !containedPath(temp,prefix+"/drive_c")) return {};
    QTemporaryDir privateVenv(temp+"/exeharbor-launcher-XXXXXX");
    if (!privateVenv.isValid() || !QDir(privateVenv.path()).mkdir("Scripts")
            || !QFile::copy(fixture,privateVenv.filePath("Scripts/python.exe")))
        return {};
    for (const auto &key : env.keys())
        if (key.startsWith("PYLAUNCHER_",Qt::CaseInsensitive) || key.startsWith("PY_PYTHON",Qt::CaseInsensitive))
            env.remove(key);
    env.insert("VIRTUAL_ENV",windowsEntry(prefix,privateVenv.path()));
    const auto nonce=QUuid::createUuid().toString(QUuid::Id128);
    const auto result=command(wine,{target,"--exeharbor-launcher-probe",nonce},15000,env,QFileInfo(entry).absolutePath());
    if (result.exitCode!=17 || result.timedOut || result.output.trimmed()!="exeharbor-launcher:"+nonce.toLatin1())
        return {};
    return {{"mode","console"},{"console_probe",QJsonObject{{"argument","--exeharbor-launcher-probe"},
        {"evidence","python_launcher_dispatch"},{"exit_code",17},{"registry_matches_entry",true}}}};
}

QJsonObject observeOfflineSdk(const QString &entry,QProcessEnvironment env,const QString &key,
                              const QJsonObject &profile,const QString &verifiedArgument)
{
    const QString argument="--exeharbor-sdk-probe";
    const auto contract=profile["console_check"].toObject();
    const QJsonObject failure{{"reason","installer_payload_unverified"}};
    if ((!verifiedArgument.isEmpty() && verifiedArgument!=argument)
            || profile["entry_sha256"]!=sha256(entry) || !safeComponent(value(contract,"script")))
        return failure;
    const auto prefix=env.value("WINEPREFIX");
    const auto wine=wineTool("wine",prefix);
    const auto bin=QFileInfo(entry).absolutePath();
    const auto registered=[&](const QString &name) {
        const auto result=command(wine,{"reg","query",R"(HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment)",
                                      "/v",name},10000,env);
        const QRegularExpression line("^[ \\t]*"+QRegularExpression::escape(name)
            +"[ \\t]+REG_(?:EXPAND_)?SZ[ \\t]+([^\\r\\n]+)",QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
        return result.exitCode==0?line.match(QString::fromUtf8(result.output)).captured(1).trimmed():QString{};
    };
    const auto path=registered("Path").split(';',QString::SkipEmptyParts);
    const auto windowsBin=windowsEntry(prefix,bin);
    if (registered(value(contract,"environment_root")).compare(windowsEntry(prefix,QFileInfo(bin).absolutePath()),Qt::CaseInsensitive)
            || !std::any_of(path.begin(),path.end(),[&](const QString &part) { return !part.trimmed().compare(windowsBin,Qt::CaseInsensitive); }))
        return failure;
    const auto version=command(wine,entryArguments(prefix,entry,{"--version"}),15000,env,bin);
    const auto reported=QString::fromUtf8(version.output+version.error).trimmed();
    if (version.exitCode!=0 || !reported.startsWith(value(contract,"version_prefix")) || reported.contains('\n'))
        return failure;
    QTemporaryDir work(drivePath(prefix,prefix+"/drive_c/.exeharbor-sdk-XXXXXX"));
    if (!work.isValid())
        return failure;
    const auto script=work.filePath(value(contract,"script"));
    writeFile(script,value(contract,"source").toUtf8());
    const auto variables=contract["environment"].toObject();
    for (auto it=variables.begin();it!=variables.end();++it)
        env.insert(it.key(),it.value().toString());
    const auto test=command(wine,entryArguments(prefix,entry,{windowsEntry(prefix,script)}),45000,env,work.path());
    const auto output=QString::fromUtf8(test.output).trimmed();
    if (test.exitCode!=0 || !test.error.trimmed().isEmpty() || output!=value(contract,"output"))
        return failure;
    // Wine can defer writing the registry hive files until after this check.
    const auto probe=windowProbePath(profile["arch"]=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return failure;
    const auto queried=command(wine,{probe,"--installed-product-registrations"},10000,env);
    if (queried.exitCode!=0)
        return failure;
    const auto names=strings(parseJson(queried.output).toObject()["registrations"].toArray());
    QStringList records;
    for (const auto &name : names)
        if (!name.trimmed().isEmpty())
            records.append(digest(name.trimmed().toCaseFolded().toUtf8()));
    records.removeDuplicates();
    records.sort();
    return {{"mode","console"},{"installed_records",jsonArray(records)},
        {"console_probe",QJsonObject{{"argument",argument},{"evidence","publisher_sdk_script"},
        {"profile",key},{"entry_sha256",profile["entry_sha256"]},{"version",profile["version"]},
        {"output",output},{"registry_environment_verified",true},{"exit_code",0}}}};
}

QJsonObject observeConsole(const QString &entry,QProcessEnvironment env,
                           const QString &verifiedArgument = {},QByteArray *diagnostics = nullptr,
                           const QString &installerSha = {})
{
    const bool script=javaConsoleLauncher(entry);
    if (!script && !isConsoleExecutable(entry))
        return {};
    const auto prefix=env.value("WINEPREFIX");
    env.insert("LC_ALL","C.UTF-8");
    const auto sdk=installerCacheFor(installerSha,"installer-payload");
    const auto sdkProfile=offlineRuntimeCatalog().value(sdk).toObject();
    if (sdkProfile.contains("console_check"))
        return observeOfflineSdk(entry,env,sdk,sdkProfile,verifiedArgument);
    QStringList arguments{"--version","version","--help","/?"};
    const QFileInfo executable(entry);
    const auto bootstrap=installerCacheFor(installerSha,"console-bootstrap-cache");
    const auto profile=offlineRuntimeCatalog().value(bootstrap).toObject();
    std::unique_ptr<QTemporaryDir> bootstrapWork;
    QJsonObject bootstrapReceipt;
    if (!profile.isEmpty() && sha256(entry)==profile["entry_sha256"].toString()) {
        const auto archive=cachedOfflineRuntime(bootstrap);
        if (!archive.isEmpty()) {
            bootstrapWork=std::make_unique<QTemporaryDir>(drivePath(prefix,prefix+"/drive_c/.exeharbor-console-XXXXXX"));
            if (!bootstrapWork->isValid())
                throw Error(QStringLiteral("无法创建离线命令行引导目录。"),1,{{"reason","console_bootstrap_unavailable"}});
            const auto root=userProfilePath(prefix,env,value(profile,"cache_root"));
            prepareBootstrapCache(prefix,archive,bootstrapWork->path(),root,env);
            env.insert("UV_OFFLINE","1");
            bootstrapReceipt={{"profile",bootstrap},{"sha512",profile["sha512"]},{"entry_sha256",profile["entry_sha256"]}};
            arguments=QStringList{"--version"};
        }
    }
    if (!script && executable.fileName().compare("py.exe",Qt::CaseInsensitive)==0
            && (verifiedArgument.isEmpty() || verifiedArgument=="--exeharbor-launcher-probe")) {
        const auto dispatch=observeRegisteredPythonLauncher(entry,env);
        if (!dispatch.isEmpty() || !verifiedArgument.isEmpty()) return dispatch;
    }
    const auto relative=QDir(prefix+"/drive_c").relativeFilePath(entry).toCaseFolded();
    const auto directory=executable.dir().dirName();
    if (directory.startsWith("ExeHarbor-Tool-")) {
        const auto tool=cabinetTool(directory.mid(QStringLiteral("ExeHarbor-Tool-").size()));
        if (!tool.isEmpty() && executable.fileName()==value(tool,"entry"))
            arguments=QStringList{"/?"};
    }
    if (relative=="program files/dotnet/dotnet.exe" || relative=="program files (x86)/dotnet/dotnet.exe")
        arguments.prepend("--list-runtimes");
    if (!verifiedArgument.isEmpty()) {
        if (!arguments.contains(verifiedArgument))
            return {};
        arguments=QStringList{verifiedArgument};
    }
    bool triedDeveloperMode = false;
    for (int idx = 0; idx < arguments.size(); ++idx) {
        const auto arg = arguments.at(idx);
        const auto result=command(wineTool("wine",prefix),entryArguments(prefix,entry,{arg}),
                                  bootstrapReceipt.isEmpty()?15000:75000,env,QFileInfo(entry).absolutePath());
        const auto output=result.output.left(32*1024)+'\n'+result.error.left(8192);
        if (!triedDeveloperMode && launchFailure(output, entry, prefix).value("reason") == "windows_developer_mode_required") {
            triedDeveloperMode = true;
            QStringList regArgs{"reg", "add", R"(HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock)",
                                "/v", "AllowDevelopmentWithoutDevLicense", "/t", "REG_DWORD", "/d", "1", "/f"};
            if (wineRuntimeWow64(prefix) || env.value("WINEARCH") != "win32")
                regArgs.append("/reg:64");
            if (command(wineTool("wine", prefix), regArgs, 10000, env).exitCode == 0) {
                --idx;
                continue;
            }
        }
        if (arg=="--list-runtimes" && result.exitCode==0 && !result.timedOut) {
            const QRegularExpression line(QStringLiteral(
                R"(^((?:Microsoft\.NETCore|Microsoft\.WindowsDesktop|Microsoft\.AspNetCore)\.App) ([0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?) \[([^\]]+)\]$)"));
            QStringList frameworks;
            for (const auto &raw : result.output.left(32768).split('\n')) {
                const auto match=line.match(QString::fromUtf8(raw).trimmed());
                if (!match.hasMatch())
                    continue;
                const auto name=match.captured(1), version=match.captured(2);
                const auto folder=executable.absolutePath()+"/shared/"+name;
                if (windowsEntry(prefix,folder).compare(match.captured(3),Qt::CaseInsensitive)!=0)
                    continue;
                const QFileInfo deps(folder+'/'+version+'/'+name+".deps.json");
                if (deps.isFile() && deps.size()>0 && deps.canonicalFilePath().startsWith(executable.canonicalPath()+'/'))
                    frameworks.append(name+' '+version);
            }
            if (!frameworks.isEmpty()) {
                frameworks.removeDuplicates();
                frameworks.sort();
                return {{"mode","console"},{"console_probe",QJsonObject{{"argument",arg},{"evidence","runtime_inventory"},
                      {"frameworks",jsonArray(frameworks)},{"exit_code",0}}}};
            }
            continue;
        }
        if (script) {
            const auto message=output.toLower();
            if (message.contains("your environment variables to see if") && message.contains("java.exe"))
                return {{"reason","windows_java_runtime_missing"}};
            if (!message.contains(executable.completeBaseName().toLower().toUtf8())) continue;
        }
        const auto type=consoleProbeOutput(arg,output);
        const bool helpNonZeroOk = (arg == "--help" || arg == "/?")
            && (result.exitCode == 1 || result.exitCode == 2)
            && type == "help"
            && launchFailure(output, entry, prefix).isEmpty()
            && !output.toLower().contains("license has expired")
            && !output.toLower().contains("not enabled");
        if (!result.timedOut && (result.exitCode==0 || helpNonZeroOk) && !type.isEmpty() && !startupError(output)) {
            QJsonObject probe{{"argument",arg},{"evidence",type},{"exit_code",result.exitCode}};
            if (!bootstrapReceipt.isEmpty()) {
                if (arg!="--version" || QString::fromUtf8(result.output).trimmed()!=profile["version_output"].toString())
                    throw Error(QStringLiteral("离线引导后的产品版本与发行记录不符。"),1,{{"reason","console_bootstrap_version_mismatch"}});
                probe["offline_bootstrap"]=bootstrapReceipt;
            }
            return {{"mode","console"},{"console_probe",probe}};
        }
        // Some publishers deliberately use a nonzero status for an exact version query.
        if (arg=="--version" && !result.timedOut && result.exitCode>0 && result.error.trimmed().isEmpty() && type=="version") {
            const auto &contracts=consoleContracts();
            for (auto it=contracts.begin();it!=contracts.end();++it) {
                const auto contract=it.value().toObject();
                if (value(contract,"entry").compare(executable.fileName(),Qt::CaseInsensitive)!=0
                        || contract["output"]!=QString::fromUtf8(result.output).trimmed() || contract["exit_code"]!=result.exitCode
                        || contract["argument"]!=arg || sha256(entry)!=it.key()) continue;
                return {{"mode","console"},{"console_probe",QJsonObject{{"argument",arg},{"evidence","publisher_version"},
                    {"entry_sha256",it.key()},{"output",contract["output"]},{"exit_code",result.exitCode}}}};
            }
        }
        if (diagnostics)
            *diagnostics+=QStringLiteral("Console verification %1 exit=%2 timeout=%3\n")
                .arg(arg).arg(result.exitCode).arg(result.timedOut?1:0).toUtf8()+output.left(1600)+'\n';
    }
    return {};
}

void verifyInstalledWindow(const Paths &paths, const QString &entry, const QString &title,
                           const QString &prefix, const QString &arch)
{
    const auto env=wineEnv(prefix,arch);
    if (visibleApplicationWindow(entry,title,env,true))
        return;
    detached(paths,wineTool("wine",prefix),entryArguments(prefix,entry),"launch.log",env,QFileInfo(entry).absolutePath());
    QElapsedTimer wait;
    wait.start();
    while (wait.elapsed()<45000) {
        if (visibleApplicationWindow(entry,title,env,true))
            return;
        QThread::msleep(250);
    }
    throw Error(QStringLiteral("正式安装后未在目标 Wine 前缀观察到「%1」。请查看审计和 launch.log。")
        .arg(title));
}

QJsonObject publisherBrowser(const Paths &paths,const QString &package,const QString &entry,
                             const QString &prefix,const QString &arch,int timeoutMs,bool render=true)
{
    const auto contract=browserContract(package,entry,prefix);
    if (contract.isEmpty())
        return {};
    auto evidence=observeBrowserReadiness(contract,entry,[&] {
        detached(paths,wineTool("wine",prefix),entryArguments(prefix,entry),"launch.log",
                 wineEnv(prefix,arch),QFileInfo(entry).absolutePath());
    },timeoutMs,render);
    if (evidence["window_observed"]==true)
        evidence["installed_records"]=jsonArray(installationRecords(prefix));
    return evidence;
}

QJsonObject verifyDetectedWindow(const Paths &paths,const QString &entry,const QString &prefix,
                                 const QString &arch,const QString &mode,bool reuseRunning=false,
                                 const QString &expectedTitle = {},const QString &packageSha = {},
                                 const QJsonObject &recipe = {},int timeoutMs = 45000)
{
    QTemporaryFile log(paths.logs()+"/formal-startup-XXXXXX");
    if (!log.open())
        throw Error(QStringLiteral("无法创建正式启动日志。"));
    auto env=wineEnv(prefix,arch);
    const bool managed=isManagedExecutable(entry);
    const bool traceDirectWrite=!managed && referencesDirectWrite(entry);
    const bool managedEventLog=managed || declaresDesktopDotnet(entry,prefix);
    QString debug=managedEventLog?"-all,err+module,err+mscoree,err+eventlog":"-all,err+module,err+mscoree";
    if (traceDirectWrite)
        debug+=",trace+dwrite,trace+seh";
    env.insert("WINEDEBUG",debug);
    applyRecipeToEnvironment(env,recipe);
    applyRecipeWebView2Policy(prefix,entry,env,recipe);
    if (missingJavaGuiRuntime(entry,arch,env))
        throw Error(QStringLiteral("产品图形启动脚本需要 Windows Java 运行时。"),1,{{"reason","windows_java_runtime_missing"}});
    const bool alreadyVisible=reuseRunning && running(prefix,arch)
        && !inspectReadiness(entry,arch,env)["windows"].toArray().isEmpty();
    auto launchArgs=entryArguments(prefix,entry);
    applyRecipeToEntryArguments(launchArgs,recipe);
    if (!alreadyVisible)
        detached(paths,wineTool("wine",prefix),launchArgs,QFileInfo(log.fileName()).fileName(),
                 env,QFileInfo(entry).absolutePath());
    QElapsedTimer wait;
    wait.start();
    QJsonObject evidence;
    WindowObservation observation;
    ReadinessActions actions{packageSha,{},{}};
    while (wait.elapsed()<timeoutMs) {
        evidence=inspectReadiness(entry,arch,env,&actions);
        observation.observe(evidence,wait.elapsed());
        const auto output=startupLogSample(log);
        auto failure=launchFailure(output,entry,prefix);
        refineDirectWriteFailure(failure,log,traceDirectWrite);
        if (!failure.isEmpty() || evidence["reason"]=="application_error_window" || evidence["reason"]=="managed_entry_framework_required" || evidence["reason"]=="webview2_runtime_missing" || evidence["reason"]=="first_run_executable_required") {
            if (failure.isEmpty()) {
                failure.insert("reason",evidence["reason"]);
                if (evidence.contains("required_executable")) failure.insert("required_executable",evidence["required_executable"]);
                if (evidence.contains("installer_log_evidence"))
                    failure.insert("installer_log_evidence",evidence["installer_log_evidence"]);
                if (evidence["startup_connection_dialog"]==true)
                    failure["startup_connection_dialog"]=true;
                if (!actions.selectedData.isEmpty()) failure["selected_startup_data"]=actions.selectedData;
            }
            appendLog(paths,"launch.log",output);
            QString message=QStringLiteral("正式启动失败（%1）。请检查 launch.log。").arg(value(failure,"reason"));
            if (failure["reason"]=="windows_developer_mode_required")
                message=QStringLiteral("程序报告需要 Windows 开发者模式，启动未通过。");
            if (failure["reason"]=="dotnet_host_missing") {
                const auto host=failure["dotnet_host"].toObject();
                message=QStringLiteral("程序找不到 .NET 宿主，架构 %1，宿主版本 %2。").arg(value(host,"arch"),value(host,"version"));
            }
            throw Error(message,1,failure);
        }
        if (evidence["reason"]=="first_run_vault_creation")
            throw Error(QStringLiteral("程序等待用户创建本地密码库，尚未到达登录或解锁界面。"),1,{{"reason",evidence["reason"]}});
        const auto observed=value(evidence,"mode");
        const bool titleMatches=expectedTitle.isEmpty() || evidence["window"].toObject()["title"]==expectedTitle;
        if (titleMatches && !observed.isEmpty() && (observed==mode || mode.isEmpty())
                && observation.stable(evidence,wait.elapsed())) {
            appendLog(paths,"launch.log",output);
            const auto jar=javaGuiJar(entry);
            if (!jar.isEmpty()) evidence["java_jar_sha256"]=sha256(jar);
            if (!actions.selectedData.isEmpty()) evidence["selected_startup_data"]=actions.selectedData;
            if (actions.guideComplete) evidence["reviewed_startup_guide_steps"]=actions.guideSteps;
            return evidence;
        }
        QThread::msleep(350);
    }
    appendLog(paths,"launch.log",startupLogSample(log));
    if (observation.permitsBackground(wait.elapsed(),actions) && expectedTitle.isEmpty() && (mode.isEmpty() || mode=="background")) {
        auto background=inspectBackground(entry,arch,env);
        if (backgroundProof(background) && (!actions.guideComplete || background["registration"]=="tray")) {
            if (actions.guideComplete) background["reviewed_startup_guide_steps"]=actions.guideSteps;
            return background;
        }
        if (background["reason"]=="service_not_running")
            throw Error(QStringLiteral("服务 %1 已注册，但未持续运行。").arg(value(background,"service")),1,background);
    }
    if (evidence["reason"]=="product_activation_required")
        throw Error(QStringLiteral("正式启动停在产品注册或激活页。"),1,{{"reason",evidence["reason"]}});
    if (evidence["reason"]=="introductory_window_only")
        throw Error(QStringLiteral("正式启动只看到欢迎、声明或等待页面。"),1,{{"reason",evidence["reason"]}});
    if (evidence["reason"]=="blank_window")
        throw Error(QStringLiteral("正式启动后应用持续白屏，安装未通过验收。"),1,{{"reason","blank_window"}});
    auto reason=value(evidence,"reason");
    if (reason=="interactive_installer_window" && isSha(packageSha))
        reason=startupSetupReason(reason,packageSha,sha256(entry));
    if (reason=="first_run_input_required")
        throw Error(QStringLiteral("程序首次运行等待用户填写本地设置，尚未完成启动验收。"),1,
                    {{"reason",reason},{"window_observations",observation.counts}});
    if (reason=="first_run_review_required")
        throw Error(QStringLiteral("已安装程序仍停在首启设置或确认页面，尚未达到要求的验收状态。"),1,
                    {{"reason",reason},{"window_observations",observation.counts}});
    if (!expectedTitle.isEmpty())
        throw Error(QStringLiteral("正式启动未验证目标窗口「%1」。请查看 launch.log。").arg(expectedTitle),1,{{"reason","window_title_mismatch"}});
    if (reason.isEmpty())
        reason=mode=="login"?QStringLiteral("login_controls_unverified"):QStringLiteral("window_timeout");
    throw Error((mode=="login" || reason=="login_controls_unverified")?QStringLiteral("正式启动未验证登录所需的输入控件。"):
                              QStringLiteral("正式启动未验证应用主窗口。"),1,{{"reason",reason},{"window_observations",observation.counts}});
}

QJsonArray reviewDependencies(const QJsonArray &items, const QString &arch)
{
    if (items.size() > 32)
        throw Error(QStringLiteral("本地依赖最多 32 项。"));
    QSet<QString> seen;
    QJsonArray result;
    for (const auto &item : items) {
        const auto supplied = item.toObject();
        auto dep = inspectDependency(value(supplied,"path"));
        if (value(dep,"sha256") != value(supplied,"sha256"))
            throw Error(QStringLiteral("依赖文件在确认后已发生变化。"));
        const auto args = supplied.value("args").toArray();
        if ((supplied.contains("args") && !supplied.value("args").isArray()) || args.size() > 64)
            throw Error(QStringLiteral("依赖安装参数无效。"));
        for (const auto &arg : args) {
            const auto text = arg.toString();
            if (text.isEmpty() || text.size() > 4096 || std::any_of(text.begin(),text.end(),[](QChar ch) {
                    return ch.unicode() < 32;
                }))
                throw Error(QStringLiteral("依赖安装参数无效。"));
        }
        const auto kind = value(dep, "kind");
        const auto actual = value(dep, "arch");
        if ((kind == "dll" && (actual != arch || !args.isEmpty())) || (actual == "x64" && arch == "x86"))
            throw Error(QStringLiteral("依赖架构与目标容器不兼容。"));
        const auto key = kind == "dll" ? value(dep, "name").toCaseFolded() : value(dep, "sha256");
        if (seen.contains(key))
            throw Error(QStringLiteral("依赖文件重复或 DLL 同名。"));
        seen.insert(key);
        dep.insert("args", args);
        dep.insert("interactive", kind != "dll" && args.isEmpty());
        result.append(dep);
    }
    return result;
}

void verifiedCopy(const QString &source, const QString &target, const QString &hash)
{
    makeDirectory(QFileInfo(target).absolutePath());
    QFile input(source);
    QSaveFile output(target);
    if (!input.open(QIODevice::ReadOnly) || !output.open(QIODevice::WriteOnly))
        throw Error(QStringLiteral("无法复制制品。"));
    QCryptographicHash digest(QCryptographicHash::Sha256);
    while (!input.atEnd()) {
        const auto chunk = input.read(1024*1024);
        if (chunk.isEmpty() || output.write(chunk) != chunk.size())
            throw Error(QStringLiteral("复制制品失败。"));
        digest.addData(chunk);
    }
    if (QString::fromLatin1(digest.result().toHex()) != hash || !output.commit())
        throw Error(QStringLiteral("制品复制或 SHA-256 校验失败。"));
}

QString cachedDependency(const Paths &paths, const QJsonObject &dep)
{
    return paths.root + "/dep_artifacts/" + value(dep, "sha256") + '.' + value(dep, "kind");
}

void cacheDependencies(Database &db, const Paths &paths, const QJsonArray &items)
{
    const auto store = paths.root + "/dep_artifacts";
    if (QFileInfo(store).isSymLink())
        throw Error(QStringLiteral("本地制品目录不能是符号链接。"));
    for (const auto &entry : items) {
        const auto dep = entry.toObject();
        const auto cache = cachedDependency(paths, dep);
        const FileLock lock(cache + ".lock");
        const auto hash = value(dep,"sha256");
        if (QFileInfo(cache).isSymLink() || !QFileInfo(cache).isFile() || sha256(cache) != hash)
            verifiedCopy(value(dep,"path"), cache, hash);
        db.query("INSERT INTO dep_artifacts(sha256,name,kind,arch,size,local_path,created_at) VALUES(?,?,?,?,?,?,?) "
                 "ON CONFLICT(sha256) DO UPDATE SET local_path=excluded.local_path",
                 {hash,field(dep,"name"),field(dep,"kind"),field(dep,"arch"),field(dep,"size"),cache,now()});
    }
}

QJsonArray applyDependencies(Database &db, const Paths &paths, const QString &prefix, const QJsonObject &plan,
                              const QJsonArray &items, const QString &phase, int timeout,
                              const QString &entry = {}, qint64 containerId = 0)
{
    QJsonArray results;
    const auto app = value(plan,"appid");
    for (const auto &item : items) {
        const auto dep = item.toObject();
        const auto kind = value(dep,"kind");
        if ((kind == "dll") != !entry.isEmpty())
            continue;
        auto report = dep;
        report.insert("origin","user");
        report.insert("provider","local");
        report.insert("phase",phase);
        report.insert("prefix",prefix);
        report.insert("container_id",containerId ? QJsonValue(containerId) : QJsonValue(QJsonValue::Null));
        try {
            const auto cached = cachedDependency(paths, dep);
            const auto hash = value(dep,"sha256");
            if (QFileInfo(cached).isSymLink() || sha256(cached) != hash)
                throw Error(QStringLiteral("缓存依赖摘要不符。"));
            if (kind == "dll") {
                const auto folder = QFileInfo(drivePath(prefix, entry)).absolutePath();
                const auto name = value(dep,"name");
                auto target = folder + '/' + name;
                bool found = false;
                const auto files = QDir(folder).entryInfoList(QDir::Files | QDir::Hidden | QDir::NoDotAndDotDot);
                for (const auto &file : files) {
                    if (file.fileName().compare(name,Qt::CaseInsensitive) != 0)
                        continue;
                    if (found || file.isSymLink() || sha256(file.filePath()) != hash)
                        throw Error(QStringLiteral("应用目录已有同名 DLL。"));
                    found = true;
                    target = file.filePath();
                }
                if (!found) {
                    QTemporaryDir transaction(folder + "/.dep-XXXXXX");
                    if (!transaction.isValid())
                        throw Error(QStringLiteral("无法暂存 DLL。"));
                    const auto temporary = transaction.filePath("library");
                    verifiedCopy(cached, temporary, hash);
                    if (::link(QFile::encodeName(temporary), QFile::encodeName(target)) != 0)
                        throw Error(QStringLiteral("无法发布 DLL，目标可能已经存在。"));
                }
                report.insert("status", found ? "reused" : "copied");
                report.insert("destination", target);
            } else {
                const auto result = runInstaller(paths,prefix,archFor(plan),cached,kind,strings(dep["args"].toArray()),timeout);
                report.insert("exit_code",result.process.exitCode);
                if (result.nativeExit>=0)
                    report["installer_native_exit_code"]=result.nativeExit;
                if (result.needsRestart()) {
                    finishInstallerRestart(paths,prefix,archFor(plan),result);
                    report["installer_restart"]="completed";
                } else {
                    failInstaller(result.process,result.nativeExit);
                }
                report.insert("status","installed");
            }
        } catch (const Error &error) {
            report.insert("status","failed");
            report.insert("error",QString::fromUtf8(error.what()));
            db.audit("deps.custom.install",app,report,"failed");
            throw;
        }
        db.audit("deps.custom.install",app,report);
        results.append(report);
    }
    return results;
}

QJsonObject cachedPlan(QJsonObject stored, const QString &path)
{
    auto plan = parseJson(value(stored,"plan_json").toUtf8()).toObject();
    plan.insert("source_exe",path);
    plan.insert("_plan_id",stored["id"]);
    plan.insert("_created_at",stored["created_at"]);
    plan.insert("_source",stored["source"]);
    return plan;
}

QJsonObject outcome(const QString &status, const QJsonObject &app, const QJsonObject &plan,
                    const QString &prefix, bool launched, const QJsonArray &notes = {},
                    const QJsonObject &trial = {}, const QJsonObject &deps = {})
{
    return {{"status",status},{"appid",app["appid"]},{"name",app["name"]},{"plan",plan},
        {"entry",value(app,"entry")},{"desktop_file",value(app,"desktop_file")},{"container_path",prefix},
        {"launched",launched},{"notes",notes},
        {"preinstall",trial.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(trial)},
        {"deps",deps.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(deps)}};
}

QJsonArray processes(const QString &prefix, const QString &arch)
{
    if (!running(prefix,arch))
        return {};
    const auto output = checkedCommand(wineTool("wine",prefix),{R"(C:\windows\system32\tasklist.exe)","/FO","CSV","/NH"},15000,
                                       wineEnv(prefix,arch));
    QJsonArray result;
    const QRegularExpression row(QStringLiteral("^\"((?:\"\"|[^\"])*)\",\"?([0-9]+)\"?(?:,|$)"));
    for (const auto &line : output.split('\n')) {
        const auto match = row.match(line.trimmed());
        if (match.hasMatch() && match.captured(2).toInt() > 0)
            result.append(QJsonObject{{"name",match.captured(1).replace("\"\"","\"")},{"pid",match.captured(2).toInt()}});
    }
    return result;
}

QJsonObject findApp(Database &db, const QString &key, bool exact)
{
    const auto app = db.one("SELECT * FROM apps WHERE appid=?",{key});
    if (!app.isEmpty() || exact)
        return app;
    const auto matches = db.all("SELECT * FROM apps WHERE name=? COLLATE NOCASE OR instr(lower(appid),lower(?))=1 "
                                "ORDER BY id LIMIT 2",{key,key});
    return matches.size()==1 ? matches.first().toObject() : QJsonObject{};
}

}

QString wineVersion()
{
    const auto version = command(wineTool("wine"),{"--version"},15000);
    return version.exitCode == 0 ? QString::fromUtf8(version.output).trimmed() : QString{};
}

static bool isGenericInstallerShell(const QString &installer)
{
    static const QSet<QString> shells{
        "nsis", "inno", "inno-vscode", "wix", "burn", "squirrel", "7z-sfx", "sfx-wrapper",
        "mozilla-sfx", "winrar-sfx", "msi", "autohotkey-setup", "bandizip-setup", "sumatrapdf-installer", "omaha"
    };
    return shells.contains(installer.trimmed().toLower());
}

QString requirementSignature(const QJsonObject &plan)
{
    const auto imports = plan["imports"].toArray();
    const auto delayed = plan["delay_imports"].toArray();
    if (plan["installer"]=="portable-python-sfx" || !plan["delay_imports"].isArray() || (imports.isEmpty() && delayed.isEmpty()))
        return {};
    auto family=value(plan,"installer");
    if (family=="manifest-exe") {
        family=value(plan,"detected_installer");
        if (family.isEmpty() || family=="none" || family=="sfx-wrapper" || family=="7z-sfx")
            return {};
    }
    QJsonObject requirement{{"version",1},{"arch",plan["arch"]},{"kind",plan["kind"]},
        {"win_version",plan["win_version"]},{"installer",family},{"framework",plan["framework"]},
        {"imports",imports},{"delay_imports",delayed}};
    if (plan["application_windows"].isObject())
        requirement["application_windows"]=plan["application_windows"];
    return digest(requirement);
}

bool matchesApplicationWindows(const QString &entry,const QJsonObject &profile)
{
    return QFileInfo(entry).fileName().compare(value(profile,"entry"),Qt::CaseInsensitive)==0
        && sha256(entry)==value(profile,"entry_sha256");
}

void applyApplicationWindows(const QString &prefix,const QString &arch,const QJsonObject &profile)
{
    const auto key=QStringLiteral("HKCU\\Software\\Wine\\AppDefaults\\")+value(profile,"entry");
    const auto version=value(profile,"version");
    const auto wine=wineTool("wine",prefix);
    const auto env=wineEnv(prefix,arch);
    const QStringList query{"reg","query",key,"/v","Version"};
    auto current=command(wine,query,10000,env);
    if (current.exitCode==1 && !current.timedOut) {
        // Omitting /f protects an existing value even if a separate Wine tool created it after the query.
        checkedCommand(wine,{"reg","add",key,"/v","Version","/t","REG_SZ","/d",version},10000,env);
        current=command(wine,query,10000,env);
    }
    static const QRegularExpression row(
        R"(^[ \t]+Version[ \t]+REG_SZ[ \t]+([^\r\n]+)\r?$)",
        QRegularExpression::CaseInsensitiveOption|QRegularExpression::MultilineOption);
    const auto verified=row.match(QString::fromUtf8(current.output)).captured(1).trimmed();
    if (current.timedOut || current.exitCode!=0 || verified.compare(version,Qt::CaseInsensitive)!=0)
        throw Error(QStringLiteral("无法核实应用级 Windows 版本，保留已有的 Wine 设置。"),1,
                    {{"reason","application_windows_version_conflict"}});
}

QJsonObject performTrial(const Paths &paths, const QString &file, const QJsonObject &plan,
                         const QStringList &verbs, const TrialTimeouts &limits, Database *db,
                         const QJsonArray &custom, const QString &expectedWindow, bool acceptInstallerLicense)
{
    makeDirectory(paths.cache + "/preinstall");
    QTemporaryDir workspace(paths.cache + "/preinstall/trial-XXXXXX");
    if (!workspace.isValid())
        throw Error(QStringLiteral("无法创建试装前缀。"));
    const auto prefix = workspace.path();
    const auto arch = archFor(plan);
    const auto env = wineEnv(prefix,arch);
    const auto activeRecipe = !limits.recipe.isEmpty() ? limits.recipe : plan["recipe"].toObject();
    auto effectivePlan = plan;
    if (!activeRecipe.isEmpty())
        effectivePlan["recipe"] = activeRecipe;
    const auto installer = value(plan,"installer");
    if (plan["truncated_installer"].toBool()) {
        const double actualMb = plan["size"].toDouble() / (1024.0 * 1024.0);
        const double expectedMb = plan["expected_size"].toDouble() / (1024.0 * 1024.0);
        throw Error(QStringLiteral("安装文件下载不完整或已截断（实际 %1 MB，预期 %2 MB），请重新下载完整安装包。")
            .arg(actualMb, 0, 'f', 1).arg(expectedMb, 0, 'f', 1),
            1, {{"reason", "corrupted_or_truncated_installer"},
                {"actual_size", plan["size"]}, {"expected_size", plan["expected_size"]}});
    }
    const auto logFamily=installerRunLogFamily(installer,value(plan,"sha256"),prefix,arch);
    QElapsedTimer timer;
    timer.start();
    QJsonObject result{{"status","failed"},{"exit_code",-1},{"log_tail",QString{}},
                       {"diff",QJsonObject{}},{"runtime_dlls",QJsonArray{}},{"installer_execution","not_run"}};
    if (!activeRecipe.isEmpty())
        result["recipe"] = activeRecipe;
    QString trialPhase="prefix_setup";
    try {
        auto required=verbs;
        QMap<QString,QString> before;
        QMap<QString,QString> beforeRegistry;
        QStringList beforeRecords;
        CommandResult execution;
        bool webViewDnsFailure=false;
        bool windowsRejected=false;
        QJsonObject burnFailure;
        QJsonObject childMsiFailure;
        QTemporaryFile installerLog(prefix+"/drive_c/windows/temp/exeharbor-XXXXXX.log");
        const bool portable=plan["kind"]=="executable" && (installer=="none" || installer=="pyinstaller");
        const auto installerSha = value(plan,"sha256");
        const auto copied = portable ? portableDestination(prefix,plan,file,true) : QString{};
        const bool snapshotReused = limits.reuseSnapshot && !limits.snapshotPath.isEmpty()
            && restorePrefixSnapshot(limits.snapshotPath, prefix, installerSha, copied, before, beforeRegistry, beforeRecords);
        if (snapshotReused) {
            result["snapshot_reused"] = true;
            result["runtime_verbs"] = jsonArray(required);
            result["installer_execution"] = "snapshot_reused";
            execution.exitCode = 0;
        } else {
        initialize(prefix,arch,value(plan,"win_version"));
        trialPhase="runtime_setup";
        if (installer=="msi") {
            // MSI 的 LaunchConditions 可能要求 Windows PowerShell 或 VC 运行库，试装前先按条件补齐依赖。
            const auto wine=wineTool("wine",prefix);
            const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
            const auto path=command(wine,{"winepath.exe","-w",file},5000,env);
            if (!probe.isEmpty() && path.exitCode==0 && !path.output.trimmed().isEmpty()) {
                const auto report=command(wine,{probe,"--msi-launch-conditions",QString::fromUtf8(path.output).trimmed()},5000,env);
                if (report.exitCode==0) {
                    const auto components=requiredMsiComponents(
                        parseJson(report.output).toObject()["conditions"].toArray());
                    const auto cache=winetricksCache();
                    if (components.contains(PowerShellRuntime) && !required.contains(PowerShellRuntime))
                        required.append(PowerShellRuntime);
                    if (components.contains("vcruntime") && !required.contains("vcrun2022")) {
                        const QFileInfo folder(cache+'/'+runtimeCacheSubdirectory("vcrun2022"));
                        if (!cache.isEmpty() && !folder.isSymLink() && folder.isDir()
                                && !QDir(folder.filePath()).entryList(QDir::Files|QDir::Readable|QDir::NoSymLinks).isEmpty())
                            required.append("vcrun2022");
                    }
                }
            }
        }
        installVerbs(paths,prefix,arch,required,limits.runtimeSeconds,value(plan,"win_version"),value(plan,"sha256"));
        result["runtime_verbs"]=jsonArray(required);
        before = snapshot(prefix);
        beforeRegistry = registry(prefix);
        beforeRecords=detectsWindow(expectedWindow)?installationRecords(prefix):QStringList{};
        if (db)
            applyDependencies(*db,paths,prefix,plan,custom,"trial",limits.runtimeSeconds);
        const auto entries = custom.isEmpty() ? QMap<QString,QString>{} : snapshot(prefix);
        trialPhase="installer_failed";
        if (portable) {
            verifiedCopy(file,copied,value(plan,"sha256"));
            execution.exitCode=0;
            result["installer_execution"]="not_applicable";
        } else {
            QString diagnostic;
            if (!logFamily.isEmpty() && installerLog.open()) {
                diagnostic=installerLog.fileName();
                installerLog.close();
            }
            const bool autoWizard = activeRecipe["auto_wizard"].toBool();
            auto runArgs = installerArguments(plan);
            applyRecipeToInstallerArguments(runArgs, activeRecipe);
            if (plan["nsis_crc_mismatch"] == true)
                result["nsis_crc_mismatch"] = true;
            if (plan["pe_checksum_mismatch"] == true)
                result["pe_checksum_mismatch"] = true;
            auto run=runInstaller(paths,prefix,arch,file,installer,runArgs,limits.installerSeconds,
                                  true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"));
            if (!run.process.timedOut && run.process.exitCode!=0 && installer=="nsis" && !autoWizard) {
                const int code = run.nativeExit >= 0 ? run.nativeExit : run.process.exitCode;
                const bool hasScope = std::any_of(runArgs.cbegin(), runArgs.cend(), [](const QString &a) {
                    return a.compare(QStringLiteral("/allusers"), Qt::CaseInsensitive) == 0
                        || a.compare(QStringLiteral("/currentuser"), Qt::CaseInsensitive) == 0;
                });
                if (code == 36 && !hasScope) {
                    auto retryArgs = runArgs;
                    retryArgs.append(QStringLiteral("/allusers"));
                    run=runInstaller(paths,prefix,arch,file,installer,retryArgs,limits.installerSeconds,
                                     true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"));
                }
            }
            if (!run.process.timedOut && run.process.exitCode!=0 && logFamily=="inno" && !autoWizard) {
                const auto rawLog = readInstallerLog(diagnostic, logFamily);
                const auto logText = decodeAutoText(rawLog);
                const bool hasLang = std::any_of(runArgs.cbegin(), runArgs.cend(), [](const QString &a) {
                    return a.startsWith(QStringLiteral("/LANG="), Qt::CaseInsensitive);
                });
                if (!hasLang && logText.contains(QStringLiteral("Unknown custom message name"), Qt::CaseInsensitive)) {
                    auto retryArgs = runArgs;
                    retryArgs.append(QStringLiteral("/LANG=english"));
                    run=runInstaller(paths,prefix,arch,file,installer,retryArgs,limits.installerSeconds,
                                     true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"));
                }
            }
            if (!run.process.timedOut && run.process.exitCode!=0 && installer=="msi" && !autoWizard) {
                const int code = run.nativeExit >= 0 ? run.nativeExit : run.process.exitCode;
                const auto rawLog = readInstallerLog(diagnostic, logFamily);
                const QString combinedOutput = QString::fromUtf8(run.process.output + '\n' + run.process.error)
                    + QLatin1Char('\n') + decodeAutoText(rawLog);
                const bool hasAddLocal = std::any_of(runArgs.cbegin(), runArgs.cend(), [](const QString &a) {
                    return a.startsWith(QStringLiteral("ADDLOCAL="), Qt::CaseInsensitive);
                });
                if ((code == 1603 || code == 67) && !hasAddLocal
                        && combinedOutput.contains(QStringLiteral("Node.js website.url"), Qt::CaseInsensitive)) {
                    auto retryArgs = runArgs;
                    retryArgs.append(QStringLiteral("ADDLOCAL=NodeRuntime,npm"));
                    run=runInstaller(paths,prefix,arch,file,installer,retryArgs,limits.installerSeconds,
                                     true,autoWizard,diagnostic,acceptInstallerLicense,value(plan,"sha256"),{},value(plan,"win_version"));
                }
            }
            if (!run.installerPayload.isEmpty()) result["installer_payload"]=run.installerPayload;
            if (!run.bootstrapEvidence.isEmpty()) result["bootstrap_environment"]=run.bootstrapEvidence;
            if (!run.runtimeFile.isEmpty()) result["runtime_file_repair"]=run.runtimeFile;
            if (run.nativeExit>=0)
                result["installer_native_exit_code"]=run.nativeExit;
            webViewDnsFailure=run.webViewDnsFailure;
            windowsRejected=run.windowsRejected;
            burnFailure=run.burnFailure;
            childMsiFailure=run.childMsiFailure;
            execution=std::move(run.process);
            result["exit_code"]=execution.exitCode;
            result["installer_execution"]=execution.timedOut?"timeout":execution.exitCode==0?"exited_zero":"error";
            if (run.needsRestart()) {
                trialPhase="installer_restart_failed";
                result["installer_execution"]="restart_pending";
                finishInstallerRestart(paths,prefix,arch,run);
                result["installer_execution"]="restart_completed";
                trialPhase="installer_failed";
            }
        }
        const bool installedNow=!execution.timedOut
            && (execution.exitCode==0 || result["installer_execution"]=="restart_completed");
        if (installedNow && db && !custom.isEmpty()) {
            const auto entry = findEntry(prefix,plan,&entries);
            if (!entry.isEmpty())
                applyDependencies(*db,paths,prefix,plan,custom,"trial",limits.runtimeSeconds,entry);
        }
        if (installedNow && !limits.snapshotPath.isEmpty() && (limits.reuseSnapshot || !healthy(limits.snapshotPath))) {
            command(wineTool("wineserver",prefix),{"-w"},30000,env);
            if (savePrefixSnapshot(prefix,limits.snapshotPath,installerSha,before,beforeRegistry,beforeRecords))
                result["snapshot_saved"]=true;
        }
        }
        const bool installCompleted=snapshotReused || (!execution.timedOut
            && (execution.exitCode==0 || result["installer_execution"]=="restart_completed"));
        if (installCompleted && !expectedWindow.isEmpty()) {
            trialPhase="launch_unavailable";
            const auto component=(expectedWindow==DetectWindow || expectedWindow==DetectComponent)
                ?inspectInstallerComponent(file,installer,arch,env,value(plan,"sha256"),
                    installer=="wix"?readInstallerLog(installerLog.fileName(),{}):QByteArray{}):QJsonObject{};
            auto entries=(componentProof(component) || component.contains("reason"))?QStringList{}:portable?QStringList{copied}
                :waitForInstalledEntries(prefix,plan,&before,expectedWindow==DetectService);
            const auto applicationWindows=installerApplicationWindows(value(plan,"sha256"));
            if (!applicationWindows.isEmpty()) {
                removeMatching(entries, [&](const QString &entry) { return !matchesApplicationWindows(entry,applicationWindows); });
                if (!entries.isEmpty()) {
                    applyApplicationWindows(prefix,arch,applicationWindows);
                    result["application_windows"]=applicationWindows;
                }
            }
            if (componentProof(component)) {
                for (auto it=component.constBegin();it!=component.constEnd();++it)
                    result.insert(it.key(),it.value());
            } else if (expectedWindow==DetectComponent || entries.isEmpty()) {
                result["reason"]=expectedWindow==DetectComponent?"component_evidence_missing":"no_program_entry";
                if (component.isEmpty() && (expectedWindow==DetectWindow || expectedWindow==DetectComponent)) {
                    const auto host=obsModuleEvidence(paths,prefix,before,value(plan,"sha256"),env);
                    for (auto it=host.begin();it!=host.end();++it) result[it.key()]=it.value();
                }
                for (auto it=component.constBegin();it!=component.constEnd();++it)
                    result[it.key()]=it.value();
                result["failure_stage"]="entry";
            } else {
                QJsonObject observation;
                QJsonArray attempts;
                for (qsizetype index=0;index<entries.size();++index) {
                    const auto &entry=entries[index];
                    const auto relative=QDir(prefix).relativeFilePath(entry);
                    const auto entrySha=sha256(entry);
                    if (expectedWindow==DetectWindow) {
                        observation=publisherBrowser(paths,value(plan,"sha256"),entry,prefix,arch,limits.startupMilliseconds);
                        if (observation.isEmpty())
                            observation=observeConsole(entry,env,installer=="portable-python-sfx"?QStringLiteral("--version"):QString{},
                                                       nullptr,value(plan,"sha256"));
                    } else {
                        observation={};
                    }
                    if (expectedWindow==DetectService) {
                        observation=inspectBackground(entry,arch,env,true);
                        if (!targetProof(DetectService,observation) && !observation.contains("reason"))
                            observation["reason"]="service_evidence_missing";
                    } else if (observation.isEmpty())
                        observation=observeTrialWindow(entry,expectedWindow,arch,env,
                            index==0?limits.startupMilliseconds:limits.startupMilliseconds-8000,value(plan,"sha256"),
                            required.contains("wine-mono"),effectivePlan,before);
                    if (!portable && observation["reason"]=="interactive_installer_window")
                        observation["reason"]=startupSetupReason(value(observation,"reason"),value(plan,"sha256"),entrySha);
                    observation["attempted_entry"]=relative;
                    if (isManagedExecutable(entry))
                        observation["entry_managed"]=true;
                    const auto entryFontProfile = detectRequiredFonts(entry);
                    auto mergedFonts = strings(plan["required_fonts"].toArray());
                    for (const auto &f : strings(entryFontProfile["required_fonts"].toArray()))
                        if (!mergedFonts.contains(f))
                            mergedFonts.append(f);
                    mergedFonts.sort();
                    if (!mergedFonts.isEmpty())
                        observation["required_fonts"] = jsonArray(mergedFonts);
                    if (!entryFontProfile.isEmpty())
                        observation["entry_font_profile"] = entryFontProfile;
                    if (observation["reason"]=="missing_font_family" && !observation.contains("font_runtime_hints")) {
                        auto hints = fontRuntimeHints(entry);
                        for (const auto &h : strings(entryFontProfile["runtime_hints"].toArray()))
                            if (!hints.contains(h))
                                hints.append(h);
                        observation["font_runtime_hints"]=jsonArray(hints);
                    }
                    attempts.append(QJsonObject{{"entry",relative},{"reason",observation["reason"]},
                        {"window_observed",observation["window_observed"]},{"mode",observation["mode"]}});
                    if (observation["window_observed"]==true || consoleProof(observation) || backgroundProof(observation)) {
                        const auto profile="drive_c/users/"+env.value("USER")+'/';
                        observation["verified_entry"]=relative;
                        if (!env.value("USER").isEmpty() && relative.startsWith(profile,Qt::CaseInsensitive))
                            observation["profile_entry"]=relative.mid(profile.size());
                        observation["entry_sha256"]=entrySha;
                        break;
                    }
                    const auto reason=value(observation,"reason");
                    if (!detectsWindow(expectedWindow) || (reason!="window_timeout" && reason!="application_exited"
                            && reason!="information_window_only" && reason!="service_evidence_missing"))
                        break;
                }
                for (auto it=observation.constBegin();it!=observation.constEnd();++it)
                    result.insert(it.key(),it.value());
                result["entry_attempts"]=attempts;
                if (result["window_observed"]!=true && !consoleProof(result) && !backgroundProof(result))
                    result["failure_stage"]="startup";
            }
        }
        const auto diagnostics=execution.output+'\n'+execution.error;
        const auto logPath=installerLog.fileName();
        const auto installerLogData=readInstallerLog(logPath,logFamily);
        if (!logPath.isEmpty()) installerLog.remove();
        auto installerEvidence=installerLogEvidence(installerLogData,diagnostics,execution.timedOut,value(plan,"sha256"));
        for (auto it=burnFailure.constBegin();it!=burnFailure.constEnd();++it)
            installerEvidence.insert(it.key(),it.value());
        for (auto it=childMsiFailure.constBegin();it!=childMsiFailure.constEnd();++it)
            installerEvidence.insert(it.key(),it.value());
        if (windowsRejected) installerEvidence["installer_required_windows"]="win10";
        if (webViewDnsFailure) installerEvidence["webview2_bootstrap_dns_failure"]=true;
        if (!installCompleted && !execution.timedOut)
            addWebViewInstallerEvidence(installerEvidence,file,installer,prefix,execution.exitCode);
        if (installer=="msi" && !installCompleted && !execution.timedOut)
            addMsiFailureEvidence(installerEvidence,file,prefix,arch,value(plan,"win_version"),
                                  jsonInt(result["installer_native_exit_code"],-1),execution.exitCode);
        command(wineTool("wineserver",prefix),{"-k"},15000,env);
        if (!installerEvidence.isEmpty())
            result["installer_log_evidence"]=installerEvidence;
        const auto after = snapshot(prefix);
        QStringList added, modified, removed, changed;
        for (auto it=after.cbegin(); it!=after.cend(); ++it) {
            if (!before.contains(it.key()))
                added.append(it.key());
            else if (before.value(it.key()) != it.value())
                modified.append(it.key());
        }
        for (auto it=before.cbegin(); it!=before.cend(); ++it)
            if (!after.contains(it.key()))
                removed.append(it.key());
        const auto afterRegistry = registry(prefix);
        for (const QString &key : {QStringLiteral("system.reg"),QStringLiteral("user.reg"),QStringLiteral("userdef.reg")})
            if (beforeRegistry.value(key) != afterRegistry.value(key))
                changed.append(key);
        auto reportedAdded=added;
        if (installCompleted && installer=="portable-python-sfx" && before.size()<50000 && after.size()<50000
                && result["installer_payload"].toObject()["profile"]=="portable-python-sfx") {
            const auto root=QDir(prefix).relativeFilePath(portableSfxDirectory(prefix,value(plan,"sha256")))+'/';
            const auto count=removeMatching(reportedAdded, [&](const auto &member) { return member.startsWith(root); });
            result["portable_archive_files"]=double(count);
        }
        result["diff"] = QJsonObject{{"added",jsonArray(reportedAdded.mid(0,2000))},{"removed",jsonArray(removed.mid(0,2000))},
            {"modified",jsonArray(modified.mid(0,2000))},{"registry_changed",jsonArray(changed)}};
        result["diff_counts"] = QJsonObject{{"added",reportedAdded.size()},{"removed",removed.size()},{"modified",modified.size()}};
        const auto hasStartupOrDriverPath = [](const QStringList &items) {
            return std::any_of(items.cbegin(), items.cend(), [](const QString &item) {
                return item.contains(QStringLiteral("/startup/"), Qt::CaseInsensitive)
                    || item.contains(QStringLiteral("/system32/drivers/"), Qt::CaseInsensitive);
            });
        };
        if (hasStartupOrDriverPath(reportedAdded) || hasStartupOrDriverPath(modified))
            result["diff_risk_startup_or_driver"] = true;
        {
            bool electronObs = false;
            bool qtObs = false;
            bool webviewObs = false;
            for (const auto &p : reportedAdded) {
                if (!webviewObs && (p.contains(QStringLiteral("EBWebView"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("WebView2Loader"), Qt::CaseInsensitive)))
                    webviewObs = true;
                if (!electronObs && (p.endsWith(QStringLiteral("app.asar"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("LICENSE.electron.txt"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("chrome_100_percent.pak"), Qt::CaseInsensitive)
                        || p.contains(QStringLiteral("v8_context_snapshot.bin"), Qt::CaseInsensitive)
                        || p.endsWith(QStringLiteral("libcef.dll"), Qt::CaseInsensitive)))
                    electronObs = true;
                if (!qtObs && (p.endsWith(QStringLiteral("qwindows.dll"), Qt::CaseInsensitive)
                        || p.endsWith(QStringLiteral("Qt5Core.dll"), Qt::CaseInsensitive)
                        || p.endsWith(QStringLiteral("Qt6Core.dll"), Qt::CaseInsensitive)))
                    qtObs = true;
            }
            if (electronObs) result["electron_observed"] = true;
            if (qtObs) result["qt_observed"] = true;
            if (webviewObs) result["webview2_process_observed"] = true;
        }
        if (detectsWindow(expectedWindow)) {
            if (portable && std::any_of(added.cbegin(),added.cend(),[](const auto &path) {
                const auto lower=path.toLower();
                return lower.contains("/appdata/local/temp/") && lower.endsWith("/setup.exe");
            })) {
                result["window_observed"]=false;
                result.remove("console_probe");
                result.remove("mode");
                result.remove("verified_entry");
                result.remove("entry_sha256");
                result.remove("profile_entry");
                result["reason"]="interactive_installer_window";
                result["failure_stage"]="startup";
            }
            auto observedRecords=installationRecords(prefix)+strings(result["installed_records"].toArray());
            observedRecords.removeDuplicates();
            observedRecords.sort();
            QStringList records;
            for (const auto &item : observedRecords)
                if (!beforeRecords.contains(item))
                    records.append(item);
            result["registry_install_records"]=jsonArray(records);
            // Counts describe what the installer wrote even when the separate launch check fails.
            result["install_observation"]=QJsonObject{{"installer_completed",installCompleted && !portable},
                {"new_product_registrations",records.size()},{"files_added",added.size()},
                {"files_modified",modified.size()},{"candidate_entry_found",result.contains("attempted_entry")}};
            result["installer_error_log"]=startupError(diagnostics);
        }
        QSet<QString> dlls;
        auto matches = QRegularExpression(R"rea(:loaddll:[^ ]+ Loaded L"([^"]+\.dll)")rea",
            QRegularExpression::CaseInsensitiveOption).globalMatch(QString::fromUtf8(execution.error));
        while (matches.hasNext()) {
            auto path = matches.next().captured(1);
            dlls.insert(path.replace('\\','/').section('/',-1).toLower());
        }
        auto names = dlls.values();
        names.sort();
        result["runtime_dlls"] = jsonArray(names);
        result["exit_code"] = installCompleted?0:execution.exitCode;
        result["status"] = execution.timedOut ? "timeout" : installCompleted ? "ok" : "failed";
        if (!installCompleted || result["installer_error_log"]==true) {
            const auto failure=installerExecutionFailure(execution.timedOut,execution.exitCode,installerEvidence,diagnostics);
            result["failure_stage"]="installer";
            for (auto it=failure.constBegin();it!=failure.constEnd();++it)
                result.insert(it.key(),it.value());
            if (!execution.timedOut && installer==QLatin1String("nsis") && plan["nsis_crc_mismatch"]==true) {
                const int code = result.contains("installer_native_exit_code")
                    ? jsonInt(result["installer_native_exit_code"], execution.exitCode)
                    : execution.exitCode;
                if (code == 2) {
                    result["reason"] = QStringLiteral("corrupted_or_truncated_installer");
                    result["failure_owner"] = QStringLiteral("package");
                }
            }
        }
        if (installCompleted && logFamily=="installshield" && result["reason"]=="no_program_entry") {
            const auto failure=installShieldPrerequisiteFailure(installerLogData);
            if (!failure.isEmpty()) {
                result["failure_stage"]="installer";
                result["reason"]=failure["reason"];
                result["installer_log_evidence"]=failure["installer_log_evidence"];
            }
        }
        result["log_tail"] = execution.detail();
    } catch (const TaskCancelled &) {
        const PauseTaskCancellation cleanup;
        command(wineTool("wineserver",prefix),{"-k"},15000,env);
        throw;
    } catch (const Error &error) {
        result["log_tail"] = QString::fromUtf8(error.what());
        const auto reason=value(error.evidence,"reason");
        result["reason"]=reason.isEmpty()?trialPhase:reason;
        if (reason=="installer_payload_unavailable" && error.evidence.contains("installer_payload_filename"))
            result["installer_log_evidence"]=QJsonObject{{"installer_payload_filename",error.evidence["installer_payload_filename"]}};
        result["failure_stage"]=trialPhase=="installer_failed"?"installer":
            trialPhase=="installer_restart_failed"?"restart":trialPhase=="launch_unavailable"?"startup":trialPhase;
    }
    command(wineTool("wineserver",prefix),{"-k"},15000,env);
    result["duration_ms"] = double(timer.elapsed());
    return result;
}

Lifecycle::Lifecycle(const Paths &configured)
    : paths(configured), db((paths.ensure(), paths.database()),":/exeharbor/manager.sql"), wine(wineVersion())
{
    ensureKey(paths);
}

QJsonObject Lifecycle::prepare(const QString &source, const PrepareOptions &options)
{
    const auto path = absolutePath(source);
    if (!QFileInfo(path).isFile())
        throw Error(QStringLiteral("文件不存在 %1。").arg(path));
    const auto hash = sha256(path);
    if (!options.expectedSha.isEmpty() && hash != options.expectedSha)
        throw Error(QStringLiteral("安装文件在分析后已发生变化，请关闭向导并重新打开。"));
    const auto nativeHost=nativeWindowsHostRequirement(hash);
    if (!nativeHost.isEmpty()) {
        db.audit("analysis.native_windows_host",hash,nativeHost,"failed");
        throw Error(value(nativeHost,"message"),1,nativeHost);
    }

    const auto settings = provider(paths);
    const auto mode = value(settings, "provider");
    const auto url = value(settings, "url");
    const bool approved = !options.modelOperated && mode == "remote" && url == options.remoteUrl;
    const auto decorate = [&](QJsonObject response) {
        const auto current = provider(paths);
        response.insert("sha256",hash);
        response.insert("analysis_provider",current["provider"]);
        response.insert("remote_url",current["url"]);
        response.insert("remote_capabilities",current["capabilities"].toArray());
        if (!response.contains("remote_offer"))
            response.insert("remote_offer",QJsonValue::Null);
        return response;
    };
    const auto prepared = [&](const QJsonObject &plan, const QString &hit, qint64 planId,
                              const QString &notice = {}) {
        return decorate({{"appid",plan["appid"]},{"name",plan["name"]},{"hit",hit},{"plan",plan},
                         {"plan_id",double(planId)},{"analysis_notice",notice},{"app",QJsonValue::Null}});
    };
    const auto app = db.one("SELECT * FROM apps WHERE exe_sha256=? ORDER BY id DESC LIMIT 1",{hash});
    if (!app.isEmpty()) {
        try {
            const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
            if (QFileInfo(drivePath(validatedPrefix(paths,container),value(app,"entry"))).isFile())
                return decorate({{"appid",app["appid"]},{"name",app["name"]},{"hit","installed"},
                                 {"plan",QJsonObject{}},{"app",app}});
        } catch (const Error &) {}
    }
    auto binary = db.one("SELECT * FROM binaries WHERE sha256=?",{hash});
    const auto id = identifier(binary);
    auto version = installerWindowsVersion(hash,value(binary,"arch"));
    const auto fw = value(binary, "framework");
    if (version=="win7" && (value(binary,"installer")=="mozilla-sfx" || value(binary,"installer")=="inno-vscode"
            || value(binary,"installer")=="bandizip-setup" || value(binary,"installer")=="squirrel"
            || value(binary,"installer")=="autohotkey-setup"
            || fw=="Qt6" || fw=="Electron/CEF" || fw.startsWith("WebView2")
            || fw.startsWith(".NET Core") || fw.startsWith(".NET (Core")))
        version=QStringLiteral("win10");
    const auto remoteSource = "remote:" + digest(url.toUtf8());
    std::optional<bool> sevenZip,installBuilder,squirrelSetup,omahaSetup;
    std::optional<Analysis> nativePlan;
    const auto localRules = [&]() -> const Analysis & {
        if (!nativePlan)
            nativePlan=analyze(paths,path,false,false);
        return *nativePlan;
    };
    const auto outdated = [&](const QJsonObject &plan) {
        if (plan["installer_rules_revision"].toInt()<11
                && plan["evidence"].toArray().contains("installer:minimum-windows=win10")
                && version=="win7" && localRules().plan["win_version"]!="win10")
            return true;
        if (plan["installer"]=="nsis" && plan["installer_rules_revision"].toInt()<12
                && localRules().plan["nsis_crc_mismatch"]==true)
            return true;
        if (plan["application_windows"].toObject()!=installerApplicationWindows(hash))
            return true;
        if (!nativeMessagingContract(hash).isEmpty() && plan["readiness_hint"]!="native_messaging_host")
            return true;
        if (!reviewedManagedInstaller(hash).isEmpty()) {
            if (plan["installer_rules_revision"].toInt()<4)
                return true;
            const auto declaration=plan["managed_installer_framework"].toObject();
            if (declaration.isEmpty())
                return !QStandardPaths::findExecutable("7z").isEmpty();
            if (runtimeVerbs(plan).contains("dotnet48")!=cachedDotnet48())
                return true;
        }
        const auto profile=silentArguments("manifest-exe",hash);
        if (!profile.isEmpty()) {
            const auto architecture=installerTargetArchitecture(hash,value(plan,"arch"));
            const auto payload=installerCacheFor(hash,"installer-payload",architecture);
            const bool belowMinimum=plan["win_version"]=="win7" && installerWindowsVersion(hash,architecture)!=windowsVersion(architecture);
            return plan["installer"]!="manifest-exe" || plan["silent_args"]!=profile || !plan.contains("detected_installer")
                || plan["arch"]!=architecture || belowMinimum
                || (offlineRuntimeCatalog().value(payload).toObject().contains("inno_temporary_archive")
                    && plan["installer_rules_revision"].toInt()<10);
        }
        if (plan["installer_rules_revision"].toInt()<2 && (plan["installer"]=="nsis" || plan["installer"]=="none")) {
            if (!installBuilder.has_value()) installBuilder=isInstallBuilderInstaller(path);
            if (*installBuilder) return true;
        }
        if (plan["installer_rules_revision"].toInt()<3) {
            if (!squirrelSetup.has_value()) squirrelSetup=isSquirrelSetup(path);
            if (*squirrelSetup) return true;
        }
        if (plan["installer_rules_revision"].toInt()<5 && plan["installer"]=="nsis"
                && localRules().plan["installer"]!="nsis")
            return true;
        if (plan["installer_rules_revision"].toInt()<6 && plan["installer"]=="none") {
            if (!omahaSetup.has_value()) omahaSetup=isTaggedOmahaInstaller(path);
            if (*omahaSetup) return true;
        }
        if (plan["installer"]=="wix" && plan["installer_rules_revision"].toInt()<8) {
            const auto hint=localRules().plan.value("readiness_hint");
            if (hint=="msbuild_tools" || (hint=="framework_sdk" && plan["installer_rules_revision"].toInt()<7))
                return true;
        }
        if ((plan["readiness_hint"]=="framework_sdk" || plan["readiness_hint"]=="msbuild_tools")
                && runtimeVerbs(plan).contains("dotnet48")!=cachedDotnet48())
            return true;
        if (plan["installer"] != "none" && plan["installer"] != "7z-sfx")
            return false;
        if (plan["installer_rules_revision"].toInt()==InstallerRulesRevision && binary["installer"]==plan["installer"])
            return false;
        if (!sevenZip.has_value())
            sevenZip=isSevenZipInstaller(path);
        if (*sevenZip)
            return true;
        const auto detected=localRules().plan.value("installer");
        if (plan["installer"]=="none" && detected!="none")
            return true;
        return plan["installer"]=="7z-sfx" && (detected=="sfx-wrapper" || detected=="portable-python-sfx" || detected=="mozilla-sfx");
    };
    const auto legacyPeerPlan = [](const QJsonObject &plan) {
        // Early export formats kept the backend and evidence but dropped the boolean flag.
        return plan["peer_framework_hit"]==true || plan["backend"]=="rules+peer_framework"
            || plan["evidence"].toArray().contains(QStringLiteral("fingerprint:peer_framework_skip_rea"));
    };
    const auto exactPlan = [&](const QJsonObject &row) -> QJsonObject {
        if (row.isEmpty())
            return {};
        QJsonObject plan;
        try {
            plan=cachedPlan(row,path);
        } catch (const Error &) {
            return {};
        }
        if (plan["sha256"]!=hash || plan["schema_version"].toInt()!=1
                || !safeComponent(value(plan,"appid")) || value(plan,"name").isEmpty()
                || value(plan,"installer").isEmpty() || value(plan,"arch").isEmpty()
                || value(plan,"kind").isEmpty() || value(plan,"win_version").isEmpty()
                || !plan["dependencies"].isArray() || legacyPeerPlan(plan)
                || (row["source"]=="signature" && !plan["dependency_reuse"].isObject())
                || (plan["installer"]=="pyinstaller" && plan["kind"]=="archive") || outdated(plan))
            return {};
        if (row["source"]=="data_bundle") {
            const auto &local=localRules().plan;
            if (!reviewedManagedInstaller(hash).isEmpty() && plan["managed_installer_framework"]!=local["managed_installer_framework"])
                return {};
            for (const auto *key : {"sha256","size","arch","kind","installer","framework","win_version","imports","delay_imports"})
                if (plan.contains(key) && plan[key]!=local[key])
                    return {};
        }
        return plan;
    };
    if (options.reviewedPlan > 0) {
        auto stored = db.one("SELECT * FROM plans WHERE id=? AND binary_id=? AND windows_version=?",
                             {options.reviewedPlan,id,version});
        if (stored.isEmpty())
            stored = db.one("SELECT * FROM plans WHERE id=? AND binary_id=?", {options.reviewedPlan,id});
        if (stored.isEmpty())
            throw Error(QStringLiteral("已确认的安装计划不再可用，请重新打开向导。"));
        const auto plan=exactPlan(stored);
        if (plan.isEmpty())
            throw Error(QStringLiteral("已确认的安装计划不再可用，请重新打开向导。"));
        return prepared(plan,"sha256",options.reviewedPlan);
    }
    // A historical recipe can guide this file's trial only after exact binary identification.
    if (id) {
        const auto verified = db.one(
            "SELECT win_version, recipe_json, result_json, "
            "verified_entry, profile_entry, app_type, has_main_window "
            "FROM verified_installations "
            "WHERE sha256=? AND json_valid(result_json) "
            "AND (json_extract(result_json,'$.formal_launch_verified')=1 "
            "     OR json_extract(result_json,'$.formal_component_verified')=1 "
            "     OR json_extract(result_json,'$.seed_verified')=1) "
            "ORDER BY created_at DESC LIMIT 1",
            {hash});
        if (!verified.isEmpty()) {
            const auto row = db.one("SELECT * FROM plans WHERE binary_id=? AND COALESCE(source,'') NOT LIKE 'remote:%' "
                                    "AND COALESCE(source,'')<>'verified_recipe' ORDER BY id DESC LIMIT 1",{id});
            auto plan=exactPlan(row);
            if (plan.isEmpty()) {
                plan=localRules().plan;
                if (plan["sha256"]!=hash)
                    throw Error(QStringLiteral("安装文件在分析后已发生变化，请关闭向导并重新打开。"));
                db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) "
                    "VALUES(?,?,?,?,'local',?)",{id,field(plan,"win_version"),field(plan,"arch"),compact(plan),now()});
            }
            if (plan["win_version"]=="win7" && verified["win_version"]=="win10")
                plan["win_version"]="win10";
            const auto allowed=allowedRuntimes();
            const auto recipe=QJsonDocument::fromJson(value(verified,"recipe_json").toUtf8()).object();
            if (!recipe.isEmpty()) {
                const auto checked=validateRecipe(recipe,allowed);
                if (checked.ok && !checked.recipe.isEmpty())
                    plan["recipe"]=checked.recipe;
            }
            const auto proof=parseJson(value(verified,"result_json").toUtf8()).toObject();
            const auto repairs=strings(proof["runtime_repairs"].toArray());
            if (std::all_of(repairs.cbegin(),repairs.cend(),[&](const auto &verb){return allowed.contains(verb);}))
                addRuntimeRepairs(plan,repairs);
            const auto storedEntry = !value(verified, "verified_entry").isEmpty()
                ? value(verified, "verified_entry") : value(proof, "verified_entry");
            const auto storedProfileEntry = !value(verified, "profile_entry").isEmpty()
                ? value(verified, "profile_entry") : value(proof, "profile_entry");
            const auto classified = classifyAppType(
                value(proof, "mode"), value(proof, "expected_state"),
                value(proof, "mode") == "console",
                value(proof, "mode") == "background",
                proof["formal_component_verified"] == true);
            const auto appType = !value(verified, "app_type").isEmpty()
                ? value(verified, "app_type") : classified.first;
            const bool hasMainWindow = verified.value("has_main_window").isNull() || verified.value("has_main_window").isUndefined()
                ? classified.second : (verified["has_main_window"].toInt() != 0);
            if (!storedEntry.isEmpty())
                plan["verified_entry"] = storedEntry;
            if (!storedProfileEntry.isEmpty())
                plan["profile_entry"] = storedProfileEntry;
            if (!value(proof, "entry_sha256").isEmpty())
                plan["entry_sha256"] = value(proof, "entry_sha256");
            plan["app_type"] = appType;
            plan["has_main_window"] = hasMainWindow;
            plan["verified_cache_hit"] = true;
            // Approval refers to an immutable snapshot of the effective plan, including restored hints.
            // Paths and row annotations are rebound by cachedPlan when the same bytes move.
            auto snapshot=plan;
            for (const auto *key : {"source_exe","_plan_id","_source","_created_at"})
                snapshot.remove(key);
            const auto serialized=compact(snapshot);
            const QString matching=QStringLiteral("SELECT id FROM plans WHERE binary_id=? AND source='verified_recipe' "
                                                  "AND plan_json=? ORDER BY id DESC LIMIT 1");
            auto planId=identifier(db.one(matching,{id,serialized}));
            if (!planId) {
                // Serialize concurrent inserts through SQLite's single-writer statement.
                db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) "
                         "SELECT ?,?,?,?,'verified_recipe',? WHERE NOT EXISTS ("+matching+")",
                         {id,field(plan,"win_version"),field(plan,"arch"),serialized,now(),id,serialized});
                planId=identifier(db.one(matching,{id,serialized}));
            }
            plan=snapshot;
            plan["source_exe"]=path;
            auto res = prepared(plan,"sha256",planId);
            res["skip_analysis"] = true;
            res["skip_trial"] = true;
            return res;
        }
    }
    const QJsonObject priorFailure = (options.forceRetry || options.cacheOnly) ? QJsonObject{} : latestFileFailure(db, hash);
    if (id) {
        if (!options.modelOperated && mode == "remote" && (options.offerRemote || approved)) {
            const auto stored = db.one("SELECT * FROM plans WHERE binary_id=? AND windows_version=? AND source=? "
                                       "ORDER BY id DESC LIMIT 1",{id,version,remoteSource});
            const auto plan=exactPlan(stored);
            if (!plan.isEmpty()) {
                auto res = prepared(plan,"sha256",identifier(stored));
                res["skip_analysis"] = true;
                if (!priorFailure.isEmpty()) {
                    res["previous_failure"] = priorFailure;
                    res["skip_trial"] = true;
                }
                return res;
            }
        }
        // A static minimum OS can raise the effective target above the configured
        // default. Reuse only local evidence of that requirement, never an arbitrary
        // Win10 preference or a verified result from another environment.
        const auto stored = db.all("SELECT * FROM plans WHERE binary_id=? "
                                   "AND (windows_version=? OR (?='win7' AND windows_version='win10' AND source='local')) "
                                   "AND COALESCE(source,'') NOT LIKE 'remote:%' AND COALESCE(source,'')<>'verified_recipe' "
                                   "ORDER BY (windows_version=?) DESC,id DESC",{id,version,version,version});
        for (const auto &item : stored) {
            const auto row = item.toObject();
            const auto plan = exactPlan(row);
            if (row["windows_version"]!=version && (plan["win_version"]!="win10"
                    || !plan["evidence"].toArray().contains("installer:minimum-windows=win10")))
                continue;
            if (!plan.isEmpty()) {
                auto res = prepared(plan,"sha256",identifier(row));
                res["skip_analysis"] = true;
                if (!priorFailure.isEmpty()) {
                    res["previous_failure"] = priorFailure;
                    res["skip_trial"] = true;
                }
                return res;
            }
        }
    }
    if (!priorFailure.isEmpty()) {
        // Exact same file previously failed: skip heavy file analysis & silent trial until user confirms retry.
        auto fastPlan = localRules().plan;
        auto res = prepared(fastPlan, QStringLiteral("previous_failure"), 0);
        res["previous_failure"] = priorFailure;
        res["skip_analysis"] = true;
        res["skip_trial"] = true;
        return res;
    }
    if (mode == "remote" && options.offerRemote)
        return decorate({{"hit","remote_offer"},{"remote_offer",QJsonObject{{"url",url},
            {"size",double(QFileInfo(path).size())},{"retention_seconds",settings["retention_seconds"]}}}});

    QString notice;
    bool usedRemote = false;
    const auto &quick = localRules();
    const auto signature = requirementSignature(quick.plan);
    qint64 dependencyPlanId = 0;
    Analysis analysis = quick;
    if (!approved && !signature.isEmpty() && !isGenericInstallerShell(value(quick.plan,"installer"))) {
        const auto prior = db.one("SELECT p.* FROM plan_signatures s JOIN plans p ON p.id=s.plan_id "
            "WHERE s.signature=? AND p.source IN ('local','key_hash','data_bundle')",{signature});
        if (!prior.isEmpty()) {
            const auto stored = cachedPlan(prior,path);
            if (!legacyPeerPlan(stored) && requirementSignature(stored) == signature && stored["dependencies"].isArray()) {
                auto &plan = analysis.plan;
                auto dependencies = plan["dependencies"].toArray();
                QSet<QString> names;
                for (const auto &item : dependencies)
                    names.insert(value(item.toObject(),"name").toCaseFolded());
                for (const auto &item : stored["dependencies"].toArray()) {
                    const auto name = value(item.toObject(),"name").toCaseFolded();
                    if (!name.isEmpty() && !names.contains(name)) {
                        dependencies.append(item);
                        names.insert(name);
                        if (item.toObject()["source"] == "manual")
                            plan["needs_manual"] = true;
                    }
                }
                dependencyPlanId = identifier(prior);
                plan["dependency_reuse"] = QJsonObject{{"signature",signature},{"plan_id",double(dependencyPlanId)}};
                plan["dependencies"] = dependencies;
                auto notes = plan["notes"].toArray();
                notes.append(QStringLiteral("导入库签名命中，已复用本机记录的依赖清单。"));
                plan["notes"] = notes;
                plan["backend"] = "rules+signature";
                plan["confidence"] = qMin(0.7,plan["confidence"].toDouble());
            }
        }
    }
    if (!dependencyPlanId) {
        if (options.cacheOnly)
            return decorate({{"hit","miss"}});
        const bool requireRea = !options.noRea && options.modelOperated
            && QFileInfo(path).suffix().compare("exe",Qt::CaseInsensitive) == 0;
        if (requireRea && findRea(paths).isEmpty())
            throw Error(QStringLiteral("此 EXE 没有可复用的分析证据。请先部署 REA 和 Ghidra，再重试 AI 安装。"),1,{{"reason","analysis_tool_unavailable"}});
        if (!options.noRea && !approved && (options.modelOperated || mode!="offline"))
            analysis = analyze(paths,path,true,!options.modelOperated);
        const auto evidence = analysis.plan["evidence"].toArray();
        if (requireRea && !evidence.contains("rea:json") && !evidence.contains("rea:structure")
            && !evidence.contains("rea:pe-imports"))
            throw Error(QStringLiteral("REA 未返回此 EXE 的逆向证据，请检查 REA 和 Ghidra 的运行状态。"),1,{{"reason","analysis_evidence_missing"}});
        if (approved && value(analysis.plan,"sha256") == hash) {
            try {
                const auto remote = remoteAnalyze(paths,settings,analysis,wine);
                for (auto it=remote.begin();it!=remote.end();++it)
                    analysis.plan.insert(it.key(),it.value());
                usedRemote = true;
            } catch (const Error &error) {
                notice = QStringLiteral("远程分析失败，已改用本地分析。") + QString::fromUtf8(error.what());
                try { saveProvider(paths,{{"provider","local"},{"url",url}},settings); }
                catch (const Error &) { notice += QStringLiteral("本地模式设置保存失败。"); }
                analysis = analyze(paths,path,true);
            }
        }
        if (!options.remoteUrl.isEmpty() && !approved)
            notice = QStringLiteral("远程设置已更改，已改用本地分析。");
    }

    if (value(analysis.plan,"sha256") != hash)
        throw Error(QStringLiteral("安装文件在分析后已发生变化，请关闭向导并重新打开。"));

    auto record = analysis.binary;
    record.insert("created_at",now());
    QStringList columns, bindings, updates;
    QVariantList arguments;
    for (auto it=record.constBegin();it!=record.constEnd();++it) {
        columns.append(it.key());
        bindings.append("?");
        arguments.append(it.value().toVariant());
        if (it.key() != "sha256" && it.key() != "created_at")
            updates.append(it.key()+"=excluded."+it.key());
    }
    db.query("INSERT INTO binaries("+columns.join(',')+") VALUES("+bindings.join(',')+") "
             "ON CONFLICT(sha256) DO UPDATE SET "+updates.join(','),arguments);
    const auto binaryId = identifier(db.one("SELECT id FROM binaries WHERE sha256=?",{hash}));
    auto plan = analysis.plan;
    db.query("INSERT INTO analyses(binary_id,backend,model,result_json,confidence,created_at) VALUES(?,?,?,?,?,?)",
        {binaryId,field(plan,"backend"),field(plan,"model"),compact(plan),field(plan,"confidence"),now()});
    db.audit("analyze",value(plan,"appid"),{{"sha256",hash},{"hit",dependencyPlanId ? "signature" : "new"},{"backend",plan["backend"]},
                                             {"installer",plan["installer"]},{"framework",plan["framework"]}});
    const auto similar = db.one("SELECT p.* FROM binaries b JOIN plans p ON p.binary_id=b.id "
        "WHERE b.id<>? AND b.key_hash=? AND b.file_type=? AND b.installer=? AND b.framework=? "
        "AND p.windows_version=? AND p.arch=? AND COALESCE(p.source,'')<>'verified_recipe' ORDER BY p.id DESC LIMIT 1",
        {binaryId,field(record,"key_hash"),field(record,"file_type"),field(record,"installer"),
         field(record,"framework"),field(plan,"win_version"),field(plan,"arch")});
    if (!similar.isEmpty()) {
        auto notes = plan["notes"].toArray();
        notes.append(QStringLiteral("找到结构相同且目标配置一致的历史安装计划。"));
        QSet<QString> names;
        for (const auto &dep : plan["dependencies"].toArray())
            names.insert(value(dep.toObject(),"name"));
        QStringList hints;
        for (const auto &dep : cachedPlan(similar,path)["dependencies"].toArray()) {
            const auto name = value(dep.toObject(),"name");
            if (!name.isEmpty() && !names.contains(name))
                hints.append(name);
        }
        if (!hints.isEmpty())
            notes.append(QStringLiteral("历史计划中的其他依赖（仅供参考）：") + hints.join(", "));
        plan["notes"] = notes;
        db.audit("plan.similar",value(plan,"appid"),{{"previous_binary_id",similar["binary_id"]}});
    }
    const auto saved = db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) "
        "VALUES(?,?,?,?,?,?)",{binaryId,field(plan,"win_version"),field(plan,"arch"),
        compact(plan),dependencyPlanId ? "signature" : usedRemote ? remoteSource : similar.isEmpty() ? "local" : "key_hash",now()});
    const auto planId = saved.lastInsertId().toLongLong();
    if (dependencyPlanId) {
        db.audit("plan.signature",value(plan,"appid"),plan["dependency_reuse"].toObject());
    } else if (!signature.isEmpty() && !usedRemote && !isGenericInstallerShell(value(plan,"installer"))) {
        db.query("INSERT INTO plan_signatures(signature,plan_id,created_at) VALUES(?,?,?) "
                 "ON CONFLICT(signature) DO UPDATE SET plan_id=excluded.plan_id,created_at=excluded.created_at",
                 {signature,planId,now()});
    }
    return prepared(plan,dependencyPlanId ? "signature" : similar.isEmpty() ? "new" : "key_hash",planId,notice);
}

// Attempt rows for `install --preinstall` (batch corpus runs). Logging never alters the trial outcome.
static AttemptRecord cliTrialAttempt(const QString &sha,const QJsonObject &plan,const QString &wine,const QString &winVersion,
                                     const QString &arch,const QString &installer,const QStringList &verbs,
                                     const QString &environment,int attempt,const QString &outcome,
                                     const QString &failureCode,double startedAt,const QJsonObject &evidence)
{
    AttemptRecord record;
    record.source=QStringLiteral("cli");
    record.sha256=sha;
    record.stage=QStringLiteral("trial");
    record.attempt=attempt;
    record.environment=environment;
    record.wineVersion=wine;
    record.wineRuntime=wineRuntimeDirectory();
    record.winVersion=winVersion;
    record.arch=arch;
    record.installer=installer;
    record.framework=value(plan,"framework");
    record.recipe=plan["recipe"].toObject();
    record.runtimeVerbs=verbs;
    record.rulesVersion=RulesVersion;
    record.outcome=outcome;
    record.failureCode=failureCode;
    record.evidence=evidence;
    record.startedAt=startedAt;
    record.finishedAt=now();
    return record;
}

struct Lifecycle::InstallContext {
    QString source;
    InstallOptions options;
    AttemptRecord &formal;
    InstallCheckpoint checkpoint;
    InstallCheckpoint loadedCheckpoint;
    InstallStage resumeFrom = InstallStage::Resolve;
    bool resumed = false;
    QString resumedFromStage;
    QString origin;
    QString optionsFingerprint;
    QString runtimeIdentity;
    QJsonObject earlyResult;
    bool earlyDone = false;

    // Resolve state
    QJsonObject info;
    QString hash;
    QString appid;
    std::optional<FileLock> fileLock;
    QJsonObject handoff;
    QStringList repairs;
    QString expectedTitle;
    QString recordedState;
    QString requestedState;
    bool serviceOnly = false;
    bool componentOnly = false;
    QString strictTarget;

    // Plan state
    std::optional<FileLock> applicationLock;
    std::optional<FileLock> sharedLock;
    QJsonObject plan;
    QString path;
    QString arch;
    QString version;
    QString installer;
    QStringList args;
    QJsonObject applicationWindows;
    bool shared = false;
    QString owner;
    QString prefixArch;
    QString prefixWinVersion;
    QString prefix;
    QJsonArray custom;
    QStringList verbs;
    bool portable = false;
    QString initialPlanHash;
    QString hashPlan;
    int timeout = 1800;
    int runtimeTimeout = 1800;

    // Trial state
    QJsonObject trial;
    bool trialPerformed = false;
    QString trialEnvSig;
    QJsonArray notes;

    // Formal / Provision / Verify / Register state
    bool existed = false;
    bool prefixCreatedByTask = false;
    bool formalExecuted = false;
    bool requiresVerifyBaseline = false;
    bool requiresWindow = false;
    bool skipFormalVerify = false;
    QString readinessMode;
    bool console = false;
    QString appType;
    bool hasMainWindow = true;
    QString name;
    QString entry;
    QString entrySha256;
    QString desktop;
    QString stage;
    QJsonArray customResult;
    QJsonObject dependencyResult;
    QJsonObject installerState;
    QStringList beforeInstallRecords;
    QMap<QString,QString> beforeInstallRegistry;
    QMap<QString,QString> beforeInstallFiles;
    std::unique_ptr<QTemporaryDir> rollback;
    bool backupReady = false;
    bool protectExisting = false;
    QJsonObject previousContainer;
    qint64 containerId = 0;

    InstallContext(QString src, InstallOptions opts, AttemptRecord &formalRec)
        : source(std::move(src)), options(std::move(opts)), formal(formalRec)
    {
        checkpoint.taskId = formal.taskId;
        checkpoint.sourceExe = source;
        checkpoint.status = QStringLiteral("running");
        checkpoint.rulesVersion = RulesVersion;
        checkpoint.createdAt = now();
        checkpoint.updatedAt = checkpoint.createdAt;
    }

    void reportStage(const QString &current)
    {
        taskCancellationPoint();
        stage = current;
        if (options.reportStage)
            options.reportStage(current);
    }

    void markStageRunning(Database &database, InstallStage s)
    {
        checkpoint.currentStage = s;
        checkpoint.status = QStringLiteral("running");
        checkpoint.updatedAt = now();
        if (checkpoint.isValid())
            saveInstallCheckpointQuietly(&database, checkpoint);
    }

    void markStageCompleted(Database &database, const Paths &paths, const QString &wineVer, InstallStage s)
    {
        try {
            const QString sName = installStageName(s);
            if (!checkpoint.completedStages.contains(sName))
                checkpoint.completedStages.append(sName);
            if (installStageOrder(s) > installStageOrder(checkpoint.lastCompletedStage))
                checkpoint.lastCompletedStage = s;
            checkpoint.currentStage = s;
            checkpoint.updatedAt = now();

            // Snapshot resumable state fields
            QJsonObject snap = checkpoint.state;
            if (!origin.isEmpty()) snap.insert(QStringLiteral("origin"), origin);
            if (!optionsFingerprint.isEmpty()) snap.insert(QStringLiteral("options_fingerprint"), optionsFingerprint);
            if (!wineVer.isEmpty()) snap.insert(QStringLiteral("wine_version"), wineVer);
            if (!plan.isEmpty()) snap.insert(QStringLiteral("plan"), plan);
            if (!version.isEmpty()) snap.insert(QStringLiteral("win_version"), version);
            if (!prefixWinVersion.isEmpty()) snap.insert(QStringLiteral("prefix_win_version"), prefixWinVersion);
            if (!arch.isEmpty()) snap.insert(QStringLiteral("arch"), arch);
            if (!prefix.isEmpty()) snap.insert(QStringLiteral("prefix"), prefix);
            if (!initialPlanHash.isEmpty()) snap.insert(QStringLiteral("initial_plan_hash"), initialPlanHash);
            if (!hashPlan.isEmpty()) snap.insert(QStringLiteral("hash_plan"), hashPlan);
            snap.insert(QStringLiteral("verbs"), jsonArray(verbs));
            snap.insert(QStringLiteral("trial_performed"), trialPerformed);
            if (!trialEnvSig.isEmpty()) snap.insert(QStringLiteral("trial_env_sig"), trialEnvSig);
            if (!trial.isEmpty()) snap.insert(QStringLiteral("trial"), trial);
            if (!notes.isEmpty()) snap.insert(QStringLiteral("notes"), notes);
            if (containerId > 0) snap.insert(QStringLiteral("container_id"), double(containerId));
            if (!dependencyResult.isEmpty()) snap.insert(QStringLiteral("dependency_result"), dependencyResult);
            if (!installerState.isEmpty()) snap.insert(QStringLiteral("installer_state"), installerState);
            if (!appType.isEmpty()) snap.insert(QStringLiteral("app_type"), appType);
            snap.insert(QStringLiteral("has_main_window"), hasMainWindow);
            snap.insert(QStringLiteral("requires_verify_baseline"), requiresVerifyBaseline);
            if (s == InstallStage::Provision) {
                snap.insert(QStringLiteral("prefix_created_by_task"), prefixCreatedByTask);
                snap.insert(QStringLiteral("rolled_back"), false);
            }
            if (!entry.isEmpty()) {
                snap.insert(QStringLiteral("entry"), entry);
                if ((entrySha256.isEmpty() || s == InstallStage::Formal) && QFileInfo(entry).isFile())
                    entrySha256 = sha256(entry);
                if (!entrySha256.isEmpty())
                    snap.insert(QStringLiteral("entry_sha256"), entrySha256);
            }
            if (!desktop.isEmpty()) snap.insert(QStringLiteral("desktop"), desktop);
            checkpoint.state = snap;

            if (checkpoint.isValid())
                saveInstallCheckpointQuietly(&database, checkpoint);
        } catch (const std::exception &e) {
            appendLog(paths, QStringLiteral("container.log"),
                      QStringLiteral("checkpoint save skipped (%1): %2\n").arg(installStageName(s), QString::fromUtf8(e.what())).toUtf8());
        } catch (...) {
        }
    }

    bool shouldStopAfter(Database &database, InstallStage completed)
    {
        if (options.stopAfterStage.isEmpty())
            return false;
        if (parseInstallStage(options.stopAfterStage) != completed)
            return false;
        checkpoint.status = QStringLiteral("interrupted");
        checkpoint.updatedAt = now();
        saveInstallCheckpointQuietly(&database, checkpoint);
        const int nextOrd = installStageOrder(completed) + 1;
        const InstallStage nextStage = nextOrd <= installStageOrder(InstallStage::Register)
            ? static_cast<InstallStage>(nextOrd) : InstallStage::None;
        earlyResult = QJsonObject{
            {QStringLiteral("status"), QStringLiteral("interrupted")},
            {QStringLiteral("install_task_id"), checkpoint.taskId},
            {QStringLiteral("appid"), appid},
            {QStringLiteral("sha256"), hash},
            {QStringLiteral("last_completed_stage"), installStageName(completed)},
            {QStringLiteral("next_stage"), installStageName(nextStage)},
            {QStringLiteral("completed_stages"), jsonArray(checkpoint.completedStages)},
            {QStringLiteral("container_path"), prefix}
        };
        if (resumed)
            earlyResult.insert(QStringLiteral("resumed_from"), resumedFromStage);
        earlyDone = true;
        return true;
    }

    bool performRollback(Database &database)
    {
        const PauseTaskCancellation cleanup;
        bool didRollback = false;
        if (backupReady) {
            command(wineTool("wineserver",prefix),{"-k"},15000,wineEnv(prefix,arch));
            command(wineTool("wineserver",prefix),{"-w"},15000,wineEnv(prefix,arch));
            const auto failed=rollback->filePath("failed");
            if (QDir().rename(prefix,failed) && QDir().rename(rollback->filePath("saved"),prefix)) {
                didRollback = true;
                if (containerId && !previousContainer.isEmpty())
                    database.query("UPDATE containers SET wine_version=?,status=? WHERE id=?",
                             {field(previousContainer,"wine_version"),field(previousContainer,"status"),containerId});
                else if (containerId)
                    database.query("DELETE FROM containers WHERE id=?",{containerId});
            } else {
                if (!QFileInfo::exists(prefix))
                    QDir().rename(failed,prefix);
                rollback->setAutoRemove(false);
                database.audit("container.rollback",owner,{{"backup",rollback->path()}},"failed");
            }
        }
        if (!existed && QFileInfo(prefix).isDir() && !QFileInfo(prefix).isSymLink()) {
            command(wineTool("wineserver",prefix),{"-k"},15000,wineEnv(prefix,arch));
            command(wineTool("wineserver",prefix),{"-w"},15000,wineEnv(prefix,arch));
            const bool removed=QDir(prefix).removeRecursively();
            if (removed)
                didRollback = true;
            if (containerId && removed)
                database.query("DELETE FROM containers WHERE id=?",{containerId});
            else if (containerId)
                database.query("UPDATE containers SET status='error' WHERE id=?",{containerId});
        }
        return didRollback;
    }
};

QString validatedWineOverlayDir(const Paths &paths, const QString &overrideDir)
{
    const QString trimmed = overrideDir.trimmed();
    if (trimmed.isEmpty())
        return QStringLiteral("");
    const QString overlayRoot = QFileInfo(paths.root + QStringLiteral("/wine-overlays")).canonicalFilePath();
    const QString canonical = QFileInfo(trimmed).canonicalFilePath();
    if (overlayRoot.isEmpty() || canonical.isEmpty() || !containedPath(canonical, overlayRoot))
        return QStringLiteral("");
    if (!QFileInfo(canonical + QStringLiteral("/bin/wine")).isFile())
        return QStringLiteral("");
    return canonical;
}

QJsonObject Lifecycle::install(const QString &source, const InstallOptions &options)
{
    const QString validOverride = validatedWineOverlayDir(paths, options.wineRuntimeOverride);
    ScopedWineRuntimeOverride runtimeOverrideGuard(validOverride);
    if (validOverride.isEmpty()) {
        const auto shPrecheck = wineSelfHealStatus(paths);
        if (shPrecheck[QStringLiteral("enabled")] == true && shPrecheck[QStringLiteral("runtime_mismatch")] == true) {
            throw Error(value(shPrecheck, "message"), 1,
                        {{QStringLiteral("reason"), QStringLiteral("wine_self_heal_runtime_mismatch")},
                         {QStringLiteral("source_version"), shPrecheck[QStringLiteral("source_version")]},
                         {QStringLiteral("active_wine_version"), shPrecheck[QStringLiteral("active_wine_version")]}});
        }
    }
    // The AI task stream records its own formal attempt with task context.
    const bool record=!options.reviewed.modelOperated;
    AttemptRecord formal;
    formal.taskId=randomHex().left(32);
    const auto finish=[&](const QString &outcome,const QString &code,const QJsonObject &evidence,const QString &owner) {
        if (!record || formal.startedAt<=0)
            return;
        formal.outcome=outcome;
        formal.failureCode=code;
        formal.failureOwner=owner;
        formal.evidence=evidence;
        formal.finishedAt=now();
        recordAttemptQuietly(&db,formal);
    };
    try {
        auto result=installStages(source,options,formal);
        const auto status=value(result,"status");
        if (status=="interrupted") {
            // R10: If formal stage actually executed before pausing, record an interrupted attempt.
            if (formal.startedAt>0)
                finish(QStringLiteral("interrupted"),{},result,{});
            return result;
        }
        const bool passed=status=="installed" || (status=="installed-component" && result["component_verified"]==true);
        finish(passed?QStringLiteral("passed"):QStringLiteral("failed"),passed?QString{}:value(result,"reason"),result,{});
        return result;
    } catch (const TaskCancelled &) {
        finish(QStringLiteral("cancelled"),QStringLiteral("user_cancelled"),{},{});
        throw;
    } catch (const Error &error) {
        auto evidence=error.evidence;
        evidence["message"]=QString::fromUtf8(error.what()).left(800);
        finish(QStringLiteral("failed"),value(error.evidence,"reason"),evidence,value(error.evidence,"failure_owner"));
        throw;
    }
}

namespace {

QString canonicalPlanHash(const QJsonObject &plan)
{
    QJsonObject clean = plan;
    for (auto it = clean.begin(); it != clean.end();) {
        if (it.key().startsWith(QLatin1Char('_')))
            it = clean.erase(it);
        else
            ++it;
    }
    return digest(clean);
}

QString computeInstallOptionsFingerprint(const InstallOptions &options, const QString &origin, const QString &wineVer, const QString &runtimeIdentity)
{
    return digest(QJsonObject{
        {QStringLiteral("origin"), origin},
        {QStringLiteral("wine_version"), wineVer},
        {QStringLiteral("wine_runtime_identity"), runtimeIdentity},
        {QStringLiteral("rules_version"), RulesVersion},
        {QStringLiteral("dependencies"), options.dependencies},
        {QStringLiteral("trial"), options.trial},
        {QStringLiteral("interactive"), options.interactive},
        {QStringLiteral("force_installer"), options.forceInstaller},
        {QStringLiteral("auto_wizard"), options.autoWizard},
        {QStringLiteral("accept_installer_license"), options.acceptInstallerLicense},
        {QStringLiteral("require_login"), options.requireLogin},
        {QStringLiteral("launch"), options.launch},
        {QStringLiteral("run_installer"), options.runInstaller},
        {QStringLiteral("expected_state"), options.expectedState},
        {QStringLiteral("recovery_task"), options.recoveryTask},
        {QStringLiteral("remote_trial_url"), options.remoteTrialUrl},
        {QStringLiteral("trust_preinstalled_verification"), options.trustPreinstalledVerification},
        {QStringLiteral("no_rea"), options.reviewed.noRea},
        {QStringLiteral("custom"), options.custom},
        {QStringLiteral("offline_retry"), options.offlineRetry},
        {QStringLiteral("verified_window"), options.verifiedWindow},
        {QStringLiteral("recipe"), options.recipe}
    });
}

} // namespace

QJsonObject Lifecycle::installStages(const QString &source, const InstallOptions &options, AttemptRecord &formal)
{
    InstallContext ctx(source, options, formal);
    const auto markAborted = [&](const QString &status, const QString &message, bool rolledBack) {
        if (!ctx.checkpoint.isValid() || ctx.checkpoint.currentStage == InstallStage::None)
            return;
        ctx.checkpoint.status = status;
        ctx.checkpoint.errorMessage = message.left(800);
        ctx.checkpoint.updatedAt = now();
        if (rolledBack) {
            ctx.checkpoint.state.insert(QStringLiteral("rolled_back"), true);
            if (installStageOrder(ctx.checkpoint.lastCompletedStage) >= installStageOrder(InstallStage::Provision)) {
                ctx.checkpoint.lastCompletedStage = ctx.checkpoint.state.value(QStringLiteral("trial_performed")).toBool()
                    ? InstallStage::Trial : InstallStage::Approve;
            }
        }
        saveInstallCheckpointQuietly(&db, ctx.checkpoint);
        pruneInstallTasksQuietly(&db);
    };

    try {
        stageResolve(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Resolve))
            return ctx.earlyResult;

        stagePlan(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Plan))
            return ctx.earlyResult;

        stageApprove(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Approve))
            return ctx.earlyResult;

        stageTrial(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Trial))
            return ctx.earlyResult;
    } catch (const TaskCancelled &) {
        markAborted(QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), false);
        throw;
    } catch (const Error &error) {
        markAborted(QStringLiteral("failed"), QString::fromUtf8(error.what()), false);
        throw;
    }

    ctx.existed = QFileInfo::exists(ctx.prefix);
    ctx.requiresWindow = !ctx.strictTarget.isEmpty() || ctx.options.requireLogin
        || !ctx.options.verifiedWindow.isEmpty() || (ctx.options.forceInstaller && ctx.options.launch);
    ctx.skipFormalVerify = ctx.options.trustPreinstalledVerification
        && qEnvironmentVariable("EXEHARBOR_STRICT_FORMAL_VERIFY") != QLatin1String("1");
    ctx.readinessMode = ctx.serviceOnly ? QStringLiteral("background")
        : ctx.options.requireLogin ? QStringLiteral("login") : value(ctx.options.verifiedWindow, "mode");
    ctx.console = ctx.readinessMode == "console";
    const auto inferredApp = classifyAppType(ctx.readinessMode, ctx.recordedState, ctx.console, ctx.serviceOnly, ctx.componentOnly);
    ctx.appType = !value(ctx.options.verifiedWindow, "app_type").isEmpty()
        ? value(ctx.options.verifiedWindow, "app_type")
        : (!value(ctx.plan, "app_type").isEmpty() ? value(ctx.plan, "app_type") : inferredApp.first);
    ctx.hasMainWindow = ctx.options.verifiedWindow.contains("has_main_window")
        ? ctx.options.verifiedWindow["has_main_window"].toBool()
        : (ctx.plan.contains("has_main_window") ? ctx.plan["has_main_window"].toBool() : inferredApp.second);
    ctx.name = value(ctx.plan, "name");
    ctx.protectExisting = ctx.shared || taskCancellationEnabled();
    ctx.previousContainer = ctx.protectExisting
        ? db.one("SELECT * FROM containers WHERE appid=? AND win_version=? AND arch=?",
                 {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch})
        : QJsonObject{};

    try {
        stageProvision(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Provision))
            return ctx.earlyResult;

        stageFormal(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Formal))
            return ctx.earlyResult;

        stageVerify(ctx);
        if (ctx.earlyDone || ctx.shouldStopAfter(db, InstallStage::Verify))
            return ctx.earlyResult;
    } catch (const TaskCancelled &) {
        const bool rolledBack = ctx.performRollback(db);
        markAborted(QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), rolledBack);
        db.audit("app.install", ctx.appid, {{"reason", "user_cancelled"}, {"stage", ctx.stage}, {"sha256", ctx.hash},
                                            {"recovery_task", ctx.options.recoveryTask}}, "cancelled");
        throw;
    } catch (const Error &error) {
        const bool rolledBack = ctx.performRollback(db);
        markAborted(QStringLiteral("failed"), QString::fromUtf8(error.what()), rolledBack);
        db.audit("app.install", ctx.appid, {{"error", QString::fromUtf8(error.what())}, {"stage", ctx.stage},
                                            {"container", ctx.prefix}, {"sha256", ctx.hash}, {"recovery_task", ctx.options.recoveryTask},
                                            {"installer_state", ctx.installerState}, {"startup_evidence", error.evidence}}, "failed");
        throw;
    }

    return stageRegister(ctx);
}

void Lifecycle::stageResolve(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (!options.resumeTaskId.isEmpty() && options.resumeLatest)
        throw Error(QStringLiteral("--resume 与 --resume-latest 不能同时指定。"), 2);
    if (!options.stopAfterStage.isEmpty() && parseInstallStage(options.stopAfterStage) == InstallStage::None)
        throw Error(QStringLiteral("无效的 --stop-after-stage 阶段：%1。").arg(options.stopAfterStage), 2);
    if (options.autoWizard && (!options.interactive || !options.forceInstaller || !options.runInstaller))
        throw Error(QStringLiteral("自动操作向导需要运行交互式安装器。"));
    if (options.requireLogin && !options.launch)
        throw Error(QStringLiteral("登录验收要求安装后启动程序。"));
    ctx.origin = options.reviewed.modelOperated ? QStringLiteral("ai") : QStringLiteral("cli");
    ctx.runtimeIdentity = wineProofRuntimeIdentity();
    ctx.optionsFingerprint = computeInstallOptionsFingerprint(options, ctx.origin, wine, ctx.runtimeIdentity);
    ctx.info = prepare(ctx.source, options.reviewed);
    ctx.hash = value(ctx.info, "sha256");
    ctx.appid = value(ctx.info, "appid");
    ctx.checkpoint.sha256 = ctx.hash;
    ctx.checkpoint.appid = ctx.appid;
    ctx.checkpoint.sourceExe = value(ctx.info["plan"].toObject(), "source_exe");
    ctx.checkpoint.state.insert(QStringLiteral("origin"), ctx.origin);
    ctx.checkpoint.state.insert(QStringLiteral("options_fingerprint"), ctx.optionsFingerprint);
    if (!wine.isEmpty())
        ctx.checkpoint.state.insert(QStringLiteral("wine_version"), wine);

    if (options.acceptInstallerLicense) {
        if (options.reviewed.expectedSha != ctx.hash) throw Error(QStringLiteral("安装许可授权与原包不匹配。"));
        db.audit("installer.license_consent", ctx.appid, {{"sha256", ctx.hash}, {"scope", "this_installation"}});
    }
    ctx.fileLock.emplace(paths.root + "/locks/" + ctx.hash, false);

    // Resolve recovery / state expectations BEFORE already-installed check and checkpoint creation (R8).
    ctx.repairs = strings(options.verifiedWindow["runtime_repairs"].toArray());
    if (!options.recoveryTask.isEmpty()) {
        static const QRegularExpression taskId(QStringLiteral("\\A[0-9a-f]{32}\\z"));
        if (!options.interactive || !options.forceInstaller || !options.runInstaller || !options.launch
                || !options.remoteTrialUrl.isEmpty() || options.reviewed.expectedSha != ctx.hash
                || !taskId.match(options.recoveryTask).hasMatch())
            throw Error(QStringLiteral("交互恢复必须使用原安装包，并在安装后验证启动。"));
        const auto row = db.one(
            "SELECT e.detail_json FROM audit e WHERE e.target=? AND e.action='ai.task.result' "
            "AND json_extract(e.detail_json,'$.payload.status')='interactive-required' "
            "AND EXISTS (SELECT 1 FROM audit f WHERE f.target=e.target AND f.action='ai.task.evidence' "
            "AND json_extract(f.detail_json,'$.stage')='fingerprint' "
            "AND json_extract(f.detail_json,'$.payload.sha256')=?) ORDER BY e.id DESC LIMIT 1",
            {options.recoveryTask, ctx.hash});
        if (row.isEmpty())
            throw Error(QStringLiteral("找不到与安装包匹配的交互恢复任务。"));
        ctx.handoff = parseJson(value(row, "detail_json").toUtf8()).toObject()["payload"].toObject();
        ctx.repairs = strings(ctx.handoff["runtime_repairs"].toArray());
        if ((!ctx.repairs.isEmpty() && !options.dependencies) || (ctx.handoff["require_login"] == true && !options.requireLogin))
            throw Error(QStringLiteral("交互安装须沿用原任务的依赖和登录验收要求。"));
    }
    ctx.expectedTitle = value(ctx.handoff, "ready_window");
    ctx.recordedState = value(ctx.handoff.isEmpty() ? options.verifiedWindow : ctx.handoff, "expected_state");
    if (!options.expectedState.isEmpty() && (!QStringList{"service", "component"}.contains(options.expectedState)
            || (!ctx.recordedState.isEmpty() && ctx.recordedState != options.expectedState)))
        throw Error(QStringLiteral("安装验收类型与任务不符。"));
    ctx.requestedState = ctx.recordedState.isEmpty() ? options.expectedState : ctx.recordedState;
    ctx.serviceOnly = ctx.requestedState == "service";
    ctx.componentOnly = ctx.requestedState == "component";
    ctx.strictTarget = ctx.serviceOnly ? QString::fromLatin1(DetectService)
        : ctx.componentOnly ? QString::fromLatin1(DetectComponent) : QString{};
    if (!ctx.strictTarget.isEmpty() && (options.requireLogin || !options.launch || !options.runInstaller))
        throw Error(QStringLiteral("服务或组件验收需要执行安装并保留所选验收目标。"));

    // R8: Handle already-installed hit BEFORE creating/touching any install_tasks row.
    const auto existing = db.one("SELECT * FROM apps WHERE exe_sha256=? ORDER BY id DESC LIMIT 1", {ctx.hash});
    if (value(ctx.info, "hit") == "installed" || (!existing.isEmpty() && QFileInfo(value(existing, "entry")).isFile())) {
        if (!options.custom.isEmpty())
            throw Error(QStringLiteral("此应用已安装，未执行本地依赖。"));
        const auto container = db.one("SELECT * FROM containers WHERE id=?", {field(existing, "container_id")});
        const auto prefix = validatedPrefix(paths, container);
        if (ctx.componentOnly)
            throw Error(QStringLiteral("已有记录属于可运行应用，缺少此任务要求的组件文件证明。"));
        if (ctx.serviceOnly)
            verifyLaunch(value(existing, "appid"), false, true);
        else if (!ctx.expectedTitle.isEmpty())
            verifyDetectedWindow(paths, drivePath(prefix, value(existing, "entry")), prefix, value(container, "arch"),
                                 options.requireLogin ? QStringLiteral("login") : QString{}, true, ctx.expectedTitle);
        else if (options.requireLogin)
            verifyLaunch(value(existing, "appid"), true);
        else if (options.launch)
            manage("run", value(existing, "appid"), true);
        ctx.earlyResult = outcome("already-installed", existing, {}, prefix, options.launch);
        ctx.earlyDone = true;
        return;
    }

    // Phase 3.2 (R3/R4/R6/R7/R8): Evaluate --resume / --resume-latest BEFORE writing any 'running' row.
    if (!options.resumeTaskId.isEmpty() || options.resumeLatest) {
        InstallCheckpoint cp = !options.resumeTaskId.isEmpty()
            ? loadInstallCheckpoint(db, options.resumeTaskId)
            : findResumableCheckpoint(db, ctx.hash, ctx.origin);
        if (!options.resumeTaskId.isEmpty() && !cp.isValid())
            throw Error(QStringLiteral("找不到指定的安装任务检查点：%1").arg(options.resumeTaskId));
        if (cp.isValid()) {
            const QString savedPrefix = value(cp.state, "prefix");
            // R7: Strictly verify persisted prefix and entry reside inside managed containers / drive_c.
            const bool prefixInBounds = !savedPrefix.isEmpty()
                && !QFileInfo(savedPrefix).isSymLink()
                && !QFileInfo(QFileInfo(savedPrefix).absolutePath()).isSymLink()
                && containedPath(savedPrefix, paths.containers());
            const bool prefixOk = prefixInBounds && healthy(savedPrefix);
            const QString savedEntry = value(cp.state, "entry");
            const QString savedEntrySha = value(cp.state, "entry_sha256");
            bool entryInBounds = savedEntry.isEmpty();
            bool entryOk = false;
            if (prefixOk && !savedEntry.isEmpty() && !QFileInfo(savedEntry).isSymLink()
                    && containedPath(savedEntry, savedPrefix + QStringLiteral("/drive_c"))
                    && QFileInfo(savedEntry).isFile()) {
                entryInBounds = true;
                try {
                    entryOk = savedEntrySha.isEmpty() || sha256(savedEntry) == savedEntrySha;
                } catch (...) {
                    entryOk = false;
                }
            }
            ResumeValidation rv;
            rv.currentFileSha = ctx.hash;
            rv.expectedOrigin = ctx.origin;
            rv.expectedOptionsFingerprint = ctx.optionsFingerprint;
            rv.currentWineVersion = wine;
            rv.currentRulesVersion = RulesVersion;
            rv.requiresTrial = options.trial && options.runInstaller;
            rv.prefixInsideManagedRoot = savedPrefix.isEmpty() || prefixInBounds;
            rv.prefixHealthy = prefixOk;
            rv.entryInsidePrefix = entryInBounds;
            rv.entryExistsWithMatchingSha = entryOk;
            rv.explicitTaskResume = !options.resumeTaskId.isEmpty();
            const auto decision = computeResumeStage(cp, rv);
            if (!options.resumeTaskId.isEmpty() && (decision.rejected || !decision.canResume))
                throw Error(decision.reason);
            if (decision.canResume) {
                ctx.loadedCheckpoint = cp;
                ctx.checkpoint = cp;
                ctx.checkpoint.status = QStringLiteral("running");
                ctx.checkpoint.errorMessage.clear();
                ctx.checkpoint.state.insert(QStringLiteral("origin"), ctx.origin);
                ctx.checkpoint.state.insert(QStringLiteral("options_fingerprint"), ctx.optionsFingerprint);
                if (!wine.isEmpty())
                    ctx.checkpoint.state.insert(QStringLiteral("wine_version"), wine);
                ctx.formal.taskId = cp.taskId;
                ctx.resumeFrom = decision.resumeStage;
                ctx.resumed = true;
                ctx.resumedFromStage = installStageName(decision.resumeStage);
                db.audit("install.resume", ctx.appid, {
                    {"task_id", cp.taskId},
                    {"last_completed_stage", installStageName(cp.lastCompletedStage)},
                    {"resume_stage", ctx.resumedFromStage},
                    {"reason", decision.reason}
                });
            }
        }
    }

    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Resolve)) {
        ctx.markStageRunning(db, InstallStage::Resolve);
        ctx.markStageCompleted(db, paths, wine, InstallStage::Resolve);
    }
}

void Lifecycle::stagePlan(InstallContext &ctx)
{
    const auto &options = ctx.options;
    ctx.applicationLock.emplace(applicationLockPath(paths, ctx.appid), false);

    // R2: ALWAYS construct the freshly confirmed plan first and verify its hash against the checkpoint.
    ctx.plan = ctx.info["plan"].toObject();
    ctx.path = value(ctx.plan, "source_exe");
    if (ctx.plan["needs_extraction"].toBool())
        throw Error(QStringLiteral("请先解压压缩包，再打开其中的 Windows 安装程序。"));

    {
        const auto verifiedArch = value(ctx.handoff.isEmpty() ? options.verifiedWindow : ctx.handoff, "arch");
        if (!verifiedArch.isEmpty() && verifiedArch != "unknown" && verifiedArch != archFor(ctx.plan)) {
            if ((!options.reviewed.modelOperated && ctx.handoff.isEmpty())
                    || ctx.plan["arch"] != "x86" || ctx.plan["installer"] != "nsis" || verifiedArch != "x64")
                throw Error(QStringLiteral("正式安装的架构与试装验证不一致。"));
            ctx.plan["arch"] = verifiedArch;
        }
        const auto verifiedVersion = value(ctx.handoff.isEmpty() ? options.verifiedWindow : ctx.handoff, "win_version");
        if (!verifiedVersion.isEmpty() && verifiedVersion != ctx.plan["win_version"].toString()) {
            if ((!options.reviewed.modelOperated && ctx.handoff.isEmpty()) || ctx.plan["win_version"] != "win7" || verifiedVersion != "win10")
                throw Error(QStringLiteral("正式安装的 Windows 版本与试装不一致。"));
            ctx.plan["win_version"] = verifiedVersion;
        }
        if (!ctx.repairs.isEmpty()) {
            if ((!options.reviewed.modelOperated && options.recoveryTask.isEmpty()) || !options.dependencies)
                throw Error(QStringLiteral("正式安装需要使用试装验收的运行库。"));
            addRuntimeRepairs(ctx.plan, ctx.repairs);
        }
        if (!options.offlineRetry.isEmpty()) {
            bool needsWin10 = false;
            QJsonArray reasons;
            const auto planArch = archFor(ctx.plan);
            for (const auto &item : options.offlineRetry) {
                const auto failure = item.toObject();
                auto proposed = offlineStartupRepairs(failure, planArch, ctx.hash, wine);
                const auto log = failure["installer_log_evidence"].toObject();
                const bool missingMono = failure["reason"] == "missing_runtime" && failure["wine_mono_missing"] == true;
                const bool missingFramework = (failure["reason"] == "installer_framework_missing"
                        && log["framework_installer_missing"] == true && log["msi_mono_certificate_store_unimplemented"] != true)
                        || (failure["reason"] == "installer_msi_framework_required" && log["msi_mono_certificate_store_unimplemented"] != true);
                if ((missingMono || (proposed.isEmpty() && missingFramework)) && !cachedWineMono(wine).isEmpty())
                    proposed = QStringList{"wine-mono"};
                const bool windows = (failure["reason"] == "installer_windows_version_rejected" && ctx.plan["win_version"] == "win7")
                    || (failure["reason"] == "installer_msi_windows_required"
                        && failure["installer_log_evidence"].toObject()["msi_required_windows"] == "win10");
                if (proposed.isEmpty() && !windows)
                    throw Error(QStringLiteral("未找到与本次启动错误匹配的离线运行库。"));
                if (log["msi_mono_certificate_store_unimplemented"] == true && proposed.contains("dotnet48"))
                    ctx.repairs.removeAll("wine-mono");
                ctx.repairs.append(proposed);
                needsWin10 |= windows;
                reasons.append(failure["reason"]);
            }
            ctx.repairs.removeDuplicates();
            addRuntimeRepairs(ctx.plan, ctx.repairs);
            if (needsWin10 || hasOfflineDotnet(ctx.repairs) || ctx.repairs.contains(WebView2Runtime)
                    || ctx.repairs.contains(LocalPackagesFolder) || ctx.repairs.contains(DeveloperMode))
                ctx.plan["win_version"] = "win10";
            db.audit("deps.offline.retry", ctx.appid, {{"sha256", ctx.hash}, {"reasons", reasons},
                        {"runtime_verbs", jsonArray(ctx.repairs)}, {"win_version", ctx.plan["win_version"]}});
        }
    }

    ctx.arch = archFor(ctx.plan);
    ctx.version = value(ctx.plan, "win_version");
    ctx.prefixWinVersion = ctx.version;
    ctx.installer = value(ctx.plan, "installer");
    if (ctx.plan["truncated_installer"].toBool()) {
        const double actualMb = ctx.plan["size"].toDouble() / (1024.0 * 1024.0);
        const double expectedMb = ctx.plan["expected_size"].toDouble() / (1024.0 * 1024.0);
        throw Error(QStringLiteral("安装文件下载不完整或已截断（实际 %1 MB，预期 %2 MB），请重新下载完整安装包。")
            .arg(actualMb, 0, 'f', 1).arg(expectedMb, 0, 'f', 1),
            1, {{"reason", "corrupted_or_truncated_installer"},
                {"actual_size", ctx.plan["size"]}, {"expected_size", ctx.plan["expected_size"]}});
    }
    if (ctx.plan["nsis_crc_mismatch"].toBool() && ctx.plan["pe_checksum_mismatch"].toBool()) {
        throw Error(bi("安装包完整性校验失败（NSIS 内嵌 CRC32 与 PE 校验和均与文件数据不一致），文件可能已损坏或传输不完整，请重新获取完整安装包。",
                       "Installer integrity check failed (both embedded NSIS CRC32 and PE checksum mismatch). The file appears corrupted or incomplete; please obtain a fresh copy."),
            1, {{"reason", "corrupted_or_truncated_installer"},
                {"nsis_crc_mismatch", true}, {"pe_checksum_mismatch", true}});
    }
    ctx.custom = reviewDependencies(options.custom, ctx.arch);
    if (!ctx.strictTarget.isEmpty()) ctx.plan["expected_state"] = ctx.requestedState;
    if (!ctx.custom.isEmpty())
        ctx.plan.insert("local_dependencies", ctx.custom);
    ctx.initialPlanHash = canonicalPlanHash(ctx.plan);

    // R2: Compare newly confirmed plan hash against checkpointed initial_plan_hash BEFORE mutating checkpoint!
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Plan)) {
        const QString savedPlanHash = !value(ctx.loadedCheckpoint.state, "initial_plan_hash").isEmpty()
            ? value(ctx.loadedCheckpoint.state, "initial_plan_hash")
            : value(ctx.loadedCheckpoint.state, "hash_plan");
        if (!options.offlineRetry.isEmpty() || (!savedPlanHash.isEmpty() && savedPlanHash != ctx.initialPlanHash)) {
            if (!options.resumeTaskId.isEmpty()) {
                ctx.checkpoint = InstallCheckpoint{};
                throw Error(QStringLiteral("当前确认的安装计划与检查点计划哈希不一致，请去掉 --resume 重新安装。"));
            }
            ctx.resumed = false;
            ctx.resumeFrom = InstallStage::Plan;
            ctx.resumedFromStage.clear();
        } else if (ctx.loadedCheckpoint.state.value(QStringLiteral("plan")).isObject()) {
            // Plan hash matched: restore any post-formal in-place win_version upgrade (R5) & verbs.
            ctx.plan = ctx.loadedCheckpoint.state.value(QStringLiteral("plan")).toObject();
            ctx.arch = archFor(ctx.plan);
            ctx.version = value(ctx.plan, "win_version");
            ctx.installer = value(ctx.plan, "installer");
            if (!value(ctx.loadedCheckpoint.state, "prefix_win_version").isEmpty())
                ctx.prefixWinVersion = value(ctx.loadedCheckpoint.state, "prefix_win_version");
        }
    }
    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Plan))
        ctx.markStageRunning(db, InstallStage::Plan);

    ctx.args = options.forceInstaller ? QStringList{} : installerArguments(ctx.plan);
    const auto activeRecipeForInstall = !options.recipe.isEmpty() ? options.recipe : ctx.plan["recipe"].toObject();
    if (!options.forceInstaller)
        applyRecipeToInstallerArguments(ctx.args, activeRecipeForInstall);
    else if (ctx.installer == "nsis" && ctx.plan["nsis_crc_mismatch"] == true)
        ctx.args.prepend(QStringLiteral("/NCRC"));
    ctx.applicationWindows = installerApplicationWindows(ctx.hash);
    ctx.shared = wineRuntimeWow64() && options.remoteTrialUrl.isEmpty();
    ctx.owner = ctx.shared ? QStringLiteral("shared-wow64") : ctx.appid;
    ctx.prefixArch = ctx.shared ? QStringLiteral("x64") : ctx.arch;

    // R5 & R7: On resume past Provision, bind directly to the validated checkpoint prefix (not recomputed from upgraded win10).
    const QString savedPrefix = value(ctx.loadedCheckpoint.state, "prefix");
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Provision)
            && !savedPrefix.isEmpty()
            && !QFileInfo(savedPrefix).isSymLink()
            && !QFileInfo(QFileInfo(savedPrefix).absolutePath()).isSymLink()
            && containedPath(savedPrefix, paths.containers())) {
        ctx.prefix = savedPrefix;
    } else {
        ctx.prefix = prefixPath(paths, ctx.owner, ctx.prefixWinVersion, ctx.prefixArch);
    }

    if (ctx.shared) {
        ctx.sharedLock.emplace(applicationLockPath(paths, ctx.owner), false);
        ctx.sharedLock->trackManagedPrefix(ctx.prefix);
    } else {
        ctx.applicationLock->trackManagedPrefix(ctx.prefix);
    }

    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Plan)
            && ctx.loadedCheckpoint.state.contains(QStringLiteral("verbs"))) {
        ctx.verbs = strings(ctx.loadedCheckpoint.state.value(QStringLiteral("verbs")).toArray());
    } else {
        ctx.verbs = options.dependencies && (options.reviewed.modelOperated || value(provider(paths), "provider") != "offline")
            ? runtimeVerbs(ctx.plan) : ctx.repairs;
        if (const auto host = nativeMessagingContract(ctx.hash); options.dependencies && !host.isEmpty()) {
            const auto runtime = value(host, "runtime");
            if (!ctx.verbs.contains(runtime)) ctx.verbs.append(runtime);
        }
    }
    ctx.portable = !options.forceInstaller && value(ctx.plan, "kind") == "executable"
        && (ctx.installer == "none" || ctx.installer == "pyinstaller");
    if (!ctx.portable && options.runInstaller && ctx.args.isEmpty() && !options.interactive)
        throw Error(QStringLiteral("无已知的静默安装参数，请使用交互安装。"));
    if (!ctx.custom.isEmpty() && !options.runInstaller)
        throw Error(QStringLiteral("本地依赖只能在应用安装时添加。"));

    ctx.hashPlan = digest(ctx.plan);
    ctx.timeout = options.timeout;
    ctx.runtimeTimeout = options.runtimeTimeout > 0 ? options.runtimeTimeout : ctx.timeout;
    if (ctx.verbs.contains(QStringLiteral("dotnet48")) && options.offlineRetry.isEmpty() && !cachedWineMono(wine).isEmpty()) {
        ctx.verbs.removeAll(QStringLiteral("dotnet48"));
        if (!ctx.verbs.contains(QStringLiteral("wine-mono")))
            ctx.verbs.append(QStringLiteral("wine-mono"));
        ctx.notes.append(QStringLiteral("初装已自动优先使用内置离线 Wine Mono（支持 .NET Framework 2.0–4.8.1）替代耗时较长的原生 dotnet48。"));
    }

    // R3: Compute exact trial environment signature and enforce Trial if requested without valid trial proof.
    bool interactiveDependency = false;
    for (const auto &item : ctx.custom)
        interactiveDependency |= item.toObject()["interactive"].toBool();
    const bool trialRequiredNow = options.trial && options.runInstaller && !ctx.portable
        && !ctx.args.isEmpty() && !interactiveDependency;
    if (trialRequiredNow) {
        QJsonObject trialEnv{
            {QStringLiteral("wine"), wine},
            {QStringLiteral("win_version"), ctx.version},
            {QStringLiteral("arch"), ctx.arch},
            {QStringLiteral("verbs"), jsonArray(ctx.verbs)},
            {QStringLiteral("installer"), ctx.installer},
            {QStringLiteral("args"), jsonArray(ctx.args)},
            {QStringLiteral("strict_target"), ctx.strictTarget},
            {QStringLiteral("license"), options.acceptInstallerLicense}
        };
        ctx.trialEnvSig = digest(trialEnv);
        if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Trial)) {
            const bool hadTrial = ctx.loadedCheckpoint.state.value(QStringLiteral("trial_performed")).toBool();
            const QString savedSig = value(ctx.loadedCheckpoint.state, "trial_env_sig");
            if (ctx.runtimeIdentity.isEmpty() || !hadTrial || savedSig != ctx.trialEnvSig) {
                ctx.resumeFrom = InstallStage::Trial;
                ctx.resumedFromStage = installStageName(InstallStage::Trial);
                ctx.notes.append(QStringLiteral("检查点缺少匹配的隔离试装记录，已安全回退至 trial 阶段重新试装。"));
            }
        }
    }

    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Plan))
        ctx.markStageCompleted(db, paths, wine, InstallStage::Plan);
}

void Lifecycle::stageApprove(InstallContext &ctx)
{
    const auto &options = ctx.options;
    // R2: NEVER skip local approval token issuance/verification, approve audit, or dependency caching on resume!
    const bool skipRemoteTrialAuth = ctx.resumed
        && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Approve)
        && ctx.loadedCheckpoint.state.value(QStringLiteral("trial_performed")).toBool();
    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Approve))
        ctx.markStageRunning(db, InstallStage::Approve);
    if (!options.remoteTrialUrl.isEmpty() && !skipRemoteTrialAuth) {
        const auto remote = provider(paths);
        if (value(remote, "provider") != "remote" || value(remote, "url") != options.remoteTrialUrl
                || !strings(remote["capabilities"].toArray()).contains("trial:approved-installers")
                || ctx.portable || !options.runInstaller || ctx.args.isEmpty() || !ctx.verbs.isEmpty() || !ctx.custom.isEmpty()
                || wine.isEmpty() || sha256(ctx.path) != ctx.hash)
            throw Error(QStringLiteral("远程试装要求已登记的静默安装器、匹配环境和无额外依赖的计划。"));
        try {
            ctx.trial = authorizeRemoteTrial(remote, {{"sha256", ctx.hash}, {"installer", ctx.installer}, {"args", jsonArray(ctx.args)},
                {"environment", QJsonObject{{"arch", ctx.arch}, {"win_version", ctx.version}, {"wine", wine}}}}, ctx.hashPlan);
            ctx.trialPerformed = true;
        } catch (const Error &error) {
            db.audit("preinstall.remote", ctx.appid, {{"error", QString::fromUtf8(error.what())}}, "failed");
            throw Error(QStringLiteral("远程试装未放行。%1").arg(QString::fromUtf8(error.what())));
        }
        db.audit("preinstall.remote", ctx.appid, ctx.trial);
        ctx.notes.append(QStringLiteral("已使用服务端隔离试装证据并消费一次性放行。"));
    }
    if (!verifyApproval(paths, issueApproval(paths, ctx.hashPlan), ctx.hashPlan))
        throw Error(QStringLiteral("本机放行令牌校验失败。"));
    db.audit("approve", ctx.appid, {{"plan_hash", ctx.hashPlan}, {"resumed", ctx.resumed}});
    if (!ctx.custom.isEmpty()) {
        try { cacheDependencies(db, paths, ctx.custom); }
        catch (const Error &error) {
            db.audit("deps.custom.prepare", ctx.appid, {{"error", QString::fromUtf8(error.what())}}, "failed");
            throw;
        }
        db.audit("deps.custom.approve", ctx.appid, {{"win_version", ctx.version}, {"arch", ctx.arch}, {"items", ctx.custom}});
    }
    if (!ctx.resumed || installStageOrder(ctx.resumeFrom) <= installStageOrder(InstallStage::Approve))
        ctx.markStageCompleted(db, paths, wine, InstallStage::Approve);
}

void Lifecycle::stageTrial(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Trial)) {
        ctx.trial = ctx.loadedCheckpoint.state.value(QStringLiteral("trial")).toObject();
        ctx.trialPerformed = ctx.loadedCheckpoint.state.value(QStringLiteral("trial_performed")).toBool();
        for (const auto &verb : strings(ctx.trial["runtime_verbs"].toArray()))
            if (!ctx.verbs.contains(verb))
                ctx.verbs.append(verb);
        if (sha256(ctx.path) != ctx.hash)
            throw Error(QStringLiteral("安装文件在确认后已发生变化。"));
        ctx.notes.append(QStringLiteral("已从中断检查点恢复，跳过重复试装。"));
        return;
    }
    ctx.markStageRunning(db, InstallStage::Trial);
    bool interactiveDependency = false;
    for (const auto &item : ctx.custom)
        interactiveDependency |= item.toObject()["interactive"].toBool();
    if (ctx.trial.isEmpty() && options.trial && options.runInstaller && !ctx.portable && !ctx.args.isEmpty() && !interactiveDependency) {
        QJsonObject environment{{"version", 2}, {"wine", wine}, {"wine_runtime_identity", ctx.runtimeIdentity}, {"win_version", ctx.version}, {"arch", ctx.arch},
                                {"verbs", jsonArray(ctx.verbs)}, {"installer", ctx.installer}, {"args", jsonArray(ctx.args)}};
        const auto runtime = wineRuntimeDirectory();
        if (!runtime.isEmpty())
            environment["wine_runtime"] = runtime;
        if (!ctx.custom.isEmpty()) {
            QJsonArray list;
            for (const auto &item : ctx.custom) {
                const auto dep = item.toObject();
                list.append(QJsonArray{dep["kind"], dep["name"], dep["sha256"], dep["args"]});
            }
            environment["local_dependencies"] = list;
        }
        if (options.acceptInstallerLicense)
            environment["installer_license_authorized"] = true;
        if (!ctx.strictTarget.isEmpty()) environment["expected_state"] = ctx.requestedState;
        if (!ctx.applicationWindows.isEmpty()) environment["application_windows"] = ctx.applicationWindows;
        const auto cacheKey = digest(environment);
        const auto binary = db.one("SELECT id FROM binaries WHERE sha256=?", {ctx.hash});
        const auto previous = db.one("SELECT * FROM preinstalls WHERE binary_id=? ORDER BY id DESC LIMIT 1",
                                     {field(binary, "id")});
        auto difference = previous.isEmpty() ? QJsonObject{} : parseJson(value(previous, "diff_json").toUtf8()).toObject();
        if (!ctx.runtimeIdentity.isEmpty() && ctx.strictTarget.isEmpty() && !wine.isEmpty() && value(previous, "result") == "ok" && value(difference, "environment") == cacheKey) {
            difference.remove("environment");
            ctx.trial = {{"status", "reused"}, {"exit_code", previous["exit_code"]}, {"diff", difference},
                         {"runtime_verbs", difference["runtime_verbs"]}};
            ctx.trialPerformed = true;
            db.audit("preinstall.cache", ctx.appid);
            {
                auto reused = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer, ctx.verbs, cacheKey, 0,
                                              QStringLiteral("reused"), {}, now(), ctx.trial);
                reused.taskId = ctx.formal.taskId;
                recordAttemptQuietly(&db, reused);
            }
        } else {
            const int trialTimeout = qMin(ctx.timeout, 900);
            QSet<QString> attemptedFrameworks = QSet<QString>::fromList(ctx.verbs);
            int trialNumber = 0;
            for (;;) {
                const double trialStarted = now();
                try {
                    ctx.trial = performTrial(paths, ctx.path, ctx.plan, ctx.verbs,
                                             {qMin(ctx.runtimeTimeout, 900), trialTimeout}, &db, ctx.custom,
                                             ctx.strictTarget, options.acceptInstallerLicense);
                } catch (const TaskCancelled &) {
                    auto cancelled = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer, ctx.verbs, cacheKey, ++trialNumber,
                                                     QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), trialStarted, {});
                    cancelled.taskId = ctx.formal.taskId;
                    recordAttemptQuietly(&db, cancelled);
                    throw;
                }
                if (!ctx.strictTarget.isEmpty() && ctx.trial["status"] == "ok" && !targetProof(ctx.strictTarget, ctx.trial))
                    ctx.trial["status"] = "failed";
                {
                    const bool passed = value(ctx.trial, "status") == "ok";
                    auto failureCode = passed ? QString{} : value(ctx.trial, "reason");
                    if (!passed && failureCode.isEmpty() && value(ctx.trial, "status") == "timeout")
                        failureCode = QStringLiteral("installer_timeout");
                    auto record = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer, ctx.verbs, cacheKey, ++trialNumber,
                                                  passed ? QStringLiteral("passed") : QStringLiteral("failed"),
                                                  failureCode, trialStarted, ctx.trial);
                    record.taskId = ctx.formal.taskId;
                    record.failureOwner = value(ctx.trial, "failure_owner");
                    recordAttemptQuietly(&db, record);
                }
                if (value(ctx.trial, "status") == "ok" || !options.dependencies)
                    break;
                const auto evidence = ctx.trial["installer_log_evidence"].toObject();
                QStringList missing;
                for (const auto &component : strings(evidence["msi_required_components"].toArray())) {
                    if (component == PowerShellRuntime && !ctx.verbs.contains(PowerShellRuntime))
                        missing.append(PowerShellRuntime);
                    if (component == "vcruntime" && !ctx.verbs.contains("vcrun2022")) {
                        const auto cache = winetricksCache();
                        const QFileInfo folder(cache + '/' + runtimeCacheSubdirectory("vcrun2022"));
                        if (!cache.isEmpty() && !folder.isSymLink() && folder.isDir()
                                && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty())
                            missing.append("vcrun2022");
                    }
                }
                if (!missing.isEmpty()) {
                    ctx.verbs.append(missing);
                    ctx.notes.append(QStringLiteral("试装缺少容器运行库（%1），已补齐后重新试装。").arg(missing.join(", ")));
                    continue;
                }
                const auto framework = classicFrameworkVersion(evidence);
                const bool monoStore = evidence["msi_mono_certificate_store_unimplemented"] == true;
                if (framework.isEmpty() && !monoStore && evidence["custom_action_clr_missing"] != true && evidence["framework_installer_missing"] != true)
                    break;
                const auto matching = offlineStartupRepairs(
                    {{"reason", "installer_framework_missing"}, {"installer_log_evidence", evidence}}, ctx.arch, ctx.hash, wine);
                const QString repair = matching.isEmpty() ? QStringLiteral("wine-mono") : matching.first();
                if (attemptedFrameworks.contains(repair) || (matching.isEmpty()
                        && (monoStore || cachedWineMono(wine).isEmpty())))
                    break;
                for (const auto &previousVerb : {QStringLiteral("dotnet40"), QStringLiteral("dotnet48"), QStringLiteral("wine-mono")})
                    ctx.verbs.removeAll(previousVerb);
                ctx.verbs.append(repair);
                attemptedFrameworks.insert(repair);
                if (monoStore)
                    ctx.notes.append(QStringLiteral("试装的 MSI 在 Wine Mono 写入证书时失败，已选择离线 .NET Framework 4.8 重新试装。"));
                else
                    ctx.notes.append(QStringLiteral("试装记录了 .NET Framework %1 前置条件，已加入离线运行库 %2 重新试装。")
                        .arg(framework.isEmpty() ? QStringLiteral("CLR") : framework, repair));
            }
            difference = ctx.trial["diff"].toObject();
            difference.insert("environment", cacheKey);
            if (!ctx.trial["runtime_verbs"].toArray().isEmpty())
                difference.insert("runtime_verbs", ctx.trial["runtime_verbs"]);
            db.query("INSERT INTO preinstalls(binary_id,diff_json,runtime_dlls_json,exit_code,duration_ms,result,created_at) "
                     "VALUES(?,?,?,?,?,?,?)", {field(binary, "id"), compact(difference), compact(ctx.trial["runtime_dlls"].toArray()),
                    field(ctx.trial, "exit_code"), field(ctx.trial, "duration_ms"), field(ctx.trial, "status"), now()});
            db.audit("preinstall", ctx.appid, ctx.trial, value(ctx.trial, "status"));
            if (value(ctx.trial, "status") != "ok")
                throw Error(QStringLiteral("预安装失败（%1，退出码 %2）。\n%3").arg(value(ctx.trial, "status"))
                            .arg(ctx.trial["exit_code"].toInt()).arg(value(ctx.trial, "log_tail")));
            ctx.trial.remove("log_tail");
            ctx.trialPerformed = true;
        }
    } else if (options.trial && interactiveDependency) {
        ctx.notes.append(QStringLiteral("本地运行库需要交互安装，此次直接进行正式安装。"));
    }
    for (const auto &verb : strings(ctx.trial["runtime_verbs"].toArray()))
        if (!ctx.verbs.contains(verb))
            ctx.verbs.append(verb);
    if (sha256(ctx.path) != ctx.hash)
        throw Error(QStringLiteral("安装文件在确认后已发生变化。"));
    ctx.markStageCompleted(db, paths, wine, InstallStage::Trial);
}

void Lifecycle::stageProvision(InstallContext &ctx)
{
    const auto &options = ctx.options;
    // R1: Run desktop, symlink, running-process, and rollback-backup safety checks BEFORE any resume skip!
    if (((ctx.requiresWindow && !ctx.skipFormalVerify && !ctx.console && !ctx.serviceOnly && !ctx.componentOnly) || options.autoWizard)
            && command("xwininfo", {"-root", "-stats"}, 2000).exitCode != 0)
        throw Error(QStringLiteral("无法读取正式桌面上的窗口。请在已登录的桌面会话里运行 ExeHarbor。"));
    if (QFileInfo(ctx.prefix).isSymLink() || QFileInfo(QFileInfo(ctx.prefix).absolutePath()).isSymLink())
        throw Error(QStringLiteral("容器路径包含符号链接。"));

    const bool skippingProvision = ctx.resumed
        && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Provision)
        && healthy(ctx.prefix);
    if (skippingProvision) {
        // R1: Restore whether this task originally created the prefix so rollback cleans up or restores properly.
        ctx.prefixCreatedByTask = ctx.loadedCheckpoint.state.value(QStringLiteral("prefix_created_by_task")).toBool();
        ctx.existed = !ctx.prefixCreatedByTask;
    } else {
        ctx.existed = QFileInfo::exists(ctx.prefix);
        ctx.prefixCreatedByTask = !ctx.existed;
    }

    if (ctx.protectExisting && ctx.existed && QFileInfo::exists(ctx.prefix)) {
        if (running(ctx.prefix, ctx.arch))
            throw Error(QStringLiteral("请先关闭此 Wine 容器内正在运行的程序，以便安全安装和回滚。"));
        ctx.rollback = std::make_unique<QTemporaryDir>(QFileInfo(ctx.prefix).absolutePath() + "/.install-XXXXXX");
        if (!ctx.rollback->isValid())
            throw Error(QStringLiteral("无法为共用容器创建安装回滚目录。"));
        checkedCommand("cp", {"-a", "--reflink=auto", "--", ctx.prefix, ctx.rollback->filePath("saved")}, 180000);
        ctx.backupReady = true;
    }

    if (skippingProvision) {
        // R5: Lookup container by prefixWinVersion (matching actual prefix path, even after win7->win10 upgrade).
        auto containerRow = db.one("SELECT id,path FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                   {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch});
        if (!containerRow.isEmpty() && absolutePath(value(containerRow, "path")) == absolutePath(ctx.prefix)) {
            ctx.containerId = identifier(containerRow);
        } else {
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
                     "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
                     {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, ctx.prefix, wine, now()});
            ctx.containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                                {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
        }
        ctx.dependencyResult = ctx.loadedCheckpoint.state.value(QStringLiteral("dependency_result")).toObject();
        ctx.notes.append(QStringLiteral("已复用检查点容器与已装运行库（并已重建安全回滚备份），跳过 provision 阶段。"));
        return;
    }

    ctx.markStageRunning(db, InstallStage::Provision);
    ctx.reportStage("formal_prefix");
    if (!healthy(ctx.prefix)) {
        appendLog(paths, "container.log", ("Create prefix " + ctx.prefix + '\n').toUtf8());
        initialize(ctx.prefix, ctx.arch, ctx.version);
    } else {
        seedPrefixFonts(ctx.prefix, ctx.arch, true);
    }
    db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
             "VALUES(?,?,?,?,?,'ready',?,'install') ON CONFLICT(appid,win_version,arch) "
             "DO UPDATE SET path=excluded.path,wine_version=excluded.wine_version,status='ready'",
             {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch, ctx.prefix, wine, now()});
    ctx.containerId = identifier(db.one("SELECT id FROM containers WHERE appid=? AND win_version=? AND arch=?",
                                        {ctx.owner, ctx.prefixWinVersion, ctx.prefixArch}));
    db.audit("container.ensure", ctx.appid, {{"container_id", double(ctx.containerId)}, {"path", ctx.prefix}, {"created", !ctx.existed}});
    ctx.reportStage("formal_dependencies");
    installVerbs(paths, ctx.prefix, ctx.arch, ctx.verbs, ctx.runtimeTimeout, ctx.version, ctx.hash);
    if (options.dependencies) {
        ctx.dependencyResult = {{"verbs", jsonArray(ctx.verbs)}, {"ok", true}};
        db.audit("deps.install", ctx.appid, {{"verbs", jsonArray(ctx.verbs)}});
        if (!options.recoveryTask.isEmpty()) {
            ctx.dependencyResult["recovery_task"] = options.recoveryTask;
            db.audit("deps.recovery", ctx.appid, {{"task_id", options.recoveryTask}, {"verbs", jsonArray(ctx.repairs)}});
        }
    }
    ctx.customResult = applyDependencies(db, paths, ctx.prefix, ctx.plan, ctx.custom, "install", ctx.timeout, {}, ctx.containerId);
    ctx.markStageCompleted(db, paths, wine, InstallStage::Provision);
}

void Lifecycle::stageFormal(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Formal)) {
        const QString savedEntry = value(ctx.loadedCheckpoint.state, "entry");
        const QString savedEntrySha = value(ctx.loadedCheckpoint.state, "entry_sha256");
        bool entryValid = false;
        if (!savedEntry.isEmpty() && !QFileInfo(savedEntry).isSymLink()
                && containedPath(savedEntry, ctx.prefix + QStringLiteral("/drive_c"))
                && QFileInfo(savedEntry).isFile()) {
            try {
                entryValid = savedEntrySha.isEmpty() || sha256(savedEntry) == savedEntrySha;
            } catch (...) {
                entryValid = false;
            }
        }
        if (entryValid) {
            // R12: Always re-verify shared-prefix entry conflicts before trusting skipped formal entry.
            if (ctx.shared && !db.one("SELECT id FROM apps WHERE container_id=? AND lower(entry)=lower(?) AND appid<>?",
                                      {ctx.containerId, savedEntry, ctx.appid}).isEmpty())
                throw Error(QStringLiteral("此安装器会覆盖共用前缀内的其他已安装应用，已停止安装。"));
            if (ctx.shared) {
                const auto entryFile = QFileInfo(savedEntry).fileName();
                const auto peers = db.all("SELECT entry,exe_sha256 FROM apps WHERE container_id=? AND appid<>?",
                                          {ctx.containerId, ctx.appid});
                for (const auto &item : peers) {
                    const auto peer = item.toObject();
                    if (QFileInfo(value(peer, "entry")).fileName().compare(entryFile, Qt::CaseInsensitive) == 0
                            && (!ctx.applicationWindows.isEmpty() || !installerApplicationWindows(value(peer, "exe_sha256")).isEmpty()))
                        throw Error(QStringLiteral("两个应用使用同名入口，共用前缀无法独立设置它们的 Windows 版本。"), 1,
                                    {{"reason", "application_windows_version_conflict"}});
                }
            }
            ctx.entry = savedEntry;
            ctx.entrySha256 = savedEntrySha;
            if (!value(ctx.loadedCheckpoint.state, "app_type").isEmpty())
                ctx.appType = value(ctx.loadedCheckpoint.state, "app_type");
            if (ctx.loadedCheckpoint.state.contains(QStringLiteral("has_main_window")))
                ctx.hasMainWindow = ctx.loadedCheckpoint.state.value(QStringLiteral("has_main_window")).toBool();
            ctx.installerState = ctx.loadedCheckpoint.state.value(QStringLiteral("installer_state")).toObject();
            ctx.dependencyResult = ctx.loadedCheckpoint.state.value(QStringLiteral("dependency_result")).toObject();
            ctx.notes.append(QStringLiteral("已复用检查点已安装程序入口，跳过重复运行安装器。"));
            return;
        }
    }

    // R10: Initialize formal attempt record ONLY when formal stage actually executes!
    {
        const auto task = ctx.formal.taskId;
        ctx.formal = cliTrialAttempt(ctx.hash, ctx.plan, wine, ctx.version, ctx.arch, ctx.installer,
                                     ctx.verbs, {}, 1, {}, {}, now(), {});
        ctx.formal.stage = QStringLiteral("formal");
        ctx.formal.taskId = task;
        ctx.formalExecuted = true;
    }
    ctx.requiresVerifyBaseline = ctx.requiresWindow && !ctx.skipFormalVerify
        && (options.forceInstaller || !ctx.readinessMode.isEmpty());
    ctx.markStageRunning(db, InstallStage::Formal);
    auto &prefix = ctx.prefix;
    auto &arch = ctx.arch;
    auto &version = ctx.version;
    auto &plan = ctx.plan;
    auto &path = ctx.path;
    auto &hash = ctx.hash;
    auto &appid = ctx.appid;
    auto &installer = ctx.installer;
    auto &args = ctx.args;
    auto &verbs = ctx.verbs;
    auto &notes = ctx.notes;
    auto &entry = ctx.entry;
    auto &custom = ctx.custom;
    auto &customResult = ctx.customResult;
    auto &dependencyResult = ctx.dependencyResult;
    auto &installerState = ctx.installerState;
    auto &appType = ctx.appType;
    auto &hasMainWindow = ctx.hasMainWindow;
    const auto &handoff = ctx.handoff;
    const auto &readinessMode = ctx.readinessMode;
    const auto &applicationWindows = ctx.applicationWindows;
    const bool portable = ctx.portable;
    const bool shared = ctx.shared;
    const bool existed = ctx.existed;
    const bool requiresWindow = ctx.requiresWindow;
    const bool skipFormalVerify = ctx.skipFormalVerify;
    const bool serviceOnly = ctx.serviceOnly;
    const bool componentOnly = ctx.componentOnly;
    const int timeout = ctx.timeout;
    const int runtimeTimeout = ctx.runtimeTimeout;
    const qint64 containerId = ctx.containerId;

    ctx.reportStage("formal_installer");
    if (requiresWindow && (options.forceInstaller || !readinessMode.isEmpty())) {
        ctx.beforeInstallRecords = installationRecords(prefix);
        ctx.beforeInstallRegistry = registry(prefix);
    }
    if (portable) {
        entry = portableDestination(prefix, plan, path, shared || requiresWindow);
        verifiedCopy(path, entry, hash);
    } else if (options.runInstaller) {
        const bool compareInstallFiles = !existed || shared || options.forceInstaller || !custom.isEmpty();
        if (compareInstallFiles) ctx.beforeInstallFiles = snapshot(prefix);
        const auto &previous = ctx.beforeInstallFiles;
        const auto logFamily = installerRunLogFamily(installer, hash, prefix, arch, options.autoWizard);
        const QString temp = prefix + "/drive_c/windows/temp";
        std::unique_ptr<QTemporaryDir> diagnostic;
        QString logPath;
        if (!logFamily.isEmpty() && (installer == "msi" || !options.autoWizard)
                && containedPath(QFileInfo(temp).canonicalFilePath(), prefix)) {
            diagnostic = std::make_unique<QTemporaryDir>(temp + "/exeharbor-logs-XXXXXX");
            if (diagnostic->isValid())
                logPath = diagnostic->filePath("setup.log");
        }
        if (installer == "squirrel" && !verbs.contains(QStringLiteral("wine-mono")) && !cachedWineMono(wine).isEmpty()) {
            try {
                installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                verbs.append(QStringLiteral("wine-mono"));
                notes.append(QStringLiteral("Squirrel 安装引导器需要 .NET 运行时，已自动装入本机缓存的 Wine Mono。"));
                appendLog(paths, "container.log", "proactively installed cached wine-mono for squirrel installer\n");
            } catch (const Error &) {}
        }
        auto execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false, options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                      options.verifiedWindow.value("installer_payload").toObject(), version);
        auto installerFailed = [](const InstallerRun &exec) {
            if (exec.needsRestart()) return false;
            if (!exec.burnFailure.isEmpty()) return true;
            if (exec.process.timedOut) return true;
            if (exec.nativeExit >= 0) return exec.nativeExit != 0;
            return exec.process.exitCode != 0;
        };
        auto decodeLog = [](const QByteArray &raw) -> QString {
            if (raw.isEmpty()) return {};
            return decodeAutoText(raw);
        };
        auto checkInnoCompletedLog = [&](InstallerRun &exec) {
            if (!exec.process.timedOut || logFamily != "inno" || logPath.isEmpty())
                return;
            const auto logText = decodeLog(readInstallerLog(logPath, logFamily));
            if (logText.contains(QStringLiteral("Installation process succeeded."))
                    || logText.contains(QStringLiteral("Log closed."))) {
                const auto env = wineEnv(prefix, arch);
                command(wineTool("wineserver", prefix), {"-k"}, 15000, env);
                exec.process.timedOut = false;
                exec.process.exitCode = 0;
                exec.nativeExit = 0;
                notes.append(QStringLiteral("Inno 安装日志已确认安装成功（结束时残留托盘/自启子进程），已安全收尾。"));
                appendLog(paths, "container.log", "inno setup.log confirmed completion after post-install child hang\n");
            }
        };
        checkInnoCompletedLog(execution);
        auto checkMsiCompletedLog = [&](InstallerRun &exec) {
            if (!exec.process.timedOut || installer != "msi" || logPath.isEmpty())
                return;
            const auto logEv = installerLogEvidence(readInstallerLog(logPath, logFamily),
                                                    exec.process.output + '\n' + exec.process.error, true, hash);
            if (logEv["msi_last_action"] == "INSTALL"
                    && logEv["msi_last_action_completed"] == true
                    && logEv["msi_action_failed"] != true) {
                command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                exec.process.timedOut = false;
                exec.process.exitCode = 0;
                exec.nativeExit = 0;
                notes.append(QStringLiteral("MSI 安装日志已确认 INSTALL 完成（残留后置子进程导致超时），已安全收尾。"));
                appendLog(paths, "container.log", "msi setup.log confirmed INSTALL completion after post-install child hang\n");
            }
        };
        checkMsiCompletedLog(execution);
        if (installerFailed(execution) && !execution.process.timedOut && version == "win7" && !options.autoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const bool win10Retryable = execution.windowsRejected
                || ((installer == "inno" || installer == "inno-vscode") && code == 1)
                || (installer == "nsis" && (code == 2 || code == 118))
                || (installer == "wix" && code == 1)
                || (installer == "msi" && (code == 1603 || code == 67));
            if (win10Retryable) {
                const auto env = wineEnv(prefix, arch);
                const auto cfg = command(wineTool("wine", prefix), {"winecfg", "-v", "win10"}, 30000, env);
                command(wineTool("wineserver", prefix), {"-w"}, 15000, env);
                if (cfg.exitCode == 0) {
                    version = QStringLiteral("win10");
                    plan["win_version"] = version;
                    notes.append(QStringLiteral("安装器在 win7 下退出码 %1，已自动切换容器为 win10 重试安装。").arg(code));
                    appendLog(paths, "container.log",
                              QStringLiteral("auto-upgraded prefix to win10 after %1 exit=%2\n").arg(installer).arg(code).toUtf8());
                    execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                             options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                             options.verifiedWindow.value("installer_payload").toObject(), version);
                    checkInnoCompletedLog(execution);
                }
            }
        }
        if (installerFailed(execution) && !execution.process.timedOut && installer == "nsis" && !options.autoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const bool hasScope = std::any_of(args.cbegin(), args.cend(), [](const QString &a) {
                return a.compare(QStringLiteral("/allusers"), Qt::CaseInsensitive) == 0
                    || a.compare(QStringLiteral("/currentuser"), Qt::CaseInsensitive) == 0;
            });
            if (code == 36 && !hasScope) {
                auto retryArgs = args;
                retryArgs.append(QStringLiteral("/allusers"));
                notes.append(QStringLiteral("NSIS MultiUser 返回退出码 36，已自动追加 /allusers 重试安装。"));
                appendLog(paths, "container.log", "auto-retrying NSIS MultiUser installer with /allusers\n");
                execution = runInstaller(paths, prefix, arch, path, installer, retryArgs, timeout, false,
                                         options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                         options.verifiedWindow.value("installer_payload").toObject(), version);
            }
        }
        if (installerFailed(execution) && !execution.process.timedOut && logFamily == "inno" && !options.autoWizard) {
            const auto logText = decodeLog(readInstallerLog(logPath, logFamily));
            const bool hasLang = std::any_of(args.cbegin(), args.cend(), [](const QString &a) {
                return a.startsWith(QStringLiteral("/LANG="), Qt::CaseInsensitive);
            });
            if (!hasLang && logText.contains(QStringLiteral("Unknown custom message name"), Qt::CaseInsensitive)) {
                auto retryArgs = args;
                retryArgs.append(QStringLiteral("/LANG=english"));
                notes.append(QStringLiteral("Inno 安装脚本在当前语言缺少自定义消息定义，已自动切换 /LANG=english 重试安装。"));
                appendLog(paths, "container.log", "auto-retrying Inno installer with /LANG=english after missing custom message\n");
                execution = runInstaller(paths, prefix, arch, path, installer, retryArgs, timeout, false,
                                         options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                         options.verifiedWindow.value("installer_payload").toObject(), version);
                checkInnoCompletedLog(execution);
            }
        }
        if (installerFailed(execution) && logFamily == "inno" && !options.autoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const auto logData = readInstallerLog(logPath, logFamily);
            const auto logText = decodeLog(logData);
            const auto logEvidence = installerLogEvidence(logData, execution.process.output + '\n' + execution.process.error, execution.process.timedOut, hash);
            const int modernMajor = logEvidence["modern_dotnet_major"].toInt(0);
            if (modernMajor >= 6 && !cachedDotnetDesktop(modernMajor, arch).isEmpty()) {
                const auto dnVerb = QStringLiteral("dotnetdesktop%1").arg(modernMajor);
                if (!verbs.contains(dnVerb)) {
                    try {
                        if (execution.process.timedOut)
                            command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                        installVerbs(paths, prefix, arch, {dnVerb}, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(dnVerb);
                        notes.append(QStringLiteral("Inno 安装前置要求 .NET %1 Runtime，已自动装入本机离线缓存并重试安装。").arg(modernMajor));
                        appendLog(paths, "container.log", QStringLiteral("auto-installed cached %1 after inno failure\n").arg(dnVerb).toUtf8());
                        execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                 options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                                 options.verifiedWindow.value("installer_payload").toObject(), version);
                        checkInnoCompletedLog(execution);
                    } catch (const Error &) {}
                }
            } else if (!execution.process.timedOut && code == 1 && modernMajor < 6
                       && !cachedWineMono(wine).isEmpty() && !verbs.contains(QStringLiteral("wine-mono"))) {
                const bool dotnetMention = logText.contains(QStringLiteral(".NET"), Qt::CaseInsensitive)
                    || logText.contains(QStringLiteral("DotNet"), Qt::CaseInsensitive)
                    || logText.contains(QStringLiteral("InitializeSetup returned False"), Qt::CaseInsensitive)
                    || logText.contains(QStringLiteral("InitializeSetup raised an exception"), Qt::CaseInsensitive)
                    || logText.isEmpty();
                if (dotnetMention) {
                    try {
                        installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(QStringLiteral("wine-mono"));
                        notes.append(QStringLiteral("Inno 前置检查失败，已自动装入本机缓存的 Wine Mono 运行库并重试安装。"));
                        appendLog(paths, "container.log", "auto-installed cached wine-mono after inno exit=1\n");
                        execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                 options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                                 options.verifiedWindow.value("installer_payload").toObject(), version);
                        checkInnoCompletedLog(execution);
                    } catch (const Error &) {}
                }
            }
        }
        if (installerFailed(execution) && !execution.process.timedOut && installer == "msi" && !options.autoWizard) {
            const int code = execution.nativeExit >= 0 ? execution.nativeExit : execution.process.exitCode;
            const auto rawLog = readInstallerLog(logPath, logFamily);
            const QString combinedOutput = QString::fromUtf8(execution.process.output + '\n' + execution.process.error)
                + QLatin1Char('\n') + decodeAutoText(rawLog);
            const bool hasAddLocal = std::any_of(args.cbegin(), args.cend(), [](const QString &a) {
                return a.startsWith(QStringLiteral("ADDLOCAL="), Qt::CaseInsensitive);
            });
            if ((code == 1603 || code == 67) && !hasAddLocal
                    && combinedOutput.contains(QStringLiteral("Node.js website.url"), Qt::CaseInsensitive)) {
                auto retryArgs = args;
                retryArgs.append(QStringLiteral("ADDLOCAL=NodeRuntime,npm"));
                notes.append(QStringLiteral("MSI 在写入 .url 快捷方式时返回 1603，已使用 ADDLOCAL=NodeRuntime,npm 自动重试。"));
                appendLog(paths, "container.log", "auto-retrying Node.js MSI with ADDLOCAL=NodeRuntime,npm\n");
                execution = runInstaller(paths, prefix, arch, path, installer, retryArgs, timeout, false,
                                         options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                         options.verifiedWindow.value("installer_payload").toObject(), version);
                checkMsiCompletedLog(execution);
            }
        }
        if (installerFailed(execution) && !options.autoWizard) {
            const auto combinedRaw = execution.process.output + '\n' + execution.process.error;
            auto failLog = installerLogEvidence(readInstallerLog(logPath, logFamily), combinedRaw, execution.process.timedOut, hash);
            for (auto it = execution.burnFailure.constBegin(); it != execution.burnFailure.constEnd(); ++it)
                failLog.insert(it.key(), it.value());
            for (auto it = execution.childMsiFailure.constBegin(); it != execution.childMsiFailure.constEnd(); ++it)
                failLog.insert(it.key(), it.value());
            if (installer == "msi" && !execution.process.timedOut)
                addMsiFailureEvidence(failLog, path, prefix, arch, version, execution.nativeExit, execution.process.exitCode);
            const auto execFail = installerExecutionFailure(execution.process.timedOut, execution.process.exitCode, failLog, combinedRaw);
            const auto failReason = value(execFail, "reason");
            const bool monoStore = failLog["msi_mono_certificate_store_unimplemented"] == true;
            const bool needsClassicClr = !monoStore
                && (failReason == "installer_framework_missing"
                    || failReason == "installer_msi_framework_required"
                    || failLog["custom_action_clr_missing"] == true
                    || failLog["framework_installer_missing"] == true
                    || failLog["inno_framework_wait"] == true
                    || strings(execFail["missing_dlls"].toArray()).contains(QStringLiteral("mscoree.dll")));
            if (needsClassicClr && !verbs.contains(QStringLiteral("wine-mono")) && !cachedWineMono(wine).isEmpty()) {
                try {
                    if (execution.process.timedOut)
                        command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                    installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                    verbs.append(QStringLiteral("wine-mono"));
                    notes.append(QStringLiteral("安装阶段检测到 .NET Framework / CLR 依赖缺失（%1），已自动装入内置离线 Wine Mono 并重试安装。").arg(failReason));
                    appendLog(paths, "container.log", QStringLiteral("auto-installed bundled wine-mono after %1\n").arg(failReason).toUtf8());
                    execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                             options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                             options.verifiedWindow.value("installer_payload").toObject(), version);
                    checkInnoCompletedLog(execution);
                    checkMsiCompletedLog(execution);
                } catch (const Error &) {}
            } else if (!execution.process.timedOut && failReason == "missing_runtime") {
                const auto hinted = runtimeHints(strings(execFail["missing_dlls"].toArray()));
                const auto cache = winetricksCache();
                QStringList cachedRepairs;
                if (!cache.isEmpty()) {
                    for (const auto &v : hinted) {
                        if (verbs.contains(v)) continue;
                        const QFileInfo folder(cache + '/' + runtimeCacheSubdirectory(v));
                        if (!folder.isSymLink() && folder.isDir()
                                && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty())
                            cachedRepairs.append(v);
                    }
                }
                if (!cachedRepairs.isEmpty()) {
                    try {
                        installVerbs(paths, prefix, arch, cachedRepairs, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(cachedRepairs);
                        notes.append(QStringLiteral("安装程序缺少系统运行库（%1），已自动从本地 winetricks 缓存补齐并重试安装。").arg(cachedRepairs.join(", ")));
                        appendLog(paths, "container.log", QStringLiteral("auto-installed cached %1 after installer missing_runtime\n").arg(cachedRepairs.join(",")).toUtf8());
                        execution = runInstaller(paths, prefix, arch, path, installer, args, timeout, false,
                                                 options.autoWizard, logPath, options.acceptInstallerLicense, hash,
                                                 options.verifiedWindow.value("installer_payload").toObject(), version);
                        checkInnoCompletedLog(execution);
                        checkMsiCompletedLog(execution);
                    } catch (const Error &) {}
                }
            }
        }
        if (!execution.installerPayload.isEmpty()) dependencyResult["installer_payload"] = execution.installerPayload;
        if (!execution.bootstrapEvidence.isEmpty()) dependencyResult["bootstrap_environment"] = execution.bootstrapEvidence;
        if (!execution.runtimeFile.isEmpty()) installerState["runtime_file_repair"] = execution.runtimeFile;
        if (execution.nativeExit >= 0)
            installerState["installer_native_exit_code"] = execution.nativeExit;
        if (execution.needsRestart()) {
            installerState["installer_execution"] = "restart_pending";
            ctx.reportStage("formal_restart");
            finishInstallerRestart(paths, prefix, arch, execution);
            installerState["installer_execution"] = "restart_completed";
        } else {
            try {
                if (!execution.burnFailure.isEmpty())
                    throw Error(QStringLiteral("安装引导器应用失败（%1）。")
                        .arg(value(execution.burnFailure, "burn_apply_hresult")));
                failInstaller(execution.process, execution.nativeExit);
            } catch (const Error &error) {
                const auto output = execution.process.output + '\n' + execution.process.error;
                auto log = installerLogEvidence(readInstallerLog(logPath, logFamily), output, execution.process.timedOut, hash);
                for (auto it = execution.burnFailure.constBegin(); it != execution.burnFailure.constEnd(); ++it)
                    log.insert(it.key(), it.value());
                for (auto it = execution.childMsiFailure.constBegin(); it != execution.childMsiFailure.constEnd(); ++it)
                    log.insert(it.key(), it.value());
                if (execution.windowsRejected) log["installer_required_windows"] = "win10";
                if (execution.webViewDnsFailure) log["webview2_bootstrap_dns_failure"] = true;
                if (!execution.process.timedOut)
                    addWebViewInstallerEvidence(log, path, installer, prefix, execution.process.exitCode);
                if (installer == "msi" && !execution.process.timedOut)
                    addMsiFailureEvidence(log, path, prefix, arch, version, execution.nativeExit, execution.process.exitCode);
                auto failure = installerExecutionFailure(execution.process.timedOut, execution.process.exitCode, log, output);
                failure["installer_log_evidence"] = log;
                throw Error(QString::fromUtf8(error.what()), 1, failure);
            }
        }
        if ((!readinessMode.isEmpty() || options.forceInstaller)
                && startupError(execution.process.output + execution.process.error))
            throw Error(QStringLiteral("安装器退出后仍检测到错误。请检查 container.log。"));
        if (skipFormalVerify && appType == "component") {
            QJsonObject component = options.verifiedWindow;
            if (value(component, "mode").isEmpty())
                component["mode"] = readinessMode.isEmpty() ? QStringLiteral("component_registry") : readinessMode;
            component["installer_native_exit_code"] = installerState["installer_native_exit_code"];
            component["installer_execution"] = installerState["installer_execution"];
            component["formal_verification_skipped"] = true;
            QString componentKey = value(component, "product_code");
            if (componentKey.isEmpty()) componentKey = QStringLiteral("component:") + hash;
            if (component["mode"] == "vulkan_runtime") componentKey = "vulkan:" + hash;
            if (component["mode"] == "vfw_codec") componentKey = "vfw:" + hash;
            if (component["mode"] == "winmerge_plugin") componentKey = "winmerge:" + hash;
            if (component["mode"] == "shell_extension") componentKey = "shell:" + hash;
            if (component["mode"] == "native_messaging_host") componentKey = "native-messaging:" + hash;
            db.query("INSERT INTO local_components(container_id,product_code,sha256,evidence_json,created_at) "
                     "VALUES(?,?,?,?,?) ON CONFLICT(container_id,product_code) DO UPDATE SET sha256=excluded.sha256,"
                     "evidence_json=excluded.evidence_json,created_at=excluded.created_at",
                     {containerId, componentKey, hash, compact(component), now()});
            db.audit("component.install", appid, component);
            ctx.markStageCompleted(db, paths, wine, InstallStage::Register);
            ctx.checkpoint.status = QStringLiteral("completed");
            saveInstallCheckpointQuietly(&db, ctx.checkpoint);
            pruneInstallTasksQuietly(&db);
            ctx.earlyResult = {{"status", "installed-component"}, {"appid", appid}, {"plan", plan}, {"container_path", prefix},
                               {"component_verified", false}, {"launch_verified", false},
                               {"formal_verification_skipped", true}, {"app_type", appType},
                               {"has_main_window", false}, {"readiness", component},
                               {"install_task_id", ctx.checkpoint.taskId}};
            ctx.earlyDone = true;
            return;
        }
        if (!options.requireLogin && !serviceOnly && (handoff.isEmpty() || componentOnly) && custom.isEmpty()
                && (options.verifiedWindow.isEmpty() || readinessMode == "component_registry" || readinessMode == "vulkan_runtime" || readinessMode == "vfw_codec" || readinessMode == "winmerge_plugin" || readinessMode == "shell_extension" || readinessMode == "native_messaging_host")) {
            auto component = inspectInstallerComponent(path, installer, arch, wineEnv(prefix, arch), hash,
                installer == "wix" ? readInstallerLog(logPath, {}) : QByteArray{});
            if (component.contains("reason"))
                throw Error(QStringLiteral("未核实原包组件及其宿主功能。"), 1, component);
            if (componentOnly && !targetProof(DetectComponent, component)) {
                const auto host = obsModuleEvidence(paths, prefix, previous, hash, wineEnv(prefix, arch));
                if (!host.isEmpty())
                    throw Error(QStringLiteral("需要在 OBS Studio 中验证插件功能。"), 1, host);
                throw Error(QStringLiteral("未核实原包对应的组件及其验收证据。"), 1, {{"reason", "component_evidence_missing"}});
            }
            if (readinessMode == "vulkan_runtime" && (!componentProof(component) || component["mode"] != readinessMode
                    || component != options.verifiedWindow["runtime_receipt"].toObject()))
                throw Error(QStringLiteral("正式安装的 Vulkan 加载器或设备枚举结果与试装不一致。"), 1, {{"reason", "vulkan_runtime_unverified"}});
            if ((readinessMode == "winmerge_plugin" || readinessMode == "shell_extension" || readinessMode == "native_messaging_host")
                    && (!componentProof(component) || component["mode"] != readinessMode
                    || component != options.verifiedWindow["plugin_receipt"].toObject()))
                throw Error(QStringLiteral("正式安装的插件或宿主功能与试装不一致。"), 1,
                            {{"reason", readinessMode == "native_messaging_host" ? "native_messaging_protocol_unverified"
                                : readinessMode == "shell_extension" ? "shell_handler_unverified" : "plugin_function_unverified"}});
            if (readinessMode == "vfw_codec" && (!componentProof(component)
                    || component["mode"] != "vfw_codec" || component["package_sha256"] != options.verifiedWindow["package_sha256"]
                    || component["installed_files"] != options.verifiedWindow["installed_files"]
                    || component["activated_handlers"] != options.verifiedWindow["activated_handlers"]
                    || component["lossless_bgr24"] != options.verifiedWindow["lossless_bgr24"]))
                throw Error(QStringLiteral("正式安装的编解码驱动或功能与试装不一致。"), 1, {{"reason", "component_evidence_missing"}});
            if (readinessMode == "component_registry") {
                QStringList fields{"mode", "framework_sdk", "msbuild_tools", "product_code", "installed_files"};
                if (componentOnly)
                    fields.append({"verified_key_files", "verified_registry_files", "verified_payload_files"});
                if (options.verifiedWindow.contains("products"))
                    fields.append({"products", "architecture_exclusions"});
                QStringList differences;
                for (const auto &field : fields)
                    if (component.value(field) != options.verifiedWindow.value(field))
                        differences.append(field);
                if (!componentProof(component) || !differences.isEmpty())
                    throw Error(QStringLiteral("正式安装的 MSI 产品或组件文件与试装不一致。"), 1,
                                {{"reason", "component_evidence_missing"}, {"component_receipt_differences", jsonArray(differences)}});
            }
            if (componentProof(component)) {
                ctx.reportStage("formal_verification");
                if (installerState.contains("runtime_file_repair")) component["runtime_file_repair"] = installerState["runtime_file_repair"];
                component["installer_native_exit_code"] = installerState["installer_native_exit_code"];
                component["installer_execution"] = installerState["installer_execution"];
                if (options.verifyFormal)
                    options.verifyFormal(component);
                QString componentKey = value(component, "product_code");
                if (component["mode"] == "vulkan_runtime") componentKey = "vulkan:" + hash;
                if (component["mode"] == "vfw_codec") componentKey = "vfw:" + hash;
                if (component["mode"] == "winmerge_plugin") componentKey = "winmerge:" + hash;
                if (component["mode"] == "shell_extension") componentKey = "shell:" + hash;
                if (component["mode"] == "native_messaging_host") componentKey = "native-messaging:" + hash;
                db.query("INSERT INTO local_components(container_id,product_code,sha256,evidence_json,created_at) "
                         "VALUES(?,?,?,?,?) ON CONFLICT(container_id,product_code) DO UPDATE SET sha256=excluded.sha256,"
                         "evidence_json=excluded.evidence_json,created_at=excluded.created_at",
                         {containerId, componentKey, hash, compact(component), now()});
                db.audit("component.install", appid, component);
                ctx.markStageCompleted(db, paths, wine, InstallStage::Register);
                ctx.checkpoint.status = QStringLiteral("completed");
                saveInstallCheckpointQuietly(&db, ctx.checkpoint);
                pruneInstallTasksQuietly(&db);
                ctx.earlyResult = {{"status", "installed-component"}, {"appid", appid}, {"plan", plan}, {"container_path", prefix},
                                   {"component_verified", true}, {"launch_verified", false}, {"readiness", component},
                                   {"install_task_id", ctx.checkpoint.taskId}};
                ctx.earlyDone = true;
                return;
            }
        }
        entry = waitForInstalledEntries(prefix, plan, compareInstallFiles ? &previous : nullptr, serviceOnly).value(0);
        if (entry.isEmpty() && logFamily == "installshield" && execution.nativeExit == 0) {
            const auto failure = installShieldPrerequisiteFailure(readInstallerLog(logPath, logFamily));
            if (!failure.isEmpty())
                throw Error(QStringLiteral("InstallShield 在启动产品安装前停止，需要离线 .NET Framework 4.8。"), 1, failure);
        }
        if (entry.isEmpty() && compareInstallFiles && !options.requireLogin && !serviceOnly
                && (handoff.isEmpty() || componentOnly)) {
            const auto host = obsModuleEvidence(paths, prefix, previous, hash, wineEnv(prefix, arch));
            if (!host.isEmpty())
                throw Error(QStringLiteral("已安装 OBS 插件，需要在匹配的 OBS Studio 宿主中验证加载和功能。"), 1, host);
        }
    } else {
        ctx.checkpoint.status = QStringLiteral("interrupted");
        saveInstallCheckpointQuietly(&db, ctx.checkpoint);
        ctx.earlyResult = outcome("prepared", plan, plan, prefix, false, notes, ctx.trial, dependencyResult);
        ctx.earlyResult.insert(QStringLiteral("install_task_id"), ctx.checkpoint.taskId);
        ctx.earlyDone = true;
        return;
    }
    if (componentOnly)
        throw Error(QStringLiteral("正式安装缺少原包对应的组件完整性证明。"), 1, {{"reason", "component_evidence_missing"}});
    ctx.reportStage("formal_entry");
    if (!options.verifiedWindow.isEmpty()) {
        auto verifiedEntry = value(options.verifiedWindow, "verified_entry");
        const auto suffix = value(options.verifiedWindow, "profile_entry");
        if (!suffix.isEmpty()) {
            const auto profile = command(wineTool("wine", prefix), {"cmd", "/d", "/c", "echo %USERPROFILE%"}, 10000, wineEnv(prefix, arch));
            const auto folder = QString::fromUtf8(profile.output).trimmed().replace('\\', '/');
            const auto user = folder.mid(QStringLiteral("C:/users/").size());
            if (profile.exitCode != 0 || !folder.startsWith("C:/users/", Qt::CaseInsensitive)
                    || !safeComponent(user) || user.contains('\r') || user.contains('\n'))
                throw Error(QStringLiteral("无法辨认正式 Wine 前缀的用户目录。"));
            verifiedEntry = "drive_c/users/" + user + '/' + suffix;
        }
        if (!verifiedEntry.isEmpty()) {
            entry = drivePath(prefix, prefix + '/' + verifiedEntry);
            const auto expectedEntrySha = value(options.verifiedWindow, "entry_sha256");
            if (!verifiedEntry.startsWith("drive_c/") || !QFileInfo(entry).isFile()
                    || (!expectedEntrySha.isEmpty() && sha256(entry) != expectedEntrySha))
                throw Error(QStringLiteral("正式安装的程序入口与试装验证的文件不一致。"));
        }
    }
    if ((entry.isEmpty() || !QFileInfo(drivePath(prefix, entry)).isFile())
            && !(skipFormalVerify && !hasMainWindow))
        throw Error(QStringLiteral("未在 Wine 前缀中找到可启动的程序。"));
    if (!options.verifiedWindow.contains("app_type") && !entry.isEmpty()
            && appType == "gui" && isConsoleExecutable(entry)) {
        appType = QStringLiteral("console");
        hasMainWindow = false;
    }
    if (!entry.isEmpty()) {
        const QFileInfo entryInfo(entry);
        int neededMajor = 0;
        const QString rcPath = entryInfo.dir().filePath(entryInfo.completeBaseName() + QStringLiteral(".runtimeconfig.json"));
        if (QFileInfo(rcPath).isFile()) {
            QByteArray raw = readFile(rcPath);
            if (raw.startsWith("\xEF\xBB\xBF"))
                raw = raw.mid(3);
            const auto rcDoc = parseJson(raw).toObject();
            const auto ro = rcDoc["runtimeOptions"].toObject();
            QList<QJsonObject> fws;
            if (ro["framework"].isObject())
                fws.append(ro["framework"].toObject());
            for (const auto &v : ro["frameworks"].toArray())
                if (v.isObject()) fws.append(v.toObject());
            for (const auto &fw : fws) {
                const auto fwName = value(fw, "name");
                const auto fwVer = value(fw, "version");
                if (fwName.contains(QStringLiteral("WindowsDesktop"), Qt::CaseInsensitive)
                        || fwName.contains(QStringLiteral("NETCore"), Qt::CaseInsensitive)) {
                    const int maj = fwVer.section('.', 0, 0).toInt();
                    if (maj >= 6 && maj > neededMajor)
                        neededMajor = maj;
                }
            }
        }
        if (neededMajor == 0 && entryInfo.isFile() && entryInfo.size() <= 128 * 1024 * 1024) {
            QFile bin(entry);
            if (bin.open(QIODevice::ReadOnly)) {
                QByteArray sample = bin.read(2 * 1024 * 1024);
                constexpr qint64 tailLimit = 4 * 1024 * 1024;
                if (entryInfo.size() > 2 * 1024 * 1024) {
                    const qint64 tailPos = qMax<qint64>(2 * 1024 * 1024, entryInfo.size() - tailLimit);
                    if (bin.seek(tailPos))
                        sample.append(bin.read(tailLimit));
                }
                if (sample.contains("Microsoft.WindowsDesktop.App") || sample.contains("Microsoft.NETCore.App")) {
                    static const QRegularExpression embeddedFw(
                        R"rx("name"\s*:\s*"Microsoft\.(?:WindowsDesktop|NETCore)\.App"\s*,\s*"version"\s*:\s*"(\d{1,2})\.)rx");
                    const auto text = QString::fromLatin1(sample.constData(), sample.size());
                    for (auto it = embeddedFw.globalMatch(text); it.hasNext();) {
                        const int maj = it.next().captured(1).toInt();
                        if (maj >= 6 && maj > neededMajor)
                            neededMajor = maj;
                    }
                }
            }
        }
        if (neededMajor >= 6 && !cachedDotnetDesktop(neededMajor, arch).isEmpty()) {
            const QString sharedDir = prefix + QStringLiteral("/drive_c/Program Files/dotnet/shared/Microsoft.WindowsDesktop.App");
            const auto installedVers = QDir(sharedDir).entryList(
                {QStringLiteral("%1.*").arg(neededMajor)}, QDir::Dirs | QDir::NoDotAndDotDot);
            const auto dnVerb = QStringLiteral("dotnetdesktop%1").arg(neededMajor);
            if (installedVers.isEmpty() && !verbs.contains(dnVerb)) {
                try {
                    installVerbs(paths, prefix, arch, {dnVerb}, qMin(runtimeTimeout, 180), version, hash);
                    verbs.append(dnVerb);
                    notes.append(QStringLiteral("检测到应用依赖 .NET %1 Desktop Runtime，已自动从本地缓存装入。").arg(neededMajor));
                    appendLog(paths, "container.log", QStringLiteral("auto-installed %1 for %2\n").arg(dnVerb, entryInfo.fileName()).toUtf8());
                } catch (const Error &) {}
            }
        }
        const auto entryImports = executableImportLibraries(entry);
        if (neededMajor == 0 && (isManagedExecutable(entry) || entryImports.contains(QStringLiteral("mscoree.dll")))
                && !verbs.contains(QStringLiteral("wine-mono"))
                && !cachedWineMono(wine).isEmpty()
                && !QDir(prefix + QStringLiteral("/drive_c/windows/mono")).exists()) {
            try {
                installVerbs(paths, prefix, arch, {QStringLiteral("wine-mono")}, qMin(runtimeTimeout, 180), version, hash);
                verbs.append(QStringLiteral("wine-mono"));
                notes.append(QStringLiteral("检测到已安装入口依赖经典 .NET CLR，已自动装入内置离线 Wine Mono。"));
                appendLog(paths, "container.log", QStringLiteral("auto-installed bundled wine-mono for managed entry %1\n").arg(entryInfo.fileName()).toUtf8());
            } catch (const Error &) {}
        }
        if (!entryImports.isEmpty()) {
            const auto cache = winetricksCache();
            if (!cache.isEmpty()) {
                const auto hinted = runtimeHints(entryImports);
                QStringList neededCached;
                for (const auto &v : hinted) {
                    if (verbs.contains(v)) continue;
                    if (v != QStringLiteral("vb6run") && v != QStringLiteral("vcrun6sp6")) continue;
                    const bool alreadyPresent = (v == QStringLiteral("vb6run"))
                        ? (QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/system32/msvbvm60.dll"))
                            || QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/syswow64/msvbvm60.dll")))
                        : (QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/system32/mfc42.dll"))
                            || QFileInfo::exists(prefix + QStringLiteral("/drive_c/windows/syswow64/mfc42.dll")));
                    if (alreadyPresent) continue;
                    const QFileInfo folder(cache + '/' + runtimeCacheSubdirectory(v));
                    if (!folder.isSymLink() && folder.isDir()
                            && !QDir(folder.filePath()).entryList(QDir::Files | QDir::Readable | QDir::NoSymLinks).isEmpty())
                        neededCached.append(v);
                }
                if (!neededCached.isEmpty()) {
                    try {
                        installVerbs(paths, prefix, arch, neededCached, qMin(runtimeTimeout, 180), version, hash);
                        verbs.append(neededCached);
                        notes.append(QStringLiteral("检测到已安装程序导入经典运行库（%1），已自动从本地 winetricks 缓存补齐。").arg(neededCached.join(", ")));
                        appendLog(paths, "container.log", QStringLiteral("auto-installed cached %1 for %2\n").arg(neededCached.join(","), entryInfo.fileName()).toUtf8());
                    } catch (const Error &) {}
                }
            }
        }
    }
    if (!entry.isEmpty() && shared && !db.one("SELECT id FROM apps WHERE container_id=? AND lower(entry)=lower(?) AND appid<>?",
                          {containerId, entry, appid}).isEmpty())
        throw Error(QStringLiteral("此安装器会覆盖共用前缀内的其他已安装应用，已停止安装。"));
    if (!entry.isEmpty() && shared) {
        const auto entryFile = QFileInfo(entry).fileName();
        const auto peers = db.all("SELECT entry,exe_sha256 FROM apps WHERE container_id=? AND appid<>?", {containerId, appid});
        for (const auto &item : peers) {
            const auto peer = item.toObject();
            if (QFileInfo(value(peer, "entry")).fileName().compare(entryFile, Qt::CaseInsensitive) == 0
                    && (!applicationWindows.isEmpty() || !installerApplicationWindows(value(peer, "exe_sha256")).isEmpty()))
                throw Error(QStringLiteral("两个应用使用同名入口，共用前缀无法独立设置它们的 Windows 版本。"), 1,
                            {{"reason", "application_windows_version_conflict"}});
        }
    }
    if (!entry.isEmpty() && !applicationWindows.isEmpty()) {
        if (!matchesApplicationWindows(entry, applicationWindows))
            throw Error(QStringLiteral("已装入口与审核过的应用级 Windows 版本配置不一致。"), 1,
                        {{"reason", "application_windows_entry_unverified"}});
        applyApplicationWindows(prefix, arch, applicationWindows);
        dependencyResult["application_windows"] = applicationWindows;
        db.audit("app.windows_compatibility", appid, applicationWindows);
    }
    for (const auto &item : applyDependencies(db, paths, prefix, plan, custom, "install", timeout, entry, containerId))
        customResult.append(item);
    if (!custom.isEmpty())
        dependencyResult.insert("custom", customResult);
    ctx.markStageCompleted(db, paths, wine, InstallStage::Formal);
}

void Lifecycle::stageVerify(InstallContext &ctx)
{
    const auto &options = ctx.options;
    if (ctx.resumed && installStageOrder(ctx.resumeFrom) > installStageOrder(InstallStage::Verify)) {
        // R7: Never trust an arbitrary desktop path from SQLite; accept only managed applications/desktop path or regenerate.
        const QString savedDesktop = value(ctx.loadedCheckpoint.state, "desktop");
        const QString expectedDesktop = paths.applications() + QStringLiteral("/exe-manager-") + ctx.appid + QStringLiteral(".desktop");
        if (!savedDesktop.isEmpty() && savedDesktop == expectedDesktop && QFileInfo(savedDesktop).isFile())
            ctx.desktop = savedDesktop;
        else if (!ctx.entry.isEmpty() && (ctx.hasMainWindow || ctx.console || ctx.appType == "console"))
            ctx.desktop = appShortcut(paths, ctx.appid, ctx.name, ctx.entry, ctx.console || ctx.appType == "console");
        ctx.notes.append(QStringLiteral("已复用检查点验收结果，跳过 verify 阶段直接登记。"));
        return;
    }

    ctx.markStageRunning(db, InstallStage::Verify);
    const auto &prefix = ctx.prefix;
    const auto &arch = ctx.arch;
    const auto &entry = ctx.entry;
    const auto &appid = ctx.appid;
    const auto &hash = ctx.hash;
    const auto &handoff = ctx.handoff;
    const auto &expectedTitle = ctx.expectedTitle;
    const auto &readinessMode = ctx.readinessMode;
    const auto &plan = ctx.plan;
    const auto &installerState = ctx.installerState;
    const bool requiresWindow = ctx.requiresWindow;
    const bool skipFormalVerify = ctx.skipFormalVerify;
    const bool console = ctx.console;
    const bool serviceOnly = ctx.serviceOnly;
    const bool portable = ctx.portable;

    if (requiresWindow && skipFormalVerify) {
        db.audit("app.window", appid, {{"entry", entry}, {"title", handoff.isEmpty() ? options.verifiedWindow["title"] : QJsonValue(expectedTitle)},
                 {"container", prefix}, {"entry_sha256", entry.isEmpty() ? QString{} : sha256(entry)},
                 {"app_type", ctx.appType}, {"has_main_window", ctx.hasMainWindow},
                 {"formal_verification_skipped", true},
                 {"wine_runtime", wineRuntimeDirectory(prefix)}, {"recovery_task", options.recoveryTask}});
    } else if (requiresWindow) {
        ctx.reportStage("formal_window");
        QJsonObject evidence;
        if (!options.forceInstaller && readinessMode.isEmpty()) {
            verifyInstalledWindow(paths, entry, value(options.verifiedWindow, "title"), prefix, arch);
        } else {
            if (console) {
                QByteArray diagnostics;
                const auto argument = value(options.verifiedWindow["console_probe"].toObject(), "argument");
                evidence = observeConsole(entry, wineEnv(prefix, arch), argument, &diagnostics, hash);
                const auto expectedProbe = options.verifiedWindow["console_probe"].toObject();
                if (expectedProbe.contains("offline_bootstrap")
                        && expectedProbe["offline_bootstrap"] != evidence["console_probe"].toObject()["offline_bootstrap"])
                    throw Error(QStringLiteral("正式安装未核实试装时的离线命令行引导。"), 1, {{"reason", "console_bootstrap_unverified"}});
                if (expectedProbe["evidence"] == "publisher_sdk_script" && expectedProbe != evidence["console_probe"].toObject())
                    throw Error(QStringLiteral("正式安装的 SDK 回执与试装不一致。"), 1, {{"reason", "installer_payload_unverified"}});
                const auto expected = expectedProbe["frameworks"].toArray();
                const auto actual = evidence["console_probe"].toObject()["frameworks"].toArray();
                if (!consoleProof(evidence) || !std::all_of(expected.begin(), expected.end(),
                        [&](const QJsonValue &framework) { return actual.contains(framework); })) {
                    if (!diagnostics.isEmpty())
                        appendLog(paths, "launch.log", diagnostics);
                    throw Error(QStringLiteral("正式安装的命令行程序未通过启动验证。"));
                }
                if (!evidence.contains("installed_records"))
                    evidence["installed_records"] = jsonArray(installationRecords(prefix));
            } else {
                if (serviceOnly) {
                    evidence = inspectBackground(entry, arch, wineEnv(prefix, arch), true);
                    if (!targetProof(DetectService, evidence)) {
                        if (!evidence.contains("reason")) evidence["reason"] = "service_evidence_missing";
                        throw Error(QStringLiteral("未核实该入口拥有持续运行的 Windows 服务。"), 1, evidence);
                    }
                } else {
                    if (expectedTitle.isEmpty() && (readinessMode == "main" || readinessMode.isEmpty()))
                        evidence = publisherBrowser(paths, hash, entry, prefix, arch, 45000);
                    if (evidence.isEmpty())
                        evidence = verifyDetectedWindow(paths, entry, prefix, arch, readinessMode, false, expectedTitle, portable ? QString{} : hash,
                                                        !options.recipe.isEmpty() ? options.recipe : plan["recipe"].toObject());
                    if (!value(evidence, "reason").isEmpty() || !sameBrowserRoute(options.verifiedWindow, evidence))
                        throw Error(QStringLiteral("正式安装未核实试装时的浏览器界面。"), 1, evidence);
                }
                if (!value(options.verifiedWindow, "registration").isEmpty()
                        && (evidence["registration"] != options.verifiedWindow["registration"]
                            || evidence["service"] != options.verifiedWindow["service"]))
                    throw Error(QStringLiteral("正式安装的后台注册类型或服务名与试装不一致。"));
                verifyMsiStartupServices(evidence, entry, prefix, plan, ctx.beforeInstallFiles);
                if (evidence.value("reason") == "companion_service_not_running")
                    throw Error(QStringLiteral("正式安装的登录启动项已运行，但 MSI 声明的随附服务未通过启动验收。"), 1, evidence);
                if (evidence.value("reason") == "application_exited")
                    throw Error(QStringLiteral("随附服务检查完成后，未确认登录启动项仍在运行。"), 1, evidence);
                if (options.verifiedWindow.contains("startup_services")
                        && options.verifiedWindow["startup_services"] != evidence["startup_services"])
                    throw Error(QStringLiteral("正式安装的随附服务回执与试装不一致。"), 1, evidence);
            }
            ctx.reportStage("formal_verification");
            const auto installed = strings(evidence["installed_records"].toArray());
            QStringList records;
            for (const auto &item : installed)
                if (!ctx.beforeInstallRecords.contains(item))
                    records.append(item);
            evidence["registry_install_records"] = jsonArray(records);
            QJsonArray changed;
            const auto after = registry(prefix);
            for (auto hive = after.cbegin(); hive != after.cend(); ++hive)
                if (ctx.beforeInstallRegistry.value(hive.key()) != hive.value())
                    changed.append(hive.key());
            evidence["diff"] = QJsonObject{{"registry_changed", changed}};
            for (auto status = installerState.constBegin(); status != installerState.constEnd(); ++status)
                evidence.insert(status.key(), status.value());
            for (const auto &expected : options.verifiedWindow["registry_install_records"].toArray())
                if (!installed.contains(expected.toString()))
                    throw Error(QStringLiteral("正式安装缺少试装时写入的卸载注册项。"));
            if (options.verifiedWindow.contains("java_jar_sha256")
                    && options.verifiedWindow["java_jar_sha256"] != evidence["java_jar_sha256"])
                throw Error(QStringLiteral("正式安装的 Java 产品 JAR 与试装不一致。"));
            if (options.verifyFormal)
                options.verifyFormal(evidence);
        }
        db.audit("app.window", appid, {{"entry", entry}, {"title", handoff.isEmpty() ? options.verifiedWindow["title"] : QJsonValue(expectedTitle)},
                 {"container", prefix}, {"readiness", evidence}, {"entry_sha256", sha256(entry)},
                 {"wine_runtime_identity", wineProofRuntimeIdentity(prefix)}, {"wine_runtime", wineRuntimeDirectory(prefix)}, {"recovery_task", options.recoveryTask}});
    }
    ctx.reportStage("formal_shortcut");
    if (!entry.isEmpty() && (ctx.hasMainWindow || console || ctx.appType == "console"))
        ctx.desktop = appShortcut(paths, appid, ctx.name, entry, console || ctx.appType == "console");
    ctx.markStageCompleted(db, paths, wine, InstallStage::Verify);
}

QJsonObject Lifecycle::stageRegister(InstallContext &ctx)
{
    const auto &options = ctx.options;
    ctx.markStageRunning(db, InstallStage::Register);
    const auto &prefix = ctx.prefix;
    const auto &arch = ctx.arch;
    const auto &entry = ctx.entry;
    const auto &desktop = ctx.desktop;
    const auto &appid = ctx.appid;
    const auto &name = ctx.name;
    const auto &hash = ctx.hash;
    const auto &path = ctx.path;
    const auto &plan = ctx.plan;
    const auto &installer = ctx.installer;
    const auto &info = ctx.info;
    const auto &appType = ctx.appType;
    const bool hasMainWindow = ctx.hasMainWindow;
    const bool requiresWindow = ctx.requiresWindow;
    const bool skipFormalVerify = ctx.skipFormalVerify;
    const bool console = ctx.console;

    const auto installDirectory = installer == "portable-python-sfx"
        ? portableSfxDirectory(prefix, hash)
        : (entry.isEmpty() ? (prefix + QStringLiteral("/drive_c")) : QFileInfo(entry).absolutePath());
    const QString validOverride = validatedWineOverlayDir(paths, options.wineRuntimeOverride);
    db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window,wine_runtime_override) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(appid) DO UPDATE SET name=excluded.name,exe_sha256=excluded.exe_sha256,"
             "container_id=excluded.container_id,install_dir=excluded.install_dir,entry=excluded.entry,"
             "desktop_file=excluded.desktop_file,installed_at=excluded.installed_at,source_exe=excluded.source_exe,"
             "app_type=excluded.app_type,has_main_window=excluded.has_main_window,wine_runtime_override=excluded.wine_runtime_override",
             {appid, name, hash, ctx.containerId, installDirectory, entry, desktop, now(), path, appType, hasMainWindow ? 1 : 0, validOverride});
    db.audit("app.install", appid, {{"entry", entry}, {"desktop", desktop}, {"container", prefix}, {"hit", info["hit"]},
                                    {"plan_id", info["plan_id"]}, {"recovery_task", options.recoveryTask},
                                    {"app_type", appType}, {"has_main_window", hasMainWindow},
                                    {"formal_verification_skipped", skipFormalVerify},
                                    {"install_task_id", ctx.checkpoint.taskId}});
    if (const auto sig = requirementSignature(plan); !sig.isEmpty() && !isGenericInstallerShell(installer)) {
        const auto pid = identifier(info, "plan_id");
        if (pid > 0) {
            try {
                db.query("INSERT INTO plan_signatures(signature,plan_id,created_at) VALUES(?,?,?) "
                         "ON CONFLICT(signature) DO UPDATE SET plan_id=excluded.plan_id,created_at=excluded.created_at",
                         {sig, pid, now()});
            } catch (const Error &) {}
        }
    }
    if (value(info, "hit") == "new" || value(info, "hit") == "key_hash") {
        try {
            const auto binary = db.one("SELECT id,key_hash FROM binaries WHERE sha256=?", {hash});
            auto profile = runtimeVerbs(plan);
            profile.sort();
            const auto dependencyProfile = profile.isEmpty() ? QStringLiteral("none") : profile.join('+');
            const QJsonObject taxonomy{{"runtime", plan["framework"]}, {"installer", installer}, {"dep_profile", dependencyProfile}};
            const auto normalize = [](QString text) { return text.trimmed().toLower().replace(' ', '-'); };
            const auto key = normalize(value(plan, "framework")) + '|' + normalize(installer) + '|' + normalize(dependencyProfile);
            db.query("INSERT INTO prototypes(proto_key,taxonomy_json,signature_hash,plan_json,confidence,sample_count,"
                     "success_count,fail_count,status,version,updated_at) VALUES(?,?,?,?,?,1,0,0,'provisional',1,?) "
                     "ON CONFLICT(proto_key) DO UPDATE SET sample_count=prototypes.sample_count+1,"
                     "confidence=excluded.confidence,signature_hash=excluded.signature_hash,updated_at=excluded.updated_at",
                     {key, compact(taxonomy), field(binary, "key_hash"), compact(plan), field(plan, "confidence"), now()});
            const auto prototype = db.one("SELECT id FROM prototypes WHERE proto_key=?", {key});
            db.query("INSERT INTO prototype_members(prototype_id,binary_id,similarity,outcome,created_at) "
                     "VALUES(?,?,1.0,'success',?)", {field(prototype, "id"), field(binary, "id"), now()});
        } catch (const Error &) {
        }
    }
    bool launched = requiresWindow && !skipFormalVerify;
    if (options.launch && !requiresWindow && !entry.isEmpty() && (hasMainWindow || console)) {
        try {
            auto launchEnv = wineEnv(prefix, arch);
            const auto activeRecipe = !options.recipe.isEmpty() ? options.recipe : plan["recipe"].toObject();
            applyRecipeToEnvironment(launchEnv, activeRecipe);
            applyRecipeWebView2Policy(prefix, entry, launchEnv, activeRecipe);
            auto launchArgs = entryArguments(prefix, entry);
            applyRecipeToEntryArguments(launchArgs, activeRecipe);
            detached(paths, wineTool("wine", prefix), launchArgs, "launch.log", launchEnv, QFileInfo(entry).absolutePath());
            db.audit("app.launch", entry);
            launched = true;
        } catch (const Error &error) {
            db.audit("app.launch", entry, {{"error", QString::fromUtf8(error.what())}}, "failed");
            ctx.notes.append(QString::fromUtf8(error.what()));
        }
    }
    QString relativeEntry;
    if (!entry.isEmpty() && entry.startsWith(prefix + QLatin1Char('/')))
        relativeEntry = entry.mid(prefix.size() + 1);

    ctx.markStageCompleted(db, paths, wine, InstallStage::Register);
    ctx.checkpoint.status = QStringLiteral("completed");
    saveInstallCheckpointQuietly(&db, ctx.checkpoint);
    pruneInstallTasksQuietly(&db);

    auto result = outcome("installed", {{"appid", appid}, {"name", name}, {"entry", entry}, {"desktop_file", desktop},
                                        {"verified_entry", relativeEntry}, {"app_type", appType}, {"has_main_window", hasMainWindow}},
                          plan, prefix, launched, ctx.notes, ctx.trial, ctx.dependencyResult);
    result["entry"] = entry;
    result["desktop_file"] = desktop;
    result["verified_entry"] = relativeEntry;
    result["app_type"] = appType;
    result["has_main_window"] = hasMainWindow;
    result["install_task_id"] = ctx.checkpoint.taskId;
    if (ctx.resumed)
        result["resumed_from"] = ctx.resumedFromStage;
    if (!entry.isEmpty() && QFileInfo(entry).isFile())
        result["entry_sha256"] = sha256(entry);
    if (requiresWindow) {
        result["launch_verified"] = !skipFormalVerify;
        result["window_verified"] = !skipFormalVerify && hasMainWindow;
        result["launch_mode"] = ctx.readinessMode;
        if (skipFormalVerify)
            result["formal_verification_skipped"] = true;
    }
    return result;
}

QJsonObject Lifecycle::installedProof(const QString &appid,bool requireLogin)
{
    const auto record=db.one("SELECT a.entry,a.name,a.exe_sha256,c.path,c.wine_version FROM apps a JOIN containers c "
                             "ON c.id=a.container_id WHERE a.appid=?",{appid});
    if (wine.isEmpty() || record["wine_version"]!=wine)
        return {};
    const auto previous=db.one("SELECT detail_json FROM audit AS w WHERE action='app.window' AND target=? AND result='ok' "
                               "AND NOT EXISTS (SELECT 1 FROM audit WHERE target=w.target AND id>w.id "
                               "AND action='app.launch_verify' AND result='failed') ORDER BY id DESC LIMIT 1",{appid});
    if (previous.isEmpty())
        return {};
    const auto detail=parseJson(value(previous,"detail_json").toUtf8()).toObject();
    const auto proof=detail["readiness"].toObject();
    if ((proof["mode"]=="main" || proof["mode"]=="login") && !stableWindowProof(proof)) return {};
    if (!blockingWindowReason(proof["window"].toObject(),value(record,"entry")).isEmpty()) return {};
    if (proof["mode"]=="login" && !loginProof(proof)) return {};
    if (proof["mode"]=="main" && (informationWindow(proof["window"].toObject()) || installerWindow(proof["window"].toObject())))
        return {};
    if (detail["entry"]!=record["entry"]
            || (proof["mode"]!="login" && (requireLogin || (proof["mode"]!="main" && !consoleProof(proof) && !backgroundProof(proof)))))
        return {};
    const auto path=value(record,"entry");
    if (!QFileInfo(path).isFile() || bundledHelperEntry(path,value(record,"name")) || installerCachePath(QDir(value(record,"path")).relativeFilePath(path)))
        return {};
    if (proof.contains("java_jar_sha256")) {
        const auto jar=javaGuiJar(path);
        if (jar.isEmpty() || sha256(jar)!=proof["java_jar_sha256"].toString()) return {};
    }
    const auto runtimeIdentity = wineProofRuntimeIdentity(value(record,"path"));
    if (runtimeIdentity.isEmpty() || detail["wine_runtime_identity"] != runtimeIdentity
            || detail["formal_verification_skipped"] == true || value(detail,"entry_sha256").isEmpty())
        return {};
    return detail["entry_sha256"] == sha256(path) ? proof : QJsonObject{};
}

QJsonObject Lifecycle::verifyLaunch(const QString &appid,bool requireLogin,bool serviceOnly,bool presentBrowser)
{
    const auto app=findApp(db,appid,true);
    if (app.isEmpty())
        throw Error(QStringLiteral("找不到此桌面图标对应的已安装程序。"));
    ScopedWineRuntimeOverride runtimeOverrideGuard(validatedWineOverlayDir(paths, value(app, "wine_runtime_override")));
    const auto container=db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
    FileLock lock(applicationLockPath(paths,value(container,"appid")),false);
    const auto prefix=validatedPrefix(paths,container);
    lock.trackManagedPrefix(prefix);
    const auto entry=drivePath(prefix,value(app,"entry"));
    if (!QFileInfo(entry).isFile() || bundledHelperEntry(entry,value(app,"name")) || installerCachePath(QDir(prefix).relativeFilePath(entry)))
        throw Error(QStringLiteral("程序入口已丢失或无效。"));
    const auto previous=db.one("SELECT detail_json FROM audit WHERE action='app.window' AND target=? ORDER BY id DESC LIMIT 1",
                              {appid});
    const auto detail=previous.isEmpty()?QJsonObject{}:parseJson(value(previous,"detail_json").toUtf8()).toObject();
    const bool login=requireLogin || detail["readiness"].toObject()["mode"]=="login";
    try {
        QJsonObject evidence;
        const auto arch=value(container,"arch");
        if (serviceOnly) {
            evidence=inspectBackground(entry,arch,wineEnv(prefix,arch),true);
            if (!targetProof(DetectService,evidence)) {
                if (!evidence.contains("reason")) evidence["reason"]="service_evidence_missing";
                throw Error(QStringLiteral("未核实已安装入口拥有正在运行的服务。"),1,evidence);
            }
        } else if (!login) {
            const auto hash=value(app,"exe_sha256");
            if (presentBrowser) {
                auto confirmed=detail["readiness"].toObject();
                if (!confirmed.contains("browser_route")) {
                    const auto observed=db.one("SELECT detail_json FROM audit WHERE action='app.launch_verify' "
                        "AND target=? AND result='ok' AND created_at>=? AND json_extract(detail_json,'$.window_observed')=1 "
                        "AND json_extract(detail_json,'$.browser_route.kind')='publisher_setup' ORDER BY id DESC LIMIT 1",
                        {appid,field(app,"installed_at")});
                    if (!observed.isEmpty())
                        confirmed=parseJson(value(observed,"detail_json").toUtf8()).toObject();
                }
                if (confirmed.contains("browser_route") && stableWindowProof(confirmed)) {
                    const auto route=publisherBrowser(paths,hash,entry,prefix,arch,20000,false);
                    if (route.contains("reason"))
                        throw Error(QStringLiteral("未核实本机产品服务。"),1,route);
                    if (!route.isEmpty() && sameBrowserRoute(confirmed,route)) {
                        db.audit("app.launch",appid,route);
                        return route;
                    }
                }
            }
            evidence=publisherBrowser(paths,hash,entry,prefix,arch,45000);
            if (evidence.contains("reason"))
                throw Error(QStringLiteral("未核实产品的浏览器界面。"),1,evidence);
            QByteArray diagnostics;
            if (evidence.isEmpty())
                evidence=observeConsole(entry,wineEnv(prefix,arch),{},&diagnostics,hash);
            if (evidence.isEmpty() && !diagnostics.isEmpty())
                appendLog(paths,"launch.log",diagnostics);
            if (evidence.value("reason")=="windows_java_runtime_missing")
                throw Error(QStringLiteral("Java 产品启动脚本报告找不到 Windows Java 运行时。"),1,evidence);
            if (consoleProof(detail["readiness"].toObject()) && !consoleProof(evidence))
                throw Error(QStringLiteral("命令行程序未通过启动验证。"));
        }
        if (evidence.isEmpty()) {
            const auto last=db.one("SELECT result FROM audit WHERE action='app.launch_verify' AND target=? ORDER BY id DESC LIMIT 1",{appid});
            // A failed launch can leave a dependency dialog owned by the application's process.
            try {
                evidence=verifyDetectedWindow(paths,entry,prefix,arch,login?QStringLiteral("login"):QString{},last["result"]!="failed",
                                              {},value(app,"exe_sha256"));
            } catch (const Error &blankErr) {
                if (blankErr.evidence.value("reason") != "blank_window")
                    throw;
                // Generic no-3D / VM software-rendering fallback when a GUI window renders blank on first probe.
                command(wineTool("wineserver", prefix), {"-k"}, 15000, wineEnv(prefix, arch));
                QJsonObject softRecipe{
                    {"env_vars", QJsonObject{
                        {"LIBGL_ALWAYS_SOFTWARE", "1"},
                        {"ELECTRON_DISABLE_GPU", "1"},
                        {"QT_OPENGL", "software"},
                        {"QT_QUICK_BACKEND", "software"}
                    }},
                    {"renderer", "gdi"}
                };
                const QDir appDir(QFileInfo(entry).absolutePath());
                if (QFileInfo::exists(appDir.filePath("chrome_elf.dll"))
                        || QFileInfo::exists(appDir.filePath("libcef.dll"))
                        || QFileInfo::exists(appDir.filePath("resources/app.asar"))) {
                    softRecipe["launch_args"] = QJsonArray{"--disable-gpu", "--disable-gpu-compositing", "--no-sandbox"};
                }
                evidence = verifyDetectedWindow(paths, entry, prefix, arch, login?QStringLiteral("login"):QString{},
                                                false, {}, value(app, "exe_sha256"), softRecipe, 30000);
                evidence["auto_software_recipe"] = softRecipe;
            }
        }
        db.audit("app.launch_verify",appid,evidence);
        const auto runtimeIdentity = wineProofRuntimeIdentity(prefix);
        if (!runtimeIdentity.isEmpty() && targetProof(login ? DetectLogin : serviceOnly ? DetectService : DetectWindow, evidence))
            db.audit("app.window", appid, {{"entry", entry}, {"container", prefix}, {"entry_sha256", sha256(entry)},
                     {"readiness", evidence}, {"wine_runtime", wineRuntimeDirectory(prefix)}, {"wine_runtime_identity", runtimeIdentity}});
        return evidence;
    } catch (const Error &error) {
        auto detail=error.evidence;
        detail.insert("error",QString::fromUtf8(error.what()));
        db.audit("app.launch_verify",appid,detail,"failed");
        throw;
    }
}

int Lifecycle::runConsole(const QString &appid,const QStringList &arguments)
{
    const auto app=findApp(db,appid,true);
    if (app.isEmpty())
        throw Error(QStringLiteral("找不到此桌面图标对应的已安装程序。"));
    ScopedWineRuntimeOverride runtimeOverrideGuard(validatedWineOverlayDir(paths, value(app, "wine_runtime_override")));
    const auto container=db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
    QProcess process;
    QString entry;
    {
        const FileLock lock(applicationLockPath(paths,value(container,"appid")),false);
        const auto current=findApp(db,appid,true);
        if (current["id"]!=app["id"] || current["container_id"]!=app["container_id"] || current["entry"]!=app["entry"])
            throw Error(QStringLiteral("程序记录发生变化，请刷新列表。"));
        const auto prefix=validatedPrefix(paths,container);
        entry=drivePath(prefix,value(app,"entry"));
        if (!isConsoleExecutable(entry) && !javaConsoleLauncher(entry))
            throw Error(QStringLiteral("命令行程序入口已丢失或无效。"));
        const auto environment=wineEnv(prefix,value(container,"arch"));
        const auto hash=value(app,"exe_sha256");
        const auto bootstrap=installerCacheFor(hash,"console-bootstrap-cache");
        if (!bootstrap.isEmpty() && !cachedOfflineRuntime(bootstrap).isEmpty()
                && !consoleProof(observeConsole(entry,environment,"--version",nullptr,hash)))
            throw Error(QStringLiteral("离线命令行引导未通过产品版本验证。"),1,{{"reason","console_bootstrap_unverified"}});
        process.setProcessEnvironment(environment);
        process.setWorkingDirectory(QFileInfo(entry).absolutePath());
        process.setInputChannelMode(QProcess::ForwardedInputChannel);
        process.setProcessChannelMode(QProcess::ForwardedChannels);
        // Trigger container auto-start services before launching this app inside the container.
        {
            const auto autoServices = db.all(
                "SELECT * FROM apps WHERE container_id=? AND app_type='service' AND COALESCE(autostart_with_container,0)=1 AND appid<>?",
                {field(container, "id"), appid});
            if (!autoServices.isEmpty()) {
                const auto activeProcs = runningProcessesInPrefix(prefix);
                for (const auto &svcVal : autoServices) {
                    const auto svc = svcVal.toObject();
                    const auto svcId = value(svc, "appid");
                    const auto svcEntry = relocateDriveSubpath(prefix, value(svc, "entry"));
                    const auto svcDir = relocateDriveSubpath(prefix, value(svc, "install_dir"));
                    if (isAppRunningInPrefix(activeProcs, prefix, svcEntry, svcDir))
                        continue;
                    try {
                        const auto prevProof = db.one("SELECT detail_json FROM audit WHERE target=? AND result='ok' "
                                                      "AND action IN ('app.window','app.launch_verify') ORDER BY id DESC LIMIT 1", {svcId});
                        auto svcProof = QJsonDocument::fromJson(value(prevProof, "detail_json").toUtf8()).object();
                        if (svcProof["readiness"].isObject())
                            svcProof = svcProof["readiness"].toObject();
                        const QString svcName = value(svcProof, "service").trimmed();
                        if (backgroundProof(svcProof) && svcProof["registration"] == "service" && !svcName.isEmpty()) {
                            detached(paths, wineTool("wine", prefix),
                                     {QStringLiteral(R"(C:\windows\system32\net.exe)"), QStringLiteral("start"), svcName},
                                     "service-autostart.log", environment);
                        } else if (!svcEntry.isEmpty() && QFileInfo(drivePath(prefix, svcEntry)).isFile()) {
                            const auto svcProgram = drivePath(prefix, svcEntry);
                            detached(paths, wineTool("wine", prefix), entryArguments(prefix, svcProgram),
                                     "service-autostart.log", environment, QFileInfo(svcProgram).absolutePath());
                        }
                        db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appid}});
                    } catch (const Error &e) {
                        db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appid},
                                                            {"error", QString::fromUtf8(e.what())}}, "failed");
                    }
                }
            }
        }
        process.start(wineTool("wine",prefix),entryArguments(prefix,entry,arguments));
        if (!process.waitForStarted(5000))
            throw Error(QStringLiteral("无法启动命令行程序。%1").arg(process.errorString()));
        db.audit("app.launch",entry,{{"mode","console"}});
    }
    if ((process.state()!=QProcess::NotRunning && !process.waitForFinished(-1))
            || process.exitStatus()!=QProcess::NormalExit)
        throw Error(QStringLiteral("命令行程序异常结束。"));
    return process.exitCode();
}

int Lifecycle::repairShortcuts()
{
    int repaired=0;
    for (const auto &item : db.all("SELECT * FROM apps")) {
        const auto app=item.toObject();
        const auto container=db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
        const auto id=value(app,"appid");
        if (!safeComponent(id) || container.isEmpty())
            continue;
        const auto entry=drivePath(validatedPrefix(paths,container),value(app,"entry"));
        if (!QFileInfo(entry).isFile())
            continue;
        db.query("UPDATE apps SET desktop_file=? WHERE id=?",
                 {appShortcut(paths,id,value(app,"name"),entry,consoleProof(installedProof(id,false))),field(app,"id")});
        ++repaired;
    }
    return repaired;
}

QJsonArray Lifecycle::list(bool status)
{
    const auto apps = db.all("SELECT * FROM apps ORDER BY name COLLATE NOCASE,appid");
    if (!status)
        return apps;
    QHash<QString, bool> prefixHealthyCache;
    QHash<QString, bool> prefixRunningCache;
    QHash<QString, QList<PrefixProcess>> prefixProcsCache;
    QJsonArray result;
    for (const auto &item : apps) {
        auto app = item.toObject();
        const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
        app["container_path"] = QString{};
        const auto icon=paths.root+"/apps/"+value(app,"appid")+"/icon.png";
        if (safeComponent(value(app,"appid")) && QFileInfo(icon).isFile()) app["icon"]=icon;
        app["desktop_shortcut_exists"] = safeComponent(value(app, "appid"))
            && QFileInfo(paths.desktop() + QStringLiteral("/exe-manager-") + value(app, "appid") + QStringLiteral(".desktop")).isFile();
        app["autostart_with_container"] = app.value(QStringLiteral("autostart_with_container")).toInt() != 0;
        app["container_running"] = QJsonValue::Null;
        app["app_running"] = QJsonValue::Null;
        app["can_purge"] = false;
        app["entry_exists"] = false;
        app["container_app_count"] = 0;
        app["container_siblings"] = QJsonArray{};
        app["container_has_components"] = false;
        try {
            const auto prefix = validatedPrefix(paths,container);
            // Auto-heal migrated container & app paths when DB was transferred from another user home.
            if (absolutePath(value(container, "path")) != prefix) {
                try {
                    db.query("UPDATE containers SET path=? WHERE id=?", {prefix, field(container, "id")});
                } catch (const Error &) {}
            }
            const auto origEntry = value(app, "entry");
            const auto origDir = value(app, "install_dir");
            const auto healedEntry = relocateDriveSubpath(prefix, origEntry);
            const auto healedDir = relocateDriveSubpath(prefix, origDir);
            if (healedEntry != origEntry || healedDir != origDir) {
                app["entry"] = healedEntry;
                app["install_dir"] = healedDir;
                if (QFileInfo(healedEntry).isFile() || QFileInfo(healedDir).isDir()) {
                    try {
                        db.query("UPDATE apps SET entry=?, install_dir=? WHERE appid=?",
                                 {healedEntry, healedDir, value(app, "appid")});
                    } catch (const Error &) {}
                }
            }
            app["container_path"] = prefix;
            app["win_version"] = container["win_version"];
            app["arch"] = container["arch"];
            app["entry_exists"] = !healedEntry.isEmpty() && QFileInfo(healedEntry).isFile();

            const auto containerApps = db.all("SELECT appid, name, entry, install_dir FROM apps WHERE container_id=?",{field(container,"id")});
            QJsonArray siblings;
            QSet<QString> peerEntryRels;
            QSet<QString> peerDirRels;
            for (const auto &ca : containerApps) {
                const auto obj = ca.toObject();
                if (value(obj, "appid") != value(app, "appid")) {
                    siblings.append(value(obj, "name"));
                    const QString peerEntry = relocateDriveSubpath(prefix, value(obj, "entry"));
                    const QString peerRel = driveCRelativeLower(prefix, peerEntry);
                    if (!peerRel.isEmpty())
                        peerEntryRels.insert(peerRel);
                    const QString peerDir = specificAppDirRelLower(prefix, relocateDriveSubpath(prefix, value(obj, "install_dir")));
                    if (!peerDir.isEmpty())
                        peerDirRels.insert(peerDir);
                }
            }

            if (!prefixHealthyCache.contains(prefix))
                prefixHealthyCache.insert(prefix, healthy(prefix));
            if (prefixHealthyCache.value(prefix)) {
                if (!prefixRunningCache.contains(prefix))
                    prefixRunningCache.insert(prefix, running(prefix, value(container, "arch")));
                if (!prefixProcsCache.contains(prefix))
                    prefixProcsCache.insert(prefix, runningProcessesInPrefix(prefix));
                app["container_running"] = prefixRunningCache.value(prefix);
                app["app_running"] = isAppRunningInPrefix(prefixProcsCache.value(prefix), prefix,
                                                          healedEntry, healedDir, peerEntryRels, peerDirRels);
            }
            const bool hasComponents = !db.one(
                "SELECT 1 FROM local_components WHERE container_id=? LIMIT 1",{field(container,"id")}).isEmpty();
            app["container_app_count"] = containerApps.size();
            app["container_siblings"] = siblings;
            app["container_has_components"] = hasComponents;
            app["can_purge"] = containerApps.size() == 1 && !hasComponents;
            const auto patchRow = db.one("SELECT id, patch_path, summary FROM wine_self_heal_patches WHERE sha256=? ORDER BY id DESC LIMIT 1",
                                         {value(app, "exe_sha256")});
            app["has_self_heal_patch"] = !patchRow.isEmpty();
            if (!patchRow.isEmpty()) {
                app["self_heal_patch_id"] = patchRow["id"];
                app["self_heal_patch_path"] = patchRow["patch_path"];
                app["self_heal_patch_summary"] = patchRow["summary"];
            }
        } catch (const Error &) {}
        result.append(app);
    }
    return result;
}

QJsonObject Lifecycle::manage(const QString &operation, const QString &key, bool option, int pid, const QString &image)
{
    const auto stopRecord = [&](const QJsonObject &container,bool priority=false) {
        const auto owner = value(container,"appid");
        try {
            const auto prefix = validatedPrefix(paths,container);
            const auto lockPath=applicationLockPath(paths,owner);
            const auto token=priority?FileLock::requestManagedStop(lockPath,prefix):QString{};
            if (!token.isEmpty()) {
                QElapsedTimer wait;
                wait.start();
                while (wait.elapsed()<12000 && FileLock::managedTaskActive(lockPath,token))
                    QThread::msleep(100);
            }
            stop(validatedPrefix(paths,container),value(container,"arch"));
            db.audit("container.stop",owner,{{"path",prefix},{"task_cancel_requested",!token.isEmpty()},
                                            {"task_cancel_pending",!token.isEmpty() && FileLock::managedTaskActive(lockPath,token)}});
        } catch (const Error &error) {
            db.audit("container.stop",owner,{{"error",QString::fromUtf8(error.what())}},"failed");
            throw;
        }
    };
    if (operation == "stop-all") {
        QStringList errors;
        for (const auto &item : db.all("SELECT * FROM containers")) {
            const auto container = item.toObject();
            try {
                stopRecord(container,true);
            } catch (const Error &error) { errors.append(QString::fromUtf8(error.what())); }
        }
        db.audit("container.stop_all",{},{{"errors",jsonArray(errors)}},errors.isEmpty()?"ok":"failed");
        if (!errors.isEmpty())
            throw Error(errors.join('\n'));
        return {};
    }

    const auto found = findApp(db,key,operation!="run" && operation!="open" ? true : option);
    if (found.isEmpty())
        throw Error(bi("未找到已安装程序 %1。", "Installed application not found: %1.").arg(key));
    const auto appId = value(found,"appid");
    const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(found,"container_id")});
    if (operation=="stop") {
        stopRecord(container,true);
        return {};
    }
    const auto owner = container.isEmpty() ? appId : value(container,"appid");
    std::optional<FileLock> lock;
    if (operation=="run" || operation=="uninstall")
        lock.emplace(applicationLockPath(paths,owner),false);
    const auto app = db.one("SELECT * FROM apps WHERE appid=?",{appId});
    if (app.isEmpty() || app["id"]!=found["id"] || app["container_id"]!=found["container_id"])
        throw Error(bi("程序记录发生变化，请刷新列表。", "Application record changed; please refresh the list."));
    if (operation == "set-autostart") {
        if (value(app, "app_type") != QStringLiteral("service"))
            throw Error(bi("只有服务类应用支持设置容器开启自启动。",
                           "Only service applications support container auto-start."));
        db.query("UPDATE apps SET autostart_with_container=? WHERE appid=?", {option ? 1 : 0, appId});
        db.audit("app.autostart", appId, {{"enabled", option}, {"container_id", container["id"]}});
        return {{"appid", appId}, {"name", value(app, "name")}, {"autostart_with_container", option}};
    }
    QString prefix;
    if (!container.isEmpty()) {
        if (operation == "uninstall") {
            try {
                prefix = validatedPrefix(paths, container);
            } catch (const Error &) {
                prefix.clear();
            }
        } else {
            prefix = validatedPrefix(paths, container);
        }
    }
    const auto arch = value(container,"arch");
    const auto entry = prefix.isEmpty() ? value(app,"entry") : relocateDriveSubpath(prefix, value(app,"entry"));
    const auto installDir = prefix.isEmpty() ? value(app,"install_dir") : relocateDriveSubpath(prefix, value(app,"install_dir"));
    const auto peers = db.all("SELECT * FROM apps WHERE container_id=? AND appid<>?",{field(container,"id"),appId});
    const auto terminable = [&](const QString &name) {
        if (name.startsWith("wine",Qt::CaseInsensitive)
                || name.compare(QFileInfo(entry).fileName(),Qt::CaseInsensitive)!=0
                || QStringList{"services.exe","explorer.exe","tasklist.exe","taskkill.exe","svchost.exe","rpcss.exe",
                               "rundll32.exe","winedevice.exe","plugplay.exe","conhost.exe","winemenubuilder.exe"}
                        .contains(name.toLower()))
            return false;
        return std::none_of(peers.begin(),peers.end(),[&](const auto &peer) {
            return QFileInfo(value(peer.toObject(),"entry")).fileName().compare(name,Qt::CaseInsensitive)==0;
        });
    };
    if (operation == "send-to-desktop") {
        if (prefix.isEmpty())
            throw Error(bi("容器记录缺失。", "Container record is missing."));
        const QString appType = value(app, "app_type");
        if (appType == QStringLiteral("service") || appType == QStringLiteral("component"))
            throw Error(bi("服务或组件类条目不支持发送桌面图标。",
                           "Service and component entries do not support desktop shortcuts."));
        const auto program = drivePath(prefix, entry);
        if (!QFileInfo(program).isFile())
            throw Error(bi("程序入口已丢失或无效。", "Application entrypoint is missing or invalid."));
        const bool isConsole = appType == QStringLiteral("console") || consoleProof(installedProof(appId, false));
        const QString desktopPath = sendAppToDesktop(paths, appId, value(app, "name"), program, isConsole);
        if (value(app, "desktop_file").isEmpty()) {
            const QString appDesktop = paths.applications() + QStringLiteral("/exe-manager-") + appId + QStringLiteral(".desktop");
            try { db.query("UPDATE apps SET desktop_file=? WHERE appid=?", {appDesktop, appId}); } catch (const Error &) {}
        }
        db.audit("app.send_desktop", appId, {{"desktop_path", desktopPath}});
        return {{"appid", appId}, {"name", value(app, "name")}, {"desktop_path", desktopPath}};
    }
    if (operation == "stop-app") {
        if (prefix.isEmpty())
            throw Error(bi("容器记录缺失。", "Container record is missing."));
        if (entry.isEmpty())
            throw Error(bi("程序入口已丢失或无效。", "Application entrypoint is missing or invalid."));
        QSet<QString> peerEntryRels;
        QSet<QString> peerDirRels;
        QSet<QString> peerExeBases;
        for (const auto &peerItem : peers) {
            const auto po = peerItem.toObject();
            const QString peerEntry = relocateDriveSubpath(prefix, value(po, "entry"));
            const QString peerRel = driveCRelativeLower(prefix, peerEntry);
            if (!peerRel.isEmpty())
                peerEntryRels.insert(peerRel);
            const QString peerDir = specificAppDirRelLower(prefix, relocateDriveSubpath(prefix, value(po, "install_dir")));
            if (!peerDir.isEmpty())
                peerDirRels.insert(peerDir);
            const QString peerBase = QFileInfo(peerEntry).fileName().toLower();
            if (!peerBase.isEmpty())
                peerExeBases.insert(peerBase);
        }
        const auto initialPids = matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                         peerEntryRels, peerDirRels, peerExeBases);
        QJsonArray stoppedPidArray;
        int stoppedCount = 0;
        bool stillRunning = false;
        if (!initialPids.isEmpty()) {
            for (const qint64 targetPid : initialPids) {
                if (::kill(static_cast<pid_t>(targetPid), SIGTERM) == 0) {
                    stoppedPidArray.append(double(targetPid));
                    ++stoppedCount;
                }
            }
            QElapsedTimer wait;
            wait.start();
            QSet<qint64> remaining = initialPids;
            while (wait.elapsed() < 2500 && !remaining.isEmpty()) {
                QThread::msleep(100);
                const auto currentMatched = matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                                    peerEntryRels, peerDirRels, peerExeBases);
                remaining.intersect(currentMatched);
            }
            if (!remaining.isEmpty()) {
                // Re-verify matched PIDs right before SIGKILL to prevent PID-reuse hazards.
                const auto currentMatched = matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                                    peerEntryRels, peerDirRels, peerExeBases);
                remaining.intersect(currentMatched);
                for (const qint64 targetPid : remaining)
                    ::kill(static_cast<pid_t>(targetPid), SIGKILL);
                QElapsedTimer killWait;
                killWait.start();
                while (killWait.elapsed() < 1000 && !remaining.isEmpty()) {
                    QThread::msleep(80);
                    remaining.intersect(matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                                peerEntryRels, peerDirRels, peerExeBases));
                }
            }
            stillRunning = !matchingAppPidsInPrefix(runningProcessesInPrefix(prefix), prefix, entry, installDir,
                                                    peerEntryRels, peerDirRels, peerExeBases).isEmpty();
        } else if (running(prefix, arch) && terminable(QFileInfo(entry).fileName())) {
            const QString targetExeName = QFileInfo(entry).fileName();
            for (const auto &rowVal : processes(prefix, arch)) {
                const auto row = rowVal.toObject();
                const int wpid = row["pid"].toInt();
                if (wpid > 0 && value(row, "name").compare(targetExeName, Qt::CaseInsensitive) == 0) {
                    try {
                        checkedCommand(wineTool("wine", prefix),
                                       {R"(C:\windows\system32\taskkill.exe)", "/PID", QString::number(wpid), "/F"},
                                       10000, wineEnv(prefix, arch));
                        stoppedPidArray.append(wpid);
                        ++stoppedCount;
                    } catch (const Error &) {}
                }
            }
        }
        const bool containerStillRunning = running(prefix, arch);
        const QJsonObject report{
            {"appid", appId},
            {"name", value(app, "name")},
            {"stopped", stoppedCount},
            {"pids", stoppedPidArray},
            {"already_stopped", stoppedCount == 0 && !stillRunning},
            {"app_running", stillRunning},
            {"container_running", containerStillRunning}
        };
        db.audit("app.stop", appId, report, stillRunning ? "failed" : "ok");
        return report;
    }
    if (operation == "run" || operation == "open") {
        if (prefix.isEmpty())
            throw Error(bi("容器记录缺失。", "Container record is missing."));
        if (operation == "run") {
            ScopedWineRuntimeOverride runtimeOverrideGuard(validatedWineOverlayDir(paths, value(app, "wine_runtime_override")));
            const auto program = drivePath(prefix,entry);
            if (!QFileInfo(program).isFile())
                throw Error(bi("程序入口已丢失或无效。", "Application entrypoint is missing or invalid."));
            const auto previous=db.one("SELECT detail_json FROM audit WHERE target=? AND result='ok' "
                                       "AND action IN ('app.window','app.launch_verify') ORDER BY id DESC LIMIT 1",{appId});
            auto proof=QJsonDocument::fromJson(value(previous,"detail_json").toUtf8()).object();
            if (proof["readiness"].isObject())
                proof=proof["readiness"].toObject();
            const auto launchEnv = wineEnv(prefix, arch);
            // Trigger any service apps marked autostart_with_container=1 inside this container.
            {
                const auto autoServices = db.all(
                    "SELECT * FROM apps WHERE container_id=? AND app_type='service' AND COALESCE(autostart_with_container,0)=1 AND appid<>?",
                    {field(container, "id"), appId});
                if (!autoServices.isEmpty()) {
                    const auto activeProcs = runningProcessesInPrefix(prefix);
                    for (const auto &svcVal : autoServices) {
                        const auto svc = svcVal.toObject();
                        const auto svcId = value(svc, "appid");
                        const auto svcEntry = relocateDriveSubpath(prefix, value(svc, "entry"));
                        const auto svcDir = relocateDriveSubpath(prefix, value(svc, "install_dir"));
                        if (isAppRunningInPrefix(activeProcs, prefix, svcEntry, svcDir))
                            continue;
                        try {
                            const auto prevSvc = db.one("SELECT detail_json FROM audit WHERE target=? AND result='ok' "
                                                        "AND action IN ('app.window','app.launch_verify') ORDER BY id DESC LIMIT 1", {svcId});
                            auto svcProof = QJsonDocument::fromJson(value(prevSvc, "detail_json").toUtf8()).object();
                            if (svcProof["readiness"].isObject())
                                svcProof = svcProof["readiness"].toObject();
                            const QString svcName = value(svcProof, "service").trimmed();
                            if (backgroundProof(svcProof) && svcProof["registration"] == "service" && !svcName.isEmpty()) {
                                detached(paths, wineTool("wine", prefix),
                                         {QStringLiteral(R"(C:\windows\system32\net.exe)"), QStringLiteral("start"), svcName},
                                         "service-autostart.log", launchEnv);
                            } else if (!svcEntry.isEmpty() && QFileInfo(drivePath(prefix, svcEntry)).isFile()) {
                                const auto svcProgram = drivePath(prefix, svcEntry);
                                detached(paths, wineTool("wine", prefix), entryArguments(prefix, svcProgram),
                                         "service-autostart.log", launchEnv, QFileInfo(svcProgram).absolutePath());
                            }
                            db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appId}});
                        } catch (const Error &e) {
                            db.audit("service.autostart", svcId, {{"container", prefix}, {"triggered_by", appId},
                                                                {"error", QString::fromUtf8(e.what())}}, "failed");
                        }
                    }
                }
            }
            try {
                if (backgroundProof(proof) && proof["registration"]=="service") {
                    const auto current=inspectBackground(program,arch,launchEnv);
                    if (!backgroundProof(current) || current["registration"]!="service" || current["service"]!=proof["service"])
                        throw Error(bi("已安装的 Windows 服务未通过启动验证。", "Installed Windows service failed startup verification."));
                } else {
                    detached(paths,wineTool("wine",prefix),entryArguments(prefix,program),"launch.log",launchEnv,QFileInfo(program).absolutePath());
                }
            } catch (const Error &error) {
                db.audit("app.launch",program,{{"error",QString::fromUtf8(error.what())}},"failed");
                throw;
            }
            db.audit("app.launch",program);
            return app;
        }
        const auto target = drivePath(prefix,image=="app" ? installDir : QString{});
        if (!QFileInfo(target).isDir())
            throw Error(bi("目录不存在。", "Directory does not exist."));
        detached(paths,"xdg-open",{target},"open.log");
        return {{"path",target}};
    }
    if (operation == "processes" || operation == "terminate") {
        const auto items = prefix.isEmpty() ? QJsonArray{} : processes(prefix,arch);
        if (operation == "processes") {
            QJsonArray report;
            for (const auto &item : items) {
                auto row = item.toObject();
                row["terminable"]=terminable(value(row,"name"));
                report.append(row);
            }
            return {{"processes",report}};
        }
        QJsonObject audit{{"pid",pid},{"name",image}};
        try {
            if (!terminable(image) || std::none_of(items.begin(),items.end(),[&](const auto &item) {
                    const auto row=item.toObject();
                    return row["pid"].toInt()==pid && value(row,"name").compare(image,Qt::CaseInsensitive)==0;
                }))
                throw Error(bi("只能结束所选应用已登记并且仍在运行的程序进程。",
                               "Only registered running processes belonging to the selected application can be terminated."));
            checkedCommand(wineTool("wine",prefix),{R"(C:\windows\system32\taskkill.exe)","/PID",QString::number(pid),"/F"},15000,
                           wineEnv(prefix,arch));
        } catch (const Error &error) {
            audit.insert("error",QString::fromUtf8(error.what()));
            db.audit("process.terminate",appId,audit,"failed");
            throw;
        }
        db.audit("process.terminate",appId,audit);
        return {};
    }
    if (operation != "uninstall")
        throw Error(bi("未知应用操作。", "Unknown application operation."));

    QJsonArray removed, missing, retained;
    QJsonObject report{{"appid",appId},{"purged",false}};
    const auto remove = [&](const QString &path, bool directory) {
        const QFileInfo info(path);
        if (!info.exists() && !info.isSymLink()) {
            missing.append(path);
            return;
        }
        if (!(directory && !info.isSymLink() ? QDir(path).removeRecursively() : QFile::remove(path)))
            throw Error(bi("无法删除 %1。", "Unable to delete %1.").arg(path));
        removed.append(path);
    };
    try {
        const bool hasComponents=!container.isEmpty() && !db.one(
            "SELECT 1 FROM local_components WHERE container_id=? LIMIT 1",{field(container,"id")}).isEmpty();
        if (!safeComponent(appId) || (option && (!peers.isEmpty() || hasComponents)))
            throw Error(bi("应用 ID 无效或容器仍由其他程序使用。",
                           "Invalid application ID or the container is still used by other applications."));
        const auto filename = "exe-manager-" + appId + ".desktop";
        const auto menu = paths.applications() + '/' + filename;
        const auto shortcut = paths.desktop() + '/' + filename;
        const auto icon = paths.root+"/apps/"+appId+"/icon.png";
        const auto registered = value(app,"desktop_file");
        if (!registered.isEmpty() && registered != menu && registered != shortcut)
            retained.append(QJsonObject{{"path",registered},{"reason",bi("原快捷方式位于当前桌面目录之外", "Original shortcut is outside the current desktop directory")}});
        if (!prefix.isEmpty()) {
            if (peers.isEmpty() && !hasComponents)
                stopRecord(container);
            else {
                const QList<PrefixProcess> activeProcs = runningProcessesInPrefix(prefix);
                QSet<QString> peerEntryRels;
                for (const auto &peerItem : peers) {
                    const QString peerEntry = relocateDriveSubpath(prefix, value(peerItem.toObject(), "entry"));
                    const QString peerRel = driveCRelativeLower(prefix, peerEntry);
                    if (!peerRel.isEmpty())
                        peerEntryRels.insert(peerRel);
                }
                if (isAppRunningInPrefix(activeProcs, prefix, entry, installDir, peerEntryRels))
                    throw Error(bi("请先结束所选应用的进程。", "Please terminate the selected application's running process first."));
                // Only fall back to Wine tasklist when wineserver is already active and /proc saw no user processes.
                if (activeProcs.isEmpty() && running(prefix, arch)) {
                    for (const auto &row : processes(prefix, arch))
                        if (value(row.toObject(), "name").compare(QFileInfo(entry).fileName(), Qt::CaseInsensitive) == 0)
                            throw Error(bi("请先结束所选应用的进程。", "Please terminate the selected application's running process first."));
                }
            }
            if (option) {
                remove(prefix,true);
            } else {
                retained.append(QJsonObject{{"path",prefix},{"reason",bi("保留 Wine 前缀和注册表", "Wine prefix and registry retained")}});
                if (!entry.isEmpty()) {
                    try {
                        const auto program = drivePath(prefix,entry);
                        const auto folder = drivePath(prefix,installDir.isEmpty()
                                                              ? QFileInfo(program).absolutePath() : installDir);
                        const auto relative = QDir(prefix+"/drive_c").relativeFilePath(folder).toLower();
                        bool broad = relative == "." || relative == "program files" || relative == "program files (x86)"
                            || relative.section('/',0,0)=="users" || relative.section('/',0,0)=="programdata"
                            || QFileInfo(program).absolutePath()!=folder;
                        bool reference = false;
                        for (const auto &item : peers) {
                            const auto peer=item.toObject();
                            const auto other=relocateDriveSubpath(prefix, value(peer,"entry"));
                            const auto home=relocateDriveSubpath(prefix, value(peer,"install_dir"));
                            reference |= other==program;
                            broad |= (!other.isEmpty() && containedPath(other,folder,true))
                                  || (!home.isEmpty() && (containedPath(home,folder,true) || containedPath(folder,home,true)));
                        }
                        if (!reference)
                            remove(broad?program:folder,!broad);
                        else
                            retained.append(QJsonObject{{"path",program},{"reason",bi("其他应用引用同一程序入口", "Another application references the same entrypoint")}});
                    } catch (const Error &) {
                        retained.append(QJsonObject{{"path",entry},{"reason",bi("程序路径不在当前受管容器内，已跳过文件删除并清理记录", "Application path is outside the managed container; skipped file deletion and cleaned record")}});
                    }
                }
            }
        } else if (!container.isEmpty() && !value(container, "path").isEmpty()) {
            retained.append(QJsonObject{{"path",value(container,"path")},{"reason",bi("原容器路径已失效或位于其他目录，已仅清理失效应用记录", "Original container path is missing or relocated; cleaned stale application record only")}});
        }
        if (QFileInfo(icon).isFile()) remove(icon,false);
        remove(menu,false);
        if (shortcut!=menu)
            remove(shortcut,false);
        db.query("DELETE FROM apps WHERE appid=?",{appId});
        if (!container.isEmpty() && (option || (prefix.isEmpty() && peers.isEmpty() && !hasComponents))) {
            db.query("DELETE FROM containers WHERE id=?",{field(container,"id")});
            if (option)
                report["purged"]=true;
        }
    } catch (const Error &error) {
        report["removed"]=removed;
        report["missing"]=missing;
        report["retained"]=retained;
        report["error"]=QString::fromUtf8(error.what());
        db.audit("app.uninstall",appId,report,"failed");
        throw;
    }
    report["removed"]=removed;
    report["missing"]=missing;
    report["retained"]=retained;
    db.audit("app.uninstall",appId,report);
    return report;
}

QJsonObject Lifecycle::publishFingerprint(const QString &source, qint64 planId, const QString &url)
{
    const auto settings = provider(paths);
    if (value(settings,"provider")!="remote" || value(settings,"url")!=url)
        throw Error(QStringLiteral("远程服务已切换，请重新确认共享目标。"));
    const auto hash = sha256(absolutePath(source));
    const auto app = db.one("SELECT * FROM apps WHERE exe_sha256=?",{hash});
    const auto binary = db.one("SELECT * FROM binaries WHERE sha256=?",{hash});
    const auto container = db.one("SELECT * FROM containers WHERE id=?",{field(app,"container_id")});
    const auto audit = db.one("SELECT detail_json FROM audit WHERE action='app.install' AND result='ok' AND target=? "
                               "ORDER BY id DESC LIMIT 1",{field(app,"appid")});
    if (audit.isEmpty() || identifier(parseJson(value(audit,"detail_json").toUtf8()).toObject(),"plan_id")!=planId
            || value(container,"wine_version").isEmpty() || !QFileInfo(value(app,"entry")).isFile())
        throw Error(QStringLiteral("只能共享已有成功安装记录的计划。"));
    const auto stored = db.one("SELECT * FROM plans WHERE id=? AND binary_id=? AND windows_version=?",
                                {planId,field(binary,"id"),field(container,"win_version")});
    if (stored.isEmpty())
        throw Error(QStringLiteral("找不到该应用的已确认计划。"));
    const auto plan=cachedPlan(stored,source);
    QStringList names;
    const auto allowed=allowedRuntimes();
    for (const auto &dep : plan["dependencies"].toArray()) {
        const auto name=value(dep.toObject(),"name");
        if (allowed.contains(name))
            names.append(name);
    }
    names.removeDuplicates();
    names.sort();
    const QJsonObject request{{"sha256",hash},{"key_hash",binary["key_hash"]},{"installed",true},
        {"environment",QJsonObject{{"arch",container["arch"]},{"win_version",container["win_version"]},{"wine",container["wine_version"]}}},
        {"plan",QJsonObject{{"installer",plan["installer"]},{"framework",plan["framework"]},{"dependencies",jsonArray(names)}}}};
    const auto result=remoteRequest(settings,"fingerprints",&request);
    return {{"fingerprint_id",result["fingerprint_id"]}};
}

QJsonObject Lifecycle::doctor() const
{
    const auto rea=findRea(paths);
    QJsonObject checks{{"wine",wine},{"rea",rea},{"display",qEnvironmentVariable("DISPLAY")},
        {"wine_directory",wineRuntimeDirectory()},{"wine_wow64",wineRuntimeWow64()},
        {"ok",!wine.isEmpty()},{"paths",QJsonObject{{"root",paths.root},{"db",paths.database()},{"containers",paths.containers()}}}};
    const QStorageInfo storage(paths.root);
    checks["disk_free_gb"]=storage.bytesAvailable() / (1024.0*1024.0*1024.0);
    const auto environment=reaCommandEnvironment(paths,rea);
    checks["rea_version"]=rea.isEmpty()?QString{}:QString::fromUtf8(command(rea,{"--version"},15000,environment).output).trimmed();
    const auto searchPaths=environment.value("PATH").split(QDir::listSeparator(),QString::SkipEmptyParts);
    checks.insert(QStringLiteral("winetricks"), winetricksPath());
    checks.insert(QStringLiteral("bundled_fonts_dir"), bundledFontsDirectory());
    checks.insert(QStringLiteral("seed_fonts_count"), collectSeedFontFiles().size());
    for (const QString &tool : {QStringLiteral("node"),QStringLiteral("npm")})
        checks.insert(tool,QStandardPaths::findExecutable(tool,searchPaths));
    return checks;
}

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

QPair<QString, bool> classifyAppType(const QString &mode, const QString &expectedState,
                                     bool isConsole, bool isService, bool isComponent)
{
    static const QSet<QString> ComponentModes{
        QStringLiteral("component_registry"), QStringLiteral("vulkan_runtime"),
        QStringLiteral("vfw_codec"), QStringLiteral("winmerge_plugin"),
        QStringLiteral("shell_extension"), QStringLiteral("native_messaging_host")
    };
    if (isComponent || expectedState == QLatin1String("component") || ComponentModes.contains(mode))
        return {QStringLiteral("component"), false};
    if (isService || expectedState == QLatin1String("service") || mode == QLatin1String("background"))
        return {QStringLiteral("service"), false};
    if (isConsole || mode == QLatin1String("console"))
        return {QStringLiteral("console"), false};
    return {QStringLiteral("gui"), true};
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
    const QString marker = prefix + QStringLiteral("/.exeharbor-fonts-seeded-v3");
    if (applyRegistry && QFileInfo(marker).isFile()) {
        report["seeded"] = true;
        report["skipped_existing"] = true;
        return report;
    }
    const auto sources = collectSeedFontFiles();
    const auto fontsDir = locatePrefixFontsDir(prefix);
    QSet<QString> existingLower;
    for (const auto &entry : QDir(fontsDir).entryList(QDir::Files | QDir::Readable))
        existingLower.insert(entry.toLower());

    QStringList copied;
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
                QFile done(marker);
                if (done.open(QIODevice::WriteOnly | QIODevice::Truncate))
                    done.write("v3\n");
            }
        }
    }
    report["seeded"] = !existingLower.isEmpty();
    return report;
}

QJsonObject latestFileFailure(Database &db, const QString &sha)
{
    if (!isSha(sha))
        return {};

    double latestPassTs = 0.0;
    try {
        const auto v = db.one(
            "SELECT MAX(created_at) AS ts FROM verified_installations "
            "WHERE sha256=? AND json_valid(result_json) "
            "AND (json_extract(result_json,'$.formal_launch_verified')=1 "
            "     OR json_extract(result_json,'$.formal_component_verified')=1)",
            {sha});
        latestPassTs = qMax(latestPassTs, v.value(QStringLiteral("ts")).toDouble());
    } catch (const Error &) {}
    try {
        const auto a = db.one("SELECT MAX(finished_at) AS ts FROM attempts WHERE sha256=? AND outcome='passed'", {sha});
        latestPassTs = qMax(latestPassTs, a.value(QStringLiteral("ts")).toDouble());
    } catch (const Error &) {}

    double bestTs = 0.0;
    QString bestTask, bestStage, bestReason, bestSource, bestMessage;

    try {
        const auto row = db.one(
            "SELECT task, stage, message, created_at FROM installation_failures "
            "WHERE sha256=? ORDER BY created_at DESC LIMIT 1", {sha});
        const double ts = row.value(QStringLiteral("created_at")).toDouble();
        if (!row.isEmpty() && ts > bestTs) {
            bestTs = ts;
            bestTask = value(row, "task");
            bestStage = value(row, "stage");
            bestReason.clear();
            bestSource = QStringLiteral("ai");
            bestMessage = value(row, "message");
        }
    } catch (const Error &) {}

    try {
        const auto row = db.one(
            "SELECT task_id, source, stage, failure_code, evidence_json, finished_at FROM attempts "
            "WHERE sha256=? AND outcome='failed' AND COALESCE(failure_code,'')<>'user_cancelled' "
            "ORDER BY finished_at DESC LIMIT 1", {sha});
        const double ts = row.value(QStringLiteral("finished_at")).toDouble();
        if (!row.isEmpty() && ts > bestTs) {
            bestTs = ts;
            bestTask = value(row, "task_id");
            bestStage = value(row, "stage");
            bestReason = value(row, "failure_code");
            bestSource = value(row, "source");
            QString msg = !bestReason.isEmpty() ? failureInfo(bestReason).localizedMessage() : QString{};
            if (msg.isEmpty()) {
                const auto ev = QJsonDocument::fromJson(value(row, "evidence_json").toUtf8()).object();
                msg = value(ev, "message");
                if (msg.isEmpty())
                    msg = value(ev, "error");
            }
            if (msg.isEmpty()) {
                msg = bestReason.isEmpty()
                    ? bi("上一次安装尝试失败。", "The previous installation attempt failed.")
                    : bi("上一次安装尝试失败（%1）。", "The previous installation attempt failed (%1).").arg(bestReason);
            }
            bestMessage = msg;
        }
    } catch (const Error &) {}

    try {
        const auto row = db.one(
            "SELECT p.result, p.exit_code, p.diff_json, p.created_at FROM preinstalls p "
            "JOIN binaries b ON b.id=p.binary_id WHERE b.sha256=? AND p.result<>'ok' "
            "ORDER BY p.created_at DESC LIMIT 1", {sha});
        const double ts = row.value(QStringLiteral("created_at")).toDouble();
        if (!row.isEmpty() && ts > bestTs) {
            bestTs = ts;
            bestTask.clear();
            bestStage = QStringLiteral("trial");
            const auto diff = QJsonDocument::fromJson(value(row, "diff_json").toUtf8()).object();
            bestReason = value(diff, "reason");
            bestSource = QStringLiteral("preinstall");
            QString msg = !bestReason.isEmpty() ? failureInfo(bestReason).localizedMessage() : QString{};
            if (msg.isEmpty()) {
                msg = bi("上一次隔离试装失败（退出码 %1）。", "The previous isolated trial failed (exit code %1).")
                    .arg(row.value(QStringLiteral("exit_code")).toInt());
            }
            bestMessage = msg;
        }
    } catch (const Error &) {}

    if (bestTs <= 0.0 || (latestPassTs > 0.0 && latestPassTs >= bestTs))
        return {};

    if (bestMessage.isEmpty())
        bestMessage = bi("上一次安装任务失败。", "The previous installation task failed.");
    return QJsonObject{
        {"found", true},
        {"task", bestTask},
        {"stage", bestStage},
        {"reason", bestReason},
        {"source", bestSource},
        {"message", bestMessage},
        {"created_at", bestTs}
    };
}

}
