#include "prefix_process.h"
#include "prefix_manager.h"
#include "wineruntime.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <signal.h>
#include <unistd.h>

namespace ExeHarbor {

bool running(const QString &prefix, const QString &arch)
{
    return healthy(prefix) && command(wineTool("wineserver",prefix), {"-w"}, 250, wineEnv(prefix, arch)).timedOut;
}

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

        QStringList cmdParts;
        cmdParts.reserve(rawArgs.size());
        for (const QByteArray &part : rawArgs)
            cmdParts.append(QString::fromUtf8(part));

        PrefixProcess proc;
        proc.pid = pid;
        proc.ppid = ppid;
        proc.exeNameLower = baseLower;
        proc.driveCRelLower = extractDriveCRelLower(candidate, targetPrefix);
        proc.cmdLineLower = cmdParts.join(QLatin1Char(' ')).toLower();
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
                                     const QSet<QString> &peerEntryRels,
                                     const QSet<QString> &peerDirRels,
                                     const QSet<QString> &peerExeBases)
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
                          const QSet<QString> &peerEntryRels,
                          const QSet<QString> &peerDirRels)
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

void detached(const Paths &paths, const QString &program, const QStringList &args,
              const QString &log, const QProcessEnvironment &env,
              const QString &directory)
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

} // namespace ExeHarbor
