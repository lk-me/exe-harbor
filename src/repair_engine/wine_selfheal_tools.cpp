#include "wineselfheal_internal.h"
#include "analysis.h"
#include "i18n.h"
#include "loongarch_runtime.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>
#include <algorithm>

namespace ExeHarbor {

QString resolveTargetBinaryPath(const WineSelfHealRequest &request, const QString &target,
                                const QString &dllName, const QString &preferredArch)
{
    if (target == QLatin1String("installer"))
        return request.installerPath;
    if (target == QLatin1String("entry")) {
        const QString attempted = value(request.initialEvidence, "attempted_entry");
        if (!request.snapshotDir.isEmpty() && !attempted.isEmpty()) {
            const QString candidate = request.snapshotDir + QStringLiteral("/prefix/") + attempted;
            const QString canon = QFileInfo(candidate).canonicalFilePath();
            const QString snapCanon = QFileInfo(request.snapshotDir).canonicalFilePath();
            if (!canon.isEmpty() && !snapCanon.isEmpty() && containedPath(canon, snapCanon) && QFileInfo(canon).isFile())
                return canon;
        }
        return {};
    }
    if (target == QLatin1String("wine_dll")) {
        const QString clean = QFileInfo(dllName.trimmed()).fileName();
        if (clean.isEmpty() || !clean.endsWith(QStringLiteral(".dll"), Qt::CaseInsensitive))
            return {};
        const QString wineDir = wineRuntimeDirectory();
        if (wineDir.isEmpty())
            return {};
        const QString libSub = wineRuntimeLibrary().isEmpty() ? QStringLiteral("lib/wine") : wineRuntimeLibrary();
        const QString libDir = wineDir + QLatin1Char('/') + libSub;
        const QString archHint = preferredArch.trimmed().toLower().isEmpty()
            ? value(request.plan, "arch").trimmed().toLower()
            : preferredArch.trimmed().toLower();
        const bool prefer32 = (archHint == QLatin1String("win32") || archHint == QLatin1String("x86")
                               || archHint == QLatin1String("i386"));
        const QString nativeWin = wineRuntimeNativeArch() + QStringLiteral("-windows");
        QStringList subdirs;
        if (prefer32) {
            subdirs << QStringLiteral("i386-windows") << nativeWin << QStringLiteral("x86_64-windows");
        } else {
            subdirs << nativeWin << QStringLiteral("x86_64-windows") << QStringLiteral("i386-windows");
        }
        subdirs.removeDuplicates();
        for (const QString &sub : subdirs) {
            const QString cand = libDir + QLatin1Char('/') + sub + QLatin1Char('/') + clean;
            if (QFileInfo(cand).isFile())
                return QFileInfo(cand).canonicalFilePath();
        }
    }
    return {};
}

QJsonObject toolSearchWineSource(const QString &sourceRoot, const QString &query,
                                 const QString &subdir, int maxResults)
{
    const QString rootCanon = QFileInfo(sourceRoot).canonicalFilePath();
    if (rootCanon.isEmpty() || !QFileInfo(rootCanon).isDir())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_source_root")}};
    const QString trimmedQuery = query.trimmed();
    if (trimmedQuery.isEmpty() || trimmedQuery.size() > 200)
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_query")}};
    QString searchBase = rootCanon;
    if (!subdir.trimmed().isEmpty()) {
        const QString cleanSub = subdir.trimmed();
        if (cleanSub.startsWith('/') || cleanSub.contains(QStringLiteral("..")) || cleanSub.contains('\\'))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_subdir")}};
        const QString cand = QFileInfo(rootCanon + QLatin1Char('/') + cleanSub).canonicalFilePath();
        if (cand.isEmpty() || !containedPath(cand, rootCanon))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("subdir_not_found")}};
        searchBase = cand;
    }
    const int limit = qBound(1, maxResults, 60);
    const bool singleFile = QFileInfo(searchBase).isFile();
    QJsonArray matches;
    bool truncated = false;
    const QString rgBin = QStandardPaths::findExecutable(QStringLiteral("rg"));
    if (!rgBin.isEmpty()) {
        QStringList rgArgs{
            QStringLiteral("--with-filename"), QStringLiteral("--no-heading"),
            QStringLiteral("--line-number"), QStringLiteral("--fixed-strings"),
            QStringLiteral("--max-count"), singleFile ? QStringLiteral("30") : QStringLiteral("8"),
        };
        if (!singleFile) {
            rgArgs << QStringLiteral("--glob") << QStringLiteral("!*tests*")
                   << QStringLiteral("--glob") << QStringLiteral("*.{c,h,cpp,hpp,idl,spec}");
        }
        rgArgs << QStringLiteral("--") << trimmedQuery << searchBase;
        const auto res = command(rgBin, rgArgs, 15000);
        int totalBytes = 0;
        const QString out = QString::fromUtf8(res.output);
        for (const QString &line : out.split(QLatin1Char('\n'), QString::SkipEmptyParts)) {
            if (matches.size() >= limit || totalBytes >= MaxSearchOutputBytes) {
                truncated = true;
                break;
            }
            const int firstColon = line.indexOf(QLatin1Char(':'));
            const int secondColon = firstColon > 0 ? line.indexOf(QLatin1Char(':'), firstColon + 1) : -1;
            if (firstColon <= 0 || secondColon <= firstColon)
                continue;
            const QString fileAbs = line.left(firstColon);
            const int lineNo = line.mid(firstColon + 1, secondColon - firstColon - 1).toInt();
            const QString snippet = line.mid(secondColon + 1).trimmed().left(240);
            const QString rel = QDir(rootCanon).relativeFilePath(fileAbs);
            matches.append(QJsonObject{
                {QStringLiteral("file"), rel},
                {QStringLiteral("line"), lineNo},
                {QStringLiteral("text"), snippet},
            });
            totalBytes += rel.size() + snippet.size() + 16;
        }
    } else {
        int totalBytes = 0;
        auto scanFile = [&](const QString &fp, int perFileCap) {
            QFile f(fp);
            if (!f.open(QIODevice::ReadOnly))
                return;
            int lineNo = 0;
            int perFile = 0;
            while (!f.atEnd() && perFile < perFileCap) {
                if (matches.size() >= limit || totalBytes >= MaxSearchOutputBytes) {
                    truncated = true;
                    break;
                }
                ++lineNo;
                const QString line = QString::fromUtf8(f.readLine());
                if (line.contains(trimmedQuery)) {
                    const QString rel = QDir(rootCanon).relativeFilePath(fp);
                    const QString snippet = line.trimmed().left(240);
                    matches.append(QJsonObject{
                        {QStringLiteral("file"), rel},
                        {QStringLiteral("line"), lineNo},
                        {QStringLiteral("text"), snippet},
                    });
                    totalBytes += rel.size() + snippet.size() + 16;
                    ++perFile;
                }
            }
        };
        if (singleFile) {
            scanFile(searchBase, 30);
        } else {
            QDirIterator it(searchBase, QStringList{QStringLiteral("*.c"), QStringLiteral("*.h"), QStringLiteral("*.idl"), QStringLiteral("*.spec")},
                            QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
            while (it.hasNext() && matches.size() < limit && totalBytes < MaxSearchOutputBytes) {
                const QString fp = it.next();
                if (fp.contains(QStringLiteral("/tests/")))
                    continue;
                scanFile(fp, 5);
            }
        }
    }
    return QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("query"), trimmedQuery},
        {QStringLiteral("count"), matches.size()},
        {QStringLiteral("truncated"), truncated},
        {QStringLiteral("matches"), matches},
    };
}

QJsonObject toolReadWineSource(const QString &sourceRoot, const QString &relativePath,
                               int startLine, int lineCount)
{
    const QString rootCanon = QFileInfo(sourceRoot).canonicalFilePath();
    if (rootCanon.isEmpty() || !QFileInfo(rootCanon).isDir())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_source_root")}};
    if (relativePath.isEmpty() || relativePath.startsWith('/') || relativePath.contains(QStringLiteral("..")) || relativePath.contains('\\'))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_path")}};
    const QString target = QFileInfo(rootCanon + QLatin1Char('/') + relativePath).canonicalFilePath();
    if (target.isEmpty() || !containedPath(target, rootCanon) || !QFileInfo(target).isFile())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("file_not_found")}};
    QFile file(target);
    if (!file.open(QIODevice::ReadOnly))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("open_failed")}};
    const int begin = qMax(1, startLine);
    const int count = qBound(1, lineCount, MaxReadLines);
    const int end = begin + count - 1;
    QStringList lines;
    int current = 0;
    while (!file.atEnd()) {
        const QByteArray raw = file.readLine();
        ++current;
        if (current < begin)
            continue;
        if (current > end)
            break;
        QString text = QString::fromUtf8(raw);
        while (text.endsWith('\n') || text.endsWith('\r'))
            text.chop(1);
        lines.append(QStringLiteral("%1: %2").arg(current).arg(text.left(400)));
    }
    return QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("file"), relativePath},
        {QStringLiteral("start_line"), begin},
        {QStringLiteral("end_line"), lines.isEmpty() ? 0 : (begin + lines.size() - 1)},
        {QStringLiteral("content"), lines.join(QLatin1Char('\n'))},
    };
}

QJsonObject toolInspectBinaryPe(const QString &binaryPath, const QString &faultRvaHex,
                                const QString &symbolFilter)
{
    const QString canon = QFileInfo(binaryPath).canonicalFilePath();
    if (canon.isEmpty() || !QFileInfo(canon).isFile())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("binary_not_found")}};
    QJsonObject out{
        {QStringLiteral("ok"), true},
        {QStringLiteral("file"), QFileInfo(canon).fileName()},
        {QStringLiteral("size"), double(QFileInfo(canon).size())},
    };
    QString objdump = QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump"));
    if (objdump.isEmpty() && isLoongArchHost())
        objdump = value(detectLoongArchToolchain(), "objdump");
    if (objdump.isEmpty())
        objdump = QStandardPaths::findExecutable(QStringLiteral("llvm-objdump"));
    if (objdump.isEmpty())
        objdump = QStandardPaths::findExecutable(QStringLiteral("objdump"));
    if (objdump.isEmpty()) {
        out[QStringLiteral("note")] = QStringLiteral("objdump_unavailable");
        return out;
    }

    const auto hdrRes = command(objdump, {QStringLiteral("-p"), canon}, 15000);
    quint64 imageBase = 0x180000000ULL;
    if (hdrRes.exitCode == 0) {
        const QString hdr = QString::fromUtf8(hdrRes.output);
        static const QRegularExpression baseRe(QStringLiteral("ImageBase\\s+([0-9A-Fa-f]+)"));
        const auto m = baseRe.match(hdr);
        if (m.hasMatch()) {
            bool ok = false;
            const quint64 parsed = m.captured(1).toULongLong(&ok, 16);
            if (ok)
                imageBase = parsed;
        }
        out[QStringLiteral("image_base")] = QStringLiteral("0x%1").arg(imageBase, 0, 16);
        QStringList imports;
        static const QRegularExpression dllRe(QStringLiteral("DLL Name:\\s*(\\S+)"));
        auto it = dllRe.globalMatch(hdr);
        while (it.hasNext() && imports.size() < 40)
            imports.append(it.next().captured(1));
        out[QStringLiteral("imported_dlls")] = jsonArray(imports);
    }

    const QString rvaClean = faultRvaHex.trimmed();
    if (!rvaClean.isEmpty()) {
        QString hex = rvaClean;
        if (hex.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
            hex = hex.mid(2);
        bool ok = false;
        const quint64 rva = hex.toULongLong(&ok, 16);
        if (ok && rva > 0 && rva < 0x40000000ULL) {
            const quint64 targetAddr = imageBase + rva;
            const quint64 startAddr = targetAddr > 0x60 ? targetAddr - 0x60 : imageBase;
            const quint64 stopAddr = targetAddr + 0x60;
            const auto disRes = command(objdump, {
                QStringLiteral("-d"),
                QStringLiteral("--start-address=0x%1").arg(startAddr, 0, 16),
                QStringLiteral("--stop-address=0x%1").arg(stopAddr, 0, 16),
                canon
            }, 15000);
            if (disRes.exitCode == 0)
                out[QStringLiteral("disassembly")] = QString::fromUtf8(disRes.output).left(6000);
        }
    }

    const QString sym = symbolFilter.trimmed();
    if (!sym.isEmpty() && sym.size() <= 120) {
        const auto symRes = command(objdump, {QStringLiteral("-t"), canon}, 15000);
        if (symRes.exitCode == 0) {
            QStringList matched;
            for (const QString &line : QString::fromUtf8(symRes.output).split(QLatin1Char('\n'), QString::SkipEmptyParts)) {
                if (line.contains(sym, Qt::CaseInsensitive)) {
                    matched.append(line.trimmed().left(200));
                    if (matched.size() >= 25)
                        break;
                }
            }
            out[QStringLiteral("symbols")] = jsonArray(matched);
        }
    }
    return out;
}

QJsonObject toolAnalyzeBinaryRea(const Paths &paths, const QString &binaryPath)
{
    const QString canon = QFileInfo(binaryPath).canonicalFilePath();
    if (canon.isEmpty() || !QFileInfo(canon).isFile())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("binary_not_found")}};
    try {
        const bool hasRea = !findRea(paths).isEmpty();
        const auto analysis = analyze(paths, canon, hasRea, false);
        QJsonObject summary{
            {QStringLiteral("ok"), true},
            {QStringLiteral("rea_used"), hasRea},
            {QStringLiteral("arch"), analysis.plan[QStringLiteral("arch")]},
            {QStringLiteral("installer"), analysis.plan[QStringLiteral("installer")]},
            {QStringLiteral("framework"), analysis.plan[QStringLiteral("framework")]},
            {QStringLiteral("evidence"), analysis.plan[QStringLiteral("evidence")]},
            {QStringLiteral("imports"), analysis.plan[QStringLiteral("imports")]},
            {QStringLiteral("delay_imports"), analysis.plan[QStringLiteral("delay_imports")]},
            {QStringLiteral("notes"), analysis.plan[QStringLiteral("notes")]},
        };
        return summary;
    } catch (const Error &error) {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromUtf8(error.what()).left(600)}};
    }
}

QJsonObject toolInspectSnapshotPath(const QString &snapshotDir, const QString &relativePath)
{
    if (snapshotDir.trimmed().isEmpty())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("snapshot_unavailable")}};
    const QString prefixRoot = QFileInfo(snapshotDir + QStringLiteral("/prefix")).canonicalFilePath();
    if (prefixRoot.isEmpty() || !QFileInfo(prefixRoot).isDir())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("snapshot_prefix_not_found")}};
    QString cleanRel = relativePath.trimmed();
    cleanRel.replace(QLatin1Char('\\'), QLatin1Char('/'));
    while (cleanRel.startsWith(QStringLiteral("./")))
        cleanRel = cleanRel.mid(2);
    if (cleanRel.startsWith(QLatin1Char('/')) || cleanRel.contains(QStringLiteral("..")))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_path")}};
    for (QChar ch : cleanRel) {
        if (!ch.isPrint() || ch == QLatin1Char('\n') || ch == QLatin1Char('\r'))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_path")}};
    }
    const QString candidate = cleanRel.isEmpty() ? prefixRoot : (prefixRoot + QLatin1Char('/') + cleanRel);
    const QFileInfo info(candidate);
    if (!info.exists())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("path_not_found")}, {QStringLiteral("path"), cleanRel}};
    const QString canon = info.canonicalFilePath();
    if (canon.isEmpty() || (canon != prefixRoot && !containedPath(canon, prefixRoot)))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("path_outside_snapshot")}};
    if (info.isDir()) {
        QJsonArray entries;
        const QDir dir(canon);
        const auto list = dir.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot, QDir::Name);
        int count = 0;
        for (const QFileInfo &e : list) {
            if (count >= 80)
                break;
            entries.append(QJsonObject{
                {QStringLiteral("name"), e.fileName()},
                {QStringLiteral("type"), e.isDir() ? QStringLiteral("dir") : QStringLiteral("file")},
                {QStringLiteral("size"), double(e.isFile() ? e.size() : 0)},
            });
            ++count;
        }
        return QJsonObject{
            {QStringLiteral("ok"), true},
            {QStringLiteral("type"), QStringLiteral("dir")},
            {QStringLiteral("path"), cleanRel},
            {QStringLiteral("total_entries"), list.size()},
            {QStringLiteral("truncated"), list.size() > 80},
            {QStringLiteral("entries"), entries},
        };
    }
    QJsonObject out{
        {QStringLiteral("ok"), true},
        {QStringLiteral("type"), QStringLiteral("file")},
        {QStringLiteral("path"), cleanRel},
        {QStringLiteral("size"), double(info.size())},
        {QStringLiteral("readable"), info.isReadable()},
        {QStringLiteral("executable"), info.isExecutable()},
    };
    QFile f(canon);
    if (f.open(QIODevice::ReadOnly)) {
        const QByteArray head = f.read(64);
        out[QStringLiteral("head_hex")] = QString::fromLatin1(head.toHex());
    }
    if (info.size() >= 0 && info.size() <= 32LL * 1024 * 1024) {
        out[QStringLiteral("sha256")] = sha256(canon);
    }
    return out;
}

} // namespace ExeHarbor
