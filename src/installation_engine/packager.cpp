#include "packager.h"
#include "deb_manifest.h"
#include "lifecycle.h"
#include "prefix_manager.h"
#include "wineruntime.h"

#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QtEndian>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace ExeHarbor {

namespace {

constexpr auto FilePerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther;
constexpr auto ExecPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
    | QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther;

template <typename T>
bool readLe(const QByteArray &data, quint64 offset, T &out)
{
    if (offset + sizeof(T) > quint64(data.size()))
        return false;
    T raw{};
    std::memcpy(&raw, data.constData() + offset, sizeof(T));
    out = qFromLittleEndian(raw);
    return true;
}

quint64 align4(quint64 v) { return (v + 3u) & ~quint64(3u); }

QString readUtf16Z(const QByteArray &data, quint64 offset, quint64 limit, quint64 *nextOffset = nullptr)
{
    QString out;
    quint64 pos = offset;
    while (pos + 2 <= limit && pos + 2 <= quint64(data.size())) {
        quint16 ch = 0;
        readLe(data, pos, ch);
        pos += 2;
        if (ch == 0)
            break;
        out.append(QChar(ch));
        if (out.size() > 512)
            break;
    }
    if (nextOffset)
        *nextOffset = pos;
    return out;
}

void parseVersionBlock(const QByteArray &blob, quint64 start, quint64 end, PeVersionInfo &info, int depth = 0)
{
    if (depth > 8 || start + 6 > end || end > quint64(blob.size()))
        return;
    quint16 wLength = 0, wValueLength = 0, wType = 0;
    if (!readLe(blob, start, wLength) || !readLe(blob, start + 2, wValueLength) || !readLe(blob, start + 4, wType))
        return;
    if (wLength < 6)
        return;
    const quint64 blockEnd = std::min<quint64>(end, start + wLength);
    quint64 pos = start + 6;
    const QString key = readUtf16Z(blob, pos, blockEnd, &pos);
    pos = align4(pos);

    const quint64 valueBytes = (wType == 1) ? quint64(wValueLength) * 2u : quint64(wValueLength);
    if (key == QStringLiteral("VS_VERSION_INFO") && valueBytes >= 52 && pos + 52 <= blockEnd) {
        quint32 sig = 0;
        if (readLe(blob, pos, sig) && sig == 0xFEEF04BDu) {
            quint32 fileMs = 0, fileLs = 0, prodMs = 0, prodLs = 0;
            readLe(blob, pos + 8, fileMs);
            readLe(blob, pos + 12, fileLs);
            readLe(blob, pos + 16, prodMs);
            readLe(blob, pos + 20, prodLs);
            auto fmtVer = [](quint32 ms, quint32 ls) -> QString {
                const quint16 a = quint16(ms >> 16), b = quint16(ms & 0xffff);
                const quint16 c = quint16(ls >> 16), d = quint16(ls & 0xffff);
                if (a == 0 && b == 0 && c == 0 && d == 0)
                    return {};
                if (d != 0)
                    return QStringLiteral("%1.%2.%3.%4").arg(a).arg(b).arg(c).arg(d);
                if (c != 0)
                    return QStringLiteral("%1.%2.%3").arg(a).arg(b).arg(c);
                return QStringLiteral("%1.%2").arg(a).arg(b);
            };
            if (info.productVersion.isEmpty())
                info.productVersion = fmtVer(prodMs, prodLs);
            if (info.fileVersion.isEmpty())
                info.fileVersion = fmtVer(fileMs, fileLs);
            info.found = true;
        }
    } else if (wType == 1 && wValueLength > 0 && pos < blockEnd) {
        const quint64 valEnd = std::min<quint64>(blockEnd, pos + valueBytes);
        const QString val = readUtf16Z(blob, pos, valEnd).trimmed();
        if (!val.isEmpty()) {
            const auto assignIfEmpty = [&](QString &dst) {
                if (dst.isEmpty()) {
                    dst = val;
                    info.found = true;
                }
            };
            if (key.compare(QStringLiteral("ProductName"), Qt::CaseInsensitive) == 0)
                assignIfEmpty(info.productName);
            else if (key.compare(QStringLiteral("FileDescription"), Qt::CaseInsensitive) == 0)
                assignIfEmpty(info.fileDescription);
            else if (key.compare(QStringLiteral("CompanyName"), Qt::CaseInsensitive) == 0)
                assignIfEmpty(info.companyName);
            else if (key.compare(QStringLiteral("ProductVersion"), Qt::CaseInsensitive) == 0)
                info.productVersion = val, info.found = true;
            else if (key.compare(QStringLiteral("FileVersion"), Qt::CaseInsensitive) == 0)
                info.fileVersion = val, info.found = true;
            else if (key.compare(QStringLiteral("LegalCopyright"), Qt::CaseInsensitive) == 0)
                assignIfEmpty(info.legalCopyright);
            else if (key.compare(QStringLiteral("OriginalFilename"), Qt::CaseInsensitive) == 0)
                assignIfEmpty(info.originalFilename);
        }
        return; // Leaf string entry has no children.
    }

    quint64 child = align4(std::min<quint64>(blockEnd, pos + valueBytes));
    while (child + 6 <= blockEnd) {
        quint16 childLen = 0;
        if (!readLe(blob, child, childLen) || childLen < 6)
            break;
        parseVersionBlock(blob, child, blockEnd, info, depth + 1);
        const quint64 next = align4(child + childLen);
        if (next <= child)
            break;
        child = next;
    }
}

QString unescapeWineRegString(const QString &raw)
{
    QString out;
    out.reserve(raw.size());
    for (int i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            const QChar next = raw[++i];
            if (next == 'n') out.append('\n');
            else if (next == 'r') out.append('\r');
            else if (next == 't') out.append('\t');
            else if (next == 'x' && raw.size() - i > 4) {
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

QString normalizeWinPath(QString path)
{
    path = path.trimmed();
    if (path.startsWith('"') && path.endsWith('"') && path.size() >= 2)
        path = path.mid(1, path.size() - 2);
    path.replace('\\', '/');
    while (path.endsWith('/'))
        path.chop(1);
    return path.toLower();
}

QString toWindowsRelPath(const QString &prefix, const QString &absPath)
{
    const QString driveC = QDir::cleanPath(prefix + QStringLiteral("/drive_c"));
    const QString clean = QDir::cleanPath(absPath);
    if (!clean.startsWith(driveC + '/', Qt::CaseInsensitive))
        return {};
    return QStringLiteral("c:/") + clean.mid(driveC.size() + 1).toLower();
}

QString extractIconFromExeOrExisting(const QString &appIconPath, const QString &targetPng)
{
    if (!appIconPath.isEmpty() && QFileInfo(appIconPath).isFile()) {
        if (QFile::copy(appIconPath, targetPng))
            return targetPng;
    }
    const QString fallback = QStringLiteral(":/exeharbor/exeharbor.png");
    if (QFile::exists(fallback) && QFile::copy(fallback, targetPng))
        return targetPng;
    return {};
}

QString slugifyComponent(const QString &raw)
{
    QString out = raw.toLower();
    out.replace(QRegularExpression(QStringLiteral("[^a-z0-9]+")), QStringLiteral("-"));
    out.remove(QRegularExpression(QStringLiteral("^-+|-+$")));
    if (out.isEmpty())
        out = QStringLiteral("app");
    return out.left(48);
}

QString shellSingleQuote(const QString &text)
{
    QString quoted = text;
    quoted.replace(QLatin1Char('\''), QStringLiteral("'\\''"));
    return QLatin1Char('\'') + quoted + QLatin1Char('\'');
}

bool isProtectedDriveSubdir(const QString &relLower)
{
    static const QSet<QString> protectedPaths{
        QStringLiteral(""),
        QStringLiteral("program files"),
        QStringLiteral("program files (x86)"),
        QStringLiteral("programdata"),
        QStringLiteral("windows"),
        QStringLiteral("users"),
        QStringLiteral("users/public"),
    };
    if (protectedPaths.contains(relLower))
        return true;
    // Never delete user root or top-level AppData folders.
    static const QRegularExpression userBase(
        QStringLiteral(R"(^users/[^/]+(?:/(?:appdata|appdata/local|appdata/roaming|desktop|documents))?$)"));
    return userBase.match(relLower).hasMatch();
}

quint64 directorySizeBytes(const QString &root)
{
    quint64 total = 0;
    QDirIterator it(root, QDir::Files | QDir::Hidden | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        total += quint64(std::max<qint64>(0, it.fileInfo().size()));
    }
    return total;
}

void writeMd5Sums(const QString &stageRoot, const QString &md5Path)
{
    QStringList lines;
    const QDir base(stageRoot);
    QDirIterator it(stageRoot, QDir::Files | QDir::Hidden | QDir::NoSymLinks, QDirIterator::Subdirectories);
    QStringList rels;
    while (it.hasNext()) {
        const QString full = it.next();
        const QString rel = base.relativeFilePath(full);
        if (rel.startsWith(QStringLiteral("DEBIAN/")))
            continue;
        rels.append(rel);
    }
    rels.sort();
    for (const QString &rel : rels) {
        const QString sum = md5(stageRoot + '/' + rel);
        if (!sum.isEmpty())
            lines.append(sum + QStringLiteral("  ") + rel);
    }
    writeFile(md5Path, (lines.join('\n') + '\n').toUtf8(), FilePerm);
}

void copyDirectoryFiltered(const QString &srcRoot, const QString &dstRoot, bool skipMonoMsi)
{
    makeDirectory(dstRoot);
    const QDir srcDir(srcRoot);
    QDirIterator it(srcRoot, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString srcPath = it.next();
        const QString rel = srcDir.relativeFilePath(srcPath);
        if (skipMonoMsi && rel.startsWith(QStringLiteral("share/wine/mono/"), Qt::CaseInsensitive)
                && rel.endsWith(QStringLiteral(".msi"), Qt::CaseInsensitive))
            continue;
        const QString dstPath = dstRoot + '/' + rel;
        const QFileInfo fi(srcPath);
        if (fi.isSymLink()) {
            makeDirectory(QFileInfo(dstPath).absolutePath());
            QFile::remove(dstPath);
            // Preserve the exact raw symlink target (e.g. relative "wine" instead of host "/usr/lib/exeharbor/wine/bin/wine").
            const QByteArray srcNative = QFile::encodeName(srcPath);
            char linkBuf[4096];
            const ssize_t len = ::readlink(srcNative.constData(), linkBuf, sizeof(linkBuf) - 1);
            if (len > 0) {
                linkBuf[len] = '\0';
                const QByteArray dstNative = QFile::encodeName(dstPath);
                if (::symlink(linkBuf, dstNative.constData()) != 0)
                    throw Error(bi("无法复制符号链接至打包暂存区：%1", "Failed to copy symlink into staging directory: %1").arg(rel));
            } else {
                QFile::link(fi.symLinkTarget(), dstPath);
            }
        } else if (fi.isDir()) {
            makeDirectory(dstPath);
        } else if (fi.isFile()) {
            makeDirectory(QFileInfo(dstPath).absolutePath());
            QFile::remove(dstPath);
            if (!QFile::copy(srcPath, dstPath))
                throw Error(bi("无法复制文件至打包暂存区：%1", "Failed to copy file into staging directory: %1").arg(rel));
            QFile::setPermissions(dstPath, fi.permissions());
        }
    }
}

constexpr quint32 IoReparseTagMountPoint = 0xA0000003u;
constexpr quint32 IoReparseTagSymlink    = 0xA000000Cu;
constexpr quint32 SymlinkFlagRelative    = 0x00000001u;
constexpr quint64 MaxReparseBufferBytes  = 16384u;

bool readLinuxXattr(const QString &path, const char *attrName, QByteArray &out, int *errnoOut = nullptr)
{
    out.clear();
    if (errnoOut)
        *errnoOut = 0;
    if (path.isEmpty() || !attrName) {
        if (errnoOut) *errnoOut = EINVAL;
        return false;
    }
    const QByteArray native = QFile::encodeName(path);
    const ssize_t sz = ::lgetxattr(native.constData(), attrName, nullptr, 0);
    if (sz <= 0 || quint64(sz) > MaxReparseBufferBytes) {
        if (errnoOut) *errnoOut = (sz < 0) ? errno : EOVERFLOW;
        return false;
    }
    QByteArray buf(int(sz), '\0');
    const ssize_t got = ::lgetxattr(native.constData(), attrName, buf.data(), size_t(sz));
    if (got <= 0 || got > sz) {
        if (errnoOut) *errnoOut = (got < 0) ? errno : EIO;
        return false;
    }
    buf.resize(int(got));
    out = buf;
    return true;
}

bool decodeReparseUtf16Slice(const QByteArray &blob,
                             quint64 pathBufOff,
                             quint64 pathBufSize,
                             quint16 relOff,
                             quint16 byteLen,
                             QString &out,
                             QString *errorOut)
{
    out.clear();
    if (errorOut)
        errorOut->clear();
    if (byteLen == 0)
        return true;
    if ((relOff & 1u) != 0 || (byteLen & 1u) != 0) {
        if (errorOut) *errorOut = QStringLiteral("Misaligned UTF-16LE slice in REPARSE_DATA_BUFFER.");
        return false;
    }
    if (quint64(relOff) > pathBufSize || quint64(byteLen) > pathBufSize - quint64(relOff)) {
        if (errorOut) *errorOut = QStringLiteral("UTF-16LE slice exceeds REPARSE_DATA_BUFFER bounds.");
        return false;
    }
    const quint64 absOff = pathBufOff + quint64(relOff);
    const quint64 charCount = quint64(byteLen) / 2u;
    out.reserve(int(charCount));
    for (quint64 i = 0; i < charCount; ++i) {
        quint16 cu = 0;
        if (!readLe(blob, absOff + i * 2u, cu)) {
            out.clear();
            if (errorOut) *errorOut = QStringLiteral("Truncated UTF-16LE data in REPARSE_DATA_BUFFER.");
            return false;
        }
        out.append(QChar(cu));
    }
    while (!out.isEmpty() && out.back() == QChar(0))
        out.chop(1);
    for (const QChar ch : out) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7f) {
            out.clear();
            if (errorOut) *errorOut = QStringLiteral("Control or NUL character in REPARSE_DATA_BUFFER path.");
            return false;
        }
    }
    return true;
}

bool resolveReparseDriveCComponents(const WineReparseTarget &reparse,
                                    const QString &entryParentRel,
                                    QStringList &outComps,
                                    QString *errorOut)
{
    outComps.clear();
    if (errorOut)
        errorOut->clear();

    QString raw = reparse.substituteName.trimmed();
    if (raw.isEmpty())
        raw = reparse.printName.trimmed();
    if (raw.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("Empty reparse target path.");
        return false;
    }
    raw.replace(QLatin1Char('\\'), QLatin1Char('/'));

    QStringList stack;
    QString remainder;
    if (reparse.relative) {
        if (raw.startsWith(QLatin1Char('/')) || raw.contains(QLatin1Char(':'))) {
            if (errorOut) *errorOut = QStringLiteral("Relative Wine symlink contains root or drive specifier: %1").arg(raw);
            return false;
        }
        if (!entryParentRel.isEmpty() && entryParentRel != QStringLiteral("."))
            stack = entryParentRel.split(QLatin1Char('/'), QString::SkipEmptyParts);
        remainder = raw;
    } else {
        const QString lower = raw.toLower();
        static const QStringList driveCPrefixes{
            QStringLiteral("/?" "?/global/c:/"),
            QStringLiteral("/?" "?/c:/"),
            QStringLiteral("//?/c:/"),
            QStringLiteral("/dosdevices/c:/"),
            QStringLiteral("c:/"),
        };
        static const QStringList driveCRoots{
            QStringLiteral("/?" "?/global/c:"),
            QStringLiteral("/?" "?/c:"),
            QStringLiteral("//?/c:"),
            QStringLiteral("/dosdevices/c:"),
            QStringLiteral("c:"),
        };
        bool matched = false;
        for (const QString &pfx : driveCPrefixes) {
            if (lower.startsWith(pfx)) {
                remainder = raw.mid(pfx.size());
                matched = true;
                break;
            }
        }
        if (!matched) {
            for (const QString &rootPfx : driveCRoots) {
                if (lower == rootPfx) {
                    remainder.clear();
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            if (errorOut) *errorOut = QStringLiteral("Reparse target points outside C: drive: %1").arg(raw);
            return false;
        }
    }

    for (const QString &seg : remainder.split(QLatin1Char('/'), QString::SkipEmptyParts)) {
        if (seg == QStringLiteral("."))
            continue;
        if (seg == QStringLiteral("..")) {
            if (stack.isEmpty()) {
                if (errorOut) *errorOut = QStringLiteral("Reparse target escapes drive_c root: %1").arg(raw);
                return false;
            }
            stack.removeLast();
            continue;
        }
        for (const QChar ch : seg) {
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f || ch == QLatin1Char(':')) {
                if (errorOut) *errorOut = QStringLiteral("Invalid path component in reparse target: %1").arg(seg);
                return false;
            }
        }
        stack.append(seg);
    }

    outComps = stack;
    return true;
}

QString resolveDriveCPathCaseInsensitive(const QString &driveCRoot,
                                         const QStringList &comps,
                                         bool *existsOnDiskOut = nullptr)
{
    if (existsOnDiskOut)
        *existsOnDiskOut = false;
    QString cur = QDir::cleanPath(driveCRoot);
    bool allMatched = true;
    for (int i = 0; i < comps.size(); ++i) {
        const QString &want = comps.at(i);
        const QString direct = cur + QLatin1Char('/') + want;
        struct stat st{};
        if (::lstat(QFile::encodeName(direct).constData(), &st) == 0) {
            cur = direct;
            continue;
        }

        // Case-insensitive directory lookup, also matching pending chained reparse points ("name?").
        QString exactCiMatch;
        QString reparseCiMatch;
        const QDir dir(cur);
        if (dir.exists()) {
            const QStringList entries = dir.entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System);
            for (const QString &e : entries) {
                if (e.compare(want, Qt::CaseInsensitive) == 0) {
                    exactCiMatch = e;
                    break;
                }
                if (reparseCiMatch.isEmpty() && e.size() == want.size() + 1 && e.endsWith(QLatin1Char('?'))
                        && e.left(want.size()).compare(want, Qt::CaseInsensitive) == 0) {
                    reparseCiMatch = e.left(want.size());
                }
            }
        }
        if (!exactCiMatch.isEmpty()) {
            cur = cur + QLatin1Char('/') + exactCiMatch;
        } else if (!reparseCiMatch.isEmpty()) {
            cur = cur + QLatin1Char('/') + reparseCiMatch;
        } else {
            allMatched = false;
            for (int j = i; j < comps.size(); ++j)
                cur = cur + QLatin1Char('/') + comps.at(j);
            break;
        }
    }
    if (existsOnDiskOut)
        *existsOnDiskOut = allMatched;
    return QDir::cleanPath(cur);
}

} // namespace

WineReparseTarget parseWineReparseBuffer(const QByteArray &blob, QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    auto fail = [&](const QString &msg) -> WineReparseTarget {
        if (errorOut)
            *errorOut = msg;
        return WineReparseTarget{};
    };

    if (blob.size() < 16 || quint64(blob.size()) > MaxReparseBufferBytes)
        return fail(QStringLiteral("REPARSE_DATA_BUFFER size out of bounds (%1 bytes).").arg(blob.size()));

    quint32 tag = 0;
    quint16 dataLen = 0;
    quint16 reserved = 0;
    if (!readLe(blob, 0, tag) || !readLe(blob, 4, dataLen) || !readLe(blob, 6, reserved))
        return fail(QStringLiteral("Truncated REPARSE_DATA_BUFFER header."));
    Q_UNUSED(reserved);

    if (quint64(dataLen) > quint64(blob.size()) - 8u)
        return fail(QStringLiteral("ReparseDataLength (%1) exceeds buffer size (%2).").arg(dataLen).arg(blob.size()));

    const quint64 objEnd = 8u + quint64(dataLen);
    quint16 subOff = 0, subLen = 0, prtOff = 0, prtLen = 0;
    quint64 pathBufOff = 0;
    bool relative = false;

    if (tag == IoReparseTagSymlink) {
        if (objEnd - 8u < 12u)
            return fail(QStringLiteral("Truncated SymbolicLinkReparseBuffer header."));
        quint32 flags = 0;
        if (!readLe(blob, 8, subOff) || !readLe(blob, 10, subLen)
                || !readLe(blob, 12, prtOff) || !readLe(blob, 14, prtLen)
                || !readLe(blob, 16, flags))
            return fail(QStringLiteral("Failed to read SymbolicLinkReparseBuffer fields."));
        pathBufOff = 20u;
        relative = (flags & SymlinkFlagRelative) != 0;
    } else if (tag == IoReparseTagMountPoint) {
        if (objEnd - 8u < 8u)
            return fail(QStringLiteral("Truncated MountPointReparseBuffer header."));
        if (!readLe(blob, 8, subOff) || !readLe(blob, 10, subLen)
                || !readLe(blob, 12, prtOff) || !readLe(blob, 14, prtLen))
            return fail(QStringLiteral("Failed to read MountPointReparseBuffer fields."));
        pathBufOff = 16u;
        relative = false;
    } else {
        return fail(QStringLiteral("Unsupported Wine reparse tag: 0x%1").arg(tag, 8, 16, QLatin1Char('0')));
    }

    const quint64 pathBufSize = objEnd - pathBufOff;
    QString substituteName;
    QString printName;
    QString sliceErr;
    if (!decodeReparseUtf16Slice(blob, pathBufOff, pathBufSize, subOff, subLen, substituteName, &sliceErr))
        return fail(sliceErr);
    if (!decodeReparseUtf16Slice(blob, pathBufOff, pathBufSize, prtOff, prtLen, printName, &sliceErr))
        return fail(sliceErr);
    if (substituteName.isEmpty() && printName.isEmpty())
        return fail(QStringLiteral("REPARSE_DATA_BUFFER contains no target path."));

    WineReparseTarget result;
    result.valid = true;
    result.tag = tag;
    result.relative = relative;
    result.substituteName = substituteName;
    result.printName = printName;
    return result;
}

MaterializeReparseStats materializeWineReparsePoints(const QString &srcPrefix, const QString &dstPrefix)
{
    MaterializeReparseStats stats;
    const QString dstDriveC = QDir::cleanPath(dstPrefix + QStringLiteral("/drive_c"));
    const QString srcDriveC = srcPrefix.isEmpty() ? QString() : QDir::cleanPath(srcPrefix + QStringLiteral("/drive_c"));
    if (dstPrefix.isEmpty() || !QFileInfo(dstDriveC).isDir())
        return stats;

    struct Candidate {
        QString rel;       // Relative to drive_c, ends with '?'
        bool isDir = false;
        int depth = 0;
    };
    QList<Candidate> candidates;
    const QDir dstBase(dstDriveC);
    QDirIterator it(dstDriveC, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString fullPath = it.next();
        const QString fname = it.fileName();
        if (fname.size() < 2 || !fname.endsWith(QLatin1Char('?')))
            continue;
        struct stat st{};
        if (::lstat(QFile::encodeName(fullPath).constData(), &st) != 0)
            continue;
        if (S_ISLNK(st.st_mode) || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)))
            continue;
        const QString rel = dstBase.relativeFilePath(fullPath);
        candidates.append(Candidate{rel, S_ISDIR(st.st_mode), rel.count(QLatin1Char('/'))});
    }

    // Materialize directory junctions before file symlinks and shallow paths before deep paths
    // so targets traversing a directory reparse point resolve cleanly.
    std::sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) {
        if (a.isDir != b.isDir) return a.isDir > b.isDir;
        if (a.depth != b.depth) return a.depth < b.depth;
        return a.rel < b.rel;
    });

    stats.scanned = candidates.size();
    for (const Candidate &cand : candidates) {
        const QString dstPath = dstDriveC + QLatin1Char('/') + cand.rel;
        const QString srcPath = srcDriveC.isEmpty() ? QString() : (srcDriveC + QLatin1Char('/') + cand.rel);

        struct stat dstSt{};
        if (::lstat(QFile::encodeName(dstPath).constData(), &dstSt) != 0 || S_ISLNK(dstSt.st_mode)) {
            ++stats.skipped;
            continue;
        }

        // Read user.WINEREPARSE from original live container first (safe even if /tmp staging lacks user_xattr).
        QByteArray blob;
        int xattrErr = 0;
        bool hasXattr = !srcPath.isEmpty() && readLinuxXattr(srcPath, "user.WINEREPARSE", blob, &xattrErr);
        if (!hasXattr)
            hasXattr = readLinuxXattr(dstPath, "user.WINEREPARSE", blob, &xattrErr);
        if (!hasXattr) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: missing user.WINEREPARSE xattr (%2)")
                                      .arg(cand.rel, QString::fromLocal8Bit(std::strerror(xattrErr))));
            continue;
        }

        QString parseErr;
        const auto parsed = parseWineReparseBuffer(blob, &parseErr);
        if (!parsed.valid) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: %2").arg(cand.rel, parseErr));
            continue;
        }

        const QString relNoQ = cand.rel.left(cand.rel.size() - 1);
        const int lastSlash = relNoQ.lastIndexOf(QLatin1Char('/'));
        const QString parentRel = (lastSlash > 0) ? relNoQ.left(lastSlash) : QString();

        QStringList targetComps;
        QString resolveErr;
        if (!resolveReparseDriveCComponents(parsed, parentRel, targetComps, &resolveErr)) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: %2").arg(cand.rel, resolveErr));
            continue;
        }

        bool targetExists = false;
        const QString resolvedTargetAbs = resolveDriveCPathCaseInsensitive(dstDriveC, targetComps, &targetExists);
        if (resolvedTargetAbs != dstDriveC && !containedPath(resolvedTargetAbs, dstDriveC)) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: resolved reparse target escapes drive_c").arg(cand.rel));
            continue;
        }

        const QString linkPath = dstDriveC + QLatin1Char('/') + relNoQ;
        const QString cleanLink = QDir::cleanPath(linkPath);
        if (cleanLink == resolvedTargetAbs) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: self-referential reparse point").arg(cand.rel));
            continue;
        }

        struct stat existingLinkSt{};
        if (::lstat(QFile::encodeName(linkPath).constData(), &existingLinkSt) == 0) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: materialized target %2 already exists").arg(cand.rel, relNoQ));
            continue;
        }

        const QString linkParentAbs = QFileInfo(linkPath).absolutePath();
        const QString relTarget = QDir(linkParentAbs).relativeFilePath(resolvedTargetAbs);
        if (relTarget.isEmpty() || relTarget.startsWith(QLatin1Char('/')) || relTarget == QStringLiteral(".")) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: failed to compute relative symlink target").arg(cand.rel));
            continue;
        }

        const QByteArray linkNative = QFile::encodeName(linkPath);
        const QByteArray dstNative = QFile::encodeName(dstPath);
        const QByteArray targetNative = QFile::encodeName(relTarget);

        // Create symlink first; only remove the original '?' placeholder if symlink creation succeeds.
        if (::symlink(targetNative.constData(), linkNative.constData()) != 0) {
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: symlink creation failed (%2)")
                                      .arg(cand.rel, QString::fromLocal8Bit(std::strerror(errno))));
            continue;
        }

        const int rmRc = S_ISDIR(dstSt.st_mode)
            ? ::rmdir(dstNative.constData())
            : ::unlink(dstNative.constData());
        if (rmRc != 0) {
            const int savedErr = errno;
            ::unlink(linkNative.constData());
            ++stats.skipped;
            stats.warnings.append(QStringLiteral("%1: failed to remove placeholder (%2)")
                                      .arg(cand.rel, QString::fromLocal8Bit(std::strerror(savedErr))));
            continue;
        }

        ++stats.materialized;
        stats.materializedPaths.append(QStringLiteral("drive_c/") + relNoQ);
        if (!targetExists) {
            stats.warnings.append(QStringLiteral("%1: materialized dangling reparse symlink -> %2")
                                      .arg(relNoQ, relTarget));
        }
    }

    return stats;
}

PeVersionInfo extractPeVersionInfo(const QString &pePath)
{
    PeVersionInfo info;
    QFile file(pePath);
    if (!file.open(QIODevice::ReadOnly))
        return info;
    const quint64 fileSize = quint64(file.size());
    if (fileSize < 128)
        return info;
    const QByteArray head = file.read(std::min<quint64>(fileSize, 65536));
    if (head.size() < 64 || head[0] != 'M' || head[1] != 'Z')
        return info;
    quint32 peOff = 0;
    if (!readLe(head, 0x3c, peOff) || quint64(peOff) + 24 > quint64(head.size()))
        return info;
    if (head.mid(int(peOff), 4) != QByteArray("PE\0\0", 4))
        return info;

    quint16 secCount = 0, optSize = 0, magic = 0;
    if (!readLe(head, peOff + 6, secCount) || !readLe(head, peOff + 20, optSize))
        return info;
    const quint64 optOff = quint64(peOff) + 24;
    if (!readLe(head, optOff, magic) || (magic != 0x10bu && magic != 0x20bu))
        return info;
    const bool plus = (magic == 0x20bu);
    const quint64 ddOff = optOff + (plus ? 112u : 96u);
    quint32 numRva = 0;
    if (!readLe(head, ddOff - 4, numRva) || numRva < 3)
        return info;
    quint32 rsrcRva = 0, rsrcSize = 0;
    if (!readLe(head, ddOff + 2u * 8u, rsrcRva) || !readLe(head, ddOff + 2u * 8u + 4u, rsrcSize) || rsrcRva == 0)
        return info;

    struct Sec { quint32 va, rawSize, rawOff; };
    QList<Sec> sections;
    const quint64 secTable = optOff + optSize;
    for (int i = 0; i < secCount && i < 128; ++i) {
        const quint64 off = secTable + quint64(i) * 40u;
        quint32 va = 0, rawSize = 0, rawOff = 0;
        if (!readLe(head, off + 12, va) || !readLe(head, off + 16, rawSize) || !readLe(head, off + 20, rawOff))
            break;
        sections.append({va, rawSize, rawOff});
    }
    auto locate = [&](quint32 rva) -> quint64 {
        for (const auto &s : sections) {
            if (rva >= s.va && rva - s.va < s.rawSize)
                return quint64(s.rawOff) + quint64(rva - s.va);
        }
        return 0;
    };
    const quint64 rsrcFileOff = locate(rsrcRva);
    if (rsrcFileOff == 0 || rsrcFileOff >= fileSize)
        return info;

    const quint64 readCap = std::min<quint64>(fileSize - rsrcFileOff, std::max<quint64>(rsrcSize, 64u * 1024u));
    const quint64 bounded = std::min<quint64>(readCap, 16u * 1024u * 1024u);
    if (!file.seek(qint64(rsrcFileOff)))
        return info;
    const QByteArray rsrc = file.read(qint64(bounded));
    if (rsrc.size() < 16)
        return info;

    // Walk 3-level PE Resource Directory: Type=16 (RT_VERSION) -> first Name/ID -> first Language -> DataEntry
    auto findEntry = [&](quint64 dirOff, bool matchId, quint32 wantedId, bool &isSubdir, quint32 &targetOff) -> bool {
        if (dirOff + 16 > quint64(rsrc.size()))
            return false;
        quint16 namedCount = 0, idCount = 0;
        if (!readLe(rsrc, dirOff + 12, namedCount) || !readLe(rsrc, dirOff + 14, idCount))
            return false;
        const quint32 total = quint32(namedCount) + quint32(idCount);
        for (quint32 i = 0; i < total && i < 1024; ++i) {
            const quint64 eOff = dirOff + 16 + quint64(i) * 8u;
            quint32 nameOrId = 0, dataOrDir = 0;
            if (!readLe(rsrc, eOff, nameOrId) || !readLe(rsrc, eOff + 4, dataOrDir))
                return false;
            if (matchId && ((nameOrId & 0x80000000u) != 0 || nameOrId != wantedId))
                continue;
            isSubdir = (dataOrDir & 0x80000000u) != 0;
            targetOff = dataOrDir & 0x7fffffffu;
            return true;
        }
        return false;
    };

    bool sub1 = false, sub2 = false, sub3 = false;
    quint32 off1 = 0, off2 = 0, off3 = 0;
    if (!findEntry(0, true, 16u, sub1, off1) || !sub1)
        return info;
    if (!findEntry(off1, false, 0, sub2, off2) || !sub2)
        return info;
    if (!findEntry(off2, false, 0, sub3, off3) || sub3)
        return info;
    if (quint64(off3) + 16 > quint64(rsrc.size()))
        return info;

    quint32 dataRva = 0, dataSize = 0;
    if (!readLe(rsrc, off3, dataRva) || !readLe(rsrc, off3 + 4, dataSize) || dataSize < 6 || dataSize > 512 * 1024)
        return info;
    const quint64 dataFileOff = locate(dataRva);
    if (dataFileOff == 0 || dataFileOff + dataSize > fileSize)
        return info;
    if (!file.seek(qint64(dataFileOff)))
        return info;
    const QByteArray verBlob = file.read(qint64(dataSize));
    parseVersionBlock(verBlob, 0, quint64(verBlob.size()), info);
    return info;
}

RegistryAppMetadata extractWineRegistryMetadata(const QString &prefix,
                                                const QString &installDir,
                                                const QString &entry,
                                                const QString &appName)
{
    RegistryAppMetadata best;
    int bestScore = 0;
    const QString winInstall = normalizeWinPath(toWindowsRelPath(prefix, installDir));
    const QString winEntry = normalizeWinPath(toWindowsRelPath(prefix, entry));
    const QString exeFile = QFileInfo(entry).fileName().toLower();
    const QString wantedName = appName.trimmed().toLower();

    static const QRegularExpression keyHeader(
        QStringLiteral(R"(^\[Software\\\\(?:Wow6432Node\\\\)?Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\([^\]]+)\])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression strVal(QStringLiteral(R"rx(^"([^"]+)"="(.*)"\s*$)rx"));

    for (const QString &regFile : {prefix + QStringLiteral("/system.reg"), prefix + QStringLiteral("/user.reg")}) {
        QFile f(regFile);
        if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
            continue;
        bool inUninstall = false;
        RegistryAppMetadata cur;
        auto finishSection = [&] {
            if (!inUninstall || cur.displayName.isEmpty())
                return;
            int score = 0;
            const QString loc = normalizeWinPath(cur.installLocation);
            const QString icon = normalizeWinPath(cur.displayIcon.section(',', 0, 0));
            if (!winEntry.isEmpty() && !icon.isEmpty() && icon == winEntry)
                score += 100;
            if (!winInstall.isEmpty() && !loc.isEmpty()) {
                if (loc == winInstall)
                    score += 90;
                else if (winEntry.startsWith(loc + '/') || loc.startsWith(winInstall + '/'))
                    score += 65;
            }
            if (!exeFile.isEmpty() && icon.endsWith('/' + exeFile))
                score += 40;
            if (!wantedName.isEmpty()) {
                const QString dn = cur.displayName.toLower();
                if (dn == wantedName)
                    score += 50;
                else if (dn.contains(wantedName) || wantedName.contains(dn))
                    score += 25;
            }
            if (score > bestScore && score >= 40) {
                bestScore = score;
                best = cur;
                best.found = true;
            }
        };

        while (!f.atEnd()) {
            const QString line = QString::fromUtf8(f.readLine()).trimmed();
            if (line.startsWith('[')) {
                finishSection();
                cur = RegistryAppMetadata{};
                inUninstall = keyHeader.match(line).hasMatch();
                continue;
            }
            if (!inUninstall)
                continue;
            const auto m = strVal.match(line);
            if (!m.hasMatch())
                continue;
            const QString k = m.captured(1);
            const QString v = unescapeWineRegString(m.captured(2)).trimmed();
            if (k.compare(QStringLiteral("DisplayName"), Qt::CaseInsensitive) == 0)
                cur.displayName = v;
            else if (k.compare(QStringLiteral("DisplayVersion"), Qt::CaseInsensitive) == 0)
                cur.displayVersion = v;
            else if (k.compare(QStringLiteral("Publisher"), Qt::CaseInsensitive) == 0)
                cur.publisher = v;
            else if (k.compare(QStringLiteral("URLInfoAbout"), Qt::CaseInsensitive) == 0)
                cur.urlInfoAbout = v;
            else if (k.compare(QStringLiteral("HelpLink"), Qt::CaseInsensitive) == 0 && cur.urlInfoAbout.isEmpty())
                cur.urlInfoAbout = v;
            else if (k.compare(QStringLiteral("Comments"), Qt::CaseInsensitive) == 0)
                cur.comments = v;
            else if (k.compare(QStringLiteral("InstallLocation"), Qt::CaseInsensitive) == 0)
                cur.installLocation = v;
            else if (k.compare(QStringLiteral("DisplayIcon"), Qt::CaseInsensitive) == 0)
                cur.displayIcon = v;
        }
        finishSection();
    }
    return best;
}

QString normalizeDebianPackageName(const QString &raw)
{
    QString s = raw.trimmed().toLower();
    s.replace(QRegularExpression(QStringLiteral("[^a-z0-9+.-]+")), QStringLiteral("-"));
    s.replace(QRegularExpression(QStringLiteral("-{2,}")), QStringLiteral("-"));
    s.remove(QRegularExpression(QStringLiteral("^[^a-z0-9]+")));
    s.remove(QRegularExpression(QStringLiteral("[-.+]+$")));
    if (s.size() < 2)
        s = QStringLiteral("exeharbor-app");
    if (s.size() > 64)
        s = s.left(64).remove(QRegularExpression(QStringLiteral("[-.+]+$")));
    if (!isValidDebianPackageName(s))
        return QStringLiteral("exeharbor-app");
    return s;
}

QString normalizeDebianVersion(const QString &raw)
{
    QString s = raw.trimmed();
    // Extract first version-like token if string has prefixes/spaces like "v24.09 (x64)" or "Version 1.2.3".
    static const QRegularExpression verToken(QStringLiteral(R"(([0-9][0-9A-Za-z.+~:-]{0,31}))"));
    const auto m = verToken.match(s);
    if (m.hasMatch())
        s = m.captured(1);
    else
        s = QStringLiteral("1.0.0");
    s.remove(QRegularExpression(QStringLiteral("[^0-9A-Za-z.+~:-]")));
    s.remove(QRegularExpression(QStringLiteral("[.+~:-]+$")));
    if (!isValidDebianVersion(s))
        return QStringLiteral("1.0.0");
    return s;
}

QString formatDebianMaintainer(const QString &publisher, const QString &email)
{
    QString cleanPub = publisher.trimmed();
    cleanPub.replace(QRegularExpression(QStringLiteral("[<>\\r\\n]")), QStringLiteral(" "));
    cleanPub = cleanPub.simplified();
    if (cleanPub.isEmpty())
        cleanPub = QStringLiteral("ExeHarbor Packager");
    QString cleanEmail = email.trimmed();
    cleanEmail.remove(QRegularExpression(QStringLiteral("[<>\\s\\r\\n]")));
    if (cleanEmail.isEmpty() || !cleanEmail.contains('@'))
        cleanEmail = QStringLiteral("packager@exeharbor.local");
    return QStringLiteral("%1 <%2>").arg(cleanPub, cleanEmail);
}

bool isValidDebianPackageName(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^[a-z0-9][a-z0-9+.-]{1,63}$"));
    return re.match(name).hasMatch();
}

bool isValidDebianVersion(const QString &version)
{
    static const QRegularExpression re(QStringLiteral("^[0-9][0-9A-Za-z.+~:-]{0,47}$"));
    return re.match(version).hasMatch();
}

namespace {

bool normalizeContainerReleaseDir(const QString &raw,
                                  QString &canonicalDisplay,
                                  QString &bashUserDataExpr,
                                  bool *isHomeBasedOut = nullptr,
                                  QString *errorMessage = nullptr)
{
    canonicalDisplay.clear();
    bashUserDataExpr.clear();
    if (isHomeBasedOut)
        *isHomeBasedOut = false;
    if (errorMessage)
        errorMessage->clear();

    auto fail = [&](const QString &msg) {
        if (errorMessage)
            *errorMessage = msg;
        return false;
    };

    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty() || trimmed == QString::fromLatin1(DefaultContainerReleaseDir)) {
        canonicalDisplay = QString::fromLatin1(DefaultContainerReleaseDir);
        bashUserDataExpr = shellSingleQuote(canonicalDisplay) + QStringLiteral("/\"$PKG/containers/$CKEY\"");
        if (isHomeBasedOut)
            *isHomeBasedOut = false;
        return true;
    }

    if (trimmed == QStringLiteral("$HOME/.local/share/exeharbor-packaged")
            || trimmed == QStringLiteral("${HOME}/.local/share/exeharbor-packaged")
            || trimmed == QStringLiteral("~/.local/share/exeharbor-packaged")
            || trimmed == QStringLiteral("${XDG_DATA_HOME:-$HOME/.local/share}/exeharbor-packaged")) {
        canonicalDisplay = QStringLiteral("$HOME/.local/share/exeharbor-packaged");
        bashUserDataExpr = QStringLiteral("\"${XDG_DATA_HOME:-$HOME/.local/share}/exeharbor-packaged/$PKG/$CKEY\"");
        if (isHomeBasedOut)
            *isHomeBasedOut = true;
        return true;
    }

    if (trimmed.size() > 240)
        return fail(bi("容器释放路径过长（最多 240 个字符）。", "Container release path is too long (maximum 240 characters)."));

    bool homeBased = false;
    QString body;
    if (trimmed == QStringLiteral("~")
            || trimmed == QStringLiteral("$HOME")
            || trimmed == QStringLiteral("${HOME}")) {
        homeBased = true;
    } else if (trimmed.startsWith(QStringLiteral("~/"))) {
        homeBased = true;
        body = trimmed.mid(2);
    } else if (trimmed.startsWith(QStringLiteral("$HOME/"))) {
        homeBased = true;
        body = trimmed.mid(6);
    } else if (trimmed.startsWith(QStringLiteral("${HOME}/"))) {
        homeBased = true;
        body = trimmed.mid(8);
    } else if (trimmed.startsWith(QLatin1Char('/'))) {
        homeBased = false;
        body = trimmed;
    } else {
        return fail(bi("容器释放路径必须是绝对路径（如 /opt/exeharbor-apps、/data/wine-apps），或以 $HOME/、~/ 开头（如 $HOME/ExeHarborApps）。",
                       "Container release path must be an absolute path (e.g. /opt/exeharbor-apps, /data/wine-apps) or start with $HOME/ or ~/ (e.g. $HOME/ExeHarborApps)."));
    }

    static const QString forbiddenChars = QStringLiteral("`$;|&<>\"'\\*?[]{}()!~#");
    for (const QChar ch : body) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7f || forbiddenChars.contains(ch))
            return fail(bi("容器释放路径包含不允许的特殊字符或控制字符。",
                           "Container release path contains forbidden special or control characters."));
    }

    const QStringList segments = body.split(QLatin1Char('/'), QString::SkipEmptyParts);
    for (const QString &seg : segments) {
        if (seg == QStringLiteral(".") || seg == QStringLiteral(".."))
            return fail(bi("容器释放路径不能包含 . 或 .. 相对跳转段。",
                           "Container release path cannot contain '.' or '..' traversal segments."));
        if (seg.startsWith(QLatin1Char('-')))
            return fail(bi("容器释放路径中的目录名不能以 '-' 开头。",
                           "Directory names in the container release path cannot start with '-'."));
    }

    if (homeBased) {
        if (isHomeBasedOut)
            *isHomeBasedOut = true;
        if (segments.isEmpty()) {
            canonicalDisplay = QStringLiteral("$HOME");
            bashUserDataExpr = QStringLiteral("\"$HOME/$PKG/$CKEY\"");
        } else {
            const QString joined = segments.join(QLatin1Char('/'));
            canonicalDisplay = QStringLiteral("$HOME/") + joined;
            bashUserDataExpr = QStringLiteral("\"$HOME\"/") + shellSingleQuote(joined) + QStringLiteral("/\"$PKG/$CKEY\"");
        }
        return true;
    }

    if (segments.isEmpty())
        return fail(bi("容器释放路径不能直接设置为根目录 /。",
                       "Container release path cannot be the root directory '/'."));

    static const QSet<QString> forbiddenTop{
        QStringLiteral("bin"), QStringLiteral("sbin"), QStringLiteral("usr"),
        QStringLiteral("lib"), QStringLiteral("lib32"), QStringLiteral("lib64"), QStringLiteral("libx32"),
        QStringLiteral("etc"), QStringLiteral("proc"), QStringLiteral("sys"), QStringLiteral("dev"),
        QStringLiteral("boot"), QStringLiteral("run"), QStringLiteral("root")
    };
    const QString top = segments.first().toLower();
    if (forbiddenTop.contains(top))
        return fail(bi("容器释放路径不能位于系统关键目录（/%1）下，请选择 /opt/...、/data/... 或 $HOME/... 等目录。",
                       "Container release path cannot be under system directory /%1; choose a path under /opt/..., /data/..., or $HOME/...").arg(segments.first()));

    const QString cleanAbs = QLatin1Char('/') + segments.join(QLatin1Char('/'));
    canonicalDisplay = cleanAbs;
    bashUserDataExpr = shellSingleQuote(cleanAbs) + QStringLiteral("/\"$PKG/containers/$CKEY\"");
    if (isHomeBasedOut)
        *isHomeBasedOut = false;
    return true;
}

} // namespace

bool isValidContainerReleaseDir(const QString &raw, QString *errorMessage)
{
    QString display;
    QString bashExpr;
    return normalizeContainerReleaseDir(raw, display, bashExpr, nullptr, errorMessage);
}

QJsonObject inspectPackageDeb(const Paths &paths, const QStringList &appIds)
{
    if (appIds.isEmpty())
        throw Error(bi("请至少选择一个已安装应用进行打包。", "Please select at least one installed application to package."));

    paths.ensure();
    Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));

    QJsonArray appsOut;
    QSet<QString> containerKeys;
    QStringList names;
    QStringList publishers;
    QStringList versions;
    QStringList homepages;
    QStringList summaries;
    QStringList sourcesUsed;
    QString wineDir;
    QString wineVer;

    QStringList uniqueIds = appIds;
    uniqueIds.removeDuplicates();
    for (const QString &id : uniqueIds) {
        const auto app = db.one("SELECT * FROM apps WHERE appid=?", {id});
        if (app.isEmpty())
            throw Error(bi("未找到已安装应用：%1", "Installed application not found: %1").arg(id));
        const auto container = db.one("SELECT * FROM containers WHERE id=?", {jsonInt(app.value(QStringLiteral("container_id")))});
        if (container.isEmpty())
            throw Error(bi("应用 %1 缺少关联的 Wine 容器记录。", "Application %1 is missing its associated Wine container record.").arg(id));

        const QString prefix = value(container, "path");
        const QString entry = value(app, "entry");
        const QString installDir = value(app, "install_dir");
        const QString appName = value(app, "name");
        const QString winVer = value(container, "win_version");
        const QString arch = value(container, "arch");

        const auto pe = QFileInfo(entry).isFile() ? extractPeVersionInfo(entry) : PeVersionInfo{};
        const auto reg = QFileInfo(prefix).isDir() ? extractWineRegistryMetadata(prefix, installDir, entry, appName) : RegistryAppMetadata{};

        const QString peLabel = bi("PE 版本信息", "PE Version Info");
        const QString regLabel = bi("Wine 注册表", "Wine Registry");
        if (pe.found && !sourcesUsed.contains(peLabel))
            sourcesUsed.append(peLabel);
        if (reg.found && !sourcesUsed.contains(regLabel))
            sourcesUsed.append(regLabel);

        const QString displayName = (uniqueIds.size() > 1 && !appName.trimmed().isEmpty())
            ? appName
            : (!reg.displayName.isEmpty() ? reg.displayName
               : (!pe.productName.isEmpty() ? pe.productName : appName));
        const QString rawVersion = !pe.productVersion.isEmpty() ? pe.productVersion
            : (!reg.displayVersion.isEmpty() ? reg.displayVersion : pe.fileVersion);
        const QString publisher = !pe.companyName.isEmpty() ? pe.companyName : reg.publisher;
        const QString desc = !pe.fileDescription.isEmpty() ? pe.fileDescription
            : (!reg.comments.isEmpty() ? reg.comments : displayName);

        if (!displayName.isEmpty()) names.append(displayName);
        if (!publisher.isEmpty() && !publishers.contains(publisher)) publishers.append(publisher);
        if (!rawVersion.isEmpty()) versions.append(rawVersion);
        if (!reg.urlInfoAbout.isEmpty() && reg.urlInfoAbout.startsWith(QStringLiteral("http"), Qt::CaseInsensitive)
                && !homepages.contains(reg.urlInfoAbout))
            homepages.append(reg.urlInfoAbout);
        if (!desc.isEmpty()) summaries.append(desc);

        containerKeys.insert(QStringLiteral("%1-%2").arg(winVer, arch));
        if (wineDir.isEmpty()) {
            wineDir = wineRuntimeDirectory(prefix);
            if (wineDir.isEmpty()) {
                const auto st = wineRuntimeStatus(paths);
                wineDir = value(st, "directory");
                wineVer = value(st, "version");
            }
        }
        if (wineVer.isEmpty())
            wineVer = value(container, "wine_version");

        appsOut.append(QJsonObject{
            {"appid", id},
            {"name", appName},
            {"display_name", displayName},
            {"entry", entry},
            {"install_dir", installDir},
            {"container_id", container.value(QStringLiteral("id"))},
            {"container_path", prefix},
            {"win_version", winVer},
            {"arch", arch},
            {"app_type", value(app, "app_type")},
            {"pe_product_name", pe.productName},
            {"pe_file_description", pe.fileDescription},
            {"pe_company_name", pe.companyName},
            {"pe_product_version", pe.productVersion},
            {"pe_file_version", pe.fileVersion},
            {"registry_display_name", reg.displayName},
            {"registry_display_version", reg.displayVersion},
            {"registry_publisher", reg.publisher},
            {"registry_homepage", reg.urlInfoAbout},
        });
    }

    const bool multi = uniqueIds.size() > 1;
    const QString primaryName = names.isEmpty() ? uniqueIds.first() : names.first();
    QString defaultPkg = multi
        ? normalizeDebianPackageName(QStringLiteral("exeharbor-bundle-") + slugifyComponent(primaryName))
        : normalizeDebianPackageName(primaryName);
    if (defaultPkg == QStringLiteral("exeharbor-app"))
        defaultPkg = normalizeDebianPackageName(QStringLiteral("exeharbor-") + slugifyComponent(uniqueIds.first()));

    const QString defaultVer = multi
        ? QStringLiteral("1.0.0")
        : normalizeDebianVersion(versions.isEmpty() ? QStringLiteral("1.0.0") : versions.first());
    const QString defaultPub = publishers.size() == 1
        ? publishers.first()
        : (publishers.isEmpty() ? QStringLiteral("ExeHarbor Packager") : QStringLiteral("ExeHarbor Bundle"));
    const QString defaultSummary = multi
        ? QStringLiteral("Windows application bundle (%1 apps) packaged with Wine").arg(uniqueIds.size())
        : (summaries.isEmpty() ? primaryName : summaries.first()).simplified().left(120);
    QStringList descLines;
    descLines << QStringLiteral("Packaged by ExeHarbor with isolated Wine container and runtime.");
    descLines << QStringLiteral("Included applications: %1").arg(names.join(QStringLiteral(", ")));
    if (!wineVer.isEmpty())
        descLines << QStringLiteral("Bundled Wine runtime: %1").arg(wineVer);

    const auto defaultDebArch = []() -> QString {
        const QString dpkg = QStandardPaths::findExecutable(QStringLiteral("dpkg"));
        if (!dpkg.isEmpty()) {
            const auto res = command(dpkg, {QStringLiteral("--print-architecture")}, 5000);
            const QString out = QString::fromUtf8(res.output).trimmed();
            static const QRegularExpression validArch(QStringLiteral("^(amd64|arm64|loong64|loongarch64|i386)$"));
            if (res.exitCode == 0 && validArch.match(out).hasMatch())
                return out;
        }
        const QString cpu = QSysInfo::currentCpuArchitecture().trimmed().toLower();
        if (cpu == QLatin1String("loong64") || cpu == QLatin1String("loongarch64"))
            return QStringLiteral("loongarch64");
        if (cpu == QLatin1String("arm64") || cpu == QLatin1String("aarch64"))
            return QStringLiteral("arm64");
        return QStringLiteral("amd64");
    };

    QString defaultUpstreamVer;
    QString defaultPkgRev;
    splitDebianVersion(defaultVer, defaultUpstreamVer, defaultPkgRev);

    return QJsonObject{
        {"package", defaultPkg},
        {"version", defaultVer},
        {"upstream_version", defaultUpstreamVer},
        {"packaging_revision", defaultPkgRev},
        {"yaml_schema_version", DebManifestSchemaVersion},
        {"format", QStringLiteral("exeharbor-wine-deb")},
        {"publisher", defaultPub},
        {"maintainer_email", QStringLiteral("packager@exeharbor.local")},
        {"maintainer", formatDebianMaintainer(defaultPub)},
        {"architecture", defaultDebArch()},
        {"section", QStringLiteral("utils")},
        {"homepage", homepages.isEmpty() ? QString() : homepages.first()},
        {"summary", defaultSummary},
        {"description", descLines.join('\n')},
        {"include_wine", !wineDir.isEmpty() && QFileInfo(wineDir).isDir()},
        {"wine_directory", wineDir},
        {"wine_version", wineVer},
        {"container_release_dir", QString::fromLatin1(DefaultContainerReleaseDir)},
        {"container_count", int(containerKeys.size())},
        {"metadata_sources", jsonArray(sourcesUsed)},
        {"apps", appsOut},
    };
}

QJsonObject buildPackageDeb(const Paths &paths, const QJsonObject &spec)
{
    const QStringList appIds = strings(spec["app_ids"].toArray());
    if (appIds.isEmpty())
        throw Error(bi("请至少选择一个已安装应用进行打包。", "Please select at least one installed application to package."));

    const QString pkg = value(spec, "package").trimmed();
    const QString ver = value(spec, "version").trimmed();
    const QString arch = value(spec, "architecture").trimmed().isEmpty()
        ? (QSysInfo::currentCpuArchitecture().trimmed().toLower().startsWith(QStringLiteral("loong"))
            ? QStringLiteral("loongarch64") : QStringLiteral("amd64"))
        : value(spec, "architecture").trimmed();
    const QString section = value(spec, "section").trimmed().isEmpty()
        ? QStringLiteral("utils") : value(spec, "section").trimmed();
    const QString publisher = value(spec, "publisher").trimmed();
    const QString email = value(spec, "maintainer_email").trimmed();
    const QString maintainer = !value(spec, "maintainer").trimmed().isEmpty()
        ? value(spec, "maintainer").trimmed()
        : formatDebianMaintainer(publisher, email);
    const QString homepage = value(spec, "homepage").trimmed();
    QString summary = value(spec, "summary").simplified();
    if (summary.isEmpty())
        summary = QStringLiteral("Windows application packaged by ExeHarbor");
    const QString description = value(spec, "description").trimmed();
    const bool includeWine = !spec.contains(QStringLiteral("include_wine")) || spec["include_wine"].toBool(true);
    const QString outDir = absolutePath(value(spec, "output_dir").trimmed());
    const QString rawReleaseDir = value(spec, "container_release_dir").trimmed();
    QString releaseDirDisplay;
    QString releaseDirBashExpr;
    bool releaseIsHomeBased = false;
    QString releaseDirError;
    if (!normalizeContainerReleaseDir(rawReleaseDir, releaseDirDisplay, releaseDirBashExpr, &releaseIsHomeBased, &releaseDirError))
        throw Error(releaseDirError);

    if (!isValidDebianPackageName(pkg))
        throw Error(bi("DEB 包名格式不合法（仅允许小写字母、数字和 + . -，且以字母或数字开头）：%1",
                       "Invalid Debian package name (lowercase letters, digits, '+', '.', '-'; must start with alphanumeric): %1").arg(pkg));
    if (!isValidDebianVersion(ver))
        throw Error(bi("版本号格式不合法（必须以数字开头，仅允许字母、数字和 . + ~ : -）：%1",
                       "Invalid Debian version (must start with a digit; allowed: alphanumerics and . + ~ : -): %1").arg(ver));
    static const QRegularExpression archRe(QStringLiteral("^(amd64|arm64|loong64|loongarch64|i386|all)$"));
    if (!archRe.match(arch).hasMatch())
        throw Error(bi("不支持的目标架构：%1", "Unsupported target architecture: %1").arg(arch));
    static const QRegularExpression secRe(QStringLiteral("^[a-z0-9][a-z0-9/-]{0,31}$"));
    if (!secRe.match(section).hasMatch())
        throw Error(bi("分类 (Section) 格式不合法：%1", "Invalid Debian section format: %1").arg(section));
    if (maintainer.contains('\n') || maintainer.contains('\r') || !maintainer.contains('<') || !maintainer.contains('>'))
        throw Error(bi("维护者 (Maintainer) 需为“名称 <邮箱>”格式。", "Maintainer must follow the 'Name <email>' format."));
    if (!homepage.isEmpty() && !homepage.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive)
            && !homepage.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive))
        throw Error(bi("主页地址必须以 http:// 或 https:// 开头。", "Homepage URL must start with http:// or https://."));
    if (outDir.isEmpty())
        throw Error(bi("请指定有效的输出目录。", "Please specify a valid output directory."));
    makeDirectory(outDir);

    const QString dpkgDeb = QStandardPaths::findExecutable(QStringLiteral("dpkg-deb"));
    if (dpkgDeb.isEmpty())
        throw Error(bi("系统缺少 dpkg-deb，无法构建 Debian 安装包。", "dpkg-deb was not found on this system; cannot build a Debian package."));

    paths.ensure();
    Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));

    struct SelectedApp {
        QString appid;
        QString name;
        QString slug;
        QString entry;
        QString installDir;
        QString entryRel;
        QString installDirRel;
        QString desktopFile;
        QString appType;
        bool hasMainWindow = true;
        QString sourceExeSha;
        QString entrySha;
        qint64 containerId = 0;
        QString containerKey;
        QString prefix;
        QString winVersion;
        QString arch;
        QString launchArgs;
        bool terminal = false;
    };

    QList<SelectedApp> selected;
    QSet<QString> selectedIdSet;
    QMap<qint64, QString> containerPrefixes;
    QMap<qint64, QString> containerKeys;
    QMap<qint64, QString> containerWinVersions;
    QMap<qint64, QString> containerArchs;
    QString wineDir;
    QString wineVer;
    QSet<QString> usedSlugs;

    QStringList uniqueIds = appIds;
    uniqueIds.removeDuplicates();
    for (const QString &id : uniqueIds) {
        const auto app = db.one("SELECT * FROM apps WHERE appid=?", {id});
        if (app.isEmpty())
            throw Error(bi("未找到已安装应用：%1", "Installed application not found: %1").arg(id));
        const qint64 cid = jsonInt(app.value(QStringLiteral("container_id")));
        const auto container = db.one("SELECT * FROM containers WHERE id=?", {cid});
        if (container.isEmpty())
            throw Error(bi("应用 %1 缺少关联容器。", "Application %1 is missing its associated container.").arg(id));
        const QString prefix = QDir::cleanPath(value(container, "path"));
        const QString entry = QDir::cleanPath(value(app, "entry"));
        if (!QFileInfo(prefix).isDir() || !QFileInfo(entry).isFile())
            throw Error(bi("应用 %1 的容器或入口文件不存在：%2", "Container or entrypoint missing for application %1: %2").arg(id, entry));
        if (!entry.startsWith(prefix + QStringLiteral("/drive_c/")))
            throw Error(bi("应用 %1 的入口不在受管容器 drive_c 内。", "Entrypoint for application %1 is outside managed drive_c.").arg(id));

        const QString winVer = value(container, "win_version");
        const QString cArch = value(container, "arch");
        const QString cKey = QStringLiteral("c%1-%2-%3").arg(cid).arg(winVer, cArch);

        QString slug = slugifyComponent(value(app, "name"));
        if (slug == QStringLiteral("app") || usedSlugs.contains(slug))
            slug = slugifyComponent(id);
        int suffix = 2;
        QString uniqueSlug = slug;
        while (usedSlugs.contains(uniqueSlug))
            uniqueSlug = QStringLiteral("%1-%2").arg(slug).arg(suffix++);
        usedSlugs.insert(uniqueSlug);

        SelectedApp item;
        item.appid = id;
        item.name = value(app, "name");
        item.slug = uniqueSlug;
        item.entry = entry;
        item.installDir = QDir::cleanPath(value(app, "install_dir"));
        item.entryRel = QDir(prefix).relativeFilePath(entry);
        const QString rawInstallDirRel = item.installDir.startsWith(prefix + QStringLiteral("/drive_c"))
            ? QDir(prefix).relativeFilePath(item.installDir)
            : QFileInfo(item.entryRel).path();
        item.installDirRel = (rawInstallDirRel.isEmpty() || rawInstallDirRel == QStringLiteral("."))
            ? QStringLiteral("drive_c")
            : rawInstallDirRel;
        item.desktopFile = value(app, "desktop_file");
        item.appType = value(app, "app_type").isEmpty() ? QStringLiteral("gui") : value(app, "app_type");
        item.hasMainWindow = !app.contains(QStringLiteral("has_main_window"))
            || app.value(QStringLiteral("has_main_window")).toInt(1) != 0;
        item.sourceExeSha = value(app, "exe_sha256");
        item.entrySha = sha256(entry);
        item.containerId = cid;
        item.containerKey = cKey;
        item.prefix = prefix;
        item.winVersion = winVer;
        item.arch = cArch;
        item.launchArgs = value(app, "launch_args").trimmed();
        item.terminal = item.appType == QStringLiteral("console");

        selected.append(item);
        selectedIdSet.insert(id);
        containerPrefixes.insert(cid, prefix);
        containerKeys.insert(cid, cKey);
        containerWinVersions.insert(cid, winVer);
        containerArchs.insert(cid, cArch);

        if (wineDir.isEmpty()) {
            wineDir = wineRuntimeDirectory(prefix);
            if (wineDir.isEmpty())
                wineDir = value(wineRuntimeStatus(paths), "directory");
        }
        if (wineVer.isEmpty())
            wineVer = value(container, "wine_version");
    }

    if (includeWine && (wineDir.isEmpty() || !QFileInfo(wineDir + QStringLiteral("/bin/wine")).isExecutable()))
        throw Error(bi("未找到可打包的 Wine 运行时目录：%1", "Packagable Wine runtime directory not found: %1").arg(wineDir));

    QTemporaryDir work(QDir::tempPath() + QStringLiteral("/exeharbor-pkg-XXXXXX"));
    if (!work.isValid())
        throw Error(bi("无法创建临时打包工作目录。", "Failed to create temporary packaging workspace."));

    const QString stageRoot = work.filePath(QStringLiteral("root"));
    // Keep package installation root and container release path unified for absolute paths (default: /opt/exeharbor-apps/<pkg>).
    const QString installBaseAbs = releaseIsHomeBased ? QStringLiteral("/opt/exeharbor-apps") : releaseDirDisplay;
    const QString optRel = installBaseAbs.mid(1) + QLatin1Char('/') + pkg;
    const QString optAbs = stageRoot + '/' + optRel;
    const QString debianDir = stageRoot + QStringLiteral("/DEBIAN");
    makeDirectory(debianDir);
    makeDirectory(optAbs + QStringLiteral("/bin"));
    makeDirectory(optAbs + QStringLiteral("/template"));
    makeDirectory(stageRoot + QStringLiteral("/usr/bin"));
    makeDirectory(stageRoot + QStringLiteral("/usr/share/applications"));
    makeDirectory(stageRoot + QStringLiteral("/usr/share/icons/hicolor/128x128/apps"));
    makeDirectory(stageRoot + QString::fromLatin1(DefaultDebPackageRegistryDir));

    // 1. Copy each required container snapshot & prune non-selected sibling apps cleanly.
    QJsonArray prunedDirs;
    int totalMaterializedReparse = 0;
    QStringList reparseWarnings;
    QMap<qint64, QString> containerOrigUsers;
    for (auto it = containerPrefixes.constBegin(); it != containerPrefixes.constEnd(); ++it) {
        const qint64 cid = it.key();
        const QString srcPrefix = it.value();
        const QString cKey = containerKeys.value(cid);
        const QString dstPrefix = optAbs + QStringLiteral("/template/") + cKey;

        // Snapshot safely without touching the live prefix.
        checkedCommand(QStringLiteral("cp"),
                       {QStringLiteral("-a"), QStringLiteral("--reflink=auto"), QStringLiteral("--"), srcPrefix, dstPrefix},
                       300000);

        // Collect protected install_dirs of selected apps in this container.
        QStringList keepRelDirs;
        for (const auto &app : selected) {
            if (app.containerId == cid && app.installDir.startsWith(srcPrefix + QStringLiteral("/drive_c/")))
                keepRelDirs.append(QDir(srcPrefix + QStringLiteral("/drive_c")).relativeFilePath(app.installDir).toLower());
        }

        // Prune non-selected sibling apps registered in the same container.
        const auto siblings = db.all("SELECT appid, install_dir, entry FROM apps WHERE container_id=?", {cid});
        for (const auto &rowVal : siblings) {
            const auto row = rowVal.toObject();
            const QString sibId = value(row, "appid");
            if (selectedIdSet.contains(sibId))
                continue;
            const QString sibInstall = QDir::cleanPath(value(row, "install_dir"));
            const QString srcDriveC = srcPrefix + QStringLiteral("/drive_c");
            if (!sibInstall.startsWith(srcDriveC + '/'))
                continue;
            const QString rel = QDir(srcDriveC).relativeFilePath(sibInstall);
            const QString relLower = rel.toLower();
            if (isProtectedDriveSubdir(relLower))
                continue;
            bool conflictsWithSelected = false;
            for (const QString &keep : keepRelDirs) {
                if (keep == relLower || keep.startsWith(relLower + '/') || relLower.startsWith(keep + '/')) {
                    conflictsWithSelected = true;
                    break;
                }
            }
            if (conflictsWithSelected)
                continue;
            const QString targetDir = dstPrefix + QStringLiteral("/drive_c/") + rel;
            if (containedPath(targetDir, dstPrefix + QStringLiteral("/drive_c")) && QFileInfo(targetDir).isDir()) {
                QDir(targetDir).removeRecursively();
                prunedDirs.append(cKey + QStringLiteral("/drive_c/") + rel);
            }
        }

        // Remove machine-specific dosdevices & temporary files from snapshot.
        QFile::remove(dstPrefix + QStringLiteral("/dosdevices/z:"));
        QDir(dstPrefix + QStringLiteral("/drive_c/windows/temp")).removeRecursively();
        makeDirectory(dstPrefix + QStringLiteral("/drive_c/windows/temp"));
        const QDir usersDir(dstPrefix + QStringLiteral("/drive_c/users"));
        for (const QString &u : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            QDir(usersDir.filePath(u + QStringLiteral("/Temp"))).removeRecursively();
            QDir(usersDir.filePath(u + QStringLiteral("/AppData/Local/Temp"))).removeRecursively();
            if (!containerOrigUsers.contains(cid)
                    && u.compare(QStringLiteral("Public"), Qt::CaseInsensitive) != 0
                    && u.compare(QStringLiteral("Default"), Qt::CaseInsensitive) != 0
                    && u.compare(QStringLiteral("All Users"), Qt::CaseInsensitive) != 0
                    && safeComponent(u)) {
                containerOrigUsers.insert(cid, u);
            }
        }

        // dpkg-deb strips Linux xattrs (user.WINEREPARSE) while keeping Wine 11's trailing-'?' filenames.
        // Materialize all Wine NTFS reparse points into portable relative POSIX symlinks before archiving.
        const auto reparseStats = materializeWineReparsePoints(srcPrefix, dstPrefix);
        totalMaterializedReparse += reparseStats.materialized;
        for (const QString &w : reparseStats.warnings)
            reparseWarnings.append(cKey + QStringLiteral(": ") + w);
    }

    // 2. Bundle the matching Wine runtime (omitting redundant unextracted mono MSI archives).
    if (includeWine) {
        const QString dstWine = optAbs + QStringLiteral("/wine");
        copyDirectoryFiltered(wineDir, dstWine, true);
    }

    // 3. Create per-app launchers, icons, .desktop files, and upstream-compatible YAML manifest.
    const QString registryYamlInstalled = QString::fromLatin1(DefaultDebPackageRegistryDir)
        + QLatin1Char('/') + pkg + QStringLiteral(".yaml");
    const QString manifestYamlInstalled = QStringLiteral("/") + optRel
        + QLatin1Char('/') + QLatin1String(DebManifestFilename);

    const auto runtimeStatusObj = wineRuntimeStatus(paths);
    QString upstreamVer;
    QString pkgRev;
    splitDebianVersion(ver, upstreamVer, pkgRev);

    DebPackageManifest yamlManifest;
    yamlManifest.valid = true;
    yamlManifest.schemaVersion = DebManifestSchemaVersion;
    yamlManifest.format = QStringLiteral("exeharbor-wine-deb");
    yamlManifest.generatorName = QStringLiteral("ExeHarbor");
    yamlManifest.generatorVersion = QString::fromLatin1(EXEHARBOR_VERSION);
    yamlManifest.packagerRevision = 1;
    yamlManifest.builtAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    yamlManifest.packageName = pkg;
    yamlManifest.packageVersion = ver;
    yamlManifest.upstreamVersion = upstreamVer;
    yamlManifest.packagingRevision = pkgRev;
    yamlManifest.architecture = arch;
    yamlManifest.section = section;
    yamlManifest.publisher = publisher.isEmpty() ? maintainer.section(QLatin1Char('<'), 0, 0).trimmed() : publisher;
    yamlManifest.maintainer = maintainer;
    yamlManifest.homepage = homepage;
    yamlManifest.summary = summary;
    yamlManifest.installRoot = QStringLiteral("/") + optRel;
    yamlManifest.containerReleaseDir = releaseDirDisplay;
    yamlManifest.releaseMode = releaseIsHomeBased ? QStringLiteral("home") : QStringLiteral("system");
    yamlManifest.registryPath = registryYamlInstalled;
    yamlManifest.runtimeKind = QStringLiteral("wine");
    yamlManifest.runtimeBundled = includeWine;
    yamlManifest.runtimeWineVersion = wineVer.isEmpty() ? value(runtimeStatusObj, "version") : wineVer;
    yamlManifest.runtimeWinePath = includeWine ? (QStringLiteral("/") + optRel + QStringLiteral("/wine")) : QString();
    yamlManifest.runtimeWow64 = runtimeStatusObj.value(QStringLiteral("wow64")).toBool(true);
    yamlManifest.runtimeNativeArch = value(runtimeStatusObj, "native_arch").isEmpty()
        ? QSysInfo::currentCpuArchitecture().trimmed().toLower()
        : value(runtimeStatusObj, "native_arch");
    yamlManifest.runtimeTranslationLayer = value(runtimeStatusObj.value(QStringLiteral("translation_layer")).toObject(), "backend");

    for (auto it = containerPrefixes.constBegin(); it != containerPrefixes.constEnd(); ++it) {
        const qint64 cid = it.key();
        DebContainerSpec cspec;
        cspec.key = containerKeys.value(cid);
        cspec.winVersion = containerWinVersions.value(cid);
        cspec.arch = containerArchs.value(cid);
        cspec.wineVersion = yamlManifest.runtimeWineVersion;
        cspec.templatePath = QStringLiteral("/") + optRel + QStringLiteral("/template/") + cspec.key;
        cspec.origUser = containerOrigUsers.value(cid);
        yamlManifest.containers.append(cspec);
    }

    QJsonArray packagedEntries;
    QStringList manifestLines;
    manifestLines << QStringLiteral("Package: %1").arg(pkg)
                  << QStringLiteral("Version: %1").arg(ver)
                  << QStringLiteral("Upstream-Version: %1").arg(upstreamVer)
                  << QStringLiteral("Maintainer: %1").arg(maintainer)
                  << QStringLiteral("Bundled-Wine: %1").arg(includeWine ? yamlManifest.runtimeWineVersion : QStringLiteral("system"))
                  << QStringLiteral("Package-Install-Root: /%1").arg(optRel)
                  << QStringLiteral("Container-Release-Dir: %1").arg(releaseDirDisplay)
                  << QStringLiteral("Manifest-YAML: %1").arg(manifestYamlInstalled)
                  << QStringLiteral("Registry-YAML: %1").arg(registryYamlInstalled);

    for (const auto &app : selected) {
        const QString binName = (selected.size() == 1) ? pkg : (pkg + QLatin1Char('-') + app.slug);
        const QString wrapperRel = optRel + QStringLiteral("/bin/") + binName;
        const QString wrapperAbs = stageRoot + '/' + wrapperRel;
        const QString installedPrefixTemplate = QStringLiteral("/") + optRel + QStringLiteral("/template/") + app.containerKey;
        const QString wineBinExpr = includeWine
            ? QStringLiteral("/%1/wine/bin/wine").arg(optRel)
            : QStringLiteral("wine");
        const QString winePathPrefix = includeWine
            ? QStringLiteral("export PATH=\"/%1/wine/bin:$PATH\"\n").arg(optRel)
            : QString();

        QString relAfterDriveC = app.entryRel;
        if (relAfterDriveC.startsWith(QStringLiteral("drive_c/")))
            relAfterDriveC = relAfterDriveC.mid(QStringLiteral("drive_c/").size());
        QString winEntry = QStringLiteral("C:\\") + QString(relAfterDriveC).replace('/', '\\');
        QString workRel = QFileInfo(relAfterDriveC).path();
        if (workRel == QStringLiteral("."))
            workRel.clear();
        QString origUser;
        if (relAfterDriveC.startsWith(QStringLiteral("users/"), Qt::CaseInsensitive))
            origUser = relAfterDriveC.section('/', 1, 1);
        if (origUser.isEmpty())
            origUser = containerOrigUsers.value(app.containerId);

        const QString multiUserFallback = releaseIsHomeBased
            ? QString()
            : QStringLiteral(
                  "if [[ -e \"$USER_DATA\" && ! -O \"$USER_DATA\" ]]; then\n"
                  "    USER_DATA=%1/\"$PKG/containers/$(id -un)/$CKEY\"\n"
                  "fi\n")
                  .arg(shellSingleQuote(releaseDirDisplay));

        const QString scriptHead = QStringLiteral(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "PKG=%1\n"
            "PKG_VER=%2\n"
            "CKEY=%3\n"
            "APP_ROOT=%4\n"
            "TEMPLATE=%5\n"
            "WORK_REL=%6\n"
            "ORIG_USER=%7\n"
            "USER_DATA=%8\n")
            .arg(shellSingleQuote(pkg),
                 shellSingleQuote(ver),
                 shellSingleQuote(app.containerKey),
                 shellSingleQuote(QStringLiteral("/") + optRel),
                 shellSingleQuote(installedPrefixTemplate),
                 shellSingleQuote(workRel),
                 shellSingleQuote(origUser),
                 releaseDirBashExpr);
        QString quotedFixedArgs;
        if (!app.launchArgs.isEmpty()) {
            for (const QString &tok : splitCommandLine(app.launchArgs)) {
                if (!tok.isEmpty())
                    quotedFixedArgs += QLatin1Char(' ') + shellSingleQuote(tok);
            }
        }
        const QString scriptTail = QStringLiteral(
            "%1"
            "if [[ ! -f \"$USER_DATA/.exeharbor-seeded\" ]]; then\n"
            "    mkdir -p \"$(dirname \"$USER_DATA\")\"\n"
            "    TMP_DATA=\"$USER_DATA.tmp.$$\"\n"
            "    rm -rf \"$TMP_DATA\"\n"
            "    cp -a --reflink=auto \"$TEMPLATE\" \"$TMP_DATA\" 2>/dev/null || cp -a \"$TEMPLATE\" \"$TMP_DATA\"\n"
            "    chmod -R u+w \"$TMP_DATA\"\n"
            "    mkdir -p \"$TMP_DATA/dosdevices\"\n"
            "    ln -sfn ../drive_c \"$TMP_DATA/dosdevices/c:\"\n"
            "    ln -sfn / \"$TMP_DATA/dosdevices/z:\"\n"
            "    CUR_USER=\"$(id -un)\"\n"
            "    if [[ -n \"$ORIG_USER\" && \"$CUR_USER\" != \"$ORIG_USER\" && -d \"$TMP_DATA/drive_c/users/$ORIG_USER\" && ! -e \"$TMP_DATA/drive_c/users/$CUR_USER\" ]]; then\n"
            "        ln -sfn \"$ORIG_USER\" \"$TMP_DATA/drive_c/users/$CUR_USER\"\n"
            "    fi\n"
            "    printf '%s\\n' \"$PKG:$PKG_VER\" > \"$TMP_DATA/.exeharbor-seeded\"\n"
            "    rm -rf \"$USER_DATA\"\n"
            "    mv \"$TMP_DATA\" \"$USER_DATA\"\n"
            "fi\n"
            "export WINEPREFIX=\"$USER_DATA\"\n"
            "export WINEDEBUG=\"${WINEDEBUG:--all}\"\n"
            "%2"
            "cd \"$USER_DATA/drive_c/$WORK_REL\"\n"
            "exec %3 %4%5 \"$@\"\n")
            .arg(multiUserFallback,
                 winePathPrefix,
                 shellSingleQuote(wineBinExpr),
                 shellSingleQuote(winEntry),
                 quotedFixedArgs);
        const QString script = scriptHead + scriptTail;
        writeFile(wrapperAbs, script.toUtf8(), ExecPerm);
        QFile::link(QStringLiteral("/") + wrapperRel, stageRoot + QStringLiteral("/usr/bin/") + binName);

        // Locate existing extracted app icon from paths.root/apps/<appid>/icon.png or .desktop, else fallback.
        QString existingIcon;
        const QString storedIcon = paths.root + QStringLiteral("/apps/") + app.appid + QStringLiteral("/icon.png");
        if (QFileInfo(storedIcon).isFile())
            existingIcon = storedIcon;
        if (existingIcon.isEmpty() && !app.desktopFile.isEmpty() && QFileInfo(app.desktopFile).isFile()) {
            const QString dfContent = QString::fromUtf8(readFile(app.desktopFile));
            static const QRegularExpression iconRe(QStringLiteral(R"((?m)^Icon=(.+)$)"));
            const auto im = iconRe.match(dfContent);
            if (im.hasMatch())
                existingIcon = im.captured(1).trimmed();
        }
        const QString iconName = pkg + QLatin1Char('-') + app.slug;
        const QString iconInstalledPath = QStringLiteral("/usr/share/icons/hicolor/128x128/apps/") + iconName + QStringLiteral(".png");
        const QString iconDst = stageRoot + iconInstalledPath;
        const QString installedIcon = extractIconFromExeOrExisting(existingIcon, iconDst);
        if (!installedIcon.isEmpty())
            QFile::setPermissions(iconDst, FilePerm);
        const QString desktopIcon = installedIcon.isEmpty() ? QStringLiteral("application-x-executable") : iconName;

        const auto peMeta = extractPeVersionInfo(app.entry);
        const auto regMeta = extractWineRegistryMetadata(app.prefix, app.installDir, app.entry, app.name);
        QString cleanAppName = (selected.size() > 1 && !app.name.trimmed().isEmpty())
            ? app.name
            : (!peMeta.productName.isEmpty() ? peMeta.productName : app.name);
        cleanAppName.replace('\n', ' ').replace('\r', ' ');
        const QString managedAppId = debManagedAppId(pkg, app.slug);
        const QString desktopInstalledPath = QStringLiteral("/usr/share/applications/") + binName + QStringLiteral(".desktop");
        QString desktopContent = QStringLiteral(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=%1\n"
            "Exec=/usr/bin/%2 %F\n"
            "TryExec=/usr/bin/%2\n"
            "Icon=%3\n"
            "Terminal=%4\n"
            "StartupNotify=true\n"
            "Categories=Utility;\n"
            "X-ExeHarbor-Package=%5\n"
            "X-ExeHarbor-Version=%6\n"
            "X-ExeHarbor-AppId=%7\n"
            "X-ExeHarbor-Manifest=%8\n")
            .arg(cleanAppName, binName, desktopIcon, app.terminal ? QStringLiteral("true") : QStringLiteral("false"),
                 pkg, ver, managedAppId, registryYamlInstalled);
        if (!yamlManifest.runtimeWineVersion.isEmpty())
            desktopContent += QStringLiteral("X-ExeHarbor-Wine=%1\n").arg(yamlManifest.runtimeWineVersion);
        const QString desktopPath = stageRoot + desktopInstalledPath;
        writeFile(desktopPath, desktopContent.toUtf8(), FilePerm);

        DebAppSpec appSpec;
        appSpec.appid = managedAppId;
        appSpec.sourceAppid = app.appid;
        appSpec.slug = app.slug;
        appSpec.name = cleanAppName;
        appSpec.appType = app.appType;
        appSpec.hasMainWindow = app.hasMainWindow;
        appSpec.containerKey = app.containerKey;
        appSpec.entryRel = app.entryRel;
        appSpec.installDirRel = app.installDirRel;
        appSpec.launchArgs = app.launchArgs;
        appSpec.launcher = QStringLiteral("/usr/bin/") + binName;
        appSpec.wrapper = QStringLiteral("/") + wrapperRel;
        appSpec.desktopFile = desktopInstalledPath;
        appSpec.iconName = iconName;
        appSpec.iconPath = installedIcon.isEmpty() ? QString() : iconInstalledPath;
        appSpec.exeSha256 = app.entrySha;
        appSpec.sourceExeSha256 = app.sourceExeSha;
        appSpec.peProductName = peMeta.productName;
        appSpec.peProductVersion = peMeta.productVersion;
        appSpec.peFileVersion = peMeta.fileVersion;
        appSpec.peCompanyName = peMeta.companyName;
        appSpec.registryDisplayName = regMeta.displayName;
        appSpec.registryDisplayVersion = regMeta.displayVersion;
        appSpec.registryPublisher = regMeta.publisher;
        yamlManifest.apps.append(appSpec);

        packagedEntries.append(QJsonObject{
            {"appid", app.appid},
            {"managed_appid", managedAppId},
            {"name", cleanAppName},
            {"launcher", appSpec.launcher},
            {"desktop", desktopInstalledPath},
            {"container_key", app.containerKey},
        });
        manifestLines << QStringLiteral("App: %1 -> /usr/bin/%2 (%3)").arg(cleanAppName, binName, app.entryRel);
    }

    const QByteArray yamlBytes = serializeDebPackageManifestYaml(yamlManifest).toUtf8();
    writeFile(optAbs + QLatin1Char('/') + QLatin1String(DebManifestFilename), yamlBytes, FilePerm);
    writeFile(stageRoot + registryYamlInstalled, yamlBytes, FilePerm);
    writeFile(optAbs + QStringLiteral("/install-manifest.txt"), (manifestLines.join('\n') + '\n').toUtf8(), FilePerm);

    // Ensure all packaged directories and files are world-readable/traversable for non-root target users.
    checkedCommand(QStringLiteral("chmod"), {QStringLiteral("-R"), QStringLiteral("a+rX"), QStringLiteral("--"), stageRoot}, 60000);
    checkedCommand(QStringLiteral("chmod"), {QStringLiteral("0755"), QStringLiteral("--"), debianDir}, 10000);

    // 4. Write DEBIAN/control, postinst, postrm, md5sums.
    const quint64 installedKb = std::max<quint64>(1, (directorySizeBytes(stageRoot) + 1023u) / 1024u);
    QStringList control;
    control << QStringLiteral("Package: %1").arg(pkg)
            << QStringLiteral("Version: %1").arg(ver)
            << QStringLiteral("Section: %1").arg(section)
            << QStringLiteral("Priority: optional")
            << QStringLiteral("Architecture: %1").arg(arch)
            << QStringLiteral("Maintainer: %1").arg(maintainer)
            << QStringLiteral("Installed-Size: %1").arg(installedKb)
            << QStringLiteral("Depends: bash, coreutils, desktop-file-utils")
            << QStringLiteral("X-ExeHarbor-Format: exeharbor-wine-deb/%1").arg(DebManifestSchemaVersion);
    if (!yamlManifest.runtimeWineVersion.isEmpty()
            && !yamlManifest.runtimeWineVersion.contains(QLatin1Char('\n'))
            && !yamlManifest.runtimeWineVersion.contains(QLatin1Char('\r')))
        control << QStringLiteral("X-ExeHarbor-Wine-Version: %1").arg(yamlManifest.runtimeWineVersion);
    if (!homepage.isEmpty())
        control << QStringLiteral("Homepage: %1").arg(homepage);
    control << QStringLiteral("Description: %1").arg(summary);
    const QStringList descLines = description.split('\n');
    for (QString line : descLines) {
        line = line.trimmed();
        control << (line.isEmpty() ? QStringLiteral(" .") : QStringLiteral(" ") + line);
    }
    if (descLines.isEmpty() || (descLines.size() == 1 && descLines.first().trimmed().isEmpty()))
        control << QStringLiteral(" Packaged with ExeHarbor.");
    writeFile(debianDir + QStringLiteral("/control"), (control.join('\n') + '\n').toUtf8(), FilePerm);

    QString postinstScript = QStringLiteral(
        "#!/bin/sh\n"
        "set -e\n");
    QString postrmScript = QStringLiteral(
        "#!/bin/sh\n"
        "set -e\n");
    if (!releaseIsHomeBased) {
        const QString pkgRootQuoted = shellSingleQuote(QStringLiteral("/") + optRel);
        const QString containersDirQuoted = shellSingleQuote(QStringLiteral("/") + optRel + QStringLiteral("/containers"));
        const QString templateDirQuoted = shellSingleQuote(QStringLiteral("/") + optRel + QStringLiteral("/template"));
        postinstScript += QStringLiteral(
            "if [ \"$1\" = \"configure\" ]; then\n"
            "    CONTAINERS_DIR=%1\n"
            "    TEMPLATE_DIR=%2\n"
            "    mkdir -p \"$CONTAINERS_DIR\"\n"
            "    chmod 1777 \"$CONTAINERS_DIR\"\n"
            "    OWNER_USER=\"${SUDO_USER:-}\"\n"
            "    if [ -n \"$OWNER_USER\" ] && id -u \"$OWNER_USER\" >/dev/null 2>&1 && [ \"$(id -u \"$OWNER_USER\")\" -ge 1000 ]; then\n"
            "        OWNER_GROUP=\"$(id -gn \"$OWNER_USER\")\"\n"
            "        for tpl in \"$TEMPLATE_DIR\"/*; do\n"
            "            [ -d \"$tpl\" ] || continue\n"
            "            ckey=\"$(basename \"$tpl\")\"\n"
            "            dst=\"$CONTAINERS_DIR/$ckey\"\n"
            "            if [ ! -f \"$dst/.exeharbor-seeded\" ]; then\n"
            "                rm -rf \"$dst.tmp\"\n"
            "                cp -a --reflink=auto \"$tpl\" \"$dst.tmp\" 2>/dev/null || cp -a \"$tpl\" \"$dst.tmp\"\n"
            "                chmod -R u+w \"$dst.tmp\"\n"
            "                mkdir -p \"$dst.tmp/dosdevices\"\n"
            "                ln -sfn ../drive_c \"$dst.tmp/dosdevices/c:\"\n"
            "                ln -sfn / \"$dst.tmp/dosdevices/z:\"\n"
            "                for orig_u in \"$dst.tmp/drive_c/users\"/*; do\n"
            "                    [ -d \"$orig_u\" ] || continue\n"
            "                    ou=\"$(basename \"$orig_u\")\"\n"
            "                    case \"$ou\" in Public|Default|'All Users'|\"$OWNER_USER\") continue ;; esac\n"
            "                    if [ ! -e \"$dst.tmp/drive_c/users/$OWNER_USER\" ]; then\n"
            "                        ln -sfn \"$ou\" \"$dst.tmp/drive_c/users/$OWNER_USER\"\n"
            "                        break\n"
            "                    fi\n"
            "                done\n"
            "                printf '%s\\n' %3 > \"$dst.tmp/.exeharbor-seeded\"\n"
            "                chown -R \"$OWNER_USER:$OWNER_GROUP\" \"$dst.tmp\"\n"
            "                rm -rf \"$dst\"\n"
            "                mv \"$dst.tmp\" \"$dst\"\n"
            "            fi\n"
            "        done\n"
            "    fi\n"
            "fi\n")
            .arg(containersDirQuoted, templateDirQuoted, shellSingleQuote(pkg + QLatin1Char(':') + ver));
        postrmScript += QStringLiteral(
            "if [ \"$1\" = \"purge\" ]; then\n"
            "    rm -rf %1\n"
            "    rmdir --ignore-fail-on-non-empty %2 2>/dev/null || true\n"
            "fi\n")
            .arg(containersDirQuoted, pkgRootQuoted);
    }
    const QString desktopHooks = QStringLiteral(
        "command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true\n"
        "command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -f /usr/share/icons/hicolor || true\n"
        "exit 0\n");
    postinstScript += desktopHooks;
    postrmScript += desktopHooks;
    writeFile(debianDir + QStringLiteral("/postinst"), postinstScript.toUtf8(), ExecPerm);
    writeFile(debianDir + QStringLiteral("/postrm"), postrmScript.toUtf8(), ExecPerm);
    writeMd5Sums(stageRoot, debianDir + QStringLiteral("/md5sums"));

    // 5. Build .deb and write .sha256 checksum.
    const QString debName = QStringLiteral("%1_%2_%3.deb").arg(pkg, ver, arch);
    const QString tmpDeb = work.filePath(debName);
    const QString finalDeb = QDir(outDir).filePath(debName);
    QStringList dpkgArgs{QStringLiteral("--root-owner-group"), QStringLiteral("-Zxz"), QStringLiteral("-z1")};
    const auto helpRes = command(dpkgDeb, {QStringLiteral("--help")}, 5000);
    if (helpRes.exitCode == 0 && helpRes.output.contains("--threads-max"))
        dpkgArgs << QStringLiteral("--threads-max=4");
    dpkgArgs << QStringLiteral("--build") << stageRoot << tmpDeb;
    const auto built = command(dpkgDeb, dpkgArgs, 600000);
    if (built.exitCode != 0 || !QFileInfo(tmpDeb).isFile())
        throw Error(bi("dpkg-deb 构建失败：%1", "dpkg-deb build failed: %1").arg(QString::fromUtf8(built.error + built.output).trimmed()));

    QFile::remove(finalDeb);
    if (!QFile::copy(tmpDeb, finalDeb))
        throw Error(bi("无法写入目标安装包：%1", "Failed to write output package: %1").arg(finalDeb));
    QFile::setPermissions(finalDeb, FilePerm);

    const QString digestHex = sha256(finalDeb);
    const QString shaFile = finalDeb + QStringLiteral(".sha256");
    writeFile(shaFile, QStringLiteral("%1  %2\n").arg(digestHex, debName).toUtf8(), FilePerm);

    const QJsonObject result{
        {"status", QStringLiteral("packaged")},
        {"deb_path", finalDeb},
        {"sha256_path", shaFile},
        {"sha256", digestHex},
        {"size_bytes", double(QFileInfo(finalDeb).size())},
        {"installed_size_kb", double(installedKb)},
        {"package", pkg},
        {"version", ver},
        {"upstream_version", upstreamVer},
        {"packaging_revision", pkgRev},
        {"architecture", arch},
        {"maintainer", maintainer},
        {"include_wine", includeWine},
        {"wine_version", yamlManifest.runtimeWineVersion},
        {"container_release_dir", releaseDirDisplay},
        {"manifest_yaml_path", manifestYamlInstalled},
        {"registry_yaml_path", registryYamlInstalled},
        {"yaml_schema_version", DebManifestSchemaVersion},
        {"apps", packagedEntries},
        {"pruned_dirs", prunedDirs},
        {"materialized_reparse_points", totalMaterializedReparse},
        {"reparse_warnings", QJsonArray::fromStringList(reparseWarnings)},
    };
    db.audit("package.deb", pkg, result);
    return result;
}

} // namespace ExeHarbor
