#pragma once

#include "analysis.h"

#include <QFile>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QVector>
#include <QtEndian>
#include <algorithm>
#include <array>
#include <cmath>

namespace ExeHarbor {

struct RuntimeRule {
    QStringList imports;
    QString verb;
    QString description;
};

struct FontRule {
    const char *family;
    const char *verb;
    const char *cache;
};

struct Section {
    quint64 address, size, offset, rawSize;
};

inline const QByteArray &oleMagic()
{
    static const QByteArray magic = QByteArray::fromHex("d0cf11e0a1b11ae1");
    return magic;
}

inline const QRegularExpression &dllNameRegex()
{
    static const QRegularExpression re(QStringLiteral("\\A[a-z0-9_.+-]{1,76}\\.dll\\z"));
    return re;
}

const QVector<RuntimeRule> &runtimeRules();
const QVector<FontRule> &fontRules();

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


QString machine(quint16 id);
bool sevenZipInstaller(const Image &image);
bool taggedOmahaInstaller(const Image &image);
bool embeddedSquirrelInstaller(const Image &image);
bool embeddedSfxWrapper(const Image &image, quint64 sectionEnd);
bool plainSfxArchive(const Image &image, quint64 offset);
bool boundedSevenZip(const QStringList &arguments, QTemporaryFile &output, qint64 limit);
QJsonObject portablePythonArchive(const QString &source, const Image &image, quint64 sectionEnd);
QString featureStrings(const Image &image);

QJsonObject dependency(const QString &name, const QString &source, const QString &command,
                       const QString &reason, const QString &kind = "runtime", bool required = true);

const QJsonObject &installerProfiles();
bool installBuilderMarkers(const QString &blob);
QString installerType(const QString &suffix, const QString &blob);
QString framework(bool clr, const QStringList &imports, const QString &blob,
                  QJsonArray &deps, QJsonArray &notes);

void enrich(const Paths &paths, const QString &path, Analysis &result, bool useModel);

} // namespace ExeHarbor
