#pragma once

#include <QByteArray>
#include <QJsonValue>
#include <QRunnable>
#include <QString>
#include <QStringList>
#include <QThreadPool>
#include <QtEndian>

#include <algorithm>
#include <cmath>
#include <utility>

namespace ExeHarbor {

template <typename Container, typename Pred>
inline int removeMatching(Container &c, Pred &&pred)
{
    int removed = 0;
    for (int i = c.size() - 1; i >= 0; --i) {
        if (pred(c.at(i))) {
            c.removeAt(i);
            ++removed;
        }
    }
    return removed;
}

template <typename F>
inline void startOnPool(QThreadPool &pool, F &&fn)
{
    struct FnRunnable final : QRunnable {
        typename std::decay<F>::type func;
        explicit FnRunnable(F &&f) : func(std::forward<F>(f)) { setAutoDelete(true); }
        void run() override { func(); }
    };
    pool.start(new FnRunnable(std::forward<F>(fn)));
}

inline qint64 jsonInt(const QJsonValue &val, qint64 fallback = 0)
{
    if (val.isDouble()) {
        const double d = val.toDouble();
        if (std::isfinite(d))
            return static_cast<qint64>(d);
    }
    if (val.isBool())
        return val.toBool() ? 1 : 0;
    return fallback;
}

template <typename F>
class ScopeExit
{
public:
    explicit ScopeExit(F &&fn) : func(std::forward<F>(fn)) {}
    ScopeExit(ScopeExit &&other) noexcept : func(std::move(other.func)), active(other.active)
    {
        other.active = false;
    }
    ~ScopeExit()
    {
        if (active)
            func();
    }
    ScopeExit(const ScopeExit &) = delete;
    ScopeExit &operator=(const ScopeExit &) = delete;

private:
    F func;
    bool active = true;
};

template <typename F>
inline ScopeExit<F> makeScopeGuard(F &&fn)
{
    return ScopeExit<F>(std::forward<F>(fn));
}

inline QStringList splitCommandLine(const QString &command)
{
    QStringList args;
    QString tmp;
    int quoteCount = 0;
    bool inQuote = false;
    for (int i = 0; i < command.size(); ++i) {
        if (command.at(i) == QLatin1Char('"')) {
            ++quoteCount;
            if (quoteCount == 3) {
                quoteCount = 0;
                tmp += command.at(i);
            }
            continue;
        }
        if (quoteCount) {
            if (quoteCount == 1)
                inQuote = !inQuote;
            quoteCount = 0;
        }
        if (!inQuote && command.at(i).isSpace()) {
            if (!tmp.isEmpty()) {
                args += tmp;
                tmp.clear();
            }
        } else {
            tmp += command.at(i);
        }
    }
    if (!tmp.isEmpty())
        args += tmp;
    return args;
}

inline QString decodeUtf16Le(const QByteArray &data, int offset = 0)
{
    if (offset >= data.size())
        return {};
    const int avail = (data.size() - offset) / 2;
    QString out;
    out.reserve(avail);
    const auto *p = reinterpret_cast<const uchar *>(data.constData() + offset);
    for (int i = 0; i < avail; ++i)
        out.append(QChar(qFromLittleEndian<quint16>(p + i * 2)));
    return out;
}

inline QString decodeUtf16Be(const QByteArray &data, int offset = 0)
{
    if (offset >= data.size())
        return {};
    const int avail = (data.size() - offset) / 2;
    QString out;
    out.reserve(avail);
    const auto *p = reinterpret_cast<const uchar *>(data.constData() + offset);
    for (int i = 0; i < avail; ++i)
        out.append(QChar(qFromBigEndian<quint16>(p + i * 2)));
    return out;
}

inline QString decodeAutoText(const QByteArray &data)
{
    if (data.size() >= 2 && static_cast<uchar>(data[0]) == 0xFF && static_cast<uchar>(data[1]) == 0xFE)
        return decodeUtf16Le(data, 2);
    if (data.size() >= 2 && static_cast<uchar>(data[0]) == 0xFE && static_cast<uchar>(data[1]) == 0xFF)
        return decodeUtf16Be(data, 2);
    if (data.size() >= 3 && static_cast<uchar>(data[0]) == 0xEF && static_cast<uchar>(data[1]) == 0xBB
            && static_cast<uchar>(data[2]) == 0xBF)
        return QString::fromUtf8(data.constData() + 3, data.size() - 3);
    // Heuristic for BOM-less UTF-16LE (common in Wine/MSI logs): many NUL bytes on odd offsets
    const int probe = qMin(data.size(), 512);
    if (probe >= 8 && (data.size() % 2 == 0)) {
        int oddZero = 0, evenZero = 0;
        for (int i = 0; i < probe; i += 2) {
            if (data[i] == '\0') ++evenZero;
            if (data[i + 1] == '\0') ++oddZero;
        }
        if (oddZero > probe / 6 && evenZero < oddZero / 3)
            return decodeUtf16Le(data, 0);
        if (evenZero > probe / 6 && oddZero < evenZero / 3)
            return decodeUtf16Be(data, 0);
    }
    return QString::fromUtf8(data);
}

inline QByteArray encodeUtf16LeBom(const QString &text)
{
    QByteArray out;
    out.reserve(2 + text.size() * 2);
    out.append(char(0xFF));
    out.append(char(0xFE));
    for (QChar ch : text) {
        const quint16 u = qToLittleEndian<quint16>(ch.unicode());
        out.append(reinterpret_cast<const char *>(&u), 2);
    }
    return out;
}

} // namespace ExeHarbor
