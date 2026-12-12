#include "singleinstance.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSocketNotifier>
#include <QStandardPaths>

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace ExeHarborGui {

namespace {

QString runtimeDirectory()
{
    QString dir = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    if (!dir.isEmpty() && QFileInfo(dir).isDir() && QFileInfo(dir).isWritable())
        return dir;
    const QString fallback = QDir::temp().filePath(
        QStringLiteral("exeharbor-runtime-%1").arg(static_cast<qulonglong>(::getuid())));
    QDir().mkpath(fallback);
    ::chmod(QFile::encodeName(fallback).constData(), 0700);
    return fallback;
}

bool makeUnixAddress(const QString &path, sockaddr_un &addr)
{
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const QByteArray encoded = QFile::encodeName(path);
    if (encoded.isEmpty() || static_cast<size_t>(encoded.size()) >= sizeof(addr.sun_path))
        return false;
    std::memcpy(addr.sun_path, encoded.constData(), static_cast<size_t>(encoded.size()));
    return true;
}

void setCloExec(int fd)
{
    const int flags = ::fcntl(fd, F_GETFD);
    if (flags >= 0)
        ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

int gSignalPipe[2] = {-1, -1};

} // namespace

SingleInstance::SingleInstance(const QString &appId, QObject *parent)
    : QObject(parent)
{
    const QString dir = runtimeDirectory();
    lockPath = QDir(dir).filePath(appId + QStringLiteral(".lock"));
    socketPath = QDir(dir).filePath(appId + QStringLiteral(".sock"));
}

SingleInstance::~SingleInstance()
{
    cleanup();
}

bool SingleInstance::tryAcquire()
{
    if (lockFd >= 0)
        return true;

    const QByteArray lockEncoded = QFile::encodeName(lockPath);
    const int fd = ::open(lockEncoded.constData(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
        return true; // Fail open if runtime dir is unexpectedly unusable.
    setCloExec(fd);

    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd);
        return false;
    }

    // We hold the exclusive lock: any leftover socket from a crashed prior process is stale.
    const QByteArray sockEncoded = QFile::encodeName(socketPath);
    ::unlink(sockEncoded.constData());

    const int sfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
        lockFd = fd;
        return true;
    }
    setCloExec(sfd);
    const int fl = ::fcntl(sfd, F_GETFL, 0);
    if (fl >= 0)
        ::fcntl(sfd, F_SETFL, fl | O_NONBLOCK);

    sockaddr_un addr;
    if (!makeUnixAddress(socketPath, addr)
            || ::bind(sfd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0
            || ::listen(sfd, 16) != 0) {
        ::close(sfd);
        ::unlink(sockEncoded.constData());
        lockFd = fd;
        return true;
    }
    ::chmod(sockEncoded.constData(), 0600);

    lockFd = fd;
    serverFd = sfd;
    notifier = new QSocketNotifier(serverFd, QSocketNotifier::Read, this);
    connect(notifier, &QSocketNotifier::activated, this, [this](int) { acceptClient(); });
    return true;
}

bool SingleInstance::sendToPrimary(const QString &filePath, int timeoutMs) const
{
    sockaddr_un addr;
    if (!makeUnixAddress(socketPath, addr))
        return false;

    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    setCloExec(fd);

    timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    bool connected = false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0) {
            connected = true;
            break;
        }
        ::usleep(60 * 1000);
    }
    if (!connected) {
        ::close(fd);
        return false;
    }

    const QJsonObject payload{{QStringLiteral("file"), filePath}};
    const QByteArray wire = QJsonDocument(payload).toJson(QJsonDocument::Compact) + '\n';
    qsizetype sent = 0;
    while (sent < wire.size()) {
        const ssize_t n = ::write(fd, wire.constData() + sent, static_cast<size_t>(wire.size() - sent));
        if (n <= 0)
            break;
        sent += n;
    }
    char ack[8] = {};
    const ssize_t r = ::read(fd, ack, sizeof(ack));
    ::close(fd);
    return sent == wire.size() && r > 0;
}

void SingleInstance::acceptClient()
{
    while (serverFd >= 0) {
        const int client = ::accept(serverFd, nullptr, nullptr);
        if (client < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            break;
        }
        setCloExec(client);
        timeval tv{1, 0};
        ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        QByteArray data;
        char buf[1024];
        while (data.size() < 16 * 1024) {
            const ssize_t n = ::read(client, buf, sizeof(buf));
            if (n <= 0)
                break;
            data.append(buf, static_cast<int>(n));
            if (data.contains('\n'))
                break;
        }
        const char ok[] = "OK\n";
        const ssize_t ignored = ::write(client, ok, sizeof(ok) - 1);
        (void)ignored;
        ::close(client);

        const auto doc = QJsonDocument::fromJson(data.trimmed());
        const QString file = doc.isObject()
            ? doc.object().value(QStringLiteral("file")).toString()
            : QString();
        emit activationRequested(file);
    }
}

void SingleInstance::cleanup()
{
    if (notifier) {
        notifier->setEnabled(false);
        delete notifier;
        notifier = nullptr;
    }
    if (serverFd >= 0) {
        ::close(serverFd);
        serverFd = -1;
        ::unlink(QFile::encodeName(socketPath).constData());
    }
    if (lockFd >= 0) {
        ::flock(lockFd, LOCK_UN);
        ::close(lockFd);
        lockFd = -1;
    }
}

SignalBridge::SignalBridge(QObject *parent)
    : QObject(parent)
{
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, gSignalPipe) != 0)
        return;
    for (int fd : gSignalPipe) {
        setCloExec(fd);
        const int fl = ::fcntl(fd, F_GETFL, 0);
        if (fl >= 0)
            ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    notifier = new QSocketNotifier(gSignalPipe[1], QSocketNotifier::Read, this);
    connect(notifier, &QSocketNotifier::activated, this, [this](int) { dispatchSignal(); });

    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_handler = &SignalBridge::handleUnixSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);
}

SignalBridge::~SignalBridge()
{
    if (notifier) {
        notifier->setEnabled(false);
        delete notifier;
        notifier = nullptr;
    }
    for (int &fd : gSignalPipe) {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
}

void SignalBridge::handleUnixSignal(int sig)
{
    if (gSignalPipe[0] >= 0) {
        const char b = static_cast<char>(sig & 0xff);
        const ssize_t ignored = ::write(gSignalPipe[0], &b, 1);
        (void)ignored;
    }
}

void SignalBridge::dispatchSignal()
{
    if (notifier)
        notifier->setEnabled(false);
    char tmp[16];
    while (gSignalPipe[1] >= 0 && ::read(gSignalPipe[1], tmp, sizeof(tmp)) > 0) {}
    emit quitRequested();
}

} // namespace ExeHarborGui
