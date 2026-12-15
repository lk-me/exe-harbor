#pragma once

#include <QObject>
#include <QString>

class QSocketNotifier;

namespace ExeHarborGui {

// Per-user single-instance guard backed by flock() + AF_UNIX socket + QSocketNotifier.
// Uses only Qt5::Core + POSIX sockets (no Qt5::Network dependency), automatically recovers
// from stale sockets after crashes, and forwards CLI file arguments to the active instance.
class SingleInstance final : public QObject
{
    Q_OBJECT

public:
    explicit SingleInstance(const QString &appId, QObject *parent = nullptr);
    ~SingleInstance() override;

    // Attempts to become the primary instance.
    // Returns true if this process now owns the lock and is listening for secondary launches.
    // Returns false if another instance is already running (use sendToPrimary() to forward args).
    bool tryAcquire();

    // Sends an activation/file-open payload to the already-running primary instance.
    bool sendToPrimary(const QString &filePath = {}, int timeoutMs = 1500) const;

signals:
    void activationRequested(const QString &filePath);

private:
    void acceptClient();
    void cleanup();

    QString lockPath;
    QString socketPath;
    int lockFd = -1;
    int serverFd = -1;
    QSocketNotifier *notifier = nullptr;
};

// Installs SIGINT/SIGTERM handlers that cleanly quit the Qt event loop via a self-pipe.
class SignalBridge final : public QObject
{
    Q_OBJECT

public:
    explicit SignalBridge(QObject *parent = nullptr);
    ~SignalBridge() override;

signals:
    void quitRequested();

private:
    static void handleUnixSignal(int sig);
    void dispatchSignal();

    QSocketNotifier *notifier = nullptr;
};

} // namespace ExeHarborGui
