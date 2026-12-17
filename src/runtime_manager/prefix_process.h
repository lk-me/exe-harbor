#pragma once

#include "common.h"

#include <QList>
#include <QProcessEnvironment>
#include <QSet>

namespace ExeHarbor {

struct PrefixProcess {
    qint64 pid = 0;
    qint64 ppid = 0;
    QString exeNameLower;
    QString driveCRelLower;
    QString cmdLineLower;
};

bool running(const QString &prefix, const QString &arch);
bool isWineInfrastructureExe(const QString &lowerName);
QList<PrefixProcess> runningProcessesInPrefix(const QString &prefix);
QString driveCRelativeLower(const QString &prefix, const QString &path);
QString specificAppDirRelLower(const QString &prefix, const QString &installDir);
QSet<qint64> matchingAppPidsInPrefix(const QList<PrefixProcess> &procs, const QString &prefix,
                                     const QString &entry, const QString &installDir,
                                     const QSet<QString> &peerEntryRels = {},
                                     const QSet<QString> &peerDirRels = {},
                                     const QSet<QString> &peerExeBases = {});
bool isAppRunningInPrefix(const QList<PrefixProcess> &procs, const QString &prefix,
                          const QString &entry, const QString &installDir,
                          const QSet<QString> &peerEntryRels = {},
                          const QSet<QString> &peerDirRels = {});
void stop(const QString &prefix, const QString &arch);
void detached(const Paths &paths, const QString &program, const QStringList &args,
              const QString &log, const QProcessEnvironment &env = QProcessEnvironment::systemEnvironment(),
              const QString &directory = {});
QJsonArray processes(const QString &prefix, const QString &arch);

} // namespace ExeHarbor
