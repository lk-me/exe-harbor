#pragma once

#include "i18n.h"
#include "qt5compat.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QStringList>
#include <QVariant>
#include <stdexcept>

namespace ExeHarbor {

constexpr int RulesVersion = 104;

struct TaskCancelled {};

void enableTaskCancellation();
bool taskCancellationEnabled();
bool taskCancellationRequested();
void taskCancellationPoint();

class PauseTaskCancellation
{
public:
    PauseTaskCancellation();
    ~PauseTaskCancellation();
    PauseTaskCancellation(const PauseTaskCancellation &) = delete;
    PauseTaskCancellation &operator=(const PauseTaskCancellation &) = delete;

private:
    bool previous;
};

class Error : public std::runtime_error
{
public:
    explicit Error(const QString &message, int status = 1, const QJsonObject &evidence = {});
    QJsonObject evidence;
    int status;
};

struct Paths {
    QString root;
    QString cache;
    QString config;

    static Paths fromEnvironment();
    static Paths under(const QString &root);
    Paths server() const;
    QString database() const;
    QString credentials() const;
    QString containers() const;
    QString logs() const;
    QString applications() const;
    QString desktop() const;
    QString mimeapps() const;
    void ensure() const;
};

class FileLock
{
public:
    explicit FileLock(const QString &path, bool wait = true);
    ~FileLock();
    FileLock(const FileLock &) = delete;
    FileLock &operator=(const FileLock &) = delete;

    void trackManagedPrefix(const QString &prefix);
    static QString requestManagedStop(const QString &path, const QString &prefix);
    static bool managedTaskActive(const QString &path, const QString &token);

private:
    QFile file;
    QString stopMarker;
};

class Database
{
public:
    explicit Database(const QString &path, const QString &schema = {}, bool readOnly = false);
    ~Database();
    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;

    QSqlQuery query(const QString &sql, const QVariantList &args = {});
    QJsonObject one(const QString &sql, const QVariantList &args = {});
    QJsonArray all(const QString &sql, const QVariantList &args = {});
    void audit(const QString &action, const QString &target = {}, const QJsonObject &detail = {},
               const QString &result = QStringLiteral("ok"));
    QSqlDatabase &connection() { return db; }

private:
    QString name;
    QSqlDatabase db;
};

struct CommandResult {
    int exitCode = -1;
    QByteArray output;
    QByteArray error;
    bool timedOut = false;
    QString detail() const;
};

QString absolutePath(const QString &path);
QString windowsVersion(const QString &arch);
void makeDirectory(const QString &path);
void writeFile(const QString &path, const QByteArray &data,
               QFile::Permissions permissions = QFile::ReadOwner | QFile::WriteOwner);
QByteArray readFile(const QString &path, qint64 maximum = -1);
QJsonObject readObject(const QString &path);
QString compact(const QJsonObject &object);
QString compact(const QJsonArray &array);
QJsonValue parseJson(const QByteArray &data);
QString sha256(const QString &path);
QString md5(const QString &path);
QString digest(const QByteArray &data);
QString digest(const QJsonObject &object);
QString randomKey();
QString randomHex();
double now();
bool isSha(const QString &value);
bool isIdentifier(const QString &value);
bool constantTimeEqual(const QByteArray &left, const QByteArray &right);
bool containedPath(const QString &path, const QString &root, bool allowRoot = false);
QString value(const QJsonObject &object, const char *key);
QStringList strings(const QJsonArray &array);
QJsonArray jsonArray(const QStringList &list);
QJsonObject credentials(const Paths &paths);
QJsonObject ensureKey(const Paths &paths, bool *created = nullptr);
bool checkKey(const Paths &paths, const QString &key);
QString verifyOrRotate(const Paths &paths, const QString &key, bool rotate);
QString issueApproval(const Paths &paths, const QString &planHash);
bool verifyApproval(const Paths &paths, const QString &token, const QString &planHash);
QJsonObject provider(const Paths &paths);
void saveProvider(const Paths &paths, const QJsonObject &settings, const QJsonObject &previous = {});

CommandResult command(const QString &program, const QStringList &args, int timeoutMs,
                      const QProcessEnvironment &environment = QProcessEnvironment::systemEnvironment(),
                      const QString &directory = {});
QString checkedCommand(const QString &program, const QStringList &args, int timeoutMs,
                       const QProcessEnvironment &environment = QProcessEnvironment::systemEnvironment());

}
