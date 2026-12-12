#include "common.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QMessageAuthenticationCode>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSqlError>
#include <QSqlRecord>
#include <QStandardPaths>
#include <QThread>
#include <QUuid>
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <sys/file.h>
#include <unistd.h>

namespace ExeHarbor {
namespace {

volatile std::sig_atomic_t cancellationRequested = 0;
bool cancellationEnabled = false;
thread_local bool cancellationPaused = false;
thread_local QStringList managedStops;

void requestCancellation(int) { cancellationRequested = 1; }

QString xdg(const char *variable, const QString &fallback)
{
    const QString configured = qEnvironmentVariable(variable);
    return configured.isEmpty() ? QDir::home().filePath(fallback) : absolutePath(configured);
}

QJsonObject row(const QSqlQuery &query)
{
    QJsonObject result;
    const auto record = query.record();
    for (int column = 0; column < record.count(); ++column) {
        const QVariant data = query.value(column);
        result.insert(record.fieldName(column), data.isNull() ? QJsonValue(QJsonValue::Null)
                                                               : QJsonValue::fromVariant(data));
    }
    return result;
}

QByteArray randomBytes()
{
    QByteArray result;
    for (int block = 0; block < 8; ++block) {
        const quint32 random = QRandomGenerator::system()->generate();
        result.append(reinterpret_cast<const char *>(&random), sizeof random);
    }
    return result;
}

}

void enableTaskCancellation()
{
    struct sigaction action{};
    action.sa_handler=requestCancellation;
    sigemptyset(&action.sa_mask);
    cancellationEnabled=sigaction(SIGTERM,&action,nullptr)==0;
}

bool taskCancellationEnabled() { return !cancellationPaused && (cancellationEnabled || !managedStops.isEmpty()); }
bool taskCancellationRequested()
{
    return taskCancellationEnabled() && (cancellationRequested || std::any_of(managedStops.cbegin(),managedStops.cend(),
        [](const QString &marker) { return QFileInfo::exists(marker); }));
}
void taskCancellationPoint() { if (taskCancellationRequested()) throw TaskCancelled{}; }

PauseTaskCancellation::PauseTaskCancellation() : previous(cancellationPaused) { cancellationPaused=true; }
PauseTaskCancellation::~PauseTaskCancellation() { cancellationPaused=previous; }

Error::Error(const QString &message, int status, const QJsonObject &facts)
    : std::runtime_error(message.toUtf8().constData()), evidence(facts), status(status)
{
}

QString absolutePath(const QString &path)
{
    const QString expanded = path.startsWith(QStringLiteral("~/"))
        ? QDir::home().absoluteFilePath(path.mid(2)) : path;
    return QDir::cleanPath(QFileInfo(expanded).absoluteFilePath());
}

Paths Paths::under(const QString &path)
{
    const QString root = absolutePath(path);
    return {root, root + "/cache", root + "/config"};
}

Paths Paths::fromEnvironment()
{
    const QString override = qEnvironmentVariable("EXE_MANAGER_HOME");
    if (!override.isEmpty())
        return under(override);
    return {xdg("XDG_DATA_HOME", ".local/share") + "/exe-manager",
            xdg("XDG_CACHE_HOME", ".cache") + "/exe-manager",
            xdg("XDG_CONFIG_HOME", ".config") + "/exe-manager"};
}

Paths Paths::server() const { return under(root + "/server"); }
QString Paths::database() const { return root + "/manager.db"; }
QString Paths::credentials() const { return config + "/credentials.json"; }
QString Paths::containers() const { return root + "/containers"; }
QString Paths::logs() const { return root + "/logs"; }
QString Paths::applications() const { return xdg("XDG_DATA_HOME", ".local/share") + "/applications"; }
QString Paths::mimeapps() const { return xdg("XDG_CONFIG_HOME", ".config") + "/mimeapps.list"; }
QString Paths::desktop() const
{
    const auto configured=qEnvironmentVariableIsSet("XDG_DESKTOP_DIR")?xdg("XDG_DESKTOP_DIR","Desktop"):
                            QStandardPaths::writableLocation(QStandardPaths::DesktopLocation);
    const auto localized = QDir::home().filePath(QStringLiteral("桌面"));
    return !QFileInfo(configured).isDir() && QFileInfo(localized).isDir() ? localized : configured;
}

void Paths::ensure() const
{
    for (const auto &path : {root, cache, config, containers(), root + "/apps", logs()})
        makeDirectory(path);
}

QString windowsVersion(const QString &arch)
{
    return arch == "x86" && qEnvironmentVariable("EXE_MANAGER_WIN7_X86") == "1"
        ? QStringLiteral("win7") : qEnvironmentVariable("EXE_MANAGER_WIN_VERSION", QStringLiteral("win7"));
}

void makeDirectory(const QString &path)
{
    if (!QDir().mkpath(path))
        throw Error(QStringLiteral("无法创建目录 %1").arg(path));
}

void writeFile(const QString &path, const QByteArray &data, QFile::Permissions permissions)
{
    makeDirectory(QFileInfo(path).absolutePath());
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly) || !file.setPermissions(permissions)
            || file.write(data) != data.size() || !file.commit())
        throw Error(QStringLiteral("保存文件失败 %1。%2").arg(path, file.errorString()));
}

QByteArray readFile(const QString &path, qint64 maximum)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        throw Error(QStringLiteral("无法读取 %1。%2").arg(path, file.errorString()));
    return maximum < 0 ? file.readAll() : file.read(maximum);
}

QJsonValue parseJson(const QByteArray &data)
{
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(data, &error);
    if (error.error != QJsonParseError::NoError)
        throw Error(QStringLiteral("JSON 格式无效。"));
    return document.isObject() ? QJsonValue(document.object()) : QJsonValue(document.array());
}

QJsonObject readObject(const QString &path)
{
    if (!QFileInfo(path).isFile())
        return {};
    try {
        return parseJson(readFile(path, 1024 * 1024)).toObject();
    } catch (const Error &) {
        return {};
    }
}

QString compact(const QJsonObject &object) { return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact)); }
QString compact(const QJsonArray &array) { return QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact)); }
QString digest(const QByteArray &data) { return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()); }
QString digest(const QJsonObject &object) { return digest(compact(object).toUtf8()); }

QString sha256(const QString &path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!file.open(QIODevice::ReadOnly) || !hash.addData(&file))
        throw Error(QStringLiteral("无法计算文件摘要 %1。").arg(path));
    return QString::fromLatin1(hash.result().toHex());
}

QString md5(const QString &path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Md5);
    if (!file.open(QIODevice::ReadOnly) || !hash.addData(&file))
        throw Error(QStringLiteral("无法计算文件 MD5 %1。").arg(path));
    return QString::fromLatin1(hash.result().toHex());
}

QString randomKey()
{
    return QString::fromLatin1(randomBytes().toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QString randomHex() { return QString::fromLatin1(randomBytes().toHex()); }
double now() { return QDateTime::currentMSecsSinceEpoch() / 1000.0; }

bool isSha(const QString &data)
{
    static const QRegularExpression pattern(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    return pattern.match(data).hasMatch();
}

bool isIdentifier(const QString &data)
{
    static const QRegularExpression pattern(QStringLiteral("\\A[0-9a-f]{32}\\z"));
    return pattern.match(data).hasMatch();
}

bool constantTimeEqual(const QByteArray &left, const QByteArray &right)
{
    if (left.isEmpty() || left.size() != right.size())
        return false;
    unsigned difference = 0;
    for (int index = 0; index < left.size(); ++index)
        difference |= static_cast<unsigned char>(left[index] ^ right[index]);
    return difference == 0;
}

bool containedPath(const QString &path, const QString &root, bool allowRoot)
{
    const QString base = absolutePath(root);
    const QString target = absolutePath(path);
    return (allowRoot && target == base) || target.startsWith(base + '/');
}

QString value(const QJsonObject &object, const char *key) { return object.value(QLatin1String(key)).toString(); }

QStringList strings(const QJsonArray &array)
{
    QStringList result;
    for (const auto &item : array)
        if (item.isString())
            result.append(item.toString());
    return result;
}

QJsonArray jsonArray(const QStringList &list) { return QJsonArray::fromStringList(list); }

FileLock::FileLock(const QString &path, bool wait) : file(path)
{
    taskCancellationPoint();
    makeDirectory(QFileInfo(path).absolutePath());
    if (file.open(QIODevice::ReadWrite)) {
        if (wait && taskCancellationEnabled()) {
            while (flock(file.handle(),LOCK_EX|LOCK_NB)!=0) {
                if (errno!=EWOULDBLOCK && errno!=EINTR)
                    throw Error(QStringLiteral("无法获取文件锁。"));
                taskCancellationPoint();
                QThread::msleep(100);
            }
            return;
        }
        if (flock(file.handle(),LOCK_EX|(wait?0:LOCK_NB))==0)
            return;
    }
    throw Error(QStringLiteral("程序或容器正在被其他操作使用，请稍后重试。"));
}

FileLock::~FileLock()
{
    if (!stopMarker.isEmpty()) {
        QFile::remove(file.fileName()+".operation");
        QFile::remove(stopMarker);
        managedStops.removeOne(stopMarker);
    }
}

void FileLock::trackManagedPrefix(const QString &prefix)
{
    const auto token=randomHex();
    writeFile(file.fileName()+".operation",compact(QJsonObject{{"prefix",prefix},{"token",token}}).toUtf8());
    stopMarker=file.fileName()+".stop-"+token;
    managedStops.append(stopMarker);
}

bool FileLock::managedTaskActive(const QString &path,const QString &token)
{
    QFile lock(path);
    return lock.open(QIODevice::ReadOnly) && flock(lock.handle(),LOCK_EX|LOCK_NB)!=0 && errno==EWOULDBLOCK
        && readObject(path+".operation")["token"]==token;
}

QString FileLock::requestManagedStop(const QString &path,const QString &prefix)
{
    const auto operation=readObject(path+".operation");
    const auto token=value(operation,"token");
    if (operation["prefix"]!=prefix || !isSha(token) || !managedTaskActive(path,token))
        return {};
    const auto marker=path+".stop-"+token;
    writeFile(marker,{});
    if (managedTaskActive(path,token))
        return token;
    QFile::remove(marker);
    return {};
}

Database::Database(const QString &path, const QString &schema, bool readOnly)
    : name(QUuid::createUuid().toString()), db(QSqlDatabase::addDatabase("QSQLITE", name))
{
    try {
        if (!readOnly)
            makeDirectory(QFileInfo(path).absolutePath());
        db.setDatabaseName(path);
        db.setConnectOptions(readOnly ? "QSQLITE_OPEN_READONLY;QSQLITE_BUSY_TIMEOUT=30000"
                                      : "QSQLITE_BUSY_TIMEOUT=30000");
        if (!db.open())
            throw Error(QStringLiteral("无法打开 SQLite 数据库。%1").arg(db.lastError().text()));
        if (!readOnly) {
            query("PRAGMA foreign_keys = ON");
            query("PRAGMA journal_mode = WAL");
        }
        if (!schema.isEmpty()) {
            const auto statements = QString::fromUtf8(readFile(schema)).split(';', QString::SkipEmptyParts);
            for (const auto &statement : statements)
                if (!statement.trimmed().isEmpty())
                    query(statement);
            if (schema.endsWith("manager.sql")) {
                auto ensureColumn = [&](const QString &table, const QString &column, const QString &definition) {
                    const auto cols = all("PRAGMA table_info(" + table + ")");
                    for (const auto &item : cols)
                        if (item.toObject()["name"].toString() == column)
                            return;
                    query("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition);
                };
                ensureColumn("binaries", "md5", "TEXT");
                ensureColumn("binaries", "ai_rules_revision", "INTEGER");
                ensureColumn("verified_installations", "md5", "TEXT");
                ensureColumn("verified_installations", "arch", "TEXT");
                ensureColumn("verified_installations", "framework", "TEXT");
                ensureColumn("verified_installations", "installer", "TEXT");
                ensureColumn("verified_installations", "win_version", "TEXT");
                ensureColumn("verified_installations", "recipe_json", "TEXT");
                ensureColumn("verified_installations", "ai_rules_revision", "INTEGER");
                ensureColumn("verified_installations", "analysis_json", "TEXT");
                ensureColumn("verified_installations", "verified_entry", "TEXT");
                ensureColumn("verified_installations", "profile_entry", "TEXT");
                ensureColumn("verified_installations", "app_type", "TEXT");
                ensureColumn("verified_installations", "has_main_window", "INTEGER");
                ensureColumn("apps", "app_type", "TEXT");
                ensureColumn("apps", "has_main_window", "INTEGER");
                query("CREATE INDEX IF NOT EXISTS idx_binaries_md5 ON binaries(md5)");
                query("CREATE INDEX IF NOT EXISTS idx_verified_md5 ON verified_installations(md5)");
                query("CREATE INDEX IF NOT EXISTS idx_verified_arch_fw ON verified_installations(arch, framework, installer)");
                query("PRAGMA user_version = 3");
            }
        }
    } catch (...) {
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(name);
        throw;
    }
}

Database::~Database()
{
    db.close();
    db = QSqlDatabase();
    QSqlDatabase::removeDatabase(name);
}

QSqlQuery Database::query(const QString &sql, const QVariantList &args)
{
    QSqlQuery result(db);
    if (!result.prepare(sql))
        throw Error(QStringLiteral("无法准备 SQLite 操作。%1").arg(result.lastError().text()));
    for (const auto &arg : args)
        result.addBindValue(arg);
    if (!result.exec())
        throw Error(QStringLiteral("SQLite 操作失败。%1").arg(result.lastError().text()));
    return result;
}

QJsonObject Database::one(const QString &sql, const QVariantList &args)
{
    auto result = query(sql, args);
    return result.next() ? row(result) : QJsonObject{};
}

QJsonArray Database::all(const QString &sql, const QVariantList &args)
{
    auto result = query(sql, args);
    QJsonArray rows;
    while (result.next())
        rows.append(row(result));
    return rows;
}

void Database::audit(const QString &action, const QString &target, const QJsonObject &detail, const QString &result)
{
    query("INSERT INTO audit(action,target,detail_json,result,created_at) VALUES (?,?,?,?,?)",
          {action, target, compact(detail), result, now()});
}

QJsonObject credentials(const Paths &paths) { return readObject(paths.credentials()); }

QJsonObject ensureKey(const Paths &paths, bool *created)
{
    const FileLock lock(paths.config + "/credentials.lock");
    auto data = credentials(paths);
    const bool fresh = value(data, "api_key").isEmpty();
    if (created)
        *created = fresh;
    if (fresh) {
        data.insert("api_key", randomKey());
        data.insert("mode", "local");
        data.insert("created_at", now());
        data.remove("desktop_verified");
    }
    const bool missingSecret = value(data, "approval_secret").isEmpty();
    if (missingSecret)
        data.insert("approval_secret", randomHex());
    if (fresh || missingSecret)
        writeFile(paths.credentials(), compact(data).toUtf8());
    return data;
}

bool checkKey(const Paths &paths, const QString &key)
{
    return constantTimeEqual(value(credentials(paths), "api_key").toUtf8(), key.toUtf8());
}

QString verifyOrRotate(const Paths &paths, const QString &key, bool rotate)
{
    const FileLock lock(paths.config + "/credentials.lock");
    auto data = credentials(paths);
    if (!constantTimeEqual(value(data, "api_key").toUtf8(), key.toUtf8()))
        throw Error(QStringLiteral("本机 API Key 校验失败。"));
    if (rotate) {
        QString replacement;
        do { replacement = randomKey(); } while (replacement == key);
        data.insert("api_key", replacement);
        data.insert("rotated_at", now());
    } else {
        data.insert("desktop_verified", true);
    }
    writeFile(paths.credentials(), compact(data).toUtf8());
    return value(data, "api_key");
}

QString issueApproval(const Paths &paths, const QString &planHash)
{
    const auto secret = value(ensureKey(paths),"approval_secret").toUtf8();
    const auto message = planHash.toLatin1()+'.'+QByteArray::number(qint64(now()));
    const auto signature = QMessageAuthenticationCode::hash(message,secret,QCryptographicHash::Sha256);
    return QString::fromLatin1(message.toBase64(QByteArray::Base64UrlEncoding)+'.'
        + signature.toBase64(QByteArray::Base64UrlEncoding));
}

bool verifyApproval(const Paths &paths, const QString &token, const QString &planHash)
{
    const auto parts = token.toLatin1().split('.');
    if (parts.size()!=2)
        return false;
    const auto message = QByteArray::fromBase64(parts[0], QByteArray::Base64UrlEncoding);
    if (message.isEmpty() || message.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)
            != QByteArray(parts[0]).replace('=', QByteArray()))
        return false;
    const auto fields = message.split('.');
    if (fields.size()!=2 || fields[0]!=planHash.toLatin1())
        return false;
    bool validTime = false;
    const auto issued = fields[1].toLongLong(&validTime);
    const auto current = qint64(now());
    if (!validTime || issued<current-600 || issued>current)
        return false;
    const auto secret = value(ensureKey(paths),"approval_secret").toUtf8();
    const auto signature = QMessageAuthenticationCode::hash(message,secret,QCryptographicHash::Sha256);
    return constantTimeEqual(parts[1],signature.toBase64(QByteArray::Base64UrlEncoding));
}

QJsonObject provider(const Paths &paths)
{
    const auto data = credentials(paths).value("analysis_provider").toObject();
    const auto mode = value(data, "provider");
    if (mode == "offline" || (mode == "remote" && !value(data, "token").isEmpty()))
        return data;
    return {{"provider", "local"}, {"url", value(data, "url")}};
}

void saveProvider(const Paths &paths, const QJsonObject &settings, const QJsonObject &previous)
{
    const FileLock lock(paths.config + "/credentials.lock");
    auto data = credentials(paths);
    if (!previous.isEmpty() && data.value("analysis_provider").toObject() != previous)
        return;
    data.insert("analysis_provider", settings);
    writeFile(paths.credentials(), compact(data).toUtf8());
}

QString CommandResult::detail() const
{
    return QString::fromUtf8(error.isEmpty() ? output : error).trimmed().right(1800);
}

CommandResult command(const QString &program, const QStringList &args, int timeoutMs,
                      const QProcessEnvironment &environment,const QString &directory)
{
    taskCancellationPoint();
    struct GroupProcess final : QProcess {
        bool isolateGroup = false;
        void setupChildProcess() override {
            if (isolateGroup)
                ::setpgid(0, 0);
        }
    };
    GroupProcess process;
    const bool cancellable=taskCancellationEnabled();
    process.isolateGroup = cancellable;
    process.setProcessEnvironment(environment);
    process.setWorkingDirectory(directory);
    process.setStandardInputFile(QProcess::nullDevice());
    process.start(program, args);
    if (!process.waitForStarted(5000))
        return {-1, {}, process.errorString().toUtf8(), false};
    bool finished;
    if (cancellable) {
        QElapsedTimer timer;
        timer.start();
        do {
            if (taskCancellationRequested()) {
                const auto pid=pid_t(process.processId());
                if (pid>0 && getpgid(pid)==pid)
                    kill(-pid,SIGKILL);
                process.kill();
                process.waitForFinished(3000);
                throw TaskCancelled{};
            }
            const auto remaining=timeoutMs<0?100:qBound(qint64(0),timeoutMs-timer.elapsed(),qint64(100));
            finished=process.state()==QProcess::NotRunning || process.waitForFinished(int(remaining));
        } while (!finished && (timeoutMs<0 || timer.elapsed()<timeoutMs));
        taskCancellationPoint();
    } else {
        finished=process.waitForFinished(timeoutMs);
    }
    if (!finished) {
        process.kill();
        process.waitForFinished(3000);
        return {-1, process.readAllStandardOutput(), process.readAllStandardError(), true};
    }
    return {process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1,
            process.readAllStandardOutput(), process.readAllStandardError(), false};
}

QString checkedCommand(const QString &program, const QStringList &args, int timeoutMs,
                       const QProcessEnvironment &environment)
{
    const auto result = command(program, args, timeoutMs, environment);
    if (result.timedOut)
        throw Error(QStringLiteral("%1 执行超时。").arg(program));
    if (result.exitCode != 0)
        throw Error(QStringLiteral("%1 退出码 %2。%3").arg(program).arg(result.exitCode).arg(result.detail()));
    return QString::fromUtf8(result.output).trimmed();
}

}
