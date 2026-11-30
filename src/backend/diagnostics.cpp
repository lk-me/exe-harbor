#include "lifecycle.h"

#include <QDataStream>
#include <QFileInfo>
#include <QTemporaryFile>
#include <limits>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

namespace ExeHarbor {

QJsonArray readAudit(const Paths &paths, int limit)
{
    if (!QFileInfo::exists(paths.database()))
        return {};
    Database db(paths.database(),{},true);
    auto rows=db.query("SELECT id,action,target,detail_json,result,created_at FROM audit ORDER BY id DESC LIMIT ?",{limit});
    QJsonArray output;
    while (rows.next()) {
        const auto raw=rows.value(3).toString();
        QJsonValue detail=QJsonObject{};
        if (!raw.isEmpty()) {
            try { detail=parseJson(raw.toUtf8()); }
            catch (const Error &) { detail=raw; }
        }
        output.append(QJsonObject{{"id",QJsonValue::fromVariant(rows.value(0))},{"action",rows.value(1).toString()},
            {"target",QJsonValue::fromVariant(rows.value(2))},{"detail",detail},
            {"result",QJsonValue::fromVariant(rows.value(4))},{"created_at",rows.value(5).toDouble()}});
    }
    return output;
}

namespace {

struct Member {
    QByteArray name;
    quint32 offset = 0;
    quint32 size = 0;
    quint32 crc = 0;
};

class Zip
{
public:
    explicit Zip(QFile &file) : file(file), stream(&file) { stream.setByteOrder(QDataStream::LittleEndian); }

    void begin(const QByteArray &name)
    {
        if (file.pos() > std::numeric_limits<quint32>::max())
            throw Error(QStringLiteral("日志归档超过 ZIP 大小限制。"));
        member = {name,quint32(file.pos()),0,0};
        stream << quint32(0x04034b50) << quint16(20) << quint16(0x808)
               << quint16(0) << quint16(0) << quint16(33) << quint32(0) << quint32(0) << quint32(0)
               << quint16(name.size()) << quint16(0);
        bytes(name);
    }

    void append(const QByteArray &data)
    {
        if (quint64(member.size)+data.size()>std::numeric_limits<quint32>::max())
            throw Error(QStringLiteral("单个归档文件过大。"));
        member.crc=crc32(member.crc,reinterpret_cast<const Bytef *>(data.constData()),data.size());
        member.size+=data.size();
        bytes(data);
    }

    void end()
    {
        stream << quint32(0x08074b50) << member.crc << member.size << member.size;
        entries.append(member);
    }

    void finish()
    {
        if (file.pos()>std::numeric_limits<quint32>::max())
            throw Error(QStringLiteral("日志归档超过 ZIP 大小限制。"));
        const auto offset=quint32(file.pos());
        for (const auto &entry : entries) {
            stream << quint32(0x02014b50) << quint16(20) << quint16(20) << quint16(0x808) << quint16(0)
                   << quint16(0) << quint16(33) << entry.crc << entry.size << entry.size
                   << quint16(entry.name.size()) << quint16(0) << quint16(0) << quint16(0) << quint16(0)
                   << quint32(0) << entry.offset;
            bytes(entry.name);
        }
        const auto length=quint32(file.pos()-offset);
        stream << quint32(0x06054b50) << quint16(0) << quint16(0) << quint16(entries.size())
               << quint16(entries.size()) << length << offset << quint16(0);
        if (stream.status()!=QDataStream::Ok || !file.flush())
            throw Error(QStringLiteral("无法写入日志归档。"));
    }

private:
    QFile &file;
    QDataStream stream;
    Member member;
    QList<Member> entries;

    void bytes(const QByteArray &data)
    {
        if (stream.writeRawData(data.constData(),data.size())!=data.size())
            throw Error(QStringLiteral("无法写入日志归档。"));
    }
};

void publishExport(QTemporaryFile &staging, const QString &destination, bool overwrite)
{
    staging.close();
    const auto temporary=QFile::encodeName(staging.fileName());
    const auto final=QFile::encodeName(destination);
    if ((overwrite ? ::rename(temporary,final) : ::link(temporary,final))!=0)
        throw Error(QFileInfo::exists(destination)?QStringLiteral("导出文件已存在。") : QStringLiteral("无法保存导出文件。"));
}

}

void exportLogs(const Paths &paths, const QString &destination, bool overwrite)
{
    if (!destination.endsWith(".zip",Qt::CaseInsensitive))
        throw Error(QStringLiteral("导出文件须使用 .zip 扩展名。"));
    QTemporaryFile staging(QFileInfo(destination).absolutePath()+"/.exeharbor-logs-XXXXXX");
    if (!staging.open())
        throw Error(QStringLiteral("无法创建导出文件。"));
    Zip archive(staging);
    archive.begin("audit.json");
    archive.append(compact(readAudit(paths,-1)).toUtf8());
    archive.end();
    for (const QString &name : {QStringLiteral("container.log"),QStringLiteral("launch.log"),QStringLiteral("open.log")}) {
        const auto path=paths.logs()+'/'+name;
        if (QFileInfo(paths.logs()).isSymLink())
            break;
        const int descriptor=::open(QFile::encodeName(path),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if (descriptor<0)
            continue;
        struct stat information{};
        if (::fstat(descriptor,&information)!=0 || !S_ISREG(information.st_mode)) {
            ::close(descriptor);
            continue;
        }
        QFile file;
        if (!file.open(descriptor,QIODevice::ReadOnly,QFile::AutoCloseHandle)) {
            ::close(descriptor);
            continue;
        }
        archive.begin("logs/"+name.toUtf8());
        qint64 remaining=information.st_size;
        while (remaining>0) {
            const auto block=file.read(qMin(remaining,qint64(64*1024)));
            if (block.isEmpty())
                break;
            archive.append(block);
            remaining-=block.size();
        }
        archive.end();
    }
    archive.finish();
    publishExport(staging,destination,overwrite);
}

void exportAiTask(const Paths &paths, const QString &task, const QString &destination, bool overwrite)
{
    if (!isIdentifier(task) || !QFileInfo::exists(paths.database()))
        throw Error(QStringLiteral("找不到指定的 AI 任务。"));
    if (!destination.endsWith(".json",Qt::CaseInsensitive))
        throw Error(QStringLiteral("AI 对话导出文件须使用 .json 扩展名。"));
    Database db(paths.database(),{},true);
    auto rows=db.query("SELECT action,detail_json,created_at,result FROM audit "
                       "WHERE target=? AND action LIKE 'ai.task.%' ORDER BY id",{task});
    QJsonArray messages, events;
    int rulesVersion=0;
    while (rows.next()) {
        const auto type=rows.value(0).toString().mid(QStringLiteral("ai.task.").size());
        const auto detail=parseJson(rows.value(1).toString().toUtf8()).toObject();
        auto payload=detail["payload"].toObject();
        payload.remove("plan_token");
        if (type=="accepted")
            rulesVersion=payload["rules_version"].toInt();
        if (type=="dialogue") {
            messages.append(QJsonObject{{"role",payload["role"]},{"content",payload["content"]},
                {"seq",detail["seq"]},{"stage",detail["stage"]}});
        } else {
            events.append(QJsonObject{{"type",type},{"seq",detail["seq"]},{"stage",detail["stage"]},
                {"payload",payload},{"timestamp",rows.value(2).toDouble()},{"status",rows.value(3).toString()}});
        }
    }
    if (events.isEmpty() && messages.isEmpty())
        throw Error(QStringLiteral("找不到指定的 AI 任务。"));
    QTemporaryFile staging(QFileInfo(destination).absolutePath()+"/.exeharbor-task-XXXXXX");
    const QJsonObject artifact{{"schema_version",1},{"task_id",task},{"rules_version",rulesVersion},
                                {"messages",messages},{"events",events}};
    const auto data=QJsonDocument(artifact).toJson();
    if (!staging.open() || staging.write(data)!=data.size() || !staging.flush())
        throw Error(QStringLiteral("无法写入 AI 对话导出文件。"));
    publishExport(staging,destination,overwrite);
}

}
