#include "lifecycle.h"

#include <QDataStream>
#include <QFileInfo>
#include <QMessageAuthenticationCode>
#include <QRegularExpression>
#include <QSet>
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

constexpr auto LocalDataFormat="exeharbor-local-data";
constexpr qint64 LocalDataLimit=64*1024*1024;

}

QJsonValue redactLocalData(const QJsonValue &input)
{
    if (input.isArray()) {
        QJsonArray output;
        for (const auto &item : input.toArray())
            output.append(redactLocalData(item));
        return output;
    }
    if (!input.isObject())
        return input;
    auto object=input.toObject();
    for (const auto &name : object.keys()) {
        const auto key=name.toCaseFolded();
        if (QStringList{"api_key","api_keys","deepseek_api_key","approval_secret","authorization","plan_token","token"}.contains(key)
                || key.endsWith(QStringLiteral("_api_key"))
                || (key=="password" && !object[name].isBool()))
            object.remove(name);
        else
            object[name]=redactLocalData(object[name]);
    }
    return object;
}

namespace {

QJsonObject transferablePlan(const QJsonObject &plan)
{
    const auto hash=value(plan,"sha256");
    const auto arch=value(plan,"arch");
    const auto kind=value(plan,"kind");
    const auto installer=value(plan,"installer");
    static const QRegularExpression component("\\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,249}\\z");
    if (plan["schema_version"]!=1 || !isSha(hash) || jsonInt(plan["size"])<=0
            || !component.match(value(plan,"appid")).hasMatch()
            || !component.match(value(plan,"win_version")).hasMatch()
            || !QStringList{"x86","x64","arm","armv7","arm64","unknown"}.contains(arch)
            || !QStringList{"installer","executable","archive"}.contains(kind)
            || !component.match(installer).hasMatch()
            || (kind=="executable" && installer!="none" && installer!="pyinstaller")
            || !plan["dependencies"].isArray())
        throw Error(QStringLiteral("数据包含有无效的安装计划。"));

    QJsonObject cleaned;
    for (const auto *name : {"schema_version","appid","name","sha256","size","win_version","arch","kind",
                            "installer","detected_installer","framework","imports","delay_imports","notes","evidence","confidence",
                            "backend","model","structure_facts","rea_evidence","rea_exports"})
        if (plan.contains(name))
            cleaned[name]=redactLocalData(plan[name]);
    const auto allowed=allowedRuntimes();
    QJsonArray dependencies;
    bool manual=false;
    for (const auto &item : plan["dependencies"].toArray()) {
        const auto dependency=item.toObject();
        const auto name=value(dependency,"name");
        const auto source=value(dependency,"source");
        if (source=="winetricks" && !allowed.contains(name))
            throw Error(QStringLiteral("数据包包含未受支持的运行库。"));
        if ((source!="manual" && source!="winetricks") || name.isEmpty() || name.size()>256)
            throw Error(QStringLiteral("数据包含有无效的依赖项。"));
        manual|=source=="manual";
        dependencies.append(QJsonObject{{"name",name},{"source",source},{"kind",dependency["kind"]},
            {"reason",dependency["reason"]},{"required",source=="winetricks" && dependency["required"]==true}});
    }
    cleaned["dependencies"]=dependencies;
    cleaned["needs_extraction"]=kind=="archive";
    cleaned["needs_manual"]=manual || kind=="archive";
    cleaned["silent_args"]=silentArguments(installer,hash);
    return cleaned;
}

QByteArray signTrials(const Paths &paths,const QJsonArray &trials)
{
    const auto secret=value(credentials(paths),"approval_secret").toUtf8();
    if (secret.isEmpty())
        return {};
    return QMessageAuthenticationCode::hash(QByteArray("exeharbor-local-data/trials/v1\n")+compact(trials).toUtf8(),
        secret,QCryptographicHash::Sha256).toHex();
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

QJsonObject exportLocalData(const Paths &paths,const QString &destination,bool overwrite)
{
    if (!destination.endsWith(".json",Qt::CaseInsensitive) || containedPath(destination,paths.config,true))
        throw Error(QStringLiteral("请选择设置目录之外的 JSON 数据包路径。"));
    QJsonArray plans,tasks,trials;
    if (QFileInfo::exists(paths.database())) {
        Database db(paths.database(),{},true);
        db.query("BEGIN");
        auto records=db.query("SELECT p.plan_json,b.key_hash,EXISTS(SELECT 1 FROM plan_signatures s WHERE s.plan_id=p.id) "
            "FROM plans p JOIN binaries b ON b.id=p.binary_id "
            "WHERE p.source IN ('local','key_hash','signature','data_bundle') ORDER BY p.id DESC");
        QSet<QString> exported;
        while (records.next()) {
            const auto original=parseJson(records.value(0).toString().toUtf8()).toObject();
            const auto key=value(original,"sha256")+'|'+value(original,"win_version")+'|'+value(original,"arch");
            if (exported.contains(key) || (original["installer"]=="pyinstaller" && original["kind"]=="archive"))
                continue;
            auto plan=transferablePlan(original);
            plans.append(QJsonObject{{"plan",plan},{"key_hash",records.value(1).toString()},
                                     {"indexed",records.value(2).toBool()}});
            exported.insert(key);
        }
        auto audit=db.query("SELECT target,action,detail_json,result,created_at FROM audit "
                            "WHERE action LIKE 'ai.task.%' ORDER BY id");
        while (audit.next())
            tasks.append(QJsonObject{{"task",audit.value(0).toString()},{"action",audit.value(1).toString()},
                {"detail",redactLocalData(parseJson(audit.value(2).toString().toUtf8()))},
                {"result",audit.value(3).toString()},{"created_at",audit.value(4).toDouble()}});
        trials=db.all("SELECT sha256,environment,result_json,created_at FROM verified_installations ORDER BY sha256,environment");
        db.query("COMMIT");
    }
    const QJsonObject bundle{{"format",LocalDataFormat},{"schema_version",1},{"plans",plans},{"tasks",tasks},
        {"trials",trials},{"trial_signature",QString::fromLatin1(signTrials(paths,trials))}};
    const auto bytes=compact(bundle).toUtf8();
    if (bytes.size()>LocalDataLimit)
        throw Error(QStringLiteral("本机数据包超过 64 MiB。"));
    QTemporaryFile staging(QFileInfo(destination).absolutePath()+"/.exeharbor-data-XXXXXX");
    if (!staging.open() || staging.write(bytes)!=bytes.size() || !staging.flush())
        throw Error(QStringLiteral("无法写入本机数据包。"));
    publishExport(staging,destination,overwrite);
    return {{"path",destination},{"plans",plans.size()},{"task_events",tasks.size()},{"trial_evidence",trials.size()}};
}

QJsonObject importLocalData(const Paths &paths,const QString &source)
{
    if (!QFileInfo(source).isFile())
        throw Error(QStringLiteral("请选择可读取的 JSON 数据包。"));
    const auto bytes=readFile(source,LocalDataLimit+1);
    if (bytes.size()>LocalDataLimit)
        throw Error(QStringLiteral("本机数据包超过 64 MiB。"));
    const auto bundle=parseJson(bytes).toObject();
    if (bundle["format"]!=LocalDataFormat || bundle["schema_version"]!=1 || !bundle["plans"].isArray()
            || !bundle["tasks"].isArray() || !bundle["trials"].isArray())
        throw Error(QStringLiteral("本机数据包格式或版本无效。"));

    Database db(paths.database(),":/exeharbor/manager.sql");
    db.query("BEGIN IMMEDIATE");
    int plans=0,events=0,trials=0,signatures=0;
    for (const auto &item : bundle["plans"].toArray()) {
        const auto record=item.toObject();
        const auto plan=transferablePlan(record["plan"].toObject());
        const auto hash=value(plan,"sha256");
        const auto key=value(record,"key_hash");
        const auto arch=value(plan,"arch");
        const auto version=value(plan,"win_version");
        if (!isSha(key) || !record["indexed"].isBool())
            throw Error(QStringLiteral("数据包含有无效的程序指纹。"));
        db.query("INSERT INTO binaries(sha256,size,file_type,installer,framework,arch,key_hash,created_at) "
                 "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(sha256) DO NOTHING",{hash,jsonInt(plan["size"]),value(plan,"kind"),
                    value(plan,"installer"),value(plan,"framework"),arch,key,now()});
        const auto binary=jsonInt(db.one("SELECT id FROM binaries WHERE sha256=?",{hash})["id"]);
        const auto previous=db.one("SELECT id,plan_json,source FROM plans WHERE binary_id=? AND windows_version=? AND arch=? "
            "AND source IN ('local','key_hash','signature','data_bundle') ORDER BY id DESC LIMIT 1",{binary,version,arch});
        qint64 id=jsonInt(previous["id"]);
        if (!id) {
            const auto data=compact(plan);
            id=db.query("INSERT INTO plans(binary_id,windows_version,arch,plan_json,source,created_at) VALUES(?,?,?,?,?,?)",
                {binary,version,arch,data,"data_bundle",now()}).lastInsertId().toLongLong();
            db.query("INSERT INTO analyses(binary_id,backend,model,result_json,confidence,created_at) VALUES(?,?,?,?,?,?)",
                {binary,"data_bundle",value(plan,"model"),data,plan["confidence"].toDouble(),now()});
            ++plans;
        }
        const auto signature=requirementSignature(plan);
        if (record["indexed"]==true && !signature.isEmpty() && previous["source"]!="signature"
                && (previous.isEmpty() || requirementSignature(parseJson(value(previous,"plan_json").toUtf8()).toObject())==signature))
            signatures+=db.query("INSERT INTO plan_signatures(signature,plan_id,created_at) VALUES(?,?,?) "
                "ON CONFLICT(signature) DO NOTHING",{signature,id,now()}).numRowsAffected();
    }

    static const QRegularExpression eventName("\\Aai\\.task\\.[a-z_]+\\z");
    QSet<QString> existingTasks,importingTasks;
    QSet<QString> sequences;
    for (const auto &item : bundle["tasks"].toArray()) {
        const auto event=item.toObject();
        const auto task=value(event,"task");
        const auto action=value(event,"action");
        const auto detail=redactLocalData(event["detail"]).toObject();
        const auto seq=jsonInt(detail["seq"]);
        const auto result=value(event,"result");
        const auto sequence=task+':'+QString::number(seq);
        if (!isIdentifier(task) || !eventName.match(action).hasMatch() || seq<1 || sequences.contains(sequence)
                || !detail["payload"].isObject() || !detail["stage"].isString() || (result!="ok" && result!="failed"))
            throw Error(QStringLiteral("数据包含有无效或重复的 AI 任务事件。"));
        sequences.insert(sequence);
        if (!importingTasks.contains(task) && !existingTasks.contains(task)) {
            if (db.one("SELECT id FROM audit WHERE target=? AND action LIKE 'ai.task.%' LIMIT 1",{task}).isEmpty())
                importingTasks.insert(task);
            else
                existingTasks.insert(task);
        }
        if (importingTasks.contains(task)) {
            db.query("INSERT INTO audit(action,target,detail_json,result,created_at) VALUES(?,?,?,?,?)",
                     {action,task,compact(detail),result,event["created_at"].toDouble()});
            ++events;
        }
    }

    const auto proofs=bundle["trials"].toArray();
    const auto signature=signTrials(paths,proofs);
    if (!signature.isEmpty() && constantTimeEqual(signature,value(bundle,"trial_signature").toLatin1())) {
        for (const auto &item : proofs) {
            const auto proof=item.toObject();
            const auto hash=value(proof,"sha256");
            const auto environment=value(proof,"environment");
            if (!isSha(hash) || !isSha(environment))
                throw Error(QStringLiteral("数据包含有无效的试装验证摘要。"));
            trials+=db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at) "
                "SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM binaries WHERE sha256=?) "
                "ON CONFLICT(sha256,environment) DO NOTHING",
                {hash,environment,value(proof,"result_json"),proof["created_at"].toDouble(),hash}).numRowsAffected();
        }
    }
    QJsonObject result{{"plans",plans},{"signatures",signatures},{"task_events",events},{"trial_evidence",trials}};
    db.audit("data.import",{},result);
    db.query("COMMIT");
    return result;
}

}
