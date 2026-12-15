#include "appdb.h"
#include "analysis.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QUrl>
#include <QUrlQuery>

namespace ExeHarbor {
namespace {

QString sourceUrl(const QJsonObject &entry)
{
    const QUrl url(value(entry,"source_url"),QUrl::StrictMode);
    const QUrlQuery parameters(url);
    const auto version=parameters.queryItemValue("iId");
    const auto test=parameters.queryItemValue("iTestingId");
    static const QRegularExpression id(QStringLiteral("\\A[1-9][0-9]{0,11}\\z"));
    if (!url.isValid() || url.scheme()!="https" || url.host()!="appdb.winehq.org"
            || url.port(-1)!=-1 || !url.userInfo().isEmpty() || url.path()!="/objectManager.php"
            || parameters.queryItemValue("sClass")!="version" || !id.match(version).hasMatch()
            || (!test.isEmpty() && !id.match(test).hasMatch()))
        throw Error(QStringLiteral("AppDB 记录必须提供 WineHQ 应用版本或测试报告链接。"));
    auto source=QStringLiteral("https://appdb.winehq.org/objectManager.php?sClass=version&iId=")+version;
    if (!test.isEmpty())
        source+="&iTestingId="+test;
    return source;
}

QString packageArch(const QJsonObject &plan,const QString &file)
{
    auto arch=value(plan,"arch");
    if (arch=="unknown" && value(plan,"installer")=="msi" && !file.isEmpty()) {
        const auto reader=QStandardPaths::findExecutable("msiinfo");
        if (!reader.isEmpty()) {
            auto environment=QProcessEnvironment::systemEnvironment();
            environment.insert("LC_ALL","C");
            const auto result=command(reader,{"suminfo",file},5000,environment);
            static const QRegularExpression platform(
                QStringLiteral("^Template:[ \\t]*(Intel|x64|Intel64|Arm64|Arm)?[ \\t]*(?:;|$)"),
                QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
            const auto match=platform.match(QString::fromUtf8(result.output));
            if (result.exitCode==0 && match.hasMatch()) {
                const auto name=match.captured(1).toLower();
                if (name.isEmpty() || name=="intel") {
                    const auto table=command(reader,{"export",file,"Component"},5000,environment);
                    const auto rows=table.output.split('\n');
                    const auto index=rows.first().trimmed().split('\t').indexOf("Attributes");
                    if (table.exitCode!=0 || index<0 || rows.size()<3)
                        return arch;
                    for (qsizetype line=3;line<rows.size();++line) {
                        if (rows[line].trimmed().isEmpty())
                            continue;
                        bool valid=false;
                        const auto attributes=rows[line].split('\t').value(index).toInt(&valid);
                        if (!valid || (attributes&256)!=0)
                            return arch;
                    }
                    arch="x86";
                }
                else if (name=="x64") arch="x64";
                else if (name=="arm" || name=="arm64") arch=name;
            }
        }
    }
    return arch;
}

QJsonObject sampleIdentity(const Paths &paths,const QString &file,const QString &wine)
{
    const auto package=analyze(paths,file,false,false).plan;
    return {{"sha256",package["sha256"]},{"arch",packageArch(package,file)},{"wine_version",wine},
            {"installer",package["installer"]}};
}

const QString &reportCodeSelect()
{
    static const auto sql=QString::fromUtf8(readFile(":/exeharbor/appdb-report-codes.sql"));
    return sql;
}

QJsonObject reportedCodes(Database &db,const QString &source)
{
    auto codes=db.one("WITH report_fields AS (SELECT source_url,json_extract(metadata_json,'$.installs') AS installs,"
                  "json_extract(metadata_json,'$.runs') AS runs,json_extract(metadata_json,'$.used_workaround') AS used_workaround "
                  "FROM compatibility_hints WHERE source_url=?) "+reportCodeSelect(),{source});
    codes.remove("source_url");
    return codes;
}

bool publicArtifactUrl(const QString &text)
{
    const QUrl url(text,QUrl::StrictMode);
    return url.isValid() && url.scheme()=="https" && !url.host().isEmpty() && url.port(-1)==-1
        && url.userInfo().isEmpty() && !url.hasQuery() && !url.hasFragment() && text.size()<=1024;
}

}

QJsonObject classifyAppDbReports(Database &db)
{
    // Callers hold a write transaction. Materialize the input before changing classification rows.
    const auto rules=digest(reportCodeSelect().toUtf8()+"/review-v6");
    db.query("CREATE TEMP TABLE appdb_pending_codes AS WITH report_fields AS ("
             "SELECT h.source_url,h.imported_at,c.source_url IS NULL AS is_new,"
             "json_extract(h.metadata_json,'$.installs') AS installs,json_extract(h.metadata_json,'$.runs') AS runs,"
             "json_extract(h.metadata_json,'$.used_workaround') AS used_workaround,"
             "coalesce(json_extract(h.metadata_json,'$.source_workaround'),'') AS description,"
             "coalesce(json_extract(h.metadata_json,'$.workaround_detail_checked'),0) AS detail_checked,"
             "coalesce(json_extract(h.metadata_json,'$.source_requires_patched_wine'),0) AS patched_wine,"
             "coalesce(json_array_length(h.metadata_json,'$.runtime_candidates'),0) AS candidates,"
             "coalesce(json_extract(h.metadata_json,'$.windows_candidate'),'') AS windows_candidate "
             "FROM compatibility_hints h LEFT JOIN appdb_report_classifications c USING(source_url) "
             "WHERE c.source_url IS NULL OR h.imported_at<>c.source_imported_at OR c.rules_digest<>?), "
             "codes AS ("+reportCodeSelect()+") SELECT report_fields.*,install_code,run_code,workaround_code,"
             "trim(description,char(9,10,13,32,160,45,8211,8212))<>'' AS has_description,"
             "instr(description,char(65533))>0 AND trim(description,char(9,10,13,32,160,45,8211,8212,65533))='' "
             "AS unreadable_description,0 AS legacy_ddraw_renderer "
             "FROM report_fields JOIN codes USING(source_url)",{rules});
    static const QRegularExpression legacyRenderer(QStringLiteral(
        R"rx((?<![\w.-])(?:ddr\s*=\s*|DirectDrawRenderer(?:\s+to\s+|["']?\s*[:=]\s*))["']?(?:gdi|opengl)(?![\w-]|\.\w))rx"),
        QRegularExpression::CaseInsensitiveOption);
    const auto descriptions=db.all("SELECT source_url,description FROM appdb_pending_codes "
                                    "WHERE has_description=1 AND unreadable_description=0");
    for (const auto &item : descriptions) {
        const auto row=item.toObject();
        if (legacyRenderer.match(value(row,"description")).hasMatch())
            db.query("UPDATE appdb_pending_codes SET legacy_ddraw_renderer=1 WHERE source_url=?",{value(row,"source_url")});
    }
    auto result=db.one("SELECT count(*) AS classified,coalesce(sum(is_new),0) AS newly_classified FROM appdb_pending_codes");
    db.query("INSERT OR REPLACE INTO appdb_report_classifications "
             "(source_url,install_code,run_code,workaround_code,source_imported_at,rules_digest) "
             "SELECT source_url,install_code,run_code,workaround_code,imported_at,? FROM appdb_pending_codes",{rules});
    db.query("UPDATE appdb_review_evidence SET active=0 WHERE active=1 AND "
             "(source_url IN (SELECT source_url FROM appdb_pending_codes) OR "
             "NOT EXISTS(SELECT 1 FROM compatibility_hints h WHERE h.source_url=appdb_review_evidence.source_url))");
    const auto seen=now();
    const auto record=[&](const QString &field,const QString &raw,const QString &kind,const QString &condition) {
        db.query("INSERT INTO appdb_review_evidence(source_url,field,raw_value,kind,first_seen,last_seen,active) "
                 "SELECT source_url,?,"+raw+","+kind+",?,?,1 FROM appdb_pending_codes WHERE "+condition+
                 " ON CONFLICT(source_url,field,kind,raw_value) DO UPDATE SET "
                 "last_seen=excluded.last_seen,active=1",{field,seen,seen});
    };
    for (const auto &field : {QStringLiteral("installs"),QStringLiteral("runs"),QStringLiteral("used_workaround")}) {
        const auto code=field=="installs"?"install_code":field=="runs"?"run_code":"workaround_code";
        record(field,"coalesce("+field+",'')","CASE WHEN trim(coalesce("+field+",''))='' THEN 'missing_field' ELSE 'unmapped_value' END",
               QStringLiteral("substr(%1,-8)='_unknown'").arg(code));
    }
    record("source_workaround","description","'unreadable_workaround'","unreadable_description=1");
    record("source_workaround","description","'legacy_ddraw_renderer'","legacy_ddraw_renderer=1");
    record("source_workaround","description","'unmapped_workaround'",
           "has_description=1 AND unreadable_description=0 AND legacy_ddraw_renderer=0 AND candidates=0 AND windows_candidate=''");
    record("source_workaround","description","'workaround_candidate_review'",
           "has_description=1 AND unreadable_description=0 AND (candidates>0 OR windows_candidate<>'')");
    record("additional_comments","''","'historical_patched_wine_build'","detail_checked=1 AND patched_wine=1");
    record("source_workaround","''","CASE WHEN detail_checked=1 THEN 'detail_without_recipe' ELSE 'missing_detail' END",
           "has_description=0 AND candidates=0 AND windows_candidate='' AND patched_wine=0 AND "
           "(install_code='appdb_install_workaround' OR run_code='appdb_run_workaround' OR workaround_code='appdb_workaround_used')");
    // A report may say installation required a workaround even when its author did not use it.
    // Enqueue the report detail once, keeping completed jobs and backoff intact.
    const auto missingDetails=db.all("SELECT p.source_url,h.product,h.product_version FROM appdb_pending_codes p "
        "JOIN compatibility_hints h USING(source_url) JOIN appdb_review_evidence e USING(source_url) "
        "WHERE e.active=1 AND e.kind='missing_detail' AND EXISTS(SELECT 1 FROM appdb_sync_state WHERE id=1)");
    for (const auto &item : missingDetails) {
        const auto row=item.toObject();
        const QUrlQuery query(QUrl(value(row,"source_url")));
        const auto test=query.queryItemValue("iTestingId").toLongLong();
        const auto version=query.queryItemValue("iId").toLongLong();
        if (test>0 && version>0)
            db.query("INSERT INTO appdb_sync_queue(kind,object_id,version_id,product,product_version) "
                     "VALUES('report',?,?,?,?) ON CONFLICT DO NOTHING",{test,version,value(row,"product"),value(row,"product_version")});
    }
    result["open_evidence"]=db.all("SELECT kind,count(*) AS items,count(DISTINCT source_url) AS reports FROM appdb_review_evidence "
                                   "WHERE active=1 GROUP BY kind ORDER BY kind");
    db.query("DROP TABLE appdb_pending_codes");
    return result;
}

QJsonObject importAppDb(const Paths &paths,const QString &file)
{
    constexpr qint64 limit=64*1024*1024;
    const auto bytes=readFile(file,limit+1);
    if (bytes.size()>limit)
        throw Error(QStringLiteral("AppDB 导入文件超过 64 MiB，请分批导入。"));
    const auto bundle=parseJson(bytes).toObject();
    if (bundle["format"]!="exeharbor-winehq-appdb" || bundle["schema_version"]!=1
            || !bundle["reports"].isArray())
        throw Error(QStringLiteral("AppDB 导入文件格式或版本无效。"));
    paths.ensure();
    Database db(paths.database(),":/exeharbor/manager.sql");
    db.query("BEGIN IMMEDIATE");
    const auto result=storeAppDbReports(db,bundle["reports"].toArray(),AppDbReportOrigin::Import);
    db.audit("appdb.import",{},result);
    db.query("COMMIT");
    return result;
}

QJsonObject matchAppDb(const Paths &paths,const QString &sample,const QString &wine)
{
    auto result=sampleIdentity(paths,sample,wine);
    Database db(paths.database(),{},true);
    result["reports"]=db.all(
        "SELECT source_url,product,product_version,rating,arch,wine_version,win_version "
        "FROM compatibility_hints WHERE sha256=? ORDER BY source_url",{result["sha256"].toString()});
    result["exact"]=db.all(
        "SELECT source_url,product,product_version,rating,win_version,runtime_verbs "
        "FROM compatibility_hints WHERE sha256=? AND arch=? AND wine_version=? "
        "AND coalesce(json_extract(metadata_json,'$.reported_wine_version'),wine_version)=wine_version "
        "AND instr(source_url,'&iTestingId=')>0 AND json_type(metadata_json,'$.artifact_url')='text' "
        "AND win_version IN ('win7','win10') ORDER BY source_url",
        {result["sha256"].toString(),result["arch"].toString(),wine});
    return result;
}

QJsonObject exportAppDb(const Paths &paths,const QString &file,bool overwrite)
{
    if (!overwrite && QFileInfo::exists(file))
        throw Error(QStringLiteral("AppDB 快照已存在。"));
    QTemporaryDir work;
    if (!work.isValid())
        throw Error(QStringLiteral("无法创建 AppDB 快照临时目录。"));
    const auto snapshotPath=work.filePath("appdb.sqlite3");
    Database source(paths.database(),{},true);
    const auto allowed=allowedRuntimes();
    int count=0;
    {
        Database target(snapshotPath,":/exeharbor/appdb-snapshot.sql");
        target.query("BEGIN IMMEDIATE");
        target.query("CREATE VIEW appdb_report_codes AS WITH report_fields AS "
                     "(SELECT source_url,installs,runs,used_workaround FROM compatibility_hints) "+reportCodeSelect());
        auto rows=source.query(
            "SELECT source_url,product,product_version,rating,sha256,arch,wine_version,win_version,runtime_verbs,"
            "json_extract(metadata_json,'$.reported_wine_version'),json_extract(metadata_json,'$.tested_at'),"
            "json_extract(metadata_json,'$.installs'),json_extract(metadata_json,'$.runs'),"
            "json_extract(metadata_json,'$.used_workaround'),json_extract(metadata_json,'$.artifact_url'),"
            "json_extract(metadata_json,'$.runtime_candidates'),json_extract(metadata_json,'$.windows_candidate') "
            "FROM compatibility_hints ORDER BY source_url");
        while (rows.next()) {
            QVariantList fields;
            for (int column=0;column<15;++column)
                fields.append(rows.value(column));
            if (!publicArtifactUrl(fields.last().toString()))
                fields.last()=QVariant{};
            QStringList candidates;
            if (!rows.value(15).isNull()) {
                for (const auto &candidate : strings(parseJson(rows.value(15).toByteArray()).toArray()))
                    if (allowed.contains(candidate) && !candidates.contains(candidate))
                        candidates.append(candidate);
            }
            fields.append(compact(jsonArray(candidates)));
            const auto windows=rows.value(16).toString();
            fields.append(windows=="win7" || windows=="win10"?windows:QString{});
            target.query("INSERT INTO compatibility_hints VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",fields);
            ++count;
        }
        target.query("COMMIT");
        target.query("PRAGMA wal_checkpoint(TRUNCATE)");
        target.query("PRAGMA journal_mode=DELETE");
    }
    makeDirectory(QFileInfo(file).absolutePath());
    QFile snapshot(snapshotPath);
    QSaveFile output(file);
    if (!snapshot.open(QIODevice::ReadOnly) || !output.open(QIODevice::WriteOnly))
        throw Error(QStringLiteral("无法保存 AppDB 快照。"));
    while (!snapshot.atEnd()) {
        const auto block=snapshot.read(65536);
        if (block.isEmpty() || output.write(block)!=block.size())
            throw Error(QStringLiteral("写入 AppDB 快照失败。"));
    }
    if (!output.commit())
        throw Error(QStringLiteral("无法提交 AppDB 快照。"));
    return {{"reports",count}};
}

QJsonObject bindAppDb(const Paths &paths,const QString &sample,const QString &wine,const QString &review)
{
    const auto evidence=readObject(review);
    const auto url=sourceUrl(evidence);
    const auto artifact=value(evidence,"artifact_url");
    const auto identity=sampleIdentity(paths,sample,wine);
    const auto sha=value(identity,"sha256");
    const auto arch=value(identity,"arch");
    const auto windows=value(evidence,"win_version");
    if (!url.contains("&iTestingId=") || !publicArtifactUrl(artifact) || !isSha(sha)
            || value(evidence,"sha256").toLower()!=sha
            || !QStringList{"x86","x64","arm","arm64","armv7"}.contains(arch)
            || value(evidence,"arch")!=arch || wine.isEmpty() || value(evidence,"wine_version")!=wine
            || (windows!="win7" && windows!="win10"))
        throw Error(QStringLiteral("绑定需要具体报告、公开制品地址和一致的安装包摘要、架构与当前 Wine。"));
    Database db(paths.database(),":/exeharbor/manager.sql");
    db.query("BEGIN IMMEDIATE");
    auto report=db.one("SELECT * FROM compatibility_hints WHERE source_url=?",{url});
    if (report.isEmpty())
        throw Error(QStringLiteral("本机库中没有该 WineHQ 测试报告。"));
    const auto metadata=parseJson(value(report,"metadata_json").toUtf8()).toObject();
    const auto reportedWine=value(metadata,"reported_wine_version");
    if ((reportedWine.isEmpty()?value(report,"wine_version"):reportedWine)!=wine
            || (!value(report,"sha256").isEmpty() && value(report,"sha256")!=sha))
        throw Error(QStringLiteral("报告的原始 Wine 版本或已有安装包绑定与此次复核不一致。"));
    report["sha256"]=sha;
    report["arch"]=arch;
    report["wine_version"]=wine;
    report["reported_wine_version"]=wine;
    report["win_version"]=windows;
    report["artifact_url"]=artifact;
    report["runtime_verbs"]=evidence["runtime_verbs"];
    storeAppDbReports(db,{report},AppDbReportOrigin::Import);
    db.audit("appdb.bind",url,{{"sha256",sha},{"arch",arch},{"wine_version",wine},{"artifact_url",artifact}});
    db.query("COMMIT");
    return matchAppDb(paths,sample,wine);
}

QJsonObject storeAppDbReports(Database &db,const QJsonArray &reports,AppDbReportOrigin origin)
{
    const QStringList ratings{"bronze","silver","gold","platinum"};
    const auto allowed=allowedRuntimes();
    int imported=0,filtered=0;
    const bool catalog=origin==AppDbReportOrigin::Catalog;
    const QString update=catalog
        ? QStringLiteral("rating=excluded.rating,wine_version=CASE WHEN compatibility_hints.sha256='' "
            "THEN excluded.wine_version ELSE compatibility_hints.wine_version END,"
            "notes=CASE WHEN compatibility_hints.notes='' THEN excluded.notes ELSE compatibility_hints.notes END,"
            "metadata_json=json_patch(compatibility_hints.metadata_json,excluded.metadata_json),imported_at=excluded.imported_at")
        : QStringLiteral("product=excluded.product,product_version=excluded.product_version,rating=excluded.rating,"
            "sha256=coalesce(nullif(excluded.sha256,''),compatibility_hints.sha256),"
            "arch=CASE WHEN excluded.sha256='' THEN compatibility_hints.arch ELSE excluded.arch END,"
            "wine_version=CASE WHEN excluded.sha256='' AND compatibility_hints.sha256<>'' "
            "THEN compatibility_hints.wine_version ELSE excluded.wine_version END,"
            "win_version=CASE WHEN excluded.sha256='' THEN compatibility_hints.win_version ELSE excluded.win_version END,"
            "runtime_verbs=CASE WHEN excluded.sha256='' THEN compatibility_hints.runtime_verbs ELSE excluded.runtime_verbs END,"
            "notes=coalesce(nullif(excluded.notes,''),compatibility_hints.notes),"
            "metadata_json=json_patch(compatibility_hints.metadata_json,excluded.metadata_json),imported_at=excluded.imported_at");
    for (const auto &item : reports) {
        const auto report=item.toObject();
        const auto url=sourceUrl(report);
        const auto rating=value(report,"rating").trimmed().toLower();
        if (rating.isEmpty() || rating=="garbage" || rating=="unrated" || rating=="untested") {
            db.query("DELETE FROM compatibility_hints WHERE source_url=?",{url});
            ++filtered;
            continue;
        }
        const auto product=value(report,"product").trimmed();
        const auto hash=value(report,"sha256").toLower();
        if (!ratings.contains(rating) || product.isEmpty() || product.size()>256
                || (!hash.isEmpty() && !isSha(hash)))
            throw Error(QStringLiteral("AppDB 报告的评级、应用名或安装包摘要无效。"));
        QStringList verbs;
        for (const auto &verb : strings(report["runtime_verbs"].toArray()))
            if (allowed.contains(verb) && !verbs.contains(verb))
                verbs.append(verb);
        verbs.sort();
        if (verbs.contains("wine-mono") && verbs.contains("dotnet48"))
            verbs.clear();
        const auto windows=value(report,"win_version");
        const auto arch=value(report,"arch");
        const auto archValue=QStringList{"x86","x64","arm","arm64","armv7"}.contains(arch)?arch:QString{};
        QJsonObject metadata;
        for (const auto *key : {"publisher","distribution","tested_at","installs","runs","used_workaround",
                                "source_workaround","windows_candidate","reported_wine_version"})
            if (report[key].isString())
                metadata[key]=value(report,key).left(QString(key)=="source_workaround"?4000:256);
        if (catalog && report["workaround_detail_checked"]==true) {
            metadata["workaround_detail_checked"]=true;
            if (report["source_requires_patched_wine"].isBool())
                metadata["source_requires_patched_wine"]=report["source_requires_patched_wine"];
        }
        if (publicArtifactUrl(value(report,"artifact_url")))
            metadata["artifact_url"]=report["artifact_url"];
        if (report["runtime_candidates"].isArray())
            metadata["runtime_candidates"]=report["runtime_candidates"].toArray();
        db.query("INSERT INTO compatibility_hints(source_url,product,product_version,rating,sha256,arch,wine_version,"
                 "win_version,runtime_verbs,notes,metadata_json,imported_at) "
                 "VALUES(?,?,COALESCE(?,''),?,COALESCE(?,''),COALESCE(?,''),COALESCE(?,''),COALESCE(?,''),?,"
                 "COALESCE(?,''),?,?) "
                 "ON CONFLICT(source_url) DO UPDATE SET "+update,
                 {url,product,value(report,"product_version").left(128),rating,hash,archValue,
                  value(report,"wine_version").left(128),windows=="win7" || windows=="win10"?windows:QString{},
                  compact(QJsonObject{{"verbs",jsonArray(verbs)}}),value(report,"notes").left(4000),
                  compact(metadata),now()});
        // A second import can occur in the same clock tick as the previous classification.
        db.query("UPDATE appdb_report_classifications SET source_imported_at=-1 WHERE source_url=?",{url});
        ++imported;
    }
    return {{"imported",imported},{"filtered",filtered},
        {"total",db.one("SELECT count(*) AS total FROM compatibility_hints")["total"]}};
}

QJsonObject appDbTrialOption(Database &db,const QJsonObject &plan,const QString &wine)
{
    const auto current=value(plan,"win_version");
    const auto installed=runtimeVerbs(plan);
    const auto cache=winetricksCache();
    const auto allowed=allowedRuntimes();
    const auto arch=packageArch(plan,value(plan,"source_exe"));
    if (!isSha(value(plan,"sha256")) || wine.trimmed().isEmpty()
            || !QStringList{"x86","x64","arm","arm64","armv7"}.contains(arch))
        return {};
    auto reports=db.query("SELECT source_url,rating,win_version,runtime_verbs,product,product_version FROM compatibility_hints "
                          "WHERE sha256=? AND arch=? AND wine_version=? AND "
                          "coalesce(json_extract(metadata_json,'$.reported_wine_version'),wine_version)=wine_version "
                          "AND coalesce(json_extract(metadata_json,'$.source_requires_patched_wine'),0)=0 "
                          "AND instr(source_url,'&iTestingId=')>0 AND json_type(metadata_json,'$.artifact_url')='text' "
                          "ORDER BY source_url",
                          {value(plan,"sha256"),arch,wine});
    QJsonObject repair;
    while (reports.next()) {
        const auto windows=reports.value(2).toString();
        if ((windows!="win7" && windows!="win10") || (windows!=current && !(current=="win7" && windows=="win10")))
            continue;
        const auto verbs=strings(parseJson(reports.value(3).toByteArray()).toObject()["verbs"].toArray());
        QStringList missing;
        bool available=true;
        for (const auto &verb : verbs) {
            if (installed.contains(verb))
                continue;
            const QFileInfo folder(cache+'/'+runtimeCacheSubdirectory(verb));
            const bool cached=verb=="wine-mono"?!cachedWineMono(wine).isEmpty()
                : !cache.isEmpty() && !folder.isSymLink() && folder.isDir()
                && !QDir(folder.filePath()).entryList(QDir::Files|QDir::Readable|QDir::NoSymLinks).isEmpty();
            if (!allowed.contains(verb) || !cached) {
                available=false;
                break;
            }
            missing.append(verb);
        }
        if (!available)
            continue;
        const auto runtimes=jsonArray(missing);
        if (!repair.isEmpty()) {
            if (repair["win_version"]!=windows || repair["runtime_verbs"].toArray()!=runtimes)
                return {};
            continue;
        }
        repair={{"source_url",reports.value(0).toString()},{"rating",reports.value(1).toString()},
                {"product",reports.value(4).toString()},{"product_version",reports.value(5).toString()},
                {"wine_version",wine},{"win_version",windows},{"runtime_verbs",runtimes},
                {"reported_codes",reportedCodes(db,reports.value(0).toString())}};
    }
    return repair;
}

QJsonObject compatibilityEvidence(Database &db,const QJsonObject &plan,const QString &planHit,
                                  const QString &wine)
{
    const auto kind=planHit=="sha256" ? "same_binary" : planHit=="signature" ? "import_signature" : "new_analysis";
    QJsonObject result{{"schema_version",1},{"local_fingerprint",QJsonObject{
        {"match",kind},{"reuse_scope",planHit=="sha256" ? "analysis_plan" : planHit=="signature" ? "dependencies" : "none"}}}};
    const auto trial=appDbTrialOption(db,plan,wine);
    if (!trial.isEmpty())
        result["appdb_trial_option"]=trial;

    // Names identify leads only. Keep the source of the name explicit, since files can be renamed.
    const auto fileName=value(plan,"name").trimmed();
    if (fileName.isEmpty() || fileName.size()>256)
        return result;
    static const QRegularExpression namedVersion(
        R"(^(.+?)[ _-]v?(\d+(?:\.\d+){1,4})(?:[ _-](?:x86|x64|arm64|neutral|amd64|setup|installer))*$)",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression catalogName(R"(^\d{4}_[^.]+\.(.+)$)");
    const auto versionMatch=namedVersion.match(fileName);
    const auto product=versionMatch.hasMatch() ? versionMatch.captured(1).trimmed() : fileName;
    const auto version=versionMatch.captured(2);
    QStringList names{product};
    if (const auto catalogMatch=catalogName.match(product); catalogMatch.hasMatch()) {
        auto catalogProduct=catalogMatch.captured(1);
        names.append(catalogProduct);
        names.append(catalogProduct.replace('.', ' '));
    }
    // Fixed-width bindings keep product data out of SQL syntax.
    const auto rows=db.all(
        "SELECT source_url,product_version,rating,arch,"
        "coalesce(json_extract(metadata_json,'$.reported_wine_version'),wine_version) AS reported_wine,"
        "json_extract(metadata_json,'$.runtime_candidates') AS candidates,"
        "json_extract(metadata_json,'$.windows_candidate') AS windows_candidate "
        "FROM compatibility_hints WHERE product COLLATE NOCASE IN (?,?,?) "
        "AND CASE WHEN sha256='' THEN 1 ELSE sha256=? END "
        "AND source_url<>coalesce(?,'') AND instr(source_url,'&iTestingId=')>0 "
        "ORDER BY (product_version<>'' AND product_version COLLATE NOCASE=?) DESC,(reported_wine=?) DESC,"
        "(arch=?) DESC,imported_at DESC,source_url LIMIT 5",
        {names.value(0),names.value(1),names.value(2),value(plan,"sha256"),value(trial,"source_url"),
         version,wine,value(plan,"arch")});
    QJsonArray leads;
    const auto allowed=allowedRuntimes();
    static const QRegularExpression wineLabel(R"(^wine-[0-9][a-zA-Z0-9.+_~-]{0,79}$)");
    for (const auto &item : rows) {
        const auto row=item.toObject();
        const auto source=value(row,"source_url");
        QJsonArray runtimes;
        for (const auto &verb : strings(QJsonDocument::fromJson(value(row,"candidates").toUtf8()).array()))
            if (allowed.contains(verb) && !runtimes.contains(verb) && runtimes.size()<8)
                runtimes.append(verb);
        const auto reportedWine=value(row,"reported_wine");
        const auto windows=value(row,"windows_candidate");
        const auto reportedArch=value(row,"arch");
        leads.append(QJsonObject{{"source_url",source},{"match","package_filename"},
            {"reuse_scope","investigate_only"},{"rating",row["rating"]},
            {"version_matches_filename",!version.isEmpty() && version.compare(value(row,"product_version"),Qt::CaseInsensitive)==0},
            {"reported_wine",wineLabel.match(reportedWine).hasMatch() ? QJsonValue(reportedWine) : QJsonValue::Null},
            {"reported_arch",QStringList{"x86","x64","arm","arm64","armv7"}.contains(reportedArch)
                ? QJsonValue(reportedArch) : QJsonValue::Null},
            {"windows_candidate",windows=="win7" || windows=="win10" ? QJsonValue(windows) : QJsonValue::Null},
            {"runtime_candidates",runtimes},{"reported_codes",reportedCodes(db,source)}});
    }
    result["appdb_leads"]=leads;
    return result;
}

}
