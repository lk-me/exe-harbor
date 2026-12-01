#include "appdb.h"
#include "analysis.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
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
            "sha256=excluded.sha256,arch=excluded.arch,wine_version=excluded.wine_version,"
            "win_version=excluded.win_version,runtime_verbs=excluded.runtime_verbs,notes=excluded.notes,"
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
                                "source_workaround","windows_candidate"})
            if (report[key].isString())
                metadata[key]=value(report,key).left(QString(key)=="source_workaround"?4000:256);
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
        ++imported;
    }
    return {{"imported",imported},{"filtered",filtered},
        {"total",db.one("SELECT count(*) AS total FROM compatibility_hints")["total"]}};
}

QJsonObject appDbRepair(Database &db,const QJsonObject &plan,const QString &wine,const QString &reason)
{
    if (!QStringList{"installer_failed","missing_runtime","missing_font_family","installer_framework_missing",
                    "installer_msi_framework_required","no_program_entry","window_timeout","application_exited",
                    "application_error_window","launch_error_log","blank_window"}.contains(reason))
        return {};
    const auto current=value(plan,"win_version");
    const auto installed=runtimeVerbs(plan);
    const auto cache=winetricksCache();
    const auto allowed=allowedRuntimes();
    auto reports=db.query("SELECT source_url,rating,win_version,runtime_verbs FROM compatibility_hints "
                          "WHERE sha256=? AND arch=? AND wine_version=? ORDER BY source_url",
                          {value(plan,"sha256"),value(plan,"arch"),wine});
    QJsonObject repair;
    while (reports.next()) {
        const auto windows=reports.value(2).toString();
        if (windows!=current && !(current=="win7" && windows=="win10"))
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
        if (!available || (missing.isEmpty() && windows==current))
            continue;
        const auto runtimes=jsonArray(missing);
        if (!repair.isEmpty()) {
            if (repair["win_version"]!=windows || repair["runtime_verbs"].toArray()!=runtimes)
                return {};
            continue;
        }
        repair={{"source_url",reports.value(0).toString()},{"rating",reports.value(1).toString()},
                {"win_version",windows},{"runtime_verbs",runtimes}};
    }
    return repair;
}

}
