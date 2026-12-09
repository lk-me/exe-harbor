#include "appdbsync.h"
#include "appdb.h"
#include "analysis.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QLocale>
#include <QRegularExpression>
#include <QThread>
#include <QUrlQuery>
#include <algorithm>
#include <libxml/HTMLparser.h>
#include <libxml/xpath.h>
#include <memory>

namespace ExeHarbor {
namespace {

constexpr auto Host="appdb.winehq.org";
constexpr auto Origin="https://appdb.winehq.org/objectManager.php";
constexpr int PageSize=200;
constexpr int RefreshSeconds=7*24*60*60;
constexpr int RequestDelayMs=2500;
constexpr int RunBudgetMs=8*60*1000;

struct Job {
    QString kind;
    qint64 id;
    qint64 version=0;
    QString product;
    QString productVersion;
    int expectedReports=-1;
};

struct PageResult {
    QList<Job> jobs;
    QJsonArray reports;
    qint64 sourcePages=0;
    int observedReports=-1;
};

class HtmlPage {
public:
    explicit HtmlPage(const QByteArray &html)
        : document(htmlReadMemory(html.constData(),int(html.size()),Origin,"UTF-8",
            HTML_PARSE_NONET|HTML_PARSE_NOERROR|HTML_PARSE_NOWARNING),xmlFreeDoc),
          context(document?xmlXPathNewContext(document.get()):nullptr,xmlXPathFreeContext)
    {
        if (!context)
            throw Error(QStringLiteral("AppDB 返回了无法解析的网页。"));
        const auto titles=select("//title");
        if (titles.isEmpty() || !content(titles.first()).startsWith("WineHQ")
                || !select("//*[@id='challenge-form' or @id='anubis_challenge']").isEmpty())
            throw Error(QStringLiteral("AppDB 返回了访问保护或非目录页面。"));
    }

    QList<xmlNodePtr> select(const char *expression,xmlNodePtr node=nullptr) const
    {
        context->node=node?node:xmlDocGetRootElement(document.get());
        const std::unique_ptr<xmlXPathObject,decltype(&xmlXPathFreeObject)> result(
            xmlXPathEvalExpression(reinterpret_cast<const xmlChar *>(expression),context.get()),xmlXPathFreeObject);
        QList<xmlNodePtr> nodes;
        if (result && result->nodesetval)
            for (int index=0;index<result->nodesetval->nodeNr;++index)
                nodes.append(result->nodesetval->nodeTab[index]);
        return nodes;
    }

    static QString content(xmlNodePtr node)
    {
        const auto raw=xmlNodeGetContent(node);
        const auto text=QString::fromUtf8(reinterpret_cast<const char *>(raw)).simplified();
        xmlFree(raw);
        return text;
    }

    static QUrl link(xmlNodePtr node,const char *key = "href")
    {
        const auto raw=xmlGetProp(node,reinterpret_cast<const xmlChar *>(key));
        const QUrl url(QString::fromUtf8(reinterpret_cast<const char *>(raw)));
        xmlFree(raw);
        const auto resolved=QUrl(Origin).resolved(url);
        if (!url.isValid() || resolved.scheme()!="https" || resolved.host()!=Host
                || resolved.path()!="/objectManager.php" || resolved.port(-1)!=-1 || !resolved.userInfo().isEmpty())
            return {};
        return resolved;
    }

private:
    std::unique_ptr<xmlDoc,decltype(&xmlFreeDoc)> document;
    std::unique_ptr<xmlXPathContext,decltype(&xmlXPathFreeContext)> context;
};

qint64 idValue(const QUrlQuery &query,const QString &key)
{
    const auto text=query.queryItemValue(key);
    static const QRegularExpression id(QStringLiteral("\\A[1-9][0-9]{0,11}\\z"));
    return id.match(text).hasMatch()?text.toLongLong():0;
}

QUrl jobUrl(const Job &job,bool fullHistory=false)
{
    QUrl url(Origin);
    QUrlQuery query;
    if (job.kind=="list") {
        query.addQueryItem("bIsQueue","false");
        query.addQueryItem("bIsRejected","false");
        query.addQueryItem("sClass","application");
        query.addQueryItem("sTitle","Browse Applications");
        query.addQueryItem("iItemsPerPage",QString::number(PageSize));
        query.addQueryItem("iPage",QString::number(job.id));
        query.addQueryItem("sOrderBy","appId");
        query.addQueryItem("bAscending","true");
    } else {
        query.addQueryItem("sClass",job.kind=="application"?"application":"version");
        query.addQueryItem("iId",QString::number(job.kind=="report"?job.version:job.id));
        if (job.kind=="report")
            query.addQueryItem("iTestingId",QString::number(job.id));
        if (job.kind=="version" || (job.kind=="report" && fullHistory))
            query.addQueryItem("bShowAll","true");
    }
    url.setQuery(query);
    return url;
}

QString detail(const HtmlPage &page,const QString &label)
{
    for (const auto row : page.select("//table//tr[td[2]]")) {
        const auto cells=page.select("./td",row);
        if (HtmlPage::content(cells.first()).compare(label,Qt::CaseInsensitive)==0)
            return HtmlPage::content(cells.at(1));
    }
    return {};
}

int expectedReports(const HtmlPage &page,xmlNodePtr anchor)
{
    const auto headings=page.select("ancestor::table[1]/thead/tr/*[self::td or self::th]",anchor);
    const auto cells=page.select("ancestor::tr[1]/td",anchor);
    for (qsizetype index=0;index<qMin(headings.size(),cells.size());++index) {
        if (HtmlPage::content(headings[index]).compare("Test results",Qt::CaseInsensitive)!=0)
            continue;
        bool valid=false;
        const auto count=HtmlPage::content(cells[index]).toInt(&valid);
        return valid && count>=0?count:-1;
    }
    return -1;
}

QString reportSection(const HtmlPage &page,const QString &name)
{
    for (const auto heading : page.select("//p[b or strong]")) {
        if (HtmlPage::content(heading)!=name)
            continue;
        if (name=="Additional Comments" && page.select(
                "preceding-sibling::p[b or strong][normalize-space(.)='Workarounds']",heading).isEmpty())
            continue;
        QStringList lines;
        for (auto node=heading->next;node;node=node->next) {
            if (node->type!=XML_ELEMENT_NODE)
                continue;
            if (!page.select("./b|./strong",node).isEmpty()) {
                const QString key=HtmlPage::content(node);
                if (QStringList{"What was not tested","Hardware tested","Additional Comments","What works",
                                "What does not"}.contains(key))
                    break;
            }
            const auto text=HtmlPage::content(node);
            if (!text.isEmpty())
                lines.append(text);
        }
        return lines.join(' ').left(4000);
    }
    return {};
}

void addWorkaround(QJsonObject &report,const HtmlPage &page)
{
    const auto description=reportSection(page,QStringLiteral("Workarounds"));
    static const QRegularExpression patchedWine(QStringLiteral(
        R"rx((?:^|[.!?:]|\b[0-9]{1,2}[.)])\s*(?:compile\s*(?:and|&)\s*install\s+patched\s+Wine|patch\s*(?:and|&)\s*(?:compile|build)\s+Wine)\b)rx"),
        QRegularExpression::CaseInsensitiveOption);
    report["workaround_detail_checked"]=true;
    report["source_requires_patched_wine"]=patchedWine.match(reportSection(page,QStringLiteral("Additional Comments"))).hasMatch();
    report["source_workaround"]=description;
    report["runtime_candidates"]=QJsonArray{};
    report["windows_candidate"]=QStringLiteral("");
    if (description.isEmpty())
        return;
    QStringList candidates;
    for (const auto &verb : allowedRuntimes()) {
        const QRegularExpression mention(QStringLiteral("(?<![\\w.-])%1(?![\\w.-])").arg(QRegularExpression::escape(verb)),
                                         QRegularExpression::CaseInsensitiveOption);
        if (mention.match(description).hasMatch())
            candidates.append(verb);
    }
    candidates.sort();
    report["runtime_candidates"]=jsonArray(candidates);
    static const QRegularExpression version(QStringLiteral("\\b(?:Windows\\s*|win)(7|10)\\b"),
                                            QRegularExpression::CaseInsensitiveOption);
    QSet<QString> windows;
    auto matches=version.globalMatch(description);
    while (matches.hasNext())
        windows.insert("win"+matches.next().captured(1));
    if (windows.size()==1)
        report["windows_candidate"]=*windows.begin();
}

PageResult parsePage(const Job &job,const QByteArray &html)
{
    static const QStringList eligible{"bronze","silver","gold","platinum"};
    const HtmlPage page(html);
    PageResult result;
    if (job.kind=="list" || job.kind=="application") {
        const auto kind=job.kind=="list"?QStringLiteral("application"):QStringLiteral("version");
        for (const auto anchor : page.select("//table[contains(@class,'whq-table')]//td//a[@href]")) {
            const QUrlQuery link(HtmlPage::link(anchor));
            const auto id=idValue(link,"iId");
            const auto name=HtmlPage::content(anchor).left(250);
            if (link.queryItemValue("sClass")==kind && id && !name.isEmpty())
                result.jobs.append(kind=="application"?Job{kind,id,0,name,{}}
                    :Job{kind,id,0,job.product,name,expectedReports(page,anchor)});
        }
        if (job.kind=="application") {
            if (result.jobs.isEmpty() && page.select("//table[contains(@class,'whq-table')]").isEmpty())
                throw Error(QStringLiteral("AppDB 应用页缺少可核对的版本信息。"));
            return result;
        }
        static const QRegularExpression pagination(QStringLiteral("\\bPage\\s+(\\d+)\\s+of\\s+(\\d+)\\b"));
        for (const auto node : page.select("//div[contains(@class,'text-center')]")) {
            const auto pageNumber=pagination.match(HtmlPage::content(node));
            if (!pageNumber.hasMatch())
                continue;
            const auto current=pageNumber.captured(1).toLongLong();
            const auto total=pageNumber.captured(2).toLongLong();
            if (current!=job.id || total<current || total>100000 || result.jobs.isEmpty())
                break;
            if (current<total)
                result.jobs.append({"list",current+1});
            result.sourcePages=total;
            return result;
        }
        throw Error(QStringLiteral("AppDB 应用列表缺少可核对的分页或条目。"));
    }

    const QString productVersion=job.productVersion.isEmpty()?detail(page,"Version"):job.productVersion;
    const auto versionId=job.kind=="report"?job.version:job.id;
    bool foundTable=false,foundReport=false;
    QSet<qint64> observed;
    for (const auto table : page.select("//table[contains(@class,'whq-table')]")) {
        const auto headings=page.select("./thead/tr/*[self::td or self::th]",table);
        QStringList labels;
        for (const auto heading : headings)
            labels.append(HtmlPage::content(heading).toLower());
        const auto system=labels.indexOf("operating system");
        const auto date=labels.indexOf("test date");
        const auto wine=labels.indexOf("wine version");
        const auto installs=labels.indexOf("installs?");
        const auto runs=labels.indexOf("runs?");
        const auto used=labels.indexOf("usedworkaround?")>=0
            ?labels.indexOf("usedworkaround?"):labels.indexOf("used workaround?");
        const auto grade=labels.indexOf("rating");
        if (std::min({system,date,wine,installs,runs,used,grade})<0)
            continue;
        const auto lastRequiredColumn=std::max({system,date,wine,installs,runs,used,grade});
        foundTable=true;
        for (const auto row : page.select(".//tr[@data-donav]",table)) {
            const auto cells=page.select("./td",row);
            if (cells.size()<=lastRequiredColumn)
                continue;
            const QUrlQuery link(HtmlPage::link(row,"data-donav"));
            const auto testId=idValue(link,"iTestingId");
            if (!testId || link.queryItemValue("sClass")!="version" || idValue(link,"iId")!=versionId
                    || (job.kind=="report" && testId!=job.id) || observed.contains(testId))
                continue;
            observed.insert(testId);
            const auto rating=HtmlPage::content(cells[grade]).toLower();
            if (!eligible.contains(rating) && rating!="garbage")
                continue;
            foundReport=true;
            const auto rawDate=HtmlPage::content(cells[date]);
            const auto parsedDate=QLocale::c().toDate(rawDate,"MMM d yyyy");
            const auto wineRelease=HtmlPage::content(cells[wine]);
            const auto reportedWine=wineRelease.isEmpty() || wineRelease.startsWith("wine-")?wineRelease:"wine-"+wineRelease;
            const auto workaroundFlag=HtmlPage::content(cells[used]).trimmed().toLower();
            const bool hasWorkaround=workaroundFlag=="yes";
            const Job reportJob{"report",testId,versionId,job.product,productVersion};
            QJsonObject report{{"source_url",jobUrl(reportJob).toString()},{"product",job.product},
                {"product_version",productVersion},{"rating",rating},{"distribution",HtmlPage::content(cells[system])},
                {"tested_at",parsedDate.isValid()?parsedDate.toString(Qt::ISODate):rawDate},
                {"wine_version",reportedWine},{"reported_wine_version",reportedWine},
                {"installs",HtmlPage::content(cells[installs])},{"runs",HtmlPage::content(cells[runs])},
                {"used_workaround",workaroundFlag.left(256)}};
            if (job.kind=="report") {
                if (HtmlPage::content(cells.first())!="Current")
                    throw Error(QStringLiteral("AppDB 没有选中请求的测试报告。"));
                addWorkaround(report,page);
            } else if (hasWorkaround && eligible.contains(rating)) {
                result.jobs.append(reportJob);
            }
            result.reports.append(report);
        }
    }
    if (job.kind=="report") {
        if (!foundReport)
            throw Error(QStringLiteral("AppDB 测试报告缺少可核对的编号。"));
        return result;
    }
    if ((!foundTable && !page.select("//tr[contains(@data-donav,'iTestingId=')]").isEmpty())
            || (job.expectedReports>0 && observed.isEmpty()))
        throw Error(QStringLiteral("AppDB 测试报告表的栏位无法核对。"));
    result.observedReports=observed.size();
    const auto aggregate=detail(page,"Latest Rating:").toLower();
    if (result.reports.isEmpty() && eligible.contains(aggregate)) {
        const auto wineRelease=detail(page,"Latest Wine Version Tested:");
        result.reports.append(QJsonObject{{"source_url",jobUrl(job).toString()},{"product",job.product},
            {"product_version",productVersion},{"rating",aggregate},
            {"wine_version",wineRelease.isEmpty() || wineRelease.startsWith("wine-")?wineRelease:"wine-"+wineRelease}});
    }
    if (!foundTable && result.reports.isEmpty() && detail(page,"Version:").isEmpty() && detail(page,"Version").isEmpty())
        throw Error(QStringLiteral("AppDB 版本页缺少评级或可核对的版本信息。"));
    return result;
}

void enqueue(Database &db,const Job &job)
{
    db.query("INSERT INTO appdb_sync_queue(kind,object_id,version_id,product,product_version,expected_reports) "
             "VALUES(?,?,?,COALESCE(?,''),COALESCE(?,''),?) ON CONFLICT DO NOTHING",
             {job.kind,job.id,job.version,job.product,job.productVersion,job.expectedReports});
}

QJsonObject syncStatus(Database &db)
{
    auto state=db.one("SELECT started_at,completed_at,not_before,last_run,last_run_json,source_pages FROM appdb_sync_state WHERE id=1");
    const auto latest=state.take("last_run_json").toString();
    if (!latest.isEmpty())
        state["last_round"]=parseJson(latest.toUtf8());
    QJsonObject queue;
    for (const auto &item : db.all("SELECT kind,count(*) AS total,sum(done) AS completed,"
                                  "sum(CASE WHEN done=0 AND attempts>0 THEN 1 ELSE 0 END) AS retrying "
                                  "FROM appdb_sync_queue GROUP BY kind")) {
        auto row=item.toObject();
        const auto key=row.take("kind").toString();
        queue[key]=row;
    }
    state["queue"]=queue;
    state["reports"]=db.one("SELECT count(*) AS total FROM compatibility_hints")["total"];
    state["ratings"]=db.all("SELECT rating,count(*) AS total FROM compatibility_hints GROUP BY rating ORDER BY rating");
    state["verified_bindings"]=db.one("SELECT count(*) AS total FROM compatibility_hints WHERE sha256<>'' "
                                     "AND arch<>'' AND wine_version<>'' AND win_version<>'' "
                                     "AND instr(source_url,'&iTestingId=')>0 AND json_type(metadata_json,'$.artifact_url')='text' "
                                     "AND coalesce(json_extract(metadata_json,'$.reported_wine_version'),wine_version)=wine_version")["total"];
    state["report_coverage"]=db.one("SELECT coalesce(sum(expected_reports),0) AS declared,"
                                   "coalesce(sum(observed_reports),0) AS read,"
                                   "count(CASE WHEN observed_reports<expected_reports THEN 1 END) AS version_gaps "
                                   "FROM appdb_sync_queue WHERE kind='version' AND observed_reports>=0 AND expected_reports>=0");
    state["recent_errors"]=db.all("SELECT kind,object_id,version_id,attempts,next_at,last_error FROM appdb_sync_queue "
                                  "WHERE done=0 AND attempts>0 ORDER BY next_at DESC LIMIT 8");
    return state;
}

void defer(Database &db,const Job &job,int attempts,const QString &message,int retryAfter=0,bool global=false)
{
    const int backoff=qMin(12*60*60,300*(1<<qMin(attempts,7)));
    const auto retryAt=now()+qMax(backoff,retryAfter);
    db.query("UPDATE appdb_sync_queue SET attempts=attempts+1,next_at=?,last_error=? "
             "WHERE kind=? AND object_id=? AND version_id=?",{retryAt,message,job.kind,job.id,job.version});
    if (global)
        db.query("UPDATE appdb_sync_state SET not_before=? WHERE id=1",{retryAt});
}

int retryDelay(const HttpReply &reply)
{
    const auto header=reply.headers.value("retry-after");
    bool valid=false;
    const auto seconds=header.toLongLong(&valid);
    if (valid)
        return int(qBound(0LL,seconds,qint64(RefreshSeconds)));
    const auto date=QDateTime::fromString(QString::fromLatin1(header),Qt::RFC2822Date);
    return date.isValid()?int(qBound(0LL,QDateTime::currentDateTimeUtc().secsTo(date),qint64(RefreshSeconds))):0;
}

}

QJsonObject appDbSyncStatus(const Paths &paths)
{
    paths.ensure();
    Database db(paths.database(),":/exeharbor/manager.sql");
    return syncStatus(db);
}

QJsonObject syncAppDb(const Paths &paths,int limit,const AppDbFetcher &fetch)
{
    paths.ensure();
    FileLock lock(paths.root+"/locks/appdb-sync.lock",false);
    Database db(paths.database(),":/exeharbor/manager.sql");
    const auto time=now();
    db.query("BEGIN IMMEDIATE");
    db.query("INSERT INTO appdb_sync_state(id,started_at) VALUES(1,?) ON CONFLICT DO NOTHING",{time});
    const auto state=db.one("SELECT completed_at,not_before FROM appdb_sync_state WHERE id=1");
    const auto completed=state["completed_at"].toDouble();
    if (completed>0 && completed+RefreshSeconds<=time) {
        db.query("DELETE FROM appdb_sync_queue");
        db.query("UPDATE appdb_sync_state SET started_at=?,completed_at=0,not_before=0,source_pages=0 WHERE id=1",{time});
        enqueue(db,{"list",1});
    } else if (completed==0) {
        enqueue(db,{"list",1});
    }
    db.query("COMMIT");

    QElapsedTimer timer;
    timer.start();
    int requests=0,completedJobs=0,imported=0,filtered=0,deferred=0,transportFailures=0;
    while (requests<limit && timer.elapsed()<RunBudgetMs
            && db.one("SELECT not_before FROM appdb_sync_state WHERE id=1")["not_before"].toDouble()<=now()) {
        const auto row=db.one("SELECT * FROM appdb_sync_queue WHERE done=0 AND next_at<=? "
                              "ORDER BY CASE WHEN kind='list' AND ? THEN -1 WHEN kind='report' AND ? THEN -1 WHEN kind='version' THEN 0 "
                              "WHEN kind='application' THEN 1 WHEN kind='list' THEN 2 ELSE 3 END,"
                              "object_id LIMIT 1",{now(),requests==0,requests==1});
        if (row.isEmpty())
            break;
        const Job job{value(row,"kind"),row["object_id"].toInteger(),row["version_id"].toInteger(),
                      value(row,"product"),value(row,"product_version"),row["expected_reports"].toInt(-1)};
        if (requests && !fetch)
            QThread::msleep(RequestDelayMs);
        ++requests;
        HttpReply reply;
        try {
            const auto requestUrl=jobUrl(job,true);
            reply=fetch?fetch(requestUrl):http(requestUrl,"GET",{},
                {{"Accept","text/html"},{"User-Agent","ExeHarbor-AppDB/1.0 (+https://github.com/lk-me/exe-harbor)"}},
                job.expectedReports>100?180000:65000,10*1024*1024);
        } catch (const Error &) {
            ++deferred;
            const bool offline=++transportFailures>=2;
            defer(db,job,row["attempts"].toInt(),QStringLiteral("AppDB 连接超时或传输失败。"),0,offline);
            if (offline)
                break;
            continue;
        }
        transportFailures=0;
        if (reply.status!=200 || !reply.headers.value("content-type").toLower().startsWith("text/html")) {
            ++deferred;
            const bool restricted=reply.status!=404;
            defer(db,job,row["attempts"].toInt(),QStringLiteral("AppDB 返回 HTTP %1 或非 HTML 响应。").arg(reply.status),
                  retryDelay(reply),restricted);
            if (restricted)
                break;
            continue;
        }
        PageResult page;
        try {
            page=parsePage(job,reply.body);
        } catch (const Error &error) {
            ++deferred;
            const auto message=QString::fromUtf8(error.what());
            const bool restricted=message.contains(QStringLiteral("访问保护"));
            defer(db,job,row["attempts"].toInt(),message,0,restricted);
            if (restricted)
                break;
            continue;
        }
        db.query("BEGIN IMMEDIATE");
        for (const auto &child : page.jobs)
            enqueue(db,child);
        if (page.sourcePages>0)
            db.query("UPDATE appdb_sync_state SET source_pages=? WHERE id=1",{page.sourcePages});
        const auto saved=storeAppDbReports(db,page.reports,AppDbReportOrigin::Catalog);
        imported+=saved["imported"].toInt();
        filtered+=saved["filtered"].toInt();
        const bool gap=job.kind=="version" && job.expectedReports>=0 && page.observedReports<job.expectedReports;
        db.query("UPDATE appdb_sync_queue SET done=?,observed_reports=?,last_error='' "
                 "WHERE kind=? AND object_id=? AND version_id=?",{!gap,page.observedReports,job.kind,job.id,job.version});
        if (gap) {
            ++deferred;
            defer(db,job,row["attempts"].toInt(),QStringLiteral("公开测试报告少于目录声明数量，等待复核。"));
        } else {
            ++completedJobs;
        }
        db.query("COMMIT");
    }
    if (db.one("SELECT 1 FROM appdb_sync_queue WHERE done=0 LIMIT 1").isEmpty())
        db.query("UPDATE appdb_sync_state SET completed_at=? WHERE id=1 AND completed_at=0",{now()});
    db.query("BEGIN IMMEDIATE");
    const auto classification=classifyAppDbReports(db);
    const QJsonObject round{{"classification",classification},{"requests",requests},{"processed",completedJobs},{"imported",imported},
        {"filtered",filtered},{"deferred",deferred}};
    db.query("UPDATE appdb_sync_state SET last_run=?,last_run_json=? WHERE id=1",{now(),compact(round)});
    const auto status=syncStatus(db);
    if (requests)
        db.audit("appdb.sync","winehq",{{"round",round},{"queue",status["queue"]},{"reports",status["reports"]},
                                       {"source_pages",status["source_pages"]},{"coverage",status["report_coverage"]},
                                       {"recent_errors",status["recent_errors"]}},deferred?"partial":"ok");
    db.query("COMMIT");
    return status;
}

}
