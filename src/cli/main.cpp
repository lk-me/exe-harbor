#include "analysis.h"
#include "appdb.h"
#include "appdbsync.h"
#include "aiprofile.h"
#include "deb_manifest.h"
#include "attempts.h"
#include "installpipeline.h"
#include "lifecycle.h"
#include "loongarch_runtime.h"
#include "packager.h"
#include "remote.h"
#include "replay.h"
#include "taskstream.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>
#include <QTextStream>
#include <unistd.h>

namespace {

using namespace ExeHarbor;

QByteArray input(qint64 size, bool line = false)
{
    QFile incoming;
    if (!incoming.open(stdin,QIODevice::ReadOnly))
        throw Error(QStringLiteral("无法读取标准输入。"));
    QByteArray data;
    if (line) {
        data=incoming.readLine(size+2);
    } else {
        while (data.size()<=size) {
            const auto chunk=incoming.read(qMin(size+1-data.size(),qint64(16*1024)));
            if (chunk.isEmpty())
                break;
            data.append(chunk);
        }
    }
    if (data.size()>size+(line && data.endsWith('\n') ? 1 : 0))
        throw Error(QStringLiteral("标准输入超过大小限制。"));
    return data;
}

void print(const QJsonValue &result, bool json, const QString &message = {})
{
    QTextStream stream(stdout);
    if (json || message.isEmpty()) {
        const auto document=result.isArray()?QJsonDocument(result.toArray()):QJsonDocument(result.toObject());
        stream << QString::fromUtf8(document.toJson(QJsonDocument::Indented));
    } else {
        stream << message << '\n';
    }
    stream.flush();
}

QString guiPath()
{
    const auto override=qEnvironmentVariable("EXEHARBOR_GUI");
    if (!override.isEmpty())
        return override;
    const QDir path(QCoreApplication::applicationDirPath());
    for (const QString &name : {QStringLiteral("exeharbor"), QStringLiteral("../../../bin/exeharbor")}) {
        const auto executable=path.absoluteFilePath(name);
        if (QFileInfo(executable).isFile() && QFileInfo(executable).isExecutable())
            return QDir::cleanPath(executable);
    }
    return QStandardPaths::findExecutable("exeharbor");
}

QString planSummaryText(const QJsonObject &plan)
{
    QStringList deps;
    for (const auto &item : plan["dependencies"].toArray()) {
        const auto dep=item.toObject();
        deps.append(value(dep,"name")+'['+value(dep,"source")+']');
    }
    QStringList lines{
        bi("应用  %1 (%2)", "App  %1 (%2)").arg(value(plan,"name"),value(plan,"appid")),
        bi("文件  %1", "File  %1").arg(value(plan,"source_exe")),
        QStringLiteral("SHA256  %1").arg(value(plan,"sha256")),
        bi("容器  %1-%2", "Container  %1-%2").arg(value(plan,"win_version"),value(plan,"arch")),
        bi("安装器  %1 / 运行时  %2", "Installer  %1 / Runtime  %2").arg(value(plan,"installer"),value(plan,"framework")),
        bi("静默参数  %1", "Silent Args  %1").arg(value(plan,"silent_args").isEmpty()?bi("无", "None"):value(plan,"silent_args")),
        bi("依赖  %1", "Dependencies  %1").arg(deps.isEmpty()?bi("无", "None"):deps.join(", "))};
    lines.append(strings(plan["notes"].toArray()));
    return lines.join('\n');
}

int number(const QCommandLineParser &parser, const QString &key, int minimum, int maximum)
{
    bool valid=false;
    const auto parsed=parser.value(key).toInt(&valid);
    if (!valid || parsed<minimum || parsed>maximum)
        throw Error(QStringLiteral("参数 --%1 无效。").arg(key),2);
    return parsed;
}

qint64 planId(const QCommandLineParser &parser)
{
    if (!parser.isSet("reviewed-plan"))
        return 0;
    bool valid=false;
    const auto parsed=parser.value("reviewed-plan").toLongLong(&valid);
    if (!valid || parsed<=0)
        throw Error(QStringLiteral("已确认计划编号无效。"),2);
    return parsed;
}

void confirm(const QCommandLineParser &parser, const QString &prompt)
{
    if (parser.isSet("yes"))
        return;
    if (!isatty(STDIN_FILENO))
        throw Error(QStringLiteral("非交互执行请加 --yes。"),3);
    QTextStream(stderr) << prompt << " [y/N] " << flush;
    const auto answer=input(32,true).trimmed().toLower();
    if (answer!="y" && answer!="yes")
        throw Error(QStringLiteral("已取消。"),3);
}

void setupParser(QCommandLineParser &parser)
{
    parser.setApplicationDescription(bi("ExeHarbor 原生 Wine 安装、管理和自托管服务",
                                        "ExeHarbor native Wine installer, container manager, and self-hosted service"));
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addPositionalArgument("command", "analyze, prepare, inspect-dependencies, install, list, run, stop-app, send-to-desktop, set-autostart, uninstall, processes, terminate, stop, "
        "open, key, mime, gui, audit, export-logs, setup-analysis, doctor, analysis-provider, serve-analysis, "
        "remote-artifact, publish-fingerprint, ai-profile, wine-runtime, translation-layer, wine-self-heal, task-stream, export-task, export-data, import-data, "
        "import-appdb, export-appdb, appdb-match, appdb-bind, appdb-sync, appdb-classify, appdb-status, repair-shortcuts, package-deb, inspect-suite, "
        "export-evidence, replay, replay-gate, report-attempts, install-tasks");
    parser.addPositionalArgument("arguments",bi("命令的文件、应用 ID 或其他位置参数。", "File path, app ID, or positional command arguments."),"[arguments...]");
    const QStringList switches{"json","no-rea","offer-remote","force-retry","no-deps","local-dependencies-stdin","retry-offline-stdin",
        "no-run-installer","interactive","force-installer","auto-wizard","accept-installer-license","require-login","preinstall","no-launch","status","exact","purge","all",
        "overwrite","for-trial","app","verify-window","console","spec-stdin","stdin","resume-latest",
        "no-ratchet","allow-action-changes","include-synthesized","register"};
    for (const auto &name : switches)
        parser.addOption(QCommandLineOption(name,name));
    parser.addOption(QCommandLineOption(QStringList{"y","yes"},bi("确认执行命令", "Confirm command execution")));
    const QStringList values{"home","remote-url","expected-state","expected-sha","reviewed-plan","remote-trial-url","recovery-task",
       "expected-url","ghidra-dir","ghidra-archive","gui","db","stage","source","wine-version","rules-version","sha256","task","limit","cache",
       "resume","stop-after-stage","task-status",
       "box64-src","wine-src","wine-build-include","output","install-wine"};
    for (const auto &name : values)
        parser.addOption(QCommandLineOption(name,name,bi("值", "value")));
    parser.addOption(QCommandLineOption("port",bi("回环服务端口", "Loopback service port"),"port","8765"));
    parser.addOption(QCommandLineOption("runtime-timeout",bi("前置运行库安装超时（秒）", "Prerequisite runtime timeout (seconds)"),"seconds"));
    parser.addOption(QCommandLineOption("timeout",bi("安装超时（秒）", "Installation timeout (seconds)"),"seconds","1800"));
    parser.addOption(QCommandLineOption("max-requests",bi("每轮 AppDB 采集请求上限", "Maximum AppDB sync requests per round"),"count","30"));
}

int dispatch(const QCommandLineParser &parser)
{
    const auto positional=parser.positionalArguments();
    const auto operation=positional.value(0);
    const auto args=positional.mid(1);
    const auto target=args.value(0);
    const auto require=[&](int count) {
        if (args.size()!=count)
            throw Error(QStringLiteral("命令 %1 需要 %2 个位置参数。").arg(operation).arg(count),2);
    };
    const bool json=parser.isSet("json");
    const auto paths=Paths::fromEnvironment();
    const auto server=parser.isSet("home")?paths:paths.server();

    if (operation=="wine-runtime") {
        if (target=="set" && args.size()==2)
            saveWineRuntime(paths,args[1]);
        else if (target=="bundled" && args.size()==1)
            useBundledWineRuntime(paths);
        else if (target=="reset" && args.size()==1)
            saveWineRuntime(paths,{});
        else if (target=="system" && args.size()==1)
            saveWineRuntime(paths,{},true);
        else if (target!="status" || args.size()!=1)
            throw Error(bi("用法为 wine-runtime status、set <路径>、bundled、reset 或 system。",
                           "Usage: wine-runtime status | set <path> | bundled | reset | system."),2);
        print(wineRuntimeStatus(paths),true);
        return 0;
    }

    if (operation=="translation-layer") {
        if (target=="status" && args.size()==1) {
            print(translationLayerStatus(paths), true);
            return 0;
        }
        if (target=="build" && args.size()==1) {
            const QString box64Src = parser.value("box64-src");
            const QString wineSrc = parser.value("wine-src");
            const QString wineInc = parser.value("wine-build-include");
            if (box64Src.isEmpty() || wineSrc.isEmpty() || wineInc.isEmpty())
                throw Error(bi("用法为 translation-layer build --box64-src <目录> --wine-src <目录> --wine-build-include <目录> [--output <目录>] [--install-wine <目录>]。",
                               "Usage: translation-layer build --box64-src <dir> --wine-src <dir> --wine-build-include <dir> [--output <dir>] [--install-wine <dir>]."), 2);
            print(buildWowBox64TranslationLayer(paths, box64Src, wineSrc, wineInc,
                                                parser.value("output"), parser.value("install-wine")), true);
            return 0;
        }
        throw Error(bi("用法为 translation-layer status 或 translation-layer build --box64-src <目录> --wine-src <目录> --wine-build-include <目录> [--output <目录>] [--install-wine <目录>]。",
                       "Usage: translation-layer status | build --box64-src <dir> --wine-src <dir> --wine-build-include <dir> [--output <dir>] [--install-wine <dir>]."), 2);
    }

    if (operation=="wine-self-heal") {
        if (target=="status" && args.size()==1) {
            print(wineSelfHealStatus(paths),true);
            return 0;
        }
        if (target=="inspect" && args.size()==2) {
            print(inspectWineSourceTree(args[1]),true);
            return 0;
        }
        if (target=="configure") {
            if (!parser.isSet("spec-stdin"))
                throw Error(bi("用法为 wine-self-heal configure --spec-stdin。",
                               "Usage: wine-self-heal configure --spec-stdin."),2);
            const auto spec = parseJson(input(64*1024, false)).toObject();
            print(saveWineSelfHealConfig(paths, spec), true);
            return 0;
        }
        if (target=="sync-remote" && args.size()==1) {
            print(syncRemoteWineSource(paths), true);
            return 0;
        }
        if (target=="prepare-runtime" && args.size()==1) {
            print(prepareWineSourceRuntime(paths), true);
            return 0;
        }
        if (target=="install-build-deps" && args.size()==1) {
            print(installWineBuildDependencies(paths), true);
            return 0;
        }
        if (target=="patches" && (args.size()==1 || args.size()==2)) {
            const QString shaFilter = args.size()==2 ? args[1] : QString{};
            const auto patches = listWineSelfHealPatches(paths, shaFilter);
            print(QJsonObject{{"patches", patches}, {"count", patches.size()}}, true);
            return 0;
        }
        if (target=="export-patch" && args.size()==3) {
            const auto exported = exportWineSelfHealPatch(paths, args[1], args[2], parser.isSet("overwrite"));
            print(exported, true);
            return 0;
        }
        throw Error(bi("用法为 wine-self-heal status | inspect <源码目录> | configure --spec-stdin | sync-remote | prepare-runtime | install-build-deps | patches [sha256] | export-patch <id|task|sha256> <dest.patch>。",
                       "Usage: wine-self-heal status | inspect <source-dir> | configure --spec-stdin | sync-remote | prepare-runtime | install-build-deps | patches [sha256] | export-patch <id|task|sha256> <dest.patch>."),2);
    }

    if (operation=="_trial-worker")
        loadTrialWineRuntime();
    else
        loadWineRuntime(operation=="serve-analysis"?server:paths);

    if (operation=="ai-profile") {
        if (target=="status" && args.size()==1) {
            print(aiProfileStatus(paths),true);
            return 0;
        }
        if (target=="list" && args.size()==1) {
            print(aiProfileDetails(paths),true);
            return 0;
        }
        if (target=="set-key" && args.size()==1) {
            if (!parser.isSet("spec-stdin"))
                throw Error(bi("用法为 ai-profile set-key --spec-stdin。", "Usage: ai-profile set-key --spec-stdin."),2);
            const auto spec = parseJson(input(16*1024, false)).toObject();
            print(saveAiProviderConfig(paths, spec), true);
            return 0;
        }
        if (target=="delete-key" && args.size()==2) {
            forgetAiKey(paths, args[1]);
            print(aiProfileDetails(paths), true);
            return 0;
        }
        if (target=="set-default" && args.size()==2) {
            print(setDefaultAiProvider(paths, args[1]), true);
            return 0;
        }
        if (target=="forget-key" && (args.size()==1 || args.size()==2)) {
            forgetAiKey(paths, args.size()==2 ? args[1] : QString{});
            print(aiProfileStatus(paths),true);
            return 0;
        }
        throw Error(bi("用法为 ai-profile status | list | set-key --spec-stdin | delete-key <provider> | set-default <provider> | forget-key [provider]。",
                       "Usage: ai-profile status | list | set-key --spec-stdin | delete-key <provider> | set-default <provider> | forget-key [provider]."),2);
    }

    if (operation=="package-deb") {
        if (target=="inspect") {
            const auto appIds = args.mid(1);
            if (appIds.isEmpty())
                throw Error(bi("用法为 package-deb inspect <appid> [appid...]", "Usage: package-deb inspect <appid> [appid...]"),2);
            Lifecycle(paths).syncDebManagedApps();
            print(inspectPackageDeb(paths, appIds), true);
            return 0;
        }
        if (target=="build") {
            if (!parser.isSet("spec-stdin"))
                throw Error(bi("用法为 package-deb build --spec-stdin", "Usage: package-deb build --spec-stdin"),2);
            Lifecycle(paths).syncDebManagedApps();
            const auto spec = parseJson(input(256*1024, false)).toObject();
            const auto result = buildPackageDeb(paths, spec);
            print(result, json, value(result, "deb_path"));
            return 0;
        }
        if (target=="list" && args.size()==1) {
            QJsonArray listOut;
            for (const auto &m : discoverInstalledDebManifests()) {
                QJsonObject obj = m.toJson();
                QJsonArray deployed;
                for (const auto &c : m.containers) {
                    const QString cPath = resolveDebContainerPath(m, c);
                    deployed.append(QJsonObject{
                        {QStringLiteral("key"), c.key},
                        {QStringLiteral("path"), cPath},
                        {QStringLiteral("seeded"), !readDebContainerVersionStamp(cPath).isEmpty() || QFileInfo(cPath + QStringLiteral("/.exeharbor-seeded")).isFile()},
                        {QStringLiteral("version_stamp"), readDebContainerVersionStamp(cPath)},
                    });
                }
                obj.insert(QStringLiteral("deployed_containers"), deployed);
                listOut.append(obj);
            }
            print(listOut, true);
            return 0;
        }
        if (target=="inspect-yaml" && args.size()==2) {
            QString err;
            const auto manifest = loadDebPackageManifest(absolutePath(args[1]), false, &err);
            if (!manifest.valid)
                throw Error(bi("YAML 清单校验失败：%1", "YAML manifest validation failed: %1").arg(err), 1);
            print(manifest.toJson(), true);
            return 0;
        }
        throw Error(bi("用法为 package-deb inspect <appid...>、build --spec-stdin、list 或 inspect-yaml <manifest.yaml>。",
                       "Usage: package-deb inspect <appid...>, build --spec-stdin, list, or inspect-yaml <manifest.yaml>."),2);
    }

    if (operation=="inspect-suite") {
        require(1);
        print(Lifecycle(paths).inspectSuite(target, parser.isSet("register")), true);
        return 0;
    }

    if (operation=="export-task") {
        require(2);
        const auto path=absolutePath(args[1]);
        exportAiTask(paths,target,path,parser.isSet("overwrite"));
        print(QJsonObject{{"path",path}},json,path);
        return 0;
    }

    if (operation=="export-evidence") {
        require(1);
        const auto destination=absolutePath(target);
        if (!destination.endsWith(QStringLiteral(".json"),Qt::CaseInsensitive))
            throw Error(QStringLiteral("证据归档须使用 .json 扩展名。"),2);
        if (QFileInfo::exists(destination) && !parser.isSet("overwrite"))
            throw Error(QStringLiteral("目标文件已存在，请加 --overwrite 覆盖。"),1);
        const auto dbPath=parser.isSet("db")?absolutePath(parser.value("db")):paths.database();
        if (!QFileInfo::exists(dbPath))
            throw Error(QStringLiteral("找不到数据库文件：%1").arg(dbPath));
        Database db(dbPath,{},true);
        EvidenceExportFilter filter;
        filter.sha256=parser.value("sha256");
        filter.taskId=parser.value("task");
        filter.stage=parser.value("stage");
        if (parser.isSet("rules-version"))
            filter.rulesVersion=number(parser,"rules-version",0,100000);
        if (parser.isSet("limit"))
            filter.limit=number(parser,"limit",1,100000);
        const auto archive=exportEvidenceArchive(db,filter);
        writeFile(destination,QJsonDocument(archive).toJson(QJsonDocument::Compact),
                  QFile::ReadOwner|QFile::WriteOwner|QFile::ReadGroup|QFile::ReadOther);
        print(QJsonObject{{"path",destination},{"count",archive.value("count")}},json,destination);
        return 0;
    }

    if (operation=="replay") {
        constexpr qint64 MaxReplayBytes = 64 * 1024 * 1024;
        QByteArray raw;
        QString fileSha;
        if (parser.isSet("stdin")) {
            require(0);
            raw=input(MaxReplayBytes + 1,false);
            if (raw.size() > MaxReplayBytes)
                throw Error(QStringLiteral("证据归档超过 64 MiB 上限，已拒绝截断读取。"),2);
            fileSha = QString::fromLatin1(QCryptographicHash::hash(raw, QCryptographicHash::Sha256).toHex());
        } else {
            require(1);
            const auto path = absolutePath(target);
            const QFileInfo fi(path);
            if (!fi.isFile())
                throw Error(QStringLiteral("找不到证据归档文件：%1").arg(path));
            if (fi.size() > MaxReplayBytes)
                throw Error(QStringLiteral("证据归档超过 64 MiB 上限，已拒绝截断读取：%1").arg(path),2);
            raw=readFile(path,MaxReplayBytes);
            fileSha = sha256(path);
        }
        const auto parsed=parseJson(raw);
        if (!parsed.isObject())
            throw Error(QStringLiteral("证据归档必须为 JSON 对象。"),2);
        QSet<QString> cache{QStringLiteral("*")};
        if (parser.isSet("cache")) {
            cache.clear();
            const auto rawCache=parser.value("cache").trimmed();
            if (!rawCache.isEmpty()) {
                for (const auto &v : rawCache.split(QLatin1Char(','),QString::SkipEmptyParts))
                    cache.insert(v.trimmed());
            }
        }
        const auto report=replayEvidenceArchive(parsed.toObject(),cache,fileSha);
        const QString summary=bi("离线回放完成：%1/%2 通过（其中原始证据 %3/%4，跳过 %5，总成功率 %6%，耗时 %7 ms）",
                                 "Offline replay finished: %1/%2 passed (authentic %3/%4, skipped %5, overall %6%, %7 ms)")
            .arg(report.value("passed").toInt())
            .arg(report.value("total").toInt())
            .arg(report.value("authentic_passed").toInt())
            .arg(report.value("authentic_total").toInt())
            .arg(report.value("skipped").toInt())
            .arg(report.value("overall_pass_rate").toDouble()*100.0,0,'f',1)
            .arg(report.value("duration_ms").toDouble(),0,'f',0);
        print(report,json,summary);
        return 0;
    }

    if (operation=="replay-gate") {
        require(2);
        constexpr qint64 MaxReplayBytes = 64 * 1024 * 1024;
        const auto loadStrictJson = [&](const QString &p) {
            const auto abs = absolutePath(p);
            const QFileInfo fi(abs);
            if (!fi.isFile())
                throw Error(QStringLiteral("找不到回放报告文件：%1").arg(abs));
            if (fi.size() > MaxReplayBytes)
                throw Error(QStringLiteral("回放报告超过 64 MiB 上限，已拒绝截断读取：%1").arg(abs),2);
            return parseJson(readFile(abs, MaxReplayBytes));
        };
        const auto baseline=loadStrictJson(args[0]);
        const auto candidate=loadStrictJson(args[1]);
        if (!baseline.isObject() || !candidate.isObject())
            throw Error(QStringLiteral("基线与候选回放报告均须为 JSON 对象。"),2);
        ReplayGateOptions gateOpts;
        gateOpts.enforceRatchet = !parser.isSet("no-ratchet");
        gateOpts.enforceActionParity = !parser.isSet("allow-action-changes");
        gateOpts.authenticOnlyForPassGate = !parser.isSet("include-synthesized");
        const auto gate=evaluateReplayGate(baseline.toObject(),candidate.toObject(),gateOpts);
        print(gate,json,formatReplayGateSummary(gate));
        return gate.value(QStringLiteral("gate_passed")).toBool()?0:1;
    }

    if (operation=="report-attempts") {
        require(0);
        const auto dbPath=parser.isSet("db")?absolutePath(parser.value("db")):paths.database();
        if (!QFileInfo::exists(dbPath))
            throw Error(QStringLiteral("找不到数据库文件：%1").arg(dbPath));
        Database db(dbPath,{},true);
        AttemptsReportFilter filter;
        filter.stage=parser.value("stage");
        filter.source=parser.value("source");
        filter.wineVersion=parser.value("wine-version");
        if (parser.isSet("rules-version"))
            filter.rulesVersion=number(parser,"rules-version",0,100000);
        const auto report=summarizeAttempts(db,filter);
        print(report,json,formatAttemptsReportMarkdown(report));
        return 0;
    }

    if (operation=="install-tasks") {
        const auto dbPath=parser.isSet("db")?absolutePath(parser.value("db")):paths.database();
        if (target=="prune") {
            require(1);
            if (!QFileInfo::exists(dbPath)) {
                print(QJsonObject{{"pruned",0}},json,bi("已清理 0 条检查点。", "Pruned 0 checkpoints."));
                return 0;
            }
            Database db(dbPath);
            const int keepTotal=parser.isSet("limit")?number(parser,"limit",0,10000):200;
            const int pruned=pruneInstallTasks(db,keepTotal,3);
            print(QJsonObject{{"pruned",pruned},{"keep_total",keepTotal}},json,
                  bi("已清理 %1 条历史安装检查点。", "Pruned %1 install task checkpoint(s).").arg(pruned));
            return 0;
        }
        require(0);
        if (!QFileInfo::exists(dbPath)) {
            print(QJsonArray{},json,bi("暂无安装任务检查点。", "No install task checkpoints found."));
            return 0;
        }
        Database db(dbPath,{},true);
        const int limit=parser.isSet("limit")?number(parser,"limit",1,1000):50;
        const auto tasks=listInstallTasks(db,parser.value("task-status"),limit);
        QStringList lines;
        for (const auto &item : tasks) {
            const auto t=item.toObject();
            lines.append(QStringLiteral("%1  %2  last=%3  %4")
                .arg(value(t,"task_id").left(12))
                .arg(value(t,"status"), -11)
                .arg(value(t,"last_completed_stage").isEmpty()?QStringLiteral("-"):value(t,"last_completed_stage"),
                     value(t,"appid").isEmpty()?value(t,"sha256").left(12):value(t,"appid")));
        }
        print(tasks,json,lines.isEmpty()?bi("暂无安装任务检查点。", "No install task checkpoints found."):lines.join(QLatin1Char('\n')));
        return 0;
    }

    if (operation=="export-data" || operation=="import-data") {
        require(1);
        const auto path=absolutePath(target);
        print(operation=="export-data"?exportLocalData(paths,path,parser.isSet("overwrite")):importLocalData(paths,path),true);
        return 0;
    }

    if (operation=="import-appdb") {
        require(1);
        print(importAppDb(paths,absolutePath(target)),true);
        return 0;
    }
    if (operation=="export-appdb") {
        require(1);
        print(exportAppDb(paths,absolutePath(target),parser.isSet("overwrite")),true);
        return 0;
    }
    if (operation=="appdb-match" || operation=="appdb-bind") {
        require(operation=="appdb-match"?1:2);
        const auto file=absolutePath(target);
        const auto wine=wineVersion();
        print(operation=="appdb-match"?matchAppDb(paths,file,wine)
            :bindAppDb(paths,file,wine,absolutePath(args[1])),true);
        return 0;
    }
    if (operation=="appdb-classify") {
        require(0);
        paths.ensure();
        FileLock lock(paths.root+"/locks/appdb-sync.lock",false);
        Database db(paths.database(),":/exeharbor/manager.sql");
        db.query("BEGIN IMMEDIATE");
        const auto report=classifyAppDbReports(db);
        db.query("COMMIT");
        print(report,true);
        return 0;
    }
    if (operation=="appdb-sync" || operation=="appdb-status") {
        require(0);
        print(operation=="appdb-sync"?syncAppDb(paths,number(parser,"max-requests",1,60)):appDbSyncStatus(paths),true);
        return 0;
    }

    if (operation == "task-stream") {
        require(0);
        QFile incoming, outgoing;
        // Protocol prompts must reach the client before the backend waits for a reply.
        // Opening descriptors directly bypasses the additional buffering of stdio streams.
        if (!incoming.open(STDIN_FILENO,QIODevice::ReadOnly|QIODevice::Unbuffered)
                || !outgoing.open(STDOUT_FILENO,QIODevice::WriteOnly|QIODevice::Unbuffered))
            throw Error(QStringLiteral("无法打开任务消息流。"));
        return runTaskStream(paths,incoming,outgoing);
    }

    if (operation == "_trial-worker") {
        if (args.size()!=5 && args.size()!=6)
            require(3);
        const auto verbs=args.size()>=5?strings(parseJson(args[4].toUtf8()).toArray()):QStringList{};
        auto extension=TrialExtension::None;
        if (args.size()==6) {
            if (args[3].isEmpty() || (args[5]!="installer" && args[5]!="startup"))
                throw Error("invalid_trial_extension");
            extension=args[5]=="installer"?TrialExtension::Installer:TrialExtension::Startup;
        }
        print(runTrialWorker(args[0],parseJson(args[1].toUtf8()).toObject(),args[2],args.value(3),verbs,extension),true);
        return 0;
    }
    if (operation=="key") {
        if (args.size()>1)
            throw Error(bi("凭证操作无效。", "Invalid key operation."),2);
        const auto action=target.isEmpty()?QStringLiteral("show"):target;
        QJsonObject result;
        QString message;
        if (action=="init") {
            bool created=false;
            const auto status=ensureKey(paths,&created);
            result={{"key",status["api_key"]},{"created",created}};
            message=value(status,"api_key");
        } else if (action=="show" || action=="status") {
            const auto status=credentials(paths);
            const auto key=value(status,"api_key");
            if (action=="show") {
                if (key.isEmpty())
                    throw Error(bi("尚未初始化，请执行 exe-manager key init。", "Not initialized yet; run 'exe-manager key init'."));
                result={{"key",key}};
                message=key;
            } else {
                const bool verified=!key.isEmpty()&&status["desktop_verified"].toBool();
                result={{"verified",verified}};
                message=verified?bi("已校验", "Verified"):bi("待校验", "Pending verification");
            }
        } else if (action=="verify" || action=="rotate") {
            const bool rotate=action=="rotate";
            const auto key=verifyOrRotate(paths,QString::fromUtf8(input(4096,true)).trimmed(),rotate);
            result=rotate?QJsonObject{{"rotated",true},{"key",key}}:QJsonObject{{"verified",true}};
            message=rotate?bi("本机 API Key 已更换。可通过 key show 查看新 Key。", "Local API key rotated. Run 'key show' to view the new key.")
                          :bi("本机 API Key 已校验。", "Local API key verified.");
        } else {
            throw Error(bi("凭证操作无效。", "Invalid key operation."),2);
        }
        print(result,json,message);
        return 0;
    }
    if (operation=="gui" || operation.isEmpty()) {
        if (args.size()>1)
            throw Error(bi("桌面程序只接受一个文件路径。", "Desktop application accepts only one file path."),2);
        const auto path=guiPath();
        if (path.isEmpty() && operation.isEmpty()) {
            QTextStream(stdout) << parser.helpText() << flush;
            return 0;
        }
        if (path.isEmpty())
            throw Error(bi("找不到 ExeHarbor 桌面程序，请先用 CMake 构建。", "ExeHarbor desktop application not found; build it with CMake first."),2);
        return QProcess::execute(path,args);
    }
    if (operation=="mime") {
        if (args.size()>1 || (!target.isEmpty() && target!="install"))
            throw Error(bi("MIME 操作无效。", "Invalid MIME operation."),2);
        const auto path=registerMime(paths,parser.value("gui").isEmpty()?guiPath():parser.value("gui"));
        print(QJsonObject{{"path",path}},json,bi("已注册 .exe 处理器: ", "Registered .exe handler: ")+path);
        return 0;
    }
    if (operation=="setup-analysis") {
        require(0);
        if (parser.isSet("ghidra-dir") && parser.isSet("ghidra-archive"))
            throw Error(QStringLiteral("请选择 Ghidra 目录或发布包。"),2);
        const auto result=setupAnalysis(paths,parser.value("ghidra-dir"),parser.value("ghidra-archive"));
        print(result,json,value(result,"path"));
        return 0;
    }
    if (operation=="analysis-provider") {
        if (args.size()>1)
            throw Error(QStringLiteral("后端操作参数无效。"),2);
        const auto mode=target.isEmpty()?QStringLiteral("status"):target;
        const auto details=mode=="set-remote"?parseJson(input(8192)).toObject():QJsonObject{};
        const auto result=switchProvider(paths,mode,details);
        print(result,json,value(result,"provider"));
        return 0;
    }
    if (operation=="serve-analysis") {
        require(0);
        return serve(server,number(parser,"port",0,65535),json);
    }
    if (operation=="remote-artifact") {
        require(2);
        if (target=="publish")
            print(publishArtifact(server,args[1],parser.isSet("for-trial")),true);
        else if (target=="download")
            print(downloadArtifact(paths,args[1],parser.value("expected-url")),true);
        else
            throw Error(QStringLiteral("远程制品操作无效。"),2);
        return 0;
    }
    if (operation=="audit") {
        require(0);
        print(readAudit(paths,200),true);
        return 0;
    }
    if (operation=="export-logs") {
        require(1);
        const auto path=absolutePath(target);
        exportLogs(paths,path,parser.isSet("overwrite"));
        print(QJsonObject{{"path",path}},json,path);
        return 0;
    }
    if (operation=="inspect-dependencies") {
        if (args.isEmpty())
            throw Error(QStringLiteral("请选择要检查的本地依赖。"),2);
        QJsonArray result;
        for (const auto &path : args)
            result.append(inspectDependency(path));
        print(result,true);
        return 0;
    }
    if (operation=="analyze") {
        require(1);
        const auto result=analyze(paths,target,!parser.isSet("no-rea")&&value(provider(paths),"provider")!="offline");
        print(result.plan,json,planSummaryText(result.plan)+QStringLiteral("\n置信度  %1 (%2)")
            .arg(result.plan["confidence"].toDouble(),0,'f',2).arg(value(result.plan,"backend")));
        return 0;
    }
    Lifecycle lifecycle(paths);
    if (operation=="prepare") {
        require(1);
        const QString resolvedTarget = resolveArchivePackageSource(paths, target);
        PrepareOptions options{parser.isSet("offer-remote"),parser.value("remote-url"),parser.value("expected-sha"),0,false,false,parser.isSet("no-rea"),parser.isSet("force-retry")};
        if (!options.remoteUrl.isEmpty() && (options.expectedSha.isEmpty() || options.offerRemote))
            throw Error(QStringLiteral("远程分析须指定已确认的 SHA-256。"),2);
        const auto result=lifecycle.prepare(resolvedTarget,options);
        QString message;
        if (value(result,"hit")=="installed")
            message=QStringLiteral("已安装 %1 (%2)").arg(value(result,"name"),value(result,"appid"));
        else if (value(result,"hit")=="remote_offer")
            message=QStringLiteral("待确认远程特征分析。SHA-256 %1，服务 %2")
                .arg(value(result,"sha256"),value(result["remote_offer"].toObject(),"url"));
        else {
            message=planSummaryText(result["plan"].toObject());
            if (!value(result,"analysis_notice").isEmpty())
                message+='\n'+value(result,"analysis_notice");
        }
        print(result,json,message);
    } else if (operation=="install") {
        require(1);
        const QString resolvedTarget = resolveArchivePackageSource(paths, target);
        InstallOptions options;
        options.reviewed.expectedSha=parser.value("expected-sha");
        options.reviewed.reviewedPlan=planId(parser);
        options.reviewed.noRea=parser.isSet("no-rea");
        options.remoteTrialUrl=parser.value("remote-trial-url");
        options.recoveryTask=parser.value("recovery-task");
        if ((options.reviewed.reviewedPlan && options.reviewed.expectedSha.isEmpty()) ||
                (!options.remoteTrialUrl.isEmpty() && (!options.reviewed.reviewedPlan || !parser.isSet("yes"))))
            throw Error(QStringLiteral("安装须指定已确认的计划和 SHA-256。"),2);
        options.dependencies=!parser.isSet("no-deps");
        options.trial=parser.isSet("preinstall");
        options.interactive=parser.isSet("interactive");
        options.forceInstaller=options.interactive && parser.isSet("force-installer");
        options.autoWizard=parser.isSet("auto-wizard");
        options.acceptInstallerLicense=parser.isSet("accept-installer-license");
        if (options.acceptInstallerLicense && (!parser.isSet("yes") || !isSha(options.reviewed.expectedSha)))
            throw Error(QStringLiteral("确认安装许可须指定原包 SHA-256 并使用 --yes。"),2);
        options.requireLogin=parser.isSet("require-login");
        options.expectedState=parser.value("expected-state");
        options.resumeTaskId=parser.value("resume");
        options.resumeLatest=parser.isSet("resume-latest");
        options.stopAfterStage=parser.value("stop-after-stage");
        if (!options.resumeTaskId.isEmpty() && options.resumeLatest)
            throw Error(QStringLiteral("--resume 与 --resume-latest 不能同时指定。"),2);
        if (!options.stopAfterStage.isEmpty() && parseInstallStage(options.stopAfterStage)==InstallStage::None)
            throw Error(QStringLiteral("无效的 --stop-after-stage 阶段：%1（可选：%2）。")
                .arg(options.stopAfterStage,allInstallStageNames().join(QStringLiteral(", "))),2);
        options.launch=!parser.isSet("no-launch");
        options.runInstaller=!parser.isSet("no-run-installer");
        options.timeout=number(parser,"timeout",1,86400);
        if (parser.isSet("runtime-timeout")) options.runtimeTimeout=number(parser,"runtime-timeout",1,86400);
        if (parser.isSet("retry-offline-stdin")) {
            if (!parser.isSet("yes") || !isSha(options.reviewed.expectedSha) || !options.dependencies
                    || !options.runInstaller || parser.isSet("local-dependencies-stdin") || !options.remoteTrialUrl.isEmpty())
                throw Error(QStringLiteral("离线修复须确认原包 SHA-256 并启用本机依赖安装。"),2);
            const auto envelope=parseJson(input(8192)).toObject();
            options.offlineRetry=envelope["repair_history"].toArray();
            if (options.offlineRetry.isEmpty() && envelope["startup_evidence"].isObject())
                options.offlineRetry.append(envelope["startup_evidence"]);
            if (options.offlineRetry.size()>2)
                throw Error(QStringLiteral("离线修复最多接受两次已观察到的故障。"),2);
            if (envelope["sha256"]!=options.reviewed.expectedSha || options.offlineRetry.isEmpty())
                throw Error(QStringLiteral("修复证据与原包不匹配。"),2);
        }
        if (parser.isSet("local-dependencies-stdin")) {
            const auto content=parseJson(input(256*1024));
            if (!content.isArray())
                throw Error(QStringLiteral("本地依赖清单必须是 JSON 数组。"));
            options.custom=content.toArray();
        }
        if (!parser.isSet("yes")) {
            const auto preview=lifecycle.prepare(resolvedTarget,options.reviewed);
            if (value(preview,"hit")!="installed" && json) {
                const auto plan=preview["plan"].toObject();
                print(QJsonObject{{"status","approval_required"},{"plan",plan},{"plan_hash",digest(plan)}},true);
                return 3;
            }
            if (value(preview,"hit")!="installed") {
                print(preview["plan"],false,planSummaryText(preview["plan"].toObject()));
                confirm(parser,QStringLiteral("确认安装？"));
            }
            options.reviewed.expectedSha=value(preview,"sha256");
            options.reviewed.reviewedPlan=preview["plan_id"].toVariant().toLongLong();
        }
        const auto result=lifecycle.install(resolvedTarget,options);
        print(result,json,result["component_verified"]==true?QStringLiteral("已验证组件 ")+value(result["readiness"].toObject(),"product_name")
              :QStringLiteral("完成。")+value(result,"entry"));
    } else if (operation=="list") {
        require(0);
        const auto apps=lifecycle.list(parser.isSet("status"));
        QStringList lines{apps.isEmpty()?bi("尚未安装任何程序。", "No applications installed yet."):bi("APPID  名称  入口", "APPID  Name  Entry")};
        for (const auto &item : apps) {
            const auto app=item.toObject();
            lines.append(QStringLiteral("%1  %2  %3").arg(value(app,"appid"),value(app,"name"),value(app,"entry")));
        }
        print(apps,json,lines.join('\n'));
    } else if (operation=="repair-shortcuts") {
        require(0);
        print(QJsonObject{{"repaired",lifecycle.repairShortcuts()}},true);
    } else if (operation=="doctor") {
        require(0);
        const auto result=lifecycle.doctor();
        print(result,true);
        return result["ok"].toBool()?0:1;
    } else if (operation=="publish-fingerprint") {
        require(1);
        print(lifecycle.publishFingerprint(target,planId(parser),parser.value("expected-url")),true);
    } else if (operation=="run" || operation=="open" || operation=="processes") {
        if (operation=="run" && parser.isSet("console")) {
            if (args.isEmpty())
                throw Error(bi("缺少命令行程序的完整应用编号。", "Missing full application ID for console app."),2);
            return lifecycle.runConsole(target,args.mid(1));
        }
        require(1);
        if (operation=="run" && (parser.isSet("verify-window") || parser.isSet("require-login"))) {
            try {
                const auto evidence=lifecycle.verifyLaunch(target,parser.isSet("require-login"),false,!json);
                const auto url=value(evidence["browser_route"].toObject(),"url");
                if (!json && !url.isEmpty() && !QProcess::startDetached("xdg-open",{url}))
                    throw Error(bi("无法打开已验证的本地应用页面。", "Unable to open verified local application URL."));
                print(evidence,true);
            } catch (const Error &error) {
                command("notify-send",{bi("ExeHarbor 启动未通过", "ExeHarbor Launch Check Failed"),QString::fromUtf8(error.what())},2000);
                throw;
            }
            return 0;
        }
        const auto result=lifecycle.manage(operation,target,parser.isSet("exact"),0,parser.isSet("app")?"app":QString{});
        if (operation=="processes")
            print(result["processes"],true);
        else
            print(result,json,operation=="open"?value(result,"path"):bi("已启动 ", "Launched ")+value(result,"name"));
    } else if (operation=="terminate") {
        require(3);
        bool valid=false;
        const auto pid=args[1].toInt(&valid);
        if (!valid || pid<=0)
            throw Error(bi("进程编号无效。", "Invalid process ID."),2);
        confirm(parser,bi("确认结束进程？", "Terminate this process?"));
        print(lifecycle.manage(operation,target,false,pid,args[2]),json,bi("已结束进程。", "Process terminated."));
    } else if (operation=="stop-app") {
        require(1);
        confirm(parser,bi("确认关闭该运行中的程序？", "Close this running application?"));
        print(lifecycle.manage(operation,target),json,bi("已关闭程序 ", "Closed application ")+target);
    } else if (operation=="send-to-desktop") {
        require(1);
        const auto res=lifecycle.manage(operation,target);
        print(res,json,bi("已发送桌面图标：", "Sent desktop shortcut: ")+value(res,"desktop_path"));
    } else if (operation=="set-autostart") {
        require(2);
        const QString mode=args[1].trimmed().toLower();
        bool enable=false;
        if (mode=="on" || mode=="true" || mode=="1" || mode=="enable")
            enable=true;
        else if (mode=="off" || mode=="false" || mode=="0" || mode=="disable")
            enable=false;
        else
            throw Error(bi("用法为 set-autostart <appid> <on|off>。", "Usage: set-autostart <appid> <on|off>."),2);
        const auto res=lifecycle.manage(operation,target,enable);
        print(res,json,enable
            ? bi("已开启容器自启动：", "Enabled container auto-start: ")+target
            : bi("已关闭容器自启动：", "Disabled container auto-start: ")+target);
    } else if (operation=="stop") {
        require(parser.isSet("all")?0:1);
        confirm(parser,bi("确认关闭容器？", "Stop container?"));
        print(lifecycle.manage(parser.isSet("all")?"stop-all":operation,target),json,bi("已关闭容器。", "Container stopped."));
    } else if (operation=="uninstall") {
        require(1);
        confirm(parser,bi("确认卸载？", "Uninstall this application?"));
        print(lifecycle.manage(operation,target,parser.isSet("purge")),json,bi("已卸载 ", "Uninstalled ")+target);
    } else {
        throw Error(bi("未知命令 %1。请查看 --help。", "Unknown command %1. See --help.").arg(operation),2);
    }
    return 0;
}

}

int main(int argc, char **argv)
{
    if (qEnvironmentVariableIsSet("EXEHARBOR_CANCELLABLE")) {
        enableTaskCancellation();
        qunsetenv("EXEHARBOR_CANCELLABLE");
    }
    QCoreApplication application(argc,argv);
#ifdef EXEHARBOR_PRIVATE_QT_PLUGINS
    QCoreApplication::addLibraryPath(QStringLiteral(EXEHARBOR_PRIVATE_QT_PLUGINS));
#endif
    QCoreApplication::setApplicationName("exe-manager");
    QCoreApplication::setApplicationVersion(EXEHARBOR_VERSION);
    Q_INIT_RESOURCE(backend);
    QCommandLineParser parser;
    setupParser(parser);
    parser.process(application);
    if (parser.isSet("home"))
        qputenv("EXE_MANAGER_HOME",parser.value("home").toUtf8());
    try {
        taskCancellationPoint();
        return dispatch(parser);
    } catch (const TaskCancelled &) {
        QTextStream(stderr) << bi("已取消安装任务。", "Installation task cancelled.") << '\n' << flush;
        return 130;
    } catch (const Error &error) {
        QTextStream(stderr) << QString::fromUtf8(error.what()) << '\n' << flush;
        return error.status >= 1 && error.status <= 3 ? error.status : 1;
    } catch (const std::exception &error) {
        QTextStream(stderr) << QString::fromUtf8(error.what()) << '\n' << flush;
        return 1;
    }
}
