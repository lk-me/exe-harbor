#include <QStandardPaths>
#include "analysis.h"
#include "dependency_installer.h"
#include "attempts.h"
#include "deb_manifest.h"
#include "failuretaxonomy.h"
#include "installpipeline.h"
#include "migrations.h"
#include "office_c2r.h"
#include "packager.h"
#include "registry_records.h"
#include "replay.h"
#include "suite_discovery.h"
#include "aiprofile.h"
#include "appdb.h"
#include "appdbsync.h"
#include "lifecycle.h"
#include "loongarch_runtime.h"
#include "model_client.h"
#include "prefix_manager.h"
#include "remote.h"
#include "readiness.h"
#include "recipe.h"
#include "browserreadiness.h"
#include "pluginhost.h"
#include "taskstream.h"
#include "trialrules.h"
#include "wineruntime.h"
#include "wineselfheal.h"

#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QHostAddress>
#include <QRegularExpression>
#include <QBuffer>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QUrlQuery>
#include <QtEndian>
#include <cstring>
#include <sys/xattr.h>
#include <unistd.h>
#include <zlib.h>

using namespace ExeHarbor;

namespace {

QByteArray minimalPe(quint32 stamp, quint16 machine = 0x014c, bool dll = false)
{
    QByteArray data(384, '\0');
    data.replace(0,2,"MZ");
    qToLittleEndian<quint32>(64,data.data()+60);
    data.replace(64,4,QByteArray("PE\0\0",4));
    qToLittleEndian(machine,data.data()+68);
    qToLittleEndian(stamp,data.data()+72);
    qToLittleEndian<quint16>(machine==0x014c?96:112,data.data()+84);
    qToLittleEndian<quint16>(dll?0x2002:0x0002,data.data()+86);
    qToLittleEndian<quint16>(machine==0x014c?0x10b:0x20b,data.data()+88);
    qToLittleEndian<quint16>(2,data.data()+156);
    return data;
}

QByteArray peWithImports(quint32 stamp, const QList<QByteArray> &imports, const QByteArray &delayed)
{
    auto data = minimalPe(stamp);
    data.append(QByteArray(1024-data.size(), '\0'));
    qToLittleEndian<quint16>(1,data.data()+70);
    qToLittleEndian<quint16>(224,data.data()+84);
    qToLittleEndian<quint32>(16,data.data()+180);
    qToLittleEndian<quint32>(0x1000,data.data()+192);
    qToLittleEndian<quint32>(0x1080,data.data()+288);
    data.replace(312,6,".idata");
    qToLittleEndian<quint32>(640,data.data()+320);
    qToLittleEndian<quint32>(0x1000,data.data()+324);
    qToLittleEndian<quint32>(640,data.data()+328);
    qToLittleEndian<quint32>(384,data.data()+332);
    for (qsizetype i=0; i<imports.size(); ++i) {
        const int nameOffset = 0x100 + i*64;
        qToLittleEndian<quint32>(0x1000+nameOffset,data.data()+384+i*20+12);
        data.replace(384+nameOffset,imports[i].size(),imports[i]);
    }
    qToLittleEndian<quint32>(1,data.data()+512);
    qToLittleEndian<quint32>(0x11c0,data.data()+516);
    data.replace(832,delayed.size(),delayed);
    return data;
}

}

class BackendTest : public QObject
{
    Q_OBJECT

private slots:
    void migrationsUpgradeLegacyStampedDatabase()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.path());
        paths.ensure();
        {
            // An older build stamped user_version=3 before every legacy column existed.
            Database legacy(paths.database());
            legacy.query("CREATE TABLE binaries(id INTEGER PRIMARY KEY AUTOINCREMENT,sha256 TEXT NOT NULL UNIQUE,"
                         "size INTEGER NOT NULL,key_hash TEXT,created_at REAL NOT NULL)");
            legacy.query("CREATE TABLE verified_installations(sha256 TEXT NOT NULL,environment TEXT NOT NULL,"
                         "result_json TEXT NOT NULL,created_at REAL NOT NULL,PRIMARY KEY(sha256,environment))");
            legacy.query("CREATE TABLE apps(id INTEGER PRIMARY KEY AUTOINCREMENT,appid TEXT NOT NULL UNIQUE,"
                         "name TEXT NOT NULL,installed_at REAL NOT NULL)");
            legacy.query("INSERT INTO apps(appid,name,installed_at) VALUES('kept','Kept',1)");
            legacy.query("PRAGMA user_version = 3");
        }
        const auto columns=[](Database &db,const QString &table) {
            QStringList names;
            for (const auto &item : db.all("PRAGMA table_info("+table+")"))
                names.append(item.toObject()["name"].toString());
            return names;
        };
        {
            Database db(paths.database(),":/exeharbor/manager.sql");
            QCOMPARE(schemaVersion(db),managerSchemaVersion());
            QVERIFY(!db.one("SELECT name FROM sqlite_master WHERE name='idx_plans_binary_id'").isEmpty());
            QVERIFY(columns(db,"verified_installations").contains("profile_entry"));
            QVERIFY(columns(db,"apps").contains("has_main_window"));
            QVERIFY(columns(db,"binaries").contains("ai_rules_revision"));
            QVERIFY(columns(db,"attempts").contains("failure_owner"));
            QCOMPARE(value(db.one("SELECT name FROM apps WHERE appid='kept'"),"name"),QStringLiteral("Kept"));
            // Re-running is a no-op once the stamp is current.
            const auto again=migrate(db,managerMigrations());
            QVERIFY(again.applied.isEmpty());
            QCOMPARE(again.to,managerSchemaVersion());
        }
        // Read-only connections never migrate.
        Database readOnly(paths.database(),{},true);
        QCOMPARE(schemaVersion(readOnly),managerSchemaVersion());
    }

    void migrationsRollBackAndRefuseToDowngrade()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        Database db(directory.filePath("steps.db"));
        const QVector<Migration> failing{
            {1,QStringLiteral("create"),[](Database &target) { target.query("CREATE TABLE first_step(id INTEGER)"); }},
            {2,QStringLiteral("broken"),[](Database &) { throw Error(QStringLiteral("broken step")); }},
        };
        QVERIFY_EXCEPTION_THROWN(migrate(db,failing),Error);
        QCOMPARE(schemaVersion(db),0);
        QVERIFY(db.one("SELECT name FROM sqlite_master WHERE name='first_step'").isEmpty());

        const QVector<Migration> unordered{
            {2,QStringLiteral("b"),[](Database &) {}},
            {1,QStringLiteral("a"),[](Database &) {}},
        };
        QVERIFY_EXCEPTION_THROWN(migrate(db,unordered),Error);
        QCOMPARE(schemaVersion(db),0);

        const QVector<Migration> working{{1,QStringLiteral("create"),[](Database &target) {
            target.query("CREATE TABLE first_step(id INTEGER)"); }}};
        const auto applied=migrate(db,working);
        QCOMPARE(applied.applied,QStringList{QStringLiteral("create")});
        QCOMPARE(schemaVersion(db),1);

        db.query("PRAGMA user_version = 99");
        const auto newer=migrate(db,working);
        QVERIFY(newer.newerThanKnown);
        QVERIFY(newer.applied.isEmpty());
        QCOMPARE(schemaVersion(db),99);
    }

    void failureTaxonomyRegistersEverySourceReason()
    {
        const auto taxonomy=failureTaxonomy();
        QCOMPARE(taxonomy["schema_version"].toInt(),1);
        QVERIFY(failureTaxonomyRevision()>0);
        const auto owners=failureOwners();
        const auto codes=taxonomy["codes"].toObject();
        QVERIFY(codes.size()>100);
        const auto cases=parseJson(readFile(":/exeharbor/prompts/installer-cases.json")).toObject();
        for (auto it=codes.begin();it!=codes.end();++it) {
            const auto entry=it.value().toObject();
            QVERIFY2(owners.contains(value(entry,"owner")),qPrintable(it.key()));
            QVERIFY2(cases.contains(value(entry,"category")),qPrintable(it.key()));
            QVERIFY2(entry["retryable"].isBool(),qPrintable(it.key()));
        }
        // Every reason literal emitted by the backend must be registered.
        const QList<QRegularExpression> patterns{
            QRegularExpression(QStringLiteral(R"re(\{"reason",\s*"([a-z0-9_]+)"\})re")),
            QRegularExpression(QStringLiteral(R"re(\breason\s*=\s*QStringLiteral\("([a-z0-9_]+)"\))re")),
            QRegularExpression(QStringLiteral(R"re(\["reason"\]\s*=\s*(?:QStringLiteral\()?"([a-z0-9_]+)")re")),
        };
        const QDir sources(QString::fromUtf8(EXEHARBOR_SOURCE_DIR)+"/src");
        QStringList files;
        QDirIterator walk(sources.absolutePath(), {"*.cpp"}, QDir::Files, QDirIterator::Subdirectories);
        while (walk.hasNext()) {
            const auto rel=sources.relativeFilePath(walk.next());
            if (rel.startsWith("desktop_ui/") || rel.startsWith("verification_engine/probes/"))
                continue;
            files.append(rel);
        }
        QVERIFY(files.contains("ai_agent/task_session.cpp"));
        QVERIFY(files.contains("installation_engine/formal_stages_exec.cpp"));
        QStringList missing;
        for (const auto &file : files) {
            const auto text=QString::fromUtf8(readFile(sources.filePath(file)));
            for (const auto &pattern : patterns) {
                auto matches=pattern.globalMatch(text);
                while (matches.hasNext()) {
                    const auto code=matches.next().captured(1);
                    if (!codes.contains(code) && !missing.contains(code))
                        missing.append(file+": "+code);
                }
            }
        }
        QVERIFY2(missing.isEmpty(),qPrintable(missing.join(", ")));

        const auto blank=failureInfo("blank_window");
        QCOMPARE(blank.category,QStringLiteral("startup"));
        QVERIFY(blank.retryable);
        QVERIFY(!blank.message.isEmpty());
        QCOMPARE(failureInfo("wine_unimplemented_api").owner,QStringLiteral("wine_code"));
        const auto unknown=failureInfo("not_a_registered_code");
        QVERIFY(!unknown.known);
        QCOMPARE(unknown.category,QStringLiteral("unclassified"));
        QCOMPARE(unknown.owner,QStringLiteral("unresolved"));
    }

    void attemptsRecordTaxonomyAndBoundEvidence()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.path());
        paths.ensure();
        Database db(paths.database(),":/exeharbor/manager.sql");
        AttemptRecord record;
        record.taskId="task";
        record.source="task_stream";
        record.sha256=QString(64,'a');
        record.stage="trial";
        record.attempt=1;
        record.runtimeVerbs=QStringList{"vcrun2022","corefonts"};
        record.outcome="failed";
        record.failureCode="blank_window";
        record.failureOwner="wine_code";
        record.evidence={{"reason","blank_window"}};
        record.startedAt=10;
        record.finishedAt=12;
        const auto first=recordAttempt(db,record);
        QVERIFY(first>0);
        auto row=db.one("SELECT * FROM attempts WHERE id=?",{first});
        QCOMPARE(value(row,"failure_category"),QStringLiteral("startup"));
        QCOMPARE(value(row,"failure_owner"),QStringLiteral("wine_code"));
        QCOMPARE(value(row,"runtime_verbs_json"),QStringLiteral("[\"corefonts\",\"vcrun2022\"]"));
        QCOMPARE(row["taxonomy_revision"].toInt(),failureTaxonomyRevision());

        // Unregistered owners fall back to the taxonomy; failures without a code stay explicit.
        record.failureOwner="somebody";
        record.failureCode.clear();
        row=db.one("SELECT * FROM attempts WHERE id=?",{recordAttempt(db,record)});
        QCOMPARE(value(row,"failure_code"),QStringLiteral("unverified"));
        QCOMPARE(value(row,"failure_owner"),QStringLiteral("unresolved"));

        record.outcome="passed";
        record.failureCode="blank_window";
        row=db.one("SELECT * FROM attempts WHERE id=?",{recordAttempt(db,record)});
        QVERIFY(value(row,"failure_code").isEmpty());
        QVERIFY(value(row,"failure_owner").isEmpty());

        // Invalid input writes nothing; the quiet variant swallows the error.
        const auto before=db.one("SELECT count(*) AS total FROM attempts")["total"].toInt();
        record.outcome="unknown";
        QVERIFY_EXCEPTION_THROWN(recordAttempt(db,record),Error);
        QCOMPARE(recordAttemptQuietly(&db,record),qint64(-1));
        record.outcome="passed";
        record.sha256="not-a-sha";
        QVERIFY_EXCEPTION_THROWN(recordAttempt(db,record),Error);
        QCOMPARE(recordAttemptQuietly(nullptr,record),qint64(-1));
        QCOMPARE(db.one("SELECT count(*) AS total FROM attempts")["total"].toInt(),before);

        // Evidence stays valid JSON under the limit, dropping the largest values first.
        const QJsonObject large{{"log",QString(100000,'x')},{"reason","blank_window"},{"exit_code",3}};
        const auto bounded=boundedEvidence(large,2048);
        QVERIFY(compact(bounded).toUtf8().size()<=2048);
        QCOMPARE(bounded["reason"],QJsonValue("blank_window"));
        QCOMPARE(bounded["exit_code"].toInt(),3);
        QVERIFY(bounded["log"].toObject()["omitted_bytes"].toInt()>100000);
        QCOMPARE(boundedEvidence({{"reason","small"}},2048),QJsonObject({{"reason","small"}}));

        // Retention keeps the newest AttemptRetentionRows identifiers.
        record.sha256=QString(64,'b');
        db.query("INSERT INTO attempts(id,source,sha256,stage,outcome,started_at,finished_at) "
                 "VALUES(?,'cli',?,'trial','passed',1,1)",{AttemptRetentionRows*2,record.sha256});
        const auto newest=recordAttempt(db,record);
        QCOMPARE(newest,qint64(AttemptRetentionRows*2+1));
        QCOMPARE(db.one("SELECT min(id) AS oldest FROM attempts")["oldest"].toInt(),AttemptRetentionRows*2);
    }

    void emptyBurnInstallPlan()
    {
        const QByteArray header="[0123:0456][2026-12-08T21:42:57]";
        const auto plan=header+"i200: Plan begin, 2 packages, action: Install\r\n";
        const auto package=[&](const QByteArray &name) {
            return header+"i201: Planned package: "+name
                +", state: Absent, default requested: Present, ba requested: None, execute: None, rollback: None\r\n";
        };
        const auto done=header+"i299: Plan complete, result: 0x0\r\n"
            +header+"i399: Apply complete, result: 0x0, restart: None\r\n";
        const auto complete=plan+package("Core")+package("Resources")+done;
        QCOMPARE(installerLogEvidence(complete)["empty_package_transaction_observed"],QJsonValue(true));
        QVERIFY(!installerLogEvidence(complete,{},true).contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(QByteArray("primary log\f")+complete).contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(complete+complete).contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(plan+package("Core")+done).contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(plan+package("Core")+package("Core")+done).contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(QByteArray(complete).replace("ba requested: None","ba requested: Present"))
            .contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(complete+header+"i301: Applying execute package: Core, action: Install\r\n")
            .contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence(QByteArray(complete).replace("Apply complete, result: 0x0","Apply complete, result: 0x80070643"))
            .contains("empty_package_transaction_observed"));
    }

    void emptyPackageTransactionEvidence()
    {
        const QByteArray empty="solving: 0 tasks, update: no, use test packages: no\r\n"
                               "Augmented Transaction List: is empty\r\n";
        const QByteArray selected="solving: 78 tasks, update: no, use test packages: no\r\n"
                                  "Augmented Transaction List:\r\n";
        QCOMPARE(installerLogEvidence({},empty)["empty_package_transaction_observed"],QJsonValue(true));
        QVERIFY(!installerLogEvidence({},selected).contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence({},"Augmented Transaction List: is empty\n").contains("empty_package_transaction_observed"));
        QVERIFY(!installerLogEvidence({},empty,true).contains("empty_package_transaction_observed"));
    }

    void powerShellStubEvidence()
    {
        const auto stub=installerLogEvidence({},"01d0:fixme:powershell:wmain stub.\n");
        QVERIFY(stub["wine_powershell_stub_observed"]==true);
        QVERIFY(!installerLogEvidence({},"01d0:fixme:powershell:wmain stubbed.\n").contains("wine_powershell_stub_observed"));
        QVERIFY(!installerLogEvidence({},"untrusted prefix 01d0:fixme:powershell:wmain stub.\n").contains("wine_powershell_stub_observed"));
        QVERIFY(!installerLogEvidence({},"01d0:fixme:other:wmain stub.\n").contains("wine_powershell_stub_observed"));
        const auto redacted=redactPowerShellArguments("01d0:fixme:powershell:wmain stub.\n01d0:fixme:powershell:wmain argv[4] L\"private\"\nother\n");
        QVERIFY(!redacted.contains("private"));
        QVERIFY(redacted.contains("01d0:fixme:powershell:wmain stub."));
        QVERIFY(redacted.contains("other\n"));
        QCOMPARE(installerExecutionFailure(false,2,stub,{})["reason"].toString(),
                 installerExecutionFailure(false,2,{}, {})["reason"].toString());
    }
    void obsModuleRequiresImportsAndNamedExports()
    {
        QTemporaryDir temp;
        const auto sample=temp.filePath("unrelated-name.dll");
        const auto paths=Paths::under(temp.filePath("state"));
        auto data=peWithImports(1,{"obs.dll"},{});
        qToLittleEndian<quint16>(0x2002,data.data()+86);
        qToLittleEndian<quint32>(0x1140,data.data()+184);
        const auto exports=384+0x140;
        qToLittleEndian<quint32>(3,data.data()+exports+24);
        qToLittleEndian<quint32>(0x1180,data.data()+exports+32);
        int offset=0x1e0;
        int nameIndex=0;
        for (const QByteArray name : {"obs_module_load","obs_module_set_pointer","obs_module_ver"}) {
            qToLittleEndian<quint32>(0x1000+offset,data.data()+384+0x180+4*nameIndex++);
            data.replace(384+offset,name.size(),name);
            offset+=name.size()+1;
        }
        writeFile(sample,data);
        QCOMPARE(analyze(paths,sample,false).plan["module_interface"].toString(),QString("obs_module"));
        auto wrongImport=data;
        wrongImport.replace(640,7,"abc.dll");
        writeFile(sample,wrongImport);
        QVERIFY(!analyze(paths,sample,false).plan.contains("module_interface"));
        qToLittleEndian<quint32>(2,data.data()+exports+24);
        writeFile(sample,data);
        QVERIFY(!analyze(paths,sample,false).plan.contains("module_interface"));
    }

    void vulkanComponentRequiresBothArchitectureResults()
    {
        const QString hash="3f03bda2522d1d10d05461ce8a47364f9af6f5dc8642b7c45e43943dba164303";
        const auto contract=vulkanContract(hash);
        QJsonObject receipt{{"mode","vulkan_runtime"},{"package_sha256",hash},{"product_name",contract["product"]},
                            {"installed_files",contract["files"]},{"loader_api_version",contract["api_version"]},
                            {"device_enumeration",QJsonArray{"x86","x64"}}};
        QVERIFY(targetProof(DetectComponent,receipt));
        QVERIFY(!targetProof(DetectLogin,receipt));
        QVERIFY(!targetProof(DetectService,receipt));
        for (const auto &key : receipt.keys()) {
            auto copy=receipt;
            copy.remove(key);
            QVERIFY(!componentProof(copy));
        }
        auto partial=receipt;
        partial["device_enumeration"]=QJsonArray{"x64"};
        QVERIFY(!componentProof(partial));
        receipt["loader_api_version"]="1.4.0";
        QVERIFY(!componentProof(receipt));
    }

    void shellReceiptBindsRequiredHandlersAndFixture()
    {
        const auto catalog=parseJson(readFile(":/exeharbor/shell-contracts.json")).toObject();
        QVERIFY(!catalog.isEmpty());
        for (auto it=catalog.begin();it!=catalog.end();++it) {
            const auto item=it.value().toObject();
            const bool legacy=item["thumbnail_interface"]=="iextractimage";
            QJsonObject handlers{{"thumbnail",item["thumbnail"]}};
            if (legacy) handlers["thumbnail_interface"]="iextractimage";
            else handlers["properties"]=item["properties"];
            const auto resource=legacy?":/exeharbor/fixtures/shell-preview.pspimage":":/exeharbor/fixtures/shell-preview.ora";
            QJsonObject fixture{{"sha256",sha256(resource)},{"width",32},{"height",16},
                                {"left_rgb",legacy?"d72825":"c92a25"},{"right_rgb","21af47"}};
            QJsonObject proof{{"mode","shell_extension"},{"package_sha256",it.key()},{"product_name",item["product"]},
                              {"installed_files",item["files"]},{"shell_handlers",handlers},{"shell_fixture",fixture}};
            QVERIFY(targetProof(DetectComponent,proof));
            QVERIFY(!targetProof(DetectLogin,proof));
            QVERIFY(!targetProof(DetectService,proof));
            for (const auto &key : proof.keys()) {
                auto incomplete=proof;
                incomplete.remove(key);
                QVERIFY(!componentProof(incomplete));
            }
            auto incomplete=proof;
            handlers.remove(legacy?"thumbnail_interface":"properties");
            incomplete["shell_handlers"]=handlers;
            QVERIFY(!componentProof(incomplete));
            fixture["left_rgb"]="000000";
            proof["shell_fixture"]=fixture;
            QVERIFY(!componentProof(proof));
        }
    }

    void winMergeProofRequiresAProductOwnedConversion()
    {
        const auto catalog=QJsonDocument::fromJson(readFile(":/exeharbor/winmerge-contracts.json")).object();
        QVERIFY(!catalog.isEmpty());
        for (auto it=catalog.begin();it!=catalog.end();++it) {
            const auto item=it.value().toObject();
            const auto host=offlineRuntimeCatalog().value(value(item,"host")).toObject();
            QVERIFY(!allowedRuntimes().contains(value(item,"host")));
            QJsonObject file{{"path","%APPDATA%/WinMerge/MergePlugins/"+value(item,"driver")},
                             {"sha256",item["driver_sha256"]},{"arch","x64"}};
            QJsonObject proof{{"mode","winmerge_plugin"},{"package_sha256",it.key()},{"product_name",item["product"]},
                              {"installed_files",QJsonArray{file}},{"host_profile",item["host"]},{"host_sha256",host["entry_sha256"]},
                              {"unpacked_markers",item["markers"]},{"baseline_has_markers",false},{"plugin_loaded",true}};
            QVERIFY(targetProof(DetectComponent,proof));
            QVERIFY(!targetProof(DetectLogin,proof));
            QVERIFY(!targetProof(DetectService,proof));
            for (const auto &key : proof.keys()) {
                auto incomplete=proof;
                incomplete.remove(key);
                QVERIFY(!componentProof(incomplete));
            }
            proof["baseline_has_markers"]=true;
            QVERIFY(!componentProof(proof));
        }
    }

    void codecReceiptRequiresAllContractedEvidence()
    {
        const auto catalog=QJsonDocument::fromJson(readFile(":/exeharbor/vfw-contracts.json")).object();
        QVERIFY(!catalog.isEmpty());
        const auto digest=catalog.keys().first();
        const auto contract=catalog[digest].toObject();
        QJsonArray files;
        for (const auto &arch : QStringList{"x86","x64"}) {
            const auto directory=arch=="x86"?QStringLiteral("syswow64"):QStringLiteral("system32");
            files.append(QJsonObject{{"arch",arch},{"path","windows/"+directory+'/'+value(contract,"driver")},
                                     {"sha256",contract[arch]}});
        }
        QJsonObject proof{{"mode","vfw_codec"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"activated_handlers",contract["handlers"]},{"lossless_bgr24",contract["lossless_bgr24"]},
            {"decoded_bytes",1536},{"installed_files",files}};
        QVERIFY(targetProof(DetectComponent,proof));
        QVERIFY(!targetProof(DetectLogin,proof));
        QVERIFY(!targetProof(DetectService,proof));
        for (const auto &key : proof.keys()) {
            auto incomplete=proof;
            incomplete.remove(key);
            QVERIFY(!componentProof(incomplete));
        }
        files.removeLast();
        proof["installed_files"]=files;
        QVERIFY(!componentProof(proof));
    }

    void squirrelStubRequiresUniqueInstalledVersion()
    {
        QTemporaryDir dir;
        const QDir root(dir.path());
        QVERIFY(root.mkpath("packages") && root.mkpath("app-1.2.3"));
        const auto stub=root.filePath("Example.exe"),product=root.filePath("app-1.2.3/Example.exe");
        writeFile(root.filePath("Update.exe"),minimalPe(1));
        writeFile(root.filePath("packages/RELEASES"),"");
        writeFile(product,minimalPe(2));
        writeFile(stub,minimalPe(1));
        QVERIFY(squirrelProductEntry(stub).isEmpty());
        writeFile(stub,minimalPe(1)+QByteArrayLiteral("StubExecutable.pdb\0\\\0a\0p\0p\0-\0*\0"));
        QCOMPARE(squirrelProductEntry(stub),product);
        QVERIFY(root.mkdir("app-1.3.0"));
        QVERIFY(squirrelProductEntry(stub).isEmpty());
    }

    void wow64DispatcherRequiresInstalledNativeGuiAndDeclaredRelativePath()
    {
        QTemporaryDir work;
        QVERIFY(work.isValid() && QDir(work.path()).mkdir("x64"));
        const auto launcher=work.filePath("Viewer.exe"),native=work.filePath("x64/Viewer.exe");
        auto x86=minimalPe(1),x64=minimalPe(2,0x8664);
        qToLittleEndian<quint16>(2,x86.data()+156);
        qToLittleEndian<quint16>(2,x64.data()+156);
        x86.append(QByteArrayLiteral("IsWow64Process\0ShellExecuteExW\0"));
        writeFile(native,x64);
        writeFile(launcher,x86+QByteArrayLiteral("backup/x64\\Viewer.exe\0"));
        QVERIFY(!declaresWow64Entry(launcher,native));
        writeFile(launcher,x86+QByteArrayLiteral("x64\\Viewer.exe\0"));
        QVERIFY(declaresWow64Entry(launcher,native));
        writeFile(native,x86);
        QVERIFY(!declaresWow64Entry(launcher,native));
    }

    void blockingProductWindows()
    {
        for (const auto &caption : {"Error running pdflatex","Error Updating","cx_Freeze: Python error in main script"})
            QCOMPARE(blockingWindowReason({{"title",caption}}),QStringLiteral("application_error_window"));
        for (const auto &caption : {"Register Office Tab Enterprise","Activate License"})
            QCOMPARE(blockingWindowReason({{"title",caption}},"OfficeTabCenter.exe"),QStringLiteral("product_activation_required"));
        QVERIFY(blockingWindowReason({{"title","Register Editor"}},"register-editor.exe").isEmpty());
        for (const auto &caption : {"Disclaimer - App","Welcome","Please wait while the application opens"})
            QCOMPARE(blockingWindowReason({{"title",caption},{"editable",0}}),QStringLiteral("introductory_window_only"));
        QCOMPARE(blockingWindowReason({{"title","Welcome"},{"editable",0},{"fixed_dialog",true},{"startup_input_notice",true}}),
                 QStringLiteral("first_run_input_required"));
        QCOMPARE(blockingWindowReason({{"title","Welcome"},{"editable",0},{"fixed_dialog",true}}),
                 QStringLiteral("introductory_window_only"));
        QCOMPARE(blockingWindowReason({{"title","Welcome"},{"editable",0},{"fixed_dialog",false},{"startup_input_notice",true}}),
                 QStringLiteral("introductory_window_only"));
        QVERIFY(blockingWindowReason({{"title","Markdown Viewer - Welcome"}}).isEmpty());
        QCOMPARE(blockingWindowReason({{"title","Set a project name"},{"editable",1},{"fixed_dialog",true},{"startup_input_form",true}}),
                 QStringLiteral("first_run_input_required"));
        QVERIFY(blockingWindowReason({{"title","Set a project name"},{"editable",1},{"fixed_dialog",true}}).isEmpty());
        QCOMPARE(blockingWindowReason({{"title","Set a project name"},{"editable",1},{"fixed_dialog",false},{"startup_input_form",true}}),
                 QStringLiteral("first_run_input_required"));
        const QString question="Always show tabs for Microsoft Office?";
        QCOMPARE(blockingWindowReason({{"title",question},{"fixed_dialog",true},{"editable",0}}),
                 QStringLiteral("first_run_review_required"));
        QVERIFY(blockingWindowReason({{"title",question},{"fixed_dialog",false},{"editable",0}}).isEmpty());
        QVERIFY(blockingWindowReason({{"title",question},{"fixed_dialog",true},{"editable",1}}).isEmpty());
        const QString missingData="Unable to locate data";
        QCOMPARE(blockingWindowReason({{"title",missingData},{"fixed_dialog",true},{"editable",0}}),
                 QStringLiteral("first_run_review_required"));
        QVERIFY(blockingWindowReason({{"title",missingData},{"fixed_dialog",false},{"editable",0}}).isEmpty());
        QCOMPARE(blockingWindowReason({{"title","Error Connecting"},{"fixed_dialog",true},{"editable",0}}),
                 QStringLiteral("application_error_window"));
        QVERIFY(blockingWindowReason({{"title","Error Connecting"},{"fixed_dialog",false},{"editable",0}}).isEmpty());
        QVERIFY(blockingWindowReason({{"title","Error Lookup"}}).isEmpty());
        QCOMPARE(blockingWindowReason({{"title","Missing Requirement"},{"fixed_dialog",true},{"editable",0}}),
                 QStringLiteral("application_error_window"));
        QVERIFY(blockingWindowReason({{"title","Missing Requirement"},{"fixed_dialog",false},{"editable",0}}).isEmpty());
    }

    void rejectBundledHelpers()
    {
        QVERIFY(bundledHelperEntry("C:/Program Files/Docman/7za.exe","Docman Migration Agent"));
        QVERIFY(bundledHelperEntry("WSRegWizard.exe","Gadwin WebSnapshot"));
        QVERIFY(bundledHelperEntry("KmdUtil.exe","Sandboxie Classic"));
        QVERIFY(bundledHelperEntry("KeystoreCleaner.exe","Safeguard PDF Writer"));
        QVERIFY(!bundledHelperEntry("KeystoreCleaner.exe","PDC Keystore Cleaner"));
        QVERIFY(!bundledHelperEntry("7za.exe","7-Zip"));
        QVERIFY(!bundledHelperEntry("KmdUtil.exe","KmdUtil"));
        QVERIFY(!bundledHelperEntry("PCTI.DM10.Migration.Console.exe","Docman Migration Agent"));
    }

    void stableWindowEvidence()
    {
        QJsonObject proof{{"mode","main"}};
        QVERIFY(!stableWindowProof(proof));
        proof["window"]=QJsonObject{{"stable_samples",1},{"stable_ms",3000}};
        QVERIFY(!stableWindowProof(proof));
        proof["window"]=QJsonObject{{"stable_samples",2},{"stable_ms",1000}};
        QVERIFY(!stableWindowProof(proof));
        proof["mode"]="login";
        QVERIFY(stableWindowProof(proof));
        proof["mode"]="main";
        proof["window"]=QJsonObject{{"stable_samples",2},{"stable_ms",2500}};
        QVERIFY(stableWindowProof(proof));
    }
    void initTestCase() { Q_INIT_RESOURCE(backend); }

    void unrelatedGeckoCacheIsRejected()
    {
        QTemporaryDir cache;
        QVERIFY(cache.isValid());
        const auto before=qgetenv("EXEHARBOR_WINE_ADDON_CACHE");
        const auto restore=makeScopeGuard([&] {
            if (before.isNull()) qunsetenv("EXEHARBOR_WINE_ADDON_CACHE");
            else qputenv("EXEHARBOR_WINE_ADDON_CACHE",before);
        });
        qputenv("EXEHARBOR_WINE_ADDON_CACHE",QFile::encodeName(cache.path()));
        const auto filename=cache.filePath("wine-gecko-2.47.4-x86.msi");
        QFile invalid(filename);
        QVERIFY(invalid.open(QIODevice::WriteOnly));
        QVERIFY(invalid.resize(55187968));
        invalid.close();
        QVERIFY(cachedWineGecko("wine-11.16").isEmpty());
        QVERIFY(QFileInfo::exists(filename));
        QVERIFY(cachedWineGecko("wine-10.0").isEmpty());
    }

    void installationCaseRouting()
    {
        const auto cases=parseJson(readFile(":/exeharbor/prompts/installer-cases.json")).toObject();
        QVERIFY(cases.contains("unclassified"));
        for (auto it=cases.begin();it!=cases.end();++it) {
            const auto policy=it.value().toObject();
            QVERIFY(!policy["handling"].toString().isEmpty());
            // Reason codes are registered only in failure-taxonomy.json.
            QVERIFY2(!policy.contains("reasons"),qPrintable(it.key()));
        }
        const auto codes=failureTaxonomy().value("codes").toObject();
        QSet<QString> reachable;
        for (auto it=codes.begin();it!=codes.end();++it) {
            const auto category=value(it.value().toObject(),"category");
            QVERIFY2(cases.contains(category),qPrintable(it.key()));
            QCOMPARE(installationCase(it.key())["category"].toString(),category);
            reachable.insert(category);
        }
        for (auto it=cases.begin();it!=cases.end();++it)
            QVERIFY2(reachable.contains(it.key()),qPrintable(it.key()));
        // Codes that used to fall through to "unclassified" now reach their own policy.
        QCOMPARE(installationCase("wine_conpty_unsupported")["category"].toString(),QStringLiteral("wine_implementation"));
        QCOMPARE(installationCase("corrupted_or_truncated_installer")["category"].toString(),QStringLiteral("package"));
        QCOMPARE(installationCase("startup_verification")["category"].toString(),QStringLiteral("startup"));
        QCOMPARE(installationCase("windows_java_runtime_missing")["category"].toString(),QStringLiteral("dependency"));
        QCOMPARE(installationCase("first_run_vault_creation")["category"].toString(),QStringLiteral("wizard"));
        QCOMPARE(installationCase("first_run_input_required")["category"].toString(),QStringLiteral("wizard"));
        for (const auto reason : {"installer_host_application_required", "plugin_host_unavailable", "plugin_registration_unverified", "plugin_function_unverified"})
            QCOMPARE(installationCase(reason)["category"].toString(),QStringLiteral("host_component"));
        QCOMPARE(installationCase("blank_window")["category"].toString(),QStringLiteral("startup"));
        QCOMPARE(installationCase("wine_unimplemented_api")["category"].toString(),QStringLiteral("wine_implementation"));
        QCOMPARE(installationCase("new_vendor_error")["category"].toString(),QStringLiteral("unclassified"));
        QCOMPARE(installationCase({}),installationCase("new_vendor_error"));
    }

    void pluginHostRequirementMatchesExactPackageAndModule()
    {
        const QString package="aae3b5ff00d18c0268799c4ad8b58f985e9bc281a08806398d771e62930ad514";
        const QString module="113fdf40bc49d7ac94d590ca668ab20c375db65d7b55fa99aab9877bdb080ce5";
        const auto missing=pluginHostEvidence(package,module,"x64",{},{});
        QCOMPARE(value(missing,"reason"),QStringLiteral("installer_host_application_required"));
        const auto host=missing["host_requirement"].toObject();
        QCOMPARE(value(host,"version"),QStringLiteral("27.2.4"));
        QCOMPARE(value(host,"arch"),QStringLiteral("x64"));
        QCOMPARE(value(host,"state"),QStringLiteral("missing"));
        QVERIFY(!componentProof(missing));
        QVERIFY(pluginHostEvidence(package,module,"x86",{},{}).isEmpty());
        QVERIFY(pluginHostEvidence(package,QString(64,'1'),"x64",{},{}).isEmpty());
        QVERIFY(pluginHostEvidence(QString(64,'2'),module,"x64",{},{}).isEmpty());

        QTemporaryDir temporary;
        QVERIFY(temporary.isValid());
        QVERIFY(QDir(temporary.path()).mkdir("drive_c"));
        const auto otherHost=temporary.filePath("drive_c/other.exe");
        writeFile(otherHost,"not the reviewed host binary");
        QProcessEnvironment env;
        env.insert("WINEPREFIX",temporary.path());
        const auto mismatch=pluginHostEvidence(package,module,"x64",otherHost,env);
        QCOMPARE(value(mismatch,"reason"),QStringLiteral("plugin_host_unavailable"));
        QCOMPARE(value(mismatch["host_requirement"].toObject(),"state"),QStringLiteral("different_host_binary"));
        QVERIFY(!componentProof(mismatch));
    }

    void appDbImportsBronzeAndRequiresExactFileAndWineForRecovery()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.path());
        const auto file=directory.filePath("appdb.json");
        const QString hash(64,'a');
        const QString url="https://appdb.winehq.org/objectManager.php?iId=11&sClass=version&iTestingId=12";
        const QJsonObject bronze{{"product","Test application"},{"rating","Bronze"},{"source_url",url},
            {"installs","No, but has workaround"},{"runs","Yes"},{"used_workaround","No"},
            {"artifact_url","https://example.org/releases/setup.exe"},
            {"sha256",hash},{"arch","x86"},{"wine_version","wine-11.16"},{"win_version","win10"}};
        auto garbage=bronze;
        garbage["rating"]="garbage";
        garbage["source_url"]="https://appdb.winehq.org/objectManager.php?sClass=version&iId=12";
        const auto writeReports=[&](const QJsonArray &reports) {
            writeFile(file,compact(QJsonObject{{"format","exeharbor-winehq-appdb"},
                {"schema_version",1},{"reports",reports}}).toUtf8());
        };
        writeReports({bronze,garbage});
        const auto result=importAppDb(paths,file);
        QCOMPARE(result["imported"].toInt(),1);
        QCOMPARE(result["filtered"].toInt(),1);
        QCOMPARE(importAppDb(paths,file)["total"].toInt(),1);
        Database db(paths.database(),":/exeharbor/manager.sql");
        const QJsonObject plan{{"sha256",hash},{"arch","x86"},{"win_version","win7"},{"dependencies",QJsonArray{}}};
        const auto repair=appDbTrialOption(db,plan,"wine-11.16");
        QCOMPARE(repair["win_version"],QJsonValue("win10"));
        const auto codes=repair["reported_codes"].toObject();
        QCOMPARE(codes["install_code"],QJsonValue("appdb_install_workaround"));
        QCOMPARE(codes["run_code"],QJsonValue("appdb_run_yes"));
        QCOMPARE(codes["workaround_code"],QJsonValue("appdb_workaround_not_reported_used"));
        const auto snapshot=directory.filePath("public.sqlite3");
        exportAppDb(paths,snapshot,false);
        Database publicDb(snapshot,{},true);
        QCOMPARE(publicDb.one("SELECT install_code,run_code,workaround_code FROM appdb_report_codes"),codes);
        QVERIFY(appDbTrialOption(db,plan,"wine-11.15").isEmpty());
        QCOMPARE(repair["wine_version"],QJsonValue("wine-11.16"));
        QCOMPARE(repair["product"],QJsonValue("Test application"));
        auto different=plan;
        different["sha256"]=QString(64,'b');
        QVERIFY(appDbTrialOption(db,different,"wine-11.16").isEmpty());
        db.query("UPDATE compatibility_hints SET metadata_json=json_set(metadata_json,'$.source_requires_patched_wine',json('true'))");
        QVERIFY(appDbTrialOption(db,plan,"wine-11.16").isEmpty());
        QCOMPARE(db.one("SELECT count(*) AS total FROM verified_installations")["total"].toInt(),0);
        garbage["source_url"]=url;
        writeReports({garbage});
        QCOMPARE(importAppDb(paths,file)["total"].toInt(),0);
    }

    void compatibilityEvidenceSeparatesFilenameLeadsFromReusablePlans()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.path());
        paths.ensure();
        Database db(paths.database(),":/exeharbor/manager.sql");
        const QString hash(64,'a');
        const QString base="https://appdb.winehq.org/objectManager.php?sClass=version&iId=17&iTestingId=";
        QJsonObject report{{"product","Example Editor"},{"rating","gold"},{"product_version","2.1"},
            {"source_url",base+"100"},{"wine_version","wine-11.16"},{"runs","Yes"},
            {"windows_candidate","win10"},{"runtime_candidates",QJsonArray{"dotnet48","external command","dotnet48"}},
            {"source_workaround","raw text must stay local"},{"notes","private review notes"}};
        auto otherBinary=report;
        otherBinary["source_url"]=base+"101";
        otherBinary["sha256"]=QString(64,'b');
        auto older=report;
        older["source_url"]=base+"102";
        older["product_version"]="2.0";
        older.remove("runtime_candidates");
        auto unrelated=report;
        unrelated["source_url"]=base+"103";
        unrelated["product"]="Example Editor Tools";
        storeAppDbReports(db,{report,otherBinary,older,unrelated},AppDbReportOrigin::Import);

        const QJsonObject plan{{"name","0123_Vendor.Example.Editor_2.1_x64"},
            {"sha256",hash},{"arch","x64"},{"win_version","win7"}};
        const auto review=compatibilityEvidence(db,plan,"signature","wine-11.16");
        QCOMPARE(review["local_fingerprint"].toObject()["reuse_scope"],QJsonValue("dependencies"));
        QVERIFY(!review.contains("appdb_trial_option"));
        const auto leads=review["appdb_leads"].toArray();
        QCOMPARE(leads.size(),2);
        const auto lead=leads.first().toObject();
        QCOMPARE(lead["source_url"],QJsonValue(base+"100"));
        QCOMPARE(lead["version_matches_filename"],QJsonValue(true));
        QCOMPARE(lead["reuse_scope"],QJsonValue("investigate_only"));
        QCOMPARE(lead["runtime_candidates"].toArray(),QJsonArray{"dotnet48"});
        QCOMPARE(lead["reported_codes"].toObject()["run_code"],QJsonValue("appdb_run_yes"));
        QVERIFY(!compact(review).contains("raw text") && !compact(review).contains("private review"));
        QCOMPARE(leads.last().toObject()["version_matches_filename"],QJsonValue(false));
        QCOMPARE(leads.last().toObject()["runtime_candidates"].toArray(),QJsonArray{});

        auto bound=report;
        bound["source_url"]=base+"104";
        bound["sha256"]=hash;
        bound["arch"]="x64";
        bound["win_version"]="win10";
        bound["artifact_url"]="https://example.org/releases/editor.exe";
        storeAppDbReports(db,{bound},AppDbReportOrigin::Import);
        const auto matched=compatibilityEvidence(db,plan,"sha256","wine-11.16");
        QCOMPARE(matched["local_fingerprint"].toObject()["reuse_scope"],QJsonValue("analysis_plan"));
        QCOMPARE(matched["appdb_trial_option"].toObject()["source_url"],QJsonValue(base+"104"));
        QCOMPARE(matched["appdb_leads"].toArray(),leads);
        QVERIFY(!compatibilityEvidence(db,plan,"new","wine-11.15").contains("appdb_trial_option"));
        QCOMPARE(db.one("SELECT count(*) AS total FROM verified_installations")["total"].toInt(),0);
    }

    void msiDialogueObservationsRequireFailedActionAndStatus()
    {
        const QJsonObject condition{{"msi_failed_action","LaunchConditions"},{"msi_action_result",1603}};
        QCOMPARE(msiDiagnosisCode(condition),QStringLiteral("msi_launch_conditions_rejected"));
        auto fields=condition;
        fields["msi_failed_action"]="VSDCA_VsdLaunchConditions";
        QCOMPARE(msiDiagnosisCode(fields),msiDiagnosisCode(condition));
        fields["msi_failed_action"]="InstallFinalize";
        QVERIFY(msiDiagnosisCode(fields).isEmpty());
        fields={{"msi_failed_action","StartServices"},{"msi_action_result",1627}};
        QVERIFY(msiDiagnosisCode(fields).isEmpty());
        fields["msi_service_result"]=1053;
        QCOMPARE(msiDiagnosisCode(fields),QStringLiteral("msi_start_services_failed"));
        fields["msi_action_result"]=1603;
        QCOMPARE(msiDiagnosisCode(fields),QStringLiteral("msi_start_services_failed"));
        fields["msi_action_result"]=0;
        QVERIFY(msiDiagnosisCode(fields).isEmpty());
    }

    void msiDeferredActionCarriesItsOwnFailure()
    {
        const QByteArray customAction=
            "Action start 4:38:59: WixCreateInternetShortcuts.\r\n"
            "WixCreateInternetShortcuts:  Creating IUniformResourceLocatorW shortcut\r\n"
            "WixCreateInternetShortcuts:  Error 0x80030005: failed to save shortcut\r\n"
            "Action ended 4:38:59: WixCreateInternetShortcuts. Return value 0.\r\n"
            "Action start 4:38:59: WixRollbackInternetShortcuts.\r\n"
            "WixRemoveInternetShortcuts:  Error 0x80070103: failed to read attributes\r\n"
            "Action ended 4:38:59: WixRollbackInternetShortcuts. Return value 0.\r\n";
        const QByteArray status="MSI (s) (30:BC): MainEngineThread is returning 1603\r\n";
        const QByteArray trace="0230:err:msi:ITERATE_Actions Execution halted, action L\"InstallFinalize\" returned 1603\n";
        const auto evidence=installerLogEvidence(customAction+status,trace);
        QCOMPARE(value(evidence,"msi_failed_action"),QStringLiteral("InstallFinalize"));
        QCOMPARE(value(evidence,"msi_custom_action"),QStringLiteral("WixCreateInternetShortcuts"));
        QCOMPARE(value(evidence,"msi_custom_action_hresult"),QStringLiteral("0x80030005"));
        QCOMPARE(msiDiagnosisCode(evidence),QStringLiteral("msi_custom_action_failed"));
        QCOMPARE(value(installerExecutionFailure(false,1603,evidence,trace),"reason"),QStringLiteral("installer_failed"));
        const QByteArray wineEnd="Action ended 4:38:59: INSTALL. Return value 0.\r\n";
        QCOMPARE(msiDiagnosisCode(installerLogEvidence(customAction+wineEnd,trace)),QStringLiteral("msi_custom_action_failed"));
        QVERIFY(!installerLogEvidence(customAction+wineEnd).contains("msi_custom_action"));
        QVERIFY(!installerLogEvidence(customAction+"\n\f\n"+wineEnd,trace).contains("msi_custom_action"));
        QVERIFY(!installerLogEvidence(customAction,trace).contains("msi_custom_action"));
        QVERIFY(!installerLogEvidence(customAction+status,trace,true).contains("msi_custom_action"));
        QVERIFY(!installerLogEvidence(QByteArray(customAction).replace("Return value 0.","Return value 1.")+status,trace)
            .contains("msi_custom_action"));
        QVERIFY(!installerLogEvidence(customAction+QByteArray(customAction).replace("80030005","80070057")+status,trace)
            .contains("msi_custom_action"));
        QVERIFY(!installerLogEvidence(customAction+QByteArray(status).replace("1603","0")+"\n\f\n"+status,trace)
            .contains("msi_custom_action"));
    }

    void msiCustomActionExceptionExcludesRollback()
    {
        const QByteArray crash=
            R"(01d0:err:msi:__wine_msi_call_dll_function Custom action (L"C:\\users\\test\\Temp\\msi.tmp":"OnSetup") caused an exception: 0xc0000005)" "\n";
        const QByteArray halt=
            R"(00f4:err:msi:ITERATE_Actions Execution halted, action L"InstallExecute" returned 1603)" "\n";
        const QByteArray rollback=QByteArray(crash).replace("OnSetup","UndoSetup").replace("000005","000009");
        const auto evidence=installerLogEvidence({},crash+halt+rollback);
        QCOMPARE(value(evidence,"msi_failed_action"),QStringLiteral("InstallExecute"));
        QCOMPARE(value(evidence,"msi_custom_action_entry"),QStringLiteral("OnSetup"));
        QCOMPARE(value(evidence,"msi_custom_action_exception"),QStringLiteral("0xc0000005"));
        QCOMPARE(msiDiagnosisCode(evidence),QStringLiteral("msi_custom_action_failed"));
        QVERIFY(!evidence.contains("msi_custom_action_hresult"));
        for (const auto &trace : {crash,halt+rollback,crash+rollback+halt})
            QVERIFY(!installerLogEvidence({},trace).contains("msi_custom_action_exception"));
        QVERIFY(!installerLogEvidence({},crash+halt,true).contains("msi_custom_action_exception"));
    }

    void appDbRoundClassificationsPreserveAndResolveEvidence()
    {
        QTemporaryDir directory;
        const auto paths=Paths::under(directory.path());
        paths.ensure();
        Database db(paths.database(),":/exeharbor/manager.sql");
        QJsonObject item{{"product","Example"},{"rating","silver"},{"source_url","https://appdb.winehq.org/objectManager.php?sClass=version&iId=2&iTestingId=3"},
                         {"installs","Sometimes"},{"runs","Yes"},{"used_workaround","yes"}};
        const auto classify=[&] {
            db.query("BEGIN IMMEDIATE");
            const auto result=classifyAppDbReports(db);
            db.query("COMMIT");
            return result;
        };
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        QCOMPARE(classify()["newly_classified"].toInt(),1);
        QCOMPARE(value(db.one("SELECT * FROM appdb_report_classifications"),"install_code"),QStringLiteral("appdb_install_unknown"));
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_review_evidence WHERE active=1")["n"].toInt(),2);
        QCOMPARE(classify()["classified"].toInt(),0);
        item["workaround_detail_checked"]=true;
        item["source_workaround"]=QStringLiteral(" \t—-\n");
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_review_evidence WHERE active=1 AND kind='detail_without_recipe'")["n"].toInt(),1);
        const auto raw=db.one("SELECT json_extract(metadata_json,'$.source_workaround') AS description FROM compatibility_hints");
        QCOMPARE(value(raw,"description"),QStringLiteral(" \t—-\n"));
        item["installs"]="Yes";
        item["source_workaround"]="- A setting without a mapped action";
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        const auto repeated=classify();
        QCOMPARE(repeated["newly_classified"].toInt(),0);
        QCOMPARE(repeated["classified"].toInt(),1);
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_review_evidence WHERE active=0")["n"].toInt(),3);
        QCOMPARE(value(db.one("SELECT kind FROM appdb_review_evidence WHERE active=1"),"kind"),QStringLiteral("unmapped_workaround"));
        item["runtime_candidates"]=QJsonArray{"dotnet48"};
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        QCOMPARE(value(db.one("SELECT kind FROM appdb_review_evidence WHERE active=1"),"kind"),QStringLiteral("workaround_candidate_review"));
        item["runtime_candidates"]=QJsonArray{};
        item["source_workaround"]=QStringLiteral(" \t�—�\n");
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        const auto unreadable=db.one("SELECT kind,raw_value FROM appdb_review_evidence WHERE active=1");
        QCOMPARE(value(unreadable,"kind"),QStringLiteral("unreadable_workaround"));
        QCOMPARE(unreadable["raw_value"],item["source_workaround"]);
        item["source_workaround"]=QStringLiteral("� A setting without a mapped action");
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        QCOMPARE(value(db.one("SELECT kind FROM appdb_review_evidence WHERE active=1"),"kind"),QStringLiteral("unmapped_workaround"));
        const auto checkRendererReport=[&](const QString &text, const QString &kind) {
            item["source_workaround"]=text;
            storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
            classify();
            QCOMPARE(value(db.one("SELECT kind FROM appdb_review_evidence WHERE active=1"),"kind"),kind);
        };
        checkRendererReport("Set DirectDrawRenderer to GDI.","legacy_ddraw_renderer");
        checkRendererReport("Winetricks: ddr = opengl","legacy_ddraw_renderer");
        checkRendererReport("Switch renderer=gdi.","unmapped_workaround");
        checkRendererReport("An unrelated myddr=gdi value.","unmapped_workaround");
        checkRendererReport("Set DirectDrawRenderer to gdiFallback.","unmapped_workaround");
        item["source_workaround"]="Use ddr=gdi and dotnet48.";
        item["runtime_candidates"]=QJsonArray{"dotnet48"};
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_review_evidence WHERE active=1 AND kind IN "
                        "('legacy_ddraw_renderer','workaround_candidate_review')")["n"].toInt(),2);
        QCOMPARE(value(db.one("SELECT workaround_code FROM appdb_report_classifications"),"workaround_code"),
                 QStringLiteral("appdb_workaround_used"));
        item["source_workaround"]="";
        item["runtime_candidates"]=QJsonArray{};
        item["source_requires_patched_wine"]=true;
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        const auto patched=db.one("SELECT field,kind,raw_value FROM appdb_review_evidence WHERE active=1");
        QCOMPARE(value(patched,"kind"),QStringLiteral("historical_patched_wine_build"));
        QCOMPARE(value(patched,"field"),QStringLiteral("additional_comments"));
        QVERIFY(value(patched,"raw_value").isEmpty());
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_review_evidence WHERE active=1")["n"].toInt(),1);
        item["source_requires_patched_wine"]=false;
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        QCOMPARE(value(db.one("SELECT kind FROM appdb_review_evidence WHERE active=1"),"kind"),QStringLiteral("detail_without_recipe"));
        item["rating"]="garbage";
        storeAppDbReports(db,{item},AppDbReportOrigin::Catalog);
        classify();
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_report_classifications")["n"].toInt(),0);
        QCOMPARE(db.one("SELECT count(*) AS n FROM appdb_review_evidence WHERE active=1")["n"].toInt(),0);
    }

    void appDbCatalogResumesAndPreservesInstallerBindings()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.path());
        const auto source=QStringLiteral("https://appdb.winehq.org/objectManager.php?sClass=version&iId=11&iTestingId=100");
        const auto file=directory.filePath("bound-report.json");
        const QString hash(64,'a');
        writeFile(file,compact(QJsonObject{{"format","exeharbor-winehq-appdb"},{"schema_version",1},
            {"reports",QJsonArray{QJsonObject{{"source_url",source},{"product","App"},{"rating","gold"},{"sha256",hash},
             {"arch","x86"},{"wine_version","wine-11.16"},{"win_version","win10"},{"notes","locally reviewed"},
             {"runtime_verbs",QJsonArray{"d3dcompiler_43"}}}}}}).toUtf8());
        QCOMPARE(importAppDb(paths,file)["total"].toInt(),1);

        const QByteArray prefix="<html><head><title>WineHQ - test</title></head><body>";
        const QByteArray suffix="</body></html>";
        QByteArray reportNote="There is no need to patch and compile Wine.";
        QStringList calls;
        const AppDbFetcher fetch=[&](const QUrl &url) {
            const QUrlQuery query(url);
            const auto app=query.queryItemValue("iId");
            const auto test=query.queryItemValue("iTestingId");
            const auto page=query.queryItemValue("iPage");
            QByteArray content;
            if (page=="1") {
                calls.append("list");
                content=R"(<div class="text-center">Page <b>1</b> of <b>1</b></div>
                    <table class="whq-table-full"><tr><td><a href="?sClass=application&amp;iId=10">App</a></td></tr></table>)";
            } else if (app=="10") {
                calls.append("application");
                content=R"(<table class="whq-table-full"><thead><tr><td>Version</td><td>Test results</td></tr></thead>
                    <tr><td><a href="?sClass=version&amp;iId=11">1.0</a></td><td>3</td></tr></table>)";
            } else {
                calls.append((test.isEmpty()?"version/":"report/")+query.queryItemValue("bShowAll"));
                content=R"(<div id="collapse-tests"><div><p><b>Workarounds</b></p>
                    <p>Install d3dcompiler_43 and select Windows 10.</p><p><b>What was not tested</b></p>
                    <p><b>Additional Comments</b></p><p>REPORT_NOTE</p></div></div>
                    <div><p><b>Additional Comments</b></p><p>Patch and compile Wine on another system.</p></div>
                    <table class="whq-table"><thead><tr><td></td><td>Operating system</td><td>Test date</td>
                    <td>Wine version</td><td>Installs?</td><td>Runs?</td><td>Used<br>Workaround?</td><td>Rating</td>
                    <td>Submitter</td><td></td></tr></thead>
                    <tr data-donav="?sClass=version&amp;iId=11&amp;iTestingId=100"><td>Current</td><td>Debian</td>
                    <td>Jul 14 2026</td><td>11.5-staging</td><td>Yes</td><td>Yes</td><td>Yes</td><td>Bronze</td></tr>
                    <tr data-donav="?sClass=version&amp;iId=11&amp;iTestingId=101"><td>Show</td><td>Debian</td>
                    <td>Jul 15 2026</td><td>11.5</td><td>No</td><td>No</td><td>No</td><td>Garbage</td></tr>
                    </table>)";
                content.replace("REPORT_NOTE",reportNote);
            }
            return HttpReply{200,prefix+content+suffix,{{"content-type","text/html"}}};
        };
        const auto first=syncAppDb(paths,2,fetch);
        QCOMPARE(first["last_round"].toObject()["processed"].toInt(),2);
        QCOMPARE(first["queue"].toObject()["version"].toObject()["completed"].toInt(),0);
        const auto second=syncAppDb(paths,4,fetch);
        QCOMPARE(calls,QStringList({"list","application","version/true","report/true"}));
        QVERIFY(second["completed_at"].toDouble()==0);
        QCOMPARE(second["reports"].toInt(),1);
        QCOMPARE(second["verified_bindings"].toInt(),0);
        QCOMPARE(second["last_round"].toObject()["deferred"].toInt(),1);
        const auto coverage=second["report_coverage"].toObject();
        QCOMPARE(coverage["declared"].toInt(),3);
        QCOMPARE(coverage["read"].toInt(),2);
        QCOMPARE(coverage["version_gaps"].toInt(),1);
        QCOMPARE(second["last_round"].toObject()["filtered"].toInt(),1);
        Database db(paths.database(),":/exeharbor/manager.sql");
        const auto report=db.one("SELECT * FROM compatibility_hints WHERE source_url=?",{source});
        QCOMPARE(report["sha256"].toString(),hash);
        QCOMPARE(report["wine_version"].toString(),QStringLiteral("wine-11.16"));
        QCOMPARE(report["rating"].toString(),QStringLiteral("bronze"));
        QCOMPARE(report["notes"].toString(),QStringLiteral("locally reviewed"));
        const auto facts=parseJson(report["metadata_json"].toString().toUtf8()).toObject();
        QCOMPARE(facts["reported_wine_version"].toString(),QStringLiteral("wine-11.5-staging"));
        QCOMPARE(facts["windows_candidate"].toString(),QStringLiteral("win10"));
        QCOMPARE(facts["runtime_candidates"].toArray(),QJsonArray{"d3dcompiler_43"});
        QCOMPARE(facts["source_requires_patched_wine"],QJsonValue(false));
        QCOMPARE(db.one("SELECT count(*) AS total FROM verified_installations")["total"].toInt(),0);
        QCOMPARE(syncAppDb(paths,2,fetch)["last_round"].toObject()["requests"].toInt(),0);
        reportNote="Setup: 1) Compile &amp; install patched Wine. 2) Run the setup program.";
        db.query("UPDATE appdb_sync_queue SET done=0,next_at=0 WHERE kind='report' AND object_id=100 AND version_id=11");
        QCOMPARE(syncAppDb(paths,1,fetch)["last_round"].toObject()["requests"].toInt(),1);
        QCOMPARE(db.one("SELECT json_extract(metadata_json,'$.source_requires_patched_wine') AS flag "
                        "FROM compatibility_hints WHERE source_url=?",{source})["flag"].toInt(),1);

        const auto restrictedPaths=Paths::under(directory.filePath("restricted"));
        const AppDbFetcher throttled=[](const QUrl &) { return HttpReply{429,{},{{"retry-after","3600"}}}; };
        const auto blocked=syncAppDb(restrictedPaths,8,throttled);
        QCOMPARE(blocked["last_round"].toObject()["requests"].toInt(),1);
        QVERIFY(blocked["not_before"].toDouble()>now()+3500);
        QCOMPARE(syncAppDb(restrictedPaths,8,throttled)["last_round"].toObject()["requests"].toInt(),0);
    }

    void appDbReviewedBindingAndPortableSnapshot()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.filePath("source"));
        const auto other=Paths::under(directory.filePath("imported"));
        const auto sample=directory.filePath("setup.exe");
        writeFile(sample,minimalPe(42));
        const auto hash=sha256(sample);
        const QString source="https://appdb.winehq.org/objectManager.php?sClass=version&iId=17&iTestingId=100";
        const auto bundle=directory.filePath("reports.json");
        const auto reviewFile=directory.filePath("review.json");
        QJsonObject report{{"source_url",source},{"product","Fixture"},{"rating","silver"},
            {"wine_version","wine-11.16"},{"reported_wine_version","wine-11.16"},{"notes","private conversation"},
            {"source_workaround","unreviewed comment"}};
        writeFile(bundle,compact(QJsonObject{{"format","exeharbor-winehq-appdb"},{"schema_version",1},
            {"reports",QJsonArray{report}}}).toUtf8());
        QCOMPARE(importAppDb(paths,bundle)["total"].toInt(),1);
        QVERIFY(matchAppDb(paths,sample,"wine-11.16")["exact"].toArray().isEmpty());
        QJsonObject review{{"source_url",source},{"sha256",hash},{"arch","x86"},{"wine_version","wine-11.16"},
            {"win_version","win10"},{"artifact_url","https://example.org/releases/setup.exe"}};
        auto incorrect=review;
        incorrect["arch"]="x64";
        writeFile(reviewFile,compact(incorrect).toUtf8());
        QVERIFY_EXCEPTION_THROWN(bindAppDb(paths,sample,"wine-11.16",reviewFile),Error);
        writeFile(reviewFile,compact(review).toUtf8());
        QVERIFY_EXCEPTION_THROWN(bindAppDb(paths,sample,"wine-11.16-staging",reviewFile),Error);
        QCOMPARE(bindAppDb(paths,sample,"wine-11.16",reviewFile)["exact"].toArray().size(),1);
        QCOMPARE(importAppDb(paths,bundle)["total"].toInt(),1);
        QCOMPARE(matchAppDb(paths,sample,"wine-11.16")["exact"].toArray().size(),1);
        QVERIFY(matchAppDb(paths,sample,"wine-11.16-staging")["exact"].toArray().isEmpty());
        const auto snapshot=directory.filePath("appdb.sqlite3");
        QCOMPARE(exportAppDb(paths,snapshot,false)["reports"].toInt(),1);
        QVERIFY_EXCEPTION_THROWN(exportAppDb(paths,snapshot,false),Error);
        Database exported(snapshot,{},true);
        const auto codes=exported.one("SELECT * FROM appdb_report_codes");
        QCOMPARE(codes["install_code"],QJsonValue("appdb_install_unknown"));
        QCOMPARE(codes["run_code"],QJsonValue("appdb_run_unknown"));
        QCOMPARE(codes["workaround_code"],QJsonValue("appdb_workaround_unknown"));
        const auto portable=value(exported.one("SELECT bundle FROM appdb_report_bundle"),"bundle");
        QVERIFY(!portable.contains("private conversation"));
        QVERIFY(!portable.contains("unreviewed comment"));
        writeFile(bundle,portable.toUtf8());
        QCOMPARE(importAppDb(other,bundle)["total"].toInt(),1);
        QCOMPARE(matchAppDb(other,sample,"wine-11.16")["exact"].toArray().size(),1);
        Database target(other.database(),{},true);
        QCOMPARE(target.one("SELECT count(*) AS total FROM verified_installations")["total"].toInt(),0);
    }

    void appDbResumesFromFailedPageWithoutBlockingOtherJobs()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto paths=Paths::under(directory.path());
        bool online=false;
        const AppDbFetcher fetch=[&](const QUrl &url) {
            const auto page=QUrlQuery(url).queryItemValue("iPage");
            if (page=="2" && !online)
                throw Error("Connection interrupted");
            QByteArray body="<html><head><title>WineHQ</title></head><body>";
            if (!page.isEmpty())
                body+="<div class='text-center'>Page "+page.toLatin1()+" of 2</div>"
                      "<table class='whq-table'><tr><td><a href='?sClass=application&amp;iId=10'>"
                      "Fixture</a></td></tr></table>";
            else
                body+="<table class='whq-table'></table>";
            return HttpReply{200,body+"</body></html>",{{"content-type","text/html"}}};
        };
        QCOMPARE(syncAppDb(paths,1,fetch)["last_round"].toObject()["processed"].toInt(),1);
        const auto interrupted=syncAppDb(paths,4,fetch);
        QCOMPARE(interrupted["last_round"].toObject()["deferred"].toInt(),1);
        QCOMPARE(interrupted["last_round"].toObject()["processed"].toInt(),1);
        QCOMPARE(interrupted["completed_at"].toInt(),0);
        Database db(paths.database(),{},false);
        db.query("UPDATE appdb_sync_queue SET next_at=0 WHERE kind='list' AND object_id=2");
        online=true;
        const auto resumed=syncAppDb(paths,4,fetch);
        QCOMPARE(resumed["last_round"].toObject()["requests"].toInt(),1);
        QVERIFY(resumed["completed_at"].toDouble()>0);
    }

    void classicFrameworkComesFromTheProductStartupDeclaration()
    {
        const auto config=QByteArrayLiteral(
            "<configuration><startup><supportedRuntime version='v4.0' sku='.NETFramework,Version=v4.6.2'/>"
            "</startup></configuration>");
        QCOMPARE(declaredClassicFramework(config),QStringLiteral("4.6.2"));
        QVERIFY(declaredClassicFramework(QByteArray(config).replace("startup","appSettings")).isEmpty());
        QVERIFY(declaredClassicFramework(QByteArray(config).replace(".NETFramework",".NETCoreApp")).isEmpty());
        QVERIFY(declaredClassicFramework(QByteArrayLiteral(
            "<configuration><startup><supportedRuntime version='v2.0.50727'/>"
            "<supportedRuntime version='v4.0'/></startup></configuration>")).isEmpty());
        QVERIFY(declaredClassicFramework(config+"<configuration/>").isEmpty());
        const auto contract=reviewedManagedInstaller("bf51712c02cf9ccc90453d80f4620e5182b3c144df2ac1857aeb3b4d5dd937ab");
        QCOMPARE(value(contract,"installer"),QStringLiteral("nsis"));
        QVERIFY(isSha(value(contract,"entry_sha256")));
        QVERIFY(isSha(value(contract,"configuration_sha256")));
        QVERIFY(reviewedManagedInstaller(QString(64,'0')).isEmpty());
    }

    void activeFrameworkExtractionAtInstallerTimeout()
    {
        const QByteArray started="exeharbor framework extraction=NDP45\r\n";
        const QByteArray finished="exeharbor framework extraction=finished\r\n";
        const auto active=installerLogEvidence({},started,true);
        QCOMPARE(active["framework_extraction_observed"],QJsonValue(true));
        QCOMPARE(classicFrameworkVersion(active),QStringLiteral("4.5"));
        QCOMPARE(installerExecutionFailure(true,-1,active,started)["reason"],QJsonValue("installer_framework_missing"));
        QVERIFY(!installerLogEvidence({},started).contains("framework_extraction_observed"));
        QVERIFY(!installerLogEvidence({},started+finished,true).contains("framework_extraction_observed"));
        QVERIFY(!installerLogEvidence({},"unowned warning: "+started,true).contains("framework_extraction_observed"));
    }

    void reviewedInstallerWindowsFloor()
    {
        const QString reviewed="749432b8857034d8f9084e5818f70a3d94fc9563368e7acc5e6329c9cced4cb4";
        const QString viewer="54da34f75fe9f9e5ee3342458b6e6e49864c900aaf061f0816a080ce67d876a4";
        const QString unknown(64,'0');
        const auto previous=qgetenv("EXE_MANAGER_WIN_VERSION");
        const auto restore=makeScopeGuard([&] {
            if (previous.isNull()) qunsetenv("EXE_MANAGER_WIN_VERSION");
            else qputenv("EXE_MANAGER_WIN_VERSION",previous);
        });
        qputenv("EXE_MANAGER_WIN_VERSION","win7");
        QCOMPARE(installerWindowsVersion(reviewed,"x64"),QStringLiteral("win10"));
        QCOMPARE(installerWindowsVersion(viewer,installerTargetArchitecture(viewer,"x86")),QStringLiteral("win10"));
        QCOMPARE(installerWindowsVersion(unknown,"x64"),QStringLiteral("win7"));
        qputenv("EXE_MANAGER_WIN_VERSION","win11");
        QCOMPARE(installerWindowsVersion(reviewed,"x64"),QStringLiteral("win11"));
        QCOMPARE(installerWindowsVersion(viewer,"x64"),QStringLiteral("win11"));
    }

    void reviewedInstallerPayloadArchitecture()
    {
        const QString firefox="b409ff5af3419214f11f928e67b1f44c1ad0f8a46f7db7e697caedefa02a6d2a";
        const QString viewer="54da34f75fe9f9e5ee3342458b6e6e49864c900aaf061f0816a080ce67d876a4";
        QCOMPARE(silentArguments("manifest-exe",firefox),QStringLiteral("/S"));
        QCOMPARE(installerTargetArchitecture(firefox,"x86"),QStringLiteral("x64"));
        QCOMPARE(installerTargetArchitecture(firefox,"x64"),QStringLiteral("x64"));
        QCOMPARE(silentArguments("manifest-exe",viewer),QStringLiteral("/S"));
        QCOMPARE(installerTargetArchitecture(viewer,"x86"),QStringLiteral("x64"));
        QCOMPARE(installerTargetArchitecture(QString(64,'0'),"x86"),QStringLiteral("x86"));
    }

    void startupDataRequiresTheReviewedPackage()
    {
        const auto profile=reviewedStartupData("adaa56618c66142f0c86f0b0530efafc3929b241f77d8ba73772f4ab217f8e54");
        QCOMPARE(value(profile,"filename"),QStringLiteral("corewifidata.bdf"));
        QVERIFY(isSha(value(profile,"sha256")));
        QVERIFY(isSha(value(profile,"entry_sha256")));
        QVERIFY(reviewedStartupData(QString(64,'0')).isEmpty());
    }

    void visualWizardRequiresTheReviewedPackage()
    {
        const QString reviewed="f02a8ccde914d7371c09dba30f2f1a082ccdb1736a1097daa47fae487e3000de";
        const auto profile=reviewedVisualWizard(reviewed);
        QCOMPARE(value(profile,"owner"),QStringLiteral("setup.exe"));
        QCOMPARE(profile["samples"].toArray().size(),4);
        QVERIFY(reviewedVisualWizard(QString(64,'0')).isEmpty());
        QVERIFY(reviewedVisualWizard("TheWorld.exe").isEmpty());
    }

    void nativeWindowsHostRequiresAReviewedDigest()
    {
        const QString reviewed="a54d847bc7da71e7e291ba321c80cf6e2f0345b20e399f11670378912d0db14a";
        const auto result=nativeWindowsHostRequirement(reviewed);
        QCOMPARE(value(result,"reason"),QStringLiteral("native_windows_host_required"));
        QCOMPARE(value(result,"sha256"),reviewed);
        QCOMPARE(value(result,"failure_owner"),QStringLiteral("external_host"));
        QCOMPARE(value(result,"native_windows_operation"),QStringLiteral("windows_feature_upgrade"));
        QCOMPARE(value(installationCase(value(result,"reason")),"category"),QStringLiteral("native_windows_host"));
        const auto wsl=nativeWindowsHostRequirement("473d25f2416bf6b01b1ba9ba8853f15dd2f2f3480f576bcef35480414119d68a");
        QCOMPARE(value(wsl,"reason"),QStringLiteral("native_windows_host_required"));
        QCOMPARE(value(wsl,"failure_owner"),QStringLiteral("external_host"));
        QCOMPARE(value(wsl,"native_windows_operation"),QStringLiteral("windows_subsystem_for_linux"));
        QVERIFY(nativeWindowsHostRequirement(QString(64,'a')).isEmpty());
        QVERIFY(nativeWindowsHostRequirement("Windows10UpgraderApp.exe").isEmpty());
    }

    void applicationWindowsRuleIsBoundToTheInstallerAndProduct()
    {
        const auto profile=installerApplicationWindows("49aa06eaffe431f05687109fee25f66781abbe1108f3f8ca78c79bdec8753420");
        QCOMPARE(value(profile,"entry"),QStringLiteral("ImgBurn.exe"));
        QCOMPARE(value(profile,"entry_sha256"),
                 QStringLiteral("02c74678128a9dfef58eab5abe269382c6b4862440c26c22cde7b83868f478f1"));
        QCOMPARE(value(profile,"version"),QStringLiteral("winxp"));
        QVERIFY(installerApplicationWindows(QString(64,'a')).isEmpty());
        QVERIFY(installerApplicationWindows("ImgBurn.exe").isEmpty());
    }

    void nativeMessagingRequiresAFramedParserErrorAndPinnedReceipt()
    {
        const QByteArray response=R"({"IsSuccess":false,"Exception":"LineNumber: 0 | BytePositionInLine: 1."})";
        const auto framed=[](const QByteArray &body) {
            QByteArray result(4,'\0');
            qToLittleEndian<quint32>(quint32(body.size()),result.data());
            return result+body;
        };
        QVERIFY(nativeMessagingParseError(framed(response)));
        QVERIFY(!nativeMessagingParseError(response));
        QVERIFY(!nativeMessagingParseError(framed(response)+'x'));
        QVERIFY(!nativeMessagingParseError(framed(R"({"IsSuccess":false,"Exception":"Could not load DLL"})")));
        QVERIFY(!nativeMessagingParseError(framed(R"({"IsSuccess":true,"Exception":"LineNumber: 0 BytePositionInLine: 1"})")));

        const QString sha="49a508cfeeba76f057a6751d8172148aedf44e55721a137ef458088a93011ad3";
        auto proof=nativeMessagingReceipt(sha);
        QVERIFY(componentProof(proof));
        QVERIFY(targetProof(DetectComponent,proof));
        QVERIFY(!targetProof(DetectLogin,proof));
        proof.remove("native_messaging");
        QVERIFY(!componentProof(proof));
    }

    void exactInstallerProfilesAndLicenseActions()
    {
        const QString hash="5ebe8ffa3e2a78b521ec3502e8f07df344c48fb04f00ce492e9319aef16c84f6";
        QCOMPARE(silentArguments("manifest-exe",hash),QStringLiteral("/S"));
        QCOMPARE(installerLogFamily("manifest-exe","1516f906dbf858491f83375300691b50c7b7d9e47ec4a4f8921baaeaa153c2d4"),QStringLiteral("inno"));
        QCOMPARE(installerLogFamily("manifest-exe","9def9cb60000bcc9dc22c040a8a2553b36b98bac215cd1c2039f785cd6d5ed17"),QStringLiteral("wix"));
        QVERIFY(installerLogFamily("manifest-exe",QString(64,'0')).isEmpty());
        QCOMPARE(bundledComponentMsi("c5e273a4a16ab4d5471e91c7477719a2f45ddadb76c7f98a38fa5074a6838654")["member"].toString(),QStringLiteral("vc_red.msi"));
        QVERIFY(bundledComponentMsi(QString(64,'0')).isEmpty());
        QCOMPARE(installerLogFamily("msi",{}),QStringLiteral("msi"));
        QVERIFY(silentArguments("manifest-exe",QString(64,'0')).isEmpty());
        const auto cache=installerCacheFor("f48d3f3e4eddcaf39c4665e7953e177589006e8ed86772ce782f2b1c4ffb4c0f","user-bootstrap-cache");
        QVERIFY(!cache.isEmpty());
        QVERIFY(!allowedRuntimes().contains(cache));
        QVERIFY(installerCacheFor(hash,"user-bootstrap-cache").isEmpty());
        const QString setup="dd255e8b8e59a0fff25a0e09959a2c76f10fce91bfdc8ab931d3436f483fce51";
        const auto archive=installerCacheFor(setup,"installer-payload","x64");
        QCOMPARE(archive,QStringLiteral("syncthing-windows-amd64-2.1.1"));
        QVERIFY(installerCacheFor(setup,"installer-payload","x86").isEmpty());
        QVERIFY(installerCacheFor(hash,"installer-payload","x64").isEmpty());
        QVERIFY(!allowedRuntimes().contains(archive));
        const QString webSetup="fc064eb66eaf7580e95bf89be8b84831b1b86fcea54bf4b3a85a997c836fe604";
        const auto webArchive=installerCacheFor(webSetup,"installer-payload","x64");
        QCOMPARE(webArchive,QStringLiteral("gmetrix-smse-7.1.17-ia32"));
        QCOMPARE(installerCacheFor(webSetup,"installer-payload","x86"),webArchive);
        QCOMPARE(offlineRuntimeCatalog().value(webArchive).toObject().value("arch").toString(),QStringLiteral("x86"));
        QVERIFY(installerCacheFor(webSetup,"installer-payload","arm64").isEmpty());
        QVERIFY(!allowedRuntimes().contains(webArchive));
        const QString fifoSetup="fe26b2c19029994bbd25f9e96d1999eb5d0ddc0e78367982409bc1e192f557d6";
        const auto fifoArchive=installerCacheFor(fifoSetup,"installer-payload","x64");
        QCOMPARE(fifoArchive,QStringLiteral("fifo-1.3.1-x64"));
        QCOMPARE(installerTargetArchitecture(fifoSetup,"x86"),QStringLiteral("x64"));
        QVERIFY(offlineRuntimeCatalog().value(fifoArchive).toObject()["offline_required"].toBool());
        QVERIFY(installerCacheFor(fifoSetup,"installer-payload","x86").isEmpty());
        const QString nicepageSetup="14003558cd4ec920e588d9b220977db9ec38a62cd028c2eccf08a93b9551d791";
        const auto nicepageArchive=installerCacheFor(nicepageSetup,"installer-payload","x64");
        QCOMPARE(nicepageArchive,QStringLiteral("nicepage-6.3.1-full-x64"));
        const auto nicepagePayload=offlineRuntimeCatalog().value(nicepageArchive).toObject();
        QCOMPARE(installerTargetArchitecture(nicepageSetup,"x86"),QStringLiteral("x64"));
        QVERIFY(installerRequiresStartupLogin(nicepageSetup));
        QVERIFY(installerRequiresStartupLogin(value(nicepagePayload,"sha256")));
        QCOMPARE(installerTargetArchitecture(value(nicepagePayload,"sha256"),"x86"),QStringLiteral("x64"));
        QVERIFY(!installerRequiresStartupLogin(fifoSetup));
        QVERIFY(nicepagePayload["offline_required"].toBool());
        QCOMPARE(value(nicepagePayload,"delivery"),QStringLiteral("vendor_full_installer"));
        QCOMPARE(value(nicepagePayload,"filename"),QStringLiteral("Nicepage-6.3.1-full.exe"));
        QVERIFY(installerCacheFor(nicepageSetup,"installer-payload","x86").isEmpty());
        QCOMPARE(offlineRuntimeCatalog().value(cache).toObject()["requirements"].toObject().size(),17);
        QCOMPARE(installerArguments({{"installer","manifest-exe"},{"sha256","d750b1a8df45e61cbdad96a6b346781c90dc3dbaa24ec2df521f66648ced5e91"}}),
                 QStringList({"-s1","-sp/s /v/quiet /w"}));
        QJsonObject signaturePlan{{"imports",QJsonArray{"kernel32.dll"}},{"delay_imports",QJsonArray{}},{"installer","nsis"}};
        const auto nsisSignature=requirementSignature(signaturePlan);
        QVERIFY(!nsisSignature.isEmpty());
        signaturePlan["installer"]="manifest-exe";
        QVERIFY(requirementSignature(signaturePlan).isEmpty());
        signaturePlan["detected_installer"]="nsis";
        QCOMPARE(requirementSignature(signaturePlan),nsisSignature);
        QCOMPARE(installerArguments({{"installer","manifest-exe"},{"sha256",hash},{"silent_args","/invalid"}}),QStringList{"/S"});
        const auto observed=installerLogEvidence("Property(S): DOTNETVERSION48FULL = #528049\r\n");
        const QJsonArray required{"DOTNETVERSION48FULL>=\"#528040\"" };
        QVERIFY(requiredMsiFramework(required,observed["msi_framework_releases"].toObject()).isEmpty());
        QCOMPARE(requiredMsiFramework(required),QStringLiteral("4.8"));
        QCOMPARE(runtimeHints({"mfc42u.dll"}),QStringList{"vcrun6sp6"});
        const QByteArray missingRoot="01c0:err:mscoree:CLRRuntimeInfo_GetRuntimeDirectory error reading registry key for installroot";
        QVERIFY(!installerLogEvidence({},missingRoot).contains("custom_action_clr_missing"));
        QVERIFY(installerLogEvidence({},missingRoot+"\n01b4:err:msi:ITERATE_Actions Execution halted, action L\"FindBoxEditsPerUser\" returned 1603")["custom_action_clr_missing"].toBool());
        const auto custom=installerLogEvidence("SFXCA: Failed to load mscoree.dll (Error code 126). This custom action requires the .NET Framework to be installed.");
        QVERIFY(custom["custom_action_clr_missing"].toBool());
        QCOMPARE(installerExecutionFailure(false,67,custom,{})["reason"],QJsonValue("installer_framework_missing"));
        const auto network=installerLogEvidence({},"error: download of https://example.org/bin/tool.zip failed\nCould not resolve host: example.org");
        QCOMPARE(network["download_host"],QJsonValue("example.org"));
        QCOMPARE(network["download_file"],QJsonValue("tool.zip"));
        QVERIFY(network["network_name_unresolved"].toBool());
        QCOMPARE(launchFailure(R"(System.IO.DirectoryNotFoundException: Could not find a part of the path 'C:\users\guest\AppData\Local\Packages'.)")["reason"],
                 QJsonValue("local_packages_directory_missing"));
        QVERIFY(launchFailure(R"(Could not find a part of the path 'C:\users\guest\AppData\Local\Packages\Vendor'.)")["reason"]!="local_packages_directory_missing");
        QCOMPARE(launchFailure("wine: Unhandled page fault on read access to 00000ABC at address 00001234")["reason"],
                 QJsonValue("startup_access_violation"));
        QVERIFY(launchFailure("trace: handled page fault at address 00001234").isEmpty());
        const QByteArray exceptionWarnings=
            "017c:warn:seh:dispatch_exception EXCEPTION_BREAKPOINT exception (code=80000003) raised\r\n"
            "017c:warn:seh:dispatch_exception EXCEPTION_BREAKPOINT exception (code=80000003) raised\n"
            "010c:017c:warn:seh:dispatch_exception EXCEPTION_ACCESS_VIOLATION exception (code=C0000005) raised\n"
            "example of an exception (code=000000ff) raised\n";
        QCOMPARE(startupExceptionCodes(exceptionWarnings),QStringList({"0x80000003","0xc0000005"}));
        QVERIFY(launchFailure(exceptionWarnings).isEmpty());
        QCOMPARE(installerExecutionFailure(false,2,{{"tauri_webview2_bootstrap",true}}, {})["reason"],
                 QJsonValue("webview2_runtime_candidate"));
        QJsonObject log{{"msi_failed_action","SNAC_IAcceptSQLNCLILicenseTerms"},{"msi_action_result",1603}};
        QCOMPARE(installerExecutionFailure(true,-1,{},"wizard paused=manual_input reason=license\n")["reason"],
                 QJsonValue("installer_license_required"));
        QCOMPARE(installerExecutionFailure(true,-1,{},"wizard paused=manual_input reason=license\nwizard resumed\n")["reason"],
                 QJsonValue("installer_timeout"));
        QCOMPARE(installerExecutionFailure(false,67,log,{})["reason"],QJsonValue("installer_license_required"));
        log["msi_failed_action"]="StartServices";
        QCOMPARE(installerExecutionFailure(false,67,log,{})["reason"],QJsonValue("installer_failed"));
    }

    void browserSetupRequiresRenderedControlsAndMatchingRoute()
    {
        const QJsonObject spec{{"title","Local Application"},{"rendered_text",QJsonArray{"set up access","password","continue"}}};
        QVERIFY(browserRenderMatches(spec,"Local Application","Set up access\n Password\t Continue"));
        QVERIFY(!browserRenderMatches(spec,"Other Application","Set up access Password Continue"));
        QVERIFY(!browserRenderMatches(spec,"Local Application","Set up access"));
        QVERIFY(!browserRenderMatches(QJsonObject{},"Local Application","Set up access Password Continue"));
        const QJsonObject proof{{"browser_route",QJsonObject{{"url","http://127.0.0.1:8080/"},{"kind","publisher_setup"}}}};
        QVERIFY(sameBrowserRoute(proof,proof));
        QVERIFY(!sameBrowserRoute(proof,{}));
        QVERIFY(browserContract(QString(64,'0'),QStringLiteral("/tmp/program.exe"),QStringLiteral("/tmp")).isEmpty());
    }

    void startupVerificationDetectsErrorsAndRealUninstallRecords()
    {
        QCOMPARE(launchFailure("error: License has expired.\n")["reason"],QJsonValue("application_license_expired"));
        QVERIFY(launchFailure("License has expired in an example sentence").isEmpty());
        QCOMPARE(launchFailure("Error: download failed\nCaused by: dns error")["reason"],QJsonValue("startup_download_dns_failed"));
        QCOMPARE(launchFailure("Error: download failed: release.tar.gz\r\n\r\nCaused by:\r\n"
                               "    0: error sending request for url (https://example.org/release.tar.gz)\r\n"
                               "    1: client error (Connect)\r\n    2: dns error\r\n    3: host not found")["reason"],
                 QJsonValue("startup_download_dns_failed"));
        const QByteArray optionalNetwork=
            "{\"level\":\"WARN\",\"fields\":{\"message\":\"background enrollment failed\",\"error\":\"error sending request\"}}\n";
        QVERIFY(launchFailure(optionalNetwork+"another component: host not found\n").isEmpty());
        QVERIFY(launchFailure(optionalNetwork+"{\"level\":\"WARN\",\"message\":\"error sending request: dns error\"}\n").isEmpty());
        QVERIFY(launchFailure("Error: download failed: release.tar.gz\nOther task: host not found\n").isEmpty());
        QVERIFY(launchFailure("dns error").isEmpty());
        const QByteArray embeddedBrowserMissing=
            "desktop launcher: the WebView2 runtime could not be started: File not found. (0x80070002); opening the browser instead\r\n";
        const auto webViewFailure=launchFailure(embeddedBrowserMissing+"Error: download failed\nCaused by: dns error");
        QCOMPARE(webViewFailure["reason"],QJsonValue("webview2_runtime_candidate"));
        QCOMPARE(launchFailure(embeddedBrowserMissing+"wine: Unhandled page fault on read access to 00000ABC at address 00001234")["reason"],
                 QJsonValue("startup_access_violation"));
        QVERIFY(launchFailure("desktop launcher: the application runtime could not be started: File not found. (0x80070002)").isEmpty());
        QVERIFY(launchFailure("desktop launcher: the WebView2 runtime could not be started: Access denied. (0x80070005)").isEmpty());
        QCOMPARE(launchFailure("Developer mode is not enabled. Enable it through Settings.\r\nFailed to initialize: 0x80004005")["reason"],
                 QJsonValue("windows_developer_mode_required"));
        QByteArray mixed="Wine diagnostic\n";
        for (char c : QByteArray("Developer mode is not enabled.\r\nFailed to initialize: 0x80004005"))
            mixed.append(c).append('\0');
        QCOMPARE(launchFailure(mixed)["reason"],QJsonValue("windows_developer_mode_required"));
        QCOMPARE(offlineStartupRepairs(launchFailure(mixed),"x86"),QStringList{"windows-developer-mode"});
        QVERIFY(launchFailure("Failed to initialize: 0x80004005").isEmpty());
        QCOMPARE(launchFailure("sample: no usable UI font\n")["reason"],QJsonValue("missing_font_family"));
        QVERIFY(launchFailure("no usable UI font in theme, fallback loaded").isEmpty());
        QTemporaryDir fontPrefix;
        QVERIFY(fontPrefix.isValid());
        QVERIFY(QDir().mkpath(fontPrefix.filePath("drive_c")));
        const auto fontEntry=fontPrefix.filePath("drive_c/product.exe");
        writeFile(fontEntry,minimalPe(1)+QByteArray(R"(C:\Windows\Fonts\segoeui.ttf)"));
        const auto fontError=launchFailure("product: no usable UI font",fontEntry,fontPrefix.path());
        QCOMPARE(fontError["font_runtime_hints"].toArray(),QJsonArray{"selawik-ui-regular"});
        QVERIFY(!launchFailure("product: no usable UI font",fontEntry,fontPrefix.filePath("other")).contains("font_runtime_hints"));
        QVERIFY(launchFailure("product successfully started",fontEntry,fontPrefix.path()).isEmpty());
        const auto crash=launchFailure("wine: Unhandled exception 0x0eedfade in thread 164 at address 7B57AB96 (thread 0164), starting debugger...\n");
        QCOMPARE(crash["reason"],QJsonValue("launch_error_log"));
        QCOMPARE(crash["exception_code"],QJsonValue("0x0eedfade"));
        QVERIFY(launchFailure("warn:seh:dispatch_exception code=0eedfade").isEmpty());
        const QByteArray lookup="0164:trace:dwrite:dwritefontcollection_FindFamilyName 01170130, L\"Consolas\", 0022F580, 0022F57C.\n";
        const QByteArray dispatch="0164:trace:seh:dispatch_exception code=eedfade (unknown) flags=1 addr=7B57AB96\n";
        const QByteArray noFont="0164:trace:seh:dispatch_exception  info[2]=0000000088985002\n";
        const QByteArray fatal="wine: Unhandled exception 0x0eedfade in thread 164 at address 7B57AB96 (thread 0164), starting debugger...\n";
        const auto directWrite=launchFailure(lookup+dispatch+noFont+fatal);
        QCOMPARE(directWrite["reason"],QJsonValue("missing_font_family"));
        QCOMPARE(directWrite["font_evidence"],QJsonValue("directwrite_no_font"));
        QCOMPARE(directWrite["font_family"],QJsonValue("Consolas"));
        QVERIFY(launchFailure(lookup+dispatch+noFont).isEmpty());
        const QByteArray enumeration="0164:trace:dwrite:font collection enumeration\n";
        QCOMPARE(launchFailure(lookup+enumeration.repeated(585)+dispatch+noFont+enumeration.repeated(480)+fatal)["font_family"],
                 QJsonValue("Consolas"));
        QCOMPARE(launchFailure(lookup+dispatch+noFont+dispatch+fatal)["reason"],QJsonValue("launch_error_log"));
        QCOMPARE(launchFailure(lookup+dispatch+QByteArray(noFont).replace("0164:","0165:")+fatal)["reason"],
                 QJsonValue("launch_error_log"));
        QCOMPARE(launchFailure(lookup+dispatch+QByteArray(noFont).replace("88985002","88985003")+fatal)["reason"],
                 QJsonValue("launch_error_log"));
        QCOMPARE(launchFailure(lookup+dispatch+noFont+"\n[...]\n"+fatal)["reason"],QJsonValue("launch_error_log"));
        const QByteArray updater="[12/04/26 08:32:51.649][MicrosoftEdgeUpdate:msedgeupdate]";
        const QByteArray check=updater+"[572:660][CheckForUpdate][app_id {F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}][version ]\r\n";
        const QByteArray updateDns=updater+"[572:664][WinHttp status callback][123][request error][API: 5, Error: 0x2ee7]\r\n";
        QVERIFY(webViewBootstrapDnsFailure(check+updateDns));
        QVERIFY(!webViewBootstrapDnsFailure(check+QByteArray(updateDns).replace("572:664","600:664")));
        QVERIFY(!webViewBootstrapDnsFailure(QByteArray(check).replace("[version ]","[version 120.0]")+updateDns));
        QVERIFY(!webViewBootstrapDnsFailure(updateDns));
        QCOMPARE(installerExecutionFailure(true,-1,{{"webview2_bootstrap_dns_failure",true}},{})["reason"],
                 QJsonValue("webview2_runtime_candidate"));
        const QByteArray stateError="state() called before manage() for example::Config";
        const QByteArray panic="thread 'main' (704) panicked at lib.rs:734:7:\r\n";
        const auto state=launchFailure(panic+stateError+"\r\n");
        QCOMPARE(state["reason"],QJsonValue("application_state_uninitialized"));
        QCOMPARE(state["state_type"],QJsonValue("example::Config"));
        QVERIFY(launchFailure(stateError).isEmpty());
        QCOMPARE(launchFailure(panic+"other error\n"+stateError)["exception_kind"],QJsonValue("rust_main_panic"));
        QVERIFY(!launchFailure(panic+"other error\n"+stateError).contains("state_type"));
        QCOMPARE(launchFailure("thread 'main' (712) panicked at src/main.rs:10:4:\nerror")["exception_kind"],QJsonValue("rust_main_panic"));
        QVERIFY(launchFailure("thread 'worker' (712) panicked at src/main.rs:10:4:\nretry").isEmpty());
        const QByteArray dns="socket.gaierror: [Errno 11002] getaddrinfo failed\r\n";
        QVERIFY(launchFailure(dns).isEmpty());
        QCOMPARE(launchFailure(dns+"Failed to execute script 'main' due to unhandled exception!")["reason"],QJsonValue("startup_download_dns_failed"));
        QVERIFY(startupError("wine: Unhandled exception in thread 123"));
        QVERIFY(startupError("err:module:import_dll Library named.dll not found"));
        QVERIFY(!startupError("fixme:ntdll:Win32 routine note\nerr:service:sample"));
        QCOMPARE(launchFailure("at MS.Internal.Invariant.FailFast(s)\nat MS.Internal.Shaping.TypefaceMap.MapUnresolvedCharacters(c)")["reason"],
                 QJsonValue("missing_font_family"));
        QVERIFY(launchFailure("at MS.Internal.Invariant.FailFast(s)").isEmpty());
        const QByteArray wpfEvent="err:eventlog:ReportEventW: at System.Environment.FailFast(System.String)\n"
            "err:eventlog:ReportEventW: at MS.Internal.Shaping.TypefaceMap.MapUnresolvedCharacters(...)";
        QCOMPARE(value(launchFailure(wpfEvent),"font_evidence"),QStringLiteral("wpf_unresolved_characters"));
        QVERIFY(launchFailure("err:eventlog:ReportEventW: at System.Environment.FailFast(System.String)").isEmpty());
        QCOMPARE(value(launchFailure("at MS.Internal.Invariant.FailFast(System.String, System.String)\n"
                                      "at System.Windows.Media.FontFamily.get_FirstFontFamily()"),"font_evidence"),
                 QStringLiteral("wpf_unresolved_font_family"));
        QCOMPARE(value(launchFailure("GDI: [GDI+ status: FontFamilyNotFound]"),"reason"),
            QStringLiteral("missing_font_family"));
        const auto missing=launchFailure("0164:err:module:fixup_imports_ilonly mscoree.dll not found, IL-only binary cannot be loaded\n"
                                         "err:module:import_dll Library VCRUNTIME140.dll (needed by a.exe) not found");
        QCOMPARE(missing["reason"].toString(),QStringLiteral("missing_runtime"));
        QCOMPARE(missing["missing_dlls"].toArray(),(QJsonArray{"mscoree.dll","vcruntime140.dll"}));
        const auto childImport=launchFailure(
            "err:module:import_dll Library Runtime.dll (which is needed by L\"C:\\\\Example\\\\Worker.exe\") not found\n"
            "[error] Error: net::ERR_NAME_NOT_RESOLVED", "/prefix/drive_c/Example/App.exe");
        QCOMPARE(childImport["missing_dll_importers"].toObject().value("runtime.dll").toArray(), QJsonArray{"Worker.exe"});
        QCOMPARE(childImport["startup_entry"].toString(), QStringLiteral("App.exe"));
        QCOMPARE(childImport["startup_dns_error_observed"], QJsonValue(true));
        QCOMPARE(launchFailure("wine: Call from 000 to unimplemented function ntdll.dll.RtlDosSearchPath_Ustr, aborting")
            ["wine_missing_api"].toString(),QStringLiteral("ntdll.dll.RtlDosSearchPath_Ustr"));
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        writeFile(temp.filePath("user.reg"),
            R"reg([Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Program] 0
"DisplayName"="Sample Program"
"DisplayIcon"="C:\\Program Files\\Sample\\Program.exe,0"
"UninstallString"="C:\\Program Files\\Sample\\uninstall.exe"
[Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Incomplete] 0
"DisplayName"="Missing uninstall command"
[Software\\OtherApp] 0
"DisplayName"="Ordinary registry value"
"UninstallString"="not an uninstall record"
)reg");
        QMap<QString,QString> icons;
        QCOMPARE(installationRecords(temp.path(),&icons),QStringList{digest(QByteArray("sample program"))});
        QCOMPARE(icons.value("drive_c/program files/sample/program.exe"),QStringLiteral("Sample Program"));
        writeFile(temp.filePath("user.reg"),
            R"reg([Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Unicode] 0
"DisplayName"="360\x6e05\x7406\x5927\x5e08"
"UninstallString"="C:\\uninstall.exe"
[Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Literal] 0
"DisplayName"="Literal \\x0041"
"UninstallString"="C:\\uninstall.exe"
)reg");
        auto expected=QStringList{digest(QStringLiteral("360清理大师").toUtf8()),digest(QByteArray("literal \\x0041"))};
        expected.sort();
        QCOMPARE(installationRecords(temp.path()),expected);
    }

    void controlPanelProgramRequiresAnExactLocalExecutable()
    {
        QCOMPARE(controlPanelProgram(R"(C:\Program Files (x86)\Sample\Options.exe)"),
                 QStringLiteral("drive_c/program files (x86)/sample/options.exe"));
        QCOMPARE(controlPanelProgram("\"C:\\Program Files\\Sample\\Settings.exe\""),
                 QStringLiteral("drive_c/program files/sample/settings.exe"));
        QVERIFY(controlPanelProgram("\"C:\\Program Files\\Sample\\Helper.exe\" /wizard").isEmpty());
        QVERIFY(controlPanelProgram(R"(C:\Program Files\..\Windows\Helper.exe)").isEmpty());
        QVERIFY(controlPanelProgram(R"(%ProgramFiles%\Sample\Settings.exe)").isEmpty());
        QVERIFY(controlPanelProgram(R"(Z:\Program Files\Sample\Settings.exe)").isEmpty());
    }

    void msiExitRetainsFullWindowsStatus()
    {
        QCOMPARE(nativeInstallerExit({194,"exeharbor msiexec exit=3010\r\n",{},false}),3010);
        QCOMPARE(nativeInstallerExit({105,"exeharbor msiexec exit=1641\n",{},false}),1641);
        QCOMPARE(nativeInstallerExit({67,"exeharbor msiexec exit=1603\n",{},false}),1603);
        QCOMPARE(nativeInstallerExit({67,"exeharbor msiexec exit=2147944003\n",{},false}),2147944003LL);
        QCOMPARE(nativeInstallerExit({67,"exeharbor msiexec exit=4294967363\n",{},false}),-1);
        QCOMPARE(nativeInstallerExit({194,"exeharbor installer exit=3010\n",{},false}),3010);
        QCOMPARE(nativeInstallerExit({194,"exeharbor installer exit=194\n",{},false}),194);
        QCOMPARE(nativeInstallerExit({0,"exeharbor installer exit=256\n",{},false}),256);
        QCOMPARE(nativeInstallerExit({1,"exeharbor installer exit=16384\n",{},false}),16384);
        QCOMPARE(nativeInstallerExit({1,"exeharbor installer exit=7\n",{},false}),-1);
        QCOMPARE(nativeInstallerExit({194,"",{},false}),-1);
        QCOMPARE(nativeInstallerExit({67,"exeharbor msiexec exit=3010\n",{},false}),-1);
        QCOMPARE(nativeInstallerExit({194,"exeharbor msiexec exit=3010\n",{},true}),-1);
        QCOMPARE(nativeInstallerExit({194,"exeharbor msiexec exit=3010\ninvalid\n",{},false}),-1);
    }

    void javaLaunchRequiresLocalDeclaredClasspath()
    {
        QTemporaryDir prefix;
        QVERIFY(prefix.isValid());
        const auto root=prefix.path()+"/drive_c/Program Files (x86)/Example";
        QVERIFY(QDir().mkpath(root+"/bin"));
        QVERIFY(QDir().mkpath(root+"/lib"));
        const auto entry=root+"/bin/example.bat";
        QFile script(entry);
        QVERIFY(script.open(QIODevice::WriteOnly));
        script.write("set \"APP_MAIN_CLASS=org.example.Main\"\r\n"
                     "set \"APP_CLASSPATH=%APP_LIB_DIR%\\product.jar\"\r\n"
                     "\"%_JAVACMD%\" -cp \"%APP_CLASSPATH%\" %MAIN_CLASS%\r\n");
        script.close();
        QVERIFY(!javaConsoleLauncher(entry));
        QFile jar(root+"/lib/product.jar");
        QVERIFY(jar.open(QIODevice::WriteOnly));
        jar.write("test");
        jar.close();
        QVERIFY(javaConsoleLauncher(entry));
        QCOMPARE(entryArguments(prefix.path(),entry,{"--version"}).last(),QString("--version"));
        QVERIFY_EXCEPTION_THROWN(entryArguments(prefix.path(),entry,{"one&two"}),Error);
        QVERIFY_EXCEPTION_THROWN(entryArguments(prefix.path(),entry,{"%PATH%"}),Error);
        QVERIFY(jar.remove());
        QVERIFY(QFile::link(entry,jar.fileName()));
        QVERIFY(!javaConsoleLauncher(entry));
    }

    void javaGuiRequiresTheProductJarFromTheNoArgumentBranch()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        QVERIFY(QDir().mkpath(dir.path()+"/lib"));
        const auto entry=dir.path()+"/Example.bat";
        QFile script(entry);
        QVERIFY(script.open(QIODevice::WriteOnly));
        const QByteArray header="if \"%1\"==\"\" set JAVA_EXE=javaw\r\n";
        const QByteArray body="start \"Example\" \"%JAVA_EXE%\" %JAVA_OPTS% -jar \"%~dp0\\lib\\Example.jar\"\r\n";
        script.write(header+body);
        script.close();
        QVERIFY(javaGuiJar(entry).isEmpty());
        QFile jar(dir.path()+"/lib/Example.jar");
        QVERIFY(jar.open(QIODevice::WriteOnly));
        jar.write("test");
        jar.close();
        QCOMPARE(javaGuiJar(entry),QFileInfo(jar.fileName()).canonicalFilePath());
        QVERIFY(!javaConsoleLauncher(entry));
        QVERIFY(script.open(QIODevice::WriteOnly|QIODevice::Truncate));
        script.write(header+body+body);
        script.close();
        QVERIFY(javaGuiJar(entry).isEmpty());
        QVERIFY(script.open(QIODevice::WriteOnly|QIODevice::Truncate));
        script.write(header+QByteArray(body).replace("Example.jar","../Example.jar"));
        script.close();
        QVERIFY(javaGuiJar(entry).isEmpty());
    }

    void javaClasspathBatchLauncher()
    {
        if (QStandardPaths::findExecutable("unzip").isEmpty())
            QSKIP("unzip is required to inspect JAR entries");
        QTemporaryDir dir;
        const auto root=dir.path()+"/drive_c/Program Files/Editor";
        QVERIFY(QDir().mkpath(root+"/libraries"));
        const auto write=[](const QString &path,const QByteArray &data) {
            QFile file(path);
            return file.open(QIODevice::WriteOnly|QIODevice::Truncate) && file.write(data)==data.size();
        };
        const auto primary=root+"/editor.jar";
        const auto other=root+"/libraries/util.jar";
        const auto entry=root+"/start.bat";
        const QByteArray jar=QByteArray::fromBase64("UEsDBBQAAAAAAAAAIQAh39v0AQAAAAEAAAAUAAAAc2FtcGxlL3VpL01haW4uY2xhc3MwUEsBAhQDFAAAAAAAAAAhACHf2/QBAAAAAQAAABQAAAAAAAAAAAAAAIABAAAAAHNhbXBsZS91aS9NYWluLmNsYXNzUEsFBgAAAAABAAEAQgAAADMAAAAAAA==");
        QVERIFY(write(primary,jar));
        QVERIFY(write(other,QByteArray::fromBase64("UEsDBBQAAAAAAAAAIQAh39v0AQAAAAEAAAAWAAAAc2FtcGxlL3V0aWwvVXRpbC5jbGFzczBQSwECFAMUAAAAAAAAACEAId/b9AEAAAABAAAAFgAAAAAAAAAAAAAAgAEAAAAAc2FtcGxlL3V0aWwvVXRpbC5jbGFzc1BLBQYAAAAAAQABAEQAAAA1AAAAAAA=")));
        const QByteArray batch="set CLASSPATH=.;./editor.jar;../bin\r\n"
            "set LIB=libraries\r\nset CLASSPATH=%CLASSPATH%;%LIB%/util.jar\r\n"
            "set PATH=C:\\legacy\\java\\bin;%PATH%\r\n@start javaw sample.ui.Main\r\n";
        QVERIFY(write(entry,batch));
        QCOMPARE(javaGuiJar(entry),primary);
        QCOMPARE(entryArguments(dir.path(),entry),
            (QStringList{"javaw.exe","-cp",R"(C:\Program Files\Editor\editor.jar;C:\Program Files\Editor\libraries\util.jar)","sample.ui.Main"}));
        QVERIFY(write(entry,batch+"start cmd\r\n"));
        QVERIFY(javaGuiJar(entry).isEmpty());
        QVERIFY(write(entry,QByteArray(batch).replace("sample.ui.Main","unknown.gui.Main")));
        QVERIFY(javaGuiJar(entry).isEmpty());
        QVERIFY(write(entry,QByteArray(batch).replace("%LIB%/util.jar","%LIB%/../editor.jar")));
        QVERIFY(javaGuiJar(entry).isEmpty());
        QVERIFY(write(entry,QByteArray(batch).replace("./editor.jar;../bin","./editor.jar;./copy.jar")));
        QVERIFY(write(root+"/copy.jar",jar));
        QVERIFY(javaGuiJar(entry).isEmpty());
    }

    void pythonLauncherRequiresRegisteredDispatch()
    {
        QJsonObject dispatch{{"argument","--exeharbor-launcher-probe"},{"evidence","python_launcher_dispatch"},
                             {"exit_code",17},{"registry_matches_entry",true}};
        QVERIFY(consoleProof({{"mode","console"},{"console_probe",dispatch}}));
        QVERIFY(!consoleProof({{"mode","login"},{"console_probe",dispatch}}));
        dispatch["registry_matches_entry"]=false;
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",dispatch}}));
        dispatch["registry_matches_entry"]=true;
        dispatch["exit_code"]=0;
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",dispatch}}));
    }

    void squirrelMachineInstallerUsesLiteralCommand()
    {
        QCOMPARE(squirrelMachineRun(R"(%ProgramFiles%\Example Installer\Example.exe --checkInstall)"),
                 QStringLiteral("Example Installer/Example.exe"));
        QCOMPARE(squirrelMachineRun(R"re("%ProgramFiles(x86)%\Example Installer\Example.exe" --checkInstall)re"),
                 QStringLiteral("Example Installer/Example.exe"));
        QVERIFY(squirrelMachineRun(R"(%ProgramFiles%\Example Installer\Example.exe --checkInstall & echo x)").isEmpty());
        QVERIFY(squirrelMachineRun(R"(%ProgramFiles%\..\Example.exe --checkInstall)").isEmpty());
        QVERIFY(squirrelMachineRun(R"(%TEMP%\Example Installer\Example.exe --checkInstall)").isEmpty());
    }

    void installedHostRequirementFromOwnedWizard()
    {
        const QByteArray marker="exeharbor wizard host=internet-explorer minimum=8\r\n";
        const auto evidence=installerLogEvidence({},marker,true);
        QCOMPARE(evidence["installer_host_minimum_version"].toInt(),8);
        QCOMPARE(installerExecutionFailure(true,-1,evidence,{})["reason"].toString(),QStringLiteral("installer_host_application_required"));
        QVERIFY(installerExecutionFailure(false,0,evidence,{})["reason"]!="installer_host_application_required");
        QVERIFY(!installerLogEvidence(marker).contains("installer_host_minimum_version"));
        QVERIFY(!installerLogEvidence({},"other text "+marker).contains("installer_host_minimum_version"));
        QVERIFY(!installerLogEvidence({},QByteArray(marker).replace("minimum=8","minimum=99")).contains("installer_host_minimum_version"));
    }

    void burnApplyResultOverridesRestart()
    {
        const QByteArray failed="[0178:058C][2026-12-04T18:01:33]i319: Applied execute package: Dokan_x64.msi, result: 0x80070643, restart: None\r\n";
        const QByteArray rollback="[0178:058C][2026-12-04T18:01:33]i319: Applied rollback package: SecureSafe.msi, result: 0x0, restart: Required\r\n";
        const QByteArray apply="[0178:058C][2026-12-04T18:01:33]i399: Apply complete, result: 0x80070643, restart: Required, ba requested restart:  No\r\n";
        const auto proof=burnApplyFailure(failed+rollback+apply);
        QCOMPARE(proof["burn_apply_hresult"].toString(),QStringLiteral("0x80070643"));
        QCOMPARE(proof["burn_failed_package"].toString(),QStringLiteral("Dokan_x64.msi"));
        QVERIFY(burnApplyFailure(failed+rollback).isEmpty());
        QVERIFY(burnApplyFailure(failed+QByteArray(apply).replace("0x80070643","0x0")).isEmpty());
        QVERIFY(!burnApplyFailure(QByteArray(failed).replace("80070643","80070002")+apply).contains("burn_failed_package"));
        QVERIFY(burnApplyFailure(failed+apply+QByteArray(apply).replace("0x80070643","0x0")).isEmpty());
    }

    void msiMonoCertificateStoreUnavailable()
    {
        const QByteArray exception=
            "[ERROR] FATAL UNHANDLED EXCEPTION: System.NotImplementedException: Mono.Security.X509.X509Store.Import(X509Certificate)\r\n"
            "  at System.Security.Cryptography.X509Certificates.X509Store.Add (cert)\r\n";
        const QByteArray stop="0178:err:msi:execute_script Execution of script 1 halted; action L\"InstallCertificate\" returned 1627\n";
        const auto evidence=installerLogEvidence({},exception+stop);
        QVERIFY(evidence["msi_mono_certificate_store_unimplemented"]==true);
        QCOMPARE(installerExecutionFailure(false,1627,evidence,{})["reason"].toString(),QStringLiteral("installer_framework_missing"));
        QVERIFY(installerExecutionFailure(false,0,evidence,{})["reason"]!="installer_framework_missing");
        QVERIFY(!installerLogEvidence({},exception+stop,true).contains("msi_mono_certificate_store_unimplemented"));
        QVERIFY(!installerLogEvidence({},exception).contains("msi_mono_certificate_store_unimplemented"));
        QVERIFY(!installerLogEvidence({},QByteArray(exception).replace("X509Store.Add","X509Store.Open")+stop)
            .contains("msi_mono_certificate_store_unimplemented"));
    }

    void installShieldStoppedBeforeMsi()
    {
        const QByteArray log=
            "12-4-2026[04:40:00 PM]: Checking setup prerequisite 'Microsoft .NET Framework 4.8 Full.prq'\r\n"
            "12-4-2026[04:40:00 PM]: Prerequisite 'Microsoft .NET Framework 4.8 Full.prq' scheduled before feature selection\r\n"
            "12-4-2026[04:40:00 PM]: PrereqEngine: file,path\\ndp48-x86-x64-allos-enu.exe,source\r\n"
            "12-4-2026[04:40:00 PM]: Prerequisites returning 2\r\n";
        const auto failure=installShieldPrerequisiteFailure(log);
        QCOMPARE(failure["reason"].toString(),QStringLiteral("installer_framework_missing"));
        QCOMPARE(classicFrameworkVersion(failure["installer_log_evidence"].toObject()),QStringLiteral("4.8"));
        QVERIFY(installShieldPrerequisiteFailure(QByteArray(log).replace("returning 2","returning 0")).isEmpty());
        QVERIFY(installShieldPrerequisiteFailure(log+"[time]: Launch result 1, exit code 3010").isEmpty());
        QVERIFY(installShieldPrerequisiteFailure(log+"[time]: Checking setup prerequisite 'Other.prq'").isEmpty());
        QVERIFY(installShieldPrerequisiteFailure(QByteArray(log).replace("ndp48","unknown")).isEmpty());
    }

    void nonWindowTargetsRequireProductEvidence()
    {
        const QJsonObject service{{"mode","background"},{"registered_process",true},{"registration","service"},{"service","DemoSvc"}};
        QVERIFY(targetProof(DetectService,service));
        auto tray=service;
        tray["registration"]="tray";
        QVERIFY(!targetProof(DetectService,tray));
        QVERIFY(!targetProof(DetectLogin,service));
        QJsonObject component{{"mode","component_registry"},{"declared_entry_scan",true},{"product_code","{11111111-2222-3333-4444-555555555555}"},
            {"product_name","Test runtime"},{"installed_files",QJsonArray{"C:/Runtime/lib.dll"}}};
        QVERIFY(!targetProof(DetectComponent,component));
        component["verified_key_files"]=1;
        QVERIFY(!targetProof(DetectComponent,component));
        component["verified_payload_files"]=2;
        QVERIFY(targetProof(DetectComponent,component));
        QVERIFY(!targetProof(DetectService,component));
        component["verified_key_files"]=0;
        component["verified_registry_files"]=1;
        QVERIFY(!targetProof(DetectComponent,component));
        component["verified_registry_files"]=2;
        QVERIFY(targetProof(DetectComponent,component));
        QVERIFY(!targetProof(DetectLogin,component));
        component["verified_key_files"]=1;
        component["verified_payload_files"]=3;
        QVERIFY(!targetProof(DetectComponent,component));
        component["products"]=QJsonArray{"first","second"};
        component["verified_product_count"]=2;
        QVERIFY(targetProof(DetectComponent,component));
        component.remove("installed_files");
        QVERIFY(!targetProof(DetectComponent,component));
    }

    void installerDiagnosticsRetainCodesAndRejectGenericMessages()
    {
        QVERIFY(installerCachePath(QStringLiteral("drive_c\\ProgramData\\Package Cache\\app.exe")));
        QVERIFY(installerCachePath("drive_c/users/service/AppData/Roaming/Microsoft/Installer/program.exe"));
        QVERIFY(!installerCachePath("drive_c/users/service/AppData/Local/Tools/overwatch-helper.exe"));
        QVERIFY(informationWindow({{"title"," Information "},{"editable",0}}));
        QVERIFY(informationWindow({{"title","Quick Start Help"},{"editable",0}}));
        QVERIFY(!informationWindow({{"title","Quick Start Help"},{"editable",1}}));
        QVERIFY(!informationWindow({{"title","Information"},{"editable",2}}));
        QVERIFY(!informationWindow({{"title","Document Manager"},{"editable",0}}));
        QVERIFY(!componentProof({{"mode","component_registry"},{"product_name","Dependency"}}));
        QVERIFY(!componentProof({{"mode","component_registry"},{"product_code","{11111111-2222-3333-4444-555555555555}"},
            {"product_name","Legacy receipt"},{"installed_files",QJsonArray{"C:/Product/extension.dll"}}}));
        QVERIFY(componentProof({{"mode","component_registry"},{"declared_entry_scan",true},{"product_code","{11111111-2222-3333-4444-555555555555}"},
            {"product_name","Dependency"},{"installed_files",QJsonArray{"C:/Product/extension.dll"}}}));
        QVERIFY(installerWindow({{"title","Cygwin Setup"}}));
        QVERIFY(installerWindow({{"title","Setup Notepad2"}}));
        QVERIFY(installerWindow({{"title","Free Window Registry Repair Installation"}}));
        QVERIFY(!installerWindow({{"title","Notepad2 - Untitled"}}));
        const QString packageSha(64,'a');
        const QString entrySha(64,'b');
        QCOMPARE(startupSetupReason("interactive_installer_window",packageSha,entrySha),QStringLiteral("first_run_review_required"));
        QCOMPARE(startupSetupReason("interactive_installer_window",packageSha,packageSha),QStringLiteral("interactive_installer_window"));
        QCOMPARE(startupSetupReason("interactive_installer_window",{},entrySha),QStringLiteral("interactive_installer_window"));
        QCOMPARE(startupSetupReason("window_timeout",packageSha,entrySha),QStringLiteral("window_timeout"));
        const auto bundle=installerLogEvidence("e000: Error 0x80070057: confidential property\n"
                                               "i399: Apply complete, result: 0x80070057\n"
                                               "i500: Shutting down, exit code: 0x80070057");
        QCOMPARE(bundle, (QJsonObject{{"error_codes",QJsonArray{"0x80070057"}}}));
        const auto unresolved=installerLogEvidence("e000: Error 0x80072EE7: intentional DNS failure");
        QCOMPARE(unresolved.value("network_name_unresolved"),QJsonValue(true));
        const auto msi=installerLogEvidence(encodeUtf16LeBom(QStringLiteral("Action ended. Return value 3.\n"
            "Error 1722. Private installer text\nMainEngineThread is returning 1603")));
        QCOMPARE(msi, (QJsonObject{{"error_codes",QJsonArray{"1722"}},
                                    {"msi_result",1603},{"msi_action_failed",true}}));
        const QByteArray timeoutLog="Action ended 01:20:15: InstallFiles. Return value 1.\r\n"
            "Action start 01:20:16: RegisterProduct.\r\n";
        const auto timeout=installerLogEvidence(timeoutLog,{},true);
        QCOMPARE(timeout["msi_last_action"],QJsonValue("RegisterProduct"));
        QCOMPARE(timeout["msi_last_action_completed"],QJsonValue(false));
        QVERIFY(!installerLogEvidence(timeoutLog).contains("msi_last_action"));
        const auto inno=installerLogEvidence("2026-12-01 00:12:23.924   PrepareToInstall failed: "
            "Failed to launch .NET Framework Installer with error \"File not found\". More installer details");
        QCOMPARE(inno,(QJsonObject{{"framework_installer_missing",true}}));
        QVERIFY(installerLogEvidence("PrepareToInstall failed: File not found.").isEmpty());
        QCOMPARE(installerExecutionFailure(false,7,inno,{})["reason"],QJsonValue("installer_framework_missing"));
        const auto burnFramework=installerLogEvidence(
            "e000: Error 0x80072ee7: Failed to send request\r\n"
            "e313: Failed to acquire payload: NetFx48Web to working path: C:\\Temp\\NetFx48Web, error: 0x80072ee7.");
        QCOMPARE(burnFramework["framework_payload"],QJsonValue("NetFx48Web"));
        QCOMPARE(burnFramework["network_name_unresolved"],QJsonValue(true));
        QCOMPARE(installerExecutionFailure(false,231,burnFramework,{})["reason"],
                 QJsonValue("installer_framework_missing"));
        const auto burnCondition=installerLogEvidence(
            "[016C:0184]i052: Condition 'NativeMachine = 43620 OR Netfx48Release >= 528040' evaluates to false.\r\n"
            "[016C:0184]e000: Error 0x81f40001: Delinea Agents require .NET Framework 4.8 or later.");
        QCOMPARE(burnCondition["framework_bundle_required"],QJsonValue(true));
        QCOMPARE(burnCondition["msi_required_framework"],QJsonValue("4.8"));
        const auto burnComponents=installerLogEvidence(
            "Property: POWERSHELLEXE, Signature: POWERSHELLEXE_PATH\r\n"
            "Action ended 20:41:50: LaunchConditions. Return value 0.\r\n");
        QCOMPARE(burnComponents["msi_required_components"],QJsonArray({"powershell"}));
        const auto resolvedComponent=installerLogEvidence(
            "Property: POWERSHELLEXE, Signature: POWERSHELLEXE_PATH\r\n"
            "Property(S): POWERSHELLEXE = C:\\windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe\r\n");
        QVERIFY(!resolvedComponent.contains("msi_required_components"));
        const auto missingApplication=installerLogEvidence(
            "e000: Error 0x80072ee7: Failed to send request\r\n"
            "e313: Failed to acquire payload: App_x64.msi to working path: C:\\Temp\\NetFx48Web, error: 0x80072ee7.");
        QVERIFY(!missingApplication.contains("framework_installer_missing"));
        QCOMPARE(installerExecutionFailure(false,231,missingApplication,{})["reason"],
                 QJsonValue("installer_network_unresolved"));
        const auto firewall=installerLogEvidence("ExecFirewallExceptions:  Error 0x80004001: failed trying to find existing app\r\n");
        const auto failure=installerExecutionFailure(false,67,firewall,{});
        QCOMPARE(failure["reason"],QJsonValue("wine_unimplemented_api"));
        QCOMPARE(failure["wine_missing_api"],QJsonValue("INetFwRules::Item"));
        const auto namedFirewall=installerLogEvidence(
            "ExecFirewallExceptions:  Error 0x80004001: failed trying to find existing firewall exception 'usbipd'\r\n");
        QCOMPARE(installerExecutionFailure(false,1603,namedFirewall,{})["reason"],QJsonValue("wine_unimplemented_api"));
        QCOMPARE(namedFirewall["wine_missing_api"],QJsonValue("INetFwRules::Item"));
        QVERIFY(!installerLogEvidence("ExecFirewallExceptions: Error 0x80070005: failed trying to find existing firewall exception 'usbipd'")
            .contains("wine_missing_api"));
        QVERIFY(!installerLogEvidence("Error 0x80004001: failed trying to find existing app").contains("wine_missing_api"));
    }

    void runtimeRepairOnlyAddsAllowedDependencies()
    {
        QJsonObject plan;
        const auto repairs=runtimeHints(QStringList{"msvbvm60.dll","not-a-runtime.dll"});
        QCOMPARE(repairs,QStringList{"vb6run"});
        addRuntimeRepairs(plan,repairs);
        addRuntimeRepairs(plan,repairs);
        QCOMPARE(runtimeVerbs(plan),repairs);
        QCOMPARE(plan["dependencies"].toArray().size(),1);
        QVERIFY_EXCEPTION_THROWN(addRuntimeRepairs(plan,QStringList{"../../outside"}),Error);
        QCOMPARE(runtimeVerbs(plan),repairs);
    }

    void failedInstallerExposesConcreteWineDiagnostics()
    {
        const QByteArray missing("00b8:err:module:import_dll Library msvbvm60.dll "
                                 "(which is needed by L\"C:\\setup.exe\") not found");
        const auto failure=installerExecutionFailure(false,19,{},missing);
        QCOMPARE(failure["reason"],QJsonValue("missing_runtime"));
        QCOMPARE(failure["missing_dlls"],QJsonValue(QJsonArray{"msvbvm60.dll"}));
        QCOMPARE(installerExecutionFailure(false,0,{},missing),failure);
        QCOMPARE(installerExecutionFailure(true,-1,{},missing)["reason"],QJsonValue("installer_timeout"));
        QCOMPARE(installerExecutionFailure(false,19,{{"network_name_unresolved",true}},missing)["reason"],
                 QJsonValue("installer_network_unresolved"));
        const auto unsupported=installerExecutionFailure(false,1,{},
            "wine: Call from 0000 to unimplemented function example.dll.RequiredApi, aborting");
        QCOMPARE(unsupported["reason"],QJsonValue("wine_unimplemented_api"));
        QCOMPARE(unsupported["wine_missing_api"],QJsonValue("example.dll.RequiredApi"));
        const auto debuggerTimeout=installerExecutionFailure(true,-1,{},
            "wine: Call from 00006FFFFFC34A28 to unimplemented function KERNEL32.dll.CopyFileTransactedW, aborting\n"
            "wine: Unimplemented function KERNEL32.dll.CopyFileTransactedW called, starting debugger...");
        QCOMPARE(debuggerTimeout["reason"],QJsonValue("wine_unimplemented_api"));
        QCOMPARE(debuggerTimeout["wine_missing_api"],QJsonValue("KERNEL32.dll.CopyFileTransactedW"));
        QCOMPARE(installerExecutionFailure(true,-1,{},"setup: unimplemented function example.dll.RequiredApi, aborting")["reason"],
                 QJsonValue("installer_timeout"));
        QCOMPARE(installerExecutionFailure(false,1,{},"Unhandled exception in thread")["reason"],
                 QJsonValue("installer_failed"));
        QCOMPARE(installerExecutionFailure(false,0,{},"Unhandled exception in thread")["reason"],
                 QJsonValue("installer_error_log"));
    }

    void installerPrerequisiteDialogRequiresReviewedPackageIdentity()
    {
        const QByteArray marker("exeharbor installer prerequisite=missing-requirement\r\n");
        const auto unknown=installerLogEvidence({},marker);
        QCOMPARE(installerExecutionFailure(false,67,unknown,marker)["reason"],
                 QJsonValue("installer_prerequisite_unidentified"));
        QVERIFY(!unknown.contains("framework_version"));
        const auto seen=installerLogEvidence({},marker,false,
            "4dc5b828166d76fcb4a176afa8faa75d9a61bb1782c0dff0df7c21a821699b0e");
        QCOMPARE(seen["framework_version"],QJsonValue("4.0"));
        QCOMPARE(installerExecutionFailure(false,67,seen,marker)["reason"],QJsonValue("installer_framework_missing"));
        QVERIFY(!installerLogEvidence({},"quote of "+marker).contains("installer_prerequisite_dialog"));
    }

    void failedMsiUsesTheObservedActionAndRuntimeMessage()
    {
        const QByteArray requirement("This setup requires the .NET Framework version v4.7.2.  "
                                     "Please install the .NET Framework and run this setup again.");
        const QByteArray vsFailure("00f0:err:msi:ITERATE_Actions Execution halted, action "
                                   "L\"VSDCA_VsdLaunchConditions\" returned 1603");
        const auto missing=installerLogEvidence(requirement,vsFailure);
        QCOMPARE(missing["msi_failed_action"],QJsonValue("VSDCA_VsdLaunchConditions"));
        QCOMPARE(missing["msi_action_result"],QJsonValue(1603));
        QCOMPARE(missing["framework_version"],QJsonValue("4.7.2"));
        QCOMPARE(installerExecutionFailure(false,67,missing,vsFailure)["reason"],
                 QJsonValue("installer_framework_missing"));
        QVERIFY(!installerLogEvidence("Property(S): VSDNETMSG = "+requirement,vsFailure)
                 .contains("framework_installer_missing"));
        QVERIFY(!installerLogEvidence(requirement).contains("framework_installer_missing"));
        const QByteArray genericFailure("00f0:err:msi:ITERATE_Actions Execution halted, "
                                        "action L\"LaunchConditions\" returned 1603");
        QVERIFY(!installerLogEvidence(requirement,genericFailure).contains("framework_installer_missing"));
        const auto service=installerLogEvidence({},
            "00a0:err:msi:ITERATE_StartService failed to start service L\"Other Service\" (1067)\n"
            "00f4:err:msi:ITERATE_StartService failed to start service L\"Sample Service\" (1053)\n"
            "00f4:err:msi:execute_script Execution of script 0 halted; action L\"StartServices\" returned 1627\n"
            "00f4:err:msi:ITERATE_Actions Execution halted, action L\"InstallFinalize\" returned 1627");
        QCOMPARE(service["msi_failed_action"],QJsonValue("StartServices"));
        QCOMPARE(service["msi_action_result"],QJsonValue(1627));
        QCOMPARE(service["msi_service_result"],QJsonValue(1053));
        QCOMPARE(service["msi_failed_service"],QJsonValue("Sample Service"));
        const auto unrelated=installerLogEvidence({},
            "00a0:err:msi:ITERATE_StartService failed to start service L\"Other Service\" (1067)\n"
            "00f4:err:msi:execute_script Execution of script 0 halted; action L\"StartServices\" returned 1627\n");
        QVERIFY(!unrelated.contains("msi_failed_service"));
        QVERIFY(!unrelated.contains("msi_service_result"));
        const auto wizardWindows=installerLogEvidence({},"exeharbor wizard prerequisite=windows10-x64\r\n");
        QCOMPARE(wizardWindows["installer_required_windows"],QJsonValue("win10"));
        QCOMPARE(installerExecutionFailure(false,67,wizardWindows,{})["reason"],QJsonValue("installer_windows_version_rejected"));
        QVERIFY(!installerLogEvidence({},"exeharbor wizard prerequisite=windows10-x86\n").contains("installer_required_windows"));
        QVERIFY(!installerLogEvidence({},"exeharbor wizard prerequisite=windows10-x64\n",true).contains("installer_required_windows"));
        QCOMPARE(installerExecutionFailure(false,84,{{"msi_platform","x64"},{"msi_minimum_installer",150}}, {})["reason"],
                 QJsonValue("installer_msi_summary_invalid"));
        QCOMPARE(installerExecutionFailure(false,84,{{"msi_platform","x64"},{"msi_minimum_installer",200}}, {})["reason"],
                 QJsonValue("installer_failed"));
    }

    void msiConditionsOfferOnlyExplicitFrameworkRequirements()
    {
        const QByteArray vsdLog="Property(S): VSDFrameworkVersion = v4.5\r\n";
        const QByteArray vsdStop="00f4:err:msi:ITERATE_Actions Execution halted, action L\"LaunchConditions\" returned 1603";
        const auto vsd=installerLogEvidence(vsdLog,vsdStop);
        QCOMPARE(requiredMsiFramework({"VSDFXAvailable"},{},vsd["vsd_framework_version"].toString()),QStringLiteral("4.5"));
        QVERIFY(requiredMsiFramework({"VSDFXAvailable","Privileged"},{},"4.5").isEmpty());
        QVERIFY(requiredMsiFramework({"VSDFXAvailable"}).isEmpty());
        QVERIFY(!installerLogEvidence(vsdLog,vsdStop,true).contains("vsd_framework_version"));
        QVERIFY(!installerLogEvidence(vsdLog,QByteArray(vsdStop).replace("LaunchConditions","InstallFinalize")).contains("vsd_framework_version"));
        QVERIFY(!installerLogEvidence("Property(S): VSDNETMSG = This requires v4.5",vsdStop).contains("vsd_framework_version"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"Installed OR NETFRAMEWORK45"}),QStringLiteral("4.5"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"Installed OR WIX_IS_NETFRAMEWORK_472_OR_LATER_INSTALLED"}),
                 QStringLiteral("4.7.2"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"DOTNETVERSION48FULL >= \"#528040\""}),QStringLiteral("4.8"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"NETFRAMEWORK480 >= \"#528040\""}),QStringLiteral("4.8"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"Installed OR NETFRAMEWORK40CLIENT"}),QStringLiteral("4.0"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"DOTNETVERSION40CLIENT >= \"#1\""}),QStringLiteral("4.0"));
        QCOMPARE(requiredMsiFramework(QJsonArray{"DOTNETVERSION40FULL >= \"#1\""}),QStringLiteral("4.5"));
        QVERIFY(requiredMsiFramework(QJsonArray{"Installed OR IISCOREWEBENGINEINSTALLED",
                     "NOT NETFRAMEWORK45","Installed OR NETFRAMEWORK45 OR SKIPCHECK"}).isEmpty());
        const QJsonObject evidence{{"msi_failed_action","LaunchConditions"},{"msi_required_framework","4.5"}};
        QCOMPARE(installerExecutionFailure(false,67,evidence,{})["reason"],QJsonValue("installer_msi_framework_required"));
        QVERIFY(requiresNewerMsiWindows(QJsonArray{"Installed OR (VersionNT >= 603 AND NOT CURRENTBUILD=\"9600\")"}));
        QVERIFY(requiresNewerMsiWindows(QJsonArray{"Installed OR (VersionNT >= 603)"}));
        QVERIFY(!requiresNewerMsiWindows(QJsonArray{"VersionNT >= 601","VersionNT64","VersionNT >= 603 OR SKIPCHECK"}));
        QCOMPARE(installerExecutionFailure(false,67,{{"msi_failed_action","LaunchConditions"},
                    {"msi_required_windows","win10"}},{})["reason"],QJsonValue("installer_msi_windows_required"));
        QJsonObject form{{"mode","login"},{"window",QJsonObject{{"editable",4},{"password",true}}}};
        QVERIFY(!loginProof(form));
        form["window"]=QJsonObject{{"editable",2},{"password",true},{"account",true}};
        QVERIFY(loginProof(form));
        form["window"]=QJsonObject{{"editable",1},{"server",true}};
        QVERIFY(loginProof(form));
        QVERIFY(!targetProof(DetectService,form));
        form["window"]=QJsonObject{{"editable",3},{"server",true},{"password",true},{"credential_scope","certificate"}};
        QVERIFY(!loginProof(form));
        QVERIFY(!targetProof(DetectLogin,form));
        form["window"]=QJsonObject{{"editable",4},{"password",true},{"account",true},{"vault_creation",true}};
        QVERIFY(!loginProof(form));
        QCOMPARE(blockingWindowReason(form["window"].toObject()),QStringLiteral("first_run_vault_creation"));
        QJsonObject vendor{{"argument","--version"},{"evidence","publisher_version"},{"output","quicreach 1.3.0.0"},
            {"entry_sha256","df18a737009bb417a9efae26d057c9a3eb1eb82f51b41d09a976bf05dde95880"},{"exit_code",1}};
        QVERIFY(consoleProof({{"mode","console"},{"console_probe",vendor}}));
        vendor["entry_sha256"]=QString(64,'0');
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",vendor}}));
        const auto recipe=installerCacheFor("1516f906dbf858491f83375300691b50c7b7d9e47ec4a4f8921baaeaa153c2d4","installer-payload","x64");
        const auto profile=offlineRuntimeCatalog().value(recipe).toObject();
        QVERIFY(!profile.isEmpty());
        QJsonObject sdk{{"argument","--exeharbor-sdk-probe"},{"evidence","publisher_sdk_script"},{"profile",recipe},
            {"entry_sha256",profile["entry_sha256"]},{"version",profile["version"]},{"exit_code",0},
            {"output",profile["console_check"].toObject()["output"]},{"registry_environment_verified",true}};
        QVERIFY(consoleProof({{"mode","console"},{"console_probe",sdk}}));
        QVERIFY(!targetProof(DetectLogin,{{"mode","console"},{"console_probe",sdk}}));
        sdk["output"]="unexpected";
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",sdk}}));
        sdk["output"]=profile["console_check"].toObject()["output"];
        sdk["registry_environment_verified"]=false;
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",sdk}}));
        const auto fonts=launchFailure(R"(Error: no usable system font found (tried C:\Windows\Fonts\arial.ttf, C:\Windows\Fonts\verdana.ttf))");
        QCOMPARE(fonts["font_runtime_hints"].toArray(),QJsonArray{"corefonts"});
        QVERIFY(launchFailure("loaded C:/Windows/Fonts/arial.ttf").isEmpty());
        const auto download=installerLogEvidence({},"exeharbor framework download=NDP462\n");
        QCOMPARE(classicFrameworkVersion(download),QStringLiteral("4.6.2"));
        QCOMPARE(installerExecutionFailure(true,1,download,{})["reason"],QJsonValue("installer_framework_missing"));
        QCOMPARE(classicFrameworkVersion({{"framework_payload","NetFx48Web"}}),QStringLiteral("4.8"));
        QVERIFY(supportsDotnet48Repair("4.7.2"));
        QVERIFY(supportsDotnet48Repair("4.8"));
        QVERIFY(!supportsDotnet48Repair("4.8.1"));
        QVERIFY(!supportsDotnet48Repair("4.0"));
    }

    void cabinetMsiRequiresTheReviewedParentAndArchitecture()
    {
        const QString package="4cfa3809a6e3e0cb73376eaba2d1bf6fdec398325406cc4e9d9d2d9e20365c79";
        const auto profile=embeddedInstaller(package,"x64");
        QCOMPARE(profile["kind"],QJsonValue("msi"));
        QCOMPARE(profile["format"],QJsonValue("cab"));
        QVERIFY(isSha(value(profile,"sha256")));
        const auto cabinet=profile["cabinet"].toObject();
        QVERIFY(isSha(value(cabinet,"sha256")));
        QVERIFY(jsonInt(cabinet["offset"])>0 && jsonInt(cabinet["size"])>36);
        QCOMPARE(installerWindowsVersion(package,"x64"),QStringLiteral("win10"));
        QVERIFY(embeddedInstaller(package,"x86").isEmpty());
        QVERIFY(embeddedInstaller(QString(64,'0'),"x64").isEmpty());
    }

    void embeddedArchiveUsesTheExecutableWrapper()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto file=directory.filePath("wrapper.exe");
        const auto paths=Paths::under(directory.filePath("state"));
        auto binary=minimalPe(42);
        binary.append(QByteArray(128,'\0'));
        qToLittleEndian<quint16>(1,binary.data()+70);
        binary.replace(184,6,".rdata");
        qToLittleEndian<quint32>(256,binary.data()+184+16);
        qToLittleEndian<quint32>(256,binary.data()+184+20);
        binary.replace(280,9,"7-Zip SFX");
        binary.replace(384,6,QByteArray::fromHex("377abcaf271c"));
        qToLittleEndian<quint64>(1,binary.data()+384+20);
        qToLittleEndian<quint32>(crc32(0,reinterpret_cast<const Bytef *>(binary.constData()+396),20),
                                binary.data()+392);
        writeFile(file,binary);
        QCOMPARE(analyze(paths,file,false,false).plan["installer"],QJsonValue("sfx-wrapper"));
        qToLittleEndian<quint32>(128,binary.data()+184+16);
        writeFile(file,binary);
        QCOMPARE(analyze(paths,file,false,false).plan["kind"],QJsonValue("archive"));
        binary.insert(384,";!@Install@!UTF-8!\r\nRunProgram=\"bootstrap.exe\"\r\n;!@InstallEnd@!\r\n");
        writeFile(file,binary);
        QCOMPARE(analyze(paths,file,false,false).plan["installer"],QJsonValue("sfx-wrapper"));
    }

    void modernDotnetHostAbsenceReportsArchitectureAndVersion()
    {
        const QByteArray log=R"(0188:warn:seh:dispatch_exception L"You must install .NET to run this application.\n\nApp: C:\\App.exe\nArchitecture: x64\nApp host version: 8.0.23\n.NET location: Not found\n")";
        const auto failure=launchFailure(log);
        QCOMPARE(failure["reason"],QJsonValue("dotnet_host_missing"));
        QCOMPARE(failure["dotnet_host"].toObject(),(QJsonObject{{"arch","x64"},{"version","8.0.23"}}));
        QCOMPARE(installerExecutionFailure(false,91,{},log),failure);
        QVERIFY(launchFailure("A .NET installer exists. Architecture: x64.").isEmpty());
        QCOMPARE(launchFailure("GC: Failed to initialize GCToOSInterface\nFailed to create CoreCLR, HRESULT: 0x80004005")["reason"],
                 QJsonValue("coreclr_gc_os_initialization_failed"));
        QTemporaryDir prefix;
        QVERIFY(QDir(prefix.path()).mkdir("drive_c"));
        const auto entry=prefix.filePath("drive_c/Student.Task.exe");
        const auto config=prefix.filePath("drive_c/Student.Task.runtimeconfig.json");
        QVERIFY(!declaresDesktopDotnet(entry,prefix.path()));
        writeFile(config,R"({"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"10.0.0"}}})");
        QVERIFY(!declaresDesktopDotnet(entry,prefix.path()));
        writeFile(config,R"({"runtimeOptions":{"frameworks":[{"name":"Microsoft.NETCore.App","version":"10.0.0"},{"name":"Microsoft.WindowsDesktop.App","version":"10.0.0"}]}})");
        QVERIFY(declaresDesktopDotnet(entry,prefix.path()));
        const auto frames=launchFailure(log,entry,prefix.path())["dotnet_host"].toObject()["frameworks"].toArray();
        QCOMPARE(frames.size(),2);
        QCOMPARE(frames.last().toObject()["name"],QJsonValue("Microsoft.WindowsDesktop.App"));
        QVERIFY(QFile::remove(config));
        const auto outside=prefix.filePath("private.json");
        writeFile(outside,R"({"runtimeOptions":{"framework":{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}}})");
        QVERIFY(QFile::link(outside,config));
        QVERIFY(!declaresDesktopDotnet(entry,prefix.path()));
        QVERIFY(!launchFailure(log,entry,prefix.path())["dotnet_host"].toObject().contains("frameworks"));
        QJsonObject desktopPlan;
        addRuntimeRepairs(desktopPlan,{"dotnet10-desktop-x86"});
        QCOMPARE(runtimeVerbs(desktopPlan),QStringList{"dotnet10-desktop-x86"});
        QJsonObject plan;
        addRuntimeRepairs(plan,{"wine-mono","dotnet8-x64"});
        QCOMPARE(runtimeVerbs(plan),(QStringList{"wine-mono","dotnet8-x64"}));
        QCOMPARE(plan["dependencies"].toArray().last().toObject()["source"],QJsonValue("offline-runtime"));
        const QJsonObject edited{{"dependencies",QJsonArray{QJsonObject{
            {"name","dotnet8-x64"},{"source","winetricks"}}}}};
        QVERIFY_EXCEPTION_THROWN(runtimeVerbs(edited),Error);
    }

    void msiAssemblySupportIsRecognizedAsAFrameworkDependency()
    {
        QCOMPARE(requiredMsiFramework(QJsonArray{R"(SKIPFX20CHECK Or (MsiNetAssemblySupport ~>= "2") Or Installed)"}),
                 QStringLiteral("2.0"));
        QCOMPARE(requiredMsiFramework(QJsonArray{R"(MsiNetAssemblySupport >= "4.0" OR Installed)"}),QStringLiteral("4.0"));
        QVERIFY(requiredMsiFramework(QJsonArray{R"(MsiNetAssemblySupport >= "2" AND PROPERTY)"}).isEmpty());
        QVERIFY(requiredMsiFramework(QJsonArray{R"(MsiNetAssemblySupport < "2")"}).isEmpty());
    }

    void recognizesExplicitInstallerAndWebViewFailures()
    {
        const QByteArray detection="[00DC:0130]i052: Condition 'WebView2Exists' evaluates to false.\r\n";
        const auto windows=installerLogEvidence(detection+
            "[00DC:0130]e000: Error 0x81f40001: Bundle condition evaluated to false: VersionNT >= v6.3\r\n");
        QCOMPARE(windows["burn_min_windows"],QJsonValue("6.3"));
        QVERIFY(!windows.contains("burn_min_webview2_major"));
        QCOMPARE(installerExecutionFailure(false,1,windows,{})["reason"],QJsonValue("installer_windows_version_rejected"));
        const auto runtime=installerLogEvidence(detection+
            "[00DC:0130]e000: Error 0x81f40001: Product requires WebView2 version 110 or later.\r\n");
        QCOMPARE(runtime["burn_min_webview2_major"].toInt(),110);
        QCOMPARE(installerExecutionFailure(false,1,runtime,{})["reason"],QJsonValue("webview2_runtime_missing"));
        QVERIFY(installerExecutionFailure(false,0,runtime,{})["reason"]!="webview2_runtime_missing");
        QVERIFY(!installerLogEvidence(detection+"e000: Error 0x81f40001: Bundle condition evaluated to false: VersionNT >= v6.3 AND HOST\r\n")
                 .contains("burn_min_windows"));
        QVERIFY(!installerLogEvidence(detection+"e000: Error 0x81f40001: Missing dependency\r\n")
                 .contains("burn_min_webview2_major"));
        const QByteArray inno="Defaulting to OK for suppressed message box (OK):\r\n"
                              "    Product needs .NET Framework 4.5.2 or later. Run setup again.\r\n"
                              "2026-12-04 09:55:58.176   InitializeSetup returned False; aborting.\r\n";
        const auto framework=installerLogEvidence(inno);
        QCOMPARE(framework["framework_version"],QJsonValue("4.5.2"));
        QCOMPARE(installerExecutionFailure(false,1,framework,{})["reason"],QJsonValue("installer_framework_missing"));
        QVERIFY(!installerLogEvidence(QByteArray(inno).replace("aborting.","continuing.")).contains("inno_prerequisite_abort"));
        const QByteArray windowsAbort="Defaulting to OK for suppressed message box (OK):\r\n"
            "   This program does not support the version of Windows your computer is running.\r\n"
            "2026-12-04 10:02:15.102   Caught EAbort exception.\r\n";
        const QByteArray osLog="[2026-12-04 14:00:00] Detected Windows version: 6.1 (Build 7601)\r\n"
            "[2026-12-04 14:00:00] ERROR: Unsupported Windows version (need 10 or 11)\r\n";
        QVERIFY(installerRejectedWin7({},osLog));
        QVERIFY(installerRejectedWin7("earlier\n","earlier\n"+osLog));
        QVERIFY(!installerRejectedWin7(osLog,osLog));
        QVERIFY(!installerRejectedWin7({},osLog+"Windows version check passed.\n"));
        QVERIFY(!installerRejectedWin7({},QByteArray(osLog).replace("6.1","10.0")));
        const QJsonObject required{{"installer_required_windows","win10"}};
        QCOMPARE(installerExecutionFailure(false,1,required,{})["reason"].toString(),QStringLiteral("installer_windows_version_rejected"));
        QVERIFY(installerExecutionFailure(true,1,required,{})["reason"]!="installer_windows_version_rejected");
        const auto rejected=installerLogEvidence(windowsAbort);
        QCOMPARE(installerExecutionFailure(false,1,rejected,{})["reason"],QJsonValue("installer_windows_version_rejected"));
        QVERIFY(!installerLogEvidence(QByteArray(windowsAbort).replace("EAbort","Optional")).contains("inno_windows_rejected"));
        const QByteArray client="Message box (OK):\n   Example requires .NET Framework 4.0 Client Profile to be installed on your system.";
        QVERIFY(installerLogEvidence(client,{},true)["framework_client_profile"].toBool());
        QVERIFY(!installerLogEvidence(client).contains("framework_client_profile"));
        QCOMPARE(installerExecutionFailure(true,-1,installerLogEvidence(client,{},true),{})["reason"],QJsonValue("installer_framework_missing"));
        const auto waiting=installerLogEvidence("Message box (Yes/No):\nThis app requires the Microsoft .NET 4.8 Framework. Please download and install the framework then run this setup again.",{},true);
        QCOMPARE(waiting["framework_version"],QJsonValue("4.8"));
        QCOMPARE(installerExecutionFailure(true,-1,waiting,{})["reason"],QJsonValue("installer_framework_missing"));
        QCOMPARE(installerExecutionFailure(true,-1,{{"framework_installer_missing",true}}, {})["reason"],QJsonValue("installer_timeout"));
        const QByteArray download="Downloading temporary file from https://builds.dotnet.microsoft.com/dotnet/WindowsDesktop/6.0.36/windowsdesktop-runtime-6.0.36-win-x64.exe: C:\\Temp\\runtime.exe\r\n"
                                  "PrepareToInstall failed: Error sending data: (12007)\r\n";
        const auto desktop=installerLogEvidence(download);
        QCOMPARE(desktop["inno_desktop_payload"],QJsonValue("windowsdesktop-runtime-6.0.36-win-x64.exe"));
        QCOMPARE(installerExecutionFailure(false,7,desktop,{})["reason"],QJsonValue("installer_dotnet_download_failed"));
        QVERIFY(!installerLogEvidence(QByteArray(download).replace("6.0.36/","6.0.35/")).contains("inno_desktop_payload"));
        QVERIFY(!installerLogEvidence(QByteArray(download).replace("12007","1603")).contains("inno_desktop_payload"));
        QCOMPARE(blockingWindowReason({{"title","Language"}}),QStringLiteral("first_run_language"));
        QCOMPARE(blockingWindowReason({{"title","Editor - Free Trial"},{"fixed_dialog",true}}),QStringLiteral("first_run_trial_notice"));
        QCOMPARE(blockingWindowReason({{"title","Trial Version - Editor"},{"fixed_dialog",true}}),QStringLiteral("first_run_trial_notice"));
        QVERIFY(blockingWindowReason({{"title","Trial Version - Editor"},{"fixed_dialog",false}}).isEmpty());
        QVERIFY(blockingWindowReason({{"title","Editor - Free Trial"},{"fixed_dialog",false}}).isEmpty());
        QCOMPARE(blockingWindowReason({{"title","Product Options"},{"required_executable","vendor.exe"}}),QStringLiteral("first_run_executable_required"));
        QVERIFY(blockingWindowReason({{"title","Client Options"},{"required_executable",""}}).isEmpty());
        QCOMPARE(launchFailure("Runtime(CreateWebview(WebView2Error(WindowsError: 0x80070002")["reason"],
                 QJsonValue("webview2_runtime_candidate"));
        QVERIFY(launchFailure("File not found: 0x80070002").isEmpty());
        QCOMPARE(installerExecutionFailure(true, 1, {}, "mbox : Product is not supported on this Windows version")["reason"],
                 QJsonValue("installer_windows_version_rejected"));
        QCOMPARE(silentArguments("installbuilder"),QStringLiteral("--mode unattended --unattendedmodeui none"));
    }

    void failedEmbeddedWebViewInstaller()
    {
        const QJsonObject action{{"msi_failed_action","InvokeBootstrapper"},{"msi_action_result",1627}};
        auto matched=action;
        matched["msi_webview2_bootstrap"]=true;
        QCOMPARE(installerExecutionFailure(false,91,matched,{})["reason"].toString(),QStringLiteral("webview2_runtime_candidate"));
        QVERIFY(installerExecutionFailure(false,91,action,{})["reason"]!="webview2_runtime_candidate");
        QVERIFY(installerExecutionFailure(true,-1,matched,{})["reason"]!="webview2_runtime_candidate");
        QVERIFY(installerExecutionFailure(false,0,matched,{})["reason"]!="webview2_runtime_candidate");
    }

    void msiActionWindowsVersionEvidence()
    {
        const QByteArray log="Action start 3:18:17: CheckOS.\r\nExample requires Windows =10.\r\n"
            "Action ended 3:18:17: CheckOS. Return value 0.\r\nProperty(S): VersionNT = 601\r\n";
        const QByteArray trace="00f0:err:msi:ITERATE_Actions Execution halted, action L\"CheckOS\" returned 1603";
        const auto evidence=installerLogEvidence(log,trace);
        QCOMPARE(evidence["installer_required_windows"].toString(),QStringLiteral("win10"));
        QCOMPARE(installerExecutionFailure(false,67,evidence,trace)["reason"].toString(),QStringLiteral("installer_windows_version_rejected"));
        QVERIFY(!installerLogEvidence(log,trace,true).contains("installer_required_windows"));
        for (const auto &invalid : {QByteArray(log).replace("601","603"),QByteArray(log).replace("value 0","value 1"),
                 QByteArray(log).replace("=10.","=11."),QByteArray(log).replace("Example requires","Property(S): Help = Example requires")}) {
            QVERIFY(!installerLogEvidence(invalid,trace).contains("installer_required_windows"));
        }
        QVERIFY(!installerLogEvidence(log,QByteArray(trace).replace("CheckOS","InstallFinalize")).contains("installer_required_windows"));
        QVERIFY(!installerLogEvidence(log,QByteArray(trace).replace("1603","1627")).contains("installer_required_windows"));
    }

    void checksArchitectureSpecificBurnProducts()
    {
        const QByteArray manifest=R"xml(<BurnManifest>
<RegistrySearch Root="HKLM" Key="SYSTEM\CurrentControlSet\Control\Session Manager\Environment" Value="PROCESSOR_ARCHITECTURE" Variable="platform" Type="value"/>
<Registration Id="{00000000-0000-0000-0000-000000000000}"><Arp DisplayName="Test runtime"/></Registration>
<Chain><MsiPackage ProductCode="{00000000-0000-0000-0000-000000000001}"/>
<MsiPackage Id="alternate" ProductCode="{00000000-0000-0000-0000-000000000002}" InstallCondition='platform = "ARM64"'/></Chain></BurnManifest>)xml";
        const QByteArray skipped="i201: Planned package: alternate, state: Absent, default requested: Absent, ba requested: Absent, execute: None, rollback: None";
        const auto inspect=[&](QByteArray data,const QString &processor,bool omitted=true) {
            QBuffer source(&data);
            source.open(QIODevice::ReadOnly);
            return burnComponentChain(source,processor,omitted?skipped:QByteArray{})["products"].toArray().size();
        };
        QCOMPARE(inspect(manifest,"AMD64"),1);
        QCOMPARE(inspect(manifest,"AMD64",false),2);
        QCOMPARE(inspect(manifest,"ARM64"),2);
        QCOMPARE(inspect(manifest,{}),2);
        QCOMPARE(inspect(QByteArray(manifest).replace("PROCESSOR_ARCHITECTURE","OTHER"),"AMD64"),2);
        QCOMPARE(inspect(QByteArray(manifest).replace("platform =","other ="),"AMD64"),2);
        QCOMPARE(inspect(QByteArray(manifest).replace("platform =","flag OR platform ="),"AMD64"),2);
    }

    void frameworkSdkRequiresBundleMetadataAndFunctionalEvidence()
    {
        const QByteArray manifest=R"xml(<BurnManifest>
<Registration Id="{00000000-0000-0000-0000-000000000000}">
<Arp DisplayName="Microsoft .NET Framework 4.6.2 Developer Pack" Publisher="Microsoft Corporation"/>
</Registration>
<Chain><ExePackage Id="runtime"/>
<MsiPackage Id="netfxsdk" ProductCode="{00000000-0000-0000-0000-000000000001}"/>
<MsiPackage Id="netfx_462mtpack.msi" ProductCode="{00000000-0000-0000-0000-000000000002}"/>
</Chain></BurnManifest>)xml";
        const auto inspect=[](QByteArray bytes) {
            QBuffer input(&bytes);
            input.open(QIODevice::ReadOnly);
            return burnDevelopmentBundle(input);
        };
        const auto bundle=inspect(manifest);
        QCOMPARE(bundle["target_framework"],QJsonValue("4.6.2"));
        QVERIFY(inspect(QByteArray(manifest).replace("netfx_462mtpack.msi","netfx_461mtpack.msi")).isEmpty());
        QVERIFY(inspect(QByteArray(manifest).replace("Microsoft Corporation","Unrelated Publisher")).isEmpty());
        QVERIFY(inspect(QByteArray(manifest).replace("Developer Pack","Runtime")).isEmpty());
        const QString sha(64,'a');
        QJsonObject sdk{{"target_framework",bundle["target_framework"]},{"sdk_product",bundle["sdk_product"]},
            {"targeting_pack_product",bundle["targeting_pack_product"]},
            {"reference_sha256",QJsonObject{{"mscorlib.dll",sha},{"System.dll",sha},{"FrameworkList.xml",sha}}}};
        QJsonObject proof{{"mode","component_registry"},{"product_code",bundle["product_code"]},
            {"product_name",bundle["product_name"]},{"declared_entry_scan",true},
            {"installed_files",QJsonArray{"mscorlib.dll","System.dll","FrameworkList.xml"}},{"framework_sdk",sdk}};
        QVERIFY(!targetProof(DetectComponent,proof));
        sdk["verified_compilers"]=QJsonArray{"x86","x64"};
        proof["framework_sdk"]=sdk;
        QVERIFY(targetProof(DetectComponent,proof));
        QVERIFY(!targetProof(DetectLogin,proof));
        sdk["targeting_pack_product"]=sdk["sdk_product"];
        proof["framework_sdk"]=sdk;
        QVERIFY(!targetProof(DetectComponent,proof));
    }

    void classicBuildToolsRequiresCompleteManifestAndBuildReceipt()
    {
        const QByteArray manifest=R"xml(<BurnManifest>
<Registration Id="{00000000-0000-0000-0000-000000000000}">
<Arp DisplayName="Microsoft Build Tools 2015" Publisher="Microsoft Corporation"/>
</Registration><Chain>
<MsiPackage Id="Msi_BuildTools_MSBuild_amd64" ProductCode="{00000000-0000-0000-0000-000000000001}" Version="14.0.23107"/>
<MsiPackage Id="Msi_BuildTools_MSBuild_Res_amd64" ProductCode="{00000000-0000-0000-0000-000000000002}" Version="14.0.23107"/>
<MsiPackage Id="Msi_BuildTools_MSBuild_x86" ProductCode="{00000000-0000-0000-0000-000000000003}" Version="14.0.23107"/>
<MsiPackage Id="Msi_BuildTools_MSBuild_Res_x86" ProductCode="{00000000-0000-0000-0000-000000000004}" Version="14.0.23107"/>
</Chain></BurnManifest>)xml";
        const auto inspect=[](QByteArray bytes) {
            QBuffer input(&bytes);
            input.open(QIODevice::ReadOnly);
            return burnDevelopmentBundle(input);
        };
        const auto bundle=inspect(manifest);
        QCOMPARE(bundle["readiness_hint"],QJsonValue("msbuild_tools"));
        QVERIFY(inspect(QByteArray(manifest).replace("Res_x86","Other_x86")).isEmpty());
        QVERIFY(inspect(QByteArray(manifest).replace("14.0.23107","16.0.23107")).isEmpty());
        QVERIFY(inspect(QByteArray(manifest).replace("000000000004","000000000003")).isEmpty());
        const auto selected=bundle["msbuild_products"].toObject();
        auto products=selected["x86"].toArray();
        for (const auto &item : selected["x64"].toArray())
            products.append(item);
        QJsonObject tools{{"version",bundle["msbuild_version"]},{"products",products},
            {"entry_sha256",QJsonObject{{"x86",QString(64,'a')},{"x64",QString(64,'b')}}}};
        QJsonObject proof{{"mode","component_registry"},{"product_code",bundle["product_code"]},
            {"product_name",bundle["product_name"]},{"declared_entry_scan",true},
            {"installed_files",QJsonArray{"Bin/MSBuild.exe","Bin/amd64/MSBuild.exe"}},{"msbuild_tools",tools}};
        QVERIFY(targetProof(DetectComponent,proof));
        QVERIFY(!targetProof(DetectLogin,proof));
        products[3]=products.at(2);
        tools["products"]=products;
        proof["msbuild_tools"]=tools;
        QVERIFY(!targetProof(DetectComponent,proof));
    }

    void wineMonoTraceBelongsToTheManagedEntry()
    {
        const QByteArray kit=R"(0138:trace:loaddll:build_module Loaded L"C:\\Program Files\\SDK\\Toolkit.exe" at 000140000: native)";
        const QByteArray mono=R"(0138:trace:loaddll:build_module Loaded L"C:\\windows\\mono\\mono-2.0\\bin\\libmono-2.0-x86_64.dll" at 0014000: native)";
        const QString entry="/trial/drive_c/Program Files/SDK/Toolkit.exe";
        QVERIFY(wineMonoLoadedForEntry(kit+'\n'+mono,entry));
        QVERIFY(!wineMonoLoadedForEntry(kit+'\n'+QByteArray(mono).replace("0138","0139"),entry));
        QVERIFY(!wineMonoLoadedForEntry(kit+'\n'+QByteArray(mono).replace("windows","product"),entry));
        QVERIFY(!wineMonoLoadedForEntry(kit+'\n'+QByteArray(mono).replace("trace:loaddll","err:module"),entry));
        QVERIFY(!wineMonoLoadedForEntry(mono,entry));
    }

    void diagnoseManagedLaunchFailures()
    {
        const QByteArray shader="Internal error in ShaderStages(FRAGMENT) shader: FXC D3DCompile error (Not implemented. (0x80004001)): egui:22:14: E5017: Aborting due to not yet implemented feature: Shader model 5.1+ resource array.";
        QCOMPARE(launchFailure(shader)["reason"],QJsonValue("shader_compiler_resource_array"));
        QVERIFY(launchFailure(QByteArray(shader).replace("FXC D3DCompile error","Unrelated parser"))["reason"]!="shader_compiler_resource_array");
        QVERIFY(launchFailure("FXC D3DCompile error: syntax error")["reason"]!="shader_compiler_resource_array");
        QVERIFY(launchFailure("00ac:err:mscoree:CLRRuntimeInfo_GetRuntimeHost Wine Mono is not installed")["wine_mono_missing"].toBool());
        QCOMPARE(launchFailure(R"(Unhandled Exception: System.IO.IOException: Bad device type : '\\.\pipe\'
at System.IO.Enumeration.FileSystemEnumerator)")["reason"],QJsonValue("managed_pipe_enumeration_failed"));
        const QByteArray missingField="Unhandled Exception:\nSystem.MissingFieldException: Field not found: bool Options.testField";
        QCOMPARE(launchFailure(missingField)["reason"],QJsonValue("managed_field_missing"));
        QCOMPARE(launchFailure(missingField)["exception_kind"],QJsonValue("missing_field"));
        QVERIFY(launchFailure("Warning: System.MissingFieldException: Field not found: testField")["reason"]!="managed_field_missing");
        const QByteArray loaderError="0034:err:module:import_dll Library MFC42u.DLL (which is needed by L\"test.tmp\") not found";
        QCOMPARE(installerExecutionFailure(false,67,{},loaderError)["reason"],QJsonValue("missing_runtime"));
        QCOMPARE(installerExecutionFailure(true,-1,{},loaderError)["reason"],QJsonValue("installer_timeout"));
        const auto assembly=launchFailure("Unhandled Exception: Could not load file or assembly 'Vendor.Library, Version=1.2.3.4, Culture=neutral'");
        QCOMPARE(assembly["assembly"],QJsonValue("Vendor.Library"));
        const QByteArray identity="Unhandled Exception: Could not load file or assembly 'System.Management.Automation, Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35'";
        QCOMPARE(launchFailure(identity)["assembly_version"],QJsonValue("3.0.0.0"));
        QCOMPARE(launchFailure(identity)["assembly_public_key_token"],QJsonValue("31bf3856ad364e35"));
        QVERIFY(!launchFailure(QByteArray(identity).replace("neutral,","neutral',")).contains("assembly_public_key_token"));
        QVERIFY(!launchFailure(QByteArray(identity).replace("31bf3856ad364e35","31bf3856ad364e35ff")).contains("assembly_public_key_token"));
        QJsonObject plan;
        addRuntimeRepairs(plan,{"wine-mono","vb6run"});
        addRuntimeRepairs(plan,{"wine-mono","dotnet48"});
        QVERIFY(runtimeVerbs(plan).contains("vb6run"));
        QVERIFY(runtimeVerbs(plan).contains("dotnet48"));
        QVERIFY(!runtimeVerbs(plan).contains("wine-mono"));
    }

    void validatedMonoRecoveryReplacesOnlyTheNativeFramework()
    {
        QJsonObject plan;
        addRuntimeRepairs(plan,QStringList{"dotnet48","vb6run"});
        addRuntimeRepairs(plan,QStringList{"wine-mono"});
        QCOMPARE(runtimeVerbs(plan),(QStringList{"vb6run","wine-mono"}));
        QCOMPARE(plan["dependencies"].toArray().last().toObject()["source"].toString(),QStringLiteral("wine-addon"));

        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto binary=minimalPe(42);
        binary.resize(384);
        qToLittleEndian<quint16>(224,binary.data()+84);
        qToLittleEndian<quint32>(16,binary.data()+180);
        qToLittleEndian<quint32>(4096,binary.data()+296);
        qToLittleEndian<quint32>(72,binary.data()+300);
        const auto entry=temp.filePath("application.exe");
        writeFile(entry,binary);
        QVERIFY(isManagedExecutable(entry));
        qToLittleEndian<quint32>(0,binary.data()+296);
        writeFile(entry,binary);
        QVERIFY(!isManagedExecutable(entry));
        binary.append(QByteArrayLiteral("A\0r\0i\0a\0l\0\0\0"));
        writeFile(entry,binary);
        QCOMPARE(fontRuntimeHints(entry),QStringList{"arial"});
        QCOMPARE(runtimeCacheSubdirectory("arial"),QStringLiteral("corefonts"));
    }

    void portablePythonSfxUsesUniqueInnerConsoleEntrypoint()
    {
        if (QStandardPaths::findExecutable("7z").isEmpty())
            QSKIP("7z is optional outside the portable archive workflow");
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto folder=temp.filePath("bundle/runtime");
        QVERIFY(QDir().mkpath(folder+"/Lib"));
        auto console=minimalPe(42,0x8664);
        qToLittleEndian<quint16>(3,console.data()+156);
        writeFile(folder+"/python.exe",console);
        writeFile(folder+"/python3.dll","runtime");
        writeFile(folder+"/Lib/os.py","standard library");
        const auto archive=temp.filePath("distribution.7z");
        const auto result=command("7z",{"a","-t7z",archive,"bundle"},10000,
                                  QProcessEnvironment::systemEnvironment(),temp.path());
        QCOMPARE(result.exitCode,0);
        auto stub=peWithImports(1,{},{});
        stub.replace(910,9,"7-Zip SFX");
        const auto payload=readFile(archive);
        const auto package=temp.filePath("distribution.exe");
        writeFile(package,stub+payload);
        const auto plan=analyze(paths,package,false,false).plan;
        QCOMPARE(plan["installer"].toString(),QStringLiteral("portable-python-sfx"));
        QCOMPARE(plan["arch"].toString(),QStringLiteral("x64"));
        QCOMPARE(plan["portable_distribution"].toObject()["entry"].toString(),QStringLiteral("bundle/runtime/python.exe"));
        QCOMPARE(plan["portable_distribution"].toObject()["entry_sha256"].toString(),sha256(folder+"/python.exe"));
        QVERIFY(!plan["needs_extraction"].toBool());
        auto corrupt=payload;
        corrupt[8]=char(corrupt.at(8)^1);
        writeFile(package,stub+corrupt);
        QCOMPARE(analyze(paths,package,false,false).plan["needs_extraction"],QJsonValue(true));
        writeFile(package,stub+";!@Install@!UTF-8!\nRunProgram=\"setup.exe\"\n;!@InstallEnd@!\n"+payload);
        QCOMPARE(analyze(paths,package,false,false).plan["installer"],QJsonValue("sfx-wrapper"));
    }

    void consoleVerificationNeedsAnExecutableAndSuccessfulUsageOutput()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto console=minimalPe(42,0x8664);
        qToLittleEndian<quint16>(3,console.data()+156);
        writeFile(temp.filePath("console.exe"),console);
        QVERIFY(isConsoleExecutable(temp.filePath("console.exe")));
        qToLittleEndian<quint16>(0x2002,console.data()+86);
        writeFile(temp.filePath("library.dll"),console);
        QVERIFY(!isConsoleExecutable(temp.filePath("library.dll")));
        writeFile(temp.filePath("gui.exe"),minimalPe(42));
        QVERIFY(!isConsoleExecutable(temp.filePath("gui.exe")));
        QCOMPARE(consoleProbeOutput("--help","Usage: sample <file>\n"),QStringLiteral("help"));
        QCOMPARE(consoleProbeOutput("--help",QStringLiteral("사용법 / Usage:\r\n  tool --search query\r\n").toUtf8()),QStringLiteral("help"));
        QVERIFY(consoleProbeOutput("--help","Guide / Options:\nSee the documentation for --search\n").isEmpty());
        QVERIFY(consoleProbeOutput("--version","Guide / Options:\n  tool --search text\n").isEmpty());
        QCOMPARE(consoleProbeOutput("/?","Tool help\r\nREQUIRED PARAMETERS:\r\n    /List /ListOption:Installed\r\n"),
                 QStringLiteral("help"));
        QVERIFY(consoleProbeOutput("/?","REQUIRED PARAMETERS:\nSee documentation.\n").isEmpty());
        QVERIFY(consoleProof({{"mode","console"},{"console_probe",QJsonObject{{"argument","/?"},{"evidence","help"},{"exit_code",0}}}}));
        const QByteArray pairedHelp="Deploy /install [path]\nDeploy /plan [path]\nDeploy /help\n"
            " /install Installs the program\n /plan Reads configuration\n /help Displays this message\n";
        QCOMPARE(consoleProbeOutput("/?",pairedHelp),QStringLiteral("help"));
        QVERIFY(consoleProbeOutput("--version",pairedHelp).isEmpty());
        auto mismatched=pairedHelp;
        QVERIFY(consoleProbeOutput("/?",mismatched.replace("Deploy /plan","Other /plan")).isEmpty());
        QCOMPARE(consoleProbeOutput("--version","sample 3.0.11\n"),QStringLiteral("version"));
        QCOMPARE(consoleProbeOutput("--version","ag version 2.2.7 ; Windows port 2026-05-03 Win64 >= Server2003 amd64\n"),
                 QStringLiteral("version"));
        QVERIFY(consoleProbeOutput("--version","error: sample 2.2.7 ; unsupported platform\n").isEmpty());
        QCOMPARE(consoleProbeOutput("--help","\x1b[32m[1] Check\x1b[0m\n[2] Exit\nChoose >> "),
            QStringLiteral("menu"));
        const auto colors=QByteArray("\x1b[38;2;100;150;200m*").repeated(480);
        QCOMPARE(consoleProbeOutput("--help", colors+"\n[1] List\n[2] Exit\nChoose >> "),
            QStringLiteral("menu"));
        QVERIFY(consoleProbeOutput("--help","[2] Exit\nChoose >> ").isEmpty());
        QVERIFY(consoleProbeOutput("--version","error: provider returned version 3.0\n").isEmpty());
        QVERIFY(consoleProbeOutput("--help","For more information use --help\n").isEmpty());
        QJsonObject inventory{{"argument","--list-runtimes"},{"evidence","runtime_inventory"},{"exit_code",0}};
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",inventory}}));
        inventory["frameworks"]=QJsonArray{"Microsoft.NETCore.App 6.0.36"};
        QVERIFY(consoleProof({{"mode","console"},{"console_probe",inventory}}));
        const QJsonObject initial{{"argument","--version"},{"evidence","version"},{"exit_code",0}};
        QVERIFY(consoleProof({{"mode","console"},{"console_probe",initial}}));
        auto failure=initial;
        failure["exit_code"]=1;
        QVERIFY(!consoleProof({{"mode","console"},{"console_probe",failure}}));
        QVERIFY(!consoleProof({{"mode","login"},{"console_probe",initial}}));
    }

    void wineRuntimeUsesConfiguredToolsAndKeepsExistingWin32Prefixes()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto restore=makeScopeGuard([&] { saveWineRuntime(paths,{}); loadWineRuntime(paths); });
        const auto root=temp.filePath("Wine test runtime");
        for (const auto *arch : {"i386-windows","x86_64-windows","x86_64-unix"})
            makeDirectory(root+"/lib/wine/"+arch);
        for (const auto *name : {"wine","wineboot","wineserver"})
            writeFile(root+"/bin/"+name,"#!/bin/sh\nprintf 'wine-11.16\\n'\n",
                      QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner);
        saveWineRuntime(paths,root+"/bin/wine");
        const auto prefix=temp.filePath("safe-prefix");
        const auto dll=prefix+"/drive_c/windows/system32/msvcr120.dll";
        const auto builtin=root+"/lib/wine/x86_64-windows/msvcr120.dll";
        writeFile(builtin,"Wine builtin DLL fixture");
        writeFile(dll,"existing native payload");
        const QString input="a4bba7701e355ae29c403431f871a537897c363e215cafe706615e270984f17c";
        QVERIFY(repairBundledRuntimeFile(input,prefix,"x64",{}).isEmpty());
        QCOMPARE(readFile(dll),QByteArray("existing native payload"));
        QVERIFY(QFile::remove(dll));
        QVERIFY(QFile::link(builtin,dll));
        QVERIFY(repairBundledRuntimeFile(input,prefix,"x64",{}).isEmpty());
        QVERIFY(QFileInfo(dll).isSymLink());
        QCOMPARE(readFile(builtin),QByteArray("Wine builtin DLL fixture"));
        QCOMPARE(wineRuntimeStatus(paths)["version"].toString(),QStringLiteral("wine-11.16"));
        QVERIFY(wineRuntimeStatus(paths)["wow64"].toBool());
        QVERIFY_EXCEPTION_THROWN(saveWineRuntime(paths,temp.filePath("missing")),Error);
        loadWineRuntime(paths);
        QCOMPARE(wineTool("wineboot"),root+"/bin/wineboot");
        const auto oldPrefix=paths.containers()+"/legacy/win7-x86";
        QCOMPARE(winePrefixArchitecture(oldPrefix),QStringLiteral("win64"));
        writeFile(oldPrefix+"/system.reg","WINE REGISTRY Version 2\n#arch=win32\n");
        QCOMPARE(winePrefixArchitecture(oldPrefix),QStringLiteral("win32"));
        QVERIFY(!wineRuntimeWow64(oldPrefix));
        QCOMPARE(wineTool("wineserver",oldPrefix),QStringLiteral("wineserver"));

        // Exercise the environment actually passed by a management operation.
        makeDirectory(oldPrefix+"/drive_c");
        writeFile(root+"/bin/wineserver","#!/bin/sh\nprintf '%s' \"$WINEARCH\" > \"$WINEPREFIX/observed.arch\"\n",
                  QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner);
        const auto originalPath=qgetenv("PATH");
        const auto restorePath=makeScopeGuard([&] { qputenv("PATH",originalPath); });
        qputenv("PATH",(root+"/bin:").toUtf8()+originalPath);
        Lifecycle lifecycle(paths);
        {
            Database db(paths.database(),":/exeharbor/manager.sql");
            db.query("INSERT INTO containers(appid,win_version,arch,path,created_at) VALUES('legacy','win7','x86',?,0)", {oldPrefix});
        }
        lifecycle.manage("stop-all",{});
        QCOMPARE(readFile(oldPrefix+"/observed.arch"),QByteArray("win32"));

        writeFile(oldPrefix+"/system.reg","WINE REGISTRY Version 2\n#arch=win64\n");
        QCOMPARE(winePrefixArchitecture(oldPrefix),QStringLiteral("win64"));
        QVERIFY(wineRuntimeWow64(oldPrefix));
        QCOMPARE(wineTool("wineserver",oldPrefix),root+"/bin/wineserver");
        lifecycle.manage("stop-all",{});
        QCOMPARE(readFile(oldPrefix+"/observed.arch"),QByteArray("win64"));
    }

    void portableTrialRestoresEntryAndRegistryBaseline()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath("state"));
        paths.ensure();
        const auto root = temp.filePath("wine");
        makeDirectory(root + "/lib/wine/x86_64-unix");
        makeDirectory(root + "/lib/wine/x86_64-windows");
        const auto executable = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(root + "/bin/wine", R"(#!/bin/sh
case "$*" in
    --version) echo wine-11.16 ;;
    *--version) echo 'sample 1.2.3' ;;
esac
)", executable);
        writeFile(root + "/bin/wineboot", R"(#!/bin/sh
mkdir -p "$WINEPREFIX/drive_c/windows/temp"
printf '#arch=win64\n' > "$WINEPREFIX/system.reg"
touch "$WINEPREFIX/.exeharbor-fonts-seeded-v3"
)", executable);
        writeFile(root + "/bin/wineserver", "#!/bin/sh\nexit 0\n", executable);
        saveWineRuntime(paths, root);
        loadWineRuntime(paths);
        const auto restore = makeScopeGuard([&] { saveWineRuntime(paths,{}); loadWineRuntime(paths); });
        auto console = minimalPe(241, 0x8664);
        qToLittleEndian<quint16>(3, console.data()+156);
        const auto sample = temp.filePath("sample.exe");
        writeFile(sample, console);
        const auto sha = sha256(sample);
        const QJsonObject plan{{"kind","executable"},{"installer","none"},{"name","Sample"},{"arch","x64"},
                               {"sha256",sha},{"win_version","win7"}};
        TrialTimeouts limits{5,5,1000};
        limits.snapshotPath = temp.filePath("snapshot/prefix");
        const auto trial = [&] { return performTrial(paths,sample,plan,{},limits,nullptr,{},DetectWindow); };
        const auto first = trial();
        QVERIFY2(consoleProof(first),qPrintable(compact(first)));
        QVERIFY(first["snapshot_saved"].toBool());
        const auto entry = value(first,"verified_entry");
        QVERIFY(!entry.isEmpty());
        limits.reuseSnapshot = true;
        const auto reused = trial();
        QVERIFY2(consoleProof(reused),qPrintable(compact(reused)));
        QVERIFY(reused["snapshot_reused"].toBool());
        QCOMPARE(value(reused,"verified_entry"),entry);
        QCOMPARE(value(reused,"entry_sha256"),sha);
        const auto registryChanges = reused["diff"].toObject()["registry_changed"].toArray();
        QVERIFY(registryChanges.isEmpty());

        writeFile(QDir(limits.snapshotPath).filePath(entry),"wrong executable");
        const auto repaired = trial();
        QVERIFY2(consoleProof(repaired),qPrintable(compact(repaired)));
        QVERIFY(!repaired["snapshot_reused"].toBool());
        QCOMPARE(value(repaired,"entry_sha256"),sha);
        QVERIFY(repaired["snapshot_saved"].toBool());

        // Old snapshots have neither an installer identity nor a registry baseline.
        writeFile(limits.snapshotPath + ".meta.json",R"({"before":{},"before_records":[]})");
        const auto fresh = trial();
        QVERIFY2(consoleProof(fresh),qPrintable(compact(fresh)));
        QVERIFY(!fresh["snapshot_reused"].toBool());
        QVERIFY(fresh["snapshot_saved"].toBool());
    }

    void savedAiProfileKeepsSecretsOutOfStatus()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.path());
        const auto original=QStringLiteral("synthetic-test-key");
        rememberAiModel(paths,"deepseek","suggested-model",original);
        const auto status=aiProfileStatus(paths);
        QVERIFY(status["has_key"].toBool());
        QVERIFY(!compact(status).contains(original));
        const auto stored=resolveAiModel(paths,{{"provider","deepseek"}});
        QCOMPARE(value(stored,"api_key"),original);
        QCOMPARE(value(stored,"model"),QStringLiteral("suggested-model"));
        QCOMPARE(value(resolveAiModel(paths,{{"provider","deepseek"},{"api_key","replacement"}}),"api_key"),
                 QStringLiteral("replacement"));
        rememberAiModel(paths,"ollama","local-model",{});
        QCOMPARE(aiProfileStatus(paths)["provider"].toString(),QStringLiteral("ollama"));
        QCOMPARE(value(resolveAiModel(paths,{{"provider","deepseek"}}),"api_key"),original);
        const auto mode=QFile::permissions(paths.config+"/ai-profile.json");
        QVERIFY(!(mode & (QFile::ReadGroup | QFile::ReadOther | QFile::WriteGroup | QFile::WriteOther)));
        forgetAiKey(paths);
        rememberAiModel(paths,"deepseek","suggested-model",{});
        QVERIFY(!aiProfileStatus(paths)["has_key"].toBool());
        QVERIFY(value(resolveAiModel(paths,{{"provider","deepseek"}}),"api_key").isEmpty());
    }

    void credentialsRemainCompatible()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.path());
        const auto original=QStringLiteral("old-key-example");
        writeFile(paths.credentials(),R"({"api_key":"old-key-example","mode":"local","approval_secret":"retained"})");
        const auto planHash=digest(QJsonObject{{"arch","x86"}});
        const auto approval=issueApproval(paths,planHash);
        bool created=true;
        QCOMPARE(value(ensureKey(paths,&created),"api_key"),original);
        QVERIFY(!created);
        QCOMPARE(verifyOrRotate(paths,original,false),original);
        QVERIFY_EXCEPTION_THROWN(verifyOrRotate(paths,QStringLiteral("wrong"),true),Error);
        const auto replaced=verifyOrRotate(paths,original,true);
        QVERIFY(replaced!=original);
        QVERIFY(checkKey(paths,replaced));
        QVERIFY(!checkKey(paths,original));
        QVERIFY(credentials(paths)["desktop_verified"].toBool());
        QCOMPARE(value(credentials(paths),"approval_secret"),QStringLiteral("retained"));
        QVERIFY(verifyApproval(paths,approval,planHash));
        QVERIFY(!verifyApproval(paths,approval+"A",planHash));
        QVERIFY(!verifyApproval(paths,approval,digest(QJsonObject{{"arch","x64"}})));
    }

    void analysisMatchesAcrossTimestampChanges()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto first=temp.filePath("first.exe");
        const auto second=temp.filePath("second.exe");
        writeFile(first,minimalPe(1));
        writeFile(second,minimalPe(2));
        const auto a=analyze(paths,first,false);
        const auto b=analyze(paths,second,false);
        QCOMPARE(value(a.plan,"arch"),QString("x86"));
        QVERIFY(value(a.plan,"sha256")!=value(b.plan,"sha256"));
        QCOMPARE(value(a.binary,"key_hash"),value(b.binary,"key_hash"));
        // The digest below was produced by the previous backend for these normalized PE fields.
        QCOMPARE(value(a.binary,"key_hash"),QString("940c9f57e3584c41161e78002e6617b124d4e344236c04af0bd4ca3d3e31f562"));
        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        Lifecycle backend(paths);
        QCOMPARE(value(backend.prepare(first),"hit"),QString("new"));
        QCOMPARE(value(backend.prepare(second),"hit"),QString("key_hash"));
    }

    void embeddedSquirrelDirectoryOverridesWeakMarkersAndInvalidatesOldPlan()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        auto fixture=[](const QList<QByteArray> &names) {
            QByteArray bundle,directory;
            for (const auto &name : names) {
                QByteArray local(30,'\0'),central(46,'\0');
                qToLittleEndian<quint32>(0x04034b50,local.data());
                qToLittleEndian<quint32>(1,local.data()+18);
                qToLittleEndian<quint32>(1,local.data()+22);
                qToLittleEndian<quint16>(name.size(),local.data()+26);
                qToLittleEndian<quint32>(0x02014b50,central.data());
                qToLittleEndian<quint32>(1,central.data()+20);
                qToLittleEndian<quint32>(1,central.data()+24);
                qToLittleEndian<quint16>(name.size(),central.data()+28);
                qToLittleEndian<quint32>(bundle.size(),central.data()+42);
                bundle+=local+name+'x';
                directory+=central+name;
            }
            QByteArray end(22,'\0');
            qToLittleEndian<quint32>(0x06054b50,end.data());
            qToLittleEndian<quint16>(names.size(),end.data()+8);
            qToLittleEndian<quint16>(names.size(),end.data()+10);
            qToLittleEndian<quint32>(directory.size(),end.data()+12);
            qToLittleEndian<quint32>(bundle.size(),end.data()+16);
            return minimalPe(25)+"Squirrel nsis Failed to install the .NET Framework, try installing .NET 4.5 or higher manually"
                +bundle+directory+end;
        };
        const auto file=temp.filePath("renamed.exe");
        const QList<QByteArray> files{"Example-1.0-full.nupkg","RELEASES","Update.exe"};
        const auto image=fixture(files);
        writeFile(file,image);
        QVERIFY(isSquirrelSetup(file));
        const auto plan=analyze(paths,file,false,false).plan;
        QCOMPARE(plan["installer"],QJsonValue("squirrel"));
        QVERIFY(plan["evidence"].toArray().contains("installer:squirrel-embedded-bundle"));
        QVERIFY(plan["evidence"].toArray().contains("installer:squirrel-classic-framework"));
        QVERIFY(runtimeVerbs(plan).contains("dotnet48"));
        QCOMPARE(installerArguments(plan),QStringList{"--silent"});
        const auto incomplete=temp.filePath("incomplete.exe");
        writeFile(incomplete,fixture({"Example-1.0-full.nupkg","RELEASES","helper.exe"}));
        QVERIFY(!isSquirrelSetup(incomplete));
        const auto unrelated=analyze(paths,incomplete,false,false).plan;
        QCOMPARE(unrelated["installer"],QJsonValue("nsis"));
        QVERIFY(!runtimeVerbs(unrelated).contains("dotnet48"));
        auto corrupt=image;
        const auto central=corrupt.lastIndexOf(QByteArray::fromHex("504b0102"));
        QVERIFY(central>=0);
        qToLittleEndian<quint32>(0xffffffff,corrupt.data()+central+42);
        const auto malformed=temp.filePath("malformed.exe");
        writeFile(malformed,corrupt);
        QVERIFY(!isSquirrelSetup(malformed));

        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        Lifecycle backend(paths);
        const auto original=backend.prepare(file);
        auto cached=original["plan"].toObject();
        cached["installer"]="nsis";
        cached["silent_args"]="/S";
        cached["installer_rules_revision"]=2;
        Database db(paths.database(),":/exeharbor/manager.sql");
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(cached),jsonInt(original["plan_id"])});
        PrepareOptions lookup;
        lookup.cacheOnly=true;
        QCOMPARE(backend.prepare(file,lookup)["hit"],QJsonValue("miss"));
        QCOMPARE(backend.prepare(file)["plan"].toObject()["installer"],QJsonValue("squirrel"));
    }

    void nsisMarkerMustBeAStandaloneToken()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto ordinary=temp.filePath("ordinary.exe");
        const auto installer=temp.filePath("setup.exe");
        writeFile(ordinary,minimalPe(23)+"An application consisting of two components");
        writeFile(installer,minimalPe(24)+"NSIS-based installer");
        QCOMPARE(analyze(paths,ordinary,false,false).plan["installer"],QJsonValue("none"));
        const auto nsis=analyze(paths,installer,false,false).plan;
        QCOMPARE(nsis["installer"],QJsonValue("nsis"));
        QCOMPARE(installerArguments(nsis),QStringList{"/S"});

        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        Lifecycle backend(paths);
        const auto original=backend.prepare(ordinary);
        auto stale=original["plan"].toObject();
        stale["installer"]="nsis";
        stale["kind"]="installer";
        stale["silent_args"]="/S";
        stale["installer_rules_revision"]=4;
        Database db(paths.database(),":/exeharbor/manager.sql");
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(stale),jsonInt(original["plan_id"])});
        PrepareOptions lookup;
        lookup.cacheOnly=true;
        QCOMPARE(backend.prepare(ordinary,lookup)["hit"],QJsonValue("miss"));
        const auto refreshed=backend.prepare(ordinary)["plan"].toObject();
        QCOMPARE(refreshed["installer"],QJsonValue("none"));
        QVERIFY(installerArguments(refreshed).isEmpty());
    }

    void taggedOmahaInstallerReplacesOldPortablePlan()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto source=temp.filePath("tagged.exe");
        const auto bad=temp.filePath("truncated-tag.exe");
        auto stub=minimalPe(91);
        const QByteArray marker="Gact2.0Omaha";
        stub.replace(336,marker.size(),marker);
        const QByteArray tag="appguid={01234567-0123-0123-0123-0123456789AB}&appname=Example";
        QByteArray certificate=QByteArray(8,'\0')+marker+QByteArray(2,'\0')+tag;
        qToBigEndian<quint16>(tag.size(),certificate.data()+8+marker.size());
        qToLittleEndian<quint32>(certificate.size(),certificate.data());
        qToLittleEndian<quint16>(0x200,certificate.data()+4);
        qToLittleEndian<quint16>(2,certificate.data()+6);
        qToLittleEndian<quint16>(136,stub.data()+84);
        qToLittleEndian<quint32>(5,stub.data()+180);
        qToLittleEndian<quint32>(stub.size(),stub.data()+216);
        qToLittleEndian<quint32>(certificate.size(),stub.data()+220);
        writeFile(source,stub+certificate);
        certificate.chop(1);
        writeFile(bad,stub+certificate);
        const auto plan=analyze(paths,source,false,false).plan;
        QCOMPARE(plan["installer"],QJsonValue("omaha"));
        QCOMPARE(plan["kind"],QJsonValue("installer"));
        QVERIFY(installerArguments(plan).isEmpty());
        QCOMPARE(analyze(paths,bad,false,false).plan["installer"],QJsonValue("none"));

        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        Lifecycle backend(paths);
        const auto original=backend.prepare(source);
        auto stale=original["plan"].toObject();
        stale["installer"]="none";
        stale["kind"]="executable";
        stale["installer_rules_revision"]=5;
        Database db(paths.database(),":/exeharbor/manager.sql");
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(stale),jsonInt(original["plan_id"])});
        PrepareOptions lookup;
        lookup.cacheOnly=true;
        QCOMPARE(backend.prepare(source,lookup)["hit"],QJsonValue("miss"));
        QCOMPARE(backend.prepare(source)["plan"].toObject()["kind"],QJsonValue("installer"));
    }

    void sevenZipInstallerReplacesOldPortablePlan()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto installer=temp.filePath("renamed.exe");
        const auto portable=temp.filePath("portable.exe");
        writeFile(installer,minimalPe(1,0x8664)+"7-Zip.7-Zip.7zipInstall\n7zFM.exe");
        writeFile(portable,minimalPe(2,0x8664)+"7-Zip File Manager\n7zFM.exe");
        QVERIFY(isSevenZipInstaller(installer));
        QVERIFY(!isSevenZipInstaller(portable));
        QCOMPARE(analyze(paths,portable,false).plan["kind"].toString(),QStringLiteral("executable"));

        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        Lifecycle backend(paths);
        const auto first=backend.prepare(installer);
        auto old=first["plan"].toObject();
        QCOMPARE(old["installer"].toString(),QStringLiteral("7zip"));
        QCOMPARE(installerArguments(old),QStringList{"/S"});
        old["installer"]="none";
        old["kind"]="executable";
        old["silent_args"]=QString{};
        Database db(paths.database(),":/exeharbor/manager.sql");
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(old),jsonInt(first["plan_id"])});

        PrepareOptions lookup;
        lookup.cacheOnly=true;
        QCOMPARE(backend.prepare(installer,lookup)["hit"].toString(),QStringLiteral("miss"));
        const auto refreshed=backend.prepare(installer);
        QCOMPARE(refreshed["plan"].toObject()["kind"].toString(),QStringLiteral("installer"));
        QVERIFY(refreshed["plan_id"]!=first["plan_id"]);
        QCOMPARE(backend.prepare(installer,lookup)["hit"].toString(),QStringLiteral("sha256"));
    }

    void localDataImportReusesPlansAndSignatures()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto origin=Paths::under(temp.filePath("origin"));
        const auto destination=Paths::under(temp.filePath("destination"));
        const auto rejected=Paths::under(temp.filePath("rejected"));
        const auto file=temp.filePath("source.exe");
        const auto newFile=temp.filePath("new.exe");
        const auto archive=temp.filePath("data.json");
        const auto damaged=temp.filePath("damaged.json");
        const auto task=randomHex().left(32);
        const auto environment=digest(QByteArray("test-environment"));
        writeFile(file,peWithImports(1,{"qt6core.dll","kernel32.dll"},"version.dll"));
        writeFile(newFile,peWithImports(2,{"kernel32.dll","qt6core.dll"},"version.dll"));
        saveProvider(origin,{{"provider","offline"}});
        Lifecycle local(origin);
        const auto summary=local.prepare(file);
        const auto hash=value(summary,"sha256");
        {
            Database db(origin.database(),":/exeharbor/manager.sql");
            auto plan=summary["plan"].toObject();
            addHint(plan,"version.dll","recorded dependency","dll");
            db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(plan),jsonInt(summary["plan_id"])});
            db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at) VALUES(?,?,?,?)",{hash,environment,"{}",now()});
            db.audit("ai.task.dialogue",task,{{"seq",1},{"stage","start"},
                {"payload",QJsonObject{{"role","system"},{"content","historical evidence"},{"api_key","remove-me"}}}});
        }
        QCOMPARE(exportLocalData(origin,archive,false)["plans"].toInt(),1);
        QVERIFY_EXCEPTION_THROWN(exportLocalData(origin,archive,false),Error);
        QVERIFY(!readFile(archive).contains("remove-me"));
        QVERIFY(!readFile(archive).contains(file.toUtf8()));

        const auto imported=importLocalData(destination,archive);
        QCOMPARE(imported["plans"].toInt(),1);
        QCOMPARE(imported["signatures"].toInt(),1);
        QCOMPARE(imported["task_events"].toInt(),1);
        QCOMPARE(imported["trial_evidence"].toInt(),0);
        const auto duplicate=importLocalData(destination,archive);
        QCOMPARE(duplicate["plans"].toInt(),0);
        QCOMPARE(duplicate["task_events"].toInt(),0);

        Lifecycle restored(destination);
        PrepareOptions probe;
        probe.modelOperated=true;
        probe.cacheOnly=true;
        QCOMPARE(value(restored.prepare(file,probe),"hit"),QStringLiteral("sha256"));
        const auto equivalent=restored.prepare(newFile,probe);
        QCOMPARE(value(equivalent,"hit"),QStringLiteral("signature"));
        const auto reused=equivalent["plan"].toObject()["dependencies"].toArray();
        QCOMPARE(value(reused.first().toObject(),"name"),QStringLiteral("version.dll"));
        const auto transcript=temp.filePath("restored.json");
        exportAiTask(destination,task,transcript,false);
        QVERIFY(readFile(transcript).contains("historical evidence"));

        auto payload=readObject(archive);
        auto brokenEvents=payload["tasks"].toArray();
        brokenEvents.append(brokenEvents.first());
        payload["tasks"]=brokenEvents;
        writeFile(damaged,compact(payload).toUtf8());
        QVERIFY_EXCEPTION_THROWN(importLocalData(rejected,damaged),Error);
        Database empty(rejected.database(),":/exeharbor/manager.sql");
        QCOMPARE(empty.one("SELECT count(*) AS count FROM plans")["count"].toInt(),0);
        QCOMPARE(empty.one("SELECT count(*) AS count FROM audit")["count"].toInt(),0);

        Database db(origin.database(),":/exeharbor/manager.sql");
        db.query("DELETE FROM verified_installations");
        QCOMPARE(importLocalData(origin,archive)["trial_evidence"].toInt(),1);
        QCOMPARE(db.one("SELECT environment FROM verified_installations")["environment"].toString(),environment);
    }

    void fingerprintReusesOnlyDependenciesForDifferentBinaries()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath("state"));
        const auto first = temp.filePath("first.exe");
        const auto renamed = temp.filePath("renamed.exe");
        const auto second = temp.filePath("second.exe");
        const auto differentStatic = temp.filePath("different-static.exe");
        const auto differentDelay = temp.filePath("different-delay.exe");
        writeFile(first,peWithImports(1,{"Qt6Core.dll","KERNEL32.dll"},"VERSION.dll"));
        QVERIFY(QFile::copy(first,renamed));
        writeFile(second,peWithImports(2,{"kernel32.dll","qt6core.dll"},"version.dll"));
        writeFile(differentStatic,peWithImports(3,{"qt6core.dll","user32.dll"},"version.dll"));
        writeFile(differentDelay,peWithImports(4,{"qt6core.dll","kernel32.dll"},"user32.dll"));

        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        Lifecycle backend(paths);
        const auto original = backend.prepare(first);
        QCOMPARE(value(original,"hit"),QStringLiteral("new"));
        auto originalPlan = original["plan"].toObject();
        QCOMPARE(originalPlan["framework"].toString(),QStringLiteral("Qt6"));
        QCOMPARE(originalPlan["delay_imports"].toArray(),QJsonArray{"version.dll"});
        originalPlan["dependencies"] = QJsonArray{QJsonObject{{"name","version.dll"},{"source","manual"}}};
        originalPlan["entry"] = "C:/first.exe";
        originalPlan["silent_args"] = QJsonArray{"/first-only"};
        Database db(paths.database(),":/exeharbor/manager.sql");
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(originalPlan),jsonInt(original["plan_id"])});

        PrepareOptions probe;
        probe.cacheOnly = true;
        probe.modelOperated = true;
        const auto exact = backend.prepare(renamed,probe);
        QCOMPARE(value(exact,"hit"),QStringLiteral("sha256"));
        QCOMPARE(exact["plan"].toObject()["entry"].toString(),QStringLiteral("C:/first.exe"));
        QCOMPARE(exact["plan"].toObject()["source_exe"].toString(),renamed);

        const auto inherited = backend.prepare(second,probe);
        QCOMPARE(value(inherited,"hit"),QStringLiteral("signature"));
        const auto plan = inherited["plan"].toObject();
        QCOMPARE(plan["sha256"].toString(),sha256(second));
        QCOMPARE(plan["dependencies"].toArray(),originalPlan["dependencies"].toArray());
        QVERIFY(plan["needs_manual"].toBool());
        QVERIFY(plan["silent_args"].toArray().isEmpty());
        QVERIFY(!plan.contains("entry"));
        QCOMPARE(plan["dependency_reuse"].toObject()["plan_id"],original["plan_id"]);
        QCOMPARE(backend.prepare(second,probe)["hit"].toString(),QStringLiteral("sha256"));
        QCOMPARE(backend.prepare(differentStatic,probe)["hit"].toString(),QStringLiteral("miss"));
        QCOMPARE(backend.prepare(differentDelay,probe)["hit"].toString(),QStringLiteral("miss"));

        const auto previousRea = qgetenv("EXE_MANAGER_REA");
        const auto restoreRea = makeScopeGuard([&] {
            if (previousRea.isNull())
                qunsetenv("EXE_MANAGER_REA");
            else
                qputenv("EXE_MANAGER_REA",previousRea);
        });
        const auto failingRea = temp.filePath("rea-failed");
        writeFile(failingRea,"#!/bin/sh\nexit 1\n",QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner);
        qputenv("EXE_MANAGER_REA",QFile::encodeName(failingRea));
        PrepareOptions fullAnalysis;
        fullAnalysis.modelOperated = true;
        QVERIFY_EXCEPTION_THROWN(backend.prepare(differentStatic,fullAnalysis),Error);
        QCOMPARE(backend.prepare(differentStatic,probe)["hit"].toString(),QStringLiteral("miss"));
    }

    void dependencyInspectionAndAuditArchive()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto dll=temp.filePath("Library.dll");
        const auto wrong=temp.filePath("application.dll");
        writeFile(dll,minimalPe(1,0x8664,true));
        writeFile(wrong,minimalPe(1));
        QCOMPARE(value(inspectDependency(dll),"arch"),QString("x64"));
        QVERIFY_EXCEPTION_THROWN(inspectDependency(wrong),Error);
        QVERIFY_EXCEPTION_THROWN(inspectDependency(dll,100),Error);
        {
            Database db(paths.database(),":/exeharbor/manager.sql");
            db.audit("install","example",{{"result",true}});
        }
        auto row=readAudit(paths,1).first().toObject();
        QCOMPARE(value(row,"target"),QString("example"));
        QVERIFY(row["detail"].toObject()["result"].toBool());
        const auto zip=temp.filePath("audit.zip");
        exportLogs(paths,zip,false);
        QVERIFY(readFile(zip,4)==QByteArray("PK\x03\x04",4));
        QVERIFY_EXCEPTION_THROWN(exportLogs(paths,zip,false),Error);
    }

    void mimeRegistrationKeepsThePackagedDesktopIdentityAndIcon()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto oldData=qgetenv("XDG_DATA_HOME");
        const auto oldConfig=qgetenv("XDG_CONFIG_HOME");
        const auto restore=makeScopeGuard([&] {
            if (oldData.isNull()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME",oldData);
            if (oldConfig.isNull()) qunsetenv("XDG_CONFIG_HOME");
            else qputenv("XDG_CONFIG_HOME",oldConfig);
        });
        const auto data=temp.filePath("share");
        qputenv("XDG_DATA_HOME",QFile::encodeName(data));
        qputenv("XDG_CONFIG_HOME",QFile::encodeName(temp.filePath("config")));
        const auto gui=temp.filePath("GUI path/exeharbor");
        writeFile(gui,"",QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

        const auto paths=Paths::under(temp.filePath("state"));
        const auto entry=registerMime(paths,gui);
        QCOMPARE(entry,data+"/applications/exe-manager.desktop");
        auto expected=readFile(":/exeharbor/exe-manager.desktop");
        expected.replace("Exec=exeharbor %f\n","Exec=\""+gui.toUtf8()+"\" %f\n");
        expected.replace("TryExec=exeharbor\n","TryExec="+gui.toUtf8()+'\n');
        QCOMPARE(readFile(entry),expected);
        QCOMPARE(readFile(data+"/icons/hicolor/scalable/apps/exeharbor.svg"),readFile(":/exeharbor/exeharbor.svg"));
        QCOMPARE(readFile(data+"/icons/hicolor/128x128/apps/exeharbor.png"),readFile(":/exeharbor/exeharbor.png"));
        QVERIFY(readFile(paths.mimeapps()).contains("application/x-msi=exe-manager.desktop;"));
    }

    void sharedLegacyPrefixSurvivesUninstall()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto dataHome=qgetenv("XDG_DATA_HOME");
        const auto desktop=qgetenv("XDG_DESKTOP_DIR");
        const auto restore=makeScopeGuard([&] {
            if (dataHome.isNull())
                qunsetenv("XDG_DATA_HOME");
            else
                qputenv("XDG_DATA_HOME",dataHome);
            if (desktop.isNull())
                qunsetenv("XDG_DESKTOP_DIR");
            else
                qputenv("XDG_DESKTOP_DIR",desktop);
        });
        const auto testDesktop=temp.filePath("desktop");
        makeDirectory(testDesktop);
        qputenv("XDG_DATA_HOME",QFile::encodeName(temp.filePath("share")));
        qputenv("XDG_DESKTOP_DIR",QFile::encodeName(testDesktop));
        const auto paths=Paths::under(temp.filePath("state"));
        const auto prefix=paths.containers()+"/owner/win10-x86";
        const auto first=prefix+"/drive_c/Program Files/First/first.exe";
        const auto second=prefix+"/drive_c/Program Files/Second/second.exe";
        writeFile(first,minimalPe(1));
        writeFile(second,minimalPe(2));
        {
            Database db(paths.database(),":/exeharbor/manager.sql");
            db.query("INSERT INTO containers(id,appid,win_version,arch,path,status,created_at) VALUES(1,?,?,?,?,?,?)",
                {"owner","win10","x86",prefix,"ready",now()});
            for (const auto &program : {first,second}) {
                const QFileInfo file(program);
                db.query("INSERT INTO apps(appid,name,container_id,entry,install_dir,installed_at) VALUES(?,?,1,?,?,?)",
                    {file.baseName(),file.baseName(),program,file.absolutePath(),now()});
            }
        }
        Lifecycle backend(paths);
        QVERIFY_EXCEPTION_THROWN(backend.manage("uninstall","first",true),Error);
        QVERIFY(QFileInfo::exists(first));
        backend.manage("uninstall","first");
        QCOMPARE(backend.list(false).size(),1);
        QVERIFY(!QFileInfo::exists(first));
        QVERIFY(QFileInfo::exists(second));
    }

    void endpointUsesTlsOutsideLoopback()
    {
        QCOMPARE(endpoint("http://127.0.0.1:8765/"),QString("http://127.0.0.1:8765"));
        QCOMPARE(endpoint("https://ANALYSIS.example:443/"),QString("https://analysis.example"));
        QVERIFY_EXCEPTION_THROWN(endpoint("http://localhost"),Error);
        QVERIFY_EXCEPTION_THROWN(endpoint("http://example.com:8765"),Error);
        QVERIFY_EXCEPTION_THROWN(endpoint("https://user@host/"),Error);
        QVERIFY_EXCEPTION_THROWN(endpoint("https://host/path"),Error);
    }

    void recipeValidationAndWhitelisting()
    {
        const QSet<QString> allowed{"vcrun2022", "dotnet48", "wine-mono"};
        const QJsonObject raw{
            {"win_version", "win10"},
            {"arch", "x64"},
            {"runtime_verbs", QJsonArray{"vcrun2022", "evil_verb"}},
            {"dll_overrides", QJsonObject{{"d3d11.dll", "b"}, {"evil_custom", "n"}, {"ole32", "invalid"}}},
            {"env_vars", QJsonObject{
                {"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--disable-gpu --no-sandbox"},
                {"LD_PRELOAD", "/tmp/evil.so"},
                {"QT_OPENGL", "software; rm -rf /"}
            }},
            {"launch_args", QJsonArray{"--disable-gpu", "--no-sandbox", "--arbitrary-flag"}},
            {"renderer", "software"},
            {"virtual_desktop", true}
        };
        const auto checked = validateRecipe(raw, allowed);
        QVERIFY(checked.ok);
        QCOMPARE(checked.recipe["win_version"].toString(), QStringLiteral("win10"));
        QCOMPARE(checked.recipe["runtime_verbs"].toArray(), QJsonArray{"vcrun2022"});
        QCOMPARE(checked.recipe["dll_overrides"].toObject().keys(), QStringList{"d3d11"});
        QCOMPARE(checked.recipe["env_vars"].toObject().keys(), QStringList{"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"});
        QCOMPARE(checked.recipe["launch_args"].toArray(), QJsonArray({"--disable-gpu", "--no-sandbox"}));
        QVERIFY(checked.rejected.contains("runtime_verb:evil_verb"));
        QVERIFY(checked.rejected.contains("env_var:LD_PRELOAD"));
        QVERIFY(checked.rejected.contains("env_var:QT_OPENGL"));
        QVERIFY(checked.rejected.contains("launch_arg:--arbitrary-flag"));

        const QJsonObject base{{"win_version", "win10"}, {"renderer", "gdi"}};
        const QJsonObject launchOnly{{"win_version", "win10"}, {"renderer", "software"}, {"virtual_desktop", true}};
        const QJsonObject reinstall{{"win_version", "win11"}, {"renderer", "software"}};
        QVERIFY(!recipeRequiresReinstall(base, launchOnly));
        QVERIFY(recipeRequiresReinstall(base, reinstall));

        QProcessEnvironment env;
        env.insert("WINEDLLOVERRIDES", "winemenubuilder.exe=");
        applyRecipeToEnvironment(env, checked.recipe);
        QCOMPARE(env.value("LIBGL_ALWAYS_SOFTWARE"), QStringLiteral("1"));
        QCOMPARE(env.value("WINE_D3D_CONFIG"), QStringLiteral("renderer=gdi"));
        QCOMPARE(env.value("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"), QStringLiteral("--disable-gpu --no-sandbox"));
        QVERIFY(env.value("WINEDLLOVERRIDES").contains("d3d11=b"));

        QStringList args{QStringLiteral("C:\\app\\test.exe")};
        applyRecipeToEntryArguments(args, checked.recipe);
        QCOMPARE(args.first(), QStringLiteral("explorer"));
        QCOMPARE(args.at(1), QStringLiteral("/desktop=ExeHarbor,1280x800"));
        QVERIFY(args.contains("--disable-gpu"));
        QVERIFY(args.contains("--no-sandbox"));
    }

    void frameworkRecipeSuggestionsAndDeduplication()
    {
        const auto webview = suggestFrameworkRecipes("WebView2/Tauri", "blank_window", {}, "win7", {});
        QVERIFY(webview.size() >= 2);
        QCOMPARE(webview.first().toObject()["id"].toString(), QStringLiteral("webview2_software_nosandbox"));
        const auto wvRecipe = webview.first().toObject()["recipe"].toObject();
        const auto wvArgs = wvRecipe["env_vars"].toObject()["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"].toString();
        QVERIFY(wvArgs.contains(QStringLiteral("--use-angle=swiftshader")));
        QVERIFY(wvArgs.contains(QStringLiteral("--enable-unsafe-swiftshader")));
        QVERIFY(wvArgs.contains(QStringLiteral("--disable-direct-composition")));
        QVERIFY(!wvRecipe.contains(QStringLiteral("renderer")));
        QVERIFY(!wvRecipe["virtual_desktop"].toBool());
        const auto firstFp = webview.first().toObject()["fingerprint"].toString();
        QVERIFY(!firstFp.isEmpty());
        const auto deduped = suggestFrameworkRecipes("WebView2/Tauri", "blank_window", {}, "win7", {firstFp});
        QVERIFY(deduped.first().toObject()["id"].toString() != QStringLiteral("webview2_software_nosandbox"));
        QVERIFY(!deduped.first().toObject()["recipe"].toObject()["virtual_desktop"].toBool());

        // window_stability_unverified + implicit WebView2 evidence (MSI/NSIS without "tauri" framework tag)
        const auto wvUnstable = suggestFrameworkRecipes("msi", "window_stability_unverified",
            QJsonObject{{"runtime_repairs", QJsonArray{"webview2"}}}, "win10", {});
        QVERIFY(!wvUnstable.isEmpty());
        QCOMPARE(wvUnstable.first().toObject()["id"].toString(), QStringLiteral("webview2_software_nosandbox"));
        const auto wvDiff = suggestFrameworkRecipes("msi", "blank_window",
            QJsonObject{{"diff", QJsonObject{{"added", QJsonArray{"drive_c/users/harbor/AppData/Local/App/EBWebView/Crashpad/metadata"}}}}},
            "win10", {});
        QVERIFY(!wvDiff.isEmpty());
        QCOMPARE(wvDiff.first().toObject()["id"].toString(), QStringLiteral("webview2_software_nosandbox"));
        TrialActionInput wvVerbInput;
        wvVerbInput.reason = QStringLiteral("window_stability_unverified");
        wvVerbInput.plan = QJsonObject{{"installer", "msi"}, {"framework", "msi"}, {"win_version", "win10"}};
        wvVerbInput.currentVerbs = QStringList{QStringLiteral("webview2")};
        wvVerbInput.snapshotReady = true;
        wvVerbInput.canAttemptMore = true;
        const auto wvVerbDec = selectTrialActions(wvVerbInput);
        QCOMPARE(wvVerbDec.localFallbackAction, QStringLiteral("apply_recipe"));
        QCOMPARE(wvVerbDec.localFallbackRecipeId, QStringLiteral("webview2_software_nosandbox"));

        const auto electron = suggestFrameworkRecipes("Electron/CEF", "blank_window", {}, "win10", {});
        QCOMPARE(electron.first().toObject()["id"].toString(), QStringLiteral("electron_software_nosandbox"));

        const auto timeout = suggestFrameworkRecipes("Win32/C++", "installer_timeout", {}, "win7", {});
        QCOMPARE(timeout.first().toObject()["id"].toString(), QStringLiteral("installer_auto_wizard"));
        QVERIFY(timeout.size() >= 2);
        QCOMPARE(timeout.at(1).toObject()["id"].toString(), QStringLiteral("switch_win10"));

        const auto winTimeout = suggestFrameworkRecipes("Win32/C++", "window_timeout", {}, "win7", {});
        QVERIFY(winTimeout.size() >= 3);
        QCOMPARE(winTimeout.at(0).toObject()["id"].toString(), QStringLiteral("launch_virtual_desktop_software"));
        QCOMPARE(winTimeout.at(1).toObject()["id"].toString(), QStringLiteral("generic_virtual_desktop_gdi"));
        QCOMPARE(winTimeout.at(2).toObject()["id"].toString(), QStringLiteral("switch_win10"));

        const auto dcompCheck = validateRecipe(QJsonObject{
            {"dll_overrides", QJsonObject{{"dcomp", ""}}},
            {"launch_args", QJsonArray{"--disable-direct-composition", "--use-gl=disabled"}}
        }, {});
        QVERIFY(dcompCheck.ok);
    }

    void faultEvidenceAndKnownWineBug()
    {
        const QByteArray oleCrash(
            "0048:fixme:ole:CoInitializeSecurity stub\n"
            "0048:fixme:win:RegisterPowerSettingNotification stub\n"
            "wine: Unhandled page fault on read access to 0000000000000000 at address 00006ffffe123456\n"
            "  =>0 0x00006ffffe123456 IDropTarget_Release+0x1a in ole32\n");
        const auto parsed = launchFailure(oleCrash);
        QCOMPARE(value(parsed, "reason"), QStringLiteral("startup_access_violation"));
        QCOMPARE(value(parsed, "fault_module"), QStringLiteral("ole32"));
        QCOMPARE(value(parsed, "fault_symbol"), QStringLiteral("IDropTarget_Release"));
        QCOMPARE(value(parsed, "fault_offset"), QStringLiteral("0x1a"));
        QCOMPARE(value(parsed, "known_wine_bug"), QStringLiteral("ole32_idroptarget_release"));
        QCOMPARE(value(parsed, "failure_owner"), QStringLiteral("wine_code"));
        QCOMPARE(parsed["fixme_stubs"].toArray().size(), 2);

        QTemporaryDir tempPrefix;
        QVERIFY(tempPrefix.isValid());
        const auto wdbDir = tempPrefix.path() + "/drive_c/windows/temp";
        QVERIFY(QDir().mkpath(wdbDir));
        writeFile(wdbDir + "/wdb1234.tmp",
                  "Backtrace:\n=>0 0x00006ffffe110020 IDropTarget_Release+0x1a() in ole32 (+0x42a10)\n");
        const auto fromWdb = launchFailure("wine: Unhandled page fault on read access to 00000000 at address 00006ffffe110020\n",
                                           {}, tempPrefix.path());
        QCOMPARE(value(fromWdb, "fault_module"), QStringLiteral("ole32"));
        QCOMPARE(value(fromWdb, "fault_symbol"), QStringLiteral("IDropTarget_Release"));
        QCOMPARE(value(fromWdb, "fault_offset"), QStringLiteral("0x42a10"));
        QCOMPARE(value(fromWdb, "known_wine_bug"), QStringLiteral("ole32_idroptarget_release"));
        QCOMPARE(value(fromWdb, "failure_owner"), QStringLiteral("wine_code"));
    }

    void bundledWinetricksResolution()
    {
        qunsetenv("EXE_MANAGER_WINETRICKS");
        const auto resolved = winetricksPath();
        QVERIFY(!resolved.isEmpty());
        QVERIFY(QFileInfo(resolved).isExecutable());
        QVERIFY(resolved.endsWith(QStringLiteral("/tools/winetricks")));

        QTemporaryDir tempDir;
        QVERIFY(tempDir.isValid());
        const auto fakeWt = tempDir.filePath(QStringLiteral("custom-winetricks"));
        writeFile(fakeWt, "#!/bin/sh\necho ok\n",
                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        qputenv("EXE_MANAGER_WINETRICKS", fakeWt.toUtf8());
        QCOMPARE(winetricksPath(), QFileInfo(fakeWt).canonicalFilePath());
        qunsetenv("EXE_MANAGER_WINETRICKS");
    }

    void md5AndVerifiedFastPathAndShellGuard()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto samplePath = temp.filePath(QStringLiteral("sample-nsis.exe"));
        QByteArray pe = minimalPe(1);
        pe.append("NullsoftInst");
        writeFile(samplePath, pe);

        const auto hash = sha256(samplePath);
        const auto fileMd5 = md5(samplePath);
        QCOMPARE(fileMd5.size(), 32);

        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        const auto analyzed = analyze(paths, samplePath, false, false);
        QCOMPARE(value(analyzed.plan, "md5"), fileMd5);
        QCOMPARE(value(analyzed.binary, "md5"), fileMd5);
        QCOMPARE(analyzed.plan["ai_rules_revision"].toInt(), RulesVersion);

        // prepare() must NOT write unverified plans to plan_signatures.
        {
            Lifecycle lifecycle(paths);
            const auto prep = lifecycle.prepare(samplePath);
            QCOMPARE(value(prep, "hit"), QStringLiteral("new"));
        }
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            QCOMPARE(db.all("SELECT * FROM plan_signatures").size(), 0);
            // Seed a formally verified record with win10 + recipe and verify L1 instant hit.
            const QJsonObject proof{
                {"mode", "main"},
                {"formal_launch_verified", true},
                {"verified_arch", "x86"},
                {"verified_windows", "win10"}
            };
            const QJsonObject recipe{{"renderer", "gdi"}, {"virtual_desktop", true}};
            db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at,md5,arch,framework,installer,win_version,recipe_json,ai_rules_revision,analysis_json) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                     {hash, QStringLiteral("env-test-1"), compact(proof), now(), fileMd5,
                      QStringLiteral("x86"), QStringLiteral("Win32/C++"), QStringLiteral("nsis"),
                      QStringLiteral("win10"), compact(recipe), 102, QStringLiteral("{}")});
        }
        {
            Lifecycle lifecycle(paths);
            const auto fast = lifecycle.prepare(samplePath);
            QCOMPARE(value(fast, "hit"), QStringLiteral("sha256"));
            const auto plan = fast["plan"].toObject();
            QVERIFY(plan["verified_cache_hit"].toBool());
            QCOMPARE(value(plan, "win_version"), QStringLiteral("win10"));
            QCOMPARE(value(plan, "md5"), fileMd5);
            QCOMPARE(value(plan["recipe"].toObject(), "renderer"), QStringLiteral("gdi"));
            QVERIFY(plan["recipe"].toObject()["virtual_desktop"].toBool());
            PrepareOptions approved;
            approved.expectedSha=hash;
            approved.reviewedPlan=jsonInt(fast["plan_id"]);
            const auto reviewed=lifecycle.prepare(samplePath,approved)["plan"].toObject();
            QCOMPARE(reviewed["win_version"],plan["win_version"]);
            QCOMPARE(reviewed["recipe"],plan["recipe"]);
            QCOMPARE(reviewed["dependencies"],plan["dependencies"]);
            QCOMPARE(jsonInt(lifecycle.prepare(samplePath)["plan_id"]),approved.reviewedPlan);
        }
    }

    void exactFingerprintRejectsMismatchedDigestAndIncompletePlan()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath("state"));
        saveProvider(paths,{{"provider","offline"},{"url",QString{}}});
        const auto sample = temp.filePath("current.exe");
        const auto other = temp.filePath("other.exe");
        writeFile(sample,minimalPe(41)+"NullsoftInst");
        writeFile(other,minimalPe(42)+"NullsoftInst");
        const auto sha=sha256(sample);
        Lifecycle lifecycle(paths);
        const auto original=lifecycle.prepare(sample);
        const auto id=jsonInt(original["plan_id"]);
        Database db(paths.database(),QStringLiteral(":/exeharbor/manager.sql"));
        // An incorrect imported MD5 must not make a different SHA-256 an exact hit.
        db.query("INSERT INTO verified_installations(sha256,environment,md5,result_json,created_at) VALUES(?,?,?,?,?)",
                 {sha,"other-env",md5(other),R"({"formal_launch_verified":true})",now()});
        PrepareOptions lookup;
        lookup.cacheOnly=true;
        QCOMPARE(value(lifecycle.prepare(other,lookup),"hit"),QStringLiteral("miss"));

        // A verified row may have a partial static summary or one left over from a different binary.
        auto broken=original["plan"].toObject();
        broken["sha256"]=sha256(other);
        broken["appid"]="stale-identity";
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(broken),id});
        const auto repaired=lifecycle.prepare(sample,lookup);
        const auto plan=repaired["plan"].toObject();
        QCOMPARE(value(plan,"appid"),value(original["plan"].toObject(),"appid"));
        QCOMPARE(value(plan,"sha256"),sha);
        QVERIFY(jsonInt(repaired["plan_id"])>id);
        const auto repairedId=jsonInt(repaired["plan_id"]);
        db.query("UPDATE plans SET plan_json='{}' WHERE id=?",{repairedId});
        const auto complete=lifecycle.prepare(sample,lookup);
        QCOMPARE(value(complete["plan"].toObject(),"appid"),value(plan,"appid"));
        QVERIFY(jsonInt(complete["plan_id"])>repairedId);
        QCOMPARE(lifecycle.prepare(sample,lookup)["plan_id"],complete["plan_id"]);

        // Old exports preserved this backend marker but omitted the peer_framework_hit flag.
        auto legacy=plan;
        legacy["backend"]="rules+peer_framework";
        legacy["recipe"]=QJsonObject{{"renderer","gdi"}};
        db.query("UPDATE plans SET plan_json=? WHERE id=?",{compact(legacy),jsonInt(complete["plan_id"])});
        const auto refreshed=lifecycle.prepare(sample,lookup);
        QVERIFY(!refreshed["plan"].toObject().contains("recipe"));
        QVERIFY(jsonInt(refreshed["plan_id"])>jsonInt(complete["plan_id"]));
    }

    void innerPayloadFrameworkDetection()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1) NSIS stub carrying Qt6Core.dll inner marker -> detects Qt6, not just Win32/C++.
        const auto nsisQt = temp.filePath(QStringLiteral("app-qt6.exe"));
        QByteArray qtPe = minimalPe(1);
        qtPe.append("NullsoftInst");
        qtPe.append("Qt6Core.dll");
        writeFile(nsisQt, qtPe);
        const auto resQt = analyze(paths, nsisQt, false, false);
        QCOMPARE(value(resQt.plan, "framework"), QStringLiteral("Qt6"));
        QVERIFY(resQt.plan["evidence"].toArray().contains(QStringLiteral("payload:framework=Qt6")));

        // 2) MSI with OLE magic + x64; + WebView2Loader.dll -> detects x64 & WebView2/Tauri.
        const auto msiWv2 = temp.filePath(QStringLiteral("app-wv2.msi"));
        QByteArray msiBytes = QByteArray::fromHex("d0cf11e0a1b11ae1");
        msiBytes.append(QByteArray(512, '\0'));
        msiBytes.append("x64;1033");
        msiBytes.append('\0');
        msiBytes.append("WebView2Loader.dll");
        writeFile(msiWv2, msiBytes);
        const auto resMsi = analyze(paths, msiWv2, false, false);
        QCOMPARE(value(resMsi.plan, "arch"), QStringLiteral("x64"));
        QCOMPARE(value(resMsi.plan, "framework"), QStringLiteral("WebView2/Tauri"));

        // 3) Random 3-char "vb6" string must NOT false-positive as VB6 (only msvbvm60.dll does).
        const auto plainPe = temp.filePath(QStringLiteral("plain.exe"));
        QByteArray plain = minimalPe(2);
        plain.append("random_vb6_token");
        writeFile(plainPe, plain);
        const auto resPlain = analyze(paths, plainPe, false, false);
        QVERIFY(value(resPlain.plan, "framework") != QStringLiteral("VB6"));
    }

    void requiredFontDetection()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1. PE containing UTF-16LE "宋体", UTF-8 "微软雅黑", printing Latin fonts and winspool.drv
        const auto chinesePrintPe = temp.filePath("chinese_print.exe");
        auto bytes = minimalPe(200);
        auto appendUtf16Le = [&](const QString &text) {
            for (const QChar ch : text) {
                const quint16 unit = ch.unicode();
                bytes.append(char(unit & 0xFF));
                bytes.append(char((unit >> 8) & 0xFF));
            }
            bytes.append('\0');
            bytes.append('\0');
        };
        appendUtf16Le(QStringLiteral("宋体"));
        bytes.append(QStringLiteral("微软雅黑").toUtf8());
        bytes.append(" Times New Roman Courier New Consolas Wingdings winspool.drv ");
        writeFile(chinesePrintPe, bytes);

        const auto profile = detectRequiredFonts(chinesePrintPe);
        const auto fonts = strings(profile["required_fonts"].toArray());
        QVERIFY(fonts.contains(QStringLiteral("SimSun")));
        QVERIFY(fonts.contains(QStringLiteral("Microsoft YaHei")));
        QVERIFY(fonts.contains(QStringLiteral("Times New Roman")));
        QVERIFY(fonts.contains(QStringLiteral("Courier New")));
        QVERIFY(fonts.contains(QStringLiteral("Consolas")));
        QVERIFY(fonts.contains(QStringLiteral("Wingdings")));
        QVERIFY(profile["uses_printing"].toBool());
        const auto cats = strings(profile["categories"].toArray());
        QVERIFY(cats.contains(QStringLiteral("cjk")));
        QVERIFY(cats.contains(QStringLiteral("printing")));
        QVERIFY(cats.contains(QStringLiteral("symbol")));
        const auto hints = strings(profile["runtime_hints"].toArray());
        QVERIFY(hints.contains(QStringLiteral("cjkfonts")));
        QVERIFY(hints.contains(QStringLiteral("corefonts")));
        QVERIFY(hints.contains(QStringLiteral("consolas")));

        const auto analyzed = analyze(paths, chinesePrintPe, false, false);
        QVERIFY(strings(analyzed.plan["required_fonts"].toArray()).contains(QStringLiteral("SimSun")));
        QVERIFY(strings(analyzed.plan["evidence"].toArray()).contains(QStringLiteral("fonts:printing_api")));

        // 2. Clean PE with lookalike words ("material", "symbol_table") must not false-positive
        const auto cleanPe = temp.filePath("clean_words.exe");
        auto cleanBytes = minimalPe(201);
        cleanBytes.append(" material_design serial_port symbol_table ");
        writeFile(cleanPe, cleanBytes);
        const auto cleanProfile = detectRequiredFonts(cleanPe);
        QVERIFY(!strings(cleanProfile["required_fonts"].toArray()).contains(QStringLiteral("Arial")));
        QVERIFY(!strings(cleanProfile["required_fonts"].toArray()).contains(QStringLiteral("Symbol")));
    }

    void prefixFontSeedingAndRegistry()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());

        const QByteArray oldFontsDir = qgetenv("EXE_MANAGER_FONTS_DIR");
        const QByteArray oldNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        auto restoreEnv = [&]() {
            if (oldFontsDir.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_DIR");
            else qputenv("EXE_MANAGER_FONTS_DIR", oldFontsDir);
            if (oldNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldNoSys);
        };

        // Case 1: Open-source bundled CJK + Liberation fonts
        const auto bundleDir = temp.filePath("bundle-oss");
        makeDirectory(bundleDir);
        for (const char *name : {"NotoSansCJK-Regular.ttc", "NotoSerifCJK-Regular.ttc",
                                 "LiberationSans-Regular.ttf", "LiberationSerif-Regular.ttf",
                                 "LiberationMono-Regular.ttf"}) {
            writeFile(bundleDir + '/' + QString::fromLatin1(name), QByteArray("DUMMYFONT"));
        }
        qputenv("EXE_MANAGER_FONTS_DIR", bundleDir.toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");

        const auto prefixOss = temp.filePath("prefix-oss");
        makeDirectory(prefixOss + "/drive_c/windows/Fonts");
        const auto seedReport = seedPrefixFonts(prefixOss, QStringLiteral("x64"), false);
        QVERIFY(seedReport["seeded"].toBool());
        QCOMPARE(seedReport["copied_count"].toInt(), 5);
        QVERIFY(QFileInfo(prefixOss + "/drive_c/windows/Fonts/NotoSansCJK-Regular.ttc").isFile());
        QVERIFY(QFileInfo(prefixOss + "/drive_c/windows/Fonts/LiberationSerif-Regular.ttf").isFile());

        const auto regOss = buildPrefixFontsRegistry(prefixOss + "/drive_c/windows/Fonts");
        QVERIFY(regOss.contains(QStringLiteral("\"SimSun\"=\"Noto Serif CJK SC\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"宋体\"=\"Noto Serif CJK SC\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"Microsoft YaHei\"=\"Noto Sans CJK SC\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"微软雅黑\"=\"Noto Sans CJK SC\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"MS Shell Dlg 2\"=\"Noto Sans CJK SC\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"Arial\"=\"Liberation Sans\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"Times New Roman\"=\"Liberation Serif\"")));
        QVERIFY(regOss.contains(QStringLiteral("\"Consolas\"=\"Liberation Mono\"")));
        QVERIFY(regOss.contains(QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink]")));
        QVERIFY(regOss.contains(QStringLiteral("\"Tahoma\"=hex(7):")));

        // Case 2: Genuine Microsoft fonts present -> prefer native MS faces without overriding Arial/Times
        const auto msFontsDir = temp.filePath("fonts-ms");
        makeDirectory(msFontsDir);
        for (const char *name : {"simsun.ttc", "msyh.ttc", "arial.ttf", "times.ttf", "LiberationSans-Regular.ttf"})
            writeFile(msFontsDir + '/' + QString::fromLatin1(name), QByteArray("DUMMYMSFONT"));

        const auto regMs = buildPrefixFontsRegistry(msFontsDir);
        QVERIFY(regMs.contains(QStringLiteral("\"SimSun & NSimSun (TrueType)\"=\"simsun.ttc\"")));
        QVERIFY(regMs.contains(QStringLiteral("\"宋体\"=\"SimSun\"")));
        QVERIFY(regMs.contains(QStringLiteral("\"微软雅黑\"=\"Microsoft YaHei\"")));
        QVERIFY(regMs.contains(QStringLiteral("\"MS Shell Dlg 2\"=\"Microsoft YaHei\"")));
        QVERIFY(!regMs.contains(QStringLiteral("\"Arial\"=\"Liberation Sans\"")));
        QVERIFY(!regMs.contains(QStringLiteral("\"Times New Roman\"=\"Liberation Serif\"")));

        restoreEnv();
    }

    void preinstalledSkipFormalAndDbAppType()
    {
        // 1. classifyAppType unit checks
        QCOMPARE(classifyAppType(QStringLiteral("main")), qMakePair(QStringLiteral("gui"), true));
        QCOMPARE(classifyAppType(QStringLiteral("login")), qMakePair(QStringLiteral("gui"), true));
        QCOMPARE(classifyAppType(QStringLiteral("console")), qMakePair(QStringLiteral("console"), false));
        QCOMPARE(classifyAppType(QStringLiteral("background")), qMakePair(QStringLiteral("service"), false));
        QCOMPARE(classifyAppType(QStringLiteral(""), QStringLiteral("service")), qMakePair(QStringLiteral("service"), false));
        QCOMPARE(classifyAppType(QStringLiteral("component_registry")), qMakePair(QStringLiteral("component"), false));
        QCOMPARE(classifyAppType(QStringLiteral("vulkan_runtime")), qMakePair(QStringLiteral("component"), false));

        // 2. DB schema persistence & L1 prepare() restoration of verified_entry, profile_entry, app_type, has_main_window
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const auto guiExe = temp.filePath(QStringLiteral("demo-gui.exe"));
        const auto svcExe = temp.filePath(QStringLiteral("demo-svc.exe"));
        writeFile(guiExe, minimalPe(301));
        writeFile(svcExe, minimalPe(302));
        const auto guiSha = sha256(guiExe);
        const auto guiMd5 = md5(guiExe);
        const auto svcSha = sha256(svcExe);
        const auto svcMd5 = md5(svcExe);

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            QCOMPARE(db.one(QStringLiteral("PRAGMA user_version"))["user_version"].toInt(), managerSchemaVersion());

            db.query("INSERT INTO binaries(sha256,md5,size,file_type,framework,installer,arch,key_hash,ai_rules_revision,path,created_at) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                     {guiSha, guiMd5, 1024, "executable", "Win32/C++", "none", "x86", "k-gui", 103, guiExe, 1.0});
            db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at,md5,arch,framework,installer,win_version,recipe_json,ai_rules_revision,analysis_json,verified_entry,profile_entry,app_type,has_main_window) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     {guiSha, "env-gui", R"({"mode":"main","formal_launch_verified":true,"entry_sha256":")" + guiSha + R"("})",
                      2.0, guiMd5, "x86", "Win32/C++", "none", "win10", "{}", 103, "{}",
                      "drive_c/Program Files/DemoGui/demo-gui.exe", "", "gui", 1});

            db.query("INSERT INTO binaries(sha256,md5,size,file_type,framework,installer,arch,key_hash,ai_rules_revision,path,created_at) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                     {svcSha, svcMd5, 1024, "executable", "Win32/C++", "none", "x86", "k-svc", 103, svcExe, 1.0});
            db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at,md5,arch,framework,installer,win_version,recipe_json,ai_rules_revision,analysis_json,verified_entry,profile_entry,app_type,has_main_window) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     {svcSha, "env-svc", R"({"mode":"background","formal_launch_verified":true})",
                      2.0, svcMd5, "x86", "Win32/C++", "none", "win10", "{}", 103, "{}",
                      "drive_c/Program Files/DemoSvc/demo-svc.exe", "", "service", 0});
        }

        Lifecycle lifecycle(paths);
        const auto prepGui = lifecycle.prepare(guiExe, PrepareOptions{});
        const auto guiPlan = prepGui["plan"].toObject();
        QVERIFY(guiPlan["verified_cache_hit"].toBool());
        QCOMPARE(value(guiPlan, "verified_entry"), QStringLiteral("drive_c/Program Files/DemoGui/demo-gui.exe"));
        QCOMPARE(value(guiPlan, "app_type"), QStringLiteral("gui"));
        QCOMPARE(guiPlan["has_main_window"].toBool(), true);

        const auto prepSvc = lifecycle.prepare(svcExe, PrepareOptions{});
        const auto svcPlan = prepSvc["plan"].toObject();
        QVERIFY(svcPlan["verified_cache_hit"].toBool());
        QCOMPARE(value(svcPlan, "verified_entry"), QStringLiteral("drive_c/Program Files/DemoSvc/demo-svc.exe"));
        QCOMPARE(value(svcPlan, "app_type"), QStringLiteral("service"));
        QCOMPARE(svcPlan["has_main_window"].toBool(), false);

        // 3. Verify Lifecycle::install() skips formal re-verification when trustPreinstalledVerification=true:
        //    - GUI app writes entry + desktop shortcut directly without invoking verifyFormal or xwininfo
        //    - Service app finishes installation without desktop shortcut or invoking verifyFormal
        const auto fakeWineRoot = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWineRoot + QStringLiteral("/bin"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/i386-windows"));
        auto makeScript = [&](const QString &name, const QByteArray &body) {
            const auto p = fakeWineRoot + QStringLiteral("/bin/") + name;
            writeFile(p, body);
            QFile::setPermissions(p, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        };
        makeScript(QStringLiteral("wine"),
                   "#!/bin/sh\n"
                   "if [ \"$1\" = \"--version\" ]; then echo 'wine-11.23'; exit 0; fi\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineboot"),
                   "#!/bin/sh\n"
                   "mkdir -p \"$WINEPREFIX/drive_c/windows/Fonts\" \"$WINEPREFIX/drive_c/windows/temp\" \"$WINEPREFIX/drive_c/Program Files\"\n"
                   "touch \"$WINEPREFIX/system.reg\" \"$WINEPREFIX/user.reg\" \"$WINEPREFIX/userdef.reg\"\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineserver"), "#!/bin/sh\nexit 0\n");

        const QByteArray oldXdgData = qgetenv("XDG_DATA_HOME");
        const QByteArray oldFontsNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const QByteArray oldFontsDir = qgetenv("EXE_MANAGER_FONTS_DIR");
        const auto xdgData = temp.filePath(QStringLiteral("xdg-data"));
        makeDirectory(xdgData + QStringLiteral("/applications"));
        qputenv("XDG_DATA_HOME", xdgData.toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");
        qunsetenv("EXE_MANAGER_FONTS_DIR");
        saveWineRuntime(paths, fakeWineRoot + QStringLiteral("/bin/wine"));
        loadWineRuntime(paths);
        const auto cleanup = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
            if (oldXdgData.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", oldXdgData);
            if (oldFontsNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldFontsNoSys);
            if (oldFontsDir.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_DIR");
            else qputenv("EXE_MANAGER_FONTS_DIR", oldFontsDir);
        });

        Lifecycle installLifecycle(paths);
        // 3a. GUI portable app with preinstalled verification -> writes entry & shortcut, skips verifyFormal
        const auto guiPrep = installLifecycle.prepare(guiExe, PrepareOptions{});
        int formalVerifyCalls = 0;
        InstallOptions guiOpts;
        guiOpts.dependencies = false;
        guiOpts.launch = false;
        guiOpts.trustPreinstalledVerification = true;
        guiOpts.reviewed.expectedSha = guiSha;
        guiOpts.reviewed.reviewedPlan = jsonInt(guiPrep["plan_id"]);
        guiOpts.verifiedWindow = QJsonObject{
            {"mode", "main"}, {"arch", "x86"}, {"win_version", "win10"},
            {"app_type", "gui"}, {"has_main_window", true}
        };
        guiOpts.verifyFormal = [&](const QJsonObject &) { ++formalVerifyCalls; };
        const auto guiInstalled = installLifecycle.install(guiExe, guiOpts);
        QCOMPARE(guiInstalled["status"].toString(), QStringLiteral("installed"));
        QCOMPARE(formalVerifyCalls, 0);
        QVERIFY(guiInstalled["formal_verification_skipped"].toBool());
        QVERIFY(!guiInstalled["launch_verified"].toBool());
        QVERIFY(!guiInstalled["window_verified"].toBool());
        QCOMPARE(value(guiInstalled, "app_type"), QStringLiteral("gui"));
        QVERIFY(guiInstalled["has_main_window"].toBool());
        QVERIFY(!value(guiInstalled, "entry").isEmpty());
        QVERIFY(!value(guiInstalled, "desktop_file").isEmpty());

        // 3b. Service app with preinstalled verification -> finishes directly, skips verifyFormal & desktop shortcut
        const auto svcPrep = installLifecycle.prepare(svcExe, PrepareOptions{});
        InstallOptions svcOpts;
        svcOpts.dependencies = false;
        svcOpts.expectedState = QStringLiteral("service");
        svcOpts.trustPreinstalledVerification = true;
        svcOpts.reviewed.expectedSha = svcSha;
        svcOpts.reviewed.reviewedPlan = jsonInt(svcPrep["plan_id"]);
        svcOpts.verifiedWindow = QJsonObject{
            {"mode", "background"}, {"expected_state", "service"}, {"arch", "x86"}, {"win_version", "win10"},
            {"app_type", "service"}, {"has_main_window", false}
        };
        svcOpts.verifyFormal = [&](const QJsonObject &) { ++formalVerifyCalls; };
        const auto svcInstalled = installLifecycle.install(svcExe, svcOpts);
        QCOMPARE(svcInstalled["status"].toString(), QStringLiteral("installed"));
        QCOMPARE(formalVerifyCalls, 0);
        QVERIFY(svcInstalled["formal_verification_skipped"].toBool());
        QVERIFY(!svcInstalled["launch_verified"].toBool());
        QVERIFY(!svcInstalled["window_verified"].toBool());
        QCOMPARE(value(svcInstalled, "app_type"), QStringLiteral("service"));
        QCOMPARE(svcInstalled["has_main_window"].toBool(), false);
        QVERIFY(value(svcInstalled, "desktop_file").isEmpty());

        // Verify persisted app_type & has_main_window in apps table
        Database verifyDb(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
        const auto guiAppRow = verifyDb.one("SELECT app_type, has_main_window, desktop_file FROM apps WHERE exe_sha256=?", {guiSha});
        QCOMPARE(value(guiAppRow, "app_type"), QStringLiteral("gui"));
        QCOMPARE(guiAppRow["has_main_window"].toInt(), 1);
        QVERIFY(!value(guiAppRow, "desktop_file").isEmpty());
        const auto svcAppRow = verifyDb.one("SELECT app_type, has_main_window, desktop_file FROM apps WHERE exe_sha256=?", {svcSha});
        QCOMPARE(value(svcAppRow, "app_type"), QStringLiteral("service"));
        QCOMPARE(svcAppRow["has_main_window"].toInt(), 0);
        QVERIFY(value(svcAppRow, "desktop_file").isEmpty());

        // Formal installs outside the AI task stream are recorded as CLI attempts.
        const auto formalRows = verifyDb.all("SELECT sha256, source, outcome, failure_code, win_version, task_id, rules_version "
                                             "FROM attempts WHERE stage='formal' ORDER BY id");
        QCOMPARE(formalRows.size(), 2);
        QCOMPARE(value(formalRows[0].toObject(), "sha256"), guiSha);
        QCOMPARE(value(formalRows[1].toObject(), "sha256"), svcSha);
        for (const auto &item : formalRows) {
            const auto row = item.toObject();
            QCOMPARE(value(row, "source"), QStringLiteral("cli"));
            QCOMPARE(value(row, "outcome"), QStringLiteral("passed"));
            QVERIFY(value(row, "failure_code").isEmpty());
            QCOMPARE(row["rules_version"].toInt(), RulesVersion);
            QCOMPARE(value(row, "task_id").size(), 32);
        }
        QVERIFY(value(formalRows[0].toObject(), "task_id") != value(formalRows[1].toObject(), "task_id"));
    }

    void mozillaAndSfxInstallerDetection()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1. Mozilla Firefox 7z-SFX -> mozilla-sfx, installer, /S, win10
        const auto fxExe = temp.filePath(QStringLiteral("Firefox-Setup-Test.exe"));
        QByteArray fx = minimalPe(401);
        fx.append(";!@Install@!UTF-8!\r\nTitle=\"Mozilla Firefox\"\r\nRunProgram=\"setup.exe\"\r\n;!@InstallEnd@!");
        writeFile(fxExe, fx);
        const auto fxRes = analyze(paths, fxExe, false, false);
        QCOMPARE(value(fxRes.plan, "installer"), QStringLiteral("mozilla-sfx"));
        QCOMPARE(value(fxRes.plan, "kind"), QStringLiteral("installer"));
        QCOMPARE(value(fxRes.plan, "silent_args"), QStringLiteral("/S"));
        QCOMPARE(value(fxRes.plan, "win_version"), QStringLiteral("win10"));

        // Ensure Lifecycle::prepare() + reviewedPlan lookup succeeds for mozilla-sfx (win10)
        Lifecycle fxLifecycle(paths);
        const auto fxPrep1 = fxLifecycle.prepare(fxExe, PrepareOptions{});
        PrepareOptions revOpts;
        revOpts.reviewedPlan = jsonInt(fxPrep1["plan_id"]);
        revOpts.expectedSha = sha256(fxExe);
        const auto fxPrep2 = fxLifecycle.prepare(fxExe, revOpts);
        QCOMPARE(value(fxPrep2["plan"].toObject(), "installer"), QStringLiteral("mozilla-sfx"));
        QCOMPARE(value(fxPrep2["plan"].toObject(), "win_version"), QStringLiteral("win10"));

        // 2. Generic configured 7z-SFX with RunProgram -> sfx-wrapper, installer (not portable none)
        const auto sfxExe = temp.filePath(QStringLiteral("Vendor-Wrapper.exe"));
        QByteArray sfx = minimalPe(402);
        sfx.append(";!@Install@!UTF-8!\r\nTitle=\"Vendor\"\r\nRunProgram=\"install.exe\"\r\n;!@InstallEnd@!");
        writeFile(sfxExe, sfx);
        const auto sfxRes = analyze(paths, sfxExe, false, false);
        QCOMPARE(value(sfxRes.plan, "installer"), QStringLiteral("sfx-wrapper"));
        QCOMPARE(value(sfxRes.plan, "kind"), QStringLiteral("installer"));

        // 3. WinRAR official SFX installer -> winrar-sfx, /S
        const auto rarExe = temp.filePath(QStringLiteral("winrar-x64-test.exe"));
        QByteArray rar = minimalPe(403);
        rar.append(QByteArray::fromHex("526172211a070100"));
        rar.append(" WinRAR WinRAR.exe Uninstall.exe");
        writeFile(rarExe, rar);
        const auto rarRes = analyze(paths, rarExe, false, false);
        QCOMPARE(value(rarRes.plan, "installer"), QStringLiteral("winrar-sfx"));
        QCOMPARE(value(rarRes.plan, "kind"), QStringLiteral("installer"));
        QCOMPARE(value(rarRes.plan, "silent_args"), QStringLiteral("/S"));
    }

    void unrelatedNsisWithSameFrameworkRequiresAnalysis()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // Seed a verified NSIS + Qt6 x86 peer in DB
        const auto peerExe = temp.filePath(QStringLiteral("peer-qt6.exe"));
        QByteArray peerBytes = minimalPe(501);
        peerBytes.append("NullsoftInst Qt6Core.dll");
        writeFile(peerExe, peerBytes);
        const auto peerSha = sha256(peerExe);

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO binaries(sha256,md5,size,file_type,framework,installer,arch,key_hash,ai_rules_revision,path,created_at) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                     {peerSha, md5(peerExe), 2048, "installer", "Qt6", "nsis", "x86", "k-peer", 103, peerExe, 1.0});
            db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at,md5,arch,framework,installer,win_version,recipe_json,ai_rules_revision,analysis_json,verified_entry,profile_entry,app_type,has_main_window) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     {peerSha, "env-peer", R"({"mode":"main","formal_launch_verified":true})", 2.0, md5(peerExe),
                      "x86", "Qt6", "nsis", "win10", R"({"renderer":"gdi"})", 103, "{}",
                      "drive_c/Program Files/Peer/peer.exe", "", "gui", 1});
        }

        // The peer's renderer was verified for another binary with the same generic installer.
        const auto newExe = temp.filePath(QStringLiteral("new-qt6-app.exe"));
        QByteArray newBytes = minimalPe(502);
        newBytes.append("NullsoftInst Qt6Core.dll DifferentPayload");
        writeFile(newExe, newBytes);

        const QByteArray oldRea = qgetenv("EXE_MANAGER_REA");
        qputenv("EXE_MANAGER_REA", "/nonexistent/rea");
        const auto restoreRea = makeScopeGuard([&] {
            if (oldRea.isEmpty()) qunsetenv("EXE_MANAGER_REA");
            else qputenv("EXE_MANAGER_REA", oldRea);
        });

        Lifecycle lifecycle(paths);
        PrepareOptions opts;
        opts.modelOperated = true;
        opts.cacheOnly = true;
        QCOMPARE(value(lifecycle.prepare(newExe, opts), "hit"), QStringLiteral("miss"));
        opts.cacheOnly = false;
        QVERIFY_EXCEPTION_THROWN(lifecycle.prepare(newExe, opts), Error);
        opts.noRea = true;
        const auto plan=lifecycle.prepare(newExe, opts)["plan"].toObject();
        QCOMPARE(plan["sha256"].toString(), sha256(newExe));
        QVERIFY(!plan.contains("recipe"));
        QVERIFY(!plan.contains("peer_framework_hit"));
    }

    void modernInstallerDetectionAndWin10AndDiagnostics()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1. inno-vscode -> win10 + /CURRENTUSER /MERGETASKS=!runcode
        const auto vscodeExe = temp.filePath(QStringLiteral("VSCodeUserSetup-x64.exe"));
        QByteArray vscode = minimalPe(601);
        vscode.append("Inno Setup Setup Data Visual Studio Code");
        writeFile(vscodeExe, vscode);
        const auto vscodePlan = analyze(paths, vscodeExe, false, false).plan;
        QCOMPARE(value(vscodePlan, "installer"), QStringLiteral("inno-vscode"));
        QCOMPARE(value(vscodePlan, "win_version"), QStringLiteral("win10"));
        QVERIFY(value(vscodePlan, "silent_args").contains(QStringLiteral("/CURRENTUSER")));
        QVERIFY(value(vscodePlan, "silent_args").contains(QStringLiteral("!runcode")));

        // 2. AutoHotkey / Bandizip / SumatraPDF generic installer detection
        const auto ahkExe = temp.filePath(QStringLiteral("AutoHotkey_2.0_setup.exe"));
        QByteArray ahk = minimalPe(602);
        ahk.append("AutoHotkey /silent install.ahk");
        writeFile(ahkExe, ahk);
        QCOMPARE(value(analyze(paths, ahkExe, false, false).plan, "installer"), QStringLiteral("autohotkey-setup"));
        QCOMPARE(value(analyze(paths, ahkExe, false, false).plan, "silent_args"), QStringLiteral("/silent"));

        const auto bzipExe = temp.filePath(QStringLiteral("Bandizip-Setup.exe"));
        QByteArray bzip = minimalPe(603);
        bzip.append("Bandizip Bandisoft Archive");
        writeFile(bzipExe, bzip);
        QCOMPARE(value(analyze(paths, bzipExe, false, false).plan, "installer"), QStringLiteral("bandizip-setup"));
        QCOMPARE(value(analyze(paths, bzipExe, false, false).plan, "silent_args"), QStringLiteral("/S"));

        const auto sumatraExe = temp.filePath(QStringLiteral("SumatraPDF-install.exe"));
        QByteArray sumatra = minimalPe(604);
        sumatra.append("SumatraPDF -install -with-filter");
        writeFile(sumatraExe, sumatra);
        QCOMPARE(value(analyze(paths, sumatraExe, false, false).plan, "installer"), QStringLiteral("sumatrapdf-installer"));
        QCOMPARE(value(analyze(paths, sumatraExe, false, false).plan, "silent_args"), QStringLiteral("-install -s"));

        // 3. Static Win10 detection from Win10-only manifest GUID
        const auto modernExe = temp.filePath(QStringLiteral("ModernApp.exe"));
        QByteArray modern = minimalPe(605);
        modern.append("<supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>");
        writeFile(modernExe, modern);
        QCOMPARE(value(analyze(paths, modernExe, false, false).plan, "win_version"), QStringLiteral("win10"));

        // 4. PrepareOptions::noRea skips REA even when modelOperated=true and REA is absent
        const QByteArray oldRea = qgetenv("EXE_MANAGER_REA");
        qputenv("EXE_MANAGER_REA", "/nonexistent/rea");
        const auto restoreRea = makeScopeGuard([&] {
            if (oldRea.isEmpty()) qunsetenv("EXE_MANAGER_REA");
            else qputenv("EXE_MANAGER_REA", oldRea);
        });
        Lifecycle lifecycle(paths);
        PrepareOptions noReaOpts;
        noReaOpts.modelOperated = true;
        noReaOpts.noRea = true;
        const auto prep = lifecycle.prepare(modernExe, noReaOpts);
        QCOMPARE(value(prep["plan"].toObject(), "win_version"), QStringLiteral("win10"));

        const auto repeated = lifecycle.prepare(modernExe, noReaOpts);
        QCOMPARE(value(repeated, "hit"), QStringLiteral("sha256"));
        QCOMPARE(repeated["plan_id"], prep["plan_id"]);

        // A multi-target NSIS manifest is compatible with Win7. Explicit
        // requirements must still take precedence over the compatibility list.
        modern.append("<supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/>");
        writeFile(modernExe, modern);
        QCOMPARE(value(analyze(paths, modernExe, false, false).plan, "win_version"), QStringLiteral("win7"));
        writeFile(modernExe, modern + " requires Windows 10");
        QCOMPARE(value(analyze(paths, modernExe, false, false).plan, "win_version"), QStringLiteral("win10"));

        // 5. Rust/DirectWrite FontNotFound parsing & Inno modern .NET runtime parsing
        const auto fontFail = launchFailure(
            QByteArrayLiteral("Error: FontNotFound(FontDesc { name: \"Consolas\", style: Description { slant: Normal } })"));
        QCOMPARE(value(fontFail, "reason"), QStringLiteral("missing_font_family"));
        QCOMPARE(value(fontFail, "font_family"), QStringLiteral("Consolas"));
        QVERIFY(fontFail["font_runtime_hints"].toArray().contains(QStringLiteral("consolas")));

        const auto dotnet10 = installerLogEvidence(
            QByteArrayLiteral("2026-12-11 No .NET 10.x runtime found\r\nSubtitle Edit requires the .NET 10 Runtime."));
        QCOMPARE(dotnet10["framework_installer_missing"].toBool(), true);
        QCOMPARE(value(dotnet10, "framework_version"), QStringLiteral("10.0"));
        QCOMPARE(dotnet10["modern_dotnet_major"].toInt(), 10);

        // 6. Truncated PE detection via Authenticode Security Data Directory
        const auto truncExe = temp.filePath(QStringLiteral("TruncatedSetup.exe"));
        QByteArray trunc = minimalPe(606);
        // Set Security Data Directory (index 4) at optional header + 96 + 32 = nt(64) + 24 + 128 = 216
        qToLittleEndian<quint32>(1024 * 1024, trunc.data() + 216);
        qToLittleEndian<quint32>(8192, trunc.data() + 220);
        writeFile(truncExe, trunc);
        const auto truncPlan = analyze(paths, truncExe, false, false).plan;
        QVERIFY(truncPlan["truncated_installer"].toBool());
        QVERIFY(truncPlan["expected_size"].toDouble() > truncPlan["size"].toDouble());

        // 7. ConPTY unsupported diagnosis & Windows version dialog blocking reason
        const auto conpty = launchFailure(QByteArrayLiteral("ERROR wezterm_gui > spawn: failed to create psuedo console: HRESULT -805306355"));
        QCOMPARE(value(conpty, "reason"), QStringLiteral("wine_conpty_unsupported"));
        QCOMPARE(blockingWindowReason(QJsonObject{{"title", QStringLiteral("不支持的 Windows 版本")}}),
                 QStringLiteral("installer_windows_version_rejected"));

        // 8. entryArguments for AutoHotkeyUX.exe (with ui-dash.ahk) & alacritty.exe
        const auto fakePrefix = temp.filePath(QStringLiteral("prefix"));
        const auto ahkDir = fakePrefix + QStringLiteral("/drive_c/App/UX");
        QDir().mkpath(ahkDir);
        const auto ahkUx = ahkDir + QStringLiteral("/AutoHotkeyUX.exe");
        const auto ahkDash = ahkDir + QStringLiteral("/ui-dash.ahk");
        writeFile(ahkUx, minimalPe(607));
        writeFile(ahkDash, "; dash\n");
        const auto ahkArgs = entryArguments(fakePrefix, ahkUx);
        QCOMPARE(ahkArgs.size(), 2);
        QVERIFY(ahkArgs[1].endsWith(QStringLiteral("ui-dash.ahk")));

        const auto alacritty = fakePrefix + QStringLiteral("/drive_c/Program Files/Alacritty/alacritty.exe");
        QDir().mkpath(QFileInfo(alacritty).absolutePath());
        writeFile(alacritty, minimalPe(608));
        const auto alaArgs = entryArguments(fakePrefix, alacritty);
        QCOMPARE(alaArgs.size(), 3);
        QCOMPARE(alaArgs[1], QStringLiteral("-e"));
        QCOMPARE(alaArgs[2], QStringLiteral("cmd.exe"));

        // 9. Wine 11.23 cachedWineMono lookup rejects tampered/empty cache cleanly
        {
            QTemporaryDir emptyCache;
            QVERIFY(emptyCache.isValid());
            const auto oldCache = qgetenv("EXEHARBOR_WINE_ADDON_CACHE");
            const auto oldNoBundled = qgetenv("EXEHARBOR_WINE_ADDON_NO_BUNDLED");
            const auto restoreEnv = makeScopeGuard([&] {
                if (oldCache.isNull()) qunsetenv("EXEHARBOR_WINE_ADDON_CACHE");
                else qputenv("EXEHARBOR_WINE_ADDON_CACHE", oldCache);
                if (oldNoBundled.isNull()) qunsetenv("EXEHARBOR_WINE_ADDON_NO_BUNDLED");
                else qputenv("EXEHARBOR_WINE_ADDON_NO_BUNDLED", oldNoBundled);
            });
            qputenv("EXEHARBOR_WINE_ADDON_CACHE", QFile::encodeName(emptyCache.path()));
            qputenv("EXEHARBOR_WINE_ADDON_NO_BUNDLED", "1");
            QVERIFY(cachedWineMono(QStringLiteral("wine-11.23")).isEmpty());
            // Tampered size/digest file in cache must still be rejected
            QFile badMono(emptyCache.filePath(QStringLiteral("wine-mono-11.3.0-x86.msi")));
            QVERIFY(badMono.open(QIODevice::WriteOnly));
            badMono.write("corrupt");
            badMono.close();
            QVERIFY(cachedWineMono(QStringLiteral("wine-11.23")).isEmpty());
        }
    }

    void corpusRetestFrameworkUpgrades()
    {
        // 1. Wine 11.x (module+offset) unimplemented API diagnostics
        const auto unimplNt = launchFailure(QByteArrayLiteral(
            "wine: Call from 00006F0E95A9DFCA (ntdll.dll+0008dfca) to unimplemented function ntdll.dll.RtlDosSearchPath_Ustr, aborting\n"));
        QCOMPARE(value(unimplNt, "reason"), QStringLiteral("wine_unimplemented_api"));
        QCOMPARE(value(unimplNt, "wine_missing_api"), QStringLiteral("ntdll.dll.RtlDosSearchPath_Ustr"));

        // 2. Wine 11.x mscoree.dll.CorBindToRuntimeEx maps to missing_runtime (wine_mono_missing)
        const auto unimplClr = launchFailure(QByteArrayLiteral(
            "wine: Call from 000000007BADCDD7 (kernelbase.dll+0005cdd7) to unimplemented function mscoree.dll.CorBindToRuntimeEx, aborting\n"));
        QCOMPARE(value(unimplClr, "reason"), QStringLiteral("missing_runtime"));
        QCOMPARE(unimplClr["wine_mono_missing"].toBool(), true);
        QCOMPARE(unimplClr["missing_dlls"].toArray(), QJsonArray{QStringLiteral("mscoree.dll")});

        // 3. Localized Cannot create WebViewEnvironment (e.g. zh_CN) -> webview2_runtime_candidate
        const auto wv2Cn = launchFailure(QStringLiteral(
            "Unhandled Exception: PlatformException(0, Cannot create WebViewEnvironment: 找不到文件。, null, null)\n").toUtf8());
        QCOMPARE(value(wv2Cn, "reason"), QStringLiteral("webview2_runtime_candidate"));

        // 4. UTF-16LE Developer mode console output without "Failed to initialize:" -> windows_developer_mode_required
        QByteArray devUtf16;
        for (char c : QByteArray("Developer mode is not enabled. Enable it through Settings and restart"))
            devUtf16.append(c).append('\0');
        QCOMPARE(value(launchFailure(devUtf16), "reason"), QStringLiteral("windows_developer_mode_required"));

        // 5. Windows bracketed console /? help syntax (e.g. WinAppDriver.exe /?)
        const QByteArray wadHelp =
            "Starts Windows Application Driver on the given URL and port number.\r\n\r\n"
            "C:\\Program Files (x86)\\Windows Application Driver\\WinAppDriver.exe [IP] [PORT] [/forcequit]\r\n\r\n"
            "  [IP]         Specifies IP address\r\n";
        QCOMPARE(consoleProbeOutput(QStringLiteral("/?"), wadHelp), QStringLiteral("help"));

        // 6. executableImportLibraries safely returns empty on minimal PE without imports
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto pePath = temp.filePath(QStringLiteral("minimal.exe"));
        writeFile(pePath, minimalPe(701));
        QVERIFY(executableImportLibraries(pePath).isEmpty());
    }

    void packageDebMetadataAndBuildAndPruning()
    {
        // 1. Debian policy normalizers & validators
        QCOMPARE(normalizeDebianPackageName(QStringLiteral("7-Zip File Manager (x64)")), QStringLiteral("7-zip-file-manager-x64"));
        QCOMPARE(normalizeDebianPackageName(QStringLiteral("___")), QStringLiteral("exeharbor-app"));
        QCOMPARE(normalizeDebianVersion(QStringLiteral("v24.09 (x64)")), QStringLiteral("24.09"));
        QCOMPARE(normalizeDebianVersion(QStringLiteral("Release 8.7.5-rc1")), QStringLiteral("8.7.5-rc1"));
        QCOMPARE(formatDebianMaintainer(QStringLiteral("Igor Pavlov"), QStringLiteral("dev@7-zip.org")),
                 QStringLiteral("Igor Pavlov <dev@7-zip.org>"));
        QVERIFY(isValidDebianPackageName(QStringLiteral("notepad-plus-plus")));
        QVERIFY(!isValidDebianPackageName(QStringLiteral("Invalid_Pkg")));
        QVERIFY(isValidDebianVersion(QStringLiteral("24.09-1")));
        QVERIFY(!isValidDebianVersion(QStringLiteral("v1.0")));

        // 2. Pure C++ PE VS_VERSION_INFO extraction from synthetic PE with .rsrc RT_VERSION
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto buildVersionBlock = [](const QString &key, const QByteArray &val, quint16 wType, const QList<QByteArray> &children) {
            QByteArray keyUtf16;
            for (QChar ch : key) {
                const quint16 u = ch.unicode();
                keyUtf16.append(char(u & 0xff));
                keyUtf16.append(char(u >> 8));
            }
            keyUtf16.append('\0');
            keyUtf16.append('\0');
            QByteArray body;
            body.append(keyUtf16);
            while ((6 + body.size()) % 4) body.append('\0');
            body.append(val);
            while ((6 + body.size()) % 4) body.append('\0');
            for (const QByteArray &c : children) {
                body.append(c);
                while ((6 + body.size()) % 4) body.append('\0');
            }
            const quint16 wLen = quint16(6 + body.size());
            const quint16 wValLen = quint16(wType == 1 ? (val.size() / 2) : val.size());
            QByteArray hdr(6, '\0');
            qToLittleEndian<quint16>(wLen, hdr.data());
            qToLittleEndian<quint16>(wValLen, hdr.data() + 2);
            qToLittleEndian<quint16>(wType, hdr.data() + 4);
            return hdr + body;
        };
        auto utf16z = [](const QString &s) {
            QByteArray out;
            for (QChar ch : s) {
                const quint16 u = ch.unicode();
                out.append(char(u & 0xff));
                out.append(char(u >> 8));
            }
            out.append('\0');
            out.append('\0');
            return out;
        };
        QByteArray fixed(52, '\0');
        qToLittleEndian<quint32>(0xFEEF04BDu, fixed.data());
        qToLittleEndian<quint32>((24u << 16) | 9u, fixed.data() + 8);
        qToLittleEndian<quint32>(0u, fixed.data() + 12);
        qToLittleEndian<quint32>((24u << 16) | 9u, fixed.data() + 16);
        qToLittleEndian<quint32>(0u, fixed.data() + 20);
        const QByteArray strTable = buildVersionBlock(QStringLiteral("040904b0"), {}, 1, {
            buildVersionBlock(QStringLiteral("ProductName"), utf16z(QStringLiteral("Alpha Tool")), 1, {}),
            buildVersionBlock(QStringLiteral("CompanyName"), utf16z(QStringLiteral("Acme Software")), 1, {}),
            buildVersionBlock(QStringLiteral("ProductVersion"), utf16z(QStringLiteral("3.4.5")), 1, {}),
            buildVersionBlock(QStringLiteral("FileDescription"), utf16z(QStringLiteral("Alpha Utility App")), 1, {}),
        });
        const QByteArray sfi = buildVersionBlock(QStringLiteral("StringFileInfo"), {}, 1, {strTable});
        const QByteArray vsVer = buildVersionBlock(QStringLiteral("VS_VERSION_INFO"), fixed, 0, {sfi});

        // Build minimal PE32 with a single .rsrc section at RVA 0x2000, file offset 0x200
        QByteArray pe(0x200, '\0');
        pe[0] = 'M'; pe[1] = 'Z';
        qToLittleEndian<quint32>(0x80u, pe.data() + 0x3c);
        pe.replace(0x80, 4, QByteArray("PE\0\0", 4));
        qToLittleEndian<quint16>(0x014cu, pe.data() + 0x84); // x86
        qToLittleEndian<quint16>(1u, pe.data() + 0x86);      // 1 section
        qToLittleEndian<quint16>(0xe0u, pe.data() + 0x94);   // opt header size
        qToLittleEndian<quint16>(0x010bu, pe.data() + 0x98); // PE32 magic
        qToLittleEndian<quint32>(16u, pe.data() + 0x98 + 92); // NumberOfRvaAndSizes
        // Build .rsrc: 3 directories (each 16+8=24 bytes) + 1 data entry (16 bytes) = 88 bytes, then vsVer
        QByteArray rsrc(88, '\0');
        // Dir 0 @ 0: 1 ID entry (id=16 RT_VERSION -> subdir @ 24)
        qToLittleEndian<quint16>(1u, rsrc.data() + 14);
        qToLittleEndian<quint32>(16u, rsrc.data() + 16);
        qToLittleEndian<quint32>(0x80000000u | 24u, rsrc.data() + 20);
        // Dir 1 @ 24: 1 ID entry (id=1 -> subdir @ 48)
        qToLittleEndian<quint16>(1u, rsrc.data() + 24 + 14);
        qToLittleEndian<quint32>(1u, rsrc.data() + 24 + 16);
        qToLittleEndian<quint32>(0x80000000u | 48u, rsrc.data() + 24 + 20);
        // Dir 2 @ 48: 1 ID entry (lang=1033 -> data entry @ 72)
        qToLittleEndian<quint16>(1u, rsrc.data() + 48 + 14);
        qToLittleEndian<quint32>(1033u, rsrc.data() + 48 + 16);
        qToLittleEndian<quint32>(72u, rsrc.data() + 48 + 20);
        // Data entry @ 72: RVA = 0x2000 + 88, size = vsVer.size()
        qToLittleEndian<quint32>(0x2000u + 88u, rsrc.data() + 72);
        qToLittleEndian<quint32>(quint32(vsVer.size()), rsrc.data() + 76);
        rsrc.append(vsVer);
        while (rsrc.size() % 512) rsrc.append('\0');

        qToLittleEndian<quint32>(0x2000u, pe.data() + 0x98 + 96 + 16); // Resource Dir RVA
        qToLittleEndian<quint32>(quint32(rsrc.size()), pe.data() + 0x98 + 96 + 20);
        // Section header @ 0x98 + 0xe0 = 0x178
        pe.replace(0x178, 5, ".rsrc");
        qToLittleEndian<quint32>(quint32(rsrc.size()), pe.data() + 0x178 + 8);
        qToLittleEndian<quint32>(0x2000u, pe.data() + 0x178 + 12);
        qToLittleEndian<quint32>(quint32(rsrc.size()), pe.data() + 0x178 + 16);
        qToLittleEndian<quint32>(0x200u, pe.data() + 0x178 + 20);
        pe.append(rsrc);

        // 3. Setup isolated ExeHarbor home with shared container holding 2 apps (Alpha + Beta) & fake Wine runtime
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        const QString prefix = paths.root + QStringLiteral("/containers/shared-wow64/win10-x64");
        const QString alphaDir = prefix + QStringLiteral("/drive_c/Program Files/Alpha");
        const QString betaDir = prefix + QStringLiteral("/drive_c/Program Files/Beta");
        makeDirectory(alphaDir);
        makeDirectory(betaDir);
        makeDirectory(prefix + QStringLiteral("/dosdevices"));
        const QString alphaExe = alphaDir + QStringLiteral("/alpha.exe");
        const QString betaExe = betaDir + QStringLiteral("/beta.exe");
        writeFile(alphaExe, pe);
        writeFile(betaExe, minimalPe(702));
        writeFile(betaDir + QStringLiteral("/beta-only.dat"), QByteArray("BETA_SECRET_DATA"));

        const QByteArray sysReg =
            "WINE REGISTRY Version 2\n\n"
            "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\AlphaApp]\n"
            "\"DisplayName\"=\"Alpha Tool\"\n"
            "\"DisplayVersion\"=\"3.4.5\"\n"
            "\"Publisher\"=\"Acme Software\"\n"
            "\"URLInfoAbout\"=\"https://acme.example/alpha\"\n"
            "\"InstallLocation\"=\"C:\\\\Program Files\\\\Alpha\"\n"
            "\"DisplayIcon\"=\"C:\\\\Program Files\\\\Alpha\\\\alpha.exe\"\n";
        writeFile(prefix + QStringLiteral("/system.reg"), sysReg);

        const auto peInfo = extractPeVersionInfo(alphaExe);
        QVERIFY(peInfo.found);
        QCOMPARE(peInfo.productName, QStringLiteral("Alpha Tool"));
        QCOMPARE(peInfo.companyName, QStringLiteral("Acme Software"));
        QCOMPARE(peInfo.productVersion, QStringLiteral("3.4.5"));
        QCOMPARE(peInfo.fileDescription, QStringLiteral("Alpha Utility App"));

        const auto regInfo = extractWineRegistryMetadata(prefix, alphaDir, alphaExe, QStringLiteral("Alpha"));
        QVERIFY(regInfo.found);
        QCOMPARE(regInfo.publisher, QStringLiteral("Acme Software"));
        QCOMPARE(regInfo.urlInfoAbout, QStringLiteral("https://acme.example/alpha"));

        // Fake Wine runtime dir
        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWine + QStringLiteral("/share/wine/mono"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"), QByteArray("#!/bin/sh\necho wine-11.23\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        QVERIFY(::symlink("wine", QFile::encodeName(fakeWine + QStringLiteral("/bin/winecfg")).constData()) == 0);
        writeFile(fakeWine + QStringLiteral("/share/wine/mono/wine-mono-11.3.0-x86.msi"), QByteArray("SKIP_ME"));

        // Register both apps in shared container
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.23','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('alpha-1','Alpha Tool',?,?,?,?,'',1.0,'alpha.exe','gui',1)",
                     {sha256(alphaExe), cid, alphaDir, alphaExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('beta-2','Beta App',?,?,?,?,'',1.0,'beta.exe','gui',1)",
                     {sha256(betaExe), cid, betaDir, betaExe});
        }

        // Point wine runtime to our fakeWine dir for testing
        const auto restoreWine = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);

        // 4. Inspect single app -> picks PE + Registry defaults
        const auto inspected = inspectPackageDeb(paths, {QStringLiteral("alpha-1")});
        QCOMPARE(value(inspected, "package"), QStringLiteral("alpha-tool"));
        QCOMPARE(value(inspected, "version"), QStringLiteral("3.4.5"));
        QCOMPARE(value(inspected, "publisher"), QStringLiteral("Acme Software"));
        QCOMPARE(value(inspected, "homepage"), QStringLiteral("https://acme.example/alpha"));
        QCOMPARE(inspected["include_wine"].toBool(), true);

        // 5. Build single-app .deb with user-edited metadata and verify sibling Beta is PRUNED!
        const QString outDir = temp.filePath(QStringLiteral("out"));
        const QJsonObject spec1{
            {"app_ids", QJsonArray{QStringLiteral("alpha-1")}},
            {"package", QStringLiteral("custom-alpha")},
            {"version", QStringLiteral("3.4.5-1")},
            {"publisher", QStringLiteral("Custom Vendor")},
            {"maintainer_email", QStringLiteral("rel@acme.example")},
            {"architecture", QStringLiteral("amd64")},
            {"section", QStringLiteral("editors")},
            {"homepage", QStringLiteral("https://acme.example/alpha")},
            {"summary", QStringLiteral("Custom Alpha Summary")},
            {"description", QStringLiteral("Custom Alpha Description")},
            {"include_wine", true},
            {"output_dir", outDir},
        };
        const auto built1 = buildPackageDeb(paths, spec1);
        const QString deb1 = value(built1, "deb_path");
        QVERIFY(QFileInfo(deb1).isFile());
        QVERIFY(QFileInfo(value(built1, "sha256_path")).isFile());
        const auto info1 = command(QStringLiteral("dpkg-deb"), {QStringLiteral("-f"), deb1}, 10000);
        QCOMPARE(info1.exitCode, 0);
        QVERIFY(info1.output.contains("Package: custom-alpha"));
        QVERIFY(info1.output.contains("Version: 3.4.5-1"));
        QVERIFY(info1.output.contains("Maintainer: Custom Vendor <rel@acme.example>"));
        QVERIFY(info1.output.contains("Section: editors"));
        const auto list1 = command(QStringLiteral("dpkg-deb"), {QStringLiteral("-c"), deb1}, 10000);
        QCOMPARE(list1.exitCode, 0);
        QVERIFY(list1.output.contains("drive_c/Program Files/Alpha/alpha.exe"));
        QVERIFY(!list1.output.contains("Program Files/Beta/")); // Non-selected app PRUNED!
        QVERIFY(list1.output.contains("opt/exeharbor-apps/custom-alpha/wine/bin/wine"));
        QVERIFY(list1.output.contains("opt/exeharbor-apps/custom-alpha/wine/bin/winecfg -> wine"));
        QVERIFY(!list1.output.contains(fakeWine.toUtf8())); // Relative symlinks preserved, no host path leakage!
        QVERIFY(!list1.output.contains("wine-mono-11.3.0-x86.msi")); // Redundant MSI skipped!
        QVERIFY(list1.output.contains("usr/bin/custom-alpha"));
        QVERIFY(list1.output.contains("usr/share/applications/custom-alpha.desktop"));
        QVERIFY(list1.output.contains("-rw-r--r--") && !list1.output.contains("-rw-------")); // World-readable files!
        // Verify original live prefix still has Beta untouched!
        QVERIFY(QFileInfo(betaExe).isFile());

        // 6. Build multi-app .deb (Alpha + Beta) and verify BOTH are included!
        const QJsonObject spec2{
            {"app_ids", QJsonArray{QStringLiteral("alpha-1"), QStringLiteral("beta-2")}},
            {"package", QStringLiteral("alpha-beta-suite")},
            {"version", QStringLiteral("2.0.0")},
            {"publisher", QStringLiteral("Suite Publisher")},
            {"architecture", QStringLiteral("amd64")},
            {"section", QStringLiteral("utils")},
            {"summary", QStringLiteral("Two-app Wine suite")},
            {"description", QStringLiteral("Contains Alpha and Beta")},
            {"include_wine", true},
            {"output_dir", outDir},
        };
        const auto built2 = buildPackageDeb(paths, spec2);
        const QString deb2 = value(built2, "deb_path");
        QVERIFY(QFileInfo(deb2).isFile());
        const auto list2 = command(QStringLiteral("dpkg-deb"), {QStringLiteral("-c"), deb2}, 10000);
        QCOMPARE(list2.exitCode, 0);
        QVERIFY(list2.output.contains("drive_c/Program Files/Alpha/alpha.exe"));
        QVERIFY(list2.output.contains("drive_c/Program Files/Beta/beta.exe"));
        QVERIFY(list2.output.contains("usr/share/applications/alpha-beta-suite-alpha-tool.desktop"));
        QVERIFY(list2.output.contains("usr/share/applications/alpha-beta-suite-beta-app.desktop"));
    }

    void migratedContainerAutoRelocatesAndOrphanedAppUninstalls()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // Real container exists under current paths.root for Firefox, while DB stores migrated /home/otheruser/... path
        const QString realPrefix = paths.containers() + QStringLiteral("/shared-wow64/win10-x64");
        const QString realFxDir = realPrefix + QStringLiteral("/drive_c/Program Files/Mozilla Firefox");
        const QString realFxExe = realFxDir + QStringLiteral("/firefox.exe");
        makeDirectory(realFxDir);
        writeFile(realFxExe, minimalPe(705));

        const QString oldPrefix = QStringLiteral("/home/otheruser/.local/share/exe-manager/containers/shared-wow64/win10-x64");
        const QString oldFxDir = oldPrefix + QStringLiteral("/drive_c/Program Files/Mozilla Firefox");
        const QString oldFxExe = oldFxDir + QStringLiteral("/firefox.exe");

        // Orphaned/stale app whose container & files do NOT exist at all (like migrated 高拍仪)
        const QString missingPrefix = QStringLiteral("/home/otheruser/.local/share/exe-manager/containers/shared-wow64/win7-x64");
        const QString missingDir = missingPrefix + QStringLiteral("/drive_c/Program Files (x86)/高拍仪影像系统");
        const QString missingExe = missingDir + QStringLiteral("/CaptureVideoV4.exe");

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.23','ready',1.0,'test')", {oldPrefix});
            const qint64 c1 = jsonInt(db.one("SELECT id FROM containers WHERE win_version='win10'")["id"]);
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win7','x64',?,'wine-11.23','ready',1.0,'test')", {missingPrefix});
            const qint64 c2 = jsonInt(db.one("SELECT id FROM containers WHERE win_version='win7'")["id"]);
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('firefox-setup-153.0-b409ff5a','Firefox Setup 153.0',?,?,?,?,'',1.0,'fx.exe','gui',1)",
                     {sha256(realFxExe), c1, oldFxDir, oldFxExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('v4-35667fe6','高拍仪影像系统安装包v4',?,?,?,?,'',1.0,'v4.exe','gui',1)",
                     {QString(64, 'a'), c2, missingDir, missingExe});
        }

        Lifecycle lifecycle(paths);
        const QJsonArray listed = lifecycle.list(true);
        QCOMPARE(listed.size(), 2);

        QJsonObject fx, gpy;
        for (const auto &v : listed) {
            const auto o = v.toObject();
            if (value(o, "appid") == QStringLiteral("firefox-setup-153.0-b409ff5a")) fx = o;
            if (value(o, "appid") == QStringLiteral("v4-35667fe6")) gpy = o;
        }
        // Firefox auto-relocated cleanly to current user home!
        QCOMPARE(value(fx, "container_path"), realPrefix);
        QCOMPARE(value(fx, "entry"), realFxExe);
        QCOMPARE(fx["entry_exists"].toBool(), true);
        QCOMPARE(fx["can_purge"].toBool(), true);
        QCOMPARE(fx["container_app_count"].toInt(), 1);

        // Orphaned 高拍仪 reports missing entry & container_path empty, AND uninstall succeeds cleanly without throwing!
        QCOMPARE(gpy["entry_exists"].toBool(), false);
        QCOMPARE(gpy["can_purge"].toBool(), false);
        const auto removed = lifecycle.manage("uninstall", QStringLiteral("v4-35667fe6"), false);
        QCOMPARE(value(removed, "appid"), QStringLiteral("v4-35667fe6"));
        QCOMPARE(lifecycle.list(true).size(), 1);
    }

    void evidenceBundleExportAndOfflineReplay()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));

        // 1. Seed 3 representative attempts: passing GUI, WebView2 blank_window, missing_runtime (vcrun2022)
        const QString shaPass(64, '1');
        const QString shaWv2(64, '2');
        const QString shaDll(64, '3');

        AttemptRecord rec;
        rec.taskId = QStringLiteral("task-pass-001");
        rec.source = QStringLiteral("task_stream");
        rec.sha256 = shaPass;
        rec.stage = QStringLiteral("trial");
        rec.attempt = 1;
        rec.wineVersion = QStringLiteral("wine-11.23");
        rec.winVersion = QStringLiteral("win10");
        rec.arch = QStringLiteral("x64");
        rec.installer = QStringLiteral("nsis");
        rec.framework = QStringLiteral("Win32/C++");
        rec.rulesVersion = RulesVersion;
        rec.outcome = QStringLiteral("passed");
        rec.evidence = QJsonObject{
            {"status", "ok"},
            {"mode", "main"},
            {"window_observed", true},
            {"verified_entry", "AppMain.exe"},
            {"entry_sha256", QString(64, 'a')},
            {"installer_error_log", false},
            {"risk_flags", QJsonArray{}},
            {"window", QJsonObject{{"title", "AppMain"}, {"stable_samples", 3}, {"stable_ms", 3000}}}
        };
        QVERIFY(recordAttempt(db, rec) > 0);

        rec.taskId = QStringLiteral("task-wv2-002");
        rec.sha256 = shaWv2;
        rec.framework = QStringLiteral("WebView2/Tauri");
        rec.outcome = QStringLiteral("failed");
        rec.failureCode = QStringLiteral("blank_window");
        rec.evidence = QJsonObject{
            {"status", "failed"},
            {"reason", "blank_window"},
            {"webview2_process_observed", true},
            {"risk_flags", QJsonArray{}}
        };
        QVERIFY(recordAttempt(db, rec) > 0);

        rec.taskId = QStringLiteral("task-dll-003");
        rec.sha256 = shaDll;
        rec.framework = QStringLiteral("Win32/C++");
        rec.failureCode = QStringLiteral("missing_runtime");
        rec.evidence = QJsonObject{
            {"status", "failed"},
            {"reason", "missing_runtime"},
            {"missing_dlls", QJsonArray{QStringLiteral("vcruntime140.dll")}},
            {"risk_flags", QJsonArray{}}
        };
        QVERIFY(recordAttempt(db, rec) > 0);

        // Step 2.1: Export schema-v1 evidence archive from attempts table
        const auto archive = exportEvidenceArchive(db);
        QCOMPARE(archive["schema_version"].toInt(), EvidenceBundleSchemaVersion);
        QCOMPARE(archive["count"].toInt(), 3);
        QCOMPARE(archive["bundles"].toArray().size(), 3);

        // Step 2.2: Pure offline replay (wildcard cache vs empty cache)
        const auto replayedAll = replayEvidenceArchive(archive, {QStringLiteral("*")});
        QCOMPARE(replayedAll["total"].toInt(), 3);
        QCOMPARE(replayedAll["passed"].toInt(), 1);
        QCOMPARE(replayedAll["failed"].toInt(), 2);
        QCOMPARE(replayedAll["pass_to_fail_regressions"].toInt(), 0);
        QCOMPARE(replayedAll["matched_expected"].toInt(), 3);

        const auto results = replayedAll["results"].toArray();
        QCOMPARE(value(results[0].toObject(), "replayed_outcome"), QStringLiteral("passed"));
        QCOMPARE(value(results[1].toObject(), "replayed_failure_code"), QStringLiteral("blank_window"));
        QVERIFY(results[1].toObject()["candidate_recipe_ids"].toArray().contains(QStringLiteral("webview2_software_nosandbox")));
        QVERIFY(results[1].toObject()["actions"].toArray().contains(QStringLiteral("apply_recipe")));
        QCOMPARE(value(results[2].toObject(), "replayed_failure_code"), QStringLiteral("missing_runtime"));
        QVERIFY(results[2].toObject()["desired_repairs"].toArray().contains(QStringLiteral("vcrun2022")));

        // With empty cache, pure replay deterministically reports zero cached repairs without touching host disk!
        const auto replayedEmptyCache = replayEvidenceArchive(archive, QSet<QString>{});
        QVERIFY(replayedEmptyCache["results"].toArray()[2].toObject()["desired_repairs"].toArray().isEmpty());

        // Task export conversion (export-task JSON -> EvidenceBundle -> offline replay)
        const QJsonObject taskArtifact{
            {"schema_version", 1},
            {"task_id", QStringLiteral("exported-task-9")},
            {"rules_version", RulesVersion},
            {"events", QJsonArray{
                QJsonObject{{"type", "accepted"}, {"stage", "start"}, {"payload", QJsonObject{{"file", "Demo.exe"}}}},
                QJsonObject{{"type", "evidence"}, {"stage", "fingerprint"}, {"payload", QJsonObject{
                    {"sha256", shaWv2},
                    {"wine_version", "wine-11.23"},
                    {"plan", QJsonObject{{"name", "Demo"}, {"arch", "x64"}, {"win_version", "win10"}, {"installer", "nsis"}, {"framework", "Win32/C++"}}}
                }}},
                QJsonObject{{"type", "evidence"}, {"stage", "trial"}, {"payload", QJsonObject{
                    {"report", QJsonObject{{"status", "failed"}, {"reason", "wine_unimplemented_api"}, {"failure_owner", "wine_code"}}}
                }}},
                QJsonObject{{"type", "diagnosis"}, {"stage", "diagnose_trial"}, {"payload", QJsonObject{
                    {"reason", "wine_unimplemented_api"}, {"failure_owner", "wine_code"}
                }}}
            }}
        };
        const auto bundleFromTask = evidenceBundleFromTaskExport(taskArtifact);
        QCOMPARE(value(bundleFromTask, "source"), QStringLiteral("task_export"));
        const auto taskVerdict = replayEvidenceBundle(bundleFromTask);
        QCOMPARE(value(taskVerdict, "replayed_failure_code"), QStringLiteral("wine_unimplemented_api"));
        QCOMPARE(value(taskVerdict, "replayed_owner"), QStringLiteral("wine_code"));
        QCOMPARE(taskVerdict["actions"].toArray(), QJsonArray{QStringLiteral("stop_trial")});

        // Invalid schema_version rejected cleanly
        QVERIFY_EXCEPTION_THROWN(replayEvidenceBundle(QJsonObject{{"schema_version", 99}}), Error);
    }

    void replayGateAnd545CorpusOfflineRegression()
    {
        // 1. Synthetic gate checks: ratchet blocks unbaselined fail->pass, pass->fail fails, missing passing bundle fails
        const QJsonObject base{
            {"rules_version", 100},
            {"archive_sha256", QString(64, 'a')},
            {"results", QJsonArray{
                QJsonObject{{"bundle_id", "b1"}, {"sha256", QString(64, '1')}, {"sample", "AppA"}, {"authentic", true}, {"replayed_outcome", "passed"}},
                QJsonObject{{"bundle_id", "b2"}, {"sha256", QString(64, '2')}, {"sample", "AppB"}, {"authentic", true}, {"replayed_outcome", "failed"},
                            {"replayed_failure_code", "blank_window"}, {"replayed_owner", "unresolved"},
                            {"actions", QJsonArray{"apply_recipe", "stop_trial"}}, {"local_fallback_action", "apply_recipe"}}
            }}
        };
        const QJsonObject improved{
            {"rules_version", 101},
            {"archive_sha256", QString(64, 'a')},
            {"results", QJsonArray{
                QJsonObject{{"bundle_id", "b1"}, {"sha256", QString(64, '1')}, {"sample", "AppA"}, {"authentic", true}, {"replayed_outcome", "passed"}},
                QJsonObject{{"bundle_id", "b2"}, {"sha256", QString(64, '2')}, {"sample", "AppB"}, {"authentic", true}, {"replayed_outcome", "passed"}}
            }}
        };
        // G5: Default ratchet blocks fail->pass until rebaselined
        const auto gateRatchet = evaluateReplayGate(base, improved);
        QVERIFY(!gateRatchet["gate_passed"].toBool());
        QVERIFY(gateRatchet["ratchet_rebaseline_required"].toBool());
        QCOMPARE(gateRatchet["fail_to_pass_count"].toInt(), 1);
        QCOMPARE(gateRatchet["net_passed_delta"].toInt(), 1);

        ReplayGateOptions noRatchet;
        noRatchet.enforceRatchet = false;
        const auto gateOk = evaluateReplayGate(base, improved, noRatchet);
        QVERIFY(gateOk["gate_passed"].toBool());

        const QJsonObject regressed{
            {"rules_version", 101},
            {"archive_sha256", QString(64, 'a')},
            {"results", QJsonArray{
                QJsonObject{{"bundle_id", "b1"}, {"sha256", QString(64, '1')}, {"sample", "AppA"}, {"authentic", true}, {"replayed_outcome", "failed"},
                            {"replayed_failure_code", "window_timeout"}, {"replayed_owner", "unresolved"}},
                QJsonObject{{"bundle_id", "b2"}, {"sha256", QString(64, '2')}, {"sample", "AppB"}, {"authentic", true}, {"replayed_outcome", "passed"}}
            }}
        };
        const auto gateFail = evaluateReplayGate(base, regressed);
        QVERIFY(!gateFail["gate_passed"].toBool());
        QCOMPARE(gateFail["authentic_pass_to_fail_count"].toInt(), 1);
        QVERIFY(formatReplayGateSummary(gateFail).contains(QStringLiteral("FAIL")));

        const QJsonObject droppedPass{
            {"rules_version", 101},
            {"archive_sha256", QString(64, 'a')},
            {"results", QJsonArray{
                QJsonObject{{"bundle_id", "b2"}, {"sha256", QString(64, '2')}, {"sample", "AppB"}, {"authentic", true}, {"replayed_outcome", "passed"}}
            }}
        };
        const auto gateDrop = evaluateReplayGate(base, droppedPass);
        QVERIFY(!gateDrop["gate_passed"].toBool());
        QCOMPARE(gateDrop["authentic_missing_passed_count"].toInt(), 1);

        // 2. Real Wine 11.23 authentic 545-sample corpus offline replay & zero-regression/action-parity gate (< 5s, zero Wine!)
        const QString sourceDir = QStringLiteral(EXEHARBOR_SOURCE_DIR);
        const QString archivePath = sourceDir + QStringLiteral("/tests/data/corpus-evidence-v1.json");
        const QString baselinePath = sourceDir + QStringLiteral("/tests/data/corpus-replay-baseline.json");
        QVERIFY2(QFileInfo(archivePath).isFile(), qPrintable(archivePath));
        QVERIFY2(QFileInfo(baselinePath).isFile(), qPrintable(baselinePath));

        const auto archive = parseJson(readFile(archivePath)).toObject();
        const auto baseline = parseJson(readFile(baselinePath)).toObject();
        const auto candidate = replayEvidenceArchive(archive, {QStringLiteral("*")}, sha256(archivePath));
        QCOMPARE(candidate["total"].toInt(), baseline["total"].toInt());
        QVERIFY(candidate["total"].toInt() >= 800);
        QCOMPARE(candidate["authentic_total"].toInt(), candidate["total"].toInt());
        QCOMPARE(candidate["synthesized_total"].toInt(), 0);
        QVERIFY(candidate["authentic_passed"].toInt() >= 290);
        QVERIFY(candidate["duration_ms"].toDouble() < 5000.0);

        const auto corpusGate = evaluateReplayGate(baseline, candidate);
        QVERIFY2(corpusGate["gate_passed"].toBool(), qPrintable(formatReplayGateSummary(corpusGate)));
        QCOMPARE(corpusGate["pass_to_fail_count"].toInt(), 0);
        QCOMPARE(corpusGate["authentic_pass_to_fail_count"].toInt(), 0);
        QCOMPARE(corpusGate["missing_passed_count"].toInt(), 0);
        QCOMPARE(corpusGate["action_changed_count"].toInt(), 0);
        QCOMPARE(corpusGate["fallback_action_changed_count"].toInt(), 0);
        QCOMPARE(corpusGate["recipe_changed_count"].toInt(), 0);
        QVERIFY(!corpusGate["archive_hash_mismatch"].toBool());
    }

    void attemptsSuccessRateReportSeparatesTotalAndSolvable()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));

        auto insert = [&](const QString &sha, const QString &outcome, const QString &code,
                          const QString &owner, const QJsonObject &recipe, const QString &installer,
                          const QString &framework, int attemptNo = 1) {
            AttemptRecord r;
            r.taskId = QStringLiteral("t-") + sha.left(8);
            r.source = QStringLiteral("task_stream");
            r.sha256 = sha;
            r.stage = QStringLiteral("trial");
            r.attempt = attemptNo;
            r.wineVersion = QStringLiteral("wine-11.23");
            r.winVersion = QStringLiteral("win10");
            r.arch = QStringLiteral("x64");
            r.installer = installer;
            r.framework = framework;
            r.recipe = recipe;
            r.rulesVersion = RulesVersion;
            r.outcome = outcome;
            r.failureCode = code;
            r.failureOwner = owner;
            QVERIFY(recordAttempt(db, r) > 0);
        };

        // Sample 1: fails on attempt 1 (default recipe), passes on attempt 2 (gdi recipe) -> deduplicated PASSED
        const QString s1(64, '1');
        insert(s1, QStringLiteral("failed"), QStringLiteral("blank_window"), {}, {}, QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"), 1);
        insert(s1, QStringLiteral("passed"), {}, {}, QJsonObject{{"renderer", "gdi"}}, QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"), 2);

        // Sample 2: passed directly
        const QString s2(64, '2');
        insert(s2, QStringLiteral("passed"), {}, {}, {}, QStringLiteral("inno"), QStringLiteral("Win32/C++"), 1);

        // Sample 3: failed with exeharbor/unresolved (counts in solvable denominator!)
        const QString s3(64, '3');
        insert(s3, QStringLiteral("failed"), QStringLiteral("no_program_entry"), {}, {}, QStringLiteral("msi"), QStringLiteral("Win32/C++"), 1);

        // Sample 4: blocked by wine_code (excluded from solvable denominator!)
        const QString s4(64, '4');
        insert(s4, QStringLiteral("failed"), QStringLiteral("wine_unimplemented_api"), QStringLiteral("wine_code"), {}, QStringLiteral("msi"), QStringLiteral(".NET Framework"), 1);

        // Sample 5: blocked by external_host (excluded from solvable denominator!)
        const QString s5(64, '5');
        insert(s5, QStringLiteral("failed"), QStringLiteral("plugin_host_unavailable"), QStringLiteral("external_host"), {}, QStringLiteral("inno"), QStringLiteral("Win32/C++"), 1);

        // Sample 6: cancelled (excluded from pass/fail rate denominators)
        const QString s6(64, '6');
        insert(s6, QStringLiteral("cancelled"), QStringLiteral("user_cancelled"), {}, {}, QStringLiteral("nsis"), QStringLiteral("Qt5"), 1);

        const auto report = summarizeAttempts(db);
        QCOMPARE(report["total_attempts"].toInt(), 7);
        QCOMPARE(report["total_samples"].toInt(), 6);
        QCOMPARE(report["passed_samples"].toInt(), 2);
        QCOMPARE(report["failed_samples"].toInt(), 3);
        QCOMPARE(report["cancelled_samples"].toInt(), 1);
        QCOMPARE(report["external_blocked_samples"].toInt(), 2);
        QCOMPARE(report["solvable_samples"].toInt(), 3); // 2 passed + 1 solvable failure (s3)
        // Overall: 2/5 = 0.40; Solvable: 2/3 = 0.6667
        QCOMPARE(report["overall_pass_rate"].toDouble(), 0.4);
        QCOMPARE(report["solvable_pass_rate"].toDouble(), 0.6667);

        // Recipe breakdown contains gdi recipe with 100% pass rate (1/1)
        bool foundGdi = false;
        for (const auto &v : report["by_recipe"].toArray()) {
            const auto o = v.toObject();
            if (value(o, "recipe_json").contains(QStringLiteral("gdi"))) {
                foundGdi = true;
                QCOMPARE(o["passed"].toInt(), 1);
                QCOMPARE(o["pass_rate"].toDouble(), 1.0);
            }
        }
        QVERIFY(foundGdi);

        // Filter by rules_version works cleanly
        AttemptsReportFilter flt;
        flt.rulesVersion = RulesVersion;
        QCOMPARE(summarizeAttempts(db, flt)["total_samples"].toInt(), 6);
        flt.rulesVersion = 999;
        QCOMPARE(summarizeAttempts(db, flt)["total_samples"].toInt(), 0);

        {
            const QByteArray prevLang = qgetenv("EXEHARBOR_LANG");
            const auto restoreLang = makeScopeGuard([&] {
                if (prevLang.isEmpty()) qunsetenv("EXEHARBOR_LANG");
                else qputenv("EXEHARBOR_LANG", prevLang);
            });
            qputenv("EXEHARBOR_LANG", "zh_CN");
            const QString mdZh = formatAttemptsReportMarkdown(report);
            QVERIFY(mdZh.contains(QStringLiteral("总成功率")));
            QVERIFY(mdZh.contains(QStringLiteral("可解决样本成功率")));
            QVERIFY(mdZh.contains(QStringLiteral("40.0%")));
            QVERIFY(mdZh.contains(QStringLiteral("66.7%")));

            qputenv("EXEHARBOR_LANG", "en_US");
            const QString mdEn = formatAttemptsReportMarkdown(report);
            QVERIFY(mdEn.contains(QStringLiteral("Overall pass rate")));
            QVERIFY(mdEn.contains(QStringLiteral("Solvable sample pass rate")));
            QVERIFY(mdEn.contains(QStringLiteral("40.0%")));
            QVERIFY(mdEn.contains(QStringLiteral("66.7%")));
            QVERIFY(!mdEn.contains(QRegularExpression(QStringLiteral("[\\x{4e00}-\\x{9fff}]"))));
        }
    }

    void installPipelineCheckpointsAndPureResumeDecisions()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
        QCOMPARE(schemaVersion(db), managerSchemaVersion());
        QVERIFY(managerSchemaVersion() >= 5);

        const QString sha(64, 'c');
        InstallCheckpoint cp;
        cp.taskId = QStringLiteral("0123456789abcdef0123456789abcdef");
        cp.sha256 = sha;
        cp.sourceExe = QStringLiteral("/tmp/demo.exe");
        cp.appid = QStringLiteral("demo-01234567");
        cp.status = QStringLiteral("interrupted");
        cp.currentStage = InstallStage::Formal;
        cp.lastCompletedStage = InstallStage::Formal;
        cp.completedStages = QStringList{QStringLiteral("resolve"), QStringLiteral("plan"), QStringLiteral("approve"),
                                         QStringLiteral("trial"), QStringLiteral("provision"), QStringLiteral("formal")};
        cp.state = QJsonObject{{"prefix", "/tmp/pfx"}, {"entry", "/tmp/pfx/drive_c/app.exe"}, {"rolled_back", false}};
        saveInstallCheckpoint(db, cp);

        const auto loaded = loadInstallCheckpoint(db, cp.taskId);
        QVERIFY(loaded.isValid());
        QCOMPARE(loaded.lastCompletedStage, InstallStage::Formal);
        QCOMPARE(loaded.completedStages.size(), 6);
        QCOMPARE(findResumableCheckpoint(db, sha).taskId, cp.taskId);
        QCOMPARE(listInstallTasks(db, QStringLiteral("interrupted")).size(), 1);
        QCOMPARE(listInstallTasks(db, QStringLiteral("completed")).size(), 0);

        // Pure resume decision matrix
        // Formal + healthy prefix + matching entry -> Verify
        auto dec = computeResumeStage(loaded, sha, true, true);
        QVERIFY(dec.canResume);
        QCOMPARE(dec.resumeStage, InstallStage::Verify);

        // Formal + healthy prefix + missing entry -> Formal
        dec = computeResumeStage(loaded, sha, true, false);
        QVERIFY(dec.canResume);
        QCOMPARE(dec.resumeStage, InstallStage::Formal);

        // Formal + broken prefix -> downgrade to Provision
        dec = computeResumeStage(loaded, sha, false, false);
        QVERIFY(dec.canResume);
        QCOMPARE(dec.resumeStage, InstallStage::Provision);

        // Verify + healthy prefix + matching entry -> Register
        InstallCheckpoint cpVerify = loaded;
        cpVerify.lastCompletedStage = InstallStage::Verify;
        dec = computeResumeStage(cpVerify, sha, true, true);
        QVERIFY(dec.canResume);
        QCOMPARE(dec.resumeStage, InstallStage::Register);

        // Rolled back prefix after Provision -> must redo Provision (never skip to Formal)
        InstallCheckpoint cpRolled = loaded;
        cpRolled.lastCompletedStage = InstallStage::Provision;
        cpRolled.state.insert(QStringLiteral("rolled_back"), true);
        dec = computeResumeStage(cpRolled, sha, true, true);
        QVERIFY(dec.canResume);
        QCOMPARE(dec.resumeStage, InstallStage::Provision);

        // Trial completed -> resume at Provision
        InstallCheckpoint cpTrial = loaded;
        cpTrial.lastCompletedStage = InstallStage::Trial;
        dec = computeResumeStage(cpTrial, sha, false, false);
        QVERIFY(dec.canResume);
        QCOMPARE(dec.resumeStage, InstallStage::Provision);

        // Tampered file SHA-256 -> refuse resume
        dec = computeResumeStage(loaded, QString(64, 'd'), true, true);
        QVERIFY(!dec.canResume);

        // Completed task -> refuse resume
        InstallCheckpoint cpDone = loaded;
        cpDone.status = QStringLiteral("completed");
        cpDone.lastCompletedStage = InstallStage::Register;
        dec = computeResumeStage(cpDone, sha, true, true);
        QVERIFY(!dec.canResume);
    }

    void installPipelineStageInterruptionAndEndToEndResume()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // Fake Wine toolchain that creates a healthy minimal Wine prefix layout
        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"), QByteArray(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then echo wine-11.23; exit 0; fi\n"
            "if [ -n \"$WINEPREFIX\" ]; then\n"
            "  mkdir -p \"$WINEPREFIX/drive_c/windows/system32\" \"$WINEPREFIX/drive_c/windows/Fonts\"\n"
            "  [ -f \"$WINEPREFIX/system.reg\" ] || printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/system.reg\"\n"
            "  [ -f \"$WINEPREFIX/user.reg\" ] || printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/user.reg\"\n"
            "fi\n"
            "exit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray(
            "#!/bin/sh\n"
            "if [ -n \"$WINEPREFIX\" ]; then\n"
            "  mkdir -p \"$WINEPREFIX/drive_c/windows/system32\" \"$WINEPREFIX/drive_c/windows/Fonts\"\n"
            "  printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/system.reg\"\n"
            "  printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/user.reg\"\n"
            "fi\n"
            "exit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);

        const auto restoreWine = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);

        const QString app1Exe = temp.filePath(QStringLiteral("resume-demo-1.exe"));
        writeFile(app1Exe, minimalPe(801));
        const QString app1Sha = sha256(app1Exe);

        Lifecycle lifecycle(paths);

        // Run 1: Pause right after Trial stage
        InstallOptions opts1;
        opts1.dependencies = false;
        opts1.launch = false;
        opts1.reviewed.noRea = true;
        opts1.stopAfterStage = QStringLiteral("trial");
        const auto pause1 = lifecycle.install(app1Exe, opts1);
        QCOMPARE(value(pause1, "status"), QStringLiteral("interrupted"));
        QCOMPARE(value(pause1, "last_completed_stage"), QStringLiteral("trial"));
        QCOMPARE(value(pause1, "next_stage"), QStringLiteral("provision"));
        const QString taskId1 = value(pause1, "install_task_id");
        QVERIFY(!taskId1.isEmpty());
        QCOMPARE(lifecycle.list(false).size(), 0);

        // Run 2: Resume from taskId1 and pause after Formal stage (runs Provision + Formal only)
        QStringList stagesRun2;
        InstallOptions opts2 = opts1;
        opts2.resumeTaskId = taskId1;
        opts2.stopAfterStage = QStringLiteral("formal");
        opts2.reportStage = [&](const QString &s) { stagesRun2.append(s); };
        const auto pause2 = lifecycle.install(app1Exe, opts2);
        QCOMPARE(value(pause2, "status"), QStringLiteral("interrupted"));
        QCOMPARE(value(pause2, "resumed_from"), QStringLiteral("provision"));
        QCOMPARE(value(pause2, "last_completed_stage"), QStringLiteral("formal"));
        QCOMPARE(value(pause2, "next_stage"), QStringLiteral("verify"));
        QVERIFY(stagesRun2.contains(QStringLiteral("formal_prefix")));
        QVERIFY(stagesRun2.contains(QStringLiteral("formal_installer")));

        // Run 3: Tampered file with explicit taskId1 MUST be rejected cleanly
        const QString tamperedExe = temp.filePath(QStringLiteral("tampered.exe"));
        writeFile(tamperedExe, minimalPe(802));
        InstallOptions optsTamper = opts1;
        optsTamper.resumeTaskId = taskId1;
        optsTamper.stopAfterStage.clear();
        QVERIFY_EXCEPTION_THROWN(lifecycle.install(tamperedExe, optsTamper), Error);

        // Run 4: Auto-resume via resumeLatest=true -> resumes directly at Verify, skipping Provision & Formal!
        QStringList stagesRun4;
        InstallOptions opts4 = opts1;
        opts4.resumeLatest = true;
        opts4.stopAfterStage.clear();
        opts4.reportStage = [&](const QString &s) { stagesRun4.append(s); };
        const auto done = lifecycle.install(app1Exe, opts4);
        QCOMPARE(value(done, "status"), QStringLiteral("installed"));
        QCOMPARE(value(done, "install_task_id"), taskId1);
        QCOMPARE(value(done, "resumed_from"), QStringLiteral("verify"));
        QVERIFY(!stagesRun4.contains(QStringLiteral("formal_prefix")));
        QVERIFY(!stagesRun4.contains(QStringLiteral("formal_installer")));
        QVERIFY(stagesRun4.contains(QStringLiteral("formal_shortcut")));
        QCOMPARE(lifecycle.list(false).size(), 1);

        {
            Database verifyDb(paths.database(), {}, true);
            const auto cp = loadInstallCheckpoint(verifyDb, taskId1);
            QCOMPARE(cp.status, QStringLiteral("completed"));
            QCOMPARE(cp.lastCompletedStage, InstallStage::Register);
            QCOMPARE(cp.sha256, app1Sha);
        }

        // Run 5: On-disk prefix deleted after Formal checkpoint -> resume automatically downgrades to Provision & succeeds!
        const QString app2Exe = temp.filePath(QStringLiteral("resume-demo-2.exe"));
        writeFile(app2Exe, minimalPe(803));
        InstallOptions opts5;
        opts5.dependencies = false;
        opts5.launch = false;
        opts5.reviewed.noRea = true;
        opts5.stopAfterStage = QStringLiteral("formal");
        const auto pause5 = lifecycle.install(app2Exe, opts5);
        const QString taskId2 = value(pause5, "install_task_id");
        const QString prefix2 = value(pause5, "container_path");
        QVERIFY(QFileInfo(prefix2).isDir());
        QVERIFY(QDir(prefix2).removeRecursively());

        opts5.resumeTaskId = taskId2;
        opts5.stopAfterStage.clear();
        const auto recovered = lifecycle.install(app2Exe, opts5);
        QCOMPARE(value(recovered, "status"), QStringLiteral("installed"));
        QCOMPARE(value(recovered, "resumed_from"), QStringLiteral("provision"));
        QCOMPARE(lifecycle.list(false).size(), 2);
    }

    void perAppRunningIsolationAndSharedContainerUninstall()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // Setup a fake Wine runtime whose wineserver reports running IFF activeFlag exists,
        // and whose wine binary logs every invocation so we verify uninstall avoids spawning tasklist.exe.
        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        const QString activeFlag = temp.filePath(QStringLiteral("wineserver-active.flag"));
        const QString wineLog = temp.filePath(QStringLiteral("wine-calls.log"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        const QByteArray wineScript = QStringLiteral(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then echo wine-11.23; exit 0; fi\n"
            "echo \"$*\" >> '%1'\n"
            "exit 0\n").arg(wineLog).toUtf8();
        const QByteArray serverScript = QStringLiteral(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"-w\" ] && [ -f '%1' ]; then sleep 0.6; fi\n"
            "exit 0\n").arg(activeFlag).toUtf8();
        writeFile(fakeWine + QStringLiteral("/bin/wine"), wineScript, execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), serverScript, execPerm);

        const auto restoreWine = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);

        // Create a healthy shared container with 3 apps:
        // alpha-1: Program Files/Alpha/alpha.exe
        // beta-2:  Program Files/Beta/beta.exe
        // gamma-3: Program Files/Gamma/alpha.exe (same basename as alpha-1, different directory!)
        const QString prefix = paths.root + QStringLiteral("/containers/shared-wow64/win10-x64");
        const QString alphaDir = prefix + QStringLiteral("/drive_c/Program Files/Alpha");
        const QString betaDir = prefix + QStringLiteral("/drive_c/Program Files/Beta");
        const QString gammaDir = prefix + QStringLiteral("/drive_c/Program Files/Gamma");
        makeDirectory(alphaDir);
        makeDirectory(betaDir);
        makeDirectory(gammaDir);
        makeDirectory(prefix + QStringLiteral("/drive_c/windows"));
        writeFile(prefix + QStringLiteral("/system.reg"), QByteArray("WINE REGISTRY Version 2\n"));
        writeFile(prefix + QStringLiteral("/user.reg"), QByteArray("WINE REGISTRY Version 2\n"));
        const QString alphaExe = alphaDir + QStringLiteral("/alpha.exe");
        const QString betaExe = betaDir + QStringLiteral("/beta.exe");
        const QString gammaExe = gammaDir + QStringLiteral("/alpha.exe");
        writeFile(alphaExe, minimalPe(901));
        writeFile(betaExe, minimalPe(902));
        writeFile(gammaExe, minimalPe(903));

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.23','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('alpha-1','Alpha App',?,?,?,?,'',1.0,'alpha.exe','gui',1)",
                     {sha256(alphaExe), cid, alphaDir, alphaExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('beta-2','Beta App',?,?,?,?,'',1.0,'beta.exe','gui',1)",
                     {sha256(betaExe), cid, betaDir, betaExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('gamma-3','Gamma App',?,?,?,?,'',1.0,'gamma.exe','gui',1)",
                     {sha256(gammaExe), cid, gammaDir, gammaExe});
        }

        Lifecycle lifecycle(paths);
        auto findAppRow = [&](const QString &id) -> QJsonObject {
            for (const auto &v : lifecycle.list(true)) {
                const auto obj = v.toObject();
                if (value(obj, "appid") == id)
                    return obj;
            }
            return {};
        };

        // 1. All stopped -> both container_running and app_running are false
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["container_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("beta-2"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["app_running"].toBool(), false);

        // 2. Lingering wineserver (no user app process) -> container_running=true, app_running=false for ALL apps!
        writeFile(activeFlag, QByteArray("1"));
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["container_running"].toBool(), true);
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("beta-2"))["container_running"].toBool(), true);
        QCOMPARE(findAppRow(QStringLiteral("beta-2"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["app_running"].toBool(), false);

        // 3. Spawn a simulated Wine process ONLY for alpha-1 (with WINEPREFIX=prefix and Windows cmdline)
        QProcess fakeAlphaProc;
        QProcessEnvironment procEnv = QProcessEnvironment::systemEnvironment();
        procEnv.insert(QStringLiteral("WINEPREFIX"), prefix);
        fakeAlphaProc.setProcessEnvironment(procEnv);
        fakeAlphaProc.start(QStringLiteral("bash"), {
            QStringLiteral("-c"),
            QStringLiteral("exec -a 'C:\\Program Files\\Alpha\\alpha.exe' sleep 30")
        });
        QVERIFY(fakeAlphaProc.waitForStarted(3000));
        const auto killFakeAlpha = makeScopeGuard([&] {
            if (fakeAlphaProc.state() != QProcess::NotRunning) {
                fakeAlphaProc.kill();
                fakeAlphaProc.waitForFinished(3000);
            }
        });

        // Wait briefly for exec -a to replace bash with sleep under the Windows argv[0]
        QTRY_VERIFY_WITH_TIMEOUT(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), 3000);
        // Sibling Beta AND same-basename Gamma MUST remain app_running=false!
        QCOMPARE(findAppRow(QStringLiteral("beta-2"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["app_running"].toBool(), false);

        // 4. Attempting to uninstall running alpha-1 MUST fail without spawning tasklist.exe
        // and without flipping Beta or Gamma to app_running=true!
        QFile::remove(wineLog);
        QVERIFY_EXCEPTION_THROWN(lifecycle.manage(QStringLiteral("uninstall"), QStringLiteral("alpha-1"), false), Error);
        const QByteArray wineCalls = QFileInfo(wineLog).isFile() ? readFile(wineLog) : QByteArray();
        QVERIFY(!wineCalls.contains("tasklist.exe"));
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), true);
        QCOMPARE(findAppRow(QStringLiteral("beta-2"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["app_running"].toBool(), false);

        // 5. Uninstalling stopped beta-2 while alpha-1 is running MUST succeed cleanly!
        const auto betaRemoved = lifecycle.manage(QStringLiteral("uninstall"), QStringLiteral("beta-2"), false);
        QCOMPARE(value(betaRemoved, "appid"), QStringLiteral("beta-2"));
        QVERIFY(!QFileInfo(betaDir).exists());
        QVERIFY(QFileInfo(alphaExe).isFile());
        QVERIFY(findAppRow(QStringLiteral("beta-2")).isEmpty());
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), true);
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["app_running"].toBool(), false);

        // 6. Stop alpha-1 process -> app_running flips back to false and uninstall succeeds!
        fakeAlphaProc.kill();
        QVERIFY(fakeAlphaProc.waitForFinished(3000));
        QFile::remove(activeFlag);
        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["app_running"].toBool(), false);
        const auto alphaRemoved = lifecycle.manage(QStringLiteral("uninstall"), QStringLiteral("alpha-1"), false);
        QCOMPARE(value(alphaRemoved, "appid"), QStringLiteral("alpha-1"));
        QCOMPARE(findAppRow(QStringLiteral("gamma-3"))["can_purge"].toBool(), true);
    }

    void packageDebContainerReleasePathAndValidation()
    {
        QCOMPARE(QString::fromLatin1(DefaultContainerReleaseDir), QStringLiteral("/opt/exeharbor-apps"));

        QString err;
        // Valid release paths (including unified /opt/exeharbor-apps default!)
        QVERIFY(isValidContainerReleaseDir(QString(), &err));
        QVERIFY(isValidContainerReleaseDir(QString::fromLatin1(DefaultContainerReleaseDir), &err));
        QVERIFY(isValidContainerReleaseDir(QStringLiteral("/opt/exeharbor-apps"), &err));
        QVERIFY(isValidContainerReleaseDir(QStringLiteral("/opt/exeharbor-apps/custom"), &err));
        QVERIFY(isValidContainerReleaseDir(QStringLiteral("$HOME/My Wine Apps"), &err));
        QVERIFY(isValidContainerReleaseDir(QStringLiteral("~/WineContainers"), &err));
        QVERIFY(isValidContainerReleaseDir(QStringLiteral("/data/wine-apps"), &err));
        QVERIFY(isValidContainerReleaseDir(QStringLiteral("/opt/custom-containers"), &err));

        // Invalid / unsafe release paths
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("relative/dir"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("/"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("/etc"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("/etc/wine"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("/usr/local/wine"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("/proc/self"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("$HOME/../escape"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("$HOME/apps;id"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("$HOME/$(whoami)"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("/data/`id`"), &err) && !err.isEmpty());
        QVERIFY(!isValidContainerReleaseDir(QStringLiteral("$HOME/-bad"), &err) && !err.isEmpty());

        // End-to-end build verification for default /opt, custom $HOME, and custom absolute release paths
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        const QString prefix = paths.root + QStringLiteral("/containers/shared-wow64/win10-x64");
        const QString appDir = prefix + QStringLiteral("/drive_c/Program Files/Demo");
        makeDirectory(appDir);
        makeDirectory(prefix + QStringLiteral("/dosdevices"));
        const QString appExe = appDir + QStringLiteral("/demo.exe");
        writeFile(appExe, minimalPe(950));
        writeFile(prefix + QStringLiteral("/system.reg"), QByteArray("WINE REGISTRY Version 2\n"));

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.23','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('demo-1','Demo App',?,?,?,?,'',1.0,'demo.exe','gui',1)",
                     {sha256(appExe), cid, appDir, appExe});
        }

        const auto inspected = inspectPackageDeb(paths, {QStringLiteral("demo-1")});
        QCOMPARE(value(inspected, "container_release_dir"), QStringLiteral("/opt/exeharbor-apps"));

        const QString outDir = temp.filePath(QStringLiteral("out"));
        auto makeSpec = [&](const QString &pkg, const QString &releaseDir) {
            return QJsonObject{
                {"app_ids", QJsonArray{QStringLiteral("demo-1")}},
                {"package", pkg},
                {"version", QStringLiteral("1.0.0")},
                {"publisher", QStringLiteral("Demo Vendor")},
                {"architecture", QStringLiteral("amd64")},
                {"section", QStringLiteral("utils")},
                {"summary", QStringLiteral("Demo app")},
                {"description", QStringLiteral("Demo app description")},
                {"include_wine", false},
                {"container_release_dir", releaseDir},
                {"output_dir", outDir},
            };
        };

        // 0. Default path (/opt/exeharbor-apps): default path == installed payload root == container release path!
        const auto builtDef = buildPackageDeb(paths, makeSpec(QStringLiteral("demo-default-rel"), QString()));
        QCOMPARE(value(builtDef, "container_release_dir"), QStringLiteral("/opt/exeharbor-apps"));
        const QString extractDef = temp.filePath(QStringLiteral("extract-def"));
        const QString ctrlDef = temp.filePath(QStringLiteral("ctrl-def"));
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-x"), value(builtDef, "deb_path"), extractDef}, 10000).exitCode, 0);
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-e"), value(builtDef, "deb_path"), ctrlDef}, 10000).exitCode, 0);
        const QString launcherDef = extractDef + QStringLiteral("/opt/exeharbor-apps/demo-default-rel/bin/demo-default-rel");
        const QByteArray scriptDef = readFile(launcherDef);
        QVERIFY(scriptDef.contains("APP_ROOT='/opt/exeharbor-apps/demo-default-rel'"));
        QVERIFY(scriptDef.contains("USER_DATA='/opt/exeharbor-apps'/\"$PKG/containers/$CKEY\""));
        QCOMPARE(command(QStringLiteral("bash"), {QStringLiteral("-n"), launcherDef}, 5000).exitCode, 0);
        const QString postinstDef = ctrlDef + QStringLiteral("/postinst");
        const QString postrmDef = ctrlDef + QStringLiteral("/postrm");
        QVERIFY(QFileInfo(postinstDef).isExecutable());
        QVERIFY(QFileInfo(postrmDef).isExecutable());
        QCOMPARE(command(QStringLiteral("bash"), {QStringLiteral("-n"), postinstDef}, 5000).exitCode, 0);
        QCOMPARE(command(QStringLiteral("bash"), {QStringLiteral("-n"), postrmDef}, 5000).exitCode, 0);
        const QByteArray postinstBytes = readFile(postinstDef);
        QVERIFY(postinstBytes.contains("CONTAINERS_DIR='/opt/exeharbor-apps/demo-default-rel/containers'"));
        QVERIFY(postinstBytes.contains("chmod 1777"));
        QVERIFY(postinstBytes.contains("SUDO_USER"));
        const QByteArray manifestDef = readFile(extractDef + QStringLiteral("/opt/exeharbor-apps/demo-default-rel/install-manifest.txt"));
        QVERIFY(manifestDef.contains("Container-Release-Dir: /opt/exeharbor-apps"));
        QVERIFY(manifestDef.contains("Package-Install-Root: /opt/exeharbor-apps/demo-default-rel"));

        // 1. Custom $HOME path with spaces: immutable payload in /opt/exeharbor-apps/<pkg>, runtime container in $HOME/...
        const auto builtHome = buildPackageDeb(paths, makeSpec(QStringLiteral("demo-home-rel"), QStringLiteral("$HOME/My Wine Apps")));
        QCOMPARE(value(builtHome, "container_release_dir"), QStringLiteral("$HOME/My Wine Apps"));
        const QString extractHome = temp.filePath(QStringLiteral("extract-home"));
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-x"), value(builtHome, "deb_path"), extractHome}, 10000).exitCode, 0);
        const QString launcherHome = extractHome + QStringLiteral("/opt/exeharbor-apps/demo-home-rel/bin/demo-home-rel");
        const QByteArray scriptHome = readFile(launcherHome);
        QVERIFY(scriptHome.contains("USER_DATA=\"$HOME\"/'My Wine Apps'/\"$PKG/$CKEY\""));
        QCOMPARE(command(QStringLiteral("bash"), {QStringLiteral("-n"), launcherHome}, 5000).exitCode, 0);
        const QByteArray manifestHome = readFile(extractHome + QStringLiteral("/opt/exeharbor-apps/demo-home-rel/install-manifest.txt"));
        QVERIFY(manifestHome.contains("Container-Release-Dir: $HOME/My Wine Apps"));

        // 2. Custom absolute path: unified install & container release root directly under /data/company-wine/<pkg>
        const auto builtAbs = buildPackageDeb(paths, makeSpec(QStringLiteral("demo-abs-rel"), QStringLiteral("/data/company-wine")));
        QCOMPARE(value(builtAbs, "container_release_dir"), QStringLiteral("/data/company-wine"));
        const QString extractAbs = temp.filePath(QStringLiteral("extract-abs"));
        const QString ctrlAbs = temp.filePath(QStringLiteral("ctrl-abs"));
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-x"), value(builtAbs, "deb_path"), extractAbs}, 10000).exitCode, 0);
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-e"), value(builtAbs, "deb_path"), ctrlAbs}, 10000).exitCode, 0);
        const QString launcherAbs = extractAbs + QStringLiteral("/data/company-wine/demo-abs-rel/bin/demo-abs-rel");
        QVERIFY(QFileInfo(launcherAbs).isExecutable());
        const QByteArray scriptAbs = readFile(launcherAbs);
        QVERIFY(scriptAbs.contains("APP_ROOT='/data/company-wine/demo-abs-rel'"));
        QVERIFY(scriptAbs.contains("USER_DATA='/data/company-wine'/\"$PKG/containers/$CKEY\""));
        QCOMPARE(command(QStringLiteral("bash"), {QStringLiteral("-n"), launcherAbs}, 5000).exitCode, 0);
        QVERIFY(readFile(ctrlAbs + QStringLiteral("/postinst")).contains("CONTAINERS_DIR='/data/company-wine/demo-abs-rel/containers'"));
        const QByteArray manifestAbs = readFile(extractAbs + QStringLiteral("/data/company-wine/demo-abs-rel/install-manifest.txt"));
        QVERIFY(manifestAbs.contains("Container-Release-Dir: /data/company-wine"));
        QVERIFY(manifestAbs.contains("Package-Install-Root: /data/company-wine/demo-abs-rel"));

        // 3. Invalid paths rejected cleanly
        QVERIFY_EXCEPTION_THROWN(buildPackageDeb(paths, makeSpec(QStringLiteral("demo-bad-1"), QStringLiteral("/etc/evil"))), Error);
        QVERIFY_EXCEPTION_THROWN(buildPackageDeb(paths, makeSpec(QStringLiteral("demo-bad-2"), QStringLiteral("$HOME/bad;id"))), Error);
    }

    void phase2HardeningActionParityPrivacyRatchetAndReportSemantics()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));

        // G7 + G6: Exported evidence redacts user paths/secrets/wine_runtime, preserves expected_window & truncation/stage
        const QString sha1(64, '1');
        const QString sha2(64, '2');
        const QString sha3(64, '3');
        const QString sha4(64, '4');
        {
            AttemptRecord loginRow;
            loginRow.taskId = QStringLiteral("task-g7-1");
            loginRow.source = QStringLiteral("task_stream");
            loginRow.sha256 = sha1;
            loginRow.stage = QStringLiteral("trial");
            loginRow.attempt = 1;
            loginRow.environment = QStringLiteral("/home/alice/secret-env-sig");
            loginRow.wineVersion = QStringLiteral("wine-11.23");
            loginRow.wineRuntime = QStringLiteral("/home/alice/custom-wine");
            loginRow.winVersion = QStringLiteral("win10");
            loginRow.arch = QStringLiteral("x64");
            loginRow.installer = QStringLiteral("nsis");
            loginRow.framework = QStringLiteral("Win32/C++");
            loginRow.rulesVersion = RulesVersion;
            loginRow.outcome = QStringLiteral("failed");
            loginRow.failureCode = QStringLiteral("login_controls_unverified");
            loginRow.evidence = QJsonObject{
                {"status", "ok"},
                {"mode", "login"},
                {"verified_entry", "C:\\users\\alice\\AppData\\Local\\App\\app.exe"},
                {"log_path", "/home/alice/.local/share/exe-manager/logs/launch.log"},
                {"api_key", "sk-super-secret-token"},
                {"window_observed", true},
                {"window", QJsonObject{{"title", "/home/alice/doc.txt"}, {"stable_samples", 4}, {"stable_ms", 3000},
                                       {"accessible", false}, {"account", false}, {"password", false}}}
            };
            QVERIFY(recordAttempt(db, loginRow) > 0);

            AttemptRecord formalRow = loginRow;
            formalRow.taskId = QStringLiteral("task-g6-formal");
            formalRow.sha256 = sha2;
            formalRow.stage = QStringLiteral("formal");
            formalRow.outcome = QStringLiteral("passed");
            formalRow.failureCode.clear();
            formalRow.evidence = QJsonObject{{"status", "installed"}};
            QVERIFY(recordAttempt(db, formalRow) > 0);

            AttemptRecord cancelledRow = loginRow;
            cancelledRow.taskId = QStringLiteral("task-g6-cancel");
            cancelledRow.sha256 = sha3;
            cancelledRow.stage = QStringLiteral("trial");
            cancelledRow.outcome = QStringLiteral("cancelled");
            cancelledRow.failureCode = QStringLiteral("user_cancelled");
            cancelledRow.evidence = QJsonObject{};
            QVERIFY(recordAttempt(db, cancelledRow) > 0);

            AttemptRecord truncRow = loginRow;
            truncRow.taskId = QStringLiteral("task-g6-trunc");
            truncRow.sha256 = sha4;
            truncRow.stage = QStringLiteral("trial");
            truncRow.outcome = QStringLiteral("failed");
            truncRow.failureCode = QStringLiteral("blank_window");
            truncRow.evidence = QJsonObject{{"status", "failed"}, {"reason", "blank_window"}, {"evidence_truncated", true}};
            QVERIFY(recordAttempt(db, truncRow) > 0);
        }

        const auto archive = exportEvidenceArchive(db);
        const QByteArray rawArchiveJson = compact(archive).toUtf8();
        // G7: ZERO username, secret, or raw wine_runtime path leakage!
        QVERIFY(!rawArchiveJson.contains("alice"));
        QVERIFY(!rawArchiveJson.contains("sk-super-secret-token"));
        QVERIFY(!rawArchiveJson.contains("wine_runtime"));
        QVERIFY(!rawArchiveJson.contains("secret-env-sig"));
        const auto firstBundle = archive["bundles"].toArray().at(0).toObject();
        QCOMPARE(value(firstBundle["environment"].toObject(), "expected_window"), QStringLiteral("login"));
        QVERIFY(value(firstBundle["environment"].toObject(), "environment_hash").startsWith(QStringLiteral("env:")));
        QCOMPARE(firstBundle["synthesized"].toBool(), false);

        // G6: Replaying skips formal, cancelled, and truncated rows cleanly!
        const auto replayed = replayEvidenceArchive(archive);
        QCOMPARE(replayed["total"].toInt(), 1);
        QCOMPARE(replayed["skipped"].toInt(), 3);
        QCOMPARE(replayed["authentic_total"].toInt(), 1);
        QCOMPARE(replayed["reclassified_failures"].toInt(), 1);

        // G2: Passthrough failure vs genuinely reclassified failure
        const QJsonObject passthroughBundle{
            {"schema_version", 1}, {"bundle_id", "pt-1"}, {"sha256", sha1}, {"sample", "PassthroughApp"},
            {"source", "raw_task_diagnostics"}, {"stage", "trial"}, {"synthesized", false}, {"padded_fields", QJsonArray{}},
            {"plan", QJsonObject{{"name", "PassthroughApp"}, {"arch", "x64"}, {"win_version", "win10"}, {"installer", "nsis"}}},
            {"environment", QJsonObject{{"wine_version", "wine-11.23"}}},
            {"trial_report", QJsonObject{{"status", "failed"}, {"reason", "installer_failed"}}},
            {"expected", QJsonObject{{"outcome", "failed"}, {"failure_code", "installer_failed"}}}
        };
        const auto ptVerdict = replayEvidenceBundle(passthroughBundle);
        QCOMPARE(ptVerdict["reason_passthrough"].toBool(), true);
        QCOMPARE(ptVerdict["authentic"].toBool(), true);

        // G3: Shared selectTrialActions() parity across branches that old replay.cpp previously missed!
        {
            // Branch 1: retry_cached_mono + omitted stop_trial when canSatisfyAssemblySupport
            TrialActionInput inMono;
            inMono.reason = QStringLiteral("installer_msi_framework_required");
            inMono.plan = QJsonObject{{"arch", "x64"}, {"win_version", "win10"}, {"installer", "msi"}, {"kind", "installer"}};
            inMono.evidence = QJsonObject{{"status", "failed"}, {"reason", "installer_msi_framework_required"},
                                          {"installer_log_evidence", QJsonObject{{"msi_required_framework", "4.0"}}}};
            inMono.cachedWineMonoAvailable = true;
            const auto decMono = selectTrialActions(inMono);
            QVERIFY(decMono.actions.contains(QStringLiteral("retry_cached_mono")));
            QVERIFY(!decMono.actions.contains(QStringLiteral("stop_trial")));
            QCOMPARE(decMono.localFallbackAction, QStringLiteral("retry_cached_mono"));

            // Replay uses the EXACT same selectTrialActions()
            const QJsonObject monoBundle{
                {"schema_version", 1}, {"bundle_id", "mono-1"}, {"sha256", sha1}, {"sample", "MonoApp"},
                {"source", "attempts"}, {"stage", "trial"}, {"synthesized", false}, {"padded_fields", QJsonArray{}},
                {"plan", inMono.plan}, {"environment", QJsonObject{{"wine_version", "wine-11.23"}}},
                {"trial_report", inMono.evidence}, {"expected", QJsonObject{{"outcome", "failed"}}}
            };
            const auto repMono = replayEvidenceBundle(monoBundle, {QStringLiteral("wine-mono")});
            QCOMPARE(repMono["actions"].toArray(), decMono.actions);
            QCOMPARE(value(repMono, "local_fallback_action"), decMono.localFallbackAction);

            // Branch 2: retry_x64 when x86 + non-WoW64 + no_program_entry
            TrialActionInput inX64;
            inX64.reason = QStringLiteral("no_program_entry");
            inX64.plan = QJsonObject{{"arch", "x86"}, {"win_version", "win10"}, {"installer", "nsis"}, {"kind", "installer"}};
            inX64.canTryX64 = true;
            inX64.wineWow64 = false;
            QVERIFY(selectTrialActions(inX64).actions.contains(QStringLiteral("retry_x64")));

            // Branch 3: installer_timeout after extensionUsed -> offers apply_recipe (auto_wizard) + open_interactive,
            // and once auto_wizard is already tried, localFallbackAction falls back directly to open_interactive!
            TrialActionInput inTimeout;
            inTimeout.reason = QStringLiteral("installer_timeout");
            inTimeout.plan = QJsonObject{{"arch", "x64"}, {"win_version", "win10"}, {"installer", "inno"}, {"kind", "installer"}};
            inTimeout.extensionUsed = true;
            const auto decTimeout1 = selectTrialActions(inTimeout);
            QVERIFY(!decTimeout1.actions.contains(QStringLiteral("retry_timeout")));
            QVERIFY(decTimeout1.actions.contains(QStringLiteral("apply_recipe")));
            QVERIFY(decTimeout1.actions.contains(QStringLiteral("open_interactive")));
            QVERIFY(!decTimeout1.candidateRecipes.isEmpty());
            inTimeout.triedRecipes = QStringList{value(decTimeout1.candidateRecipes.first().toObject(), "fingerprint")};
            const auto decTimeout2 = selectTrialActions(inTimeout);
            QVERIFY(!decTimeout2.actions.contains(QStringLiteral("apply_recipe")));
            QVERIFY(decTimeout2.actions.contains(QStringLiteral("open_interactive")));
            QCOMPARE(decTimeout2.localFallbackAction, QStringLiteral("open_interactive"));

            // Branch 4: G3 gate blocks action drift and G5 blocks archive_sha256 mismatch
            const QJsonObject baseRep{
                {"archive_sha256", QString(64, 'a')}, {"rules_version", 100},
                {"results", QJsonArray{QJsonObject{
                    {"bundle_id", "b1"}, {"sha256", sha1}, {"sample", "S"}, {"authentic", true},
                    {"replayed_outcome", "failed"}, {"replayed_failure_code", "blank_window"}, {"replayed_owner", "unresolved"},
                    {"actions", QJsonArray{"apply_recipe", "stop_trial"}}, {"local_fallback_action", "apply_recipe"}
                }}}
            };
            QJsonObject driftedRep = baseRep;
            auto resArr = driftedRep["results"].toArray();
            auto r0 = resArr[0].toObject();
            r0["actions"] = QJsonArray{"stop_trial"};
            r0["local_fallback_action"] = QString();
            resArr[0] = r0;
            driftedRep["results"] = resArr;
            const auto driftGate = evaluateReplayGate(baseRep, driftedRep);
            QVERIFY(!driftGate["gate_passed"].toBool());
            QVERIFY(driftGate["action_parity_failed"].toBool());
            QCOMPARE(driftGate["action_changed_count"].toInt(), 1);
            QCOMPARE(driftGate["fallback_action_changed_count"].toInt(), 1);

            QJsonObject wrongArchive = baseRep;
            wrongArchive["archive_sha256"] = QString(64, 'b');
            const auto hashGate = evaluateReplayGate(baseRep, wrongArchive);
            QVERIFY(!hashGate["gate_passed"].toBool());
            QVERIFY(hashGate["archive_hash_mismatch"].toBool());
        }

        // G1: Authentic-only pass gate ignores synthesized pass regression while catching authentic regression
        {
            const QJsonObject baseSynth{
                {"archive_sha256", QString(64, 'c')}, {"rules_version", 100},
                {"results", QJsonArray{
                    QJsonObject{{"bundle_id", "syn1"}, {"sha256", sha1}, {"sample", "SynthApp"}, {"authentic", false}, {"synthesized", true}, {"replayed_outcome", "passed"}},
                    QJsonObject{{"bundle_id", "auth1"}, {"sha256", sha2}, {"sample", "AuthApp"}, {"authentic", true}, {"synthesized", false}, {"replayed_outcome", "passed"}}
                }}
            };
            const QJsonObject synthDropped{
                {"archive_sha256", QString(64, 'c')}, {"rules_version", 100},
                {"results", QJsonArray{
                    QJsonObject{{"bundle_id", "syn1"}, {"sha256", sha1}, {"sample", "SynthApp"}, {"authentic", false}, {"synthesized", true}, {"replayed_outcome", "failed"}, {"replayed_failure_code", "unverified"}},
                    QJsonObject{{"bundle_id", "auth1"}, {"sha256", sha2}, {"sample", "AuthApp"}, {"authentic", true}, {"synthesized", false}, {"replayed_outcome", "passed"}}
                }}
            };
            const auto gAuthOnly = evaluateReplayGate(baseSynth, synthDropped);
            QVERIFY(gAuthOnly["gate_passed"].toBool());
            QCOMPARE(gAuthOnly["pass_to_fail_count"].toInt(), 1);
            QCOMPARE(gAuthOnly["authentic_pass_to_fail_count"].toInt(), 0);
        }

        // G8: Report deduplication preserves passed verdict after later cancellation & avoids trial+formal double count in by_recipe
        {
            QTemporaryDir rTmp;
            QVERIFY(rTmp.isValid());
            const Paths rPaths = Paths::under(rTmp.filePath(QStringLiteral("home")));
            rPaths.ensure();
            Database rDb(rPaths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            AttemptRecord tPass;
            tPass.taskId = QStringLiteral("g8-1");
            tPass.source = QStringLiteral("task_stream");
            tPass.sha256 = sha1;
            tPass.stage = QStringLiteral("trial");
            tPass.attempt = 1;
            tPass.recipe = QJsonObject{{"renderer", "gdi"}};
            tPass.outcome = QStringLiteral("passed");
            tPass.rulesVersion = RulesVersion;
            QVERIFY(recordAttempt(rDb, tPass) > 0);

            AttemptRecord fPass = tPass;
            fPass.stage = QStringLiteral("formal");
            QVERIFY(recordAttempt(rDb, fPass) > 0);

            AttemptRecord laterCancel = tPass;
            laterCancel.taskId = QStringLiteral("g8-2");
            laterCancel.outcome = QStringLiteral("cancelled");
            laterCancel.failureCode = QStringLiteral("user_cancelled");
            QVERIFY(recordAttempt(rDb, laterCancel) > 0);

            const auto rep = summarizeAttempts(rDb);
            QCOMPARE(rep["passed_samples"].toInt(), 1);
            QCOMPARE(rep["cancelled_samples"].toInt(), 0);
            QCOMPARE(rep["by_recipe"].toArray().size(), 1);
            QCOMPARE(rep["by_recipe"].toArray().at(0).toObject()["passed"].toInt(), 1);
            const QByteArray prevLang = qgetenv("EXEHARBOR_LANG");
            const auto restoreLang = makeScopeGuard([&] {
                if (prevLang.isEmpty()) qunsetenv("EXEHARBOR_LANG");
                else qputenv("EXEHARBOR_LANG", prevLang);
            });
            qputenv("EXEHARBOR_LANG", "zh_CN");
            QVERIFY(formatAttemptsReportMarkdown(rep).contains(QStringLiteral("去重口径")));
            qputenv("EXEHARBOR_LANG", "en_US");
            QVERIFY(formatAttemptsReportMarkdown(rep).contains(QStringLiteral("Deduplication")));
        }
    }

    void installPipelineResumeSecurityHardeningR1ToR12()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        const QString runningFlag = temp.filePath(QStringLiteral("container-running.flag"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"), QByteArray(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then echo wine-11.23; exit 0; fi\n"
            "exit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray(
            "#!/bin/sh\n"
            "mkdir -p \"$WINEPREFIX/drive_c/windows/system32\" \"$WINEPREFIX/dosdevices\"\n"
            "printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/system.reg\"\n"
            "printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/user.reg\"\n"
            "exit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QStringLiteral(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"-w\" ] && [ -f '%1' ]; then sleep 0.6; fi\n"
            "exit 0\n").arg(runningFlag).toUtf8(), execPerm);

        const auto restoreWine = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);

        // 1. Pure computeResumeStage checks for R2, R3, R4, R6, R7, R12
        {
            const QString sha(64, 'e');
            InstallCheckpoint cp;
            cp.taskId = QStringLiteral("11111111111111111111111111111111");
            cp.sha256 = sha;
            cp.status = QStringLiteral("interrupted");
            cp.lastCompletedStage = InstallStage::Formal;
            cp.rulesVersion = RulesVersion;
            cp.state = QJsonObject{
                {"origin", "ai"},
                {"options_fingerprint", "fp-1"},
                {"wine_version", "wine-11.23"},
                {"initial_plan_hash", "plan-1"},
                {"trial_performed", false},
                {"prefix", "/tmp/pfx"},
                {"entry", "/tmp/pfx/drive_c/app.exe"},
                {"rolled_back", false}
            };

            // R6: Cross-origin (CLI resuming AI checkpoint) MUST be rejected!
            ResumeValidation rv;
            rv.currentFileSha = sha;
            rv.expectedOrigin = QStringLiteral("cli");
            rv.expectedOptionsFingerprint = QStringLiteral("fp-1");
            rv.currentWineVersion = QStringLiteral("wine-11.23");
            rv.prefixHealthy = true;
            rv.entryExistsWithMatchingSha = true;
            auto d = computeResumeStage(cp, rv);
            QVERIFY(!d.canResume && d.rejected);

            // Switch checkpoint to cli origin for subsequent checks
            cp.state["origin"] = QStringLiteral("cli");

            // R3: Non-preinstall checkpoint resumed with requiresTrial=true MUST downgrade to Trial!
            rv.requiresTrial = true;
            d = computeResumeStage(cp, rv);
            QVERIFY(d.canResume);
            QCOMPARE(d.resumeStage, InstallStage::Trial);

            // R4: Changed options_fingerprint (e.g. requireLogin added) MUST downgrade to Plan!
            rv.requiresTrial = false;
            rv.expectedOptionsFingerprint = QStringLiteral("fp-changed-login");
            d = computeResumeStage(cp, rv);
            QVERIFY(d.canResume);
            QCOMPARE(d.resumeStage, InstallStage::Plan);

            // R2: Explicit --resume with mismatched plan hash MUST be rejected!
            rv.expectedOptionsFingerprint = QStringLiteral("fp-1");
            rv.expectedPlanHash = QStringLiteral("plan-different");
            rv.explicitTaskResume = true;
            d = computeResumeStage(cp, rv);
            QVERIFY(!d.canResume && d.rejected);

            // R7: Prefix outside managed containers root MUST downgrade to Plan!
            rv.expectedPlanHash = QStringLiteral("plan-1");
            rv.explicitTaskResume = false;
            rv.prefixInsideManagedRoot = false;
            d = computeResumeStage(cp, rv);
            QVERIFY(d.canResume);
            QCOMPARE(d.resumeStage, InstallStage::Plan);

            // R12: Checkpoint with requires_verify_baseline=true at Formal MUST downgrade to Formal!
            rv.prefixInsideManagedRoot = true;
            cp.state["requires_verify_baseline"] = true;
            d = computeResumeStage(cp, rv);
            QVERIFY(d.canResume);
            QCOMPARE(d.resumeStage, InstallStage::Formal);
        }

        Lifecycle lifecycle(paths);
        const QString app1 = temp.filePath(QStringLiteral("r-hardening-1.exe"));
        writeFile(app1, minimalPe(971));

        // 2. R1 (task-created prefix cleaned up on resume failure) + R10 (attempts accounting)
        InstallOptions opts;
        opts.dependencies = false;
        opts.launch = false;
        opts.reviewed.noRea = true;
        opts.stopAfterStage = QStringLiteral("provision");
        const auto pausedProv = lifecycle.install(app1, opts);
        const QString task1 = value(pausedProv, "install_task_id");
        const QString createdPrefix = value(pausedProv, "container_path");
        QVERIFY(QFileInfo(createdPrefix).isDir());
        {
            Database checkDb(paths.database(), {}, true);
            const auto cp1 = loadInstallCheckpoint(checkDb, task1);
            QCOMPARE(cp1.state["prefix_created_by_task"].toBool(), true);
            QCOMPARE(value(cp1.state, "origin"), QStringLiteral("cli"));
            // R10: Stopping at provision MUST NOT write a formal attempt row!
            QCOMPARE(checkDb.all("SELECT * FROM attempts WHERE stage='formal'").size(), 0);
        }

        // Now pause at formal on a clean run -> MUST record 1 'interrupted' formal attempt!
        InstallOptions optsFormal = opts;
        optsFormal.stopAfterStage = QStringLiteral("formal");
        optsFormal.resumeTaskId = task1;
        const auto pausedFormal = lifecycle.install(app1, optsFormal);
        QCOMPARE(value(pausedFormal, "last_completed_stage"), QStringLiteral("formal"));
        {
            Database checkDb(paths.database(), {}, true);
            const auto formalRows = checkDb.all("SELECT outcome FROM attempts WHERE stage='formal'");
            QCOMPARE(formalRows.size(), 1);
            QCOMPARE(value(formalRows.at(0).toObject(), "outcome"), QStringLiteral("interrupted"));
        }

        // R1: Resume from formal checkpoint and fail during stageVerify (via a running container flag blocking backup?
        // First test: prefix_created_by_task=true + failure in verify -> MUST delete task-created prefix!
        // Make app1 entry unwritable/missing? Better: trigger failure after provision by making apps dir read-only,
        // or test resume from provision where entry copy fails due to read-only drive_c!
        // Even cleaner: remove source read permission? No, resolve hashes source first. Use verifyFormal throwing Error?
        // Actually we can test R1 on a pre-existing shared container with runningFlag -> MUST refuse resume when container is running!
        {
            Database editDb(paths.database());
            auto cp = loadInstallCheckpoint(editDb, task1);
            cp.state["prefix_created_by_task"] = false; // Simulate shared/existing container
            saveInstallCheckpoint(editDb, cp);
        }
        writeFile(runningFlag, QByteArray("1"));
        InstallOptions optsWhileRunning = opts;
        optsWhileRunning.stopAfterStage.clear();
        optsWhileRunning.resumeTaskId = task1;
        QVERIFY_EXCEPTION_THROWN(lifecycle.install(app1, optsWhileRunning), Error);
        QFile::remove(runningFlag);

        // R2: Tamper initial_plan_hash -> explicit --resume MUST reject!
        QString origPlanHash;
        {
            Database editDb(paths.database());
            auto cp = loadInstallCheckpoint(editDb, task1);
            origPlanHash = value(cp.state, "initial_plan_hash");
            cp.state["initial_plan_hash"] = QString(64, '0');
            saveInstallCheckpoint(editDb, cp);
        }
        QVERIFY_EXCEPTION_THROWN(lifecycle.install(app1, optsWhileRunning), Error);
        {
            Database editDb(paths.database());
            auto cp = loadInstallCheckpoint(editDb, task1);
            cp.state["initial_plan_hash"] = origPlanHash;
            saveInstallCheckpoint(editDb, cp);
        }

        // R5: Simulate in-place win7 -> win10 upgrade in stageFormal (plan.win_version="win10", prefix still win7-x64!)
        // Resume to completion -> registered app MUST still point to win7-x64 container & R10 writes NO duplicate formal passed row!
        {
            Database editDb(paths.database());
            auto cp = loadInstallCheckpoint(editDb, task1);
            auto planObj = cp.state["plan"].toObject();
            planObj["win_version"] = QStringLiteral("win10");
            cp.state["plan"] = planObj;
            cp.state["win_version"] = QStringLiteral("win10");
            cp.state["prefix_win_version"] = QStringLiteral("win7");
            saveInstallCheckpoint(editDb, cp);
        }
        const auto completedR5 = lifecycle.install(app1, optsWhileRunning);
        QCOMPARE(value(completedR5, "status"), QStringLiteral("installed"));
        QCOMPARE(value(completedR5, "container_path"), createdPrefix);
        QVERIFY(value(completedR5, "entry").startsWith(createdPrefix + QStringLiteral("/drive_c/")));
        {
            Database checkDb(paths.database(), {}, true);
            // R10: Skipping formal on resume MUST NOT add a duplicate formal 'passed' row!
            const auto formalRows = checkDb.all("SELECT outcome FROM attempts WHERE stage='formal'");
            QCOMPARE(formalRows.size(), 1);
            QCOMPARE(value(formalRows.at(0).toObject(), "outcome"), QStringLiteral("interrupted"));
            // R2: Resumed run STILL recorded approve audit!
            QVERIFY(checkDb.all("SELECT * FROM audit WHERE action='approve'").size() >= 2);
        }

        // R8: Re-installing already-installed app writes ZERO new rows to install_tasks!
        int taskCountBefore = 0;
        {
            Database checkDb(paths.database(), {}, true);
            taskCountBefore = listInstallTasks(checkDb, {}, 100).size();
        }
        const auto alreadyRes = lifecycle.install(app1, opts);
        QCOMPARE(value(alreadyRes, "status"), QStringLiteral("already-installed"));
        {
            Database checkDb(paths.database(), {}, true);
            QCOMPARE(listInstallTasks(checkDb, {}, 100).size(), taskCountBefore);
        }

        // R6: AI-origin checkpoint is ignored by CLI --resume-latest and rejected by explicit CLI --resume!
        const QString app2 = temp.filePath(QStringLiteral("r-hardening-2.exe"));
        writeFile(app2, minimalPe(972));
        const QString app2Sha = sha256(app2);
        const QString aiTaskId = QStringLiteral("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        {
            Database editDb(paths.database());
            InstallCheckpoint aiCp;
            aiCp.taskId = aiTaskId;
            aiCp.sha256 = app2Sha;
            aiCp.sourceExe = app2;
            aiCp.status = QStringLiteral("interrupted");
            aiCp.lastCompletedStage = InstallStage::Formal;
            aiCp.state = QJsonObject{{"origin", "ai"}, {"prefix", createdPrefix}};
            saveInstallCheckpoint(editDb, aiCp);
            QVERIFY(!findResumableCheckpoint(editDb, app2Sha, QStringLiteral("cli")).isValid());
            QCOMPARE(findResumableCheckpoint(editDb, app2Sha, QStringLiteral("ai")).taskId, aiTaskId);
        }
        InstallOptions cliResumeAi = opts;
        cliResumeAi.stopAfterStage.clear();
        cliResumeAi.resumeTaskId = aiTaskId;
        QVERIFY_EXCEPTION_THROWN(lifecycle.install(app2, cliResumeAi), Error);

        // R8: pruneInstallTasks keeps at most keepCompletedPerSha completed rows per sha256
        {
            Database editDb(paths.database());
            for (int i = 0; i < 7; ++i) {
                InstallCheckpoint oldCp;
                oldCp.taskId = QStringLiteral("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0%1").arg(i);
                oldCp.sha256 = app2Sha;
                oldCp.status = QStringLiteral("completed");
                oldCp.lastCompletedStage = InstallStage::Register;
                oldCp.createdAt = 100.0 + i;
                oldCp.updatedAt = 100.0 + i;
                saveInstallCheckpoint(editDb, oldCp);
            }
            const int pruned = pruneInstallTasks(editDb, 200, 3);
            QVERIFY(pruned >= 4);
            const auto left = editDb.all("SELECT task_id FROM install_tasks WHERE sha256=? AND status='completed'", {app2Sha});
            QCOMPARE(left.size(), 3);
        }

        // R1 (Case 1A): Task-created prefix MUST be removed by performRollback when a resumed run fails after provision!
        {
            QTemporaryDir r1Tmp;
            QVERIFY(r1Tmp.isValid());
            const Paths r1Paths = Paths::under(r1Tmp.filePath(QStringLiteral("home")));
            r1Paths.ensure();
            const auto restoreR1Wine = makeScopeGuard([&] {
                saveWineRuntime(paths, fakeWine);
                loadWineRuntime(paths);
            });
            saveWineRuntime(r1Paths, fakeWine);
            loadWineRuntime(r1Paths);

            Lifecycle r1Life(r1Paths);
            const QString app3 = r1Tmp.filePath(QStringLiteral("r1-rollback.exe"));
            writeFile(app3, minimalPe(973));
            InstallOptions r1Opts;
            r1Opts.dependencies = false;
            r1Opts.launch = false;
            r1Opts.reviewed.noRea = true;
            r1Opts.stopAfterStage = QStringLiteral("provision");
            const auto r1Paused = r1Life.install(app3, r1Opts);
            const QString r1Task = value(r1Paused, "install_task_id");
            const QString r1Prefix = value(r1Paused, "container_path");
            QVERIFY(QFileInfo(r1Prefix).isDir());

            // Plant a regular file at drive_c/Program Files so portable copy fails deterministically during resume
            const QString pfPath = r1Prefix + QStringLiteral("/drive_c/Program Files");
            QDir(pfPath).removeRecursively();
            writeFile(pfPath, QByteArray("blocker"));

            InstallOptions r1Resume = r1Opts;
            r1Resume.stopAfterStage.clear();
            r1Resume.resumeTaskId = r1Task;
            QVERIFY_EXCEPTION_THROWN(r1Life.install(app3, r1Resume), Error);
            // Because prefix_created_by_task=true was restored, rollback MUST delete the prefix & container row!
            QVERIFY(!QFileInfo(r1Prefix).exists());
            Database r1Db(r1Paths.database(), {}, true);
            QCOMPARE(r1Db.all("SELECT * FROM containers").size(), 0);
            const auto cpAfter = loadInstallCheckpoint(r1Db, r1Task);
            QCOMPARE(cpAfter.state["rolled_back"].toBool(), true);
        }

        // R11: Invalid --stop-after-stage and conflicting --resume + --resume-latest throw with exit code 2!
        InstallOptions badStage = opts;
        badStage.stopAfterStage = QStringLiteral("not_a_real_stage");
        try {
            lifecycle.install(app2, badStage);
            QFAIL("Expected Error for invalid stopAfterStage");
        } catch (const Error &e) {
            QCOMPARE(e.status, 2);
        }
        InstallOptions badBoth = opts;
        badBoth.stopAfterStage.clear();
        badBoth.resumeTaskId = aiTaskId;
        badBoth.resumeLatest = true;
        try {
            lifecycle.install(app2, badBoth);
            QFAIL("Expected Error for simultaneous --resume and --resume-latest");
        } catch (const Error &e) {
            QCOMPARE(e.status, 2);
        }
    }

    void bundledWineRuntimeAndBilingualI18n()
    {
        const QByteArray prevLang = qgetenv("EXEHARBOR_LANG");
        const QByteArray prevBundled = qgetenv("EXEHARBOR_BUNDLED_WINE");
        const auto restoreEnv = makeScopeGuard([&] {
            if (prevLang.isEmpty()) qunsetenv("EXEHARBOR_LANG");
            else qputenv("EXEHARBOR_LANG", prevLang);
            if (prevBundled.isEmpty()) qunsetenv("EXEHARBOR_BUNDLED_WINE");
            else qputenv("EXEHARBOR_BUNDLED_WINE", prevBundled);
        });

        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1. Fake bundled Wine runtime vs missing bundled Wine runtime
        const QString fakeBundled = temp.filePath(QStringLiteral("bundled-wine"));
        const QString fakeCustom = temp.filePath(QStringLiteral("custom-wine"));
        auto makeFakeWine = [](const QString &dir, const char *ver) {
            makeDirectory(dir + QStringLiteral("/bin"));
            makeDirectory(dir + QStringLiteral("/lib/wine/x86_64-unix"));
            makeDirectory(dir + QStringLiteral("/lib/wine/x86_64-windows"));
            const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
            writeFile(dir + QStringLiteral("/bin/wine"),
                      QStringLiteral("#!/bin/sh\necho %1\n").arg(QString::fromLatin1(ver)).toUtf8(), execPerm);
            writeFile(dir + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
            writeFile(dir + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        };
        makeFakeWine(fakeBundled, "wine-11.23-bundled");
        makeFakeWine(fakeCustom, "wine-11.20-custom");

        const auto restoreRuntime = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });

        qputenv("EXEHARBOR_BUNDLED_WINE", fakeBundled.toUtf8());
        QCOMPARE(bundledWineDirectory(), QDir::cleanPath(fakeBundled));

        // Configure custom first, then switch back to bundled via useBundledWineRuntime()
        saveWineRuntime(paths, fakeCustom);
        QCOMPARE(value(wineRuntimeStatus(paths), "source"), QStringLiteral("custom"));
        QCOMPARE(wineRuntimeStatus(paths).value(QStringLiteral("bundled_available")).toBool(), true);
        QCOMPARE(value(wineRuntimeStatus(paths), "bundled_directory"), QDir::cleanPath(fakeBundled));

        useBundledWineRuntime(paths);
        const QJsonObject stBundled = wineRuntimeStatus(paths);
        QCOMPARE(value(stBundled, "source"), QStringLiteral("bundled"));
        QCOMPARE(value(stBundled, "directory"), QDir::cleanPath(fakeBundled));
        QCOMPARE(value(stBundled, "version"), QStringLiteral("wine-11.23-bundled"));
        QCOMPARE(stBundled.value(QStringLiteral("available")).toBool(), true);
        QCOMPARE(stBundled.value(QStringLiteral("bundled_available")).toBool(), true);

        // Missing bundled Wine throws localized error in both Chinese and English
        qputenv("EXEHARBOR_BUNDLED_WINE", temp.filePath(QStringLiteral("missing-bundled")).toUtf8());
        QCOMPARE(wineRuntimeStatus(paths).value(QStringLiteral("bundled_available")).toBool(), false);
        qputenv("EXEHARBOR_LANG", "zh_CN");
        try {
            useBundledWineRuntime(paths);
            QFAIL("Expected Error when bundled Wine is missing");
        } catch (const Error &e) {
            QVERIFY(QString::fromUtf8(e.what()).contains(QStringLiteral("自带的 Wine")));
        }
        qputenv("EXEHARBOR_LANG", "en_US");
        try {
            useBundledWineRuntime(paths);
            QFAIL("Expected Error when bundled Wine is missing");
        } catch (const Error &e) {
            const QString msg = QString::fromUtf8(e.what());
            QVERIFY(msg.contains(QStringLiteral("Bundled ExeHarbor Wine")));
            QVERIFY(!msg.contains(QRegularExpression(QStringLiteral("[\\x{4e00}-\\x{9fff}]"))));
        }

        // 2. Every failure code with a Chinese message in failure-taxonomy.json MUST have English message_en without CJK
        const QRegularExpression cjkRe(QStringLiteral("[\\x{4e00}-\\x{9fff}]"));
        const QJsonObject failures = failureTaxonomy().value(QStringLiteral("codes")).toObject();
        QVERIFY(failures.size() >= 80);
        int checkedWithMsg = 0;
        for (auto it = failures.constBegin(); it != failures.constEnd(); ++it) {
            const QString code = it.key();
            const QJsonObject item = it.value().toObject();
            if (!item.value(QStringLiteral("message")).toString().isEmpty()) {
                ++checkedWithMsg;
                const FailureInfo info = failureInfo(code);
                QVERIFY2(!info.messageEn.isEmpty(), qPrintable(QStringLiteral("Missing message_en for %1").arg(code)));
                QVERIFY2(!info.messageEn.contains(cjkRe), qPrintable(QStringLiteral("CJK in message_en for %1").arg(code)));
                qputenv("EXEHARBOR_LANG", "zh_CN");
                QCOMPARE(info.localizedMessage(), info.message);
                qputenv("EXEHARBOR_LANG", "en_US");
                QCOMPARE(info.localizedMessage(), info.messageEn);
            }
        }
        QVERIFY(checkedWithMsg >= 80);

        // 3. Language helper & replay gate summary bilingual check
        qputenv("EXEHARBOR_LANG", "zh_CN");
        QCOMPARE(uiLanguageCode(), QStringLiteral("zh-CN"));
        QVERIFY(isChineseUi());
        qputenv("EXEHARBOR_LANG", "en_US");
        QCOMPARE(uiLanguageCode(), QStringLiteral("en-US"));
        QVERIFY(!isChineseUi());

        const QJsonObject sampleGate{
            {"gate_passed", true},
            {"baseline_passed", 10}, {"baseline_total", 12}, {"baseline_authentic_passed", 10}, {"baseline_rules_version", 1},
            {"candidate_passed", 10}, {"candidate_total", 12}, {"candidate_authentic_passed", 10}, {"candidate_rules_version", 1},
            {"net_passed_delta", 0}
        };
        const QString gateEn = formatReplayGateSummary(sampleGate);
        QVERIFY(gateEn.contains(QStringLiteral("Regression Gate Result")));
        QVERIFY(!gateEn.contains(cjkRe));
    }

    void stopSingleRunningAppInSharedContainerLeavesSiblingAlive()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"), QByteArray("#!/bin/sh\necho wine-11.23\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);

        const auto restoreRuntime = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);

        const QString prefix = paths.root + QStringLiteral("/containers/shared-wow64/win10-x64");
        const QString alphaDir = prefix + QStringLiteral("/drive_c/Program Files/Alpha");
        const QString betaDir = prefix + QStringLiteral("/drive_c/Program Files/Beta");
        makeDirectory(alphaDir);
        makeDirectory(betaDir);
        makeDirectory(prefix + QStringLiteral("/drive_c/windows"));
        makeDirectory(prefix + QStringLiteral("/dosdevices"));
        const QString alphaExe = alphaDir + QStringLiteral("/alpha.exe");
        const QString betaExe = betaDir + QStringLiteral("/beta.exe");
        writeFile(alphaExe, minimalPe(811));
        writeFile(betaExe, minimalPe(812));
        writeFile(prefix + QStringLiteral("/system.reg"), QByteArray("WINE REGISTRY Version 2\n"));
        writeFile(prefix + QStringLiteral("/user.reg"), QByteArray("WINE REGISTRY Version 2\n"));

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.23','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('alpha-1','Alpha',?,?,?,?,'',1.0,'alpha.exe','gui',1)",
                     {sha256(alphaExe), cid, alphaDir, alphaExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('beta-2','Beta',?,?,?,?,'',1.0,'beta.exe','gui',1)",
                     {sha256(betaExe), cid, betaDir, betaExe});
        }

        // Spawn two real OS processes with WINEPREFIX=<prefix> and argv[0] matching real Wine /proc/<pid>/cmdline!
        QProcess procAlpha, procBeta;
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert(QStringLiteral("WINEPREFIX"), prefix);
        procAlpha.setProcessEnvironment(env);
        procBeta.setProcessEnvironment(env);
        const auto cleanupProcs = makeScopeGuard([&] {
            for (QProcess *p : {&procAlpha, &procBeta}) {
                if (p->state() != QProcess::NotRunning) {
                    p->kill();
                    p->waitForFinished(2000);
                }
            }
        });
        procAlpha.start(QStringLiteral("bash"), {QStringLiteral("-c"), QStringLiteral(R"(exec -a 'C:\Program Files\Alpha\alpha.exe' sleep 30)")});
        procBeta.start(QStringLiteral("bash"), {QStringLiteral("-c"), QStringLiteral(R"(exec -a 'C:\Program Files\Beta\beta.exe' sleep 30)")});
        QVERIFY(procAlpha.waitForStarted(3000));
        QVERIFY(procBeta.waitForStarted(3000));

        Lifecycle lifecycle(paths);
        auto findAppRow = [&](const QString &id) -> QJsonObject {
            for (const auto &item : lifecycle.list(true)) {
                const auto obj = item.toObject();
                if (value(obj, "appid") == id)
                    return obj;
            }
            return {};
        };

        // Wait briefly for bash -> exec sleep to replace argv[0] in /proc/<pid>/cmdline
        QTRY_VERIFY_WITH_TIMEOUT(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool()
                                 && findAppRow(QStringLiteral("beta-2"))["app_running"].toBool(), 4000);

        // Close ONLY alpha-1 -> alpha terminates, beta MUST stay alive!
        const QJsonObject stopRes = lifecycle.manage(QStringLiteral("stop-app"), QStringLiteral("alpha-1"));
        QVERIFY(stopRes["stopped"].toInt() >= 1);
        QCOMPARE(stopRes["app_running"].toBool(), false);
        QCOMPARE(stopRes["already_stopped"].toBool(), false);
        QVERIFY(procAlpha.waitForFinished(3000));
        QCOMPARE(procBeta.state(), QProcess::Running);

        QCOMPARE(findAppRow(QStringLiteral("alpha-1"))["app_running"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("beta-2"))["app_running"].toBool(), true);

        // Calling stop-app again on already-stopped alpha returns already_stopped=true cleanly
        const QJsonObject stopAgain = lifecycle.manage(QStringLiteral("stop-app"), QStringLiteral("alpha-1"));
        QCOMPARE(stopAgain["already_stopped"].toBool(), true);
        QCOMPARE(stopAgain["stopped"].toInt(), 0);
        QCOMPARE(procBeta.state(), QProcess::Running);

        // Close beta-2 cleanly as well
        const QJsonObject stopBeta = lifecycle.manage(QStringLiteral("stop-app"), QStringLiteral("beta-2"));
        QVERIFY(stopBeta["stopped"].toInt() >= 1);
        QCOMPARE(stopBeta["app_running"].toBool(), false);
        QVERIFY(procBeta.waitForFinished(3000));
    }

    void sameFileFastPathAndPreviousFailureRetrySemantics()
    {
        const QByteArray prevLang = qgetenv("EXEHARBOR_LANG");
        const QByteArray prevRea = qgetenv("EXE_MANAGER_REA");
        const auto restoreEnv = makeScopeGuard([&] {
            if (prevLang.isEmpty()) qunsetenv("EXEHARBOR_LANG");
            else qputenv("EXEHARBOR_LANG", prevLang);
            if (prevRea.isEmpty()) qunsetenv("EXE_MANAGER_REA");
            else qputenv("EXE_MANAGER_REA", prevRea);
        });
        // Disable REA completely to prove exact-same-file failure/success skips file analysis!
        qputenv("EXE_MANAGER_REA", "/nonexistent/rea");

        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString sampleExe = temp.filePath(QStringLiteral("sample-setup.exe"));
        writeFile(sampleExe, minimalPe(822));
        const QString sha = sha256(sampleExe);

        // 1. Seed a failed attempt for sample-setup.exe (no plans row yet!)
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            AttemptRecord rec;
            rec.taskId = QStringLiteral("task-fail-1");
            rec.source = QStringLiteral("cli");
            rec.sha256 = sha;
            rec.stage = QStringLiteral("trial");
            rec.outcome = QStringLiteral("failed");
            rec.failureCode = QStringLiteral("launch_window_timeout");
            rec.startedAt = 100.0;
            rec.finishedAt = 110.0;
            QVERIFY(recordAttempt(db, rec) > 0);

            qputenv("EXEHARBOR_LANG", "zh_CN");
            const auto failZh = latestFileFailure(db, sha);
            QCOMPARE(failZh["found"].toBool(), true);
            QCOMPARE(value(failZh, "reason"), QStringLiteral("launch_window_timeout"));
            QVERIFY(!value(failZh, "message").isEmpty());

            qputenv("EXEHARBOR_LANG", "en_US");
            const auto failEn = latestFileFailure(db, sha);
            QCOMPARE(failEn["found"].toBool(), true);
            QVERIFY(!value(failEn, "message").isEmpty());
            QVERIFY(!value(failEn, "message").contains(QRegularExpression(QStringLiteral("[\\x{4e00}-\\x{9fff}]"))));
        }

        // 2. Lifecycle::prepare() detects prior failure, skips analysis & trial, and exposes previous_failure!
        Lifecycle lifecycle(paths);
        const QJsonObject prepFail = lifecycle.prepare(sampleExe);
        QCOMPARE(prepFail["skip_analysis"].toBool(), true);
        QCOMPARE(prepFail["skip_trial"].toBool(), true);
        QCOMPARE(prepFail["previous_failure"].toObject()["found"].toBool(), true);
        QCOMPARE(value(prepFail["previous_failure"].toObject(), "reason"), QStringLiteral("launch_window_timeout"));

        // With forceRetry=true, prepare clears previous_failure so user retry proceeds cleanly!
        PrepareOptions retryOpts;
        retryOpts.forceRetry = true;
        retryOpts.noRea = true;
        const QJsonObject prepRetry = lifecycle.prepare(sampleExe, retryOpts);
        QVERIFY(!prepRetry["previous_failure"].toObject()["found"].toBool());

        // 3. AI task-stream early failure prompt: right after fingerprint, skips LLM/analyze/trial and emits retry!
        {
            QBuffer inBuf, outBuf;
            const QJsonObject startFrame{
                {"schema_version", 1},
                {"type", "start"},
                {"operation", "install"},
                {"payload", QJsonObject{
                    {"file", sampleExe},
                    {"model", QJsonObject{{"provider", "ollama"}, {"model", "qwen2.5:7b"}}},
                    {"ui_language", "en-US"}
                }}
            };
            // EOF after start cancels cleanly once input_required(retry) awaits user decision.
            inBuf.setData(QJsonDocument(startFrame).toJson(QJsonDocument::Compact) + '\n');
            QVERIFY(inBuf.open(QIODevice::ReadOnly));
            QVERIFY(outBuf.open(QIODevice::WriteOnly));

            const int rc = runTaskStream(paths, inBuf, outBuf);
            QCOMPARE(rc, 0);

            bool sawEarlyRetry = false;
            bool sawAnalyzeOrTrial = false;
            bool sawCancelled = false;
            for (const QByteArray &line : outBuf.data().split('\n')) {
                if (line.trimmed().isEmpty())
                    continue;
                const QJsonObject ev = QJsonDocument::fromJson(line).object();
                const QString evType = value(ev, "type");
                const QString evStage = value(ev, "stage");
                if (evType == QStringLiteral("input_required") && evStage == QStringLiteral("retry")
                        && ev["payload"].toObject()["early_skip"].toBool()) {
                    sawEarlyRetry = true;
                }
                if (evStage == QStringLiteral("analyze") || evStage == QStringLiteral("trial")
                        || evStage == QStringLiteral("review_dependencies")) {
                    sawAnalyzeOrTrial = true;
                }
                if (evType == QStringLiteral("result") && value(ev["payload"].toObject(), "status") == QStringLiteral("cancelled")) {
                    sawCancelled = true;
                }
            }
            QVERIFY(sawEarlyRetry);
            QVERIFY(!sawAnalyzeOrTrial);
            QVERIFY(sawCancelled);
        }

        // 4. Newer verified success supersedes previous failure -> skips analysis & trial cleanly with NO previous_failure!
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO verified_installations(sha256,environment,win_version,result_json,verified_entry,app_type,has_main_window,created_at) "
                     "VALUES(?,'env-1','win10','{\"formal_launch_verified\":true,\"mode\":\"main\"}','drive_c/App/app.exe','gui',1,200.0)",
                     {sha});
            QVERIFY(latestFileFailure(db, sha).isEmpty());
        }
        const QJsonObject prepPass = lifecycle.prepare(sampleExe);
        QVERIFY(!prepPass["previous_failure"].toObject()["found"].toBool());
        QCOMPARE(prepPass["skip_analysis"].toBool(), true);
        QCOMPARE(prepPass["skip_trial"].toBool(), true);
        QCOMPARE(prepPass["plan"].toObject()["verified_cache_hit"].toBool(), true);
    }

    void sendToDesktopAndServiceContainerAutostart()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString fakeDesktop = temp.filePath(QStringLiteral("Desktop"));
        const QString fakeDataHome = temp.filePath(QStringLiteral("xdg-data"));
        makeDirectory(fakeDesktop);
        makeDirectory(fakeDataHome);
        const QByteArray prevDesktopDir = qgetenv("XDG_DESKTOP_DIR");
        const QByteArray prevDataHome = qgetenv("XDG_DATA_HOME");
        const auto restoreXdg = makeScopeGuard([&] {
            if (prevDesktopDir.isEmpty()) qunsetenv("XDG_DESKTOP_DIR");
            else qputenv("XDG_DESKTOP_DIR", prevDesktopDir);
            if (prevDataHome.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", prevDataHome);
        });
        qputenv("XDG_DESKTOP_DIR", fakeDesktop.toUtf8());
        qputenv("XDG_DATA_HOME", fakeDataHome.toUtf8());

        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        const QString wineLog = temp.filePath(QStringLiteral("wine-launches.log"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"),
                  QStringLiteral("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo wine-11.23; exit 0; fi\n"
                                 "printf '%s\\n' \"$*\" >> '%1'\nexit 0\n").arg(wineLog).toUtf8(), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);

        const auto restoreRuntime = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);

        const QString prefix = paths.root + QStringLiteral("/containers/shared-wow64/win10-x64");
        const QString guiDir = prefix + QStringLiteral("/drive_c/Program Files/DesktopApp");
        const QString svcDir = prefix + QStringLiteral("/drive_c/Program Files/BgService");
        makeDirectory(guiDir);
        makeDirectory(svcDir);
        makeDirectory(prefix + QStringLiteral("/dosdevices"));
        const QString guiExe = guiDir + QStringLiteral("/app.exe");
        const QString svcExe = svcDir + QStringLiteral("/svc.exe");
        writeFile(guiExe, minimalPe(831));
        writeFile(svcExe, minimalPe(832));
        writeFile(prefix + QStringLiteral("/system.reg"), QByteArray("WINE REGISTRY Version 2\n"));
        writeFile(prefix + QStringLiteral("/user.reg"), QByteArray("WINE REGISTRY Version 2\n"));

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            QVERIFY(schemaVersion(db) >= 7);
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.23','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('gui-1','Desktop App',?,?,?,?,'',1.0,'app.exe','gui',1)",
                     {sha256(guiExe), cid, guiDir, guiExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('svc-1','Background Service',?,?,?,?,'',1.0,'svc.exe','service',0)",
                     {sha256(svcExe), cid, svcDir, svcExe});
        }

        Lifecycle lifecycle(paths);
        auto findAppRow = [&](const QString &id) -> QJsonObject {
            for (const auto &item : lifecycle.list(true)) {
                const auto obj = item.toObject();
                if (value(obj, "appid") == id)
                    return obj;
            }
            return {};
        };

        // 1. Send desktop icon for desktop app works; service app is rejected
        QCOMPARE(findAppRow(QStringLiteral("gui-1"))["desktop_shortcut_exists"].toBool(), false);
        const QJsonObject sent = lifecycle.manage(QStringLiteral("send-to-desktop"), QStringLiteral("gui-1"));
        const QString desktopPath = value(sent, "desktop_path");
        QVERIFY(!desktopPath.isEmpty());
        QVERIFY(QFileInfo(desktopPath).isFile());
        QVERIFY(QFileInfo(desktopPath).isExecutable());
        QVERIFY(readFile(desktopPath).contains("X-EXE-Manager-AppId=gui-1"));
        QCOMPARE(findAppRow(QStringLiteral("gui-1"))["desktop_shortcut_exists"].toBool(), true);
        QVERIFY_EXCEPTION_THROWN(lifecycle.manage(QStringLiteral("send-to-desktop"), QStringLiteral("svc-1")), Error);

        // 2. Service container autostart toggle: rejected on GUI app, toggles cleanly on service app
        QVERIFY_EXCEPTION_THROWN(lifecycle.manage(QStringLiteral("set-autostart"), QStringLiteral("gui-1"), true), Error);
        QCOMPARE(findAppRow(QStringLiteral("svc-1"))["autostart_with_container"].toBool(), false);

        const QJsonObject enabledRes = lifecycle.manage(QStringLiteral("set-autostart"), QStringLiteral("svc-1"), true);
        QCOMPARE(enabledRes["autostart_with_container"].toBool(), true);
        QCOMPARE(findAppRow(QStringLiteral("svc-1"))["autostart_with_container"].toBool(), true);

        // Launching gui-1 in the same container MUST auto-start svc-1 alongside gui-1!
        QFile::remove(wineLog);
        lifecycle.manage(QStringLiteral("run"), QStringLiteral("gui-1"), true);
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo(wineLog).isFile() && readFile(wineLog).contains("svc.exe")
                                 && readFile(wineLog).contains("app.exe"), 4000);

        // Disabling autostart stops launching svc-1 when container starts!
        const QJsonObject disabledRes = lifecycle.manage(QStringLiteral("set-autostart"), QStringLiteral("svc-1"), false);
        QCOMPARE(disabledRes["autostart_with_container"].toBool(), false);
        QCOMPARE(findAppRow(QStringLiteral("svc-1"))["autostart_with_container"].toBool(), false);

        QFile::remove(wineLog);
        lifecycle.manage(QStringLiteral("run"), QStringLiteral("gui-1"), true);
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo(wineLog).isFile() && readFile(wineLog).contains("app.exe"), 4000);
        QTest::qWait(200);
        QVERIFY(!readFile(wineLog).contains("svc.exe"));
    }

    void phase4DeclarativeTrialRulesValidationAndEvaluator()
    {
        // 1. Embedded trial-rules.json must validate cleanly with zero errors
        const auto &embedded = embeddedTrialRules();
        const auto valid = validateTrialRules(embedded, allowedRuntimes());
        QVERIFY2(valid.ok, qPrintable(valid.errors.join(QStringLiteral("; "))));
        QVERIFY(trialRulesRevision() >= 1);

        // 2. Predicate AST operators + macros + bounded depth protection
        const QJsonObject facts{
            {QStringLiteral("reason"), QStringLiteral("blank_window")},
            {QStringLiteral("framework"), QStringLiteral("WebView2/Tauri")},
            {QStringLiteral("exit_code"), 1603},
            {QStringLiteral("verbs"), QJsonArray{QStringLiteral("vcrun2022"), QStringLiteral("corefonts")}},
            {QStringLiteral("flag"), true},
            {QStringLiteral("empty_str"), QString()}
        };
        const QJsonObject macros{
            {QStringLiteral("is_blank"), QJsonObject{{QStringLiteral("field"), QStringLiteral("reason")}, {QStringLiteral("eq"), QStringLiteral("blank_window")}}}
        };
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("ref"), QStringLiteral("is_blank")}}, facts, macros));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("reason")}, {QStringLiteral("neq"), QStringLiteral("other")}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("exit_code")}, {QStringLiteral("in"), QJsonArray{67, 1603}}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("exit_code")}, {QStringLiteral("not_in"), QJsonArray{0, 1}}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("verbs")}, {QStringLiteral("contains"), QStringLiteral("vcrun2022")}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("verbs")}, {QStringLiteral("not_contains"), QStringLiteral("wine-mono")}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("framework")}, {QStringLiteral("contains_ci"), QStringLiteral("tauri")}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("flag")}, {QStringLiteral("truthy"), true}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("field"), QStringLiteral("empty_str")}, {QStringLiteral("falsy"), true}}, facts));
        QVERIFY(evaluateRulePredicate(QJsonObject{{QStringLiteral("not"), QJsonObject{{QStringLiteral("field"), QStringLiteral("reason")}, {QStringLiteral("eq"), QStringLiteral("ok")}}}}, facts));

        // Excessive AST depth (>16) safely evaluates to false without crashing
        QJsonObject deep{{QStringLiteral("field"), QStringLiteral("flag")}, {QStringLiteral("truthy"), true}};
        for (int i = 0; i < 20; ++i)
            deep = QJsonObject{{QStringLiteral("all"), QJsonArray{deep}}};
        QVERIFY(!evaluateRulePredicate(deep, facts));

        // 3. Validation rejects bad schema, cyclic macros, unknown ops, duplicate IDs, and unwhitelisted recipes
        {
            auto badSchema = embedded;
            badSchema["schema_version"] = 999;
            QVERIFY(!validateTrialRules(badSchema, allowedRuntimes()).ok);
        }
        {
            auto cyclic = embedded;
            auto m = cyclic["macros"].toObject();
            m["loop_a"] = QJsonObject{{QStringLiteral("ref"), QStringLiteral("loop_b")}};
            m["loop_b"] = QJsonObject{{QStringLiteral("ref"), QStringLiteral("loop_a")}};
            cyclic["macros"] = m;
            const auto v = validateTrialRules(cyclic, allowedRuntimes());
            QVERIFY(!v.ok);
            QVERIFY(v.errors.join(QLatin1Char('\n')).contains(QStringLiteral("cyclic")));
        }
        {
            auto badRecipe = embedded;
            auto rr = badRecipe["recipe_rules"].toArray();
            rr.append(QJsonObject{
                {QStringLiteral("id"), QStringLiteral("evil_recipe")},
                {QStringLiteral("priority"), 999},
                {QStringLiteral("summary"), QStringLiteral("Invalid")},
                {QStringLiteral("when"), QJsonObject{{QStringLiteral("field"), QStringLiteral("reason")}, {QStringLiteral("eq"), QStringLiteral("blank_window")}}},
                {QStringLiteral("recipe"), QJsonObject{{QStringLiteral("env_vars"), QJsonObject{{QStringLiteral("LD_PRELOAD"), QStringLiteral("/tmp/evil.so")}}}}}
            });
            badRecipe["recipe_rules"] = rr;
            QVERIFY(!validateTrialRules(badRecipe, allowedRuntimes()).ok);
        }
        {
            auto dupId = embedded;
            auto ar = dupId["action_rules"].toArray();
            ar.append(ar.first());
            dupId["action_rules"] = ar;
            const auto v = validateTrialRules(dupId, allowedRuntimes());
            QVERIFY(!v.ok);
            QVERIFY(v.errors.join(QLatin1Char('\n')).contains(QStringLiteral("duplicate")));
        }

        // 4. Custom priority override works deterministically without touching C++ code
        auto custom = embedded;
        auto rr = custom["recipe_rules"].toArray();
        for (int i = 0; i < rr.size(); ++i) {
            auto obj = rr.at(i).toObject();
            if (value(obj, "id") == QStringLiteral("generic_virtual_desktop_gdi")) {
                obj["priority"] = 1; // Promote above generic_software_renderer (70)
                rr[i] = obj;
            }
        }
        custom["recipe_rules"] = rr;
        const auto cands = evaluateRecipeRules(custom, QStringLiteral("Win32/C++"), QStringLiteral("blank_window"),
                                               QJsonObject{}, QStringLiteral("win10"), {});
        QVERIFY(!cands.isEmpty());
        QCOMPARE(value(cands.first().toObject(), "id"), QStringLiteral("generic_virtual_desktop_gdi"));
    }

    void abortedSilentNsisCanHandOffWhenRecipeIsNotSafeLocally()
    {
        TrialActionInput in;
        in.reason = QStringLiteral("installer_failed");
        in.plan = QJsonObject{{"installer", "nsis"}, {"kind", "installer"}, {"win_version", "win10"}};
        in.canReinstall = true;
        in.canAttemptMore = true;
        for (const int code : {2, 118, 17}) {
            in.evidence = QJsonObject{{"exit_code", code}};
            const auto decision = selectTrialActions(in);
            QCOMPARE(decision.actions.first().toString(), QStringLiteral("apply_recipe"));
            QVERIFY(decision.localFallbackRecipe.isEmpty());
            if (code == 17) {
                QVERIFY(!decision.offerWizard);
                QVERIFY(decision.localFallbackAction.isEmpty());
            } else {
                QVERIFY(decision.offerWizard && decision.actions.contains("open_interactive"));
                QCOMPARE(decision.localFallbackAction, QStringLiteral("open_interactive"));
                QVERIFY(decision.matchedRuleIds.contains(QStringLiteral("fb_aborted_nsis_wizard")));
            }
        }
    }

    void phase4MigratedRetryChainAndSlimmedPromptParity()
    {
        // 1. Early-stop wine_code
        {
            TrialActionInput in;
            in.reason = QStringLiteral("wine_unimplemented_api");
            const auto dec = selectTrialActions(in);
            QVERIFY(dec.earlyStop);
            QCOMPARE(dec.earlyAction, QStringLiteral("stop_trial"));
            QCOMPARE(dec.failureOwner, QStringLiteral("wine_code"));
            QCOMPARE(dec.localFallbackAction, QStringLiteral("stop_trial"));
            QVERIFY(dec.matchedRuleIds.contains(QStringLiteral("early_wine_code")));
        }
        // 2. Early-stop user_configuration
        {
            TrialActionInput in;
            in.reason = QStringLiteral("startup_account_login_required");
            const auto dec = selectTrialActions(in);
            QVERIFY(dec.earlyStop);
            QCOMPARE(dec.earlyAction, QStringLiteral("await_user_configuration"));
            QCOMPARE(dec.failureOwner, QStringLiteral("user_configuration"));
            QVERIFY(dec.matchedRuleIds.contains(QStringLiteral("early_user_configuration")));
        }
        // 3. Wine Mono satisfying MSI .NET 4.0 omits stop_trial
        {
            TrialActionInput in;
            in.reason = QStringLiteral("installer_msi_framework_required");
            in.plan = QJsonObject{{QStringLiteral("win_version"), QStringLiteral("win10")}, {QStringLiteral("installer"), QStringLiteral("msi")}};
            in.evidence = QJsonObject{{QStringLiteral("installer_log_evidence"), QJsonObject{{QStringLiteral("framework_version"), QStringLiteral("4.0")}}}};
            in.cachedWineMonoAvailable = true;
            in.canReinstall = true;
            const auto dec = selectTrialActions(in);
            QVERIFY(!dec.earlyStop);
            QVERIFY(dec.offlineMono);
            QVERIFY(dec.canSatisfyAssemblySupport);
            QCOMPARE(dec.failureOwner, QStringLiteral("container_dependency"));
            QVERIFY(dec.actions.contains(QStringLiteral("retry_cached_mono")));
            QVERIFY(!dec.actions.contains(QStringLiteral("stop_trial")));
            QCOMPARE(dec.localFallbackAction, QStringLiteral("retry_cached_mono"));
        }
        // 4. Aborted NSIS (exit 2) on win7 triggers nsisWin10First + confirmed local fallback
        {
            TrialActionInput in;
            in.reason = QStringLiteral("installer_failed");
            in.plan = QJsonObject{{QStringLiteral("installer"), QStringLiteral("nsis")},
                                  {QStringLiteral("kind"), QStringLiteral("installer")},
                                  {QStringLiteral("win_version"), QStringLiteral("win7")}};
            in.evidence = QJsonObject{{QStringLiteral("exit_code"), 2}};
            in.canReinstall = true;
            in.canAttemptMore = false; // isolate retry_win10 as first action
            const auto dec = selectTrialActions(in);
            QVERIFY(dec.nsisWin10First);
            QVERIFY(dec.offerWizard);
            QCOMPARE(dec.actions.first().toString(), QStringLiteral("retry_win10"));
            QVERIFY(dec.actions.contains(QStringLiteral("open_interactive")));
            QCOMPARE(dec.localFallbackAction, QStringLiteral("retry_win10"));
            QVERIFY(dec.matchedRuleIds.contains(QStringLiteral("act_retry_win10_aborted_modern")));
            QVERIFY(dec.matchedRuleIds.contains(QStringLiteral("fb_confirmed_win10")));
        }
        // 5. Snapshot-safe launch-only recipe fallback vs reinstall recipe
        {
            TrialActionInput in;
            in.reason = QStringLiteral("blank_window");
            in.plan = QJsonObject{{QStringLiteral("framework"), QStringLiteral("Electron/CEF")},
                                  {QStringLiteral("win_version"), QStringLiteral("win10")}};
            in.snapshotReady = true;
            in.canAttemptMore = true;
            const auto dec = selectTrialActions(in);
            QCOMPARE(dec.actions.first().toString(), QStringLiteral("apply_recipe"));
            QCOMPARE(dec.localFallbackAction, QStringLiteral("apply_recipe"));
            QCOMPARE(dec.localFallbackRecipeId, QStringLiteral("electron_software_nosandbox"));
            QVERIFY(!dec.localFallbackRecipe.isEmpty());
        }
        // 6. Confirm window title & retry_x64 rules
        {
            TrialActionInput in;
            in.reason = QStringLiteral("window_title_mismatch");
            in.acceptanceTarget = QStringLiteral("named_window");
            in.titles = QJsonArray{QStringLiteral("Sign In")};
            in.canReinstall = true;
            const auto dec = selectTrialActions(in);
            QVERIFY(dec.actions.contains(QStringLiteral("confirm_window_title")));
        }
        {
            TrialActionInput in;
            in.reason = QStringLiteral("no_program_entry");
            in.plan = QJsonObject{{QStringLiteral("arch"), QStringLiteral("x86")}, {QStringLiteral("win_version"), QStringLiteral("win10")}};
            in.canReinstall = true;
            in.canTryX64 = true;
            in.wineWow64 = false;
            const auto dec = selectTrialActions(in);
            QVERIFY(dec.actions.contains(QStringLiteral("retry_x64")));
        }
        // 7. Slimmed AI prompt retains protocol/safety invariants while dropping hardcoded prose rules
        const QString prompt = QString::fromUtf8(readFile(QStringLiteral(":/exeharbor/prompts/installer-system.en.txt")));
        QVERIFY(prompt.size() > 800 && prompt.size() < 4096);
        QVERIFY(prompt.contains(QStringLiteral("trial-rules.json")));
        QVERIFY(prompt.contains(QStringLiteral("matched_rules")));
        QVERIFY(prompt.contains(QStringLiteral("allowed_actions")));
        QVERIFY(prompt.contains(QStringLiteral("candidate_recipes")));
        QVERIFY(prompt.contains(QStringLiteral("wine_code")));
    }

    void phase4AttemptsDrivenRecipeRankingAndLiveWiring()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));

        // Extract the two WebView2 candidate recipes so fingerprints match production rules exactly
        const auto baseCands = suggestFrameworkRecipes(QStringLiteral("WebView2/Tauri"), QStringLiteral("blank_window"),
                                                       QJsonObject{}, QStringLiteral("win10"), {});
        QVERIFY(baseCands.size() >= 2);
        const QJsonObject firstRecipe = baseCands.at(0).toObject().value(QStringLiteral("recipe")).toObject();
        const QJsonObject secondRecipe = baseCands.at(1).toObject().value(QStringLiteral("recipe")).toObject();
        QCOMPARE(value(baseCands.at(0).toObject(), "id"), QStringLiteral("webview2_software_nosandbox"));
        QCOMPARE(value(baseCands.at(1).toObject(), "id"), QStringLiteral("webview2_inprocess_virtual_desktop"));

        // Cold start: empty attempts DB preserves exact static priority order
        const auto coldStats = queryRecipeEffectiveness(db, QStringLiteral("blank_window"),
                                                        QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"),
                                                        QStringLiteral("wine-11.23"));
        QVERIFY(coldStats.isEmpty());

        auto logRow = [&](const QString &taskId, const QString &sha, int attemptNo,
                          const QString &installer, const QString &framework, const QString &wineVer,
                          const QJsonObject &recipe, const QString &outcome, const QString &code) {
            AttemptRecord r;
            r.taskId = taskId;
            r.source = QStringLiteral("task_stream");
            r.sha256 = sha;
            r.stage = QStringLiteral("trial");
            r.attempt = attemptNo;
            r.wineVersion = wineVer;
            r.winVersion = QStringLiteral("win10");
            r.arch = QStringLiteral("x64");
            r.installer = installer;
            r.framework = framework;
            r.recipe = recipe;
            r.rulesVersion = RulesVersion;
            r.outcome = outcome;
            r.failureCode = code;
            QVERIFY(recordAttempt(db, r) > 0);
        };

        // 3 samples fail blank_window -> firstRecipe fails 0/3, secondRecipe passes 3/3 (Tier 1 match)
        for (int i = 1; i <= 3; ++i) {
            const QString sha = QString(64, QLatin1Char('0' + i));
            const QString tid = QStringLiteral("task-%1").arg(i);
            logRow(tid, sha, 1, QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"), QStringLiteral("wine-11.23"),
                   QJsonObject{}, QStringLiteral("failed"), QStringLiteral("blank_window"));
            logRow(tid, sha, 2, QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"), QStringLiteral("wine-11.23"),
                   firstRecipe, QStringLiteral("failed"), QStringLiteral("blank_window"));
            logRow(tid, sha, 3, QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"), QStringLiteral("wine-11.23"),
                   secondRecipe, QStringLiteral("passed"), QString());
        }
        // Corrupt recipe_json row must be ignored safely
        db.query("INSERT INTO attempts(task_id,source,sha256,stage,attempt,wine_version,installer,framework,recipe_json,outcome,failure_code,started_at,finished_at) "
                 "VALUES('task-1',?,'1111111111111111111111111111111111111111111111111111111111111111','trial',4,'wine-11.23','nsis','WebView2/Tauri','{not-json','passed','',1,2)",
                 {QStringLiteral("task_stream")});

        // A. Tier 1 exact match promotes secondRecipe to index 0 AND updates localFallbackRecipeId!
        const auto stats = queryRecipeEffectiveness(db, QStringLiteral("blank_window"),
                                                    QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri"),
                                                    QStringLiteral("wine-11.23"));
        QVERIFY(stats.size() >= 2);
        TrialActionInput in;
        in.reason = QStringLiteral("blank_window");
        in.plan = QJsonObject{{QStringLiteral("installer"), QStringLiteral("nsis")},
                              {QStringLiteral("framework"), QStringLiteral("WebView2/Tauri")},
                              {QStringLiteral("win_version"), QStringLiteral("win10")}};
        in.recipeStats = stats;
        in.snapshotReady = true;
        in.canAttemptMore = true;
        const auto dec = selectTrialActions(in);
        QVERIFY(dec.candidateRecipes.size() >= 2);
        const auto topCand = dec.candidateRecipes.at(0).toObject();
        QCOMPARE(value(topCand, "id"), QStringLiteral("webview2_inprocess_virtual_desktop"));
        QCOMPARE(topCand["historical_passed"].toInt(), 3);
        QCOMPARE(topCand["historical_failed"].toInt(), 0);
        QCOMPARE(topCand["historical_pass_rate"].toDouble(), 1.0);
        QCOMPARE(topCand["ranking_tier"].toInt(), 1);
        QCOMPARE(dec.localFallbackAction, QStringLiteral("apply_recipe"));
        QCOMPARE(dec.localFallbackRecipeId, QStringLiteral("webview2_inprocess_virtual_desktop"));
        // The proven-failing firstRecipe (0/3, score < 0.5) must rank BELOW untried neutral (0.5) recipes!
        QCOMPARE(value(dec.candidateRecipes.last().toObject(), "id"), QStringLiteral("webview2_software_nosandbox"));

        // B. Hierarchical Tier 2 fallback (different installer "inno", same framework "WebView2/Tauri")
        const auto tier2Stats = queryRecipeEffectiveness(db, QStringLiteral("blank_window"),
                                                         QStringLiteral("inno"), QStringLiteral("WebView2/Tauri"),
                                                         QStringLiteral("wine-11.23"));
        const auto tier2Ranked = suggestFrameworkRecipes(QStringLiteral("WebView2/Tauri"), QStringLiteral("blank_window"),
                                                         QJsonObject{}, QStringLiteral("win10"), {}, tier2Stats);
        QCOMPARE(value(tier2Ranked.first().toObject(), "id"), QStringLiteral("webview2_inprocess_virtual_desktop"));
        QCOMPARE(tier2Ranked.first().toObject()["ranking_tier"].toInt(), 2);

        // C. Wine version recency weighting: equal 1/1 wins favor the active Wine version
        const QString sOld(64, 'a');
        const QString sNew(64, 'b');
        const auto genericCands = suggestFrameworkRecipes(QStringLiteral("Win32/C++"), QStringLiteral("blank_window"),
                                                          QJsonObject{}, QStringLiteral("win10"), {});
        const QJsonObject gSoft = genericCands.at(0).toObject().value(QStringLiteral("recipe")).toObject();
        const QJsonObject gGdi = genericCands.at(1).toObject().value(QStringLiteral("recipe")).toObject();
        logRow(QStringLiteral("t-old"), sOld, 1, QStringLiteral("msi"), QStringLiteral("Win32/C++"), QStringLiteral("wine-10.0"),
               QJsonObject{}, QStringLiteral("failed"), QStringLiteral("blank_window"));
        logRow(QStringLiteral("t-old"), sOld, 2, QStringLiteral("msi"), QStringLiteral("Win32/C++"), QStringLiteral("wine-10.0"),
               gSoft, QStringLiteral("passed"), QString());
        logRow(QStringLiteral("t-new"), sNew, 1, QStringLiteral("msi"), QStringLiteral("Win32/C++"), QStringLiteral("wine-11.23"),
               QJsonObject{}, QStringLiteral("failed"), QStringLiteral("blank_window"));
        logRow(QStringLiteral("t-new"), sNew, 2, QStringLiteral("msi"), QStringLiteral("Win32/C++"), QStringLiteral("wine-11.23"),
               gGdi, QStringLiteral("passed"), QString());
        const auto wineStats = queryRecipeEffectiveness(db, QStringLiteral("blank_window"),
                                                        QStringLiteral("msi"), QStringLiteral("Win32/C++"),
                                                        QStringLiteral("wine-11.23"));
        QVERIFY(wineStats.value(recipeFingerprint(gGdi)).score > wineStats.value(recipeFingerprint(gSoft)).score);

        // D. Legacy v3 database without attempts table degrades cleanly to empty map
        Database legacyDb(temp.filePath(QStringLiteral("legacy.db")), QString());
        legacyDb.query("CREATE TABLE dummy(id INTEGER)");
        QVERIFY(queryRecipeEffectiveness(legacyDb, QStringLiteral("blank_window"),
                                         QStringLiteral("nsis"), QStringLiteral("WebView2/Tauri")).isEmpty());
    }

    void aiDialogueInfiniteNetworkRetryRecoversAndFailsFastOnAuthError()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.path());
        paths.ensure();
        const QString dummyExe = temp.filePath(QStringLiteral("retry-test.exe"));
        writeFile(dummyExe, minimalPe(0, 0x8664, true));

        // 1. Flaky mock Ollama server: 503 -> abrupt disconnect -> 429 -> truncated JSON -> 200 cancel!
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));
        int requestCount = 0;
        QObject::connect(&server, &QTcpServer::newConnection, [&] {
            while (auto *sock = server.nextPendingConnection()) {
                auto handled = std::make_shared<bool>(false);
                QObject::connect(sock, &QTcpSocket::readyRead, [sock, &requestCount, handled] {
                    sock->readAll();
                    if (*handled)
                        return;
                    *handled = true;
                    ++requestCount;
                    if (requestCount == 1) {
                        sock->write("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy");
                        sock->flush();
                        sock->disconnectFromHost();
                    } else if (requestCount == 2) {
                        // Simulate sudden network drop without sending HTTP response
                        sock->abort();
                    } else if (requestCount == 3) {
                        sock->write("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nrate");
                        sock->flush();
                        sock->disconnectFromHost();
                    } else if (requestCount == 4) {
                        sock->write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"broken\":");
                        sock->flush();
                        sock->disconnectFromHost();
                    } else {
                        const QByteArray body = "{\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"action\\\":\\\"cancel\\\"}\"}}";
                        sock->write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                    + QByteArray::number(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
                        sock->flush();
                        sock->disconnectFromHost();
                    }
                    sock->deleteLater();
                });
            }
        });

        struct EnvGuard {
            ~EnvGuard() {
                qunsetenv("EXEHARBOR_OLLAMA_PORT");
                qunsetenv("EXEHARBOR_AI_RETRY_BASE_MS");
                qunsetenv("EXEHARBOR_AI_MAX_RETRIES");
            }
        } envGuard;
        qputenv("EXEHARBOR_OLLAMA_PORT", QByteArray::number(server.serverPort()));
        qputenv("EXEHARBOR_AI_RETRY_BASE_MS", "15");
        qunsetenv("EXEHARBOR_AI_MAX_RETRIES"); // Unlimited!

        const QJsonObject startFrame{
            {"schema_version", 1}, {"type", "start"}, {"operation", "install"},
            {"payload", QJsonObject{
                {"file", dummyExe},
                {"model", QJsonObject{{"provider", "ollama"}, {"model", "test-model"}}},
            }}
        };
        QByteArray inBytes = compact(startFrame).toUtf8() + '\n';
        QBuffer inBuf(&inBytes);
        QVERIFY(inBuf.open(QIODevice::ReadOnly));
        QBuffer outBuf;
        QVERIFY(outBuf.open(QIODevice::WriteOnly));

        const int rc = runTaskStream(paths, inBuf, outBuf);
        QCOMPARE(rc, 0);
        QCOMPARE(requestCount, 5);

        int retryEventCount = 0;
        bool sawCancelledResult = false;
        for (const QByteArray &line : outBuf.data().split('\n')) {
            if (line.trimmed().isEmpty())
                continue;
            const auto ev = parseJson(line).toObject();
            if (ev["type"] == "progress" && ev["payload"].toObject()["status"] == "retrying_model")
                ++retryEventCount;
            if (ev["type"] == "result" && ev["payload"].toObject()["status"] == "cancelled")
                sawCancelledResult = true;
        }
        QVERIFY(retryEventCount >= 3);
        QVERIFY(sawCancelledResult);

        // 2. Permanent HTTP 401 auth failure must fail fast (1 request, 0 infinite retries)
        QTcpServer authServer;
        QVERIFY(authServer.listen(QHostAddress::LocalHost, 0));
        int authRequests = 0;
        QObject::connect(&authServer, &QTcpServer::newConnection, [&] {
            while (auto *sock = authServer.nextPendingConnection()) {
                QObject::connect(sock, &QTcpSocket::readyRead, [sock, &authRequests] {
                    sock->readAll();
                    ++authRequests;
                    sock->write("HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny");
                    sock->flush();
                    sock->disconnectFromHost();
                    sock->deleteLater();
                });
            }
        });
        qputenv("EXEHARBOR_OLLAMA_PORT", QByteArray::number(authServer.serverPort()));
        QBuffer inBuf2(&inBytes);
        QVERIFY(inBuf2.open(QIODevice::ReadOnly));
        QBuffer outBuf2;
        QVERIFY(outBuf2.open(QIODevice::WriteOnly));
        const int rc2 = runTaskStream(paths, inBuf2, outBuf2);
        QCOMPARE(rc2, 1);
        QCOMPARE(authRequests, 1);
    }

    void wineSelfHealConfigValidationAndSafetyGuards()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.path());
        paths.ensure();

        // 1. Default status is disabled
        const auto initial = wineSelfHealStatus(paths);
        QCOMPARE(initial["enabled"].toBool(), false);
        QCOMPARE(initial["ready"].toBool(), false);

        // 2. Enabling without valid Wine source tree is rejected
        QVERIFY_EXCEPTION_THROWN(saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "local"}, {"source_dir", temp.filePath("missing-wine")}
        }), Error);

        // 3. Create minimal valid Wine source layout -> inspect & save succeed
        const QString fakeWineSrc = temp.filePath(QStringLiteral("wine-11.23-src"));
        makeDirectory(fakeWineSrc + QStringLiteral("/dlls/ole32"));
        makeDirectory(fakeWineSrc + QStringLiteral("/server"));
        writeFile(fakeWineSrc + QStringLiteral("/configure"), "#!/bin/sh\nexit 0\n");
        writeFile(fakeWineSrc + QStringLiteral("/VERSION"), "Wine version 11.23\n");
        writeFile(fakeWineSrc + QStringLiteral("/dlls/ole32/ole2.c"),
                  "HRESULT WINAPI RevokeDragDrop(HWND hwnd)\n{\n  return S_OK;\n}\n");

        const auto inspected = inspectWineSourceTree(fakeWineSrc);
        QCOMPARE(inspected["valid"].toBool(), true);
        QCOMPARE(value(inspected, "version"), QStringLiteral("Wine version 11.23"));

        const auto savedLocal = saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "local"}, {"source_dir", fakeWineSrc}, {"max_iterations", 5}
        });
        QCOMPARE(savedLocal["enabled"].toBool(), true);
        QCOMPARE(savedLocal["source"].toObject()["valid"].toBool(), true);
        QCOMPARE(savedLocal["config"].toObject()["max_iterations"].toInt(), 5);

        // 4. Remote server source mode configuration & URL/ref validation
        QVERIFY_EXCEPTION_THROWN(saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "remote"}, {"remote_url", "file:///etc/passwd"}
        }), Error);
        QVERIFY_EXCEPTION_THROWN(saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "remote"}, {"remote_url", "https://git.example.com/wine.git"},
            {"remote_ref", "../bad"}
        }), Error);
        const auto savedRemote = saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "remote"},
            {"remote_url", "https://git.example.com/wine.git"}, {"remote_ref", "wine-11.23"}
        });
        QCOMPARE(value(savedRemote["config"].toObject(), "source_mode"), QStringLiteral("remote"));
        QCOMPARE(value(savedRemote["config"].toObject(), "remote_url"), QStringLiteral("https://git.example.com/wine.git"));

        // 5. Patch path, WINEDEBUG channel, module inference, and eligibility guards
        QVERIFY(validateWinePatchPath(QStringLiteral("dlls/ole32/ole2.c")));
        QVERIFY(validateWinePatchPath(QStringLiteral("server/window.c")));
        QVERIFY(validateWinePatchPath(QStringLiteral("include/winuser.h")));
        QVERIFY(!validateWinePatchPath(QStringLiteral("../etc/passwd")));
        QVERIFY(!validateWinePatchPath(QStringLiteral("/etc/passwd")));
        QVERIFY(!validateWinePatchPath(QStringLiteral("configure")));
        QVERIFY(!validateWinePatchPath(QStringLiteral("dlls/ole32/Makefile.in")));
        QVERIFY(!validateWinePatchPath(QStringLiteral("tools/make_specfiles")));
        QVERIFY(!validateWinePatchPath(QStringLiteral(".git/config")));

        QVERIFY(validateWineDebugChannels(QStringLiteral("+ole,+seh")));
        QVERIFY(validateWineDebugChannels(QStringLiteral("+server,+virtual,+file,+wow64")));
        QVERIFY(validateWineDebugChannels(QStringLiteral("-all,trace+loaddll,warn+seh")));
        QVERIFY(!validateWineDebugChannels(QStringLiteral("+ole;rm -rf /")));
        QVERIFY(!validateWineDebugChannels(QStringLiteral("+unknown_evil_channel")));

        QCOMPARE(inferWineModulesFromPaths({QStringLiteral("dlls/ole32/ole2.c"), QStringLiteral("server/window.c")}),
                 (QStringList{QStringLiteral("dlls/ole32"), QStringLiteral("server")}));

        QVERIFY(isWineSelfHealEligibleFailure(QStringLiteral("wine_unimplemented_api"), QStringLiteral("wine_code")));
        QVERIFY(isWineSelfHealEligibleFailure(QStringLiteral("startup_access_violation"), QStringLiteral("unresolved")));
        QVERIFY(!isWineSelfHealEligibleFailure(QStringLiteral("startup_account_login_required"), QStringLiteral("user_configuration")));
        QVERIFY(!isWineSelfHealEligibleFailure(QStringLiteral("installer_host_application_required"), QStringLiteral("external_host")));
    }

    void wineSelfHealPreinstallLoopCompilesVerifiesLoginAndExportsPatch()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.path());
        paths.ensure();
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
        QCOMPARE(schemaVersion(db), managerSchemaVersion());
        QVERIFY(managerSchemaVersion() >= 8);

        const QString fakeWineSrc = temp.filePath(QStringLiteral("wine-src"));
        makeDirectory(fakeWineSrc + QStringLiteral("/dlls/ole32"));
        makeDirectory(fakeWineSrc + QStringLiteral("/server"));
        writeFile(fakeWineSrc + QStringLiteral("/configure"), "#!/bin/sh\nexit 0\n");
        writeFile(fakeWineSrc + QStringLiteral("/VERSION"), "Wine version 11.23\n");
        writeFile(fakeWineSrc + QStringLiteral("/dlls/ole32/ole2.c"),
                  "HRESULT WINAPI RevokeDragDrop(HWND hwnd)\n"
                  "{\n"
                  "  if (!IsWindow(hwnd)) return DRAGDROP_E_INVALIDHWND;\n"
                  "  drop_target = GetPropW(hwnd, prop_oledroptarget);\n"
                  "  if (drop_target) IDropTarget_Release(drop_target);\n"
                  "  return S_OK;\n"
                  "}\n");

        const QJsonObject fileSearch = toolSearchWineSource(fakeWineSrc, QStringLiteral("RevokeDragDrop"),
                                                            QStringLiteral("dlls/ole32/ole2.c"));
        QCOMPARE(fileSearch[QStringLiteral("ok")].toBool(), true);
        QCOMPARE(fileSearch[QStringLiteral("count")].toInt(), 1);
        QCOMPARE(fileSearch[QStringLiteral("matches")].toArray().first().toObject()[QStringLiteral("file")].toString(),
                 QStringLiteral("dlls/ole32/ole2.c"));

        const QString fakeSnap = temp.filePath(QStringLiteral("snap"));
        makeDirectory(fakeSnap + QStringLiteral("/prefix/drive_c/App"));
        writeFile(fakeSnap + QStringLiteral("/prefix/drive_c/App/v8_context_snapshot.bin"), QByteArray("SNAPDATA", 8));
        const QJsonObject snapFile = toolInspectSnapshotPath(fakeSnap, QStringLiteral("drive_c/App/v8_context_snapshot.bin"));
        QCOMPARE(snapFile[QStringLiteral("ok")].toBool(), true);
        QCOMPARE(snapFile[QStringLiteral("size")].toInt(), 8);
        QCOMPARE(snapFile[QStringLiteral("head_hex")].toString(), QStringLiteral("534e415044415441"));
        const QJsonObject snapTrav = toolInspectSnapshotPath(fakeSnap, QStringLiteral("../etc/passwd"));
        QCOMPARE(snapTrav[QStringLiteral("ok")].toBool(), false);

        saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "local"}, {"source_dir", fakeWineSrc}, {"max_iterations", 4}
        });

        WineSelfHealRequest req;
        req.taskId = QStringLiteral("taskselfheal0001");
        req.sha256 = QString(64, 'c');
        req.appName = QStringLiteral("ZosmaCowork");
        req.wineVersion = QStringLiteral("wine-11.23");
        req.acceptanceTarget = QStringLiteral("login");
        req.requireLogin = true;
        req.originalFailureCode = QStringLiteral("startup_access_violation");
        req.originalFailureOwner = QStringLiteral("wine_code");
        req.initialEvidence = QJsonObject{
            {"reason", "startup_access_violation"},
            {"fault_module", "ole32.dll"},
            {"fault_symbol", "RevokeDragDrop"},
            {"fault_offset", "0x3bf18"},
        };

        int modelTurn = 0;
        int buildRound = 0;
        int traceCalls = 0;
        bool sawSearchMatch = false;
        bool sawSourceRelease = false;
        bool sawCompileFeedback = false;
        bool sawOverlayOnVerify = false;
        QStringList progressSteps;

        WineSelfHealCallbacks cbs;
        cbs.askModel = [&](const QJsonArray &conv) -> QJsonObject {
            ++modelTurn;
            if (modelTurn == 1) {
                return QJsonObject{{"action", "wine_source_search"}, {"query", "RevokeDragDrop"}, {"subdir", "dlls/ole32"}};
            }
            if (modelTurn == 2) {
                const auto lastFeedback = parseJson(conv.last().toObject()["content"].toString().toUtf8()).toObject();
                sawSearchMatch = lastFeedback["result"].toObject()["count"].toInt() >= 1;
                return QJsonObject{{"action", "wine_source_read"}, {"file", "dlls/ole32/ole2.c"}, {"start_line", 1}, {"line_count", 20}};
            }
            if (modelTurn == 3) {
                const auto lastFeedback = parseJson(conv.last().toObject()["content"].toString().toUtf8()).toObject();
                sawSourceRelease = lastFeedback["result"].toObject()["content"].toString().contains(QStringLiteral("IDropTarget_Release"));
                return QJsonObject{{"action", "wine_trace_probe"}, {"channels", "+ole,+seh"}};
            }
            if (modelTurn == 4) {
                return QJsonObject{
                    {"action", "apply_and_verify_patch"},
                    {"summary", "Check process id in RevokeDragDrop (attempt 1 syntax error)"},
                    {"modules", QJsonArray{"dlls/ole32"}},
                    {"edits", QJsonArray{QJsonObject{
                        {"file", "dlls/ole32/ole2.c"},
                        {"target", "if (!IsWindow(hwnd)) return DRAGDROP_E_INVALIDHWND;"},
                        {"replacement", "if (!IsWindow(hwnd)) return DRAGDROP_E_INVALIDHWND; /* bad syntax */"},
                    }}},
                };
            }
            if (modelTurn == 5) {
                const auto lastFeedback = parseJson(conv.last().toObject()["content"].toString().toUtf8()).toObject();
                sawCompileFeedback = (value(lastFeedback["result"].toObject(), "phase") == QStringLiteral("compile"));
                return QJsonObject{
                    {"action", "apply_and_verify_patch"},
                    {"summary", "Check GetWindowThreadProcessId in RevokeDragDrop before IDropTarget_Release"},
                    {"modules", QJsonArray{"dlls/ole32"}},
                    {"edits", QJsonArray{QJsonObject{
                        {"file", "dlls/ole32/ole2.c"},
                        {"target", "if (!IsWindow(hwnd)) return DRAGDROP_E_INVALIDHWND;"},
                        {"replacement", "if (!IsWindow(hwnd)) return DRAGDROP_E_INVALIDHWND;\n  if (pid != GetCurrentProcessId()) return DRAGDROP_E_INVALIDHWND;"},
                    }}},
                };
            }
            return QJsonObject{{"action", "stop_self_heal"}, {"summary", "unexpected turn"}};
        };
        cbs.buildPatch = [&](const QString &, const QJsonArray &, const QStringList &mods, const QString &overlayDir) -> WineBuildResult {
            ++buildRound;
            WineBuildResult b;
            if (buildRound == 1) {
                b.ok = false;
                b.error = QStringLiteral("compile error");
                b.buildOutput = QStringLiteral("ole2.c:4: error: expected ';'");
                return b;
            }
            makeDirectory(overlayDir + QStringLiteral("/bin"));
            writeFile(overlayDir + QStringLiteral("/bin/wine"), "#!/bin/sh\nexit 0\n");
            b.ok = true;
            b.changedFiles = QStringList{QStringLiteral("dlls/ole32/ole2.c")};
            b.compiledModules = mods;
            b.diffText = QStringLiteral("diff --git a/dlls/ole32/ole2.c b/dlls/ole32/ole2.c\n"
                                        "--- a/dlls/ole32/ole2.c\n"
                                        "+++ b/dlls/ole32/ole2.c\n"
                                        "@@ -3,2 +3,3 @@\n"
                                        "   if (!IsWindow(hwnd)) return DRAGDROP_E_INVALIDHWND;\n"
                                        "+  if (pid != GetCurrentProcessId()) return DRAGDROP_E_INVALIDHWND;\n");
            b.overlayDir = overlayDir;
            return b;
        };
        cbs.runTrial = [&](const QString &overlayDir, const QString &extraDebug) -> QJsonObject {
            if (!extraDebug.isEmpty()) {
                ++traceCalls;
                return QJsonObject{{"status", "failed"}, {"reason", "startup_access_violation"},
                                   {"launch_log_tail", "0024:trace:ole:RevokeDragDrop (0x10098)"}};
            }
            sawOverlayOnVerify = !overlayDir.isEmpty();
            return QJsonObject{{"status", "ok"}, {"window_observed", true}, {"mode", "login"}, {"login_controls_verified", true}};
        };
        cbs.verifyReadiness = [&](const QJsonObject &report) -> QString {
            return report["mode"] == "login" && report["window_observed"] == true ? QString{} : QStringLiteral("login_not_ready");
        };
        cbs.onProgress = [&](const QString &step, const QString &, const QJsonObject &) {
            progressSteps.append(step);
        };

        const auto outcome = runPreinstallWineSelfHeal(paths, &db, req, cbs);
        QVERIFY(outcome.verified);
        QVERIFY(sawSearchMatch);
        QVERIFY(sawSourceRelease);
        QVERIFY(sawCompileFeedback);
        QVERIFY(sawOverlayOnVerify);
        QCOMPARE(outcome.iterations, 2);
        QCOMPARE(traceCalls, 1);
        QVERIFY(progressSteps.contains(QStringLiteral("wine_source_search")));
        QVERIFY(progressSteps.contains(QStringLiteral("wine_source_read")));
        QVERIFY(progressSteps.contains(QStringLiteral("wine_trace_probe")));
        QVERIFY(progressSteps.contains(QStringLiteral("compiling")));
        QVERIFY(progressSteps.contains(QStringLiteral("verifying")));
        QCOMPARE(value(outcome.patchRecord, "verified_target"), QStringLiteral("login_window"));
        QVERIFY(QFileInfo(value(outcome.patchRecord, "patch_path")).isFile());
        QVERIFY(QFileInfo(outcome.runtimeOverlayDir + QStringLiteral("/bin/wine")).isFile());

        // List persisted patches and export to user-chosen .patch file
        const auto patches = listWineSelfHealPatches(paths, req.sha256);
        QCOMPARE(patches.size(), 1);
        QCOMPARE(value(patches.first().toObject(), "app_name"), QStringLiteral("ZosmaCowork"));

        const QString userDest = temp.filePath(QStringLiteral("zosma-ole32-fix.patch"));
        const auto exported = exportWineSelfHealPatch(paths, req.taskId, userDest, false);
        QCOMPARE(value(exported, "path"), userDest);
        const QString exportedText = QString::fromUtf8(readFile(userDest, 64 * 1024));
        QVERIFY(exportedText.contains(QStringLiteral("# Verified Target: login_window")));
        QVERIFY(exportedText.contains(QStringLiteral("diff --git a/dlls/ole32/ole2.c b/dlls/ole32/ole2.c")));
        // Refuses overwrite without flag
        QVERIFY_EXCEPTION_THROWN(exportWineSelfHealPatch(paths, req.taskId, userDest, false), Error);
        // Succeeds with overwrite=true
        QVERIFY(!exportWineSelfHealPatch(paths, req.taskId, userDest, true).isEmpty());
    }

    void launchFailureResolvesLoadDllFaultOffsetAndWebView2LoaderDiagnostic()
    {
        const QByteArray oleCrashLog =
            "0134:trace:loaddll:build_module Loaded L\"C:\\\\windows\\\\system32\\\\kernelbase.dll\" at 00006FE644000000: builtin\n"
            "0134:trace:loaddll:build_module Loaded L\"C:\\\\windows\\\\system32\\\\ole32.dll\" at 00006FE645C50000: builtin\n"
            "0134:trace:loaddll:build_module Loaded L\"C:\\\\windows\\\\system32\\\\user32.dll\" at 00006FE646100000: builtin\n"
            "wine: Unhandled page fault on read access to 00005F1C00C72E80 at address 00006FE645C8BF18 (thread 02a0), starting debugger...\n";
        const auto crash = launchFailure(oleCrashLog, QString{}, QString{});
        QCOMPARE(value(crash, "reason"), QStringLiteral("startup_access_violation"));
        QCOMPARE(value(crash, "fault_module"), QStringLiteral("ole32.dll"));
        QCOMPARE(value(crash, "fault_offset"), QStringLiteral("0x3bf18"));
        QCOMPARE(value(crash, "fault_module_kind"), QStringLiteral("builtin"));

        const QByteArray wv2MissingLog =
            "0164:warn:seh:dispatch_exception \"WebView2: Failed to find an installed WebView2 runtime or non-stable Microsoft Edge installation.\"\n";
        const auto wv2 = launchFailure(wv2MissingLog, QString{}, QString{});
        QCOMPARE(value(wv2, "reason"), QStringLiteral("webview2_runtime_candidate"));

        // Optional live Wine 11.23 incremental build verification when wine source/build env vars are set.
        const QString liveSrc = qEnvironmentVariable("EXEHARBOR_TEST_LIVE_WINE_SRC");
        const QString liveBuild = qEnvironmentVariable("EXEHARBOR_TEST_LIVE_WINE_BUILD");
        if (!liveSrc.isEmpty() && !liveBuild.isEmpty() && QFileInfo(liveSrc + QStringLiteral("/configure")).isFile()
                && QFileInfo(liveBuild + QStringLiteral("/Makefile")).isFile()) {
            QTemporaryDir temp;
            QVERIFY(temp.isValid());
            Paths paths;
            paths.root = temp.filePath(QStringLiteral("root"));
            paths.config = temp.filePath(QStringLiteral("config"));
            paths.cache = temp.filePath(QStringLiteral("cache"));
            paths.ensure();
            loadWineRuntime(paths);
            QVERIFY(!wineRuntimeDirectory().isEmpty());

            const QJsonObject cfg{
                {"enabled", true},
                {"source_mode", "local"},
                {"source_dir", liveSrc},
                {"build_dir", liveBuild},
                {"build_jobs", 4},
            };
            const QJsonArray edits{QJsonObject{
                {"file", "dlls/ole32/ole2.c"},
                {"target",
                 "HRESULT WINAPI RevokeDragDrop(HWND hwnd)\n"
                 "{\n"
                 "  HANDLE map;\n"
                 "  IStream *stream;\n"
                 "  IDropTarget *drop_target;\n"
                 "  HRESULT hr;\n"
                 "\n"
                 "  TRACE(\"(%p)\\n\", hwnd);\n"
                 "\n"
                 "  if (!IsWindow(hwnd))\n"
                 "  {\n"
                 "    ERR(\"invalid hwnd %p\\n\", hwnd);\n"
                 "    return DRAGDROP_E_INVALIDHWND;\n"
                 "  }\n"},
                {"replacement",
                 "HRESULT WINAPI RevokeDragDrop(HWND hwnd)\n"
                 "{\n"
                 "  HANDLE map;\n"
                 "  IStream *stream;\n"
                 "  IDropTarget *drop_target;\n"
                 "  HRESULT hr;\n"
                 "  DWORD pid = 0;\n"
                 "\n"
                 "  TRACE(\"(%p)\\n\", hwnd);\n"
                 "\n"
                 "  if (!IsWindow(hwnd))\n"
                 "  {\n"
                 "    ERR(\"invalid hwnd %p\\n\", hwnd);\n"
                 "    return DRAGDROP_E_INVALIDHWND;\n"
                 "  }\n"
                 "\n"
                 "  GetWindowThreadProcessId(hwnd, &pid);\n"
                 "  if (pid != GetCurrentProcessId())\n"
                 "    return DRAGDROP_E_INVALIDHWND;\n"},
            }};
            const QString overlayOut = temp.filePath(QStringLiteral("live-overlay"));
            const auto built = applyAndBuildWinePatch(paths, cfg, liveSrc, edits, {"dlls/ole32"}, overlayOut);
            QVERIFY2(built.ok, qPrintable(built.error + "\n" + built.buildOutput));
            QVERIFY(built.diffText.contains(QStringLiteral("GetWindowThreadProcessId")));
            QVERIFY(built.builtArtifacts.contains(QStringLiteral("lib/wine/x86_64-windows/ole32.dll")));
            QVERIFY(built.builtArtifacts.contains(QStringLiteral("lib/wine/i386-windows/ole32.dll")));
            const QFileInfo patched64(built.overlayDir + QStringLiteral("/lib/wine/x86_64-windows/ole32.dll"));
            QVERIFY(patched64.isFile() && !patched64.isSymLink());
            {
                ScopedWineRuntimeOverride overlayGuard(built.overlayDir);
                QVERIFY(overlayGuard.active());
                QCOMPARE(wineRuntimeDirectory(), built.overlayDir);
            }
            const auto gitSt = command(QStringLiteral("git"), {QStringLiteral("-C"), liveSrc, QStringLiteral("status"), QStringLiteral("--porcelain")}, 10000);
            QCOMPARE(gitSt.exitCode, 0);
            QVERIFY(gitSt.output.trimmed().isEmpty());
        }
    }

    void popular60GeneralFixes()
    {
        // 1. Modern .NET Desktop verbs allowed & recognized as offline dotnet
        const auto allowed = allowedRuntimes();
        for (const auto *v : {"dotnetdesktop6", "dotnetdesktop8", "dotnetdesktop9", "dotnetdesktop10"})
            QVERIFY2(allowed.contains(QString::fromLatin1(v)), v);
        QVERIFY(hasOfflineDotnet({QStringLiteral("dotnetdesktop10")}));
        QVERIFY(!hasOfflineDotnet({QStringLiteral("corefonts")}));

        // 2. Timed-out Inno Setup .NET 10 prerequisite dialog maps to installer_framework_missing -> dotnetdesktop10
        {
            const QByteArray log =
                "2026-12-15 11:25:11.774   No .NET 10.x runtime found (checked registry + folder + dotnet CLI)\r\n"
                "2026-12-15 11:25:11.774   Message box (Yes/No):\r\n"
                "                          Subtitle Edit requires the .NET 10 Runtime, which is not installed on this computer.\r\n";
            const auto ev = installerLogEvidence(log, {}, true, {});
            QCOMPARE(ev["framework_installer_missing"].toBool(), true);
            QCOMPARE(ev["modern_dotnet_major"].toInt(), 10);
            const auto fail = installerExecutionFailure(true, -1, ev, {});
            QCOMPARE(value(fail, "reason"), QStringLiteral("installer_framework_missing"));
            const QJsonObject repairInput{{"reason", "installer_framework_missing"}, {"installer_log_evidence", ev}};
            const auto repairs = offlineStartupRepairsForCache(repairInput, QStringLiteral("x86"), {},
                                                               QStringLiteral("wine-11.23"),
                                                               {QStringLiteral("dotnetdesktop10")}, true);
            QCOMPARE(repairs, QStringList{QStringLiteral("dotnetdesktop10")});
            const auto missing = offlineStartupRepairsForCache(repairInput, QStringLiteral("x86"), {},
                                                               QStringLiteral("wine-11.23"), {}, true);
            QVERIFY(missing.isEmpty());
        }

        // 3. Inno Setup isxdl prerequisite downloader abort in InitializeSetup triggers wine-mono retry
        {
            const QByteArray log =
                "2026-12-15 11:25:10.908   Function name: isxdl_DownloadFiles\r\n"
                "2026-12-15 11:25:10.908   DLL name: files:isxdl.dll\r\n"
                "2026-12-15 11:25:10.909   InitializeSetup raised an exception (fatal).\r\n"
                "2026-12-15 11:25:10.909   Unknown custom message name \"lcid\"\r\n";
            const auto ev = installerLogEvidence(log, {}, false, {});
            QCOMPARE(ev["framework_installer_missing"].toBool(), true);
            QCOMPARE(ev["inno_prerequisite_abort"].toBool(), true);
            const auto fail = installerExecutionFailure(false, 1, ev, {});
            QCOMPARE(value(fail, "reason"), QStringLiteral("installer_framework_missing"));

            TrialActionInput in;
            in.reason = QStringLiteral("installer_framework_missing");
            in.plan = QJsonObject{{QStringLiteral("installer"), QStringLiteral("inno")},
                                  {QStringLiteral("kind"), QStringLiteral("installer")},
                                  {QStringLiteral("win_version"), QStringLiteral("win10")}};
            in.evidence = QJsonObject{{QStringLiteral("installer_log_evidence"), ev}};
            in.canReinstall = true;
            in.cachedWineMonoAvailable = true;
            const auto dec = selectTrialActions(in);
            QVERIFY(dec.actions.contains(QStringLiteral("retry_cached_mono")));
            QCOMPARE(dec.localFallbackAction, QStringLiteral("retry_cached_mono"));
        }

        // 4. Subcommand-style "version" console probe (e.g. Go / Git / Docker CLIs)
        {
            QCOMPARE(consoleProbeOutput("version", "go version go1.24.2 windows/amd64\n"), QStringLiteral("version"));
            QVERIFY(consoleProbeOutput("version", "unknown command 'version'\n").isEmpty());
            QVERIFY(consoleProof({{"mode", "console"},
                                  {"console_probe", QJsonObject{{"argument", "version"}, {"evidence", "version"}, {"exit_code", 0}}}}));
            QVERIFY(!consoleProof({{"mode", "console"},
                                   {"console_probe", QJsonObject{{"argument", "version"}, {"evidence", "version"}, {"exit_code", 2}}}}));
        }
    }

    void wineSelfHealSourceRuntimeBindingAndToolchainCheck()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1. Version parsing and matching
        QCOMPARE(parseWineMajorMinor(QStringLiteral("Wine version 11.16")), QStringLiteral("11.16"));
        QCOMPARE(parseWineMajorMinor(QStringLiteral("wine-11.16-5-g432e2cc0")), QStringLiteral("11.16"));
        QVERIFY(wineVersionsMatch(QStringLiteral("Wine version 11.16"), QStringLiteral("wine-11.16-5-g432e2cc0")));
        QVERIFY(!wineVersionsMatch(QStringLiteral("Wine version 11.16"), QStringLiteral("wine-11.23")));

        // 2. Build environment detection surfaces missing tools, dev libs, and apt install command
        {
            const bool loongHost = isLoongArchHost();
            const QByteArray simMissing = loongHost
                ? QByteArray("pkg-config,libgnutls28-dev,loongarch64-w64-mingw32-clang")
                : QByteArray("pkg-config,libgnutls28-dev,i686-w64-mingw32-gcc");
            qputenv("EXEHARBOR_TEST_MISSING_BUILD_PKGS", simMissing);
            const auto tc = inspectWineBuildEnvironment();
            qunsetenv("EXEHARBOR_TEST_MISSING_BUILD_PKGS");
            QCOMPARE(tc["ready"].toBool(), false);
            const auto missingTools = strings(tc["missing_tools"].toArray());
            const auto missingDevLibs = strings(tc["missing_dev_libs"].toArray());
            const auto missingPkgs = strings(tc["missing_packages"].toArray());
            QVERIFY(missingTools.contains(QStringLiteral("pkg-config")));
            QVERIFY(missingDevLibs.contains(QStringLiteral("libgnutls28-dev")));
            QVERIFY(missingPkgs.contains(QStringLiteral("pkg-config")));
            QVERIFY(missingPkgs.contains(QStringLiteral("libgnutls28-dev")));
            if (loongHost) {
                QVERIFY(missingTools.contains(QStringLiteral("loongarch64-w64-mingw32-clang")));
            } else {
                QVERIFY(missingTools.contains(QStringLiteral("i686-w64-mingw32-gcc")));
                QVERIFY(missingPkgs.contains(QStringLiteral("gcc-mingw-w64-i686")));
            }
            const QString cmd = value(tc, "install_command");
            QVERIFY(cmd.startsWith(QStringLiteral("sudo apt-get update && sudo apt-get install -y ")));
            QVERIFY(cmd.contains(QStringLiteral("libgnutls28-dev")));
        }

        // Helper to fabricate minimal valid Wine runtime dirs
        auto makeFakeRuntime = [&](const QString &name, const QString &ver) {
            const QString dir = temp.filePath(name);
            makeDirectory(dir + QStringLiteral("/bin"));
            makeDirectory(dir + QStringLiteral("/lib/wine/x86_64-unix"));
            makeDirectory(dir + QStringLiteral("/lib/wine/x86_64-windows"));
            makeDirectory(dir + QStringLiteral("/lib/wine/i386-windows"));
            auto writeExec = [](const QString &p, const QByteArray &body) {
                writeFile(p, body);
                QFile::setPermissions(p, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
                                         | QFile::ReadGroup | QFile::ExeGroup);
            };
            writeExec(dir + QStringLiteral("/bin/wine"),
                      QStringLiteral("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '%1'; exit 0; fi\nexit 0\n").arg(ver).toUtf8());
            writeExec(dir + QStringLiteral("/bin/wineboot"), "#!/bin/sh\nexit 0\n");
            writeExec(dir + QStringLiteral("/bin/wineserver"), "#!/bin/sh\nexit 0\n");
            return QFileInfo(dir).canonicalFilePath();
        };

        const QString rt1123 = makeFakeRuntime(QStringLiteral("wine-11.23-rt"), QStringLiteral("wine-11.23"));
        const QString rt1116 = makeFakeRuntime(QStringLiteral("wine-11.16-rt"), QStringLiteral("wine-11.16"));

        const QString src1116 = temp.filePath(QStringLiteral("wine-11.16-src"));
        makeDirectory(src1116 + QStringLiteral("/dlls/ntdll"));
        makeDirectory(src1116 + QStringLiteral("/server"));
        writeFile(src1116 + QStringLiteral("/configure"), "#!/bin/sh\nexit 0\n");
        writeFile(src1116 + QStringLiteral("/VERSION"), "Wine version 11.16\n");
        writeFile(src1116 + QStringLiteral("/dlls/ntdll/loader.c"), "int stub(void) { return 0; }\n");

        const QString build1116 = temp.filePath(QStringLiteral("wine-11.16-build"));
        makeDirectory(build1116);
        writeFile(build1116 + QStringLiteral("/Makefile"),
                  QStringLiteral("srcdir = ../wine-11.16-src\nprefix = %1\n").arg(rt1116).toUtf8());

        // 3. Active runtime starts on 11.23 -> enabling 11.16 source without baseline build reports mismatch
        saveWineRuntime(paths, rt1123);
        loadWineRuntime(paths);
        const auto rtStBefore = wineRuntimeStatus(paths);
        QCOMPARE(value(rtStBefore, "version"), QStringLiteral("wine-11.23"));
        QCOMPARE(rtStBefore["locked_by_self_heal"].toBool(), false);

        const auto stMismatch = saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "local"}, {"source_dir", src1116}, {"build_dir", ""}
        });
        QCOMPARE(stMismatch["runtime_mismatch"].toBool(), true);
        QCOMPARE(stMismatch["needs_baseline_build"].toBool(), true);
        QCOMPARE(stMismatch["ready"].toBool(), false);

        // 4. Pointing build_dir to pre-built 11.16 automatically binds and locks active Wine to wine-11.16!
        const auto stBound = saveWineSelfHealConfig(paths, QJsonObject{
            {"enabled", true}, {"source_mode", "local"}, {"source_dir", src1116}, {"build_dir", build1116}
        });
        QCOMPARE(stBound["source_runtime_ready"].toBool(), true);
        QCOMPARE(stBound["source_runtime_dir"].toString(), rt1116);
        QCOMPARE(stBound["runtime_bound_to_source"].toBool(), true);
        QCOMPARE(stBound["runtime_mismatch"].toBool(), false);
        QCOMPARE(stBound["active_wine_version"].toString(), QStringLiteral("wine-11.16"));

        const auto rtStLocked = wineRuntimeStatus(paths);
        QCOMPARE(rtStLocked["locked_by_self_heal"].toBool(), true);
        QCOMPARE(value(rtStLocked, "source"), QStringLiteral("self_heal_source"));
        QCOMPARE(value(rtStLocked, "directory"), rt1116);
        QCOMPARE(value(rtStLocked, "version"), QStringLiteral("wine-11.16"));

        // 5. While self-heal is enabled, switching to another Wine runtime (11.23) is blocked
        QVERIFY_EXCEPTION_THROWN(saveWineRuntime(paths, rt1123), Error);

        // 6. Disabling self-heal unlocks runtime switching cleanly
        saveWineSelfHealConfig(paths, QJsonObject{{"enabled", false}});
        const auto rtStUnlocked = wineRuntimeStatus(paths);
        QCOMPARE(rtStUnlocked["locked_by_self_heal"].toBool(), false);
        saveWineRuntime(paths, rt1123);
        QCOMPARE(value(wineRuntimeStatus(paths), "version"), QStringLiteral("wine-11.23"));
    }

    void nsisCrcMismatchAndPostInstallFrameworkRules()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        auto makeSyntheticNsis = [&](const QString &name, quint32 flags, bool corruptCrc) {
            QByteArray blob(2048, '\0');
            // Put NSIS firstheader at offset 512 (512-byte aligned)
            const int nsisOff = 512;
            const quint32 dataLen = 1024;
            const quint32 hdrLen = 64;
            qToLittleEndian<quint32>(flags, reinterpret_cast<uchar *>(blob.data() + nsisOff));
            qToLittleEndian<quint32>(0xdeadbeefu, reinterpret_cast<uchar *>(blob.data() + nsisOff + 4));
            std::memcpy(blob.data() + nsisOff + 8, "NullsoftInst", 12);
            qToLittleEndian<quint32>(hdrLen, reinterpret_cast<uchar *>(blob.data() + nsisOff + 20));
            qToLittleEndian<quint32>(dataLen, reinterpret_cast<uchar *>(blob.data() + nsisOff + 24));
            // Fill payload bytes
            for (int i = nsisOff + 28; i < nsisOff + int(dataLen) - 4; ++i)
                blob[i] = char((i * 13 + 7) & 0xff);
            const uLong c512 = crc32(0L, reinterpret_cast<const Bytef *>(blob.constData() + 512),
                                     uInt((nsisOff + int(dataLen) - 4) - 512));
            const quint32 stored = corruptCrc ? quint32((c512 ^ 0x12345678u) & 0xffffffffu) : quint32(c512 & 0xffffffffu);
            qToLittleEndian<quint32>(stored, reinterpret_cast<uchar *>(blob.data() + nsisOff + int(dataLen) - 4));
            const QString fp = dir.filePath(name);
            writeFile(fp, blob);
            return fp;
        };

        // 1. detectNsisCrcMismatch & detectPeChecksumMismatch distinguish valid, FH_FLAGS_NO_CRC, corrupted, and truncated files
        const QString goodNsis = makeSyntheticNsis(QStringLiteral("good.exe"), 0x0u, false);
        const QString noCrcNsis = makeSyntheticNsis(QStringLiteral("nocrc.exe"), 0x4u, true);
        const QString badNsis = makeSyntheticNsis(QStringLiteral("bad.exe"), 0x0u, true);
        const QString tinyFile = dir.filePath(QStringLiteral("tiny.exe"));
        writeFile(tinyFile, QByteArray("MZ\x90\x00", 4));
        QCOMPARE(detectNsisCrcMismatch(goodNsis), false);
        QCOMPARE(detectNsisCrcMismatch(noCrcNsis), false);
        QCOMPARE(detectNsisCrcMismatch(badNsis), true);
        QCOMPARE(detectNsisCrcMismatch(tinyFile), false);

        auto makeSyntheticPe = [&](const QString &name, bool writeValidChecksum, bool corruptPayload) {
            QByteArray pe(512, '\0');
            pe[0] = 'M'; pe[1] = 'Z';
            const quint32 peOff = 0x80;
            qToLittleEndian<quint32>(peOff, reinterpret_cast<uchar *>(pe.data() + 0x3c));
            pe[int(peOff)] = 'P'; pe[int(peOff) + 1] = 'E';
            qToLittleEndian<quint16>(0xe0, reinterpret_cast<uchar *>(pe.data() + peOff + 20));
            qToLittleEndian<quint16>(0x10b, reinterpret_cast<uchar *>(pe.data() + peOff + 24));
            for (int i = 0x140; i < pe.size(); ++i)
                pe[i] = char((i * 7 + 3) & 0xff);
            if (writeValidChecksum) {
                quint32 sum = 0;
                for (int i = 0; i < pe.size(); i += 2) {
                    const quint32 word = quint8(pe[i]) | (quint32(quint8(pe[i + 1])) << 8);
                    sum += word;
                    sum = (sum & 0xffffu) + (sum >> 16);
                }
                sum = (sum & 0xffffu) + (sum >> 16);
                sum = (sum & 0xffffu) + (sum >> 16);
                const quint32 csum = sum + quint32(pe.size());
                qToLittleEndian<quint32>(csum, reinterpret_cast<uchar *>(pe.data() + peOff + 24 + 64));
            }
            if (corruptPayload)
                pe[pe.size() - 1] = char(pe.at(pe.size() - 1) ^ 0x5a);
            const QString fp = dir.filePath(name);
            writeFile(fp, pe);
            return fp;
        };
        QCOMPARE(detectPeChecksumMismatch(makeSyntheticPe(QStringLiteral("pe_zero.exe"), false, true)), false);
        QCOMPARE(detectPeChecksumMismatch(makeSyntheticPe(QStringLiteral("pe_good.exe"), true, false)), false);
        QCOMPARE(detectPeChecksumMismatch(makeSyntheticPe(QStringLiteral("pe_bad.exe"), true, true)), true);
        QCOMPARE(detectPeChecksumMismatch(tinyFile), false);

        // 2. Whitelisted recipe.installer_args validation, reinstall check, and /D= ordering
        const auto valid = validateRecipe(QJsonObject{{"installer_args", QJsonArray{"/NCRC", "/allusers"}}}, allowedRuntimes());
        QVERIFY(valid.ok);
        QCOMPARE(strings(valid.recipe["installer_args"].toArray()), QStringList({"/NCRC", "/allusers"}));
        const auto rejected = validateRecipe(QJsonObject{{"installer_args", QJsonArray{"/D=C:\\evil", "&& rm -rf /"}}}, allowedRuntimes());
        QVERIFY(!rejected.ok);
        QVERIFY(recipeRequiresReinstall(QJsonObject{}, valid.recipe));
        QStringList args{"/S", "/D=C:\\Program Files\\Demo"};
        applyRecipeToInstallerArguments(args, valid.recipe);
        QCOMPARE(args, QStringList({"/NCRC", "/S", "/allusers", "/D=C:\\Program Files\\Demo"}));

        // 3. Declarative rule early_corrupted_package stops cleanly as owner=package when NSIS exit 2 + CRC mismatch
        TrialActionInput inBad;
        inBad.reason = QStringLiteral("installer_failed");
        inBad.plan = QJsonObject{{"installer", "nsis"}, {"framework", "Win32/C++"}, {"kind", "installer"}, {"win_version", "win7"}, {"nsis_crc_mismatch", true}};
        inBad.evidence = QJsonObject{{"exit_code", 2}, {"nsis_crc_mismatch", true}};
        inBad.canReinstall = true;
        inBad.canAttemptMore = true;
        const auto decBad = evaluateTrialActionRules(inBad);
        QCOMPARE(decBad.earlyAction, QStringLiteral("stop_trial"));
        QCOMPARE(decBad.failureOwner, QStringLiteral("package"));
        QVERIFY(decBad.matchedRuleIds.contains(QStringLiteral("early_corrupted_package")));

        TrialActionInput inNormal = inBad;
        inNormal.plan.remove("nsis_crc_mismatch");
        inNormal.evidence.remove("nsis_crc_mismatch");
        const auto decNormal = evaluateTrialActionRules(inNormal);
        QVERIFY(decNormal.earlyAction != QLatin1String("stop_trial"));
        QVERIFY(!decNormal.matchedRuleIds.contains(QStringLiteral("early_corrupted_package")));

        // 4. Post-install Electron & Qt detection from diff.added even when static stub framework is Win32/C++
        const QJsonObject electronEv{{"diff", QJsonObject{{"added", QJsonArray{"drive_c/Program Files (x86)/Kingsoft/WOA/resources/app.asar", "drive_c/Program Files (x86)/Kingsoft/WOA/chrome_100_percent.pak"}}}}};
        const auto elRecipes = evaluateRecipeRules(QStringLiteral("Win32/C++"), QStringLiteral("blank_window"), electronEv, QStringLiteral("win10"), {});
        QStringList elIds;
        for (const auto &c : elRecipes)
            elIds.append(c.toObject()["id"].toString());
        QVERIFY(elIds.contains(QStringLiteral("electron_software_nosandbox")));
        QVERIFY(elIds.contains(QStringLiteral("electron_swiftshader_desktop")));

        const auto elExitRecipes = evaluateRecipeRules(QStringLiteral("Win32/C++"), QStringLiteral("application_exited"), electronEv, QStringLiteral("win7"), {});
        QStringList elExitIds;
        for (const auto &c : elExitRecipes)
            elExitIds.append(c.toObject()["id"].toString());
        QVERIFY(elExitIds.contains(QStringLiteral("electron_observed_startup_nosandbox")));
        QVERIFY(elExitIds.contains(QStringLiteral("electron_observed_swiftshader")));

        const QJsonObject qtEv{{"diff", QJsonObject{{"added", QJsonArray{"drive_c/Program Files/App/platforms/qwindows.dll"}}}}};
        const auto qtRecipes = evaluateRecipeRules(QStringLiteral("Win32/C++"), QStringLiteral("blank_window"), qtEv, QStringLiteral("win10"), {});
        QStringList qtIds;
        for (const auto &c : qtRecipes)
            qtIds.append(c.toObject()["id"].toString());
        QVERIFY(qtIds.contains(QStringLiteral("qt_software_opengl")));
    }

    void loongArchRuntimeAndTranslationLayerSupport()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // 1. Extracted LoongArch assets are staged and discoverable
        const QString assets = loongArchAssetsDirectory();
        QVERIFY2(!assets.isEmpty(), "Expected staged third_party/loongarch assets");
        QVERIFY(QFileInfo(assets + QStringLiteral("/wowbox64.cmake-args")).isFile());
        QVERIFY(QFileInfo(assets + QStringLiteral("/crt/crt0.S")).isFile());
        QVERIFY(QFileInfo(assets + QStringLiteral("/build-wowbox64.sh")).isFile());
        QVERIFY(QFileInfo(assets + QStringLiteral("/build-loongarch-wine.sh")).isFile());
        QVERIFY(QFileInfo(assets + QStringLiteral("/start-wine.sh")).isFile());

        // 2. Fake LoongArch64 Wine + WowBox64 runtime layout inspection & probe fallback
        const QString loongWine = temp.filePath(QStringLiteral("loong-wine-11.16"));
        makeDirectory(loongWine + QStringLiteral("/bin"));
        makeDirectory(loongWine + QStringLiteral("/lib/wine/loongarch64-unix"));
        makeDirectory(loongWine + QStringLiteral("/lib/wine/loongarch64-windows"));
        makeDirectory(loongWine + QStringLiteral("/lib/wine/i386-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
            | QFile::ReadGroup | QFile::ExeGroup;
        writeFile(loongWine + QStringLiteral("/bin/wine"), "#!/bin/sh\necho wine-11.16\n", execPerm);
        writeFile(loongWine + QStringLiteral("/bin/wineboot"), "#!/bin/sh\nexit 0\n", execPerm);
        writeFile(loongWine + QStringLiteral("/bin/wineserver"), "#!/bin/sh\nexit 0\n", execPerm);
        const QByteArray fakeWow64("MZ-FAKE-WOWBOX64-PAYLOAD-123456");
        writeFile(loongWine + QStringLiteral("/lib/wine/loongarch64-windows/wow64cpu.dll"), fakeWow64);

        const auto tl = inspectTranslationLayer(loongWine, QStringLiteral("lib/wine"), QStringLiteral("loongarch64"));
        QCOMPARE(tl["available"].toBool(), true);
        QCOMPARE(value(tl, "backend"), QStringLiteral("wowbox64"));
        QCOMPARE(tl["supports_i386"].toBool(), true);
        QCOMPARE(tl["supports_x86_64"].toBool(), false);
        QCOMPARE(value(tl, "wow64cpu_sha256"), digest(fakeWow64));

        // Save/load LoongArch runtime and verify ScopedWineRuntimeOverride + windowProbePath("x64") fallback
        const QString prevArch = wineRuntimeNativeArch();
        const bool prevX64 = wineRuntimeSupportsX64Pe();
        {
            ScopedWineRuntimeOverride guard(loongWine);
            QVERIFY(guard.active());
            QCOMPARE(wineRuntimeNativeArch(), QStringLiteral("loongarch64"));
            QCOMPARE(wineRuntimeSupportsX64Pe(), false);
            QVERIFY(wineRuntimeWow64());
            const QString probeForX64 = windowProbePath(QStringLiteral("x64"));
            if (!probeForX64.isEmpty())
                QVERIFY2(probeForX64.endsWith(QStringLiteral("window-probe-x86.exe")), qPrintable(probeForX64));
        }
        QCOMPARE(wineRuntimeNativeArch(), prevArch);
        QCOMPARE(wineRuntimeSupportsX64Pe(), prevX64);

        saveWineRuntime(paths, loongWine);
        const auto rtStatus = wineRuntimeStatus(paths);
        QCOMPARE(rtStatus["available"].toBool(), true);
        QCOMPARE(value(rtStatus, "version"), QStringLiteral("wine-11.16"));
        QCOMPARE(value(rtStatus, "native_arch"), QStringLiteral("loongarch64"));
        QCOMPARE(rtStatus["supports_x86_64_pe"].toBool(), false);
        QCOMPARE(rtStatus["wow64"].toBool(), true);
        QCOMPARE(value(rtStatus["translation_layer"].toObject(), "backend"), QStringLiteral("wowbox64"));

        // 3. syncTranslationLayerIntoPrefix copies wow64cpu.dll & rejects symlink escape
        const QString prefix = temp.filePath(QStringLiteral("prefix"));
        makeDirectory(prefix + QStringLiteral("/drive_c/windows/system32"));
        QVERIFY(syncTranslationLayerIntoPrefix(prefix, loongWine, QStringLiteral("lib/wine"), QStringLiteral("loongarch64")));
        const QString syncedDll = prefix + QStringLiteral("/drive_c/windows/system32/wow64cpu.dll");
        QVERIFY(QFileInfo(syncedDll).isFile());
        QCOMPARE(readFile(syncedDll), fakeWow64);
        // Second call is idempotent
        QVERIFY(syncTranslationLayerIntoPrefix(prefix, loongWine, QStringLiteral("lib/wine"), QStringLiteral("loongarch64")));
        // Non-loongarch returns false cleanly
        QVERIFY(!syncTranslationLayerIntoPrefix(prefix, loongWine, QStringLiteral("lib/wine"), QStringLiteral("x86_64")));
        // Symlinked target is refused
        QFile::remove(syncedDll);
        QVERIFY(::symlink("/etc/hosts", QFile::encodeName(syncedDll).constData()) == 0);
        QVERIFY(!syncTranslationLayerIntoPrefix(prefix, loongWine, QStringLiteral("lib/wine"), QStringLiteral("loongarch64")));

        // 4. applyLoongArchMakefileFixes patches empty COMPILER_RT_PE_LIBS when libcompiler-rt.a exists
        const QString fakeBuild = temp.filePath(QStringLiteral("wine-build"));
        makeDirectory(fakeBuild + QStringLiteral("/libs/compiler-rt/loongarch64-windows"));
        const QString fakeCrt = fakeBuild + QStringLiteral("/libs/compiler-rt/loongarch64-windows/libcompiler-rt.a");
        writeFile(fakeCrt, "!<arch>\n");
        writeFile(fakeBuild + QStringLiteral("/Makefile"), "prefix = /tmp/w\nCOMPILER_RT_PE_LIBS = \nall:\n");
        applyLoongArchMakefileFixes(fakeBuild);
        const QString patchedMk = QString::fromUtf8(readFile(fakeBuild + QStringLiteral("/Makefile")));
        QVERIFY(patchedMk.contains(QStringLiteral("COMPILER_RT_PE_LIBS = ") + fakeCrt));

        // 5. buildPrefixFontsRegistry registers BOTH 64-bit and WOW6432Node font keys for 32-bit DirectWrite
        const QString fontsDir = temp.filePath(QStringLiteral("fonts"));
        makeDirectory(fontsDir);
        writeFile(fontsDir + QStringLiteral("/simsun.ttc"), "fakefont");
        const QString reg = buildPrefixFontsRegistry(fontsDir);
        QVERIFY(reg.contains(QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts]")));
        QVERIFY(reg.contains(QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Fonts]")));
    }

    void bundledSegoeIconFontsRegisterAndUpgradeExistingV3Prefix()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());

        const QByteArray oldFontsDir = qgetenv("EXE_MANAGER_FONTS_DIR");
        const QByteArray oldNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const auto restoreEnv = makeScopeGuard([&] {
            if (oldFontsDir.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_DIR");
            else qputenv("EXE_MANAGER_FONTS_DIR", oldFontsDir);
            if (oldNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldNoSys);
        });
        qunsetenv("EXE_MANAGER_FONTS_DIR");
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");

        // 1. Bundled Segoe MDL2 Assets & Segoe Fluent Icons TTFs are discoverable
        const QString bundledDir = bundledFontsDirectory();
        QVERIFY2(!bundledDir.isEmpty(), "bundledFontsDirectory() must locate bundled icon fonts");
        QVERIFY(QFileInfo(bundledDir + QStringLiteral("/exeharbor-segoe-mdl2.ttf")).isFile());
        QVERIFY(QFileInfo(bundledDir + QStringLiteral("/exeharbor-segoe-fluent.ttf")).isFile());

        // 2. Registry registers BOTH faces in 64-bit Fonts, WOW6432Node\Fonts, and SystemLink
        const QString reg = buildPrefixFontsRegistry(bundledDir);
        QVERIFY(reg.contains(QStringLiteral("\"Segoe MDL2 Assets (TrueType)\"=\"exeharbor-segoe-mdl2.ttf\"")));
        QVERIFY(reg.contains(QStringLiteral("\"Segoe Fluent Icons (TrueType)\"=\"exeharbor-segoe-fluent.ttf\"")));
        QCOMPARE(reg.count(QStringLiteral("\"Segoe MDL2 Assets (TrueType)\"=\"exeharbor-segoe-mdl2.ttf\"")), 2);
        QCOMPARE(reg.count(QStringLiteral("\"Segoe Fluent Icons (TrueType)\"=\"exeharbor-segoe-fluent.ttf\"")), 2);
        QVERIFY(reg.contains(QStringLiteral("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink]")));

        // 3. Existing v3 prefix is incrementally upgraded with bundled icon fonts and stamped v4
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();
        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const QString regLog = temp.filePath(QStringLiteral("regedit.log"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"),
                  QStringLiteral("#!/bin/sh\n"
                                 "if [ \"$1\" = \"--version\" ]; then echo wine-11.23; exit 0; fi\n"
                                 "printf '%s\\n' \"$*\" >> '%1'\n"
                                 "exit 0\n").arg(regLog).toUtf8(), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), "#!/bin/sh\nexit 0\n", execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), "#!/bin/sh\nexit 0\n", execPerm);
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);
        const auto restoreWine = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });

        const QString prefix = temp.filePath(QStringLiteral("v3-prefix"));
        makeDirectory(prefix + QStringLiteral("/drive_c/windows/Fonts"));
        writeFile(prefix + QStringLiteral("/.exeharbor-fonts-seeded-v3"), "v3\n");

        const QJsonObject upgrade = seedPrefixFonts(prefix, QStringLiteral("x64"), true);
        QCOMPARE(upgrade["seeded"].toBool(), true);
        QCOMPARE(upgrade["registry_applied"].toBool(), true);
        QVERIFY(upgrade["copied_count"].toInt() >= 2);
        QVERIFY(QFileInfo(prefix + QStringLiteral("/drive_c/windows/Fonts/exeharbor-segoe-mdl2.ttf")).isFile());
        QVERIFY(QFileInfo(prefix + QStringLiteral("/drive_c/windows/Fonts/exeharbor-segoe-fluent.ttf")).isFile());
        QVERIFY(QFileInfo(prefix + QStringLiteral("/.exeharbor-fonts-seeded-v4")).isFile());
        QVERIFY(readFile(regLog).contains("regedit /S"));

        // Second call immediately skips without re-running regedit
        QFile::remove(regLog);
        const QJsonObject second = seedPrefixFonts(prefix, QStringLiteral("x64"), true);
        QCOMPARE(second["skipped_existing"].toBool(), true);
        QVERIFY(!QFileInfo::exists(regLog));
    }

    void resolvedAppDisplayNameAndWineDesktopShortcutLifecycle()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QByteArray oldLang = qgetenv("EXEHARBOR_LANG");
        const QByteArray oldXdgData = qgetenv("XDG_DATA_HOME");
        const QByteArray oldXdgDesktop = qgetenv("XDG_DESKTOP_DIR");
        const QByteArray oldNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const auto restoreEnv = makeScopeGuard([&] {
            if (oldLang.isEmpty()) qunsetenv("EXEHARBOR_LANG");
            else qputenv("EXEHARBOR_LANG", oldLang);
            if (oldXdgData.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", oldXdgData);
            if (oldXdgDesktop.isEmpty()) qunsetenv("XDG_DESKTOP_DIR");
            else qputenv("XDG_DESKTOP_DIR", oldXdgDesktop);
            if (oldNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldNoSys);
        });
        qputenv("XDG_DATA_HOME", temp.filePath(QStringLiteral("xdg-data")).toUtf8());
        qputenv("XDG_DESKTOP_DIR", temp.filePath(QStringLiteral("Desktop")).toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");

        // 1. Installer-like name detector
        QVERIFY(isInstallerLikeAppName(QStringLiteral("Firefox Setup 136.0.1")));
        QVERIFY(isInstallerLikeAppName(QStringLiteral("ChromeSetup")));
        QVERIFY(isInstallerLikeAppName(QStringLiteral("WOA Setup 5.44.0_fjnx_test_sc")));
        QVERIFY(isInstallerLikeAppName(QStringLiteral("火狐浏览器安装包")));
        QVERIFY(!isInstallerLikeAppName(QStringLiteral("火狐浏览器")));
        QVERIFY(!isInstallerLikeAppName(QStringLiteral("Mozilla Firefox")));
        QVERIFY(!isInstallerLikeAppName(QStringLiteral("7-Zip")));
        QVERIFY(!isInstallerLikeAppName(QStringLiteral("Desktop App")));

        // 2. Installed product name resolution from Wine Uninstall Registry & folder fallback
        const QString prefix = paths.root + QStringLiteral("/containers/shared/win10-x64");
        const QString ffDir = prefix + QStringLiteral("/drive_c/Program Files/Mozilla Firefox");
        const QString ffExe = ffDir + QStringLiteral("/firefox.exe");
        const QString chromeDir = prefix + QStringLiteral("/drive_c/Program Files/Google/Chrome/Application");
        const QString chromeExe = chromeDir + QStringLiteral("/chrome.exe");
        makeDirectory(ffDir);
        makeDirectory(chromeDir);
        makeDirectory(prefix + QStringLiteral("/drive_c/windows/Fonts"));
        makeDirectory(prefix + QStringLiteral("/dosdevices"));
        writeFile(ffExe, minimalPe(901));
        writeFile(chromeExe, minimalPe(902));
        writeFile(prefix + QStringLiteral("/system.reg"),
                  "WINE REGISTRY Version 2\n\n"
                  "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\Mozilla Firefox 136.0.1 (x64 zh-CN)]\n"
                  "\"DisplayName\"=\"Mozilla Firefox 136.0.1 (x64 zh-CN)\"\n"
                  "\"InstallLocation\"=\"C:\\\\Program Files\\\\Mozilla Firefox\"\n"
                  "\"DisplayIcon\"=\"C:\\\\Program Files\\\\Mozilla Firefox\\\\firefox.exe,0\"\n");
        writeFile(prefix + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");
        writeFile(prefix + QStringLiteral("/.exeharbor-fonts-seeded-v3"), "v3\n");

        qputenv("EXEHARBOR_LANG", "zh_CN");
        QCOMPARE(resolveInstalledAppDisplayName(prefix, ffDir, ffExe, QStringLiteral("Firefox Setup 136.0.1")),
                 QStringLiteral("火狐浏览器"));
        QCOMPARE(resolveInstalledAppDisplayName(prefix, chromeDir, chromeExe, QStringLiteral("ChromeSetup")),
                 QStringLiteral("谷歌浏览器"));
        const QString zhFilename = desktopShortcutFilename(paths, QStringLiteral("firefox-setup-136-12345678"),
                                                           QStringLiteral("火狐浏览器"), ffExe);
        QCOMPARE(zhFilename, QStringLiteral("火狐浏览器-wine.desktop"));
        QVERIFY(!zhFilename.contains(QStringLiteral("setup"), Qt::CaseInsensitive));

        qputenv("EXEHARBOR_LANG", "en_US");
        QCOMPARE(resolveInstalledAppDisplayName(prefix, ffDir, ffExe, QStringLiteral("Firefox Setup 136.0.1")),
                 QStringLiteral("Mozilla Firefox"));
        QCOMPARE(resolveInstalledAppDisplayName(prefix, chromeDir, chromeExe, QStringLiteral("ChromeSetup")),
                 QStringLiteral("Google Chrome"));
        const QString enFilename = desktopShortcutFilename(paths, QStringLiteral("firefox-setup-136-12345678"),
                                                           QStringLiteral("Mozilla Firefox"), ffExe);
        QCOMPARE(enFilename, QStringLiteral("Mozilla-Firefox-wine.desktop"));
        QVERIFY(!enFilename.contains(QStringLiteral("setup"), Qt::CaseInsensitive));

        // 3. Collision disambiguation preserves -wine.desktop suffix and never leaks 'setup'
        qputenv("EXEHARBOR_LANG", "zh_CN");
        const QString firstDesktop = appShortcut(paths, QStringLiteral("firefox-setup-136-aaaaaaaa"),
                                                 QStringLiteral("火狐浏览器"), ffExe, false);
        QCOMPARE(QFileInfo(firstDesktop).fileName(), QStringLiteral("火狐浏览器-wine.desktop"));
        QVERIFY(readFile(firstDesktop).contains("Name=火狐浏览器\n"));
        const QString secondName = desktopShortcutFilename(paths, QStringLiteral("firefox-setup-137-bbbbbbbb"),
                                                           QStringLiteral("火狐浏览器"), ffExe);
        QVERIFY(secondName != QStringLiteral("火狐浏览器-wine.desktop"));
        QVERIFY(secondName.endsWith(QStringLiteral("-wine.desktop")));
        QVERIFY(!secondName.contains(QStringLiteral("setup"), Qt::CaseInsensitive));
        QFile::remove(firstDesktop);
        QFile::remove(paths.desktop() + QStringLiteral("/火狐浏览器-wine.desktop"));

        // 4. repairShortcuts() upgrades legacy setup name + exe-manager-*.desktop + v3 fonts,
        //    and uninstall removes the new -wine.desktop cleanly from both applications/ and Desktop/
        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"),
                  "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo wine-11.23; fi\nexit 0\n", execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), "#!/bin/sh\nexit 0\n", execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), "#!/bin/sh\nexit 0\n", execPerm);
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);
        const auto restoreWine = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
        });

        const QString legacyAppId = QStringLiteral("firefox-setup-136-12345678");
        const QString legacyMenu = paths.applications() + QStringLiteral("/exe-manager-") + legacyAppId + QStringLiteral(".desktop");
        const QString legacyDesk = paths.desktop() + QStringLiteral("/exe-manager-") + legacyAppId + QStringLiteral(".desktop");
        makeDirectory(paths.applications());
        makeDirectory(paths.desktop());
        writeFile(legacyMenu, "[Desktop Entry]\nName=Firefox Setup 136.0.1\n");
        writeFile(legacyDesk, "[Desktop Entry]\nName=Firefox Setup 136.0.1\n");

        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared','win10','x64',?,'wine-11.23','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES(?, 'Firefox Setup 136.0.1', ?, ?, ?, ?, ?, 1.0, 'Firefox Setup 136.0.1.exe', 'gui', 1)",
                     {legacyAppId, sha256(ffExe), cid, ffDir, ffExe, legacyMenu});
        }

        Lifecycle lifecycle(paths);
        QCOMPARE(lifecycle.repairShortcuts(), 1);
        QVERIFY(!QFileInfo::exists(legacyMenu));
        QVERIFY(!QFileInfo::exists(legacyDesk));
        const QString newMenu = paths.applications() + QStringLiteral("/火狐浏览器-wine.desktop");
        const QString newDesk = paths.desktop() + QStringLiteral("/火狐浏览器-wine.desktop");
        QVERIFY(QFileInfo(newMenu).isFile());
        QVERIFY(QFileInfo(newDesk).isFile());
        QVERIFY(readFile(newMenu).contains("Name=火狐浏览器\n"));
        QVERIFY(QFileInfo(prefix + QStringLiteral("/drive_c/windows/Fonts/exeharbor-segoe-mdl2.ttf")).isFile());
        QVERIFY(QFileInfo(prefix + QStringLiteral("/.exeharbor-fonts-seeded-v4")).isFile());

        const auto listed = lifecycle.list(true);
        QCOMPARE(listed.size(), 1);
        const auto row = listed.first().toObject();
        QCOMPARE(value(row, "name"), QStringLiteral("火狐浏览器"));
        QCOMPARE(value(row, "desktop_file"), newMenu);
        QCOMPARE(row["desktop_shortcut_exists"].toBool(), true);

        lifecycle.manage(QStringLiteral("uninstall"), legacyAppId, false);
        QVERIFY(!QFileInfo::exists(newMenu));
        QVERIFY(!QFileInfo::exists(newDesk));
    }

    void multiProviderAiKeysSaveResolveDeleteAndRedact()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.path());
        paths.ensure();

        // 1. All mainstream providers exist in canonical catalog
        const QStringList requiredIds{
            QStringLiteral("deepseek"), QStringLiteral("glm"), QStringLiteral("qwen"),
            QStringLiteral("hunyuan"), QStringLiteral("openai"), QStringLiteral("gemini"),
            QStringLiteral("moonshot"), QStringLiteral("custom"), QStringLiteral("ollama")
        };
        for (const QString &id : requiredIds)
            QVERIFY2(findAiProvider(id) != nullptr, qPrintable(QStringLiteral("Missing provider: ") + id));

        // 2. Save keys across mainstream providers (including GLM dot-format, OpenAI sk-proj-, Gemini AIza...)
        const QString glmKey = QStringLiteral("a1b2c3d4e5f6.SecRetToken7890");
        const QString qwenKey = QStringLiteral("sk-qwen-1234567890abcdef");
        const QString hunyuanKey = QStringLiteral("sk-hunyuan-abcdef123456");
        const QString openaiKey = QStringLiteral("sk-proj-OpenAiTestKey9999");
        const QString geminiKey = QStringLiteral("AIzaSyTestGeminiKey-123456");
        const QString customKey = QStringLiteral("sk-custom-gateway-4321");

        const auto afterGlm = saveAiProviderConfig(paths, {
            {QStringLiteral("provider"), QStringLiteral("glm")},
            {QStringLiteral("api_key"), glmKey},
            {QStringLiteral("model"), QStringLiteral("glm-4-plus")},
            {QStringLiteral("set_default"), true},
        });
        QCOMPARE(value(afterGlm, "provider"), QStringLiteral("glm"));
        QVERIFY(afterGlm["has_keys"].toObject()["glm"].toBool());
        QVERIFY(!compact(afterGlm).contains(glmKey));
        QCOMPARE(afterGlm["key_hints"].toObject()["glm"].toString(), QStringLiteral("a1b••••7890"));

        saveAiProviderConfig(paths, {{QStringLiteral("provider"), QStringLiteral("qwen")}, {QStringLiteral("api_key"), qwenKey}});
        saveAiProviderConfig(paths, {{QStringLiteral("provider"), QStringLiteral("hunyuan")}, {QStringLiteral("api_key"), hunyuanKey}});
        saveAiProviderConfig(paths, {{QStringLiteral("provider"), QStringLiteral("openai")}, {QStringLiteral("api_key"), openaiKey}, {QStringLiteral("model"), QStringLiteral("gpt-4o")}});
        saveAiProviderConfig(paths, {{QStringLiteral("provider"), QStringLiteral("gemini")}, {QStringLiteral("api_key"), geminiKey}});
        saveAiProviderConfig(paths, {
            {QStringLiteral("provider"), QStringLiteral("custom")},
            {QStringLiteral("api_key"), customKey},
            {QStringLiteral("model"), QStringLiteral("my-model")},
            {QStringLiteral("base_url"), QStringLiteral("https://llm.example.com/v1")},
        });

        // 3. Resolve each provider accurately and ensure compact status stays legacy-compatible
        const auto resGlm = resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("glm")}});
        QCOMPARE(value(resGlm, "api_key"), glmKey);
        QCOMPARE(value(resGlm, "model"), QStringLiteral("glm-4-plus"));
        QCOMPARE(value(resGlm, "base_url"), QStringLiteral("https://open.bigmodel.cn/api/paas/v4/chat/completions"));

        const auto resQwen = resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("qwen")}});
        QCOMPARE(value(resQwen, "api_key"), qwenKey);
        QCOMPARE(value(resQwen, "model"), QStringLiteral("qwen-plus"));
        QCOMPARE(value(resQwen, "base_url"), QStringLiteral("https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"));

        const auto resHunyuan = resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("hunyuan")}});
        QCOMPARE(value(resHunyuan, "api_key"), hunyuanKey);
        QCOMPARE(value(resHunyuan, "model"), QStringLiteral("hunyuan-turbos-latest"));

        const auto resOpenai = resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("openai")}});
        QCOMPARE(value(resOpenai, "api_key"), openaiKey);
        QCOMPARE(value(resOpenai, "model"), QStringLiteral("gpt-4o"));

        const auto resGemini = resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("gemini")}});
        QCOMPARE(value(resGemini, "api_key"), geminiKey);
        QCOMPARE(value(resGemini, "model"), QStringLiteral("gemini-2.5-flash"));

        const auto compactStatus = aiProfileStatus(paths);
        QCOMPARE(compactStatus.keys().size(), 3);
        QCOMPARE(value(compactStatus, "provider"), QStringLiteral("glm"));
        QVERIFY(compactStatus["has_key"].toBool());

        // 4. Delete GLM key only -> others remain untouched
        forgetAiKey(paths, QStringLiteral("glm"));
        const auto detailsAfterDel = aiProfileDetails(paths);
        QVERIFY(!detailsAfterDel["has_keys"].toObject()["glm"].toBool());
        QVERIFY(detailsAfterDel["has_keys"].toObject()["qwen"].toBool());
        QVERIFY(detailsAfterDel["has_keys"].toObject()["gemini"].toBool());
        QVERIFY(value(resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("glm")}}), "api_key").isEmpty());
        QCOMPARE(value(resolveAiModel(paths, {{QStringLiteral("provider"), QStringLiteral("qwen")}}), "api_key"), qwenKey);

        // 5. Redaction strips api_keys and *_api_key
        const auto redacted = redactLocalData(QJsonObject{
            {QStringLiteral("provider"), QStringLiteral("qwen")},
            {QStringLiteral("api_keys"), QJsonObject{{QStringLiteral("qwen"), qwenKey}}},
            {QStringLiteral("glm_api_key"), glmKey},
        }).toObject();
        QVERIFY(!redacted.contains(QStringLiteral("api_keys")));
        QVERIFY(!redacted.contains(QStringLiteral("glm_api_key")));

        // 6. Live OpenAI-compatible HTTP call via local mock server:
        //    non-DeepSeek provider omits DeepSeek-only 'thinking' field & parses fenced JSON response cleanly
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));
        QByteArray capturedRequest;
        QObject::connect(&server, &QTcpServer::newConnection, [&] {
            auto *sock = server.nextPendingConnection();
            QObject::connect(sock, &QTcpSocket::readyRead, [sock, &capturedRequest] {
                capturedRequest.append(sock->readAll());
                const int headerEnd = capturedRequest.indexOf("\r\n\r\n");
                if (headerEnd < 0)
                    return;
                const QByteArray body = "{\"choices\":[{\"message\":{\"content\":\"```json\\n{\\\"action\\\":\\\"ok\\\",\\\"provider\\\":\\\"gemini\\\"}\\n```\"}}]}";
                const QByteArray resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + QByteArray::number(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                sock->write(resp);
                sock->flush();
                sock->disconnectFromHost();
            });
        });

        const QString mockEndpoint = QStringLiteral("http://127.0.0.1:%1/v1").arg(server.serverPort());
        QCOMPARE(normalizeAiEndpointUrl(mockEndpoint), mockEndpoint + QStringLiteral("/chat/completions"));
        auto client = providerModel(paths, {
            {QStringLiteral("provider"), QStringLiteral("gemini")},
            {QStringLiteral("api_key"), geminiKey},
            {QStringLiteral("model"), QStringLiteral("gemini-2.5-flash")},
            {QStringLiteral("base_url"), mockEndpoint},
            {QStringLiteral("allow_external_summary"), true},
        });
        const QJsonObject reply = client(QJsonArray{QJsonObject{{QStringLiteral("role"), QStringLiteral("user")}, {QStringLiteral("content"), QStringLiteral("ping")}}});
        QCOMPARE(value(reply, "action"), QStringLiteral("ok"));
        QVERIFY(capturedRequest.contains("POST /v1/chat/completions "));
        QVERIFY(capturedRequest.contains("Authorization: Bearer " + geminiKey.toLatin1()));
        QVERIFY(!capturedRequest.contains("\"thinking\""));
    }

    void preinstallSnapshotDirectPromotionAndUserReconcile()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        // Build a synthetic NSIS installer so analyze() classifies kind="installer", installer="nsis", silent_args="/S".
        const QString installerExe = temp.filePath(QStringLiteral("DemoAppSetup_1.0.exe"));
        QByteArray nsisBytes = minimalPe(981);
        nsisBytes.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(installerExe, nsisBytes);
        const QString installerSha = sha256(installerExe);

        // Fake Wine toolchain that logs every installer invocation.
        const QString fakeWineRoot = temp.filePath(QStringLiteral("fake-wine"));
        const QString invokeLog = temp.filePath(QStringLiteral("wine-installer-runs.log"));
        makeDirectory(fakeWineRoot + QStringLiteral("/bin"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/i386-windows"));
        auto makeScript = [&](const QString &name, const QByteArray &body) {
            const QString p = fakeWineRoot + QStringLiteral("/bin/") + name;
            writeFile(p, body);
            QFile::setPermissions(p, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        };
        makeScript(QStringLiteral("wine"),
                   "#!/bin/sh\n"
                   "if [ \"$1\" = \"--version\" ]; then echo 'wine-11.23'; exit 0; fi\n"
                   "if [ \"$1\" = \"cmd\" ]; then echo \"C:\\\\users\\\\${USER:-user}\"; exit 0; fi\n"
                   "case \"$1\" in *DemoAppSetup*) echo \"$*\" >> \"" + invokeLog.toUtf8() + "\"; exit 99 ;; esac\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineboot"),
                   "#!/bin/sh\n"
                   "mkdir -p \"$WINEPREFIX/drive_c/windows/Fonts\" \"$WINEPREFIX/drive_c/windows/temp\" \"$WINEPREFIX/drive_c/Program Files\"\n"
                   "touch \"$WINEPREFIX/system.reg\" \"$WINEPREFIX/user.reg\" \"$WINEPREFIX/userdef.reg\"\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineserver"), "#!/bin/sh\nexit 0\n");

        const QByteArray oldXdgData = qgetenv("XDG_DATA_HOME");
        const QByteArray oldFontsNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const QByteArray oldFontsDir = qgetenv("EXE_MANAGER_FONTS_DIR");
        const QString xdgData = temp.filePath(QStringLiteral("xdg-data"));
        makeDirectory(xdgData + QStringLiteral("/applications"));
        qputenv("XDG_DATA_HOME", xdgData.toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");
        qunsetenv("EXE_MANAGER_FONTS_DIR");
        saveWineRuntime(paths, fakeWineRoot + QStringLiteral("/bin/wine"));
        loadWineRuntime(paths);
        const auto cleanup = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
            if (oldXdgData.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", oldXdgData);
            if (oldFontsNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldFontsNoSys);
            if (oldFontsDir.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_DIR");
            else qputenv("EXE_MANAGER_FONTS_DIR", oldFontsDir);
        });

        // Build a verified preinstall snapshot simulating bwrap sandbox user "harbor".
        const QString rawPrefix = temp.filePath(QStringLiteral("trial-prefix"));
        makeDirectory(rawPrefix + QStringLiteral("/drive_c/windows/Fonts"));
        makeDirectory(rawPrefix + QStringLiteral("/drive_c/windows/temp"));
        makeDirectory(rawPrefix + QStringLiteral("/drive_c/users/harbor/AppData/Local/DemoApp"));
        const QString harborAppExe = rawPrefix + QStringLiteral("/drive_c/users/harbor/AppData/Local/DemoApp/DemoApp.exe");
        writeFile(harborAppExe, minimalPe(982));
        const QString appExeSha = sha256(harborAppExe);
        QFile::link(QStringLiteral("/work/home/Desktop"), rawPrefix + QStringLiteral("/drive_c/users/harbor/Desktop"));
        writeFile(rawPrefix + QStringLiteral("/system.reg"),
                  "WINE REGISTRY Version 2\n[Software\\\\Demo]\n\"Path\"=\"C:\\\\users\\\\harbor\\\\AppData\\\\Local\\\\DemoApp\\\\DemoApp.exe\"\n");
        writeFile(rawPrefix + QStringLiteral("/user.reg"),
                  "WINE REGISTRY Version 2\n[Software\\\\Demo]\n\"Entry\"=\"C:\\\\users\\\\harbor\\\\AppData\\\\Local\\\\DemoApp\\\\DemoApp.exe\"\n");
        writeFile(rawPrefix + QStringLiteral("/userdef.reg"), "WINE REGISTRY Version 2\n");

        const QString snapPath = temp.filePath(QStringLiteral("snapshot/prefix"));
        QVERIFY(savePrefixSnapshot(
            rawPrefix, snapPath, installerSha, {},
            {{QStringLiteral("system.reg"), sha256(rawPrefix + QStringLiteral("/system.reg"))}}, {},
            {{QStringLiteral("user"), QStringLiteral("harbor")},
             {QStringLiteral("win_version"), QStringLiteral("win7")},
             {QStringLiteral("arch"), QStringLiteral("x86")},
             {QStringLiteral("wine_version"), QStringLiteral("wine-11.23")},
             {QStringLiteral("verbs"), QJsonArray{}}}));

        // Security check: promotePreinstallSnapshot rejects SHA mismatch & unsafe escaping symlink cleanly.
        QString rejectReason;
        QVERIFY(!promotePreinstallSnapshot(snapPath, temp.filePath(QStringLiteral("bad-sha-prefix")),
                                           QString(64, QLatin1Char('0')), QStringLiteral("x86"),
                                           QStringLiteral("win7"), QStringLiteral("wine-11.23"), {}, &rejectReason));
        QCOMPARE(rejectReason, QStringLiteral("snapshot_meta_mismatch"));

        const QString evilSnap = temp.filePath(QStringLiteral("evil-snap/prefix"));
        QVERIFY(savePrefixSnapshot(
            rawPrefix, evilSnap, installerSha, {},
            {{QStringLiteral("system.reg"), sha256(rawPrefix + QStringLiteral("/system.reg"))}}, {},
            {{QStringLiteral("user"), QStringLiteral("harbor")},
             {QStringLiteral("win_version"), QStringLiteral("win7")},
             {QStringLiteral("wine_version"), QStringLiteral("wine-11.23")}}));
        QFile::link(QStringLiteral("/etc/passwd"), evilSnap + QStringLiteral("/drive_c/escape.txt"));
        QVERIFY(!promotePreinstallSnapshot(evilSnap, temp.filePath(QStringLiteral("evil-target")),
                                           installerSha, QStringLiteral("x86"),
                                           QStringLiteral("win7"), QStringLiteral("wine-11.23"), {}, &rejectReason));
        QCOMPARE(rejectReason, QStringLiteral("snapshot_unsafe_symlink"));
        QVERIFY(!QFileInfo::exists(temp.filePath(QStringLiteral("evil-target"))));

        // Valid 1x1 PNG icon captured during preinstall.
        const QByteArray samplePng = QByteArray::fromBase64(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=");

        Lifecycle lifecycle(paths);
        PrepareOptions prepOpts;
        prepOpts.noRea = true;
        const auto prep = lifecycle.prepare(installerExe, prepOpts);
        int verifyFormalCalls = 0;
        InstallOptions opts;
        opts.dependencies = false;
        opts.launch = false;
        opts.trustPreinstalledVerification = true;
        opts.preinstallSnapshotPath = snapPath;
        opts.reviewed.expectedSha = installerSha;
        opts.reviewed.reviewedPlan = jsonInt(prep["plan_id"]);
        opts.reviewed.noRea = true;
        opts.verifiedWindow = QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("main")},
            {QStringLiteral("arch"), QStringLiteral("x86")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("verified_entry"), QStringLiteral("drive_c/users/harbor/AppData/Local/DemoApp/DemoApp.exe")},
            {QStringLiteral("profile_entry"), QStringLiteral("AppData/Local/DemoApp/DemoApp.exe")},
            {QStringLiteral("entry_sha256"), appExeSha},
            {QStringLiteral("resolved_name"), QStringLiteral("演示浏览器")},
            {QStringLiteral("icon_png_base64"), QString::fromLatin1(samplePng.toBase64())},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("has_main_window"), true},
            {QStringLiteral("window_observed"), true},
        };
        opts.verifyFormal = [&](const QJsonObject &) { ++verifyFormalCalls; };

        const auto installed = lifecycle.install(installerExe, opts);
        QCOMPARE(value(installed, "status"), QStringLiteral("installed"));
        QVERIFY(installed["promoted_from_preinstall"].toBool());
        QVERIFY(installed["preinstall_verified"].toBool());
        QVERIFY(installed["formal_verification_skipped"].toBool());
        QCOMPARE(verifyFormalCalls, 0);
        // Installer was NEVER re-executed!
        QVERIFY(!QFileInfo::exists(invokeLog));
        QCOMPARE(value(installed, "name"), QStringLiteral("演示浏览器"));

        // Verify bwrap user profile reconciled into host user & dangling /work/home symlink cleaned.
        const QString hostUser = qEnvironmentVariable("USER").trimmed();
        const QString promotedPrefix = value(installed, "container_path");
        QVERIFY(!QFileInfo(promotedPrefix + QStringLiteral("/drive_c/users/harbor/Desktop")).isSymLink());
        if (!hostUser.isEmpty() && hostUser.compare(QStringLiteral("harbor"), Qt::CaseInsensitive) != 0) {
            QVERIFY(value(installed, "entry").contains(QStringLiteral("/drive_c/users/") + hostUser + QStringLiteral("/AppData/Local/DemoApp/DemoApp.exe")));
            const QString regContent = QString::fromUtf8(readFile(promotedPrefix + QStringLiteral("/user.reg")));
            QVERIFY(regContent.contains(QStringLiteral("users\\\\") + hostUser + QStringLiteral("\\\\")));
        }

        // Verify -wine.desktop shortcut & preinstall PNG icon preserved!
        const QString desktopPath = value(installed, "desktop_file");
        QVERIFY(desktopPath.endsWith(QStringLiteral("演示浏览器-wine.desktop")));
        QVERIFY(QFileInfo(desktopPath).isFile());
        const QString iconPath = paths.root + QStringLiteral("/apps/") + value(installed, "appid") + QStringLiteral("/icon.png");
        QVERIFY(QFileInfo(iconPath).isFile());
        QCOMPARE(readFile(iconPath), samplePng);
        QVERIFY(QString::fromUtf8(readFile(desktopPath)).contains(QStringLiteral("Icon=") + iconPath));
    }

    void formalInstallRecoversToDedicatedContainerWhenSharedFailsOrBusy()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString fakeWineRoot = temp.filePath(QStringLiteral("fake-wine"));
        const QString runningFlag = temp.filePath(QStringLiteral("wineserver-running.flag"));
        const QString dirtyInstallerFlag = temp.filePath(QStringLiteral("fail-installer.flag"));
        makeDirectory(fakeWineRoot + QStringLiteral("/bin"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/i386-windows"));
        auto makeScript = [&](const QString &name, const QByteArray &body) {
            const QString p = fakeWineRoot + QStringLiteral("/bin/") + name;
            writeFile(p, body);
            QFile::setPermissions(p, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        };
        makeScript(QStringLiteral("wine"),
                   "#!/bin/sh\n"
                   "if [ \"$1\" = \"--version\" ]; then echo 'wine-11.23'; exit 0; fi\n"
                   "if [ \"$1\" = \"cmd\" ]; then echo \"C:\\\\users\\\\${USER:-user}\"; exit 0; fi\n"
                   "if [ -f \"" + dirtyInstallerFlag.toUtf8() + "\" ]; then\n"
                   "  echo dirty > \"$WINEPREFIX/drive_c/dirty.tmp\"\n"
                   "  echo 'err:module:import_dll Library foo.dll not found' >&2\n"
                   "  exit 1\n"
                   "fi\n"
                   "mkdir -p \"$WINEPREFIX/drive_c/Program Files/CommonApp\"\n"
                   "cp \"$1\" \"$WINEPREFIX/drive_c/Program Files/CommonApp/common.exe\"\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineboot"),
                   "#!/bin/sh\n"
                   "mkdir -p \"$WINEPREFIX/drive_c/windows/Fonts\" \"$WINEPREFIX/drive_c/windows/temp\" \"$WINEPREFIX/drive_c/Program Files\"\n"
                   "touch \"$WINEPREFIX/system.reg\" \"$WINEPREFIX/user.reg\" \"$WINEPREFIX/userdef.reg\"\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineserver"),
                   "#!/bin/sh\n"
                   "if [ \"$1\" = \"-k0\" ] && [ -f \"" + runningFlag.toUtf8() + "\" ]; then exit 0; fi\n"
                   "if [ \"$1\" = \"-k0\" ]; then exit 1; fi\n"
                   "exit 0\n");

        const QByteArray oldXdgData = qgetenv("XDG_DATA_HOME");
        const QByteArray oldFontsNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const QByteArray oldFontsDir = qgetenv("EXE_MANAGER_FONTS_DIR");
        const QString xdgData = temp.filePath(QStringLiteral("xdg-data"));
        makeDirectory(xdgData + QStringLiteral("/applications"));
        qputenv("XDG_DATA_HOME", xdgData.toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");
        qunsetenv("EXE_MANAGER_FONTS_DIR");
        saveWineRuntime(paths, fakeWineRoot + QStringLiteral("/bin/wine"));
        loadWineRuntime(paths);
        const auto cleanup = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
            if (oldXdgData.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", oldXdgData);
            if (oldFontsNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldFontsNoSys);
            if (oldFontsDir.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_DIR");
            else qputenv("EXE_MANAGER_FONTS_DIR", oldFontsDir);
        });

        // Pre-populate an existing shared-wow64 container with a peer app and marker file.
        const QString sharedPrefix = prefixPath(paths, QStringLiteral("shared-wow64"), QStringLiteral("win7"), QStringLiteral("x64"));
        makeDirectory(sharedPrefix + QStringLiteral("/drive_c/windows/Fonts"));
        makeDirectory(sharedPrefix + QStringLiteral("/drive_c/windows/temp"));
        makeDirectory(sharedPrefix + QStringLiteral("/drive_c/Program Files/CommonApp"));
        writeFile(sharedPrefix + QStringLiteral("/system.reg"), "WINE REGISTRY Version 2\n");
        writeFile(sharedPrefix + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");
        writeFile(sharedPrefix + QStringLiteral("/userdef.reg"), "WINE REGISTRY Version 2\n");
        const QString peerMarker = sharedPrefix + QStringLiteral("/drive_c/peer_marker.txt");
        writeFile(peerMarker, "peer-intact");
        const QString peerEntry = sharedPrefix + QStringLiteral("/drive_c/Program Files/CommonApp/common.exe");
        writeFile(peerEntry, minimalPe(983));
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win7','x64',?,'wine-11.23','ready',1.0,'install')", {sharedPrefix});
            const qint64 cid = identifier(db.one("SELECT id FROM containers WHERE appid='shared-wow64'"));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('peer-app','PeerApp',?,?,?,?,'',1.0,'','gui',1)",
                     {QString(64, QLatin1Char('1')), cid, QFileInfo(peerEntry).absolutePath(), peerEntry});
        }

        auto makeSnapshotFor = [&](const QString &label, const QString &installerSha, const QString &relEntry, const QByteArray &entryBytes) -> QString {
            const QString raw = temp.filePath(QStringLiteral("raw-") + label);
            makeDirectory(raw + QStringLiteral("/drive_c/windows/Fonts"));
            makeDirectory(raw + QStringLiteral("/drive_c/windows/temp"));
            writeFile(raw + QStringLiteral("/system.reg"), "WINE REGISTRY Version 2\n");
            writeFile(raw + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");
            writeFile(raw + QStringLiteral("/userdef.reg"), "WINE REGISTRY Version 2\n");
            writeFile(raw + QLatin1Char('/') + relEntry, entryBytes);
            const QString snap = temp.filePath(QStringLiteral("snap-") + label + QStringLiteral("/prefix"));
            const bool saved = savePrefixSnapshot(
                raw, snap, installerSha, {},
                {{QStringLiteral("system.reg"), sha256(raw + QStringLiteral("/system.reg"))}}, {},
                {{QStringLiteral("win_version"), QStringLiteral("win7")},
                 {QStringLiteral("arch"), QStringLiteral("x86")},
                 {QStringLiteral("wine_version"), QStringLiteral("wine-11.23")},
                 {QStringLiteral("verbs"), QJsonArray{}}});
            return saved ? snap : QString{};
        };

        Lifecycle lifecycle(paths);
        PrepareOptions prepOpts;
        prepOpts.noRea = true;

        // Scenario A: shared container is actively running -> auto-switches to dedicated container & promotes snapshot!
        const QString appA = temp.filePath(QStringLiteral("AppASetup.exe"));
        QByteArray bytesA = minimalPe(984);
        bytesA.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(appA, bytesA);
        const QString shaA = sha256(appA);
        const QByteArray exeA = minimalPe(985);
        const QString snapA = makeSnapshotFor(QStringLiteral("a"), shaA, QStringLiteral("drive_c/Program Files/AppA/appa.exe"), exeA);
        QVERIFY(!snapA.isEmpty());
        writeFile(runningFlag, "1");
        const auto prepA = lifecycle.prepare(appA, prepOpts);
        InstallOptions optsA;
        optsA.dependencies = false;
        optsA.launch = false;
        optsA.trustPreinstalledVerification = true;
        optsA.preinstallSnapshotPath = snapA;
        optsA.reviewed.expectedSha = shaA;
        optsA.reviewed.reviewedPlan = jsonInt(prepA["plan_id"]);
        optsA.reviewed.noRea = true;
        optsA.verifiedWindow = QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("main")},
            {QStringLiteral("arch"), QStringLiteral("x86")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("verified_entry"), QStringLiteral("drive_c/Program Files/AppA/appa.exe")},
            {QStringLiteral("entry_sha256"), digest(exeA)},
            {QStringLiteral("resolved_name"), QStringLiteral("应用甲")},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("has_main_window"), true},
        };
        const auto resA = lifecycle.install(appA, optsA);
        QFile::remove(runningFlag);
        QCOMPARE(value(resA, "status"), QStringLiteral("installed"));
        QVERIFY(resA["promoted_from_preinstall"].toBool());
        QVERIFY(value(resA, "container_path") != sharedPrefix);
        QCOMPARE(readFile(peerMarker), QByteArray("peer-intact"));

        // Scenario B: formal installer fails in existing shared container -> rolls back shared container (dirty.tmp gone!)
        // and recovers via verified preinstall snapshot into dedicated container!
        const QString appB = temp.filePath(QStringLiteral("AppBSetup.exe"));
        QByteArray bytesB = minimalPe(986);
        bytesB.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(appB, bytesB);
        const QString shaB = sha256(appB);
        const QByteArray exeB = minimalPe(987);
        const QString snapB = makeSnapshotFor(QStringLiteral("b"), shaB, QStringLiteral("drive_c/Program Files/AppB/appb.exe"), exeB);
        writeFile(dirtyInstallerFlag, "1");
        const auto prepB = lifecycle.prepare(appB, prepOpts);
        InstallOptions optsB;
        optsB.dependencies = false;
        optsB.launch = false;
        optsB.trustPreinstalledVerification = true;
        optsB.preinstallSnapshotPath = snapB;
        optsB.reviewed.expectedSha = shaB;
        optsB.reviewed.reviewedPlan = jsonInt(prepB["plan_id"]);
        optsB.reviewed.noRea = true;
        optsB.verifiedWindow = QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("main")},
            {QStringLiteral("arch"), QStringLiteral("x86")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("verified_entry"), QStringLiteral("drive_c/Program Files/AppB/appb.exe")},
            {QStringLiteral("entry_sha256"), digest(exeB)},
            {QStringLiteral("resolved_name"), QStringLiteral("应用乙")},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("has_main_window"), true},
        };
        const auto resB = lifecycle.install(appB, optsB);
        QFile::remove(dirtyInstallerFlag);
        QCOMPARE(value(resB, "status"), QStringLiteral("installed"));
        QVERIFY(resB["promoted_from_preinstall"].toBool());
        QVERIFY(value(resB, "container_path") != sharedPrefix);
        QVERIFY(!QFileInfo::exists(sharedPrefix + QStringLiteral("/drive_c/dirty.tmp")));
        QCOMPARE(readFile(peerMarker), QByteArray("peer-intact"));

        // Scenario C: shared container entry collision -> rolls back shared container & deploys into dedicated container!
        const QString appC = temp.filePath(QStringLiteral("AppCSetup.exe"));
        QByteArray bytesC = minimalPe(988);
        bytesC.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(appC, bytesC);
        const QString shaC = sha256(appC);
        const QByteArray exeC = minimalPe(989);
        const QString snapC = makeSnapshotFor(QStringLiteral("c"), shaC, QStringLiteral("drive_c/Program Files/CommonApp/common.exe"), exeC);
        const auto prepC = lifecycle.prepare(appC, prepOpts);
        InstallOptions optsC;
        optsC.dependencies = false;
        optsC.launch = false;
        optsC.trustPreinstalledVerification = true;
        optsC.preinstallSnapshotPath = snapC;
        optsC.reviewed.expectedSha = shaC;
        optsC.reviewed.reviewedPlan = jsonInt(prepC["plan_id"]);
        optsC.reviewed.noRea = true;
        optsC.verifiedWindow = QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("main")},
            {QStringLiteral("arch"), QStringLiteral("x86")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("verified_entry"), QStringLiteral("drive_c/Program Files/CommonApp/common.exe")},
            {QStringLiteral("entry_sha256"), digest(exeC)},
            {QStringLiteral("resolved_name"), QStringLiteral("应用丙")},
            {QStringLiteral("app_type"), QStringLiteral("gui")},
            {QStringLiteral("has_main_window"), true},
        };
        const auto resC = lifecycle.install(appC, optsC);
        QCOMPARE(value(resC, "status"), QStringLiteral("installed"));
        QVERIFY(resC["promoted_from_preinstall"].toBool());
        QVERIFY(value(resC, "container_path") != sharedPrefix);
        QCOMPARE(sha256(peerEntry), sha256(peerEntry));
        QCOMPARE(readFile(peerEntry), minimalPe(983));
    }

    void dbVerifiedCacheReusesEntryResolvedNameIconAndStrictModeRespected()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString installerExe = temp.filePath(QStringLiteral("BrandSetup_2.0.exe"));
        QByteArray nsisBytes = minimalPe(990);
        nsisBytes.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(installerExe, nsisBytes);
        const QString installerSha = sha256(installerExe);
        const QString installerMd5 = md5(installerExe);
        const QByteArray samplePng = QByteArray::fromBase64(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=");

        // Seed verified_installations DB row with verified_entry, resolved_name, icon_png_base64, and a drifted entry_sha256.
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO binaries(sha256,md5,size,file_type,framework,installer,arch,key_hash,ai_rules_revision,path,created_at) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                     {installerSha, installerMd5, nsisBytes.size(), "installer", "Win32/C++", "nsis", "x86", "k-brand", 104, installerExe, 1.0});
            const QJsonObject proof{
                {QStringLiteral("mode"), QStringLiteral("main")},
                {QStringLiteral("formal_launch_verified"), true},
                {QStringLiteral("entry_sha256"), QString(64, QLatin1Char('a'))},
                {QStringLiteral("resolved_name"), QStringLiteral("品牌工具箱")},
                {QStringLiteral("icon_png_base64"), QString::fromLatin1(samplePng.toBase64())},
            };
            db.query("INSERT INTO verified_installations(sha256,environment,result_json,created_at,md5,arch,framework,installer,win_version,recipe_json,ai_rules_revision,analysis_json,verified_entry,profile_entry,app_type,has_main_window) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     {installerSha, QStringLiteral("env-brand"), compact(proof), 2.0, installerMd5,
                      QStringLiteral("x86"), QStringLiteral("Win32/C++"), QStringLiteral("nsis"), QStringLiteral("win7"),
                      QStringLiteral("{}"), 104, QStringLiteral("{}"),
                      QStringLiteral("drive_c/Program Files/BrandApp/BrandApp.exe"), QString{}, QStringLiteral("gui"), 1});
        }

        const QString fakeWineRoot = temp.filePath(QStringLiteral("fake-wine"));
        const QString brandExePayload = temp.filePath(QStringLiteral("brand-payload.exe"));
        writeFile(brandExePayload, minimalPe(991));
        makeDirectory(fakeWineRoot + QStringLiteral("/bin"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-unix"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/loongarch64-windows"));
        makeDirectory(fakeWineRoot + QStringLiteral("/lib/wine/i386-windows"));
        auto makeScript = [&](const QString &name, const QByteArray &body) {
            const QString p = fakeWineRoot + QStringLiteral("/bin/") + name;
            writeFile(p, body);
            QFile::setPermissions(p, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        };
        makeScript(QStringLiteral("wine"),
                   "#!/bin/sh\n"
                   "if [ \"$1\" = \"--version\" ]; then echo 'wine-11.23'; exit 0; fi\n"
                   "if [ \"$1\" = \"cmd\" ]; then echo \"C:\\\\users\\\\${USER:-user}\"; exit 0; fi\n"
                   "case \"$1\" in *BrandSetup*) \n"
                   "  mkdir -p \"$WINEPREFIX/drive_c/Program Files/BrandApp\"\n"
                   "  cp \"" + brandExePayload.toUtf8() + "\" \"$WINEPREFIX/drive_c/Program Files/BrandApp/BrandApp.exe\"\n"
                   "  cp \"" + brandExePayload.toUtf8() + "\" \"$WINEPREFIX/drive_c/Program Files/BrandApp/aaa-helper.exe\"\n"
                   "  exit 0 ;; esac\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineboot"),
                   "#!/bin/sh\n"
                   "mkdir -p \"$WINEPREFIX/drive_c/windows/Fonts\" \"$WINEPREFIX/drive_c/windows/temp\" \"$WINEPREFIX/drive_c/Program Files\"\n"
                   "touch \"$WINEPREFIX/system.reg\" \"$WINEPREFIX/user.reg\" \"$WINEPREFIX/userdef.reg\"\n"
                   "exit 0\n");
        makeScript(QStringLiteral("wineserver"), "#!/bin/sh\nexit 0\n");

        const QByteArray oldXdgData = qgetenv("XDG_DATA_HOME");
        const QByteArray oldFontsNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const QByteArray oldFontsDir = qgetenv("EXE_MANAGER_FONTS_DIR");
        const QByteArray oldStrict = qgetenv("EXEHARBOR_STRICT_FORMAL_VERIFY");
        const QString xdgData = temp.filePath(QStringLiteral("xdg-data"));
        makeDirectory(xdgData + QStringLiteral("/applications"));
        qputenv("XDG_DATA_HOME", xdgData.toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");
        qunsetenv("EXE_MANAGER_FONTS_DIR");
        qunsetenv("EXEHARBOR_STRICT_FORMAL_VERIFY");
        saveWineRuntime(paths, fakeWineRoot + QStringLiteral("/bin/wine"));
        loadWineRuntime(paths);
        const auto cleanup = makeScopeGuard([&] {
            saveWineRuntime(paths, {});
            loadWineRuntime(paths);
            if (oldXdgData.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", oldXdgData);
            if (oldFontsNoSys.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
            else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", oldFontsNoSys);
            if (oldFontsDir.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_DIR");
            else qputenv("EXE_MANAGER_FONTS_DIR", oldFontsDir);
            if (oldStrict.isEmpty()) qunsetenv("EXEHARBOR_STRICT_FORMAL_VERIFY");
            else qputenv("EXEHARBOR_STRICT_FORMAL_VERIFY", oldStrict);
        });

        Lifecycle lifecycle(paths);
        PrepareOptions prepOpts;
        prepOpts.noRea = true;
        const auto prep = lifecycle.prepare(installerExe, prepOpts);
        const auto plan = prep["plan"].toObject();
        QVERIFY(plan["verified_cache_hit"].toBool());
        QCOMPARE(value(plan, "resolved_name"), QStringLiteral("品牌工具箱"));
        QCOMPARE(loadCachedInstallerIconPng(paths, installerSha), samplePng);

        // Pure L1 DB hit install (no explicit verifiedWindow): uses DB verified_entry, resolved_name, cached icon, tolerates entry_sha256 drift.
        InstallOptions opts;
        opts.dependencies = false;
        opts.launch = false;
        opts.reviewed.expectedSha = installerSha;
        opts.reviewed.reviewedPlan = jsonInt(prep["plan_id"]);
        opts.reviewed.noRea = true;
        const auto installed = lifecycle.install(installerExe, opts);
        QCOMPARE(value(installed, "status"), QStringLiteral("installed"));
        QVERIFY(value(installed, "entry").endsWith(QStringLiteral("/BrandApp.exe")));
        QCOMPARE(value(installed, "name"), QStringLiteral("品牌工具箱"));
        QVERIFY(value(installed, "desktop_file").endsWith(QStringLiteral("品牌工具箱-wine.desktop")));
        const QString iconPath = paths.root + QStringLiteral("/apps/") + value(installed, "appid") + QStringLiteral("/icon.png");
        QCOMPARE(readFile(iconPath), samplePng);

        // Component with trustPreinstalledVerification=true sets component_verified=true & preinstall_verified=true.
        const QString compExe = temp.filePath(QStringLiteral("CompSetup.exe"));
        QByteArray compBytes = minimalPe(992);
        compBytes.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(compExe, compBytes);
        const auto compPrep = lifecycle.prepare(compExe, prepOpts);
        InstallOptions compOpts;
        compOpts.dependencies = false;
        compOpts.launch = true;
        compOpts.expectedState = QStringLiteral("component");
        compOpts.trustPreinstalledVerification = true;
        compOpts.reviewed.expectedSha = sha256(compExe);
        compOpts.reviewed.reviewedPlan = jsonInt(compPrep["plan_id"]);
        compOpts.reviewed.noRea = true;
        compOpts.verifiedWindow = QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("component_registry")},
            {QStringLiteral("expected_state"), QStringLiteral("component")},
            {QStringLiteral("product_name"), QStringLiteral("Demo Component")},
            {QStringLiteral("app_type"), QStringLiteral("component")},
            {QStringLiteral("has_main_window"), false},
        };
        const auto compRes = lifecycle.install(compExe, compOpts);
        QCOMPARE(value(compRes, "status"), QStringLiteral("installed-component"));
        QVERIFY(compRes["component_verified"].toBool());
        QVERIFY(compRes["preinstall_verified"].toBool());

        // Strict mode (EXEHARBOR_STRICT_FORMAL_VERIFY=1) still rejects entry_sha256 mismatch.
        const QString strictExe = temp.filePath(QStringLiteral("BrandSetup_strict.exe"));
        QByteArray strictBytes = minimalPe(993);
        strictBytes.append("\xEF\xBE\xAD\xDE" "NullsoftInst");
        writeFile(strictExe, strictBytes);
        const auto strictPrep = lifecycle.prepare(strictExe, prepOpts);
        qputenv("EXEHARBOR_STRICT_FORMAL_VERIFY", "1");
        InstallOptions strictOpts;
        strictOpts.dependencies = false;
        strictOpts.launch = false;
        strictOpts.trustPreinstalledVerification = true;
        strictOpts.reviewed.expectedSha = sha256(strictExe);
        strictOpts.reviewed.reviewedPlan = jsonInt(strictPrep["plan_id"]);
        strictOpts.reviewed.noRea = true;
        strictOpts.verifiedWindow = QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("console")},
            {QStringLiteral("arch"), QStringLiteral("x86")},
            {QStringLiteral("win_version"), QStringLiteral("win7")},
            {QStringLiteral("verified_entry"), QStringLiteral("drive_c/Program Files/BrandApp/BrandApp.exe")},
            {QStringLiteral("entry_sha256"), QString(64, QLatin1Char('0'))},
            {QStringLiteral("app_type"), QStringLiteral("console")},
            {QStringLiteral("has_main_window"), false},
        };
        // Note: fake wine only matches *BrandSetup*, so it writes BrandApp.exe with real sha != 0*64.
        bool strictThrew = false;
        try {
            lifecycle.install(strictExe, strictOpts);
        } catch (const Error &e) {
            strictThrew = QString::fromUtf8(e.what()).contains(QStringLiteral("程序入口与试装"));
        }
        QVERIFY(strictThrew);
    }

    void officeC2rDetectionAndConfigXml()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());

        // Synthetic ProPlus2024Retail offline layout
        const QString root = temp.filePath(QStringLiteral("ProPlus2024Retail"));
        const QString dataBuild = root + QStringLiteral("/Office/Data/16.0.17928.20148");
        makeDirectory(dataBuild);

        QByteArray rootStub = minimalPe(1101);
        rootStub.append("Office\\setup32.exe\0Office\\setup64.exe\0Microsoft Office\0", 55);
        const QString rootSetup = root + QStringLiteral("/Setup.exe");
        writeFile(rootSetup, rootStub);

        QByteArray odtBoot = minimalPe(1102);
        odtBoot.append("ClickToRun\0Running ODT Configure Mode.\0/configure\0AllowCdnFallback\0", 67);
        const QString setup32 = root + QStringLiteral("/Office/Setup32.exe");
        writeFile(setup32, odtBoot);
        writeFile(root + QStringLiteral("/Office/Data/v32.cab"), QByteArray("stub"));
        writeFile(dataBuild + QStringLiteral("/stream.x86.x-none.dat"), QByteArray("x86"));
        writeFile(dataBuild + QStringLiteral("/stream.x86.zh-cn.dat"), QByteArray("zh"));
        writeFile(dataBuild + QStringLiteral("/stream.x64.x-none.dat"), QByteArray("x64"));
        writeFile(dataBuild + QStringLiteral("/stream.x64.en-us.dat"), QByteArray("en"));

        // Case A: Root Setup.exe
        const auto pkgA = detectOfficeC2rPackage(rootSetup);
        QVERIFY(pkgA.valid);
        QCOMPARE(pkgA.edition, QStringLiteral("32"));
        QCOMPARE(pkgA.language, QStringLiteral("zh-cn"));
        QCOMPARE(pkgA.productId, QStringLiteral("ProPlus2024Retail"));
        QCOMPARE(pkgA.build, QStringLiteral("16.0.17928.20148"));
        QCOMPARE(pkgA.displayName, QStringLiteral("Microsoft Office 2024"));
        QCOMPARE(QFileInfo(pkgA.bootstrapper).fileName(), QStringLiteral("Setup32.exe"));

        // Case B: Direct Office/Setup32.exe
        const auto pkgB = detectOfficeC2rPackage(setup32);
        QVERIFY(pkgB.valid);
        QCOMPARE(pkgB.mediaRoot, pkgA.mediaRoot);
        QCOMPARE(pkgB.bootstrapper, pkgA.bootstrapper);

        // Case C: Sibling odt/setup.exe + config-ltsc2024-x86.xml + ltsc2024-src/Office/Data
        const QString ltscRoot = temp.filePath(QStringLiteral("ltsc2024-src"));
        const QString ltscBuild = ltscRoot + QStringLiteral("/Office/Data/16.0.17932.20162");
        makeDirectory(ltscBuild);
        writeFile(ltscBuild + QStringLiteral("/stream.x86.x-none.dat"), QByteArray("x86"));
        writeFile(ltscBuild + QStringLiteral("/stream.x86.zh-cn.dat"), QByteArray("zh"));
        const QString odtDir = temp.filePath(QStringLiteral("odt"));
        makeDirectory(odtDir);
        const QString odtExe = odtDir + QStringLiteral("/setup.exe");
        writeFile(odtExe, odtBoot);
        writeFile(odtDir + QStringLiteral("/config-ltsc2024-x86.xml"), QByteArray(
            "<Configuration><Add SourcePath=\"C:\\ltsc2024-src\" OfficeClientEdition=\"32\" Channel=\"PerpetualVL2024\">"
            "<Product ID=\"ProPlus2024Volume\"><Language ID=\"zh-cn\" /><ExcludeApp ID=\"Teams\" /></Product>"
            "</Add></Configuration>"));
        const auto pkgC = detectOfficeC2rPackage(odtExe);
        QVERIFY(pkgC.valid);
        QCOMPARE(pkgC.productId, QStringLiteral("ProPlus2024Volume"));
        QCOMPARE(pkgC.channel, QStringLiteral("PerpetualVL2024"));
        QCOMPARE(pkgC.edition, QStringLiteral("32"));
        QCOMPARE(pkgC.language, QStringLiteral("zh-cn"));
        QCOMPARE(pkgC.displayName, QStringLiteral("Microsoft Office LTSC 2024"));
        QCOMPARE(pkgC.excludeApps, QStringList{QStringLiteral("Teams")});

        // Negative case: plain Setup.exe without Office/Data must not match
        const QString plainExe = temp.filePath(QStringLiteral("Setup.exe"));
        writeFile(plainExe, minimalPe(1103));
        const auto pkgNone = detectOfficeC2rPackage(plainExe);
        QVERIFY(!pkgNone.valid);

        // Valid XML generation
        QString err = QStringLiteral("stale");
        const QString xml = buildOfficeC2rConfigXml(pkgA, QStringLiteral("C:\\.exeharbor-c2r-src"),
                                                    QStringLiteral("C:\\logs"), &err);
        QVERIFY(err.isEmpty());
        QVERIFY(xml.contains(QStringLiteral("SourcePath=\"C:\\.exeharbor-c2r-src\"")));
        QVERIFY(xml.contains(QStringLiteral("OfficeClientEdition=\"32\"")));
        QVERIFY(xml.contains(QStringLiteral("AllowCdnFallback=\"FALSE\"")));
        QVERIFY(xml.contains(QStringLiteral("<Product ID=\"ProPlus2024Retail\">")));
        QVERIFY(xml.contains(QStringLiteral("<Language ID=\"zh-cn\" />")));
        QVERIFY(xml.contains(QStringLiteral("<Display Level=\"None\" AcceptEULA=\"TRUE\" />")));
        QVERIFY(xml.contains(QStringLiteral("<Updates Enabled=\"FALSE\" />")));

        // Boundary / XML injection rejections
        auto badProd = pkgA;
        badProd.productId = QStringLiteral("ProPlus\"/><Inject");
        QVERIFY(buildOfficeC2rConfigXml(badProd, QStringLiteral("C:\\src"), {}, &err).isEmpty());
        QVERIFY(!err.isEmpty());

        auto badEd = pkgA;
        badEd.edition = QStringLiteral("99");
        QVERIFY(buildOfficeC2rConfigXml(badEd, QStringLiteral("C:\\src"), {}, &err).isEmpty());
        QVERIFY(!err.isEmpty());

        QVERIFY(buildOfficeC2rConfigXml(pkgA, QStringLiteral("relative/path"), {}, &err).isEmpty());
        QVERIFY(!err.isEmpty());

        // analyze() end-to-end plan fields
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        const auto res = analyze(paths, rootSetup, false, false);
        QCOMPARE(value(res.plan, "installer"), QStringLiteral("office-c2r"));
        QCOMPARE(value(res.plan, "win_version"), QStringLiteral("win10"));
        QCOMPARE(value(res.plan, "arch"), QStringLiteral("x64"));
        QCOMPARE(value(res.plan, "silent_args"), QStringLiteral("/configure"));
        QCOMPARE(value(res.plan, "name"), QStringLiteral("Microsoft Office 2024"));
        QVERIFY(res.plan["dependencies"].toArray().isEmpty());
        QCOMPARE(value(res.plan["office_c2r"].toObject(), "product_id"), QStringLiteral("ProPlus2024Retail"));
    }

    void officeC2rSuiteEntriesAndDisplayNames()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString prefix = temp.filePath(QStringLiteral("prefix"));
        const QString office16 = prefix + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Office16");
        const QString c2rDir = prefix + QStringLiteral("/drive_c/Program Files/Common Files/Microsoft Shared/ClickToRun");
        makeDirectory(office16);
        makeDirectory(c2rDir);
        writeFile(prefix + QStringLiteral("/system.reg"), QByteArray("WINE REGISTRY Version 2\n"));
        writeFile(office16 + QStringLiteral("/WINWORD.EXE"), minimalPe(1201));
        writeFile(office16 + QStringLiteral("/EXCEL.EXE"), minimalPe(1202));
        writeFile(office16 + QStringLiteral("/POWERPNT.EXE"), minimalPe(1203));
        writeFile(c2rDir + QStringLiteral("/OfficeClickToRun.exe"), minimalPe(1204));

        const auto suite = findInstalledOfficeSuiteApps(prefix, QStringLiteral("32"), QStringLiteral("ProPlus2024Retail"));
        QCOMPARE(suite.size(), 3);
        QCOMPARE(suite[0].suffix, QStringLiteral("word"));
        QCOMPARE(suite[0].displayName, QStringLiteral("Microsoft Word 2024"));
        QCOMPARE(suite[1].suffix, QStringLiteral("excel"));
        QCOMPARE(suite[1].displayName, QStringLiteral("Microsoft Excel 2024"));
        QCOMPARE(suite[2].suffix, QStringLiteral("powerpoint"));
        QCOMPARE(suite[2].displayName, QStringLiteral("Microsoft PowerPoint 2024"));

        const QJsonObject plan{
            {QStringLiteral("installer"), QStringLiteral("office-c2r")},
            {QStringLiteral("office_c2r"), QJsonObject{
                {QStringLiteral("edition"), QStringLiteral("32")},
                {QStringLiteral("product_id"), QStringLiteral("ProPlus2024Retail")}
            }}
        };
        const auto candidates = entryCandidates(prefix, plan, nullptr, false);
        QCOMPARE(candidates.size(), 3);
        QVERIFY(candidates[0].endsWith(QStringLiteral("/WINWORD.EXE")));
        QVERIFY(candidates[1].endsWith(QStringLiteral("/EXCEL.EXE")));
        QVERIFY(candidates[2].endsWith(QStringLiteral("/POWERPNT.EXE")));

        QCOMPARE(resolveInstalledAppDisplayName(prefix, office16, candidates[0], QStringLiteral("Microsoft Office 2024")),
                 QStringLiteral("Microsoft Word 2024"));
        QCOMPARE(resolveInstalledAppDisplayName(prefix, office16, candidates[1], QStringLiteral("Microsoft Office 2024")),
                 QStringLiteral("Microsoft Excel 2024"));
        QCOMPARE(resolveInstalledAppDisplayName(prefix, office16, candidates[2], QStringLiteral("Microsoft Office 2024")),
                 QStringLiteral("Microsoft PowerPoint 2024"));
    }

    void officeC2rFormalInstallRegistersSuiteAppsAndCleansSymlink()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        const QString fakeWineDir = temp.filePath(QStringLiteral("fakewine"));
        makeDirectory(fakeWineDir + QStringLiteral("/bin"));
        makeDirectory(fakeWineDir + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWineDir + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWineDir + QStringLiteral("/lib/wine/loongarch64-unix"));
        makeDirectory(fakeWineDir + QStringLiteral("/lib/wine/loongarch64-windows"));
        makeDirectory(fakeWineDir + QStringLiteral("/lib/wine/i386-windows"));

        // Fake Wine binary that verifies /configure XML + pure-ASCII C:\.exeharbor-c2r-src symlink and creates Office16 suite binaries.
        const QString fakeWine = fakeWineDir + QStringLiteral("/bin/wine");
        writeFile(fakeWine, QByteArray(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then echo 'wine-11.16'; exit 0; fi\n"
            "if [ \"$1\" = \"reg\" ]; then exit 0; fi\n"
            "if [ \"$1\" = \"regedit\" ]; then touch \"$WINEPREFIX/drive_c/.firstrun-reg-applied\"; exit 0; fi\n"
            "if [ \"$2\" = \"/configure\" ]; then\n"
            "  [ -L \"$WINEPREFIX/drive_c/.exeharbor-c2r-src\" ] || exit 11\n"
            "  [ -f \"$WINEPREFIX/drive_c/.exeharbor-c2r-src/Office/Setup32.exe\" ] || exit 12\n"
            "  OUT=\"$WINEPREFIX/drive_c/Program Files (x86)/Microsoft Office/root/Office16\"\n"
            "  mkdir -p \"$OUT\"\n"
            "  printf 'MZWORD' > \"$OUT/WINWORD.EXE\"\n"
            "  printf 'MZEXCEL' > \"$OUT/EXCEL.EXE\"\n"
            "  printf 'MZPPT' > \"$OUT/POWERPNT.EXE\"\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n"));
        QFile::setPermissions(fakeWine, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        const QString fakeBoot = fakeWineDir + QStringLiteral("/bin/wineboot");
        writeFile(fakeBoot, QByteArray(
            "#!/bin/sh\n"
            "mkdir -p \"$WINEPREFIX/drive_c/windows/Fonts\" \"$WINEPREFIX/drive_c/windows/system32\" \"$WINEPREFIX/drive_c/windows/temp\"\n"
            "printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/system.reg\"\n"
            "printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/user.reg\"\n"
            "printf 'WINE REGISTRY Version 2\\n' > \"$WINEPREFIX/userdef.reg\"\n"
            "exit 0\n"));
        QFile::setPermissions(fakeBoot, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        const QString fakeServer = fakeWineDir + QStringLiteral("/bin/wineserver");
        writeFile(fakeServer, QByteArray("#!/bin/sh\nexit 0\n"));
        QFile::setPermissions(fakeServer, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

        // Build synthetic Office 2024 layout under a path containing Chinese characters (tests pure-ASCII C:\ staging!)
        const QString mediaRoot = temp.filePath(QStringLiteral("下载/ProPlus2024Retail"));
        const QString dataBuild = mediaRoot + QStringLiteral("/Office/Data/16.0.17928.20148");
        makeDirectory(dataBuild);
        QByteArray rootStub = minimalPe(1301);
        rootStub.append("Office\\setup32.exe\0Microsoft Office\0", 36);
        const QString setupExe = mediaRoot + QStringLiteral("/Setup.exe");
        writeFile(setupExe, rootStub);
        QByteArray odtBoot = minimalPe(1302);
        odtBoot.append("ClickToRun\0Running ODT Configure Mode.\0/configure\0AllowCdnFallback\0", 67);
        writeFile(mediaRoot + QStringLiteral("/Office/Setup32.exe"), odtBoot);
        writeFile(dataBuild + QStringLiteral("/stream.x86.x-none.dat"), QByteArray("x86"));
        writeFile(dataBuild + QStringLiteral("/stream.x86.zh-cn.dat"), QByteArray("zh"));

        const QByteArray oldHome = qgetenv("EXE_MANAGER_HOME");
        const QByteArray oldXdgData = qgetenv("XDG_DATA_HOME");
        const QByteArray oldFontsNoSys = qgetenv("EXE_MANAGER_FONTS_NO_SYSTEM");
        const QByteArray oldCmd = qgetenv("EXE_MANAGER_CMD");
        const QString xdgData = temp.filePath(QStringLiteral("xdg-data"));
        makeDirectory(xdgData + QStringLiteral("/applications"));
        qputenv("EXE_MANAGER_HOME", paths.root.toUtf8());
        qputenv("XDG_DATA_HOME", xdgData.toUtf8());
        qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", "1");
        qputenv("EXE_MANAGER_CMD", QByteArray("/usr/bin/exe-manager"));
        saveWineRuntime(paths, fakeWine);
        loadWineRuntime(paths);
        struct EnvGuard {
            Paths p;
            QByteArray h, x, f, c;
            ~EnvGuard() {
                saveWineRuntime(p, {});
                loadWineRuntime(p);
                if (h.isEmpty()) qunsetenv("EXE_MANAGER_HOME"); else qputenv("EXE_MANAGER_HOME", h);
                if (x.isEmpty()) qunsetenv("XDG_DATA_HOME"); else qputenv("XDG_DATA_HOME", x);
                if (f.isEmpty()) qunsetenv("EXE_MANAGER_FONTS_NO_SYSTEM"); else qputenv("EXE_MANAGER_FONTS_NO_SYSTEM", f);
                if (c.isEmpty()) qunsetenv("EXE_MANAGER_CMD"); else qputenv("EXE_MANAGER_CMD", c);
            }
        } envGuard{paths, oldHome, oldXdgData, oldFontsNoSys, oldCmd};

        Lifecycle lifecycle(paths);
        PrepareOptions prepOpts;
        prepOpts.noRea = true;
        const auto prep = lifecycle.prepare(setupExe, prepOpts);
        QCOMPARE(value(prep["plan"].toObject(), "installer"), QStringLiteral("office-c2r"));

        InstallOptions opts;
        opts.dependencies = false;
        opts.trial = false;
        opts.launch = false;
        opts.reviewed.expectedSha = sha256(setupExe);
        opts.reviewed.reviewedPlan = jsonInt(prep["plan_id"]);
        opts.reviewed.noRea = true;
        const auto res = lifecycle.install(setupExe, opts);
        QCOMPARE(value(res, "status"), QStringLiteral("installed"));
        QCOMPARE(value(res, "name"), QStringLiteral("Microsoft Word 2024"));
        QVERIFY(value(res, "entry").endsWith(QStringLiteral("/WINWORD.EXE")));
        QVERIFY(QFileInfo(value(res, "desktop_file")).isFile());
        QVERIFY(value(res, "desktop_file").endsWith(QStringLiteral("-wine.desktop")));
        QVERIFY(value(res, "desktop_file").contains(QStringLiteral("Word"), Qt::CaseInsensitive));

        // Verify symlink was cleaned up cleanly and first-run privacy registry payload was applied!
        const QString prefix = value(res, "container_path");
        QVERIFY(!prefix.contains(QStringLiteral("shared-wow64")));
        QVERIFY(!QFileInfo(prefix + QStringLiteral("/drive_c/.exeharbor-c2r-src")).exists());
        QVERIFY(!QFileInfo(prefix + QStringLiteral("/drive_c/.exeharbor-c2r-src")).isSymLink());
        QVERIFY(QFileInfo(prefix + QStringLiteral("/drive_c/.firstrun-reg-applied")).isFile());
        const QString firstRunReg = officeC2rFirstRunRegContent();
        QVERIFY(firstRunReg.contains(QStringLiteral("BootedRTM")));
        QVERIFY(firstRunReg.contains(QStringLiteral("ShownFirstRunOptin")));
        QVERIFY(firstRunReg.contains(QStringLiteral("ControllerConnectedServicesEnabled")));

        // Verify Word, Excel, and PowerPoint are all registered independently in the same dedicated container!
        const auto suiteApps = res["suite_apps"].toArray();
        QCOMPARE(suiteApps.size(), 2);
        const auto apps = lifecycle.list(false);
        QCOMPARE(apps.size(), 3);
        QSet<QString> names;
        QSet<qint64> containerIds;
        for (const auto &v : apps) {
            const auto o = v.toObject();
            names.insert(value(o, "name"));
            containerIds.insert(identifier(o, "container_id"));
            QVERIFY(QFileInfo(value(o, "desktop_file")).isFile());
        }
        QCOMPARE(containerIds.size(), 1);
        QVERIFY(names.contains(QStringLiteral("Microsoft Word 2024")));
        QVERIFY(names.contains(QStringLiteral("Microsoft Excel 2024")));
        QVERIFY(names.contains(QStringLiteral("Microsoft PowerPoint 2024")));
    }

    void officeC2rWorkerDetectionAndWine11TemplatesSnapshotPromotion()
    {
        // 1. Distinguish active C2R installer workers from resident ClickToRunSvc ("OfficeClickToRun.exe /service").
        QVERIFY(!isOfficeC2rWorkerProcess(
            QStringLiteral("officeclicktorun.exe"),
            QStringLiteral(R"(c:\program files\common files\microsoft shared\clicktorun\officeclicktorun.exe /service)")));
        QVERIFY(!isOfficeC2rWorkerProcess(
            QStringLiteral("officeclicktorun.exe"),
            QStringLiteral(R"(officeclicktorun.exe -service)")));
        QVERIFY(isOfficeC2rWorkerProcess(
            QStringLiteral("officeclicktorun.exe"),
            QStringLiteral(R"(officeclicktorun.exe platform=x86 culture=zh-cn productstoadd=proplus2024retail.16_zh-cn_x-none)")));
        QVERIFY(isOfficeC2rWorkerProcess(
            QStringLiteral("officeclicktorun.exe"),
            QStringLiteral(R"(/opt/service/officeclicktorun.exe)")));
        QVERIFY(isOfficeC2rWorkerProcess(QStringLiteral("officec2rclient.exe"), QStringLiteral("officec2rclient.exe /update")));
        QVERIFY(isOfficeC2rWorkerProcess(QStringLiteral("integrator.exe"), QStringLiteral("integrator.exe /i")));
        QVERIFY(isOfficeC2rWorkerProcess(QStringLiteral("setup32.exe"), QStringLiteral("setup32.exe /configure c:\\cfg.xml")));
        QVERIFY(!isOfficeC2rWorkerProcess(QStringLiteral("winword.exe"), QStringLiteral("winword.exe")));

        // 2. promotePreinstallSnapshot allows Wine 11.x AppData/Roaming/Microsoft/Windows/Templates -> $HOME/模板,
        //    while still rejecting any user-folder symlink escaping outside $HOME / /work/home.
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString fakeHome = temp.filePath(QStringLiteral("fake-home"));
        makeDirectory(fakeHome + QStringLiteral("/模板"));
        makeDirectory(fakeHome + QStringLiteral("/桌面"));
        const QByteArray oldHome = qgetenv("HOME");
        qputenv("HOME", fakeHome.toUtf8());
        struct HomeGuard {
            QByteArray h;
            ~HomeGuard() {
                if (h.isEmpty()) qunsetenv("HOME"); else qputenv("HOME", h);
            }
        } homeGuard{oldHome};

        const QString installerSha = QString(64, QLatin1Char('a'));
        const QString rawPrefix = temp.filePath(QStringLiteral("raw-prefix"));
        const QString winTemplatesDir = rawPrefix + QStringLiteral("/drive_c/users/tester/AppData/Roaming/Microsoft/Windows");
        makeDirectory(winTemplatesDir);
        writeFile(rawPrefix + QStringLiteral("/system.reg"), "WINE REGISTRY Version 2\n");
        writeFile(rawPrefix + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");
        writeFile(rawPrefix + QStringLiteral("/userdef.reg"), "WINE REGISTRY Version 2\n");
        QVERIFY(QFile::link(fakeHome + QStringLiteral("/桌面"), rawPrefix + QStringLiteral("/drive_c/users/tester/Desktop")));
        QVERIFY(QFile::link(fakeHome + QStringLiteral("/模板"), winTemplatesDir + QStringLiteral("/Templates")));

        const QString goodSnap = temp.filePath(QStringLiteral("good-snap/prefix"));
        QVERIFY(savePrefixSnapshot(
            rawPrefix, goodSnap, installerSha, {}, {}, {},
            {{QStringLiteral("user"), QStringLiteral("tester")},
             {QStringLiteral("win_version"), QStringLiteral("win10")},
             {QStringLiteral("wine_version"), QStringLiteral("wine-11.16")},
             {QStringLiteral("verbs"), QJsonArray{}}}));

        QString reason;
        const QString promotedPrefix = temp.filePath(QStringLiteral("promoted/prefix"));
        QVERIFY2(promotePreinstallSnapshot(goodSnap, promotedPrefix, installerSha, QStringLiteral("x64"),
                                           QStringLiteral("win10"), QStringLiteral("wine-11.16"), {}, &reason),
                 qPrintable(reason));
        QVERIFY(reason.isEmpty());
        QVERIFY(healthy(promotedPrefix));

        // Security check: Templates or Desktop pointing to /etc/passwd MUST still be rejected!
        const QString evilTemplatesSnap = temp.filePath(QStringLiteral("evil-templates-snap/prefix"));
        QVERIFY(savePrefixSnapshot(
            rawPrefix, evilTemplatesSnap, installerSha, {}, {}, {},
            {{QStringLiteral("user"), QStringLiteral("tester")},
             {QStringLiteral("win_version"), QStringLiteral("win10")},
             {QStringLiteral("wine_version"), QStringLiteral("wine-11.16")},
             {QStringLiteral("verbs"), QJsonArray{}}}));
        const QString evilTemplatesLink = evilTemplatesSnap + QStringLiteral("/drive_c/users/tester/AppData/Roaming/Microsoft/Windows/Templates");
        QVERIFY(QFile::remove(evilTemplatesLink));
        QVERIFY(QFile::link(QStringLiteral("/etc/passwd"), evilTemplatesLink));
        QVERIFY(!promotePreinstallSnapshot(evilTemplatesSnap, temp.filePath(QStringLiteral("evil-out-1")),
                                           installerSha, QStringLiteral("x64"),
                                           QStringLiteral("win10"), QStringLiteral("wine-11.16"), {}, &reason));
        QCOMPARE(reason, QStringLiteral("snapshot_unsafe_symlink"));
        QVERIFY(!QFileInfo::exists(temp.filePath(QStringLiteral("evil-out-1"))));

        const QString evilDesktopSnap = temp.filePath(QStringLiteral("evil-desktop-snap/prefix"));
        QVERIFY(savePrefixSnapshot(
            rawPrefix, evilDesktopSnap, installerSha, {}, {}, {},
            {{QStringLiteral("user"), QStringLiteral("tester")},
             {QStringLiteral("win_version"), QStringLiteral("win10")},
             {QStringLiteral("wine_version"), QStringLiteral("wine-11.16")},
             {QStringLiteral("verbs"), QJsonArray{}}}));
        const QString evilDesktopLink = evilDesktopSnap + QStringLiteral("/drive_c/users/tester/Desktop");
        QVERIFY(QFile::remove(evilDesktopLink));
        QVERIFY(QFile::link(QStringLiteral("/etc/passwd"), evilDesktopLink));
        QVERIFY(!promotePreinstallSnapshot(evilDesktopSnap, temp.filePath(QStringLiteral("evil-out-2")),
                                           installerSha, QStringLiteral("x64"),
                                           QStringLiteral("win10"), QStringLiteral("wine-11.16"), {}, &reason));
        QCOMPARE(reason, QStringLiteral("snapshot_unsafe_symlink"));
        QVERIFY(!QFileInfo::exists(temp.filePath(QStringLiteral("evil-out-2"))));
    }

    void debManifestYamlRoundTripAndSecurityValidation()
    {
        // 1. Debian version splitter
        QString up, rev;
        splitDebianVersion(QStringLiteral("3.4.5-1"), up, rev);
        QCOMPARE(up, QStringLiteral("3.4.5"));
        QCOMPARE(rev, QStringLiteral("1"));
        splitDebianVersion(QStringLiteral("24.09"), up, rev);
        QCOMPARE(up, QStringLiteral("24.09"));
        QCOMPARE(rev, QStringLiteral("0"));
        splitDebianVersion(QStringLiteral("1:8.7.5-2exeharbor1"), up, rev);
        QCOMPARE(up, QStringLiteral("8.7.5"));
        QCOMPARE(rev, QStringLiteral("2exeharbor1"));

        // 2. Full YAML serialize -> parse round-trip with Unicode, colons, quotes, and multi-app entries
        DebPackageManifest src;
        src.valid = true;
        src.schemaVersion = DebManifestSchemaVersion;
        src.format = QStringLiteral("exeharbor-wine-deb");
        src.generatorName = QStringLiteral("ExeHarbor");
        src.generatorVersion = QStringLiteral("0.1.0");
        src.packagerRevision = 1;
        src.builtAt = QStringLiteral("2026-12-18T02:00:00Z");
        src.packageName = QStringLiteral("acme-office-suite");
        src.packageVersion = QStringLiteral("2024.16.0-1exeharbor1");
        src.upstreamVersion = QStringLiteral("2024.16.0");
        src.packagingRevision = QStringLiteral("1exeharbor1");
        src.architecture = QStringLiteral("amd64");
        src.section = QStringLiteral("editors");
        src.publisher = QStringLiteral("Acme \"中文\" Corp: Ltd");
        src.maintainer = QStringLiteral("Acme <rel@acme.example>");
        src.homepage = QStringLiteral("https://acme.example/suite");
        src.summary = QStringLiteral("Acme 套件: Word & Excel");
        src.installRoot = QStringLiteral("/opt/exeharbor-apps/acme-office-suite");
        src.containerReleaseDir = QStringLiteral("/opt/exeharbor-apps");
        src.releaseMode = QStringLiteral("system");
        src.registryPath = QStringLiteral("/usr/share/exeharbor/packages/acme-office-suite.yaml");
        src.runtimeKind = QStringLiteral("wine");
        src.runtimeBundled = true;
        src.runtimeWineVersion = QStringLiteral("wine-11.16");
        src.runtimeWinePath = QStringLiteral("/opt/exeharbor-apps/acme-office-suite/wine");
        src.runtimeWow64 = true;
        src.runtimeNativeArch = QStringLiteral("x86_64");
        src.runtimeTranslationLayer = QStringLiteral("native_wow64");

        DebContainerSpec c1;
        c1.key = QStringLiteral("c1-win10-x64");
        c1.winVersion = QStringLiteral("win10");
        c1.arch = QStringLiteral("x64");
        c1.wineVersion = QStringLiteral("wine-11.16");
        c1.templatePath = QStringLiteral("/opt/exeharbor-apps/acme-office-suite/template/c1-win10-x64");
        c1.origUser = QStringLiteral("loongson");
        src.containers.append(c1);

        DebAppSpec a1;
        a1.appid = debManagedAppId(src.packageName, QStringLiteral("word"));
        a1.sourceAppid = QStringLiteral("word-1");
        a1.slug = QStringLiteral("word");
        a1.name = QStringLiteral("文字处理 \"2024\": 专业版");
        a1.appType = QStringLiteral("gui");
        a1.hasMainWindow = true;
        a1.containerKey = c1.key;
        a1.entryRel = QStringLiteral("drive_c/Program Files/Acme/word.exe");
        a1.installDirRel = QStringLiteral("drive_c/Program Files/Acme");
        a1.launcher = QStringLiteral("/usr/bin/acme-office-suite-word");
        a1.wrapper = QStringLiteral("/opt/exeharbor-apps/acme-office-suite/bin/acme-office-suite-word");
        a1.desktopFile = QStringLiteral("/usr/share/applications/acme-office-suite-word.desktop");
        a1.iconName = QStringLiteral("acme-office-suite-word");
        a1.iconPath = QStringLiteral("/usr/share/icons/hicolor/128x128/apps/acme-office-suite-word.png");
        a1.exeSha256 = QString(64, QLatin1Char('1'));
        a1.peProductName = QStringLiteral("Acme Word");
        a1.peProductVersion = QStringLiteral("16.0.17928");
        a1.registryDisplayVersion = QStringLiteral("16.0.17928.20148");
        src.apps.append(a1);

        const QString yaml = serializeDebPackageManifestYaml(src);
        QVERIFY(yaml.contains(QStringLiteral("schema_version: 1")));
        QVERIFY(yaml.contains(QStringLiteral("format: \"exeharbor-wine-deb\"")));
        QVERIFY(yaml.contains(QStringLiteral("upstream_version: \"2024.16.0\"")));
        QVERIFY(yaml.contains(QStringLiteral("wine_version: \"wine-11.16\"")));

        QString parseErr;
        const auto parsed = parseDebPackageManifestYaml(yaml, QStringLiteral("/usr/share/exeharbor/packages/acme-office-suite.yaml"), &parseErr);
        QVERIFY2(parsed.valid, qPrintable(parseErr));
        QVERIFY(parseErr.isEmpty());
        QCOMPARE(parsed.schemaVersion, 1);
        QCOMPARE(parsed.packageName, src.packageName);
        QCOMPARE(parsed.packageVersion, src.packageVersion);
        QCOMPARE(parsed.upstreamVersion, src.upstreamVersion);
        QCOMPARE(parsed.packagingRevision, src.packagingRevision);
        QCOMPARE(parsed.publisher, src.publisher);
        QCOMPARE(parsed.summary, src.summary);
        QCOMPARE(parsed.runtimeBundled, true);
        QCOMPARE(parsed.runtimeWineVersion, QStringLiteral("wine-11.16"));
        QCOMPARE(parsed.runtimeWow64, true);
        QCOMPARE(parsed.containers.size(), 1);
        QCOMPARE(parsed.containers.first().origUser, QStringLiteral("loongson"));
        QCOMPARE(parsed.apps.size(), 1);
        QCOMPARE(parsed.apps.first().name, a1.name);
        QCOMPARE(parsed.apps.first().peProductVersion, a1.peProductVersion);
        QCOMPARE(parsed.apps.first().registryDisplayVersion, a1.registryDisplayVersion);

        // 3. Security & malformed YAML rejection checks (errorOut must always be populated on failure)
        auto expectInvalid = [&](const QString &mutated, const char *label) {
            QString err = QStringLiteral("stale");
            const auto bad = parseDebPackageManifestYaml(mutated, {}, &err);
            QVERIFY2(!bad.valid, label);
            QVERIFY2(!err.isEmpty(), label);
        };
        expectInvalid(QString(yaml).replace(QStringLiteral("schema_version: 1"), QStringLiteral("schema_version: 99")), "bad schema");
        expectInvalid(QString(yaml).replace(QStringLiteral("exeharbor-wine-deb"), QStringLiteral("evil-format")), "bad format");
        expectInvalid(QString(yaml).replace(QStringLiteral("/opt/exeharbor-apps/acme-office-suite"), QStringLiteral("/etc/acme-office-suite")), "etc install_root");
        expectInvalid(QString(yaml).replace(QStringLiteral("wine_path: \"/opt/exeharbor-apps/acme-office-suite/wine\""), QStringLiteral("wine_path: \"/tmp/evil-wine\"")), "escaping wine_path");
        expectInvalid(QString(yaml).replace(QStringLiteral("drive_c/Program Files/Acme/word.exe"), QStringLiteral("drive_c/../../etc/passwd")), "entry traversal");
        expectInvalid(QString(yaml).replace(QStringLiteral("container_release_dir: \"/opt/exeharbor-apps\""), QStringLiteral("container_release_dir: \"/usr/local\"")), "forbidden release dir");
        expectInvalid(QStringLiteral("schema_version: 1\n\tformat: \"exeharbor-wine-deb\"\n"), "tab indent");
        expectInvalid(QStringLiteral("schema_version: 1\nformat: \"unterminated\n"), "unterminated quote");
        expectInvalid(QString(yaml).replace(QStringLiteral("summary: \"Acme 套件: Word & Excel\""),
                                            QStringLiteral("summary: \"Acme\\u0000Suite\"")), "nul unicode escape");
        expectInvalid(QString(yaml).replace(QStringLiteral("summary: \"Acme 套件: Word & Excel\""),
                                            QStringLiteral("summary: \"Acme\\u+041Suite\"")), "non-hex unicode escape");
        {
            DebPackageManifest dupC = src;
            dupC.containers.append(c1);
            expectInvalid(serializeDebPackageManifestYaml(dupC), "duplicate container key");
        }

        // 4. Trusted registry checks: reject symlink manifest & package.name filename mismatch
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString regDir = temp.filePath(QStringLiteral("registry"));
        makeDirectory(regDir);
        const QByteArray oldReg = qgetenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR");
        qputenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR", regDir.toUtf8());
        const auto restoreReg = makeScopeGuard([&] {
            if (oldReg.isEmpty()) qunsetenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR");
            else qputenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR", oldReg);
        });

        const QString mismatchFile = regDir + QStringLiteral("/other-name.yaml");
        writeFile(mismatchFile, yaml.toUtf8());
        QString loadErr;
        QVERIFY(!loadDebPackageManifest(mismatchFile, true, &loadErr).valid);
        QVERIFY(!loadErr.isEmpty());

        const QString outsideYaml = temp.filePath(QStringLiteral("outside.yaml"));
        writeFile(outsideYaml, yaml.toUtf8());
        const QString symYaml = regDir + QStringLiteral("/acme-office-suite.yaml");
        QVERIFY(QFile::link(outsideYaml, symYaml));
        QVERIFY(!loadDebPackageManifest(symYaml, true, &loadErr).valid);
        QVERIFY(!loadErr.isEmpty());
    }

    void packageDebYamlManifestAndExeHarborManagedLifecycle()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths buildPaths = Paths::under(temp.filePath(QStringLiteral("builder-home")));
        buildPaths.ensure();

        // 1. Create a minimal installed app + fake Wine runtime in builder home
        const QString prefix = buildPaths.root + QStringLiteral("/containers/shared-wow64/win10-x64");
        const QString appDir = prefix + QStringLiteral("/drive_c/Program Files/NotePadDemo");
        makeDirectory(appDir);
        makeDirectory(prefix + QStringLiteral("/drive_c/users/loongson"));
        makeDirectory(prefix + QStringLiteral("/dosdevices"));
        const QString appExe = appDir + QStringLiteral("/notepaddemo.exe");
        writeFile(appExe, minimalPe(1401));
        writeFile(prefix + QStringLiteral("/system.reg"),
                  "WINE REGISTRY Version 2\n\n"
                  "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\NotePadDemo]\n"
                  "\"DisplayName\"=\"NotePad Demo\"\n"
                  "\"DisplayVersion\"=\"5.2.1\"\n"
                  "\"Publisher\"=\"Demo Labs\"\n"
                  "\"InstallLocation\"=\"C:\\\\Program Files\\\\NotePadDemo\"\n"
                  "\"DisplayIcon\"=\"C:\\\\Program Files\\\\NotePadDemo\\\\notepaddemo.exe\"\n");
        writeFile(prefix + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");
        writeFile(prefix + QStringLiteral("/userdef.reg"), "WINE REGISTRY Version 2\n");

        const QString fakeWine = temp.filePath(QStringLiteral("fake-wine"));
        makeDirectory(fakeWine + QStringLiteral("/bin"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
        makeDirectory(fakeWine + QStringLiteral("/lib/wine/i386-windows"));
        const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        writeFile(fakeWine + QStringLiteral("/bin/wine"),
                  QByteArray("#!/bin/sh\n"
                             "if [ \"$1\" = \"--version\" ]; then echo 'wine-11.16'; exit 0; fi\n"
                             "printf '%s|%s\\n' \"$WINEPREFIX\" \"$*\" > \"$WINEPREFIX/.bundled-wine-ran\"\n"
                             "exit 0\n"),
                  execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
        writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);

        {
            Database db(buildPaths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('shared-wow64','win10','x64',?,'wine-11.16','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('notepaddemo-1','NotePad Demo',?,?,?,?,'',1.0,'setup.exe','gui',1)",
                     {sha256(appExe), cid, appDir, appExe});
        }

        const QByteArray oldRegEnv = qgetenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR");
        const QByteArray oldHomeEnv = qgetenv("HOME");
        const QByteArray oldXdgDataEnv = qgetenv("XDG_DATA_HOME");
        const auto restoreEnv = makeScopeGuard([&] {
            saveWineRuntime(buildPaths, {});
            loadWineRuntime(buildPaths);
            if (oldRegEnv.isEmpty()) qunsetenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR");
            else qputenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR", oldRegEnv);
            if (oldHomeEnv.isEmpty()) qunsetenv("HOME");
            else qputenv("HOME", oldHomeEnv);
            if (oldXdgDataEnv.isEmpty()) qunsetenv("XDG_DATA_HOME");
            else qputenv("XDG_DATA_HOME", oldXdgDataEnv);
        });
        saveWineRuntime(buildPaths, fakeWine);
        loadWineRuntime(buildPaths);

        // 2. Build real .deb package with $HOME release path so target-system install simulation runs completely unprivileged!
        const QString outDir = temp.filePath(QStringLiteral("deb-out"));
        const QJsonObject spec{
            {"app_ids", QJsonArray{QStringLiteral("notepaddemo-1")}},
            {"package", QStringLiteral("notepad-demo")},
            {"version", QStringLiteral("5.2.1-1exeharbor1")},
            {"publisher", QStringLiteral("Demo Labs")},
            {"maintainer_email", QStringLiteral("pkg@demo.example")},
            {"architecture", QStringLiteral("amd64")},
            {"section", QStringLiteral("editors")},
            {"summary", QStringLiteral("NotePad Demo Editor")},
            {"description", QStringLiteral("Packaged with YAML metadata")},
            {"include_wine", true},
            {"container_release_dir", QStringLiteral("$HOME/.local/share/exeharbor-packaged")},
            {"output_dir", outDir},
        };
        const auto built = buildPackageDeb(buildPaths, spec);
        QCOMPARE(value(built, "status"), QStringLiteral("packaged"));
        QCOMPARE(value(built, "upstream_version"), QStringLiteral("5.2.1"));
        QCOMPARE(value(built, "packaging_revision"), QStringLiteral("1exeharbor1"));
        QCOMPARE(value(built, "manifest_yaml_path"), QStringLiteral("/opt/exeharbor-apps/notepad-demo/exeharbor-app.yaml"));
        QCOMPARE(value(built, "registry_yaml_path"), QStringLiteral("/usr/share/exeharbor/packages/notepad-demo.yaml"));

        // 3. Extract .deb and verify upstream control headers, .desktop X-ExeHarbor-* keys, version-stamped scripts, & YAML!
        const QString extracted = temp.filePath(QStringLiteral("deb-root"));
        const QString ctrlDir = temp.filePath(QStringLiteral("deb-ctrl"));
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-x"), value(built, "deb_path"), extracted}, 15000).exitCode, 0);
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-e"), value(built, "deb_path"), ctrlDir}, 15000).exitCode, 0);

        const QByteArray ctrlBytes = readFile(ctrlDir + QStringLiteral("/control"));
        QVERIFY(ctrlBytes.contains("X-ExeHarbor-Format: exeharbor-wine-deb/1"));
        QVERIFY(ctrlBytes.contains("X-ExeHarbor-Wine-Version: wine-11.16"));

        const QByteArray desktopBytes = readFile(extracted + QStringLiteral("/usr/share/applications/notepad-demo.desktop"));
        QVERIFY(desktopBytes.contains("X-ExeHarbor-Package=notepad-demo"));
        QVERIFY(desktopBytes.contains("X-ExeHarbor-Version=5.2.1-1exeharbor1"));
        QVERIFY(desktopBytes.contains("X-ExeHarbor-AppId=deb-notepad-demo-notepad-demo"));
        QVERIFY(desktopBytes.contains("X-ExeHarbor-Manifest=/usr/share/exeharbor/packages/notepad-demo.yaml"));

        const QString pkgYamlFile = extracted + QStringLiteral("/opt/exeharbor-apps/notepad-demo/exeharbor-app.yaml");
        const QString regYamlFile = extracted + QStringLiteral("/usr/share/exeharbor/packages/notepad-demo.yaml");
        QVERIFY(QFileInfo(pkgYamlFile).isFile());
        QVERIFY(QFileInfo(regYamlFile).isFile());
        QCOMPARE(readFile(pkgYamlFile), readFile(regYamlFile));

        QString parseErr;
        const auto rawManifest = loadDebPackageManifest(regYamlFile, false, &parseErr);
        QVERIFY2(rawManifest.valid, qPrintable(parseErr));
        QCOMPARE(rawManifest.packageName, QStringLiteral("notepad-demo"));
        QCOMPARE(rawManifest.packageVersion, QStringLiteral("5.2.1-1exeharbor1"));
        QCOMPARE(rawManifest.upstreamVersion, QStringLiteral("5.2.1"));
        QCOMPARE(rawManifest.runtimeWineVersion, QStringLiteral("wine-11.16"));
        QCOMPARE(rawManifest.runtimeBundled, true);
        QCOMPARE(rawManifest.containers.first().origUser, QStringLiteral("loongson"));

        // 4. Simulate installing that DEB on a brand-new machine with a fresh ExeHarbor database!
        const QString targetHome = temp.filePath(QStringLiteral("target-user-home"));
        const QString targetXdg = targetHome + QStringLiteral("/.local/share");
        const QString sandboxRegDir = temp.filePath(QStringLiteral("sandbox-registry"));
        makeDirectory(targetHome + QStringLiteral("/Desktop"));
        makeDirectory(targetXdg);
        makeDirectory(sandboxRegDir);
        qputenv("HOME", targetHome.toUtf8());
        qputenv("XDG_DATA_HOME", targetXdg.toUtf8());
        qputenv("EXE_MANAGER_PACKAGE_REGISTRY_DIR", sandboxRegDir.toUtf8());

        // Rewrite install_root / wine_path / template_path / icon_path in sandbox manifest to point to our extracted tree
        QString sandboxYaml = QString::fromUtf8(readFile(regYamlFile));
        sandboxYaml.replace(QStringLiteral("\"/opt/exeharbor-apps/notepad-demo"),
                            QStringLiteral("\"") + extracted + QStringLiteral("/opt/exeharbor-apps/notepad-demo"));
        sandboxYaml.replace(QStringLiteral("\"/usr/share/icons/"),
                            QStringLiteral("\"") + extracted + QStringLiteral("/usr/share/icons/"));
        const QString installedRegYaml = sandboxRegDir + QStringLiteral("/notepad-demo.yaml");
        writeFile(installedRegYaml, sandboxYaml.toUtf8());

        const Paths targetPaths = Paths::under(targetHome + QStringLiteral("/.local/share/exe-manager"));
        targetPaths.ensure();
        Lifecycle targetLifecycle(targetPaths);

        // Auto-discovery into empty DB!
        const auto listed = targetLifecycle.list(true);
        QCOMPARE(listed.size(), 1);
        const auto debApp = listed.first().toObject();
        const QString managedId = value(debApp, "appid");
        QCOMPARE(managedId, QStringLiteral("deb-notepad-demo-notepad-demo"));
        QCOMPARE(value(debApp, "source_kind"), QStringLiteral("deb"));
        QCOMPARE(value(debApp, "deb_package"), QStringLiteral("notepad-demo"));
        QCOMPARE(value(debApp, "deb_version"), QStringLiteral("5.2.1-1exeharbor1"));
        QCOMPARE(value(debApp, "deb_upstream_version"), QStringLiteral("5.2.1"));
        QCOMPARE(value(debApp, "deb_wine_version"), QStringLiteral("wine-11.16"));
        QCOMPARE(debApp.value(QStringLiteral("deb_bundled_wine")).toBool(), true);
        QCOMPARE(debApp.value(QStringLiteral("entry_exists")).toBool(), true);
        QCOMPARE(debApp.value(QStringLiteral("deb_container_seeded")).toBool(), false);
        QCOMPARE(debApp.value(QStringLiteral("can_purge")).toBool(), true);
        QCOMPARE(debApp.value(QStringLiteral("app_running")).toBool(), false);

        // Security check: tampering containers.path in SQLite must be rejected by validatedPrefix!
        {
            QJsonObject tamperedContainer;
            tamperedContainer["source_kind"] = QStringLiteral("deb");
            tamperedContainer["appid"] = debContainerOwnerId(QStringLiteral("notepad-demo"), QStringLiteral("c1-win10-x64"));
            tamperedContainer["win_version"] = QStringLiteral("win10");
            tamperedContainer["arch"] = QStringLiteral("x64");
            tamperedContainer["deb_manifest"] = installedRegYaml;
            tamperedContainer["path"] = QStringLiteral("/etc/evil");
            QVERIFY_EXCEPTION_THROWN(validatedPrefix(targetPaths, tamperedContainer), Error);
        }

        // Launch via ExeHarbor -> seeds container on demand with version stamp AND runs DEB's bundled Wine!
        const auto runRes = targetLifecycle.manage(QStringLiteral("run"), managedId, true);
        QCOMPARE(value(runRes, "appid"), managedId);
        const QString seededPrefix = value(debApp, "container_path");
        QCOMPARE(readDebContainerVersionStamp(seededPrefix), QStringLiteral("notepad-demo:5.2.1-1exeharbor1"));
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo(seededPrefix + QStringLiteral("/.bundled-wine-ran")).isFile(), 5000);
        const QByteArray ranEvidence = readFile(seededPrefix + QStringLiteral("/.bundled-wine-ran"));
        QVERIFY(ranEvidence.contains(seededPrefix.toUtf8()));

        // Re-list confirms container is seeded and version stamp matches!
        const auto listedAfterRun = targetLifecycle.list(true);
        QCOMPARE(listedAfterRun.size(), 1);
        QCOMPARE(listedAfterRun.first().toObject().value(QStringLiteral("deb_container_seeded")).toBool(), true);
        QCOMPARE(value(listedAfterRun.first().toObject(), "deb_container_version_stamp"),
                 QStringLiteral("notepad-demo:5.2.1-1exeharbor1"));

        // Uninstall with purge -> removes sandbox manifest, purges $HOME container, cleans DB rows!
        const auto uninst = targetLifecycle.manage(QStringLiteral("uninstall"), managedId, true);
        QCOMPARE(uninst.value(QStringLiteral("purged")).toBool(), true);
        QCOMPARE(value(uninst, "deb_package"), QStringLiteral("notepad-demo"));
        QVERIFY(!QFileInfo::exists(installedRegYaml));
        QVERIFY(!QFileInfo::exists(seededPrefix));
        QCOMPARE(targetLifecycle.list(true).size(), 0);

        // External removal sync: re-create manifest -> list sees it -> remove manifest externally -> list auto-prunes!
        writeFile(installedRegYaml, sandboxYaml.toUtf8());
        QCOMPARE(targetLifecycle.list(true).size(), 1);
        QVERIFY(QFile::remove(installedRegYaml));
        QCOMPARE(targetLifecycle.list(true).size(), 0);
    }

    void wine11ReparsePointParserAndDebMaterialization()
    {
        auto makeReparseBlob = [](quint32 tag, const QString &subName, const QString &printName, quint32 flags = 0) -> QByteArray {
            auto toUtf16Le = [](const QString &s) {
                QByteArray out;
                out.reserve(s.size() * 2 + 2);
                for (const QChar ch : s) {
                    const quint16 u = ch.unicode();
                    out.append(char(u & 0xff));
                    out.append(char((u >> 8) & 0xff));
                }
                return out;
            };
            const QByteArray subBytes = toUtf16Le(subName);
            const QByteArray prtBytes = toUtf16Le(printName);
            QByteArray pathBuf = subBytes;
            pathBuf.append('\0');
            pathBuf.append('\0');
            const quint16 prtOff = quint16(pathBuf.size());
            pathBuf.append(prtBytes);
            pathBuf.append('\0');
            pathBuf.append('\0');

            const bool isSymlink = (tag == 0xA000000Cu);
            const quint16 headerPayload = isSymlink ? 12u : 8u;
            const quint16 dataLen = quint16(headerPayload + pathBuf.size());
            QByteArray blob;
            auto append16 = [&](quint16 v) {
                blob.append(char(v & 0xff));
                blob.append(char((v >> 8) & 0xff));
            };
            auto append32 = [&](quint32 v) {
                blob.append(char(v & 0xff));
                blob.append(char((v >> 8) & 0xff));
                blob.append(char((v >> 16) & 0xff));
                blob.append(char((v >> 24) & 0xff));
            };
            append32(tag);
            append16(dataLen);
            append16(0);
            append16(0);
            append16(quint16(subBytes.size()));
            append16(prtOff);
            append16(quint16(prtBytes.size()));
            if (isSymlink)
                append32(flags);
            blob.append(pathBuf);
            return blob;
        };

        // 1. Valid Wine 11 REPARSE_DATA_BUFFER parsing (symlink abs, symlink rel, mount point)
        {
            QString err = QStringLiteral("stale");
            const QByteArray absBlob = makeReparseBlob(
                0xA000000Cu,
                QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared\ClickToRun\AppvIsvSubsystems32.dll)"),
                QStringLiteral(R"(\\?\C:\Program Files\Common Files\Microsoft Shared\ClickToRun\AppvIsvSubsystems32.dll)"),
                0);
            const auto parsed = parseWineReparseBuffer(absBlob, &err);
            QVERIFY2(parsed.valid, qPrintable(err));
            QVERIFY(err.isEmpty());
            QCOMPARE(parsed.tag, quint32(0xA000000Cu));
            QCOMPARE(parsed.relative, false);
            QCOMPARE(parsed.substituteName,
                     QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared\ClickToRun\AppvIsvSubsystems32.dll)"));

            const QByteArray relBlob = makeReparseBlob(
                0xA000000Cu, QStringLiteral(R"(..\Client\C2R32.dll)"), QStringLiteral(R"(..\Client\C2R32.dll)"), 1u);
            const auto parsedRel = parseWineReparseBuffer(relBlob, &err);
            QVERIFY2(parsedRel.valid, qPrintable(err));
            QCOMPARE(parsedRel.relative, true);
            QCOMPARE(parsedRel.substituteName, QStringLiteral(R"(..\Client\C2R32.dll)"));

            const QByteArray mpBlob = makeReparseBlob(
                0xA0000003u, QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared)"),
                QStringLiteral(R"(C:\Program Files\Common Files\Microsoft Shared)"));
            const auto parsedMp = parseWineReparseBuffer(mpBlob, &err);
            QVERIFY2(parsedMp.valid, qPrintable(err));
            QCOMPARE(parsedMp.tag, quint32(0xA0000003u));
            QCOMPARE(parsedMp.relative, false);
            QCOMPARE(parsedMp.substituteName, QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared)"));
        }

        // 2. Malformed / truncated / out-of-bounds REPARSE_DATA_BUFFER rejection
        {
            auto expectBad = [](const QByteArray &blob, const char *label) {
                QString err;
                const auto r = parseWineReparseBuffer(blob, &err);
                QVERIFY2(!r.valid, label);
                QVERIFY2(!err.isEmpty(), label);
            };
            expectBad(QByteArray(), "empty");
            expectBad(QByteArray(12, '\0'), "too short");
            expectBad(makeReparseBlob(0x8000001Bu, QStringLiteral(R"(\??\C:\foo.dll)"), {}), "unsupported tag");

            QByteArray truncLen = makeReparseBlob(0xA000000Cu, QStringLiteral(R"(\??\C:\a.dll)"), {});
            truncLen[4] = char(0xff);
            truncLen[5] = char(0x7f); // ReparseDataLength >> buffer size
            expectBad(truncLen, "ReparseDataLength overflow");

            QByteArray oddSlice = makeReparseBlob(0xA000000Cu, QStringLiteral(R"(\??\C:\a.dll)"), {});
            oddSlice[10] = char(3); // misaligned SubstituteNameLength
            oddSlice[11] = char(0);
            expectBad(oddSlice, "misaligned UTF-16LE length");

            QByteArray oobSlice = makeReparseBlob(0xA000000Cu, QStringLiteral(R"(\??\C:\a.dll)"), {});
            oobSlice[8] = char(0xf0); // SubstituteNameOffset past objEnd
            oobSlice[9] = char(0x00);
            expectBad(oobSlice, "SubstituteNameOffset past objEnd");

            // Embedded control char inside UTF-16LE target
            expectBad(makeReparseBlob(0xA000000Cu, QStringLiteral("\\??\\C:\\bad\npath.dll"), {}), "control char");
        }

        // 3. Wine registry \xXXXX Unicode decoding & multi-app DEB materialization end-to-end
        QTemporaryDir temp;
        QVERIFY(temp.isValid());

        // Verify current temp filesystem supports user.* xattrs (skip xattr-dependent filesystem test only if ENOTSUP)
        const QString xattrProbe = temp.filePath(QStringLiteral("xattr.probe"));
        writeFile(xattrProbe, QByteArray("1"));
        const QByteArray probeVal("ok");
        const bool xattrSupported = (::lsetxattr(QFile::encodeName(xattrProbe).constData(),
                                                 "user.WINEREPARSE", probeVal.constData(),
                                                 size_t(probeVal.size()), 0) == 0);
        if (!xattrSupported)
            QSKIP("Filesystem under temporary directory does not support user.* xattrs");

        const Paths paths = Paths::under(temp.filePath(QStringLiteral("home")));
        paths.ensure();

        const QString prefix = paths.root + QStringLiteral("/containers/office-test/win10-x64");
        const QString c2rDir = prefix + QStringLiteral("/drive_c/Program Files/Common Files/Microsoft Shared/ClickToRun");
        const QString officeDir = prefix + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Office16");
        const QString clientDir = prefix + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Client");
        makeDirectory(c2rDir);
        makeDirectory(officeDir);
        makeDirectory(clientDir);
        makeDirectory(prefix + QStringLiteral("/drive_c/users/loongson"));
        makeDirectory(prefix + QStringLiteral("/dosdevices"));

        const QByteArray realAppvPayload("REAL_APPV_ISV_SUBSYSTEMS_32_DLL_PAYLOAD");
        const QByteArray realC2rPayload("REAL_C2R_32_DLL_PAYLOAD");
        writeFile(c2rDir + QStringLiteral("/AppvIsvSubsystems32.dll"), realAppvPayload);
        writeFile(c2rDir + QStringLiteral("/C2R32.dll"), realC2rPayload);
        const QString wordExe = officeDir + QStringLiteral("/WINWORD.EXE");
        const QString excelExe = officeDir + QStringLiteral("/EXCEL.EXE");
        writeFile(wordExe, minimalPe(1501));
        writeFile(excelExe, minimalPe(1502));

        // Wine system.reg with \x4e13\x4e1a\x589e\x5f3a\x7248 ("专业增强版")
        writeFile(prefix + QStringLiteral("/system.reg"),
                  "WINE REGISTRY Version 2\n\n"
                  "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\ProPlus2024Retail]\n"
                  "\"DisplayName\"=\"Microsoft Office \\x4e13\\x4e1a\\x589e\\x5f3a\\x7248 2024 - zh-cn\"\n"
                  "\"DisplayVersion\"=\"16.0.17928.20148\"\n"
                  "\"Publisher\"=\"Microsoft Corporation\"\n"
                  "\"InstallLocation\"=\"C:\\\\Program Files (x86)\\\\Microsoft Office\"\n");
        writeFile(prefix + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");

        const auto regMeta = extractWineRegistryMetadata(prefix, officeDir, wordExe, QStringLiteral("Microsoft Word 2024"));
        QVERIFY(regMeta.found);
        QCOMPARE(regMeta.displayName, QStringLiteral("Microsoft Office 专业增强版 2024 - zh-cn"));

        // Create real Wine 11 reparse points (0-byte file / empty dir ending with '?' + user.WINEREPARSE xattr)
        auto attachReparse = [](const QString &path, const QByteArray &blob, bool isDir = false) {
            if (isDir)
                makeDirectory(path);
            else
                writeFile(path, QByteArray());
            const int rc = ::lsetxattr(QFile::encodeName(path).constData(),
                                       "user.WINEREPARSE", blob.constData(), size_t(blob.size()), 0);
            QCOMPARE(rc, 0);
        };

        // 3a. Absolute symlink with intentional case mismatch ("clicktorun") to verify case-insensitive resolution
        attachReparse(officeDir + QStringLiteral("/AppvIsvSubsystems32.dll?"),
                      makeReparseBlob(0xA000000Cu,
                                      QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared\clicktorun\AppvIsvSubsystems32.dll)"),
                                      QStringLiteral(R"(\\?\C:\Program Files\Common Files\Microsoft Shared\clicktorun\AppvIsvSubsystems32.dll)"),
                                      0));
        // 3b. Chained reparse point: Office16/C2R32.dll? (relative) -> ..\Client\C2R32.dll (which is itself C2R32.dll?!)
        attachReparse(officeDir + QStringLiteral("/C2R32.dll?"),
                      makeReparseBlob(0xA000000Cu,
                                      QStringLiteral(R"(..\Client\C2R32.dll)"),
                                      QStringLiteral(R"(..\Client\C2R32.dll)"),
                                      1u));
        attachReparse(clientDir + QStringLiteral("/C2R32.dll?"),
                      makeReparseBlob(0xA000000Cu,
                                      QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared\ClickToRun\C2R32.dll)"),
                                      QStringLiteral(R"(\\?\C:\Program Files\Common Files\Microsoft Shared\ClickToRun\C2R32.dll)"),
                                      0));
        // 3c. Directory junction (IO_REPARSE_TAG_MOUNT_POINT)
        attachReparse(prefix + QStringLiteral("/drive_c/SharedOffice?"),
                      makeReparseBlob(0xA0000003u,
                                      QStringLiteral(R"(\??\C:\Program Files\Common Files\Microsoft Shared)"),
                                      QStringLiteral(R"(C:\Program Files\Common Files\Microsoft Shared)")),
                      true);
        // 3d. Security tests: Z: drive target and .. escape MUST NOT be materialized!
        attachReparse(officeDir + QStringLiteral("/OutOfDrive.dll?"),
                      makeReparseBlob(0xA000000Cu,
                                      QStringLiteral(R"(\??\Z:\etc\passwd)"),
                                      QStringLiteral(R"(Z:\etc\passwd)"),
                                      0));
        attachReparse(officeDir + QStringLiteral("/Escape.dll?"),
                      makeReparseBlob(0xA000000Cu,
                                      QStringLiteral(R"(..\..\..\..\..\..\..\..\etc\passwd)"),
                                      QStringLiteral(R"(..\..\..\..\..\..\..\..\etc\passwd)"),
                                      1u));

        // 4. Direct test: materialize when dstPrefix has NO xattrs (simulating xattr-less /tmp staging!)
        {
            const QString xattrStrippedDst = temp.filePath(QStringLiteral("xattr-stripped-dst"));
            QCOMPARE(command(QStringLiteral("cp"),
                             {QStringLiteral("-a"), QStringLiteral("--no-preserve=xattr"), QStringLiteral("--"),
                              prefix, xattrStrippedDst},
                             30000).exitCode, 0);
            const auto stats = materializeWineReparsePoints(prefix, xattrStrippedDst);
            QCOMPARE(stats.scanned, 6);
            QCOMPARE(stats.materialized, 4);
            QCOMPARE(stats.skipped, 2);
            QVERIFY(stats.warnings.size() >= 2);

            const QString matAppv = xattrStrippedDst + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Office16/AppvIsvSubsystems32.dll");
            const QString matC2r = xattrStrippedDst + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Office16/C2R32.dll");
            const QString matClientC2r = xattrStrippedDst + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Client/C2R32.dll");
            const QString matDir = xattrStrippedDst + QStringLiteral("/drive_c/SharedOffice");
            QVERIFY(QFileInfo(matAppv).isSymLink());
            QVERIFY(QFileInfo(matC2r).isSymLink());
            QVERIFY(QFileInfo(matClientC2r).isSymLink());
            QVERIFY(QFileInfo(matDir).isSymLink());
            QVERIFY(!QFileInfo::exists(matAppv + QLatin1Char('?')));
            QVERIFY(!QFileInfo::exists(matC2r + QLatin1Char('?')));
            QVERIFY(!QFileInfo::exists(matClientC2r + QLatin1Char('?')));
            QVERIFY(!QFileInfo::exists(matDir + QLatin1Char('?')));
            // Symlinks MUST be relative and resolve to the exact real DLL contents!
            char buf[4096];
            const ssize_t n = ::readlink(QFile::encodeName(matAppv).constData(), buf, sizeof(buf) - 1);
            QVERIFY(n > 0);
            buf[n] = '\0';
            QVERIFY(buf[0] != '/');
            QCOMPARE(readFile(matAppv), realAppvPayload);
            QCOMPARE(readFile(matC2r), realC2rPayload);
            QCOMPARE(readFile(matDir + QStringLiteral("/ClickToRun/C2R32.dll")), realC2rPayload);
            // Escaping reparse targets MUST NOT be turned into symlinks
            QVERIFY(!QFileInfo::exists(xattrStrippedDst + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Office16/OutOfDrive.dll")));
            QVERIFY(!QFileInfo::exists(xattrStrippedDst + QStringLiteral("/drive_c/Program Files (x86)/Microsoft Office/root/Office16/Escape.dll")));
        }

        // 5. Full buildPackageDeb + dpkg-deb -x verification (multi-app suite preserves distinct names AND materializes reparse points!)
        {
            Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
            db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                     "VALUES('office-test','win10','x64',?,'wine-11.16','ready',1.0,'test')", {prefix});
            const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('office-word','Microsoft Word 2024',?,?,?,?,'',1.0,'setup.exe','gui',1)",
                     {sha256(wordExe), cid, officeDir, wordExe});
            db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window) "
                     "VALUES('office-excel','Microsoft Excel 2024',?,?,?,?,'',1.0,'setup.exe','gui',1)",
                     {sha256(excelExe), cid, officeDir, excelExe});
        }

        const auto inspected = inspectPackageDeb(paths, {QStringLiteral("office-word"), QStringLiteral("office-excel")});
        QVERIFY(value(inspected, "description").contains(QStringLiteral("Microsoft Word 2024")));
        QVERIFY(value(inspected, "description").contains(QStringLiteral("Microsoft Excel 2024")));

        const QString outDir = temp.filePath(QStringLiteral("deb-out"));
        const QJsonObject spec{
            {"app_ids", QJsonArray{QStringLiteral("office-word"), QStringLiteral("office-excel")}},
            {"package", QStringLiteral("office-reparse-suite")},
            {"version", QStringLiteral("16.0.17928-1")},
            {"publisher", QStringLiteral("Microsoft Corporation")},
            {"architecture", QStringLiteral("amd64")},
            {"section", QStringLiteral("editors")},
            {"summary", QStringLiteral("Office Reparse Suite")},
            {"description", QStringLiteral("Office test bundle")},
            {"include_wine", false},
            {"output_dir", outDir},
        };
        const auto built = buildPackageDeb(paths, spec);
        QCOMPARE(value(built, "status"), QStringLiteral("packaged"));
        QCOMPARE(built.value(QStringLiteral("materialized_reparse_points")).toInt(), 4);

        const QString extracted = temp.filePath(QStringLiteral("extracted"));
        QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-x"), value(built, "deb_path"), extracted}, 15000).exitCode, 0);

        const QString tplDriveC = extracted + QStringLiteral("/opt/exeharbor-apps/office-reparse-suite/template/c1-win10-x64/drive_c");
        const QString debAppv = tplDriveC + QStringLiteral("/Program Files (x86)/Microsoft Office/root/Office16/AppvIsvSubsystems32.dll");
        const QString debC2r = tplDriveC + QStringLiteral("/Program Files (x86)/Microsoft Office/root/Office16/C2R32.dll");
        QVERIFY(QFileInfo(debAppv).isSymLink());
        QVERIFY(QFileInfo(debC2r).isSymLink());
        QVERIFY(!QFileInfo::exists(debAppv + QLatin1Char('?')));
        QVERIFY(!QFileInfo::exists(debC2r + QLatin1Char('?')));
        QCOMPARE(readFile(debAppv), realAppvPayload);
        QCOMPARE(readFile(debC2r), realC2rPayload);

        // Multi-app .desktop files must keep distinct app names!
        const QByteArray wordDesktop = readFile(extracted + QStringLiteral("/usr/share/applications/office-reparse-suite-microsoft-word-2024.desktop"));
        const QByteArray excelDesktop = readFile(extracted + QStringLiteral("/usr/share/applications/office-reparse-suite-microsoft-excel-2024.desktop"));
        QVERIFY(wordDesktop.contains("Name=Microsoft Word 2024\n"));
        QVERIFY(excelDesktop.contains("Name=Microsoft Excel 2024\n"));
    }

    void genericMultiAppSuiteDiscoveryAndLaunchArgsLifecycle()
    {
        auto makeLnk = [](const QString &localBase,
                          const QString &relPath = {},
                          const QString &args = {},
                          const QString &envTarget = {}) -> QByteArray {
            auto append16 = [](QByteArray &b, quint16 v) {
                b.append(char(v & 0xff));
                b.append(char((v >> 8) & 0xff));
            };
            auto append32 = [](QByteArray &b, quint32 v) {
                b.append(char(v & 0xff));
                b.append(char((v >> 8) & 0xff));
                b.append(char((v >> 16) & 0xff));
                b.append(char((v >> 24) & 0xff));
            };
            auto appendUtf16Counted = [&](QByteArray &b, const QString &s) {
                append16(b, quint16(s.size()));
                for (const QChar ch : s)
                    append16(b, ch.unicode());
            };
            auto toUtf16Z = [](const QString &s) {
                QByteArray out;
                for (const QChar ch : s) {
                    out.append(char(ch.unicode() & 0xff));
                    out.append(char((ch.unicode() >> 8) & 0xff));
                }
                out.append('\0');
                out.append('\0');
                return out;
            };

            quint32 flags = 0x80u; // IsUnicode
            if (!localBase.isEmpty()) flags |= 0x02u; // HasLinkInfo
            if (!relPath.isEmpty()) flags |= 0x08u;   // HasRelativePath
            if (!args.isEmpty()) flags |= 0x20u;      // HasArguments

            QByteArray blob(76, '\0');
            blob[0] = 0x4c; // HeaderSize = 76
            static const unsigned char clsid[16] = {
                0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
            };
            std::memcpy(blob.data() + 4, clsid, 16);
            blob[20] = char(flags & 0xff);
            blob[21] = char((flags >> 8) & 0xff);
            blob[22] = char((flags >> 16) & 0xff);
            blob[23] = char((flags >> 24) & 0xff);

            if (!localBase.isEmpty()) {
                const QByteArray ansiBytes = localBase.toUtf8() + '\0';
                const QByteArray utf16Bytes = toUtf16Z(localBase);
                const quint32 hdrSize = 0x24u;
                const quint32 ansiOff = hdrSize;
                const quint32 utf16Off = ansiOff + quint32(ansiBytes.size());
                const quint32 liSize = utf16Off + quint32(utf16Bytes.size());
                QByteArray li;
                append32(li, liSize);
                append32(li, hdrSize);
                append32(li, 0x01u); // VolumeIDAndLocalBasePath
                append32(li, 0u);    // VolumeIDOffset
                append32(li, ansiOff);
                append32(li, 0u);    // CommonNetworkRelativeLinkOffset
                append32(li, 0u);    // CommonPathSuffixOffset
                append32(li, utf16Off);
                append32(li, 0u);    // CommonPathSuffixOffsetUnicode
                li.append(ansiBytes);
                li.append(utf16Bytes);
                blob.append(li);
            }
            if (!relPath.isEmpty())
                appendUtf16Counted(blob, relPath);
            if (!args.isEmpty())
                appendUtf16Counted(blob, args);
            if (!envTarget.isEmpty()) {
                QByteArray blk;
                append32(blk, 788u);
                append32(blk, 0xA0000001u);
                QByteArray ansiBuf(260, '\0');
                const QByteArray a = envTarget.toLatin1();
                std::memcpy(ansiBuf.data(), a.constData(), std::min(a.size(), 259));
                QByteArray uniBuf(520, '\0');
                const QByteArray u = toUtf16Z(envTarget);
                std::memcpy(uniBuf.data(), u.constData(), std::min(u.size(), 518));
                blk.append(ansiBuf);
                blk.append(uniBuf);
                blob.append(blk);
            }
            append32(blob, 0u); // Terminal ExtraData block
            return blob;
        };

        // 1. MS-SHLLINK (.lnk) parser unit tests: valid Unicode, RelativePath, EnvBlock + malformed boundary checks
        {
            QString err = QStringLiteral("stale");
            const auto okUni = parseWindowsLnkBytes(
                makeLnk(QStringLiteral(R"(C:\Program Files\Acme Suite\文字处理.exe)"), {}, QStringLiteral("--writer")),
                {}, QStringLiteral("loongson"), &err);
            QVERIFY2(okUni.valid, qPrintable(err));
            QVERIFY(err.isEmpty());
            QCOMPARE(okUni.targetPath, QStringLiteral(R"(C:\Program Files\Acme Suite\文字处理.exe)"));
            QCOMPARE(okUni.arguments, QStringLiteral("--writer"));

            const auto okRel = parseWindowsLnkBytes(
                makeLnk({}, QStringLiteral(R"(..\..\Program Files\Suite\calc.exe)")),
                QStringLiteral(R"(C:\users\loongson\Desktop)"), QStringLiteral("loongson"), &err);
            QVERIFY2(okRel.valid, qPrintable(err));
            QCOMPARE(okRel.targetPath, QStringLiteral(R"(C:\users\Program Files\Suite\calc.exe)"));

            const auto okEnv = parseWindowsLnkBytes(
                makeLnk({}, {}, QStringLiteral("/et"), QStringLiteral(R"(%LOCALAPPDATA%\Kingsoft\ksolaunch.exe)")),
                {}, QStringLiteral("loongson"), &err);
            QVERIFY2(okEnv.valid, qPrintable(err));
            QCOMPARE(okEnv.targetPath, QStringLiteral(R"(C:\users\loongson\AppData\Local\Kingsoft\ksolaunch.exe)"));
            QCOMPARE(okEnv.arguments, QStringLiteral("/et"));

            auto expectBadLnk = [](const QByteArray &bad, const char *label) {
                QString e;
                const auto r = parseWindowsLnkBytes(bad, {}, {}, &e);
                QVERIFY2(!r.valid, label);
                QVERIFY2(!e.isEmpty(), label);
            };
            expectBadLnk(QByteArray(), "empty lnk");
            expectBadLnk(QByteArray(40, '\0'), "short lnk");
            QByteArray badClsid = makeLnk(QStringLiteral(R"(C:\a.exe)"));
            badClsid[4] = char(0xff);
            expectBadLnk(badClsid, "bad clsid");
            QByteArray badLi = makeLnk(QStringLiteral(R"(C:\a.exe)"));
            badLi[76] = char(0xff);
            badLi[77] = char(0x7f); // LinkInfo size >> blob size
            expectBadLnk(badLi, "LinkInfo overflow");
            QByteArray truncStr = makeLnk(QStringLiteral(R"(C:\a.exe)"), {}, QStringLiteral("--writer"));
            truncStr.chop(6);
            expectBadLnk(truncStr, "truncated StringData");
        }

        // 2. Generic distinct-.exe suite (Start Menu + Registry App Paths + RegisteredApplications + Noise Filtering)
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        {
            const QString prefix = temp.filePath(QStringLiteral("suite-distinct"));
            const QString suiteDir = prefix + QStringLiteral("/drive_c/Program Files/OpenSuite/program");
            const QString startMenu = prefix + QStringLiteral("/drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs/OpenSuite");
            const QString toolsMenu = startMenu + QStringLiteral("/OpenSuite 工具");
            makeDirectory(suiteDir);
            makeDirectory(startMenu);
            makeDirectory(toolsMenu);
            makeDirectory(prefix + QStringLiteral("/drive_c/users/loongson/Desktop"));

            const QString writerExe = suiteDir + QStringLiteral("/swriter.exe");
            const QString calcExe = suiteDir + QStringLiteral("/scalc.exe");
            const QString impressExe = suiteDir + QStringLiteral("/simpress.exe");
            const QString uninstExe = suiteDir + QStringLiteral("/unins000.exe");
            const QString setlangExe = suiteDir + QStringLiteral("/setlang.exe");
            const QString helperExe = suiteDir + QStringLiteral("/sdxhelper.exe");
            for (const QString &p : {writerExe, calcExe, impressExe, uninstExe, setlangExe, helperExe})
                writeFile(p, minimalPe(1601));

            writeFile(startMenu + QStringLiteral("/OpenSuite Writer.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\OpenSuite\program\swriter.exe)")));
            writeFile(startMenu + QStringLiteral("/OpenSuite Calc.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\OpenSuite\program\scalc.exe)")));
            // Noise shortcuts that MUST be filtered out!
            writeFile(startMenu + QStringLiteral("/Uninstall OpenSuite.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\OpenSuite\program\unins000.exe)")));
            writeFile(startMenu + QStringLiteral("/OpenSuite (Safe Mode).lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\OpenSuite\program\swriter.exe)"), {}, QStringLiteral("--safe-mode")));
            writeFile(toolsMenu + QStringLiteral("/语言首选项.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\OpenSuite\program\setlang.exe)")));

            // Impress has NO .lnk shortcut, ONLY Registry App Paths + RegisteredApplications + Clients!
            writeFile(prefix + QStringLiteral("/system.reg"),
                      "WINE REGISTRY Version 2\n\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\App Paths\\\\simpress.exe]\n"
                      "@=\"C:\\\\Program Files\\\\OpenSuite\\\\program\\\\simpress.exe\"\n\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\App Paths\\\\sdxhelper.exe]\n"
                      "@=\"C:\\\\Program Files\\\\OpenSuite\\\\program\\\\sdxhelper.exe\"\n\n"
                      "[Software\\\\RegisteredApplications]\n"
                      "\"OpenSuite.Impress\"=\"Software\\\\Clients\\\\Presentation\\\\OpenSuite Impress\\\\Capabilities\"\n\n"
                      "[Software\\\\Clients\\\\Presentation\\\\OpenSuite Impress]\n"
                      "@=\"OpenSuite Impress\"\n\n"
                      "[Software\\\\Clients\\\\Presentation\\\\OpenSuite Impress\\\\shell\\\\open\\\\command]\n"
                      "@=\"\\\"C:\\\\Program Files\\\\OpenSuite\\\\program\\\\simpress.exe\\\" \\\"%1\\\"\"\n\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\HiddenComp]\n"
                      "\"DisplayName\"=\"Hidden Component\"\n"
                      "\"DisplayIcon\"=\"C:\\\\Program Files\\\\OpenSuite\\\\program\\\\sdxhelper.exe\"\n"
                      "\"SystemComponent\"=dword:00000001\n");

            SuiteDiscoveryOptions opts;
            opts.primaryEntry = writerExe;
            opts.primaryName = QStringLiteral("OpenSuite Writer");
            const auto found = discoverInstalledSuiteApps(prefix, opts);
            QCOMPARE(found.size(), 3);
            QStringList names;
            for (const auto &a : found)
                names.append(a.displayName);
            QVERIFY(names.contains(QStringLiteral("OpenSuite Writer")));
            QVERIFY(names.contains(QStringLiteral("OpenSuite Calc")));
            QVERIFY(names.contains(QStringLiteral("OpenSuite Impress")));
            // Verify Impress came strictly from registry signals
            bool sawImpressReg = false;
            for (const auto &a : found) {
                if (a.displayName == QStringLiteral("OpenSuite Impress")) {
                    sawImpressReg = a.sources.contains(QStringLiteral("registry_app_paths"))
                        && a.sources.contains(QStringLiteral("registry_registered_app"));
                }
            }
            QVERIFY(sawImpressReg);
        }

        // 3. Normal single-app installer with ONE flagged shortcut -> MUST NOT produce duplicate companion apps!
        {
            const QString prefix = temp.filePath(QStringLiteral("single-app"));
            const QString appDir = prefix + QStringLiteral("/drive_c/Program Files/SingleApp");
            const QString desk = prefix + QStringLiteral("/drive_c/users/loongson/Desktop");
            makeDirectory(appDir);
            makeDirectory(desk);
            const QString appExe = appDir + QStringLiteral("/singleapp.exe");
            writeFile(appExe, minimalPe(1602));
            writeFile(desk + QStringLiteral("/SingleApp.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\SingleApp\singleapp.exe)"), {}, QStringLiteral("--enable-features=Demo")));
            writeFile(desk + QStringLiteral("/SingleApp Private.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\SingleApp\singleapp.exe)"), {}, QStringLiteral("--incognito")));

            SuiteDiscoveryOptions opts;
            opts.primaryEntry = appExe;
            opts.primaryName = QStringLiteral("SingleApp");
            const auto found = discoverInstalledSuiteApps(prefix, opts);
            QCOMPARE(found.size(), 1);
            QVERIFY(found.first().isPrimary);
        }

        // 4. Shared container ownership isolation: installing Suite B must NOT steal pre-existing App A!
        {
            const QString prefix = temp.filePath(QStringLiteral("shared-isolation"));
            const QString dirA = prefix + QStringLiteral("/drive_c/Program Files/AlphaApp");
            const QString dirB = prefix + QStringLiteral("/drive_c/Program Files/BetaSuite");
            const QString desk = prefix + QStringLiteral("/drive_c/users/loongson/Desktop");
            makeDirectory(dirA);
            makeDirectory(dirB);
            makeDirectory(desk);
            const QString exeA = dirA + QStringLiteral("/alpha.exe");
            writeFile(exeA, minimalPe(1603));
            writeFile(desk + QStringLiteral("/Alpha.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\AlphaApp\alpha.exe)")));
            writeFile(prefix + QStringLiteral("/system.reg"),
                      "WINE REGISTRY Version 2\n\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\App Paths\\\\alpha.exe]\n"
                      "@=\"C:\\\\Program Files\\\\AlphaApp\\\\alpha.exe\"\n");

            const auto beforeFiles = snapshot(prefix);
            const auto beforeRegKeys = snapshotRegistryLaunchKeys(prefix);

            // Now Suite B installs BetaOne + BetaTwo into the SAME shared container
            const QString exeB1 = dirB + QStringLiteral("/beta1.exe");
            const QString exeB2 = dirB + QStringLiteral("/beta2.exe");
            writeFile(exeB1, minimalPe(1604));
            writeFile(exeB2, minimalPe(1605));
            writeFile(desk + QStringLiteral("/Beta One.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\BetaSuite\beta1.exe)")));
            writeFile(desk + QStringLiteral("/Beta Two.lnk"),
                      makeLnk(QStringLiteral(R"(C:\Program Files\BetaSuite\beta2.exe)")));

            SuiteDiscoveryOptions opts;
            opts.primaryEntry = exeB1;
            opts.primaryName = QStringLiteral("Beta One");
            opts.beforeFiles = &beforeFiles;
            opts.beforeRegistryKeys = &beforeRegKeys;
            opts.prefixExistedBeforeInstall = true;
            opts.existingDbEntriesLower.insert(QStringLiteral("drive_c/program files/alphaapp/alpha.exe|"));
            opts.existingDbEntriesLower.insert(QStringLiteral("drive_c/program files/alphaapp/alpha.exe"));

            const auto found = discoverInstalledSuiteApps(prefix, opts);
            QCOMPARE(found.size(), 2);
            for (const auto &a : found) {
                QVERIFY(!a.entryRel.contains(QStringLiteral("alpha.exe"), Qt::CaseInsensitive));
            }
        }

        // 5. Same-exe dispatcher suite (WPS-like ksolaunch.exe /wps, /et, /wpp) + inspectSuite(--register) + run + DEB packaging + YAML!
        {
            const Paths paths = Paths::under(temp.filePath(QStringLiteral("wps-home")));
            paths.ensure();

            const QString fakeWine = temp.filePath(QStringLiteral("wps-fake-wine"));
            const QString wineLog = temp.filePath(QStringLiteral("wps-wine.log"));
            makeDirectory(fakeWine + QStringLiteral("/bin"));
            makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-unix"));
            makeDirectory(fakeWine + QStringLiteral("/lib/wine/x86_64-windows"));
            makeDirectory(fakeWine + QStringLiteral("/lib/wine/i386-windows"));
            const auto execPerm = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
            writeFile(fakeWine + QStringLiteral("/bin/wine"),
                      QStringLiteral("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo wine-11.16; exit 0; fi\n"
                                     "printf '%s\\n' \"$*\" >> '%1'\nexit 0\n").arg(wineLog).toUtf8(), execPerm);
            writeFile(fakeWine + QStringLiteral("/bin/wineboot"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
            writeFile(fakeWine + QStringLiteral("/bin/wineserver"), QByteArray("#!/bin/sh\nexit 0\n"), execPerm);
            const auto restoreRuntime = makeScopeGuard([&] {
                saveWineRuntime(paths, {});
                loadWineRuntime(paths);
            });
            saveWineRuntime(paths, fakeWine);
            loadWineRuntime(paths);

            const QString prefix = paths.root + QStringLiteral("/containers/wps-suite/win10-x64");
            const QString ksoDir = prefix + QStringLiteral("/drive_c/users/loongson/AppData/Local/Kingsoft/WPS Office/ksolaunch");
            const QString desk = prefix + QStringLiteral("/drive_c/users/loongson/Desktop");
            makeDirectory(ksoDir);
            makeDirectory(desk);
            makeDirectory(prefix + QStringLiteral("/dosdevices"));
            const QString ksoExe = ksoDir + QStringLiteral("/ksolaunch.exe");
            writeFile(ksoExe, minimalPe(1606));
            writeFile(prefix + QStringLiteral("/system.reg"), "WINE REGISTRY Version 2\n");
            writeFile(prefix + QStringLiteral("/user.reg"), "WINE REGISTRY Version 2\n");

            writeFile(desk + QStringLiteral("/WPS 文字.lnk"),
                      makeLnk({}, {}, QStringLiteral("/wps"), QStringLiteral(R"(%LOCALAPPDATA%\Kingsoft\WPS Office\ksolaunch\ksolaunch.exe)")));
            writeFile(desk + QStringLiteral("/WPS 表格.lnk"),
                      makeLnk({}, {}, QStringLiteral("/et"), QStringLiteral(R"(%LOCALAPPDATA%\Kingsoft\WPS Office\ksolaunch\ksolaunch.exe)")));
            writeFile(desk + QStringLiteral("/WPS 演示.lnk"),
                      makeLnk({}, {}, QStringLiteral("/wpp"), QStringLiteral(R"(%LOCALAPPDATA%\Kingsoft\WPS Office\ksolaunch\ksolaunch.exe)")));

            {
                Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
                QVERIFY(schemaVersion(db) >= 10);
                db.query("INSERT INTO containers(appid,win_version,arch,path,wine_version,status,created_at,reason) "
                         "VALUES('wps-suite','win10','x64',?,'wine-11.16','ready',1.0,'test')", {prefix});
                const qint64 cid = jsonInt(db.one("SELECT id FROM containers LIMIT 1").value(QStringLiteral("id")));
                db.query("INSERT INTO apps(appid,name,exe_sha256,container_id,install_dir,entry,desktop_file,installed_at,source_exe,app_type,has_main_window,launch_args) "
                         "VALUES('wps-main','WPS 文字',?,?,?,?,'',1.0,'wps_setup.exe','gui',1,'/wps')",
                         {sha256(ksoExe), cid, ksoDir, ksoExe});
            }

            Lifecycle lc(paths);
            const QJsonObject suiteReport = lc.inspectSuite(QStringLiteral("wps-main"), true);
            QCOMPARE(suiteReport["multi_app"].toBool(), true);
            QCOMPARE(suiteReport["discovered_count"].toInt(), 3);
            const auto regArr = suiteReport["registered_apps"].toArray();
            QCOMPARE(regArr.size(), 2);

            QString etAppId;
            QStringList allAppIds{QStringLiteral("wps-main")};
            for (const auto &v : regArr) {
                const auto o = v.toObject();
                allAppIds.append(value(o, "appid"));
                if (value(o, "launch_args") == QLatin1String("/et"))
                    etAppId = value(o, "appid");
            }
            QVERIFY(!etAppId.isEmpty());

            // Launching the companion app passes its exact launch_args ("/et") to Wine!
            QFile::remove(wineLog);
            lc.manage(QStringLiteral("run"), etAppId, true);
            QTRY_VERIFY_WITH_TIMEOUT(QFileInfo(wineLog).isFile() && readFile(wineLog).contains("/et"), 4000);

            // Packaging the 3 dispatcher apps into 1 .deb preserves per-app launch_args in wrapper script & YAML manifest!
            const QString outDir = temp.filePath(QStringLiteral("wps-deb-out"));
            const QJsonObject debSpec{
                {"app_ids", jsonArray(allAppIds)},
                {"package", QStringLiteral("wps-dispatcher-suite")},
                {"version", QStringLiteral("12.1.0-1")},
                {"publisher", QStringLiteral("Kingsoft")},
                {"architecture", QStringLiteral("amd64")},
                {"section", QStringLiteral("editors")},
                {"summary", QStringLiteral("WPS Dispatcher Suite")},
                {"description", QStringLiteral("Multi-app dispatcher suite")},
                {"include_wine", false},
                {"output_dir", outDir},
            };
            const auto built = buildPackageDeb(paths, debSpec);
            QCOMPARE(value(built, "status"), QStringLiteral("packaged"));

            const QString extDir = temp.filePath(QStringLiteral("wps-deb-ext"));
            QCOMPARE(command(QStringLiteral("dpkg-deb"), {QStringLiteral("-x"), value(built, "deb_path"), extDir}, 15000).exitCode, 0);
            const QString regYaml = extDir + QStringLiteral("/usr/share/exeharbor/packages/wps-dispatcher-suite.yaml");
            QString yamlErr;
            const auto manifest = loadDebPackageManifest(regYaml, false, &yamlErr);
            QVERIFY2(manifest.valid, qPrintable(yamlErr));
            QCOMPARE(manifest.apps.size(), 3);
            QSet<QString> yamlArgs;
            for (const auto &a : manifest.apps) {
                yamlArgs.insert(a.launchArgs);
                const QString wrapperFile = extDir + a.wrapper;
                const QByteArray script = readFile(wrapperFile);
                QVERIFY2(script.contains(QStringLiteral("'%1'").arg(a.launchArgs).toUtf8()), qPrintable(wrapperFile));
            }
            QCOMPARE(yamlArgs, (QSet<QString>{QStringLiteral("/wps"), QStringLiteral("/et"), QStringLiteral("/wpp")}));
        }
    }

    void isolatedTrialTimeoutAndProfileMigration()
    {
        // 1. isolated_trial_timeout must offer retry_timeout once instead of immediately stopping as sandbox_unavailable.
        TrialActionInput input;
        input.reason = QStringLiteral("isolated_trial_timeout");
        input.plan = QJsonObject{{"kind", QStringLiteral("installer")}, {"installer", QStringLiteral("nsis")},
                                 {"win_version", QStringLiteral("win7")}, {"arch", QStringLiteral("x86")},
                                 {"framework", QStringLiteral("Win32/C++")}};
        input.evidence = QJsonObject{{"status", QStringLiteral("failed")}, {"reason", QStringLiteral("isolated_trial_timeout")},
                                     {"failure_stage", QStringLiteral("sandbox")}};
        input.canReinstall = true;
        input.canAttemptMore = true;
        input.extensionUsed = false;

        const auto firstDecision = selectTrialActions(input);
        const QStringList firstActions = strings(firstDecision.actions);
        QVERIFY2(firstActions.contains(QStringLiteral("retry_timeout")),
                 qPrintable(firstActions.join(QLatin1Char(','))));
        QVERIFY(!firstDecision.earlyStop);

        input.extensionUsed = true;
        const auto secondDecision = selectTrialActions(input);
        QVERIFY(!strings(secondDecision.actions).contains(QStringLiteral("retry_timeout")));

        const QString msg = trialFailureMessage(QStringLiteral("isolated_trial_timeout"));
        QVERIFY(!msg.isEmpty());

        // 2. promotePreinstallSnapshot moves sandbox user profile files into host user without leaving duplicate snapUser dir.
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString hostUser = qEnvironmentVariable("USER").trimmed();
        if (!hostUser.isEmpty() && hostUser.compare(QStringLiteral("harbor"), Qt::CaseInsensitive) != 0) {
            const QString installerSha = QString(64, QLatin1Char('b'));
            const QString rawPrefix = temp.filePath(QStringLiteral("raw-wps-prefix"));
            const QString appDir = rawPrefix + QStringLiteral("/drive_c/users/harbor/AppData/Local/kingsoft/WPS Office/12.1/office6");
            makeDirectory(appDir);
            writeFile(appDir + QStringLiteral("/wps.exe"), minimalPe(2048));
            writeFile(rawPrefix + QStringLiteral("/system.reg"), "WINE REGISTRY Version 2\n");
            writeFile(rawPrefix + QStringLiteral("/user.reg"),
                      "WINE REGISTRY Version 2\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\App Paths\\\\wps.exe]\n"
                      "@=\"C:\\\\users\\\\harbor\\\\AppData\\\\Local\\\\kingsoft\\\\WPS Office\\\\12.1\\\\office6\\\\wps.exe\"\n");
            writeFile(rawPrefix + QStringLiteral("/userdef.reg"), "WINE REGISTRY Version 2\n");

            const QString snapPath = temp.filePath(QStringLiteral("snap/prefix"));
            QVERIFY(savePrefixSnapshot(
                rawPrefix, snapPath, installerSha, {}, {}, {},
                {{QStringLiteral("user"), QStringLiteral("harbor")},
                 {QStringLiteral("win_version"), QStringLiteral("win7")},
                 {QStringLiteral("wine_version"), QStringLiteral("wine-11.16")},
                 {QStringLiteral("verbs"), QJsonArray{}}}));

            QString promoteErr;
            const QString targetPrefix = temp.filePath(QStringLiteral("promoted/prefix"));
            QVERIFY2(promotePreinstallSnapshot(snapPath, targetPrefix, installerSha, QStringLiteral("x86"),
                                               QStringLiteral("win7"), QStringLiteral("wine-11.16"), {}, &promoteErr),
                     qPrintable(promoteErr));
            const QString migratedExe = targetPrefix + QStringLiteral("/drive_c/users/") + hostUser
                + QStringLiteral("/AppData/Local/kingsoft/WPS Office/12.1/office6/wps.exe");
            QVERIFY2(QFileInfo(migratedExe).isFile(), qPrintable(migratedExe));
            QVERIFY(!QFileInfo::exists(targetPrefix + QStringLiteral("/drive_c/users/harbor")));
            const QString userReg = QString::fromUtf8(readFile(targetPrefix + QStringLiteral("/user.reg")));
            QVERIFY2(userReg.contains(QStringLiteral("\\\\users\\\\%1\\\\").arg(hostUser)), qPrintable(userReg));
            QVERIFY(!userReg.contains(QStringLiteral("\\\\users\\\\harbor\\\\"), Qt::CaseInsensitive));
        }

        // 3. entryCandidates must rank real GUI app (wps.exe) ahead of background service daemon (wpscloudsvr.exe).
        {
            const QString pfx = temp.filePath(QStringLiteral("wps-rank-prefix"));
            const QString svrExe = pfx + QStringLiteral("/drive_c/Program Files (x86)/Kingsoft/office6/wpscloudsvr.exe");
            const QString guiExe = pfx + QStringLiteral("/drive_c/users/tester/AppData/Local/kingsoft/WPS Office/12.1.0.30321/office6/wps.exe");
            makeDirectory(QFileInfo(svrExe).absolutePath());
            makeDirectory(QFileInfo(guiExe).absolutePath());
            writeFile(svrExe, minimalPe(2048));
            writeFile(guiExe, minimalPe(2048));
            const QJsonObject plan{
                {"name", QStringLiteral("WPS_Setup_30321")},
                {"installer", QStringLiteral("nsis")},
                {"arch", QStringLiteral("x86")},
            };
            const auto ranked = entryCandidates(pfx, plan, nullptr, false);
            QVERIFY(!ranked.isEmpty());
            QCOMPARE(QFileInfo(ranked.first()).fileName().toLower(), QStringLiteral("wps.exe"));
        }

        // 4. Suite discovery must not spawn a duplicate companion from Uninstall DisplayIcon or an ancestor stub launcher
        //    carrying the same product name with a version suffix (e.g. "WPS Office (12.1.0.30321)" -> ksolaunch.exe
        //    beside primary "WPS Office" -> 12.1.0.30321/office6/wps.exe).
        {
            const QString pfx = temp.filePath(QStringLiteral("suite-dedup-launcher"));
            const QString rootDir = pfx + QStringLiteral("/drive_c/users/loongson/AppData/Local/kingsoft/WPS Office");
            const QString innerDir = rootDir + QStringLiteral("/12.1.0.30321/office6");
            const QString startMenu = pfx + QStringLiteral("/drive_c/users/loongson/AppData/Roaming/Microsoft/Windows/Start Menu/Programs");
            makeDirectory(innerDir);
            makeDirectory(startMenu);
            const QString launcherExe = rootDir + QStringLiteral("/ksolaunch.exe");
            const QString mainExe = innerDir + QStringLiteral("/wps.exe");
            writeFile(launcherExe, minimalPe(1600));
            writeFile(mainExe, minimalPe(2048));
            writeFile(pfx + QStringLiteral("/system.reg"), "WINE REGISTRY Version 2\n");
            writeFile(pfx + QStringLiteral("/user.reg"),
                      "WINE REGISTRY Version 2\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\Kingsoft Office]\n"
                      "\"DisplayName\"=\"WPS Office (12.1.0.30321)\"\n"
                      "\"DisplayIcon\"=\"C:\\\\users\\\\loongson\\\\AppData\\\\Local\\\\Kingsoft\\\\WPS Office\\\\ksolaunch.exe\"\n\n"
                      "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\App Paths\\\\wps.exe]\n"
                      "@=\"C:\\\\users\\\\loongson\\\\AppData\\\\Local\\\\kingsoft\\\\WPS Office\\\\12.1.0.30321\\\\office6\\\\wps.exe\"\n");

            SuiteDiscoveryOptions opts;
            opts.primaryEntry = mainExe;
            opts.primaryName = QStringLiteral("WPS Office");
            auto found = discoverInstalledSuiteApps(pfx, opts);
            QCOMPARE(found.size(), 1);
            QCOMPARE(QFileInfo(found.first().entry).fileName().toLower(), QStringLiteral("wps.exe"));

            // Even if a single Start Menu shortcut also points to the outer stub launcher with the same base name,
            // it must still collapse to the single primary app.
            QByteArray lnk(76, '\0');
            lnk[0] = 0x4C;
            const QByteArray clsid = QByteArray::fromHex("0114020000000000c000000000000046");
            lnk.replace(4, 16, clsid);
            lnk[20] = 0x02; // HasLinkInfo
            const QByteArray localPath = QByteArray("C:\\users\\loongson\\AppData\\Local\\kingsoft\\WPS Office\\ksolaunch.exe") + '\0';
            QByteArray li(28, '\0');
            const quint32 liSize = 28 + quint32(localPath.size());
            li[0] = char(liSize & 0xFF); li[1] = char((liSize >> 8) & 0xFF);
            li[4] = 28; // HeaderSize
            li[8] = 1;  // VolumeIDAndLocalBasePath
            li[16] = 28; // LocalBasePathOffset
            li += localPath;
            lnk += li;
            writeFile(startMenu + QStringLiteral("/WPS Office.lnk"), lnk);

            found = discoverInstalledSuiteApps(pfx, opts);
            QCOMPARE(found.size(), 1);
            QCOMPARE(QFileInfo(found.first().entry).fileName().toLower(), QStringLiteral("wps.exe"));
        }
    }

    void portableBundleAndArchiveExtraction()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const Paths paths = Paths::under(temp.filePath(QStringLiteral("state")));
        paths.ensure();

        QVERIFY(isSupportedPackageArchive(QStringLiteral("/tmp/Photoshop.tar.xz")));
        QVERIFY(isSupportedPackageArchive(QStringLiteral("/tmp/app.ZIP")));
        QVERIFY(!isSupportedPackageArchive(QStringLiteral("/tmp/setup.exe")));

        // 1. Multi-file portable directory with imported sibling DLL -> portable_bundle=true
        const QString bundleDir = temp.filePath(QStringLiteral("MyStudio"));
        const QString resDir = bundleDir + QStringLiteral("/Resources");
        makeDirectory(resDir);
        const QString mainExe = bundleDir + QStringLiteral("/MyStudio.exe");
        const QByteArray peBytes = peWithImports(4401, {"siblinglib.dll", "kernel32.dll"}, {});
        writeFile(mainExe, peBytes);
        writeFile(bundleDir + QStringLiteral("/siblinglib.dll"), minimalPe(4402, 0x014c, true));
        writeFile(resDir + QStringLiteral("/palette.dat"), "palette-bytes");
        writeFile(bundleDir + QStringLiteral("/unins000.exe"), minimalPe(4403));
        const QString nestedDir = bundleDir + QStringLiteral("/Required");
        makeDirectory(nestedDir);
        writeFile(nestedDir + QStringLiteral("/Droplet Template.exe"), minimalPe(4404));

        const auto bundlePlan = analyze(paths, mainExe, false, false).plan;
        QCOMPARE(value(bundlePlan, "kind"), QStringLiteral("executable"));
        QCOMPARE(bundlePlan["portable_bundle"].toBool(), true);
        QCOMPARE(bundlePlan["portable_bundle_sibling_dlls"].toInt(), 1);
        QVERIFY(bundlePlan["portable_bundle_files"].toInt() >= 4);

        // 2. Single-file portable exe without imported sibling DLL -> portable_bundle is NOT set
        const QString singleDir = temp.filePath(QStringLiteral("SingleTool"));
        makeDirectory(singleDir);
        const QString singleExe = singleDir + QStringLiteral("/SingleTool.exe");
        writeFile(singleExe, peWithImports(4405, {"kernel32.dll"}, {}));
        const auto singlePlan = analyze(paths, singleExe, false, false).plan;
        QCOMPARE(value(singlePlan, "kind"), QStringLiteral("executable"));
        QVERIFY(!singlePlan["portable_bundle"].toBool());

        // 3. stagePortableExecutable copies full bundle, skips escaping symlinks, and verifies SHA-256
        QVERIFY(QFile::link(QStringLiteral("/etc/passwd"), bundleDir + QStringLiteral("/escape.link")));
        const QString stagedDir = temp.filePath(QStringLiteral("staged/MyStudio"));
        const QString stagedExe = stagedDir + QStringLiteral("/MyStudio.exe");
        stagePortableExecutable(mainExe, stagedExe, sha256(mainExe), true);
        QVERIFY(QFileInfo(stagedExe).isFile());
        QVERIFY(QFileInfo(stagedDir + QStringLiteral("/siblinglib.dll")).isFile());
        QVERIFY(QFileInfo(stagedDir + QStringLiteral("/Resources/palette.dat")).isFile());
        QVERIFY(!QFileInfo::exists(stagedDir + QStringLiteral("/escape.link")));
        QFile::remove(bundleDir + QStringLiteral("/escape.link"));

        // 4. resolveArchivePackageSource extracts .tar.xz, selects MyStudio.exe (ignoring unins000.exe / nested exe), and caches!
        const QString archivePath = temp.filePath(QStringLiteral("MyStudio.tar.xz"));
        const auto tarRes = command(QStringLiteral("tar"),
                                    {QStringLiteral("-cJf"), archivePath, QStringLiteral("-C"), temp.path(), QStringLiteral("MyStudio")},
                                    30000);
        QCOMPARE(tarRes.exitCode, 0);
        QString arcLabel;
        const QString resolved1 = resolveArchivePackageSource(paths, archivePath, &arcLabel);
        QCOMPARE(arcLabel, QStringLiteral("MyStudio.tar.xz"));
        QCOMPARE(QFileInfo(resolved1).fileName(), QStringLiteral("MyStudio.exe"));
        QCOMPARE(sha256(resolved1), sha256(mainExe));
        const auto resolvedPlan = analyze(paths, resolved1, false, false).plan;
        QCOMPARE(resolvedPlan["portable_bundle"].toBool(), true);
        // Second call hits cache and returns identical path
        const QString resolved2 = resolveArchivePackageSource(paths, archivePath);
        QCOMPARE(resolved2, resolved1);

        // 5. offlineAvailableRuntimeVerbs filters out uncached winetricks verbs while keeping cached & non-winetricks verbs
        const QString fakeCache = temp.filePath(QStringLiteral("wt-cache"));
        makeDirectory(fakeCache + QStringLiteral("/vcrun2022"));
        writeFile(fakeCache + QStringLiteral("/vcrun2022/vc_redist.x86.exe"), "stub");
        const QByteArray oldCache = qgetenv("EXEHARBOR_RUNTIME_CACHE");
        qputenv("EXEHARBOR_RUNTIME_CACHE", fakeCache.toUtf8());
        struct CacheGuard {
            QByteArray old;
            ~CacheGuard() { if (old.isEmpty()) qunsetenv("EXEHARBOR_RUNTIME_CACHE"); else qputenv("EXEHARBOR_RUNTIME_CACHE", old); }
        } cacheGuard{oldCache};
        const QJsonObject verbPlan{
            {"dependencies", QJsonArray{
                QJsonObject{{"name", QStringLiteral("vcrun2010")}, {"source", QStringLiteral("winetricks")}},
                QJsonObject{{"name", QStringLiteral("vcrun2022")}, {"source", QStringLiteral("winetricks")}},
                QJsonObject{{"name", QStringLiteral("wine-mono")}, {"source", QStringLiteral("wine-addon")}},
            }}
        };
        const QStringList offlineVerbs = offlineAvailableRuntimeVerbs(verbPlan);
        QVERIFY(!offlineVerbs.contains(QStringLiteral("vcrun2010")));
        QVERIFY(offlineVerbs.contains(QStringLiteral("vcrun2022")));
        QVERIFY(offlineVerbs.contains(QStringLiteral("wine-mono")));
    }
};

QTEST_GUILESS_MAIN(BackendTest)
#include "tst_backend.moc"
