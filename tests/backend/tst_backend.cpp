#include "analysis.h"
#include "aiprofile.h"
#include "lifecycle.h"
#include "remote.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QFileInfo>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QTest>
#include <QtEndian>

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

}

class BackendTest : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase() { Q_INIT_RESOURCE(backend); }

    void startupVerificationDetectsErrorsAndRealUninstallRecords()
    {
        QVERIFY(startupError("wine: Unhandled exception in thread 123"));
        QVERIFY(startupError("err:module:import_dll Library named.dll not found"));
        QVERIFY(!startupError("fixme:ntdll:Win32 routine note\nerr:service:sample"));
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        writeFile(temp.filePath("user.reg"),
            R"reg([Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Program] 0
"DisplayName"="Sample Program"
"UninstallString"="C:\\Program Files\\Sample\\uninstall.exe"
[Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Incomplete] 0
"DisplayName"="Missing uninstall command"
[Software\\OtherApp] 0
"DisplayName"="Ordinary registry value"
"UninstallString"="not an uninstall record"
)reg");
        QCOMPARE(installationRecords(temp.path()),QStringList{digest(QByteArray("sample program"))});
    }

    void wineRuntimeUsesConfiguredToolsAndKeepsExistingWin32Prefixes()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto paths=Paths::under(temp.filePath("state"));
        const auto restore=qScopeGuard([&] { saveWineRuntime(paths,{}); loadWineRuntime(paths); });
        const auto root=temp.filePath("Wine test runtime");
        for (const auto *arch : {"i386-windows","x86_64-windows","x86_64-unix"})
            makeDirectory(root+"/lib/wine/"+arch);
        for (const auto *name : {"wine","wineboot","wineserver"})
            writeFile(root+"/bin/"+name,"#!/bin/sh\nprintf 'wine-11.16\\n'\n",
                      QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner);
        saveWineRuntime(paths,root+"/bin/wine");
        QCOMPARE(wineRuntimeStatus(paths)["version"].toString(),QStringLiteral("wine-11.16"));
        QVERIFY(wineRuntimeStatus(paths)["wow64"].toBool());
        QVERIFY_EXCEPTION_THROWN(saveWineRuntime(paths,temp.filePath("missing")),Error);
        loadWineRuntime(paths);
        QCOMPARE(wineTool("wineboot"),root+"/bin/wineboot");
        const auto oldPrefix=temp.filePath("old32");
        writeFile(oldPrefix+"/system.reg","#arch=win32\n");
        QVERIFY(!wineRuntimeWow64(oldPrefix));
        QCOMPARE(wineTool("wineserver",oldPrefix),QStringLiteral("wineserver"));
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

    void sharedLegacyPrefixSurvivesUninstall()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto dataHome=qgetenv("XDG_DATA_HOME");
        const auto desktop=qgetenv("XDG_DESKTOP_DIR");
        const auto restore=qScopeGuard([&] {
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
};

QTEST_GUILESS_MAIN(BackendTest)
#include "tst_backend.moc"
