#include "browserreadiness.h"

#include <QDataStream>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>
#include <QUuid>
#include <QtEndian>
#include <algorithm>
#include <unistd.h>

namespace ExeHarbor {
namespace {

const QJsonObject &contracts()
{
    static const auto data=parseJson(readFile(":/exeharbor/browser-contracts.json")).toObject();
    return data;
}

QPair<QString,bool> loopbackListener(int port)
{
    QFile file("/proc/net/tcp");
    if (!file.open(QIODevice::ReadOnly))
        return {{},false};
    const auto target=QString("0100007F:%1").arg(port,4,16,QChar('0')).toUpper().toLatin1();
    const auto portSuffix=target.mid(8);
    const auto records=file.read(2*1024*1024);
    if (records.isEmpty() || !records.endsWith('\n'))
        return {{},false};
    QString inode;
    for (const auto &record : records.split('\n')) {
        const auto fields=record.simplified().split(' ');
        if (fields.size()<10 || fields[3]!="0A" || !fields[1].endsWith(portSuffix))
            continue;
        if (fields[1]!=target || !inode.isEmpty())
            return {{},false};
        inode=QString::fromLatin1(fields[9]);
    }
    return {inode,true};
}

bool listenerOwnedBy(const QString &inode,const QString &server)
{
    if (inode.isEmpty())
        return false;
    const auto target="socket:["+inode.toLatin1()+"]";
    const auto image=" "+QFile::encodeName(server);
    static const QRegularExpression pid("^[0-9]+$");
    for (const auto &process : QDir("/proc").entryList(QDir::Dirs|QDir::NoDotAndDotDot)) {
        if (!pid.match(process).hasMatch())
            continue;
        const auto root="/proc/"+process;
        QFile maps(root+"/maps");
        if (!maps.open(QIODevice::ReadOnly))
            continue;
        const auto data=maps.read(512*1024);
        if (!data.contains(image+'\n'))
            continue;
        const QDir descriptors(root+"/fd");
        for (const auto &fd : descriptors.entryList(QDir::AllEntries|QDir::NoDotAndDotDot|QDir::System)) {
            char link[128];
            const auto length=::readlink(QFile::encodeName(descriptors.filePath(fd)).constData(),link,sizeof(link));
            if (length>=0 && QByteArray::fromRawData(link,length)==target)
                return true;
        }
    }
    return false;
}

void stopProcess(QProcess &process)
{
    if (process.state()==QProcess::NotRunning)
        return;
    process.terminate();
    if (!process.waitForFinished(2000)) {
        process.kill();
        process.waitForFinished(2000);
    }
}

// Xvfb receives a private cookie before it starts. A wildcard authority record works with its allocated display number.
bool writeDisplayCookie(const QString &path)
{
    QByteArray record;
    QDataStream stream(&record,QIODevice::WriteOnly);
    const QByteArray type("MIT-MAGIC-COOKIE-1");
    const auto cookie=QUuid::createUuid().toRfc4122();
    stream << quint16(65535) << quint16(0) << quint16(0) << quint16(type.size());
    stream.writeRawData(type.constData(),type.size());
    stream << quint16(cookie.size());
    stream.writeRawData(cookie.constData(),cookie.size());
    QFile file(path);
    if (file.exists() || !file.open(QIODevice::WriteOnly))
        return false;
    file.setPermissions(QFile::ReadOwner|QFile::WriteOwner);
    return file.write(record)==record.size() && file.flush();
}

QByteArray xwdToPpm(const QByteArray &data)
{
    if (data.size()<100)
        return {};
    auto field=[&](int pos) { return qFromBigEndian<quint32>(data.constData()+4*pos); };
    const auto width=field(4),height=field(5),order=field(7),stride=field(12);
    const qint64 offset=field(0)+12LL*field(19);
    if (field(2)!=2 || field(11)!=32 || order>1 || width<320 || width>1600 || height<240 || height>1200
            || stride<width*4 || offset<100 || offset+qint64(stride)*height>data.size())
        return {};
    quint32 masks[]={field(14),field(15),field(16)};
    int shifts[3]{};
    for (int i=0;i<3;++i) {
        if (!masks[i])
            return {};
        while (!(masks[i] & (quint32(1)<<shifts[i])))
            ++shifts[i];
    }
    QByteArray result="P6\n"+QByteArray::number(width)+' '+QByteArray::number(height)+"\n255\n";
    const auto header=result.size();
    result.resize(header+3*width*height);
    auto *output=result.data()+header;
    for (quint32 y=0;y<height;++y) {
        const char *line=data.constData()+offset+qint64(y)*stride;
        for (quint32 x=0;x<width;++x) {
            const auto pixel=order==0?qFromLittleEndian<quint32>(line+4*x):qFromBigEndian<quint32>(line+4*x);
            for (int i=0;i<3;++i)
                *output++=char(((pixel&masks[i])>>shifts[i])*255ULL/(masks[i]>>shifts[i]));
        }
    }
    return result;
}

QString ownedWindow(const QString &display,const QString &properties,const QProcessEnvironment &environment,
                    qint64 browserPid,const QJsonObject &contract)
{
    const auto tree=command(display,{"-root","-tree"},3500,environment);
    static const QRegularExpression row(R"rx(^\s*(0x[0-9a-f]+) "([^"]{1,160})": \("[^"]*" "[^"]*"\)\s+(\d+)x(\d+))rx",
                                        QRegularExpression::CaseInsensitiveOption|QRegularExpression::MultilineOption);
    auto records=row.globalMatch(QString::fromUtf8(tree.output));
    while (records.hasNext()) {
        const auto window=records.next();
        const auto title=window.captured(2);
        const auto prefix=value(contract,"title");
        if (!(title==prefix || title.startsWith(prefix+" — ") || title.startsWith(prefix+" - "))
                || window.captured(3).toInt()<640 || window.captured(4).toInt()<440)
            continue;
        const auto xid=window.captured(1);
        const auto property=command(properties,{"-id",xid,"_NET_WM_PID"},2500,environment);
        if (property.exitCode==0 && property.output.trimmed().split('=').constLast().trimmed().toLongLong()==browserPid)
            return xid;
    }
    return {};
}
}

QJsonObject browserContract(const QString &packageSha,const QString &entry,const QString &prefix)
{
    const auto reviewed=contracts().value(packageSha).toObject();
    if (reviewed.isEmpty())
        return {};
    const QFileInfo launcher(entry);
    const QFileInfo companion(launcher.dir(),value(reviewed,"service"));
    const auto c=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (c.isEmpty() || launcher.isSymLink() || companion.isSymLink()
            || !containedPath(launcher.canonicalFilePath(),c) || !containedPath(companion.canonicalFilePath(),c)
            || !launcher.isFile() || !companion.isFile() || sha256(entry)!=reviewed["entry_sha256"].toString()
            || sha256(companion.filePath())!=reviewed["service_sha256"].toString())
        return {};
    auto result=reviewed;
    result["package_sha256"]=packageSha;
    result["server_path"]=companion.canonicalFilePath();
    return result;
}

bool browserRenderMatches(const QJsonObject &contract,const QString &title,const QString &rendered)
{
    static const QRegularExpression whitespace("\\s+");
    const auto seen=rendered.toCaseFolded().replace(whitespace," ").trimmed();
    const auto markers=strings(contract["rendered_text"].toArray());
    return !markers.isEmpty() && title==value(contract,"title") && std::all_of(markers.begin(),markers.end(),
        [&](const QString &marker) { return !marker.isEmpty() && seen.contains(marker.toCaseFolded()); });
}

bool sameBrowserRoute(const QJsonObject &trial,const QJsonObject &formal)
{
    const auto route=trial["browser_route"].toObject();
    return route.isEmpty() || route==formal["browser_route"].toObject();
}

QJsonObject observeBrowserReadiness(const QJsonObject &contract,const QString &entry,
                                   const std::function<void()> &launch,int timeoutMs,bool render)
{
    const auto fail=[](const QString &reason) { return QJsonObject{{"reason",reason}}; };
    auto executable=[](const QString &tool) { return QStandardPaths::findExecutable(tool); };
    auto firefox=executable("firefox-esr");
    if (firefox.isEmpty())
        firefox=executable("firefox");
    const auto xvfb=executable("Xvfb"),displayTree=executable("xwininfo"),properties=executable("xprop"),
               capture=executable("xwd"),ocrPath=executable("tesseract");
    if (render && (firefox.isEmpty() || xvfb.isEmpty() || displayTree.isEmpty() || properties.isEmpty()
                   || capture.isEmpty() || ocrPath.isEmpty()))
        return fail(QStringLiteral("browser_probe_unavailable"));
    const int port=contract["port"].toInt();
    if (port<1024 || port>65535)
        return fail(QStringLiteral("browser_listener_unverified"));
    const auto server=value(contract,"server_path");
    auto listener=loopbackListener(port);
    if (!listener.second || (!listener.first.isEmpty() && !listenerOwnedBy(listener.first,server)))
        return fail(QStringLiteral("browser_listener_unverified"));
    QElapsedTimer timer;
    timer.start();
    if (listener.first.isEmpty())
        launch();
    while (listener.first.isEmpty() && timer.elapsed()<qMin(timeoutMs/2,10000)) {
        QThread::msleep(150);
        listener=loopbackListener(port);
        if (!listener.second)
            return fail(QStringLiteral("browser_listener_unverified"));
    }
    if (!listenerOwnedBy(listener.first,server))
        return fail(QStringLiteral("browser_listener_unverified"));

    const auto url=QString("http://127.0.0.1:%1/").arg(port);
    const QJsonObject route{{"url",url},{"kind","publisher_setup"},{"package_sha256",contract["package_sha256"]},
                            {"entry_sha256",sha256(entry)},{"service_sha256",contract["service_sha256"]}};
    if (!render)
        return {{"browser_route",route}};

    QTemporaryDir session;
    if (!session.isValid() || !QDir(session.path()).mkdir("firefox"))
        return fail(QStringLiteral("browser_probe_unavailable"));
    const auto profile=session.filePath("firefox");
    const auto cookie=session.filePath("authority");
    if (!writeDisplayCookie(cookie))
        return fail(QStringLiteral("browser_probe_unavailable"));
    QProcess display,browser;
    const auto stop=makeScopeGuard([&] { stopProcess(browser);stopProcess(display); });
    display.setStandardErrorFile(QProcess::nullDevice());
    display.start(xvfb,{"-displayfd","1","-screen","0","1280x800x24","-nolisten","tcp","-auth",cookie});
    if (!display.waitForStarted(3000) || (!display.canReadLine() && !display.waitForReadyRead(5000)))
        return fail(QStringLiteral("browser_probe_unavailable"));
    bool displayValid=false;
    const auto number=display.readLine(32).trimmed().toUInt(&displayValid);
    if (!displayValid)
        return fail(QStringLiteral("browser_probe_unavailable"));
    auto environment=QProcessEnvironment::systemEnvironment();
    environment.insert("DISPLAY",":"+QString::number(number));
    environment.insert("XAUTHORITY",cookie);
    environment.insert("MOZ_ENABLE_WAYLAND","0");
    environment.insert("GDK_BACKEND","x11");
    browser.setProcessEnvironment(environment);
    browser.setStandardOutputFile(QProcess::nullDevice());
    browser.setStandardErrorFile(QProcess::nullDevice());
    browser.start(firefox,{"--no-remote","--profile",profile,url});
    if (!browser.waitForStarted(4000))
        return fail(QStringLiteral("browser_probe_unavailable"));
    const auto title=value(contract,"title");
    QString previousWindow;
    qint64 firstMatched=-1;
    while (timer.elapsed()<timeoutMs && browser.state()!=QProcess::NotRunning) {
        const auto window=ownedWindow(displayTree,properties,environment,browser.processId(),contract);
        const auto raw=window.isEmpty()?CommandResult{}:command(capture,{"-silent","-id",window},3500,environment);
        const auto pixels=raw.exitCode==0?xwdToPpm(raw.output):QByteArray{};
        QString text;
        if (!pixels.isEmpty()) {
            const auto image=session.filePath("browser.ppm");
            QFile file(image);
            if (file.open(QIODevice::WriteOnly|QIODevice::Truncate) && file.write(pixels)==pixels.size()) {
                file.close();
                const auto ocr=command(ocrPath,{image,"stdout","-l","eng","--psm","11"},5000,environment);
                if (ocr.exitCode==0)
                    text=QString::fromUtf8(ocr.output);
            }
        }
        if (browserRenderMatches(contract,title,text)) {
            if (firstMatched>=0 && window==previousWindow && timer.elapsed()-firstMatched>=2500) {
                const auto after=loopbackListener(port);
                if (!after.second || after.first!=listener.first || !listenerOwnedBy(after.first,server))
                    return fail(QStringLiteral("browser_listener_unverified"));
                return {{"mode","main"},{"window_observed",true},
                        {"window",QJsonObject{{"title",title},{"owned",true},{"blank",false},{"stable_samples",2},
                                              {"stable_ms",timer.elapsed()-firstMatched}}},
                        {"browser_route",route}};
            }
            if (firstMatched<0 || previousWindow!=window)
                firstMatched=timer.elapsed();
            previousWindow=window;
        } else {
            firstMatched=-1;
        }
        QThread::msleep(450);
    }
    return fail(QStringLiteral("browser_setup_unverified"));
}

}
