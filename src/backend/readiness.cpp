#include "readiness.h"
#include "wineruntime.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>

namespace ExeHarbor {

QString windowProbePath(const QString &arch)
{
    const auto file=QStringLiteral("window-probe-%1.exe").arg(arch);
    const QDir directory(QCoreApplication::applicationDirPath());
    for (const auto &base : {"probes","../probes","../libexec/exeharbor/probes"}) {
        const auto path=directory.absoluteFilePath(QString::fromLatin1(base)+'/'+file);
        if (QFileInfo(path).isFile())
            return QDir::cleanPath(path);
    }
    return {};
}

QString windowsEntry(const QString &prefix,const QString &entry)
{
    const auto drive=prefix+"/drive_c";
    if (!containedPath(entry,drive))
        throw Error(QStringLiteral("程序入口不在 Wine 的 C 盘内。"));
    return "C:"+entry.mid(drive.size()).replace('/','\\');
}

QJsonObject inspectReadiness(const QString &entry,const QString &arch,const QProcessEnvironment &environment)
{
    const auto prefix=environment.value("WINEPREFIX");
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
    if (probe.isEmpty())
        return {{"reason","window_probe_unavailable"}};
    const auto executable=wineTool("wine",prefix);
    const auto target=windowsEntry(prefix,entry);
    auto result=command(executable,{probe,target},3500,environment);
    auto report=QJsonDocument::fromJson(result.output).object();
    if (result.exitCode!=0 || !report["windows"].isArray()) {
        result=command(executable,{probe,target,"--native"},3500,environment);
        report=QJsonDocument::fromJson(result.output).object();
    }
    if (result.exitCode!=0 || !report["windows"].isArray())
        return {{"reason","window_probe_unavailable"}};
    const auto windows=report["windows"].toArray();
    QJsonArray records;
    for (const auto &record : report["registrations"].toArray())
        records.append(digest(record.toString().trimmed().toCaseFolded().toUtf8()));
    QJsonObject mainWindow;
    QJsonObject loginWindow;
    bool loginHint=false;
    bool blank=false;
    bool setup=false;
    for (const auto &item : windows) {
        const auto window=item.toObject();
        if (window["error"]==true)
            return {{"reason","application_error_window"},{"windows",windows}};
        if (window["setup"]==true) {
            setup=true;
            continue;
        }
        if (window["server"]==true || (window["password"]==true
                && (window["account"]==true || window["editable"].toInt()>=2)))
            loginWindow=window;
        loginHint|=window["login_hint"]==true || window["password"]==true;
        blank|=window["blank"]==true;
        if (window["blank"]!=true && window["loading"]!=true)
            mainWindow=window;
    }
    if (!loginWindow.isEmpty())
        return {{"mode","login"},{"window",loginWindow},{"windows",windows},{"installed_records",records}};
    if (blank && mainWindow.isEmpty())
        return {{"reason","blank_window"},{"windows",windows}};
    if (setup && mainWindow.isEmpty())
        return {{"reason","interactive_installer_window"},{"windows",windows}};
    if (loginHint)
        return {{"reason","login_controls_unverified"},{"windows",windows}};
    if (!mainWindow.isEmpty())
        return {{"mode","main"},{"window",mainWindow},{"windows",windows},{"installed_records",records}};
    return {{"reason","window_timeout"},{"windows",windows}};
}

bool startupError(const QByteArray &log)
{
    static const QRegularExpression fatal(QStringLiteral(
        R"rea((?:err:module:import_dll[^\r\n]*\bnot found\b|Unhandled exception(?: in thread|:)|A JavaScript error occurred in the main process|An unhandled exception occurred at))rea"),
        QRegularExpression::CaseInsensitiveOption);
    return fatal.match(QString::fromUtf8(log)).hasMatch();
}

QStringList installationRecords(const QString &prefix)
{
    QStringList records;
    for (const auto *hive : {"system.reg","user.reg"}) {
        QFile file(prefix+'/'+hive);
        if (!file.open(QIODevice::ReadOnly))
            continue;
        QString name;
        bool uninstall=false, command=false;
        const auto finish=[&] {
            if (uninstall && command && !name.isEmpty())
                records.append(digest(name.toCaseFolded().toUtf8()));
        };
        while (!file.atEnd() && file.pos()<16*1024*1024) {
            auto line=QString::fromUtf8(file.readLine(16384)).trimmed();
            if (line.startsWith('[')) {
                finish();
                line.replace("\\\\","/");
                uninstall=line.contains("/Microsoft/Windows/CurrentVersion/Uninstall/",Qt::CaseInsensitive);
                name.clear();
                command=false;
            } else if (uninstall && line.startsWith("\"DisplayName\"=\"",Qt::CaseInsensitive) && line.endsWith('"')) {
                name=line.mid(15,line.size()-16).trimmed();
            } else if (uninstall && line.startsWith("\"UninstallString\"=\"",Qt::CaseInsensitive) && line.size()>20) {
                command=true;
            }
        }
        finish();
    }
    records.removeDuplicates();
    records.sort();
    return records;
}

}
