#include "lifecycle.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>

namespace ExeHarbor {
namespace {

QString entryString(QString text)
{
    return text.replace("\\", "\\\\").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
}

QString argument(QString text)
{
    text.replace('%', "%%");
    if (text.isEmpty() || text.contains(QRegularExpression("[\\s\"'\\\\><~|&;$*?#()`]+"))) {
        text.replace("\\", "\\\\").replace("\"", "\\\"").replace("$", "\\$").replace("`", "\\`");
        text = '"' + text + '"';
    }
    return entryString(text);
}

constexpr auto Executable = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
    | QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther;
constexpr auto DesktopData = QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther;

}

QString registerMime(const Paths &paths, const QString &gui)
{
    if (!QFileInfo(gui).isExecutable())
        throw Error(QStringLiteral("找不到 ExeHarbor 桌面程序，请先用 CMake 构建。"), 2);
    const auto executable=absolutePath(gui);
    auto content=QString::fromUtf8(readFile(":/exeharbor/exe-manager.desktop"));
    const auto types=content.section("\nMimeType=",1,1).section('\n',0,0).split(';',Qt::SkipEmptyParts);
    content.replace("\nExec=exeharbor ","\nExec="+argument(executable)+' ');
    content.replace("\nTryExec=exeharbor\n","\nTryExec="+entryString(executable)+'\n');

    const auto applications=paths.applications();
    const auto theme=QFileInfo(applications).absolutePath()+"/icons/hicolor/";
    writeFile(theme+"scalable/apps/exeharbor.svg",readFile(":/exeharbor/exeharbor.svg"),DesktopData);
    writeFile(theme+"128x128/apps/exeharbor.png",readFile(":/exeharbor/exeharbor.png"),DesktopData);
    const auto entry=applications+"/exe-manager.desktop";
    writeFile(entry,content.toUtf8(),DesktopData);

    const FileLock lock(paths.mimeapps() + ".exeharbor.lock");
    QStringList lines = QFileInfo::exists(paths.mimeapps())
        ? QString::fromUtf8(readFile(paths.mimeapps())).split('\n') : QStringList{};
    for (const QString &section : {QStringLiteral("[Default Applications]"), QStringLiteral("[Added Associations]")}) {
        auto first = lines.indexOf(section);
        if (first < 0) {
            lines << QString{} << section;
            first = lines.size() - 1;
        }
        for (const auto &type : types) {
            bool updated = false;
            auto index = first + 1;
            for (; index < lines.size() && !lines[index].trimmed().startsWith('['); ++index) {
                const auto key = lines[index].section('=', 0, 0).trimmed();
                if (key != type)
                    continue;
                auto previous = lines[index].section('=', 1).trimmed().split(';', Qt::SkipEmptyParts);
                previous.removeAll("exe-manager.desktop");
                previous.prepend("exe-manager.desktop");
                lines[index] = type + '=' + previous.join(';') + ';';
                updated = true;
                break;
            }
            if (!updated)
                lines.insert(index, type + "=exe-manager.desktop;");
        }
    }
    writeFile(paths.mimeapps(), lines.join('\n').toUtf8() + '\n');
    return entry;
}

QString appShortcut(const Paths &paths, const QString &id, const QString &name,bool terminal)
{
    const auto filename = "exe-manager-" + id + ".desktop";
    const auto launcher = qEnvironmentVariable("EXE_MANAGER_CMD");
    QStringList process = launcher.isEmpty() ? QStringList{QCoreApplication::applicationFilePath()}
                                            : QProcess::splitCommand(launcher);
    const auto executable=process.isEmpty()?QString{}:process.first();
    if (executable.isEmpty())
        throw Error(QStringLiteral("找不到应用快捷方式的启动入口。"));
    if (!qEnvironmentVariableIsEmpty("EXE_MANAGER_HOME"))
        process << "--home" << paths.root;
    process << "run" << "--exact" << (terminal?QStringLiteral("--console"):QStringLiteral("--verify-window")) << "--" << id;
    for (auto &part : process)
        part = argument(part);
    const auto content = QString("[Desktop Entry]\nType=Application\nName=%1\nExec=%2\nTryExec=%4\n"
                                 "Terminal=%5\nIcon=application-x-executable\nCategories=Utility;\n"
                                 "X-EXE-Manager-AppId=%3\n").arg(entryString(name),process.join(' '),id,entryString(executable),
                                                                 terminal?QStringLiteral("true"):QStringLiteral("false"));
    const auto path = paths.applications() + '/' + filename;
    writeFile(path, content.toUtf8(), Executable);
    try {
        const auto desktop=paths.desktop()+'/'+filename;
        writeFile(desktop,content.toUtf8(),Executable);
        if (qEnvironmentVariableIsSet("DBUS_SESSION_BUS_ADDRESS"))
            command("gio",{"set","--type=string",desktop,"metadata::trusted","true"},2000);
    } catch (const Error &) {}
    return path;
}

}
