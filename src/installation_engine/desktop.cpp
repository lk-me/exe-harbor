#include "lifecycle.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QtEndian>
#include <algorithm>
#include <utility>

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
const auto PngSignature=QByteArray::fromHex("89504e470d0a1a0a");

QByteArray iconPng(const QString &ico,const QTemporaryDir &work)
{
    const auto bytes=readFile(ico,4*1024*1024);
    if (bytes.size()<6 || qFromLittleEndian<quint16>(bytes.constData()+2)!=1) return {};
    const int count=qFromLittleEndian<quint16>(bytes.constData()+4);
    const int imageStart=6+16*count;
    if (count==0 || count>256 || imageStart>bytes.size()) return {};
    struct Variant { int score; int directory; quint32 start, length; };
    QList<Variant> variants;
    for (int index=0; index<count; ++index) {
        const auto offset=6+16*index;
        const auto *row=bytes.constData()+offset;
        const auto length=qFromLittleEndian<quint32>(row+8);
        const auto start=qFromLittleEndian<quint32>(row+12);
        if (start<quint32(imageStart) || quint64(start)+length>quint64(bytes.size()) || length==0) continue;
        const int width=row[0]?static_cast<unsigned char>(row[0]):256;
        const int height=row[1]?static_cast<unsigned char>(row[1]):256;
        variants.append({width*height*64+qMin<int>(32,qFromLittleEndian<quint16>(row+6)),offset,start,length});
    }
    std::stable_sort(variants.begin(),variants.end(),[](const Variant &a,const Variant &b) { return a.score>b.score; });
    for (const auto &variant : std::as_const(variants)) {
        const auto data=bytes.mid(variant.start,variant.length);
        if (data.startsWith(PngSignature)) {
            if (data.size()>=33 && qFromBigEndian<quint32>(data.constData()+16)<=256
                    && qFromBigEndian<quint32>(data.constData()+20)<=256) return data;
            continue;
        }
        const auto single=work.filePath("single.ico");
        const auto png=work.filePath("app.png");
        QByteArray header=bytes.left(6)+bytes.mid(variant.directory,16);
        qToLittleEndian<quint16>(1,header.data()+4);
        qToLittleEndian<quint32>(22,header.data()+18);
        writeFile(single,header+data);
        QFile::remove(png);
        const auto converted=command("icotool",{"--extract","--output="+png,"--",single},5000);
        if (converted.exitCode!=0 || !QFileInfo(png).isFile()) continue;
        const auto image=readFile(png,1024*1024);
        if (image.startsWith(PngSignature)) return image;
    }
    return {};
}

QString executableIcon(const Paths &paths,const QString &id,const QString &entry)
{
    const auto iconPath=paths.root+"/apps/"+id+"/icon.png";
    const auto fallback=[&] {
        QFile::remove(iconPath);
        return QStringLiteral("application-x-executable");
    };
    if (!entry.endsWith(".exe",Qt::CaseInsensitive) || !QFileInfo(entry).isFile())
        return fallback();
    QTemporaryDir work;
    if (!work.isValid()) return fallback();
    const auto groups=command("wrestool",{"--list","--type=14","--",entry},5000);
    static const QRegularExpression group(R"((?:^|\n)--type=14 --name=([^\r\n]+?) --language=(\d+)\b)");
    const auto first=group.match(QString::fromUtf8(groups.output));
    if (groups.exitCode!=0 || !first.hasMatch()) return fallback();
    const auto ico=work.filePath("app.ico");
    auto name=first.captured(1);
    if (name.size()>1 && (name.front()=='\'' || name.front()=='"') && name.back()==name.front())
        name=name.mid(1,name.size()-2);
    const auto extracted=command("wrestool",{"--extract","--type=14","--name="+name,
        "--language="+first.captured(2),"--output="+ico,"--",entry},6000);
    if (extracted.exitCode!=0 || !QFileInfo(ico).isFile()) return fallback();
    try {
        const auto image=iconPng(ico,work);
        if (image.isEmpty()) return fallback();
        writeFile(iconPath,image,DesktopData);
        return iconPath;
    } catch (const Error &) {
        return fallback();
    }
}

QString buildDesktopEntryContent(const Paths &paths, const QString &id, const QString &name, const QString &entry, bool terminal)
{
    const auto launcher = qEnvironmentVariable("EXE_MANAGER_CMD");
    QStringList process = launcher.isEmpty() ? QStringList{QCoreApplication::applicationFilePath()}
                                            : splitCommandLine(launcher);
    const auto executable=process.isEmpty()?QString{}:process.first();
    if (executable.isEmpty())
        throw Error(bi("找不到应用快捷方式的启动入口。", "Cannot locate launcher executable for application shortcut."));
    if (!qEnvironmentVariableIsEmpty("EXE_MANAGER_HOME"))
        process << "--home" << paths.root;
    process << "run" << "--exact" << (terminal?QStringLiteral("--console"):QStringLiteral("--verify-window")) << "--" << id;
    for (auto &part : process)
        part = argument(part);
    return QString("[Desktop Entry]\nType=Application\nName=%1\nExec=%2\nTryExec=%4\n"
                   "Terminal=%5\nIcon=%6\nCategories=Utility;\n"
                   "X-EXE-Manager-AppId=%3\n").arg(entryString(name),process.join(' '),id,entryString(executable),
                                                   terminal?QStringLiteral("true"):QStringLiteral("false"),
                                                   entryString(executableIcon(paths,id,entry)));
}

}

QString registerMime(const Paths &paths, const QString &gui)
{
    if (!QFileInfo(gui).isExecutable())
        throw Error(bi("找不到 ExeHarbor 桌面程序，请先用 CMake 构建。", "ExeHarbor desktop application not found; build it with CMake first."), 2);
    const auto executable=absolutePath(gui);
    auto content=QString::fromUtf8(readFile(":/exeharbor/exe-manager.desktop"));
    const auto types=content.section("\nMimeType=",1,1).section('\n',0,0).split(';',QString::SkipEmptyParts);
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
                auto previous = lines[index].section('=', 1).trimmed().split(';', QString::SkipEmptyParts);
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

QString appShortcut(const Paths &paths, const QString &id, const QString &name,const QString &entry,bool terminal)
{
    const auto filename = "exe-manager-" + id + ".desktop";
    const auto content = buildDesktopEntryContent(paths, id, name, entry, terminal);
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

QString sendAppToDesktop(const Paths &paths, const QString &id, const QString &name, const QString &entry, bool terminal)
{
    const auto filename = "exe-manager-" + id + ".desktop";
    const auto content = buildDesktopEntryContent(paths, id, name, entry, terminal);
    // Keep applications menu entry updated in sync too.
    try {
        writeFile(paths.applications() + '/' + filename, content.toUtf8(), Executable);
    } catch (const Error &) {}
    const auto desktopDir = paths.desktop();
    makeDirectory(desktopDir);
    const auto desktop = desktopDir + '/' + filename;
    writeFile(desktop, content.toUtf8(), Executable);
    if (qEnvironmentVariableIsSet("DBUS_SESSION_BUS_ADDRESS"))
        command("gio", {"set", "--type=string", desktop, "metadata::trusted", "true"}, 2000);
    return desktop;
}

}
