#include "readiness.h"
#include "pluginhost.h"
#include "wineruntime.h"
#include "analysis.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QStandardPaths>
#include <QSaveFile>
#include <algorithm>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QTemporaryDir>
#include <QXmlStreamReader>
#include <QUrl>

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

// Recognize the installed sbt-native-packager launcher and its declared classpath.
// Never consider examples, dependency JARs, or arbitrary batch files as a product entry.
bool javaConsoleLauncher(const QString &entry)
{
    const QFileInfo script(entry);
    static const QRegularExpression basename(QStringLiteral(R"(^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.bat$)"),
                                              QRegularExpression::CaseInsensitiveOption);
    if (!basename.match(script.fileName()).hasMatch() || script.dir().dirName().compare("bin",Qt::CaseInsensitive)
            || script.isSymLink() || script.size()<=0 || script.size()>128*1024)
        return false;
    QFile file(entry);
    if (!file.open(QIODevice::ReadOnly)) return false;
    const auto rawBytes = file.read(128*1024);
    const auto text=QString::fromLatin1(rawBytes.constData(), rawBytes.size());
    static const QRegularExpression mainClass(QStringLiteral(R"re(^set "APP_MAIN_CLASS=[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+"\r?$)re"),
                                               QRegularExpression::MultilineOption);
    static const QRegularExpression classPath(QStringLiteral(R"re(^set "APP_CLASSPATH=([^"\r\n]+)"\r?$)re"),
                                               QRegularExpression::MultilineOption);
    if (!mainClass.match(text).hasMatch() || !text.contains("-cp \"%APP_CLASSPATH%\" %MAIN_CLASS%"))
        return false;
    const auto list=classPath.match(text).captured(1).split(';');
    if (list.size()>128) return false;
    const auto root=script.dir().absoluteFilePath("../lib");
    static const QRegularExpression member(QStringLiteral(R"(^%APP_LIB_DIR%\\([A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.jar)$)"));
    for (const auto &item : list) {
        const auto name=member.match(item).captured(1);
        const QFileInfo jar(root+'/'+name);
        if (name.isEmpty() || jar.isSymLink() || !jar.isFile() || !jar.size()
                || jar.canonicalPath()!=QFileInfo(script.dir().absoluteFilePath("..")).canonicalFilePath()+"/lib")
            return false;
    }
    return true;
}

struct JavaClassLauncher {
    QString mainClass;
    QString jar;
    QStringList classpath;
};

static JavaClassLauncher javaClassLauncher(const QString &entry,const QString &text)
{
    static const QRegularExpression main(R"(^@?start[ \t]+javaw(?:\.exe)?[ \t]+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)$)",QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression folder(R"(^set ([A-Z_][A-Z0-9_]*)=([A-Za-z0-9_][A-Za-z0-9_.-]{0,80})$)",QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression fallback(R"(^set PATH=[A-Za-z]:\\[A-Za-z0-9_.\\-]+;%PATH%$)",QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression member(R"(^([A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.jar)$)",QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression dependency(R"(^%([A-Z_][A-Z0-9_]*)%[/\\]([A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.jar)$)",QRegularExpression::CaseInsensitiveOption);
    const QFileInfo script(entry);
    const auto root=script.canonicalPath();
    if (root.isEmpty() || root.contains(';')) return {};
    JavaClassLauncher result;
    QStringList rootJars;
    QHash<QString,QString> directories;
    for (const auto &raw : text.split('\n')) {
        const auto line=raw.trimmed();
        if (line.isEmpty() || line.compare("@echo off",Qt::CaseInsensitive)==0
                || line.startsWith("rem ",Qt::CaseInsensitive)) continue;
        if (!result.mainClass.isEmpty()) return {};
        const auto run=main.match(line);
        if (run.hasMatch()) {
            result.mainClass=run.captured(1);
            continue;
        }
        if (fallback.match(line).hasMatch()) continue;
        if (line.startsWith("set CLASSPATH=",Qt::CaseInsensitive)) {
            auto values=line.mid(14).split(';');
            const bool append=values.value(0).compare("%CLASSPATH%",Qt::CaseInsensitive)==0;
            if (append) values.removeFirst();
            if (append!=!result.classpath.isEmpty() || values.isEmpty()
                    || result.classpath.size()+values.size()>64) return {};
            for (auto part : values) {
                part.replace('\\','/');
                if (!append && part==".") continue;
                if (!append && part=="../bin" && !QFileInfo::exists(root+"/../bin")) continue;
                if (!append && part.startsWith("./")) part.remove(0,2);
                if (append) {
                    const auto dep=dependency.match(part);
                    const auto dir=directories.value(dep.captured(1).toUpper());
                    if (dir.isEmpty() || !dep.hasMatch()) return {};
                    part=dir+'/'+dep.captured(2);
                } else if (!member.match(part).hasMatch()) {
                    return {};
                }
                const QFileInfo jar(root+'/'+part);
                if (!jar.isFile() || jar.size()<=0 || jar.canonicalFilePath()!=jar.absoluteFilePath()
                        || result.classpath.contains(jar.absoluteFilePath(),Qt::CaseInsensitive)) return {};
                result.classpath.append(jar.absoluteFilePath());
                if (!append) rootJars.append(jar.absoluteFilePath());
            }
            continue;
        }
        const auto dir=folder.match(line);
        if (!dir.hasMatch() || dir.captured(1).compare("PATH",Qt::CaseInsensitive)==0 || directories.size()>=8
                || directories.contains(dir.captured(1).toUpper())) return {};
        directories.insert(dir.captured(1).toUpper(),dir.captured(2));
    }
    if (result.mainClass.isEmpty() || rootJars.isEmpty() || rootJars.size()>4) return {};
    const auto classFile=QString(result.mainClass).replace('.','/')+".class";
    if (QFileInfo::exists(root+'/'+classFile)) return {};
    for (const auto &jar : rootJars) {
        const auto listing=command("unzip",{"-Z1",jar,classFile},2000);
        if (listing.exitCode!=0 || QString::fromUtf8(listing.output).trimmed()!=classFile) continue;
        if (!result.jar.isEmpty()) return {};
        result.jar=jar;
    }
    return result.jar.isEmpty()?JavaClassLauncher{}:result;
}

static QString javaWindowsClasspath(const JavaClassLauncher &recipe,const QString &prefix)
{
    QStringList paths;
    for (const auto &jar : recipe.classpath)
        paths.append(windowsEntry(prefix,jar));
    return paths.join(';');
}

static QString javaGuiJar(const QString &entry,JavaClassLauncher &recipe)
{
    const QFileInfo script(entry);
    static const QRegularExpression name(QStringLiteral(R"(^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.bat$)"),
                                         QRegularExpression::CaseInsensitiveOption);
    if (!name.match(script.fileName()).hasMatch() || script.isSymLink() || script.size()>128*1024) return {};
    QFile source(entry);
    if (!source.open(QIODevice::ReadOnly)) return {};
    const auto rawBytes = source.read(128*1024);
    const auto text=QString::fromLatin1(rawBytes.constData(), rawBytes.size());
    static const QRegularExpression gui(QStringLiteral(R"re(^if "%1"=="" set ([A-Za-z_][A-Za-z0-9_]*)=javaw\s*$)re"),
                                        QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    const auto var=gui.match(text).captured(1);
    if (var.isEmpty()) {
        recipe=javaClassLauncher(entry,text);
        return recipe.jar;
    }
    static const QRegularExpression launch(QStringLiteral(R"re(^start "[^"\r\n]*" "%([A-Za-z_][A-Za-z0-9_]*)%"(?: %[A-Za-z_][A-Za-z0-9_]*%)? -jar "%~dp0\\?lib\\([A-Za-z0-9_.+-]+\.jar)"[ \t]*\r?$)re"),
                                           QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    auto matches=launch.globalMatch(text);
    if (!matches.hasNext()) return {};
    const auto match=matches.next();
    if (matches.hasNext() || match.captured(1).compare(var,Qt::CaseInsensitive)
            || match.captured(2).compare(script.completeBaseName()+".jar",Qt::CaseInsensitive)) return {};
    const QFileInfo jar(script.dir().absoluteFilePath("lib/"+match.captured(2)));
    return jar.isFile() && !jar.isSymLink() && jar.size()>0 && jar.canonicalPath()==script.canonicalPath()+"/lib"
        ?jar.canonicalFilePath():QString{};
}

QString javaGuiJar(const QString &entry)
{
    JavaClassLauncher recipe;
    return javaGuiJar(entry,recipe);
}

QStringList entryArguments(const QString &prefix,const QString &entry,const QStringList &args)
{
    const auto path=windowsEntry(prefix,entry);
    if (args.isEmpty()) {
        const auto base = QFileInfo(entry).fileName();
        // AutoHotkey v2 UX launcher opens "AutoHotkey Setup" without arguments; pass its Dashboard or WindowSpy script when present.
        if (base.compare(QStringLiteral("AutoHotkeyUX.exe"), Qt::CaseInsensitive) == 0) {
            const auto uxDir = QFileInfo(entry).dir();
            const auto dash = uxDir.filePath(QStringLiteral("ui-dash.ahk"));
            if (QFileInfo(dash).isFile())
                return QStringList{path, windowsEntry(prefix, dash)};
            const auto spy = QFileInfo(uxDir.filePath(QStringLiteral("../WindowSpy.ahk"))).canonicalFilePath();
            if (!spy.isEmpty() && QFileInfo(spy).isFile())
                return QStringList{path, windowsEntry(prefix, spy)};
        }
        // Alacritty defaults to Windows PowerShell, which is an immediate-exit stub in Wine; use cmd.exe so the terminal stays open.
        if (base.compare(QStringLiteral("alacritty.exe"), Qt::CaseInsensitive) == 0)
            return QStringList{path, QStringLiteral("-e"), QStringLiteral("cmd.exe")};
    }
    if (!entry.endsWith(".bat",Qt::CaseInsensitive)) return QStringList{path}+args;
    JavaClassLauncher recipe;
    if (!javaConsoleLauncher(entry) && javaGuiJar(entry,recipe).isEmpty())
        throw Error(QStringLiteral("未识别已安装的 Java 命令行启动脚本。"));
    if (!recipe.jar.isEmpty())
        return QStringList{"javaw.exe","-cp",javaWindowsClasspath(recipe,prefix),recipe.mainClass}+args;
    // cmd runs in the installed bin directory. Only the literal basename and plain arguments
    // enter its command line; paths with parentheses in the installation directory stay out.
    static const QRegularExpression unsafe(QStringLiteral(R"re([\x00-\x1f"&|<>^%!()])re"));
    for (const auto &arg : args)
        if (unsafe.match(arg).hasMatch())
            throw Error(QStringLiteral("此批处理入口不支持包含命令解释符的参数。"));
    return QStringList{R"(C:\windows\system32\cmd.exe)","/d","/v:off","/c",QStringLiteral(".\\")+QFileInfo(entry).fileName()}+args;
}

QString blockingWindowReason(const QJsonObject &window,const QString &entry)
{
    const auto caption=value(window,"title").trimmed();
    static const QRegularExpression failure(
        R"(^(?:error (?:running|starting|loading|launching|updating)\b|cx_Freeze:\s*Python error in main script\b))",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression activation(
        R"(^(?:activate (?:your |a )?(?:licen[cs]e|subscription)|licen[cs]e activation)$)",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression introduction(
        R"(^(?:welcome|please wait while (?:the |this )?application opens[. …]*|disclaimer(?:\s+[-–—]\s+.*)?)$)",
        QRegularExpression::CaseInsensitiveOption);
    if (caption.contains(QStringLiteral("不支持的 Windows 版本"))
            || caption.contains(QStringLiteral("Unsupported Windows"), Qt::CaseInsensitive))
        return QStringLiteral("installer_windows_version_rejected");
    if (window["error"]==true || failure.match(caption).hasMatch()) return QStringLiteral("application_error_window");
    if (window["fixed_dialog"]==true && window["editable"]==0
            && QStringList{"missing requirement","missing requirements","missing prerequisite","missing prerequisites",
                           "error connecting"}.contains(caption.toCaseFolded()))
        return QStringLiteral("application_error_window");
    if (window["vault_creation"]==true) return QStringLiteral("first_run_vault_creation");
    if (QStringList{"language","select language",QStringLiteral("选择语言")}.contains(caption.toCaseFolded()))
        return QStringLiteral("first_run_language");
    if (caption.endsWith(" - Free Trial",Qt::CaseInsensitive) && window["fixed_dialog"]!=false)
        return QStringLiteral("first_run_trial_notice");
    if (caption.startsWith("Trial Version - ",Qt::CaseInsensitive) && window["fixed_dialog"]==true)
        return QStringLiteral("first_run_trial_notice");
    static const QRegularExpression preferenceQuestion(
        QStringLiteral(R"(^always (?:show|use|enable|allow) .+\?$)"),QRegularExpression::CaseInsensitiveOption);
    if (window["startup_input_form"]==true)
        return QStringLiteral("first_run_input_required");
    if (window["fixed_dialog"]==true && window["editable"].toInt(-1)==0) {
        if (caption.compare("Welcome",Qt::CaseInsensitive)==0 && window["startup_input_notice"]==true)
            return QStringLiteral("first_run_input_required");
        if (preferenceQuestion.match(caption).hasMatch() || caption.compare("Unable to locate data",Qt::CaseInsensitive)==0)
            return QStringLiteral("first_run_review_required");
    }
    if (caption.endsWith(" Options",Qt::CaseInsensitive) && !window.contains("required_executable"))
        return QStringLiteral("first_run_review_required");
    if (window["required_executable"].isString() && !window["required_executable"].toString().isEmpty())
        return QStringLiteral("first_run_executable_required");
    if (activation.match(caption).hasMatch()) return QStringLiteral("product_activation_required");
    if (caption.startsWith("Register ",Qt::CaseInsensitive)) {
        static const QRegularExpression separator("[^a-z0-9]+");
        const auto product=caption.mid(9).toCaseFolded().remove(separator);
        const auto stem=QFileInfo(entry).completeBaseName().toCaseFolded().remove(separator);
        if (stem.size()>=5 && product.startsWith(stem.left(5)))
            return QStringLiteral("product_activation_required");
    }
    if (introduction.match(caption).hasMatch() && window["editable"].toInt()==0)
        return QStringLiteral("introductory_window_only");
    return {};
}

bool installerWindow(const QJsonObject &window)
{
    static const QRegularExpression caption(QStringLiteral(
        R"(^(?:setup\s+\S|installing\s+\S)|(?:^|\s)(?:installation|setup|setup wizard|installation wizard)$)"),
        QRegularExpression::CaseInsensitiveOption);
    return window["setup"]==true || caption.match(value(window,"title").trimmed()).hasMatch();
}

QString startupSetupReason(const QString &reason,const QString &packageSha,const QString &entrySha)
{
    if (reason=="interactive_installer_window" && isSha(packageSha) && isSha(entrySha) && entrySha!=packageSha)
        return QStringLiteral("first_run_review_required");
    return reason;
}

bool informationWindow(const QJsonObject &window)
{
    static const QStringList titles{"information","notice","message","notification","quick start help","提示","信息","通知"};
    return window["editable"].toInt()==0 && titles.contains(value(window,"title").trimmed().toCaseFolded());
}

bool bundledHelperEntry(const QString &path,const QString &product)
{
    const auto file=QFileInfo(QString(path).replace('\\','/')).completeBaseName().toCaseFolded();
    static const QRegularExpression separator("[^a-z0-9]+");
    const auto target=product.toCaseFolded().remove(separator);
    if (file.isEmpty() || target==file) return false;
    if (file=="7za" || file=="7zr" || file=="7z")
        return !target.contains("7zip") && !target.contains(file);
    return (file.endsWith("keystorecleaner") || file.endsWith("regwizard") || file=="kmdutil" || file=="remoteinstallmacosx"
            || file=="dirmngr" || file=="dirmngr_ldap") && !target.contains(QString(file).remove(separator));
}

bool installerCachePath(const QString &relative)
{
    auto path=relative.toCaseFolded();
    path.replace('\\','/');
    return path.startsWith("drive_c/programdata/package cache/")
        || path.startsWith("drive_c/windows/installer/")
        || path.contains("/appdata/local/temp/") || path.contains("/appdata/roaming/microsoft/installer/");
}

// The contract is bound to the input digest and to the drivers produced by an
// offline installation into a clean prefix. Each supported host must load them.
QJsonObject codecContract(const QString &digest)
{
    static const auto catalog=QJsonDocument::fromJson(readFile(":/exeharbor/vfw-contracts.json")).object();
    return catalog.value(digest).toObject();
}

static QJsonObject codecReceipt(const QString &digest)
{
    const auto contract=codecContract(digest);
    if (contract.isEmpty()) return {};
    QJsonArray files;
    for (const QString arch : {QStringLiteral("x86"),QStringLiteral("x64")}) {
        const auto directory=arch=="x86"?QStringLiteral("syswow64"):QStringLiteral("system32");
        files.append(QJsonObject{{"arch",arch},{"path","windows/"+directory+'/'+value(contract,"driver")},
                                 {"sha256",contract[arch]}});
    }
    return {{"mode","vfw_codec"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",files},{"activated_handlers",contract["handlers"]},
            {"lossless_bgr24",contract["lossless_bgr24"]},{"decoded_bytes",1536}};
}

static QJsonObject inspectCodec(const QString &digest,const QProcessEnvironment &env)
{
    const auto receipt=codecReceipt(digest);
    if (receipt.isEmpty()) return {};
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return {};
    const auto contract=codecContract(digest);
    for (const auto &item : receipt["installed_files"].toArray()) {
        const auto file=item.toObject();
        const auto path=drive+'/'+value(file,"path");
        const QFileInfo module(path);
        if (!module.isFile() || module.canonicalFilePath()!=path || sha256(path)!=value(file,"sha256")) return {};
        const auto probe=windowProbePath(value(file,"arch"));
        if (probe.isEmpty()) return {};
        const QStringList args{probe,"--verify-vfw",value(contract,"driver"),value(contract,"lossless_bgr24")};
        const auto checked=command(wineTool("wine",prefix),args+strings(contract["handlers"].toArray()),30000,env);
        if (checked.timedOut || checked.exitCode!=0) return {};
    }
    return receipt;
}

QJsonObject shellExtensionContract(const QString &digest)
{
    static const auto catalog=parseJson(readFile(":/exeharbor/shell-contracts.json")).toObject();
    return catalog.value(digest).toObject();
}

static QJsonObject shellReceipt(const QString &digest)
{
    const auto contract=shellExtensionContract(digest);
    if (contract.isEmpty()) return {};
    static const auto fixtureSha=sha256(":/exeharbor/fixtures/shell-preview.ora");
    static const auto legacyFixtureSha=sha256(":/exeharbor/fixtures/shell-preview.pspimage");
    const bool legacy=contract["thumbnail_interface"]=="iextractimage";
    QJsonObject handlers{{"thumbnail",contract["thumbnail"]}};
    if (legacy) handlers["thumbnail_interface"]=contract["thumbnail_interface"];
    else handlers["properties"]=contract["properties"];
    const QJsonObject sample{{"sha256",legacy?legacyFixtureSha:fixtureSha},{"width",32},{"height",16},
        {"left_rgb",legacy?"d72825":"c92a25"},{"right_rgb","21af47"}};
    return {{"mode","shell_extension"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",contract["files"]},{"shell_handlers",handlers},{"shell_fixture",sample}};
}

static QJsonObject inspectShellExtension(const QString &digest,const QProcessEnvironment &env)
{
    const auto receipt=shellReceipt(digest);
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    const QJsonObject incomplete{{"reason","component_evidence_missing"}};
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return incomplete;
    QTemporaryDir work(drive+"/.exeharbor-shell-XXXXXX");
    if (!work.isValid()) return incomplete;
    const auto handlers=receipt["shell_handlers"].toObject();
    const bool legacy=handlers["thumbnail_interface"]=="iextractimage";
    const auto document=work.filePath(legacy?"preview.pspimage":"preview.ora");
    const auto fixture=legacy?":/exeharbor/fixtures/shell-preview.pspimage":":/exeharbor/fixtures/shell-preview.ora";
    if (!QFile::copy(fixture,document)) return incomplete;
    for (const auto &item : receipt["installed_files"].toArray()) {
        const auto file=item.toObject();
        const auto path=drive+'/'+value(file,"path");
        const QFileInfo module(path);
        if (!module.isFile() || module.canonicalFilePath()!=path || sha256(path)!=value(file,"sha256")) return incomplete;
        const auto arch=value(file,"arch");
        const auto probe=windowProbePath(arch);
        if (probe.isEmpty()) return {{"reason","window_probe_unavailable"}};
        QStringList args{probe,legacy?"--verify-shell-legacy":"--verify-shell",windowsEntry(prefix,document),
                         windowsEntry(prefix,path),value(handlers,"thumbnail")};
        if (!legacy) args.append(value(handlers,"properties"));
        const auto checked=command(wineTool("wine",prefix),args,30000,env);
        if (checked.timedOut || checked.exitCode!=0)
            return {{"reason","shell_handler_unverified"},{"probe_arch",arch},{"probe_exit",checked.exitCode}};
    }
    return receipt;
}

static QJsonObject vulkanReceipt(const QString &digest)
{
    const auto contract=vulkanContract(digest);
    if (contract.isEmpty()) return {};
    return {{"mode","vulkan_runtime"},{"package_sha256",digest},{"product_name",contract["product"]},
            {"installed_files",contract["files"]},{"loader_api_version",contract["api_version"]},
            {"device_enumeration",QJsonArray{"x86","x64"}}};
}

static QJsonObject inspectVulkanRuntime(const QString &digest,const QProcessEnvironment &env)
{
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    const auto receipt=vulkanReceipt(digest);
    const QJsonObject incomplete{{"reason","component_evidence_missing"}};
    if (receipt.isEmpty() || drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return incomplete;
    QMap<QString,QString> utilities;
    for (const auto &item : receipt["installed_files"].toArray()) {
        const auto file=item.toObject();
        const auto path=drive+'/'+value(file,"path");
        const QFileInfo info(path);
        if (!info.isFile() || info.canonicalFilePath()!=path || sha256(path)!=file["sha256"].toString()) return incomplete;
        if (info.fileName()=="vulkaninfo.exe") utilities.insert(value(file,"arch"),path);
    }
    auto native=env;
    const auto overrides=native.value("WINEDLLOVERRIDES");
    native.insert("WINEDLLOVERRIDES",overrides+(overrides.isEmpty()?"":";")+"vulkan-1=n");
    const auto wine=wineTool("wine",prefix);
    const auto version=value(receipt,"loader_api_version");
    static const QRegularExpression summaryVersion(R"((?:^|\n)Vulkan Instance Version\s*:\s*([0-9]+\.[0-9]+\.[0-9]+)[ \t\r]*(?:\n|$))");
    static const QRegularExpression device(R"((?:^|\n)[ \t]*deviceName[ \t]*=[ \t]*\S)");
    for (const auto &arch : {QStringLiteral("x86"),QStringLiteral("x64")}) {
        const auto probe=windowProbePath(arch);
        if (probe.isEmpty()) return {{"reason","window_probe_unavailable"},{"probe_arch",arch}};
        if (!utilities.contains(arch)) return incomplete;
        const auto checked=command(wine,{probe,"--verify-vulkan"},30000,native);
        if (checked.timedOut || checked.exitCode!=0 || checked.output.trimmed()!=version.toLatin1())
            return {{"reason","vulkan_runtime_unverified"},{"probe_arch",arch},{"probe_step","loader"},{"probe_exit",checked.exitCode}};
        const auto report=command(wine,{utilities[arch],"--summary"},30000,env);
        const auto output=QString::fromUtf8(report.output);
        if (report.timedOut || report.exitCode!=0 || summaryVersion.match(output).captured(1)!=version || !device.match(output).hasMatch())
            return {{"reason","vulkan_runtime_unverified"},{"probe_arch",arch},{"probe_step","publisher_tool"},{"probe_exit",report.exitCode}};
    }
    return receipt;
}

bool componentProof(const QJsonObject &proof)
{
    if (proof["mode"]=="winmerge_plugin") return winMergeProof(proof);
    if (proof["mode"]=="native_messaging_host") {
        const auto expected=nativeMessagingReceipt(value(proof,"package_sha256"));
        if (expected.isEmpty()) return false;
        for (auto it=expected.begin();it!=expected.end();++it)
            if (proof.value(it.key())!=it.value()) return false;
        return true;
    }
    if (proof["mode"]=="vulkan_runtime" || proof["mode"]=="vfw_codec" || proof["mode"]=="shell_extension") {
        const auto sha=value(proof,"package_sha256");
        const auto expected=proof["mode"]=="vulkan_runtime"?vulkanReceipt(sha):
            proof["mode"]=="shell_extension"?shellReceipt(sha):codecReceipt(sha);
        if (expected.isEmpty()) return false;
        for (auto it=expected.begin();it!=expected.end();++it)
            if (proof.value(it.key())!=it.value()) return false;
        return true;
    }
    static const QRegularExpression guid(QStringLiteral(R"(^\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$)"),
                                         QRegularExpression::CaseInsensitiveOption);
    if (proof.contains("msbuild_tools")) {
        const auto tools=proof["msbuild_tools"].toObject();
        const auto products=tools["products"].toArray();
        const auto hashes=tools["entry_sha256"].toObject();
        static const QRegularExpression version(R"(\A14\.[0-9]{1,5}\.[0-9]{1,8}\z)");
        QSet<QString> codes;
        for (const auto &item : products) {
            if (!guid.match(item.toString()).hasMatch()) return false;
            codes.insert(item.toString().toLower());
        }
        return proof["mode"]=="component_registry" && proof["declared_entry_scan"]==true
            && guid.match(value(proof,"product_code")).hasMatch() && !value(proof,"product_name").isEmpty()
            && version.match(value(tools,"version")).hasMatch() && hashes.size()==2
            && isSha(value(hashes,"x86")) && isSha(value(hashes,"x64"))
            && products.size()==4 && codes.size()==4 && proof["installed_files"].toArray().size()==2;
    }
    const auto sdk=proof["framework_sdk"].toObject();
    if (!sdk.isEmpty()) {
        const auto hashes=sdk["reference_sha256"].toObject();
        return proof["mode"]=="component_registry" && proof["declared_entry_scan"]==true
            && guid.match(value(proof,"product_code")).hasMatch() && !value(proof,"product_name").isEmpty()
            && supportsDotnet48Repair(value(sdk,"target_framework"))
            && guid.match(value(sdk,"sdk_product")).hasMatch() && guid.match(value(sdk,"targeting_pack_product")).hasMatch()
            && sdk["sdk_product"]!=sdk["targeting_pack_product"]
            && hashes.size()==3 && isSha(value(hashes,"mscorlib.dll")) && isSha(value(hashes,"System.dll"))
            && isSha(value(hashes,"FrameworkList.xml")) && proof["installed_files"].toArray().size()==3
            && (sdk["verified_compilers"]==QJsonArray{"x86"} || sdk["verified_compilers"]==QJsonArray{"x86","x64"});
    }
    return proof["mode"]=="component_registry" && proof["declared_entry_scan"]==true && guid.match(value(proof,"product_code")).hasMatch()
        && !value(proof,"product_name").isEmpty() && !proof["installed_files"].toArray().isEmpty();
}

static bool readCabinet(const QStringList &arguments,QTemporaryFile &output,qint64 limit)
{
    if (!output.open())
        return false;
    QProcess unpack;
    unpack.setStandardOutputFile(output.fileName());
    unpack.setStandardErrorFile(QProcess::nullDevice());
    unpack.setStandardInputFile(QProcess::nullDevice());
    QStringList options{"--fsize="+QString::number(limit),"--cpu=5","--","cabextract"};
    unpack.start("prlimit",options+arguments);
    if (!unpack.waitForFinished(7000)) {
        unpack.kill();
        unpack.waitForFinished(2000);
        return false;
    }
    return unpack.exitStatus()==QProcess::NormalExit && unpack.exitCode()==0 && output.size()>0 && output.size()<=limit;
}

QJsonObject burnDevelopmentBundle(QIODevice &manifest)
{
    QXmlStreamReader xml(&manifest);
    if (!xml.readNextStartElement() || xml.name()!=QLatin1String("BurnManifest"))
        return {};
    QString bundle, name, version;
    QMap<QString,QPair<QString,QString>> products;
    static const QRegularExpression display(R"rx(\AMicrosoft \.NET Framework ([0-9.]{3,8}) Developer Pack\z)rx",
                                            QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression guid(R"rx(\A\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\z)rx",
                                         QRegularExpression::CaseInsensitiveOption);
    while (xml.readNextStartElement()) {
        if (xml.name()==QLatin1String("Registration")) {
            if (!bundle.isEmpty())
                return {};
            bundle=xml.attributes().value("Id").toString().toLower();
            while (xml.readNextStartElement()) {
                if (xml.name()==QLatin1String("Arp") && xml.attributes().value("Publisher")==QLatin1String("Microsoft Corporation")) {
                    if (!name.isEmpty())
                        return {};
                    name=xml.attributes().value("DisplayName").toString();
                    version=display.match(name).captured(1);
                }
                xml.skipCurrentElement();
            }
        } else if (xml.name()==QLatin1String("Chain")) {
            while (xml.readNextStartElement()) {
                const auto fields=xml.attributes();
                if (xml.name()==QLatin1String("MsiPackage")) {
                    const auto id=fields.value("Id").toString().toLower();
                    const auto code=fields.value("ProductCode").toString().toLower();
                    if (products.size()>=32 || products.contains(id) || !guid.match(code).hasMatch())
                        return {};
                    products.insert(id,{code,fields.value("Version").toString()});
                }
                xml.skipCurrentElement();
            }
        } else {
            xml.skipCurrentElement();
        }
    }
    if (xml.hasError() || !guid.match(bundle).hasMatch())
        return {};
    const auto sdk=products.value("netfxsdk").first;
    const auto targeting=products.value("netfx_"+QString(version).remove('.')+"mtpack.msi").first;
    if (supportsDotnet48Repair(version) && !sdk.isEmpty() && !targeting.isEmpty() && sdk!=targeting)
        return {{"product_code",bundle},{"product_name",name},{"target_framework",version},
                {"sdk_product",sdk},{"targeting_pack_product",targeting},{"readiness_hint","framework_sdk"}};

    static const QRegularExpression buildTools(R"rx(\AMicrosoft Build Tools [0-9]{4}\z)rx");
    static const QRegularExpression buildVersion(R"rx(\A14\.[0-9]{1,5}\.[0-9]{1,8}\z)rx");
    const auto msbuildVersion=products.value("msi_buildtools_msbuild_x86").second;
    if (!buildTools.match(name).hasMatch() || !buildVersion.match(msbuildVersion).hasMatch() || products.size()!=4)
        return {};
    QJsonObject byArch;
    QSet<QString> seenProducts;
    for (const auto &arch : {QStringLiteral("x86"),QStringLiteral("amd64")}) {
        QJsonArray codes;
        for (const auto &id : {"msi_buildtools_msbuild_","msi_buildtools_msbuild_res_"}) {
            const auto product=products.value(id+arch);
            if (product.second!=msbuildVersion || seenProducts.contains(product.first))
                return {};
            seenProducts.insert(product.first);
            codes.append(product.first);
        }
        byArch[arch=="amd64"?QStringLiteral("x64"):arch]=codes;
    }
    return {{"product_code",bundle},{"product_name",name},{"msbuild_version",msbuildVersion},
            {"msbuild_products",byArch},{"readiness_hint","msbuild_tools"}};
}

QJsonObject developmentBundleInstaller(const QString &source)
{
    QTemporaryFile manifest;
    if (!readCabinet({"-q","-p","-F","0",source},manifest,2*1024*1024))
        return {};
    return burnDevelopmentBundle(manifest);
}

static QJsonObject inspectFrameworkSdk(QJsonObject bundle,const QString &wine,const QString &probe,
                                       const QProcessEnvironment &env)
{
    const auto prefix=env.value("WINEPREFIX");
    const auto target=value(bundle,"target_framework");
    const auto failed=[] { return QJsonObject{{"reason","framework_sdk_unverified"}}; };
    for (const auto key : {"sdk_product","targeting_pack_product"}) {
        const auto check=command(wine,{probe,"--registered-product-id",value(bundle,key)},10000,env);
        if (check.exitCode!=0 || check.timedOut)
            return failed();
    }
    const auto registration=command(wine,{"reg","query",
        QStringLiteral(R"(HKLM\SOFTWARE\Microsoft\Microsoft SDKs\NETFXSDK\)")+target,"/reg:32"},10000,env);
    if (registration.exitCode!=0 || registration.timedOut)
        return failed();
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c")
        return failed();
    const auto references=drive+"/Program Files (x86)/Reference Assemblies/Microsoft/Framework/.NETFramework/v"+target;
    const auto valid=[&](const QString &file) {
        const QFileInfo info(file);
        return containedPath(file,drive) && info.canonicalFilePath()==file && info.isFile() && info.size()>0;
    };
    const auto core=references+"/mscorlib.dll";
    const auto system=references+"/System.dll";
    const auto frameworkList=references+"/RedistList/FrameworkList.xml";
    QJsonObject hashes;
    QStringList files;
    for (const auto &file : {core,system,frameworkList}) {
        if (!valid(file) || QFileInfo(file).size()>64*1024*1024)
            return failed();
        hashes.insert(QFileInfo(file).fileName(),sha256(file));
        files.append(QDir(prefix).relativeFilePath(file));
    }
    QTemporaryDir workspace(drive+"/windows/temp/exeharbor-sdk-XXXXXX");
    if (!workspace.isValid())
        return failed();
    const auto source=workspace.filePath("VerifyTarget.cs");
    writeFile(source,"using System; class VerifyTarget { static void Main() { "
              "Console.WriteLine(\"EXEHARBOR_FRAMEWORK_SDK:\" + new Uri(\"https://example.invalid/\").Host.Length); } }\n");
    QJsonArray compilers;
    const auto candidates=env.value("WINEARCH")=="win32" ? QStringList{"Framework"} : QStringList{"Framework","Framework64"};
    for (const auto &framework : candidates) {
        const auto compiler=drive+"/windows/Microsoft.NET/"+framework+"/v4.0.30319/csc.exe";
        const auto program=workspace.filePath(framework+".exe");
        if (!valid(compiler))
            return failed();
        const auto compile=command(wine,{windowsEntry(prefix,compiler),"/nologo","/noconfig","/nostdlib","/target:exe",
            "/reference:"+windowsEntry(prefix,core),"/reference:"+windowsEntry(prefix,system),
            "/out:"+windowsEntry(prefix,program),windowsEntry(prefix,source)},30000,env);
        if (compile.exitCode!=0 || compile.timedOut || !valid(program))
            return failed();
        const auto run=command(wine,{windowsEntry(prefix,program)},15000,env);
        if (run.exitCode!=0 || run.timedOut || run.output.trimmed()!="EXEHARBOR_FRAMEWORK_SDK:15")
            return failed();
        compilers.append(framework=="Framework"?"x86":"x64");
    }
    const QJsonObject proof{{"target_framework",target},{"sdk_product",bundle["sdk_product"]},
        {"targeting_pack_product",bundle["targeting_pack_product"]},{"reference_sha256",hashes},{"verified_compilers",compilers}};
    return {{"mode","component_registry"},{"product_code",bundle["product_code"]},{"product_name",bundle["product_name"]},
            {"declared_entry_scan",true},{"framework_sdk",proof},{"installed_files",jsonArray(files)}};
}

static QJsonObject inspectMsbuildTools(const QJsonObject &bundle,const QString &wine,const QString &probe,
                                     const QProcessEnvironment &env)
{
    const auto unverified=[](const QString &step) {
        return QJsonObject{{"reason","msbuild_tools_unverified"},{"probe_step",step}};
    };
    const auto prefix=env.value("WINEPREFIX");
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c")
        return unverified("prefix");
    const auto version=value(bundle,"msbuild_version");
    const auto toolset=version.section('.',0,1);
    const auto productsByArch=bundle["msbuild_products"].toObject();
    QTemporaryDir workspace(drive+"/windows/temp/exeharbor-msbuild-XXXXXX");
    if (!workspace.isValid())
        return unverified("workspace");
    const auto project=workspace.filePath("Verify.proj");
    const auto marker=workspace.filePath("result.txt");
    writeFile(project,QStringLiteral(
        R"xml(<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003" ToolsVersion="%1">
<Target Name="Verify"><WriteLinesToFile File="%2" Lines="EXEHARBOR_MSBUILD:15" Overwrite="true" /></Target>
</Project>)xml").arg(toolset,windowsEntry(prefix,marker).toHtmlEscaped()).toUtf8());
    QJsonArray products;
    QJsonObject hashes;
    QStringList entries;
    for (const auto &arch : {QStringLiteral("x86"),QStringLiteral("x64")}) {
        for (const auto &item : productsByArch[arch].toArray()) {
            const auto registration=command(wine,{probe,"--registered-product-id",item.toString()},10000,env);
            if (registration.exitCode!=0 || registration.timedOut)
                return unverified("msi_registration_"+arch);
            products.append(item);
        }
        const auto view=arch=="x86"?QStringLiteral("/reg:32"):QStringLiteral("/reg:64");
        const auto registry=command(wine,{"reg","query",QStringLiteral(R"(HKLM\SOFTWARE\Microsoft\MSBuild\ToolsVersions\)")+toolset,
            "/v","MSBuildToolsPath",view},10000,env);
        static const QRegularExpression path(R"rx((?:^|\n)[ \t]*MSBuildToolsPath[ \t]+REG_SZ[ \t]+C:\\([^\r\n]+)[ \t\r]*(?:\n|$))rx",
                                              QRegularExpression::CaseInsensitiveOption);
        const auto folder=path.match(QString::fromLocal8Bit(registry.output)).captured(1).trimmed().replace('\\','/');
        if (registry.exitCode!=0 || registry.timedOut || folder.isEmpty())
            return unverified("msbuild_registry_"+arch);
        auto file=drive;
        const auto parts=(folder+"/MSBuild.exe").split('/',QString::SkipEmptyParts);
        for (const auto &part : parts) {
            QString match;
            for (const auto &candidate : QDir(file).entryList(QDir::AllEntries|QDir::NoDotAndDotDot|QDir::NoSymLinks)) {
                if (candidate.compare(part,Qt::CaseInsensitive)!=0)
                    continue;
                if (!match.isEmpty())
                    return unverified("msbuild_entry_"+arch);
                match=candidate;
            }
            if (match.isEmpty())
                return unverified("msbuild_entry_"+arch);
            file+='/'+match;
        }
        const QFileInfo entry(file);
        if (!containedPath(file,drive) || entry.canonicalFilePath()!=file || !entry.isFile()
                || entry.size()<=0 || entry.size()>64*1024*1024)
            return unverified("msbuild_entry_"+arch);
        const auto program=windowsEntry(prefix,file);
        const auto reported=command(wine,{program,"/nologo","/version"},20000,env);
        const auto buildVersion=QString::fromUtf8(reported.output).trimmed();
        if (reported.exitCode!=0 || reported.timedOut || (buildVersion!=version && buildVersion!=version+".0"))
            return unverified("msbuild_version_"+arch);
        if (QFileInfo::exists(marker) && !QFile::remove(marker))
            return unverified("project_cleanup");
        const auto build=command(wine,{program,windowsEntry(prefix,project),"/t:Verify","/nologo","/v:q","/nr:false"},30000,env);
        QFile output(marker);
        if (build.exitCode!=0 || build.timedOut || !output.open(QIODevice::ReadOnly)
                || output.read(128).trimmed()!="EXEHARBOR_MSBUILD:15")
            return unverified("build_result_"+arch);
        hashes[arch]=sha256(file);
        entries.append(QDir(prefix).relativeFilePath(file));
    }
    if (entries.first()==entries.last())
        return unverified("distinct_entries");
    return {{"mode","component_registry"},{"product_code",bundle["product_code"]},{"product_name",bundle["product_name"]},
            {"declared_entry_scan",true},{"installed_files",jsonArray(entries)},
            {"msbuild_tools",QJsonObject{{"version",version},{"products",products},{"entry_sha256",hashes}}}};
}

// A registered MSI can retain Wine's preinstalled copy of a versioned system DLL.
// Recover only a publisher file bound to the original package and the selected Wine build.
QJsonObject repairBundledRuntimeFile(const QString &installerSha,const QString &prefix,const QString &arch,const QProcessEnvironment &env)
{
    const auto profile=bundledRuntimeFile(installerSha);
    if (profile.isEmpty()) return {};
    const auto runtime=wineRuntimeDirectory(prefix);
    if (runtime.isEmpty()) return {};
    const auto drive=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (drive.isEmpty() || drive!=QFileInfo(prefix).canonicalFilePath()+"/drive_c") return {};
    const auto target=drive+'/'+value(profile,"destination");
    const auto cabinet=drive+'/'+value(profile,"cabinet");
    if (!containedPath(target,drive) || QFileInfo(target).canonicalFilePath()!=target
            || !QFileInfo(target).isFile() || QFileInfo(target).size()>128*1024*1024) return {};
    const auto previous=sha256(target);
    if (previous==value(profile,"sha256")) return {};
    const auto builtin=runtime+'/'+wineRuntimeLibrary()+'/'+value(profile,"wine_machine")+'/'+QFileInfo(target).fileName();
    QFile reference(builtin);
    if (!reference.open(QIODevice::ReadOnly) || !reference.peek(512).contains("Wine builtin DLL")
            || reference.size()!=QFileInfo(target).size() || sha256(builtin)!=previous) return {};
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty() || command(wineTool("wine",prefix),{probe,"--registered-product",
            value(profile,"product_code"),value(profile,"product_name")},5000,env).exitCode!=0)
        return {};
    if (!containedPath(cabinet,drive) || QFileInfo(cabinet).canonicalFilePath()!=cabinet
            || !QFileInfo(cabinet).isFile() || QFileInfo(cabinet).size()>128*1024*1024
            || sha256(cabinet)!=value(profile,"cabinet_sha256"))
        throw Error(QStringLiteral("运行库已登记，但原安装器缓存的 CAB 缺失或摘要不符。"));
    const auto bytes=jsonInt(profile["bytes"]);
    QTemporaryFile extracted;
    if (bytes<=0 || bytes>32*1024*1024 || !readCabinet({"-q","-p","-F",value(profile,"member"),cabinet},extracted,bytes)
            || extracted.size()!=bytes || sha256(extracted.fileName())!=value(profile,"sha256") || !extracted.seek(0))
        throw Error(QStringLiteral("原安装包中的运行库文件未通过完整性核验。"));
    const auto data=extracted.readAll();
    QSaveFile replace(target);
    replace.setDirectWriteFallback(false);
    if (data.size()!=bytes || !replace.open(QIODevice::WriteOnly) || replace.write(data)!=bytes
            || QFileInfo(target).canonicalFilePath()!=target || sha256(target)!=previous || !replace.commit())
        throw Error(QStringLiteral("无法在当前 Wine 前缀内还原经核验的运行库文件。"));
    return {{"reason","msi_builtin_payload_conflict"},{"file",QFileInfo(target).fileName()},
            {"previous_sha256",previous},{"installed_sha256",profile["sha256"]},{"product_code",profile["product_code"]}};
}

// Burn stores its chain manifest as file 0 in its first cabinet. Never execute the bundle to read it.
QJsonObject burnComponentChain(QIODevice &manifest,const QString &processor,const QByteArray &bundleLog)
{
    const QString log=decodeAutoText(bundleLog);
    static const QRegularExpression omittedPackage(
        R"(\bi201: Planned package: ([A-Za-z0-9_.-]{1,128}), state: Absent, default requested: Absent, ba requested: Absent, execute: None,)");
    QSet<QString> omitted;
    for (auto matches=omittedPackage.globalMatch(log);matches.hasNext();)
        omitted.insert(matches.next().captured(1));
    QXmlStreamReader xml(&manifest);
    QString code,name;
    QStringList products,excluded;
    QSet<QString> processorVariables;
    if (!xml.readNextStartElement() || xml.name()!=QLatin1String("BurnManifest"))
        return {};
    while (!xml.atEnd()) {
        xml.readNext();
        if (xml.isDTD())
            return {};
        if (!xml.isStartElement())
            continue;
        const auto tag=xml.name();
        const auto fields=xml.attributes();
        if (tag==QLatin1String("RegistrySearch") && fields.value("Root")==QLatin1String("HKLM")
                && fields.value("Key").compare(QLatin1String("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"),Qt::CaseInsensitive)==0
                && fields.value("Value").compare(QLatin1String("PROCESSOR_ARCHITECTURE"),Qt::CaseInsensitive)==0
                && fields.value("Type")==QLatin1String("value") && fields.value("Condition").isEmpty())
            processorVariables.insert(fields.value("Variable").toString());
        else if (tag==QLatin1String("Registration"))
            code=fields.value("Id").toString();
        else if (tag==QLatin1String("Arp"))
            name=fields.value("DisplayName").toString();
        else if (tag==QLatin1String("Chain")) {
            while (xml.readNextStartElement()) {
                if (xml.name()!=QLatin1String("MsiPackage"))
                    return {};
                const auto package=xml.attributes();
                const auto id=package.value("ProductCode").toString();
                if (id.size()!=38 || products.size()+excluded.size()>=32 || products.contains(id) || excluded.contains(id))
                    return {};
                static const QRegularExpression exactProcessor(
                    R"burn(^([A-Za-z_][A-Za-z0-9_]{0,79})\s*=\s*"(ARM64|AMD64|x86)"$)burn");
                const auto match=exactProcessor.match(package.value("InstallCondition").trimmed().toString());
                if (QStringList{"AMD64","ARM64","x86"}.contains(processor,Qt::CaseInsensitive)
                        && omitted.contains(package.value("Id").toString())
                        && match.hasMatch() && processorVariables.contains(match.captured(1))
                        && match.captured(2).compare(processor,Qt::CaseInsensitive)!=0)
                    excluded.append(id);
                else
                    products.append(id);
                // RelatedPackage describes upgrade relationships inside this MSI.
                xml.skipCurrentElement();
            }
        }
    }
    if (xml.hasError() || name.isEmpty() || name.size()>250 || products.isEmpty())
        return {};
    if (code.isEmpty() && products.size()==1)
        code=products.first();
    return {{"product_code",code},{"product_name",name},{"products",jsonArray(products)},{"architecture_exclusions",jsonArray(excluded)}};
}

QJsonObject inspectInstallerComponent(const QString &source,const QString &installer,const QString &arch,
                                      const QProcessEnvironment &environment,const QString &sourceSha,const QByteArray &bundleLog)
{
    const auto prefix=environment.value("WINEPREFIX");
    if (const auto host=nativeMessagingContract(sourceSha); !host.isEmpty())
        return host["installer"]==installer?inspectNativeMessagingHost(sourceSha,environment)
            :QJsonObject{{"reason","native_messaging_registration_unverified"}};
    if (!vulkanContract(sourceSha).isEmpty()) return inspectVulkanRuntime(sourceSha,environment);
    const auto shell=shellExtensionContract(sourceSha);
    if (!shell.isEmpty()) {
        const auto expected=shell["installer"].toString("nsis");
        return installer==expected?inspectShellExtension(sourceSha,environment):QJsonObject{{"reason","component_evidence_missing"}};
    }
    if (!winMergeContract(sourceSha).isEmpty())
        return installer=="inno"?inspectWinMergePlugin(sourceSha,environment):QJsonObject{{"reason","component_evidence_missing"}};
    if (!codecContract(sourceSha).isEmpty()) {
        const auto verified=installer=="inno"?inspectCodec(sourceSha,environment):QJsonObject{};
        return verified.isEmpty()?QJsonObject{{"reason","component_evidence_missing"}}:verified;
    }
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return {};
    const auto wine=wineTool("wine",prefix);
    const auto inspect=[&](const QString &operation,const QString &argument) {
        const auto report=command(wine,{probe,operation,argument},15000,environment);
        const auto evidence=QJsonDocument::fromJson(report.output).object();
        return report.exitCode==0 && componentProof(evidence)?evidence:QJsonObject{};
    };
    if (installer=="msi") {
        const auto path=command(wine,{"winepath.exe","-w",source},5000,environment);
        if (path.exitCode!=0 || path.output.trimmed().isEmpty())
            return {};
        return inspect("--installed-msi-component",QString::fromUtf8(path.output).trimmed());
    }
    if (installer=="manifest-exe") {
        const auto payload=bundledComponentMsi(sourceSha);
        if (payload.isEmpty())
            return {};
        QTemporaryFile metadata(prefix+"/drive_c/windows/temp/exeharbor-msi-XXXXXX.msi");
        if (!readCabinet({"-q","-p","-F",value(payload,"member"),source},metadata,32*1024*1024)
                || sha256(metadata.fileName())!=value(payload,"sha256"))
            return {};
        return inspect("--installed-msi-component",windowsEntry(prefix,metadata.fileName()));
    }
    if (installer=="iexpress" || installer=="cabinet-setup") {
        QTemporaryFile listing;
        if (!readCabinet({"-l",source},listing,64*1024))
            return {};
        QString package;
        static const QRegularExpression member(QStringLiteral(R"(^[a-zA-Z0-9_. -]{1,120}\.(msi|cab|cat)$)"),
                                                QRegularExpression::CaseInsensitiveOption);
        for (const auto &line : listing.readAll().split('\n')) {
            const auto columns=line.split('|');
            if (columns.size()!=3 || columns[0].trimmed().isEmpty() || !std::isdigit(static_cast<unsigned char>(columns[0].trimmed()[0])))
                continue;
            const auto file=QString::fromLatin1(columns[2]).trimmed();
            const auto match=member.match(file);
            if (!match.hasMatch())
                return {};
            if (match.captured(1).compare("msi",Qt::CaseInsensitive)==0) {
                if (!package.isEmpty())
                    return {};
                package=file;
            }
        }
        QTemporaryFile metadata(prefix+"/drive_c/windows/temp/exeharbor-msi-XXXXXX.msi");
        if (package.isEmpty() || !readCabinet({"-q","-p","-F",package,source},metadata,32*1024*1024))
            return {};
        return inspect("--installed-msi-component",windowsEntry(prefix,metadata.fileName()));
    }
    if (installer!="wix")
        return {};
    QTemporaryFile manifest;
    if (!readCabinet({"-q","-p","-F","0",source},manifest,2*1024*1024))
        return {};
    const auto development=burnDevelopmentBundle(manifest);
    if (development["readiness_hint"]=="framework_sdk")
        return inspectFrameworkSdk(development,wine,probe,environment);
    if (development["readiness_hint"]=="msbuild_tools")
        return inspectMsbuildTools(development,wine,probe,environment);
    if (!manifest.seek(0))
        return {};
    const auto query=command(wine,{"reg","query",R"(HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment)",
                                  "/v","PROCESSOR_ARCHITECTURE"},5000,environment);
    static const QRegularExpression processorValue(
        R"((?:^|\n)[ \t]*PROCESSOR_ARCHITECTURE[ \t]+REG_SZ[ \t]+(AMD64|ARM64|x86)[ \t\r]*(?:\n|$))",
        QRegularExpression::CaseInsensitiveOption);
    const auto processor=query.exitCode==0?processorValue.match(QString::fromUtf8(query.output)).captured(1):QString{};
    auto proof=burnComponentChain(manifest,processor,bundleLog);
    const auto products=strings(proof["products"].toArray());
    QStringList files;
    int keys=0,registryFiles=0,payload=0;
    bool complete=!products.isEmpty();
    for (const auto &product : products) {
        const auto item=inspect("--installed-msi-product",product);
        if (value(item,"product_code").compare(product,Qt::CaseInsensitive)!=0)
            return {};
        files.append(strings(item["installed_files"].toArray()));
        complete=complete && targetProof(DetectComponent,item);
        keys+=item["verified_key_files"].toInt();
        registryFiles+=item["verified_registry_files"].toInt();
        payload+=item["verified_payload_files"].toInt();
    }
    files.removeDuplicates();
    files.sort();
    proof["mode"]="component_registry";
    proof["declared_entry_scan"]=!products.isEmpty();
    if (complete) {
        proof["verified_product_count"]=products.size();
        proof["verified_key_files"]=keys;
        if (registryFiles) proof["verified_registry_files"]=registryFiles;
        proof["verified_payload_files"]=payload;
    }
    proof["installed_files"]=jsonArray(files);
    return componentProof(proof)?proof:QJsonObject{};
}

bool backgroundProof(const QJsonObject &proof)
{
    return proof["mode"]=="background" && proof["registered_process"]==true;
}

bool targetProof(const QString &target,const QJsonObject &proof)
{
    if (target==DetectLogin) return loginProof(proof);
    if (target==DetectService)
        return backgroundProof(proof) && proof["registration"]=="service" && !value(proof,"service").isEmpty();
    if (target==DetectComponent) {
        if (proof["framework_sdk"].isObject() || proof.contains("msbuild_tools")) return componentProof(proof);
        if (proof["mode"]=="vulkan_runtime" || proof["mode"]=="vfw_codec" || proof["mode"]=="winmerge_plugin"
                || proof["mode"]=="shell_extension" || proof["mode"]=="native_messaging_host") return componentProof(proof);
        const int keys=proof["verified_key_files"].toInt();
        const int registryFiles=proof["verified_registry_files"].toInt();
        const int payload=proof["verified_payload_files"].toInt();
        if (keys>0 && registryFiles>0)
            return componentProof(proof) && proof["verified_product_count"].toInt()>1
                && proof["verified_product_count"].toInt()==proof["products"].toArray().size()
                && payload>=static_cast<qint64>(keys)+registryFiles;
        return componentProof(proof) && (registryFiles>0 ? keys==0 && registryFiles==payload
                                                          : registryFiles==0 && keys>0 && payload>=keys);
    }
    return true;
}

QJsonObject inspectBackground(const QString &entry,const QString &arch,const QProcessEnvironment &environment,bool serviceOnly)
{
    const auto prefix=environment.value("WINEPREFIX");
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return {};
    const auto result=command(wineTool("wine",prefix),{probe,windowsEntry(prefix,entry),serviceOnly?"--verify-service":"--launch-background"},15000,environment);
    auto report=QJsonDocument::fromJson(result.output).object();
    if (result.exitCode==0 && report["reason"]=="service_not_running")
        return report;
    if (result.exitCode!=0 || report["registered_process"]!=true)
        return {};
    report["mode"]="background";
    report["installed_records"]=jsonArray(installationRecords(prefix));
    return report;
}

const QJsonObject &consoleContracts()
{
    static const auto contracts=parseJson(readFile(":/exeharbor/console-contracts.json")).toObject();
    return contracts;
}

bool consoleProof(const QJsonObject &proof)
{
    const auto probe=proof["console_probe"].toObject();
    const auto argument=value(probe,"argument");
    if (proof["mode"]=="console" && probe["evidence"]=="python_launcher_dispatch")
        return argument=="--exeharbor-launcher-probe" && probe["exit_code"]==17 && probe["registry_matches_entry"]==true;
    if (proof["mode"]=="console" && probe["evidence"]=="publisher_sdk_script") {
        const auto profile=offlineRuntimeCatalog().value(value(probe,"profile")).toObject();
        const auto check=profile["console_check"].toObject();
        return !check.isEmpty() && argument=="--exeharbor-sdk-probe" && probe["exit_code"]==0
            && probe["entry_sha256"]==profile["entry_sha256"] && probe["version"]==profile["version"]
            && probe["output"]==check["output"] && probe["registry_environment_verified"]==true;
    }
    if (proof["mode"]=="console" && probe["evidence"]=="publisher_version") {
        const auto contract=consoleContracts().value(value(probe,"entry_sha256")).toObject();
        return !contract.isEmpty() && probe["argument"]==contract["argument"] && probe["output"]==contract["output"]
            && probe["exit_code"]==contract["exit_code"];
    }
    return proof["mode"]=="console" && probe["exit_code"]==0
        && (((argument=="--help" || argument=="/?") && (probe["evidence"]=="help" || probe["evidence"]=="menu"))
            || ((argument=="--version" || argument=="version") && probe["evidence"]=="version")
            || (argument=="--list-runtimes" && probe["evidence"]=="runtime_inventory" && !probe["frameworks"].toArray().isEmpty()));
}

// Wine can interleave UTF-8 diagnostics with BOM-less UTF-16LE console messages.
static QString startupText(const QByteArray &bytes)
{
    if (!bytes.contains('\0'))
        return QString::fromUtf8(bytes);
    QByteArray normalized;
    const auto ascii=[](char c) { return (c>=' ' && c<='~') || c=='\r' || c=='\n' || c=='\t'; };
    for (int i=0;i<bytes.size();) {
        int end=i;
        while (end+1<bytes.size() && ascii(bytes[end]) && bytes[end+1]=='\0')
            end+=2;
        if (end-i>=8) {
            while (i<end) {
                normalized+=bytes[i];
                i+=2;
            }
        } else {
            normalized+=bytes[i++];
        }
    }
    return QString::fromUtf8(normalized);
}

QString consoleProbeOutput(const QString &argument,const QByteArray &output)
{
    auto text=startupText(output.left(32*1024));
    static const QRegularExpression escapes(QStringLiteral("\\x1b\\[[0-?]*[ -/]*[@-~]"));
    text.remove(escapes);
    text.remove('\r');
    text.truncate(qMin<qsizetype>(text.size(),8192));
    static const QRegularExpression usage(R"((?:^|\n)\s*(?:usage|options|用法|选项)\s*[:：])",
                                          QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression parameters(R"((?:^|\n)[ \t]*(?:required|optional)[ \t]+parameters[ \t]*:)",
                                               QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression windowsOption(R"((?:^|\n)[ \t]+/[A-Za-z][A-Za-z0-9?-]*(?:[: \t\r\n]|$))");
    static const QRegularExpression version(R"((?:^|\n)[ \t]*(?:[^\n:;]{1,70}[ \t]+)?v?\d+\.\d+(?:[.\-]\w+)*(?:[ \t]+;[ \t]+[^\r\n]{1,100})?[ \t]*(?:\r?\n|$))",
                                            QRegularExpression::CaseInsensitiveOption);
    static const auto menuOptions=QRegularExpression(
        R"((?:^|\n)[ \t]*(?:\[\d{1,3}\]|\d{1,3}[.)])[ \t]+([^\r\n]{1,100}))");
    static const QRegularExpression prompt(R"((?:^|\n)[^\r\n]{0,100}>{1,2}[ \t]*(?:\r?\n|[A-Za-z\p{L}]|$))");
    static const QRegularExpression bilingualHeading(QStringLiteral(
        R"((?m)^[ \t]*[\p{L}\p{M}]{1,24}(?:[ \t]+[\p{L}\p{M}]{1,20}){0,2}[ \t]*/[ \t]*(?:usage|options)[ \t]*[:：][ \t]*$)"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression optionLine(R"((?m)^[ \t]+(?:[-\w.]+[ \t]+)?--[a-zA-Z][a-zA-Z0-9-]*(?:[ \t]|$))");
    const bool help=argument=="--help" || argument=="/?";
    // Some command suites print separate invocation and description tables.
    if (argument=="/?") {
        static const QRegularExpression invocation(R"((?mi)^([a-z][a-z0-9_.-]*)[ \t]+/([a-z][a-z0-9-]*)(?:[ \t]+\[[^\r\n\]]+\])?[ \t]*$)");
        static const QRegularExpression description(R"((?mi)^[ \t]+/([a-z][a-z0-9-]*)[ \t]+\S[^\r\n]+$)");
        QSet<QString> documented;
        auto descriptions=description.globalMatch(text);
        while (descriptions.hasNext()) documented.insert(descriptions.next().captured(1).toLower());
        QHash<QString,QSet<QString>> commands;
        auto invocations=invocation.globalMatch(text);
        while (invocations.hasNext()) {
            const auto match=invocations.next();
            const auto flag=match.captured(2).toLower();
            if (documented.contains(flag)) commands[match.captured(1).toLower()].insert(flag);
        }
        for (const auto &options : std::as_const(commands))
            if (options.contains("help") && options.size()>=3) return QStringLiteral("help");
    }
    if (help && bilingualHeading.match(text).hasMatch() && optionLine.match(text).hasMatch())
        return QStringLiteral("help");
    if (help && (usage.match(text).hasMatch()
            || (argument=="/?" && parameters.match(text).hasMatch() && windowsOption.match(text).hasMatch())))
        return QStringLiteral("help");
    if (argument=="/?") {
        static const QRegularExpression winExeSyntax(
            R"((?m)^[ \t]*(?:[A-Za-z]:\\[^\r\n]{1,200}\.exe|[A-Za-z0-9_.-]+\.exe)[ \t]+\[[^\r\n\]]+\])",
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression bracketParam(R"((?m)^[ \t]+\[[A-Za-z0-9_/-]+\][ \t]{2,}\S)");
        if (winExeSyntax.match(text).hasMatch() && bracketParam.match(text).hasMatch())
            return QStringLiteral("help");
    }
    static const QRegularExpression subcmdVersion(
        R"((?:^|\n)[ \t]*[A-Za-z][A-Za-z0-9._-]{0,30}[ \t]+version[ \t]+[A-Za-z]{0,12}\d+\.\d+(?:[.\-]\w+)*(?:[ \t]+[A-Za-z0-9/_.-]{1,40})?[ \t]*(?:\r?\n|$))",
        QRegularExpression::CaseInsensitiveOption);
    if ((argument=="--version" || argument=="version")
            && (version.match(text).hasMatch() || subcmdVersion.match(text).hasMatch()))
        return QStringLiteral("version");
    if (help && prompt.match(text).hasMatch()) {
        QSet<QString> options;
        for (auto matches=menuOptions.globalMatch(text);matches.hasNext() && options.size()<16;)
            options.insert(matches.next().captured(1).trimmed().toCaseFolded());
        if (options.size()>=2 && (options.contains("exit") || options.contains("quit") || options.contains("退出")))
            return QStringLiteral("menu");
    }
    return {};
}

bool stableWindowProof(const QJsonObject &proof)
{
    const auto window=proof["window"].toObject();
    const bool login=proof["mode"]=="login";
    return (login || proof["mode"]=="main") && window["stable_samples"].toInt()>=2
        && jsonInt(window["stable_ms"])>=(login?1000:2500);
}

bool loginProof(const QJsonObject &proof)
{
    const auto w=proof["window"].toObject();
    return proof["mode"]=="login" && w["editable"].toInt()>0 && w["error"]!=true && w["setup"]!=true
        && w["blank"]!=true && w["vault_creation"]!=true && w["credential_scope"]!="certificate"
        && (w["server"]==true || (w["account"]==true && w["password"]==true));
}

// Only short label images next to non-password controls reach the local OCR process.
static QJsonObject readCaptionLabels(const QJsonArray &strips)
{
    if (strips.isEmpty() || strips.size()>8) return {};
    const int width=190, rowHeight=36, scale=3, pitch=width*scale;
    const int height=rowHeight*strips.size()*scale;
    QByteArray pixels(pitch*height,char(255));
    for (int i=0;i<strips.size();++i) {
        const auto strip=strips.at(i).toObject();
        const int w=strip["w"].toInt(),h=strip["h"].toInt();
        const auto encoded=value(strip,"gray").toLatin1();
        if (w<8 || w>180 || h<8 || h>30 || encoded.size()!=w*h*2) return {};
        const auto gray=QByteArray::fromHex(encoded);
        if (gray.size()!=w*h) return {};
        const bool dark=static_cast<uchar>(gray.front())<100;
        for (int y=0;y<h;++y) {
            const int start=((i*rowHeight+3+y)*scale)*pitch+4*scale;
            for (int x=0;x<w;++x) {
                const auto v=static_cast<uchar>(gray[y*w+x]);
                for (int dy=0;dy<scale;++dy)
                    std::fill_n(pixels.data()+start+dy*pitch+x*scale,scale,char(dark?255-v:v));
            }
        }
    }
    const auto key=digest(pixels);
    static thread_local QHash<QString,QJsonObject> cache;
    if (cache.contains(key)) return cache.value(key);
    static const auto ocr=QStandardPaths::findExecutable("tesseract");
    if (ocr.isEmpty()) return {};
    QTemporaryFile image;
    if (!image.open()) return {};
    const QByteArray pgm="P5\n"+QByteArray::number(pitch)+' '+QByteArray::number(height)+"\n255\n"+pixels;
    if (image.write(pgm)!=pgm.size() || !image.flush()) return {};
    const auto result=command(ocr,{image.fileName(),"stdout","--psm","6","-l","eng"},2500);
    QJsonObject fields;
    if (result.exitCode==0) {
        for (auto line:QString::fromUtf8(result.output.left(2048)).split('\n')) {
            line=line.simplified().toLower();
            if (line.endsWith(':')) line.chop(1);
            if (QStringList{"server","server address","ip address","host name","hostname","remote host","remote host address","manager ip"}.contains(line.trimmed()))
                fields["server"]=true;
            if (QStringList{"user","user name","username","account","email","e-mail"}.contains(line.trimmed()))
                fields["account"]=true;
        }
        if (cache.size()>=64) cache.clear();
        cache.insert(key,fields);
    }
    return fields;
}

QString declaredClassicFramework(const QByteArray &configuration)
{
    QXmlStreamReader xml(configuration);
    QString version;
    if (!xml.readNextStartElement() || xml.name()!=u"configuration") return {};
    while (xml.readNextStartElement()) {
        if (xml.name()==u"startup") {
            while (xml.readNextStartElement()) {
                if (xml.name()==u"supportedRuntime") {
                    const auto sku=xml.attributes().value("sku").toString();
                    const QString marker=".NETFramework,Version=v";
                    if (xml.attributes().value("version")!=u"v4.0" || !sku.startsWith(marker) || !version.isEmpty()) return {};
                    version=sku.mid(marker.size());
                }
                xml.skipCurrentElement();
            }
        } else xml.skipCurrentElement();
    }
    while (!xml.atEnd()) xml.readNext();
    return xml.hasError() || !supportsDotnet48Repair(version)?QString{}:version;
}

static QJsonObject missingManagedFramework(const QString &entry,const QProcessEnvironment &env)
{
    const QFileInfo config(entry+".config");
    const auto prefix=env.value("WINEPREFIX");
    if (!config.isFile() || config.isSymLink() || config.size()>512*1024
            || !containedPath(config.canonicalFilePath(),prefix) || !isManagedExecutable(entry)) return {};
    QFile file(config.filePath());
    if (!file.open(QIODevice::ReadOnly)) return {};
    // Minimum Release DWORD values published by Microsoft for .NET Framework 4.5 through 4.8.
    static const QHash<QString,int> minimum{{"4.5",378389},{"4.5.1",378675},{"4.5.2",379893},
        {"4.6",393295},{"4.6.1",394254},{"4.6.2",394802},{"4.7",460798},{"4.7.1",461308},
        {"4.7.2",461808},{"4.8",528040}};
    const auto version=declaredClassicFramework(file.readAll());
    const int threshold=minimum.value(version);
    if (threshold==0) return {};
    const auto key=QStringLiteral(R"(HKLM\Software\Microsoft\NET Framework Setup\NDP\v4\Full)");
    static const QRegularExpression install(R"(\bInstall\s+REG_DWORD\s+0x0*1\b)",QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression release(R"(\bRelease\s+REG_DWORD\s+0x([0-9a-f]+)\b)",QRegularExpression::CaseInsensitiveOption);
    int highest=0;
    for (const auto view : {"/reg:32","/reg:64"}) {
        const auto result=command(wineTool("wine",prefix),{"reg","query",key,view},5000,env);
        const auto text=QString::fromUtf8(result.output);
        if (result.timedOut || result.exitCode!=0 || !install.match(text).hasMatch()) return {};
        const auto match=release.match(text);
        if (match.hasMatch()) highest=qMax(highest,match.captured(1).toInt(nullptr,16));
    }
    if (highest>=threshold) return {};
    return {{"reason","managed_entry_framework_required"},{"installer_log_evidence",QJsonObject{
        {"framework_version",version},{"entry_required_release",threshold},{"observed_release",highest}}}};
}

// X11 exposes the Unix PID. Match the visible JVM to this prefix and the exact -jar
// argument before asking the Windows probe for controls on the unique matching image.
static QString javaWindowImage(const QString &jar,const JavaClassLauncher &recipe,const QString &prefix,const QProcessEnvironment &env)
{
    const auto tree=command("xwininfo",{"-root","-tree"},1200,env);
    static const QRegularExpression javaWindow(QStringLiteral(R"re(^\s*(0x[0-9a-f]+) "[^\r\n]*": \("javaw\.exe" "javaw\.exe"\))re"),
        QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression processId(QStringLiteral(R"(=\s*([1-9][0-9]{0,9})\s*$)"));
    const auto wanted=QDir::cleanPath(windowsEntry(prefix,jar).replace('\\','/'));
    auto matches=javaWindow.globalMatch(QString::fromUtf8(tree.output));
    QString image;
    for (int count=0;matches.hasNext();++count) {
        if (count>=12) return {};
        const auto property=command("xprop",{"-id",matches.next().captured(1),"_NET_WM_PID"},700,env);
        const auto pid=processId.match(QString::fromUtf8(property.output)).captured(1);
        if (pid.isEmpty()) continue;
        QFile args("/proc/"+pid+"/cmdline"),vars("/proc/"+pid+"/environ");
        if (!args.open(QIODevice::ReadOnly) || !vars.open(QIODevice::ReadOnly)) continue;
        const auto environment=vars.read(128*1024).split('\0');
        if (!environment.contains("WINEPREFIX="+prefix.toUtf8())) continue;
        const auto commandLine=args.read(64*1024).split('\0');
        if (recipe.jar.isEmpty()) {
            const auto flag=commandLine.indexOf("-jar");
            if (flag<=0 || flag+1>=commandLine.size()) continue;
            const auto actual=QDir::cleanPath(QString::fromUtf8(commandLine[flag+1]).replace('\\','/'));
            if (wanted.compare(actual,Qt::CaseInsensitive)) continue;
        } else {
            const auto flag=commandLine.indexOf("-cp");
            if (flag<=0 || flag+2>=commandLine.size() || commandLine[flag+2]!=recipe.mainClass.toUtf8()
                    || commandLine[flag+1]!=javaWindowsClasspath(recipe,prefix).toUtf8()) continue;
        }
        const auto program=QString::fromUtf8(commandLine.first());
        if (!program.startsWith("C:\\",Qt::CaseInsensitive) || !program.endsWith("\\javaw.exe",Qt::CaseInsensitive)
                || (!image.isEmpty() && image.compare(program,Qt::CaseInsensitive))) return {};
        image=program;
    }
    return image;
}

static QJsonObject selectVerifiedStartupData(const QString &installerSha,const QString &entry,const QString &target,
                                             const QString &wine,const QString &probe,const QProcessEnvironment &env)
{
    const auto profile=reviewedStartupData(installerSha);
    const auto name=value(profile,"filename");
    static const QRegularExpression basename(QStringLiteral(R"(\A[A-Za-z0-9][A-Za-z0-9_.+-]{0,125}\z)"));
    if (!basename.match(name).hasMatch()) return {};
    const auto prefix=env.value("WINEPREFIX");
    const auto path=QFileInfo(entry).absolutePath()+'/'+name;
    const QFileInfo data(path), image(entry);
    if (!data.isFile() || !image.isFile() || data.canonicalFilePath()!=path
            || image.canonicalFilePath()!=entry || !containedPath(path,prefix))
        return {};
    try {
        if (sha256(entry)!=value(profile,"entry_sha256") || sha256(path)!=value(profile,"sha256")) return {};
        const auto result=command(wine,{probe,"--select-bundled-startup-data",target,windowsEntry(prefix,path)},6500,env);
        if (!result.timedOut && result.exitCode==0) return profile;
    } catch (const Error &) {
        // A changed or unavailable artifact leaves the explicit product page available for manual review.
    }
    return {};
}

static void advanceReviewedStartupGuide(ReadinessActions &actions,const QJsonObject &window,const QString &entry,
                                        const QString &target,const QString &wine,const QString &probe,
                                        const QProcessEnvironment &env)
{
    if (actions.guideComplete || window["error"]==true || window["blank"]==true || window["login_hint"]==true
            || window["password"]==true || window["server"]==true || window["editable"]!=0)
        return;
    const auto profile=reviewedStartupGuide(actions.installerSha);
    const auto pages=profile["pages"].toArray();
    const auto expectedHash=value(profile,"entry_sha256");
    const auto title=value(profile,"window_title");
    const auto identity=value(window,"observation_window");
    if (actions.guideSteps>=pages.size() || pages.size()>4 || !isSha(expectedHash) || identity.isEmpty()
            || value(window,"title")!=title || (!actions.guideWindow.isEmpty() && actions.guideWindow!=identity)
            || sha256(entry)!=expectedHash)
        return;
    const auto page=pages.at(actions.guideSteps).toObject();
    const auto samples=strings(page["samples"].toArray());
    if (samples.size()!=4)
        return;
    const auto action=command(wine,QStringList{probe,"--advance-reviewed-startup-guide",target,title,
                              value(profile,"owner"),value(page,"geometry")}+samples,3500,env);
    const auto receipt=QJsonDocument::fromJson(action.output).object();
    if (action.exitCode==0 && value(receipt,"observation_window")==identity) {
        actions.guideWindow=identity;
        actions.guideComplete=++actions.guideSteps==pages.size();
    }
}

QJsonObject inspectReadiness(const QString &entry,const QString &arch,const QProcessEnvironment &environment,
                             ReadinessActions *actions)
{
    const auto prefix=environment.value("WINEPREFIX");
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?QStringLiteral("x86"):QStringLiteral("x64"));
    if (probe.isEmpty())
        return {{"reason","window_probe_unavailable"}};
    const auto executable=wineTool("wine",prefix);
    JavaClassLauncher recipe;
    const auto jar=javaGuiJar(entry,recipe);
    const auto target=jar.isEmpty()?windowsEntry(prefix,entry):javaWindowImage(jar,recipe,prefix,environment);
    if (target.isEmpty()) return {{"reason","window_timeout"},{"windows",QJsonArray{}}};
    QStringList arguments{probe,target};
    if (!jar.isEmpty()) arguments.append("--unique-java-image");
    auto result=command(executable,arguments,3500,environment);
    auto report=QJsonDocument::fromJson(result.output).object();
    if (result.exitCode!=0 || !report["windows"].isArray()) {
        result=command(executable,arguments+QStringList{"--native"},3500,environment);
        report=QJsonDocument::fromJson(result.output).object();
    }
    if (result.exitCode!=0 || !report["windows"].isArray())
        return {{"reason","window_probe_unavailable"}};
    // Generic self-relocating portable app fallback (e.g. rustdesk-1.5.5-x86_64.exe -> AppData\Local\rustdesk\rustdesk.exe):
    // if the launched image itself has no visible window, check for a same-product relocated binary in the same prefix.
    if (jar.isEmpty() && report["windows"].toArray().isEmpty()) {
        const auto baseStem = QFileInfo(entry).completeBaseName().toLower();
        static const QRegularExpression prodRe(QStringLiteral("^([a-z][a-z0-9]{2,31})(?:[-_.]\\d|[-_.](?:x64|x86|win|setup))"));
        const auto m = prodRe.match(baseStem);
        if (m.hasMatch()) {
            const auto product = m.captured(1);
            const QDir usersDir(prefix + QStringLiteral("/drive_c/users"));
            for (const auto &user : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                const QString relocated = usersDir.filePath(
                    user + QStringLiteral("/AppData/Local/%1/%1.exe").arg(product));
                if (QFileInfo(relocated).isFile() && QFileInfo(relocated).canonicalFilePath() != QFileInfo(entry).canonicalFilePath()) {
                    const auto relTarget = windowsEntry(prefix, relocated);
                    auto relRes = command(executable, QStringList{probe, relTarget}, 3500, environment);
                    auto relReport = QJsonDocument::fromJson(relRes.output).object();
                    if (relRes.exitCode != 0 || !relReport["windows"].isArray()) {
                        relRes = command(executable, QStringList{probe, relTarget, QStringLiteral("--native")}, 3500, environment);
                        relReport = QJsonDocument::fromJson(relRes.output).object();
                    }
                    if (relRes.exitCode == 0 && !relReport["windows"].toArray().isEmpty()) {
                        report = relReport;
                        break;
                    }
                }
            }
        }
    }
    if (!jar.isEmpty() && javaWindowImage(jar,recipe,prefix,environment)!=target)
        return {{"reason","window_timeout"},{"windows",QJsonArray{}}};
    QJsonArray windows;
    for (const auto &item:report["windows"].toArray()) {
        auto window=item.toObject();
        const auto strips=window.take("caption_strips").toArray();
        if (!strips.isEmpty()) {
            const auto fields=readCaptionLabels(strips);
            for (auto it=fields.begin();it!=fields.end();++it) window[it.key()]=it.value();
            if (!fields.isEmpty()) window["label_source"]="adjacent_caption_ocr";
        }
        const auto endpointStrips=window.take("endpoint_caption_strips").toArray();
        if (!endpointStrips.isEmpty() && readCaptionLabels(endpointStrips).value("server")==true) {
            window["server"]=true;
            window["label_source"]="painted_endpoint_caption_ocr";
        }
        windows.append(window);
    }
    QJsonArray records;
    for (const auto &record : report["registrations"].toArray())
        records.append(digest(record.toString().trimmed().toCaseFolded().toUtf8()));
    QJsonObject mainWindow;
    QJsonObject untitledDialog;
    QJsonObject loginWindow;
    for (const auto &item : windows)
        if (item.toObject()["missing_webview2"]==true)
            return {{"reason","webview2_runtime_missing"},{"windows",windows}};
    bool loginHint=false;
    bool blank=false;
    bool setup=false;
    bool information=false;
    for (const auto &item : windows) {
        const auto window=item.toObject();
        const auto caption=value(window,"title").trimmed();
        const auto blocked=blockingWindowReason(window,entry);
        if (actions && actions->attemptedPages.contains("bundled_startup_data")
                && QStringList{"open","locate data file"}.contains(caption.toCaseFolded()))
            return {{"reason","first_run_review_required"},{"windows",windows}};
        if (!blocked.isEmpty()) {
            if (jar.isEmpty() && actions && blocked=="first_run_review_required"
                    && caption.compare("Unable to locate data",Qt::CaseInsensitive)==0
                    && !actions->attemptedPages.contains("bundled_startup_data")) {
                actions->attemptedPages.insert("bundled_startup_data");
                actions->selectedData=selectVerifiedStartupData(actions->installerSha,entry,target,executable,probe,environment);
            }
            if (jar.isEmpty() && actions && blocked=="first_run_language" && !actions->attemptedPages.contains(blocked)) {
                actions->attemptedPages.insert(blocked);
                command(executable,{probe,"--confirm-default-language",target},3500,environment);
            }
            if (jar.isEmpty() && actions && blocked=="first_run_trial_notice") {
                const auto identity=value(window,"observation_window");
                auto &acknowledged=actions->acknowledgedTrialNotices;
                if (!identity.isEmpty() && acknowledged.size()<2 && !acknowledged.contains(identity)) {
                    const auto result=command(executable,{probe,"--acknowledge-trial-notice",target},3500,environment);
                    if (!result.timedOut && result.exitCode==0)
                        acknowledged.insert(identity);
                }
            }
            auto failure=blocked=="application_error_window"?missingManagedFramework(entry,environment):QJsonObject{};
            const auto declaredFramework=value(window,"required_framework");
            static const QRegularExpression framework(QStringLiteral(R"(\A4\.[0-8](?:\.[0-9])?\z)"));
            if (failure.isEmpty() && blocked=="application_error_window" && framework.match(declaredFramework).hasMatch()) {
                failure={{"reason","managed_entry_framework_required"},
                         {"installer_log_evidence",QJsonObject{{"framework_version",declaredFramework}}}};
            }
            if (failure.isEmpty() && blocked=="application_error_window") {
                const QDir entryDir(QFileInfo(entry).absolutePath());
                const bool hasWebViewLoader = !entryDir.entryList(QStringList{"WebView2Loader.dll"}, QDir::Files | QDir::NoSymLinks).isEmpty();
                const QString prefixRoot = environment.value("WINEPREFIX");
                bool webViewInstalled = false;
                if (!prefixRoot.isEmpty()) {
                    const QDir edgeDir(prefixRoot + "/drive_c/Program Files (x86)/Microsoft/EdgeWebView/Application");
                    for (const auto &ver : edgeDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) {
                        if (QFileInfo(edgeDir.filePath(ver + "/msedgewebview2.exe")).isFile()) {
                            webViewInstalled = true;
                            break;
                        }
                    }
                }
                if (hasWebViewLoader && !webViewInstalled)
                    failure = {{"reason", "webview2_runtime_missing"}};
            }
            if (failure.isEmpty()) failure["reason"]=blocked;
            if (blocked=="application_error_window" && caption.compare("Error Connecting",Qt::CaseInsensitive)==0)
                failure["startup_connection_dialog"]=true;
            if (blocked=="first_run_executable_required") failure["required_executable"]=window["required_executable"];
            failure["windows"]=windows;
            return failure;
        }
        if (installerWindow(window)) {
            if (actions && jar.isEmpty())
                advanceReviewedStartupGuide(*actions,window,entry,target,executable,probe,environment);
            setup=true;
            continue;
        }
        if (loginProof({{"mode","login"},{"window",window}}))
            loginWindow=window;
        loginHint|=window["credential_scope"]!="certificate" && (window["login_hint"]==true || window["password"]==true);
        blank|=window["blank"]==true;
        if (informationWindow(window))
            information=true;
        else if (window["blank"]!=true && window["loading"]!=true) {
            if (value(window,"title").isEmpty() && window["fixed_dialog"]==true && window["editable"].toInt()==0)
                untitledDialog=window;
            else
                mainWindow=window;
        }
    }
    if (mainWindow.isEmpty() && !information)
        mainWindow=untitledDialog;
    if (!loginWindow.isEmpty())
        return {{"mode","login"},{"window",loginWindow},{"windows",windows},{"installed_records",records}};
    if (blank && mainWindow.isEmpty())
        return {{"reason","blank_window"},{"windows",windows}};
    if (setup && mainWindow.isEmpty())
        return {{"reason","interactive_installer_window"},{"windows",windows}};
    if (loginHint)
        return {{"reason","login_controls_unverified"},{"windows",windows}};
    if (!mainWindow.isEmpty()) {
        QJsonObject ready{{"mode","main"},{"window",mainWindow},{"windows",windows},{"installed_records",records}};
        if (actions && !actions->acknowledgedTrialNotices.isEmpty())
            ready["trial_notice_acknowledged"]=true;
        return ready;
    }
    if (information)
        return {{"reason","information_window_only"},{"windows",windows}};
    return {{"reason","window_timeout"},{"windows",windows}};
}

bool webViewBootstrapDnsFailure(const QByteArray &log)
{
    const QString text=decodeAutoText(log);
    static const QRegularExpression event(
        R"(^\[[^\]\r\n]+\]\[MicrosoftEdgeUpdate:msedgeupdate\]\[([0-9]+):[0-9]+\](.*)$)",
        QRegularExpression::CaseInsensitiveOption);
    QSet<QString> downloading;
    for (const auto &line : text.split(QLatin1Char('\n'))) {
        const auto match=event.match(line.trimmed());
        if (!match.hasMatch()) continue;
        const auto pid=match.captured(1);
        const QString message=match.captured(2);
        if (message.startsWith(QStringLiteral("[CheckForUpdate]"))) {
            if (message.contains(QStringLiteral("[app_id {F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}]"),Qt::CaseInsensitive)
                    && message.contains(QStringLiteral("[version ]")))
                downloading.insert(pid);
            else
                downloading.remove(pid);
        } else if (downloading.contains(pid) && message.startsWith(QStringLiteral("[WinHttp status callback]"))
                   && message.contains(QStringLiteral("[request error][API: 5, Error: 0x2ee7]"),Qt::CaseInsensitive))
            return true;
    }
    return false;
}

QString squirrelMachineRun(const QString &value)
{
    static const QRegularExpression quoted(
        R"re(^"%ProgramFiles(?:\(x86\))?%\\([\p{L}\p{N} ._+-]{1,90} Installer)\\([\p{L}\p{N}][\p{L}\p{N} ._+-]{0,90}\.exe)"[ \t]+--checkInstall$)re",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression plain(
        R"(^%ProgramFiles(?:\(x86\))?%\\([\p{L}\p{N} ._+-]{1,90} Installer)\\([\p{L}\p{N}][\p{L}\p{N} ._+-]{0,90}\.exe)[ \t]+--checkInstall$)",
        QRegularExpression::CaseInsensitiveOption);
    auto path=quoted.match(value.trimmed());
    if (!path.hasMatch()) path=plain.match(value.trimmed());
    return path.hasMatch()?path.captured(1)+'/'+path.captured(2):QString{};
}

QJsonObject burnApplyFailure(const QByteArray &log)
{
    const auto text=decodeAutoText(log);
    static const QRegularExpression apply(
        R"(^\[[0-9a-f]{1,8}:[0-9a-f]{1,8}\]\[[0-9TZ:+.-]{10,35}\]i399: Apply complete, result: 0x([0-9a-f]{1,8}), restart: (?:None|Required|Initiated), ba requested restart:[^\r\n]{0,80}\r?$)",
        QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    QRegularExpressionMatch ended;
    for (auto hits=apply.globalMatch(text);hits.hasNext();)
        ended=hits.next();
    if (!ended.hasMatch() || !(ended.captured(1).toUInt(nullptr,16)&0x80000000U)) return {};
    QJsonObject result{{"burn_apply_hresult","0x"+ended.captured(1).toLower()}};
    static const QRegularExpression execute(
        R"(^\[[0-9a-f]{1,8}:[0-9a-f]{1,8}\]\[[0-9TZ:+.-]{10,35}\]i319: Applied execute package: ([A-Za-z0-9_.-]{1,160}), result: 0x([0-9a-f]{1,8}), restart:[^\r\n]{0,80}\r?$)",
        QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    for (auto hits=execute.globalMatch(text);hits.hasNext();) {
        const auto package=hits.next();
        if (package.capturedStart()>=ended.capturedStart()) break;
        if (package.captured(2).compare(ended.captured(1),Qt::CaseInsensitive)==0)
            result["burn_failed_package"]=package.captured(1);
    }
    return result;
}

QJsonObject installShieldPrerequisiteFailure(const QByteArray &log)
{
    // Reject a sampled log: another prerequisite or a later handoff could be missing.
    if (log.isEmpty() || log.size()>=256*1024) return {};
    const QString text=decodeAutoText(log);
    const QString name=QStringLiteral("Microsoft .NET Framework 4.8 Full.prq");
    if (text.count("]: Checking setup prerequisite '")!=1
            || !text.contains("]: Checking setup prerequisite '"+name+"'")
            || !text.contains("]: Prerequisite '"+name+"' scheduled before feature selection")
            || !text.contains(QStringLiteral("\\ndp48-x86-x64-allos-enu.exe,"),Qt::CaseInsensitive)
            || text.count("]: Prerequisites returning ")!=1 || text.contains("]: Launch result "))
        return {};
    static const QRegularExpression stopped(R"(\]: Prerequisites returning 2[ \t\r]*$)",QRegularExpression::MultilineOption);
    if (!stopped.match(text).hasMatch()) return {};
    return {{"reason","installer_framework_missing"},{"installer_log_evidence",QJsonObject{
        {"framework_version","4.8"},{"installshield_prerequisite_result",2}}}};
}

QByteArray redactPowerShellArguments(const QByteArray &log)
{
    static const QRegularExpression arguments(
        QStringLiteral(R"(^[0-9a-fA-F]+:fixme:powershell:wmain argv\[[0-9]+\])"));
    QByteArray result;
    const auto lines=log.split('\n');
    for (qsizetype i=0;i<lines.size();++i) {
        if (arguments.match(QString::fromLatin1(lines[i])).hasMatch())
            result+="[Wine PowerShell argument redacted]";
        else
            result+=lines[i];
        if (i+1<lines.size()) result+='\n';
    }
    return result;
}

static bool burnEmptyInstallPlan(const QString &log)
{
    const auto primary=log.section(u'\f',0,0);
    static const QRegularExpression begin(R"(\]i200: Plan begin, ([1-9][0-9]{0,3}) packages, action: Install\b)");
    static const QRegularExpression end(R"(\]i299: Plan complete, result: 0x0\b)");
    static const QRegularExpression apply(R"(\]i399: Apply complete, result: 0x0\b)");
    static const QRegularExpression executed(R"(\]i301: Applying execute package:)");
    static const QRegularExpression packageLine(R"(\]i201: Planned package:)");
    static const QRegularExpression unselectedPackage(
        R"(\]i201: Planned package: ([A-Za-z0-9_.-]{1,128}), state: Absent, default requested: Present, ba requested: None, execute: None,)");
    const auto start=begin.match(primary);
    if (!start.hasMatch() || begin.match(primary,start.capturedEnd()).hasMatch())
        return false;
    const auto finish=end.match(primary,start.capturedEnd());
    if (!finish.hasMatch() || !apply.match(primary,finish.capturedEnd()).hasMatch()
            || executed.match(primary,start.capturedEnd()).hasMatch())
        return false;
    const QString plan=primary.mid(start.capturedEnd(),finish.capturedStart()-start.capturedEnd());
    QSet<QString> unselected;
    for (auto packages=packageLine.globalMatch(plan);packages.hasNext();) {
        const auto line=packages.next();
        const auto item=unselectedPackage.match(plan,line.capturedStart(),QRegularExpression::NormalMatch,
                                                QRegularExpression::AnchoredMatchOption);
        if (!item.hasMatch() || unselected.contains(item.captured(1)))
            return false;
        unselected.insert(item.captured(1));
    }
    return unselected.size()==start.captured(1).toInt();
}

QJsonObject installerLogEvidence(const QByteArray &log,const QByteArray &diagnostics,bool timedOut,const QString &installerSha)
{
    const QString text=decodeAutoText(log);
    static const QRegularExpression msiResult(R"(\bMainEngineThread is returning (\d{1,5})\b)",
                                             QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression errors(R"(\b(?:error|result\s*:)\s+(0x[0-9a-f]{8}|\d{3,5})\b)",
                                          QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression missingFrameworkInstaller(
        R"rea(\bPrepareToInstall failed:[ \t]+Failed to launch \.NET Framework Installer with error[ \t]+"File not found")rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression missingBurnFramework(
        R"rea(\be313:[ \t]+Failed to acquire payload:[ \t]+(NetFx4\d{1,2}(?:Client)?(?:Web|Redist|Full))[ \t]+to working path:[^\r\n]*, error: 0x80072ee7\b)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression failedMsiAction(
        R"rea(:err:msi:(?:ITERATE_Actions Execution halted,|execute_script Execution of script [01] halted;) action L"([A-Za-z_][A-Za-z0-9_.]{0,71})" returned (\d{1,5})\b)rea");
    static const QRegularExpression failedMsiService(
        R"rea(:err:msi:ITERATE_StartService failed to start service L"([^"\\/\x00-\x1f]{1,128})" \((\d{1,5})\))rea");
    static const QRegularExpression unimplementedFirewallLookup(
        R"rea(^[ \t]*ExecFirewallExceptions:[ \t]+Error 0x80004001:[ \t]+failed trying to find existing (?:app|port rule|firewall exception '[^'\r\n]{1,128}')[ \t\r]*$)rea",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression msiFrameworkRequirement(
        R"rea(^[ \t]*This setup requires the \.NET Framework version v?(4\.\d{1,2}(?:\.\d{1,2})?)\.[ \t]+Please install the \.NET Framework)rea",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    QJsonObject evidence;
    // Burn also logs optional package detection conditions. Only the terminating
    // bundle error identifies the prerequisite that actually blocked this run.
    static const QRegularExpression burnWindows(
        R"(\be000: Error 0x81f40001: Bundle condition evaluated to false:[ \t]*VersionNT[ \t]*>=[ \t]*v(6\.2|6\.3|10\.0)[ \t\r]*$)",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression burnWebView(
        R"(\be000: Error 0x81f40001: [^\r\n]{1,150}\brequires WebView2 version ([1-9][0-9]{0,3}) or later\.?[ \t\r]*$)",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    const auto windowsMinimum=burnWindows.match(text);
    const auto webViewMinimum=burnWebView.match(text);
    if (windowsMinimum.hasMatch())
        evidence["burn_min_windows"]=windowsMinimum.captured(1);
    if (webViewMinimum.hasMatch())
        evidence["burn_min_webview2_major"]=webViewMinimum.captured(1).toInt();
    static const QRegularExpression suppressedFramework(
        R"rea(Defaulting to OK for suppressed message box \(OK\):[ \t]*\r?\n[ \t]*[^\r\n]{1,150}\b(?:needs|requires) (?:the )?\.NET Framework (4\.[5-8](?:\.[0-9])?) or later\.[^\r\n]*\r?\n[^\r\n]{0,80}InitializeSetup returned False; aborting\.)rea",
        QRegularExpression::CaseInsensitiveOption);
    const auto innoFramework=suppressedFramework.match(text);
    if (innoFramework.hasMatch()) {
        evidence["framework_installer_missing"]=true;
        evidence["framework_version"]=innoFramework.captured(1);
        evidence["inno_prerequisite_abort"]=true;
    } else {
        static const QRegularExpression suppressedModernDotnet(
            R"rea((?:No \.NET (\d{1,2})\.x runtime found|requires (?:the )?\.NET (\d{1,2})(?:\.\d+)?(?: Desktop)? Runtime))rea",
            QRegularExpression::CaseInsensitiveOption);
        const auto innoModernDotnet = suppressedModernDotnet.match(text);
        if (innoModernDotnet.hasMatch()) {
            const auto ver = !innoModernDotnet.captured(1).isEmpty() ? innoModernDotnet.captured(1) : innoModernDotnet.captured(2);
            const int maj = ver.toInt();
            if (maj >= 6) {
                evidence["framework_installer_missing"] = true;
                evidence["framework_version"] = ver + QStringLiteral(".0");
                evidence["modern_dotnet_major"] = maj;
                evidence["inno_prerequisite_abort"] = true;
                static const QRegularExpression blockingMsgBox(
                    R"rea(\bMessage box \((?:OK|Yes/No|OK/Cancel)\):)rea",
                    QRegularExpression::CaseInsensitiveOption);
                if (timedOut && blockingMsgBox.match(text).hasMatch())
                    evidence["inno_framework_wait"] = true;
            }
        } else {
            static const QRegularExpression isxdlAbort(
                R"rea(\bisxdl_(?:AddFile|DownloadFiles)\b[\s\S]{0,4000}\bInitializeSetup (?:raised an exception \(fatal\)|returned False; aborting)\.)rea",
                QRegularExpression::CaseInsensitiveOption);
            if (isxdlAbort.match(text).hasMatch()) {
                evidence["framework_installer_missing"] = true;
                evidence["inno_prerequisite_abort"] = true;
            }
        }
    }
    if (timedOut) {
        static const QRegularExpression clientDialog(
            R"(Message box \(OK\):[ \t]*\r?\n[ \t]*[^\r\n]{1,150}\brequires \.NET Framework 4\.0 Client Profile to be installed on your system\.)",
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression downloadDialog(
            R"(Message box \(Yes/No\):[ \t]*\r?\n[ \t]*[^\r\n]{1,150}\brequires the Microsoft \.NET (4\.[5-8](?:\.[0-9])?) Framework\. Please download and install the framework then run this setup again\.)",
            QRegularExpression::CaseInsensitiveOption);
        const auto download=downloadDialog.match(text);
        const bool client=clientDialog.match(text).hasMatch();
        if (client || download.hasMatch()) {
            evidence["inno_framework_wait"]=true;
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]=client?QStringLiteral("4.0"):download.captured(1);
            if (client) evidence["framework_client_profile"]=true;
        }
    }
    static const QRegularExpression suppressedWindows(
        R"(Defaulting to OK for suppressed message box \(OK\):[ \t]*\r?\n[ \t]*This program does not support the version of Windows your computer is running\.[ \t]*\r?\n[^\r\n]{0,80}(?:Got|Caught) EAbort exception\.)",
        QRegularExpression::CaseInsensitiveOption);
    if (suppressedWindows.match(text).hasMatch())
        evidence["inno_windows_rejected"]=true;
    static const QRegularExpression innoDesktopPayload(
        R"(\bDownloading temporary file from https://builds\.dotnet\.microsoft\.com/dotnet/WindowsDesktop/([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3})/(windowsdesktop-runtime-\1-win-(?:x64|x86)\.exe):[^\r\n]*\r?\n)");
    static const QRegularExpression prepareDnsFailure(
        R"(\bPrepareToInstall failed:[^\r\n]{0,500}\(12007\))");
    const auto downloads=innoDesktopPayload.match(text);
    if (downloads.hasMatch() && prepareDnsFailure.match(text,downloads.capturedEnd()).hasMatch()
            && text.indexOf("Downloading temporary file from ",downloads.capturedEnd())<0)
        evidence["inno_desktop_payload"]=downloads.captured(2);
    if (timedOut) {
        static const QRegularExpression actionLine(
            R"(^Action (start|ended) [0-9:]+: ([A-Za-z_][A-Za-z0-9_.-]{0,100})\.(?: Return value [0-9]+\.)?[ \t\r]*$)",
            QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
        for (auto matches=actionLine.globalMatch(text);matches.hasNext();) {
            const auto match=matches.next();
            evidence["msi_last_action"]=match.captured(2);
            evidence["msi_last_action_completed"]=match.captured(1).compare("ended",Qt::CaseInsensitive)==0;
        }
    }
    for (auto results=msiResult.globalMatch(text);results.hasNext();)
        evidence["msi_result"]=results.next().captured(1).toInt();
    const auto trace=QString::fromUtf8(diagnostics);
    static const QRegularExpression emptyPackageTransaction(
        R"(^solving: 0 tasks, update: (?:yes|no), use test packages: (?:yes|no)[ \t]*\r?\nAugmented Transaction List: is empty[ \t\r]*$)",
        QRegularExpression::MultilineOption);
    if (!timedOut && (emptyPackageTransaction.match(trace).hasMatch() || burnEmptyInstallPlan(text)))
        evidence["empty_package_transaction_observed"]=true;
    static const QRegularExpression powerShellStub(
        QStringLiteral(R"(^[0-9a-fA-F]+:fixme:powershell:wmain stub\.[ \t\r]*$)"),
        QRegularExpression::MultilineOption);
    if (powerShellStub.match(trace).hasMatch())
        evidence["wine_powershell_stub_observed"]=true;
    const auto action=failedMsiAction.match(trace);
    if (!timedOut && action.hasMatch() && (action.captured(2)=="1603" || action.captured(2)=="1627")) {
        static const QRegularExpression customActionException(
            R"(^[0-9a-fA-F]+:err:msi:__wine_msi_call_dll_function Custom action )"
            R"rea(\(L"[^"\r\n]{1,1024}":"([A-Za-z_][A-Za-z0-9_@?$.]{0,95})"\))rea"
            R"( caused an exception: (0x[0-9a-fA-F]{8})[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        // The first reported installation halt bounds this evidence. Rollback can invoke
        // another export and raise a second exception after the installation has failed.
        const QString beforeHalt=trace.left(action.capturedStart());
        auto exceptions=customActionException.globalMatch(beforeHalt);
        if (exceptions.hasNext()) {
            const auto first=exceptions.next();
            if (!exceptions.hasNext()) {
                evidence["msi_custom_action_entry"]=first.captured(1);
                evidence["msi_custom_action_exception"]=first.captured(2).toLower();
            }
        }
    }
    if (!timedOut) {
        // A deferred action can fail while the Wine trace names only InstallFinalize.
        // Keep an error only when the verbose log brackets it with the same failed action.
        static const QRegularExpression customAction(
            R"(^Action start [0-9:]{4,12}: ([A-Za-z_][A-Za-z0-9_.]{0,71})\.[ \t]*\r?\n)"
            R"((?:(?!Action (?:start|ended) )[^\r\n]{0,2048}\r?\n){0,32}?)"
            R"(\1:[ \t]+Error (0x[89a-fA-F][0-9a-fA-F]{7}):[^\r\n]{0,2048}\r?\n)"
            R"((?:(?!Action (?:start|ended) )[^\r\n]{0,2048}\r?\n){0,32}?)"
            R"(Action ended [0-9:]{4,12}: \1\. Return value [03]\.[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        static const QRegularExpression failedInstall(
            R"(^Action ended [0-9:]{4,12}: INSTALL\. Return value [03]\.[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        QRegularExpressionMatch failure;
        bool ambiguous=false;
        const auto nativeResult=action.captured(2).toInt();
        for (const auto &part : text.split(QLatin1Char('\f'))) {
            int msiExit=0;
            for (auto results=msiResult.globalMatch(part);results.hasNext();)
                msiExit=results.next().captured(1).toInt();
            // Wine's child MSI log can omit MainEngineThread. Correlate its failed
            // INSTALL action with the actual native failure in the same attempt.
            const bool wineFailure=!msiExit && (nativeResult==1603 || nativeResult==1627)
                && failedInstall.match(part).hasMatch();
            if (msiExit!=1603 && msiExit!=1627 && !wineFailure)
                continue;
            for (auto matches=customAction.globalMatch(part);matches.hasNext();) {
                const auto candidate=matches.next();
                if (failure.hasMatch() && (failure.captured(1)!=candidate.captured(1)
                        || failure.captured(2).compare(candidate.captured(2),Qt::CaseInsensitive)!=0)) {
                    ambiguous=true;
                    break;
                }
                failure=candidate;
            }
        }
        if (!ambiguous && failure.hasMatch()) {
            evidence["msi_custom_action"]=failure.captured(1);
            evidence["msi_custom_action_hresult"]=failure.captured(2).toLower();
        }
    }
    QJsonArray codes;
    for (auto matches=errors.globalMatch(text);matches.hasNext() && codes.size()<16;) {
        const auto code=matches.next().captured(1).toLower();
        if (code!="0x00000000" && !codes.contains(code))
            codes.append(code);
    }
    if (!codes.isEmpty())
        evidence["error_codes"]=codes;
    if (codes.contains("0x80072ee7"))
        evidence["network_name_unresolved"]=true;
    if (text.contains("Return value 3.",Qt::CaseInsensitive))
        evidence["msi_action_failed"]=true;
    if (unimplementedFirewallLookup.match(text).hasMatch())
        evidence["wine_missing_api"]="INetFwRules::Item";
    static const QRegularExpression releaseProperty(
        R"(^Property\(S\): (NETFXRELEASE|DOTNETVERSION48FULL|NETFRAMEWORK480) = #([0-9]{6})[ \t\r]*$)",
        QRegularExpression::MultilineOption);
    QJsonObject observedReleases;
    for (auto matches=releaseProperty.globalMatch(text);matches.hasNext();) {
        const auto match=matches.next();
        observedReleases.insert(match.captured(1),match.captured(2).toInt());
    }
    if (!observedReleases.isEmpty())
        evidence["msi_framework_releases"]=observedReleases;
    static const QRegularExpression prerequisiteDialog(
        QStringLiteral(R"((?:^|\n)exeharbor installer prerequisite=missing-requirement\r?(?:\n|$))"));
    if (prerequisiteDialog.match(trace).hasMatch()) {
        evidence["installer_prerequisite_dialog"]=true;
        const auto framework=installerFrameworkPrerequisite(installerSha);
        if (!framework.isEmpty()) {
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]=framework;
        }
    }
    static const QRegularExpression wizardDownload(QStringLiteral(R"((?:^|\n)exeharbor framework download=NDP4([5-8])([0-9]?)[\r]*(?:\n|$))"));
    const auto prerequisite=wizardDownload.match(trace);
    if (prerequisite.hasMatch()) {
        evidence["framework_installer_missing"]=true;
        evidence["framework_download_dialog"]=true;
        evidence["framework_version"]="4."+prerequisite.captured(1)
            +(prerequisite.captured(2).isEmpty()?QString{}:"."+prerequisite.captured(2));
    }
    if (timedOut) {
        static const QRegularExpression extraction(
            QStringLiteral(R"(^exeharbor framework extraction=(NDP45|finished)[\r]*$)"),
            QRegularExpression::MultilineOption);
        QString last;
        for (auto matches=extraction.globalMatch(trace);matches.hasNext();)
            last=matches.next().captured(1);
        if (last=="NDP45") {
            evidence["framework_extraction_observed"]=true;
            evidence["framework_unregistered_at_timeout"]=true;
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]="4.5";
            evidence["framework_payload"]="dotNetFx45_Full_Setup.exe";
        }
    }
    if (trace.contains("Could not resolve host",Qt::CaseInsensitive)) {
        evidence["network_name_unresolved"]=true;
        static const QRegularExpression failedUrl(R"(download of (https://[^\s<>]{1,1024}) failed)",
                                                   QRegularExpression::CaseInsensitiveOption);
        const QUrl source(failedUrl.match(trace).captured(1));
        static const QRegularExpression filename(R"(^[A-Za-z0-9._+\-]{1,160}$)");
        if (source.isValid() && !source.host().isEmpty() && source.userInfo().isEmpty() && !source.hasQuery()
                && filename.match(source.fileName()).hasMatch()) {
            evidence["download_host"]=source.host();
            evidence["download_file"]=source.fileName();
        }
    }
    if (action.hasMatch()) {
        evidence["msi_failed_action"]=action.captured(1);
        evidence["msi_action_result"]=action.captured(2).toInt();
        evidence["msi_action_failed"]=true;
        // Correlate the publisher's minimum version with the action Wine actually stopped.
        // A requirement in a property description or a successful check is only informational.
        static const QRegularExpression windowsCheck(
            R"(^Action start [0-9:]{4,10}: ([A-Za-z_][A-Za-z0-9_.]{0,71})\.[ \t]*\r?\n[\p{L}\p{N}][\p{L}\p{N} ._+-]{0,119} requires Windows (?:>=|≥|=)?10(?: or (?:later|newer))?\.[ \t]*\r?\nAction ended [0-9:]{4,10}: \1\. Return value [03]\.[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        static const QRegularExpression reportedWin7(R"(^Property\(S\): VersionNT = 601[ \t\r]*$)",
                                                     QRegularExpression::MultilineOption);
        if (!timedOut && action.captured(2)=="1603" && reportedWin7.match(text).hasMatch()) {
            for (auto checks=windowsCheck.globalMatch(text);checks.hasNext();) {
                if (checks.next().captured(1)==action.captured(1)) {
                    evidence["installer_required_windows"]="win10";
                    break;
                }
            }
        }
        static const QRegularExpression monoStore(
            R"(^(?:\[ERROR\] FATAL UNHANDLED EXCEPTION: )?System\.NotImplementedException: Mono\.Security\.X509\.X509Store\.Import\(X509Certificate\)[ \t\r]*\n[ \t]+at System\.Security\.Cryptography\.X509Certificates\.X509Store\.Add\b)",
            QRegularExpression::MultilineOption);
        if (!timedOut && (action.captured(2)=="1603" || action.captured(2)=="1627")
                && (monoStore.match(trace).hasMatch() || monoStore.match(text).hasMatch()))
            evidence["msi_mono_certificate_store_unimplemented"]=true;
        if (action.captured(1)=="StartServices") {
            const auto producer=[&trace](int position) {
                const int start=trace.lastIndexOf(QLatin1Char('\n'),position)+1;
                return trace.mid(start,position-start);
            };
            const auto source=producer(action.capturedStart());
            QRegularExpressionMatch named;
            for (auto items=failedMsiService.globalMatch(trace);items.hasNext();) {
                const auto candidate=items.next();
                if (candidate.capturedStart()>=action.capturedStart())
                    break;
                if (!source.isEmpty() && source==producer(candidate.capturedStart()))
                    named=candidate;
            }
            if (named.hasMatch()) {
                evidence["msi_failed_service"]=named.captured(1);
                evidence["msi_service_result"]=named.captured(2).toInt();
            }
        }
        const auto requirement=msiFrameworkRequirement.match(text);
        if (action.captured(1)=="VSDCA_VsdLaunchConditions" && requirement.hasMatch()) {
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]=requirement.captured(1);
        }
        if (action.captured(1)=="LaunchConditions") {
            static const QRegularExpression requiredAdvancedFramework(
                R"rea(^Property\(S\): AI_REQUIRED_DOTNET_VERSION = (4\.\d{1,2}(?:\.\d{1,2})?)\s*$)rea",
                QRegularExpression::MultilineOption);
            static const QRegularExpression vsdVersion(
                R"(^Property\(S\): VSDFrameworkVersion = v(4\.(?:0|5(?:\.[12])?|6(?:\.[12])?|7(?:\.[12])?|8))[ \t\r]*$)",
                QRegularExpression::MultilineOption);
            const auto declared=vsdVersion.match(text);
            if (!timedOut && action.captured(2)=="1603" && declared.hasMatch())
                evidence["vsd_framework_version"]=declared.captured(1);
            const auto advanced=requiredAdvancedFramework.match(text);
            if (advanced.hasMatch())
                evidence["advanced_framework_version"]=advanced.captured(1);
        }
    }
    const bool missingClrRoot=action.hasMatch() && action.captured(2)=="1603"
        && trace.contains(":err:mscoree:CLRRuntimeInfo_GetRuntimeDirectory error reading registry key for installroot");
    if (missingClrRoot || text.contains("SFXCA: Failed to load mscoree.dll (Error code 126). This custom action requires the .NET Framework",Qt::CaseInsensitive)) {
        evidence["custom_action_clr_missing"]=true;
        evidence["framework_installer_missing"]=true;
    }
    static const QRegularExpression windows10Dialog(
        R"(^exeharbor wizard prerequisite=windows10-x64\r?$)",QRegularExpression::MultilineOption);
    if (!timedOut && windows10Dialog.match(trace).hasMatch())
        evidence["installer_required_windows"]="win10";
    static const QRegularExpression ieDialog(
        R"(^exeharbor wizard host=internet-explorer minimum=(6|7|8|9|10|11)\r?$)",
        QRegularExpression::MultilineOption);
    if (const auto ie=ieDialog.match(trace);ie.hasMatch()) {
        evidence["required_host_application"]="Internet Explorer";
        evidence["installer_host_minimum_version"]=ie.captured(1).toInt();
    }
    if (text.contains("Failed to find path to MAPISVC.INF",Qt::CaseInsensitive)
            && text.contains("Cannot open Outlook path in registry",Qt::CaseInsensitive))
        evidence["required_host_application"]="Outlook";
    if (missingFrameworkInstaller.match(text).hasMatch())
        evidence["framework_installer_missing"]=true;
    const auto frameworkPayload=missingBurnFramework.match(text);
    if (frameworkPayload.hasMatch()) {
        evidence["framework_installer_missing"]=true;
        evidence["framework_payload"]=frameworkPayload.captured(1);
    }
    // Burn 引导程序的前置检查失败只写自身日志，例如 Delinea 的 Netfx48Release >= 528040。
    static const QRegularExpression bundleFrameworkCondition(
        R"rea(\bCondition[ \t]+'[^'\r\n]{0,240}\bNetfx4(\d)Release[ \t]*>=[ \t]*\d+[^'\r\n]{0,80}'[ \t]+evaluates to false)rea",
        QRegularExpression::CaseInsensitiveOption);
    const auto bundleCondition=bundleFrameworkCondition.match(text);
    if (bundleCondition.hasMatch()) {
        evidence["framework_bundle_required"]=true;
        evidence["msi_required_framework"]=QStringLiteral("4.")+bundleCondition.captured(1);
    }
    // Burn 的子 MSI 用 AppSearch 查找运行库：日志会记录查询属性，而 Property(S) 中没有取值即表示未找到。
    static const QRegularExpression searchedProperty(
        R"rea(\bProperty: (POWERSHELLEXE|VCRUNTIME[A-Z0-9_]{0,40}), Signature:)rea",
        QRegularExpression::CaseInsensitiveOption);
    QJsonArray requiredComponents;
    QStringList seenProperties;
    for (auto matches=searchedProperty.globalMatch(text);matches.hasNext();) {
        const auto name=matches.next().captured(1);
        if (seenProperties.contains(name,Qt::CaseInsensitive))
            continue;
        seenProperties.append(name);
        if (text.contains("Property(S): "+name+" =",Qt::CaseInsensitive))
            continue;
        const auto component=name.startsWith("VCRUNTIME",Qt::CaseInsensitive)
            ?QStringLiteral("vcruntime"):QStringLiteral("powershell");
        if (!requiredComponents.contains(component))
            requiredComponents.append(component);
    }
    if (!requiredComponents.isEmpty())
        evidence["msi_required_components"]=requiredComponents;
    return evidence;
}

// The apphost version identifies the launcher build. The sidecar names the actual shared frameworks.
static QJsonArray declaredFrameworks(const QString &entry,const QString &prefix)
{
    if (entry.isEmpty() || prefix.isEmpty())
        return {};
    const QFileInfo binary(entry);
    const QFileInfo spec(binary.dir(),binary.completeBaseName()+".runtimeconfig.json");
    const auto root=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (root.isEmpty() || !spec.isFile() || spec.isSymLink() || spec.size()>65536
            || !containedPath(spec.canonicalFilePath(),root))
        return {};
    QFile file(spec.absoluteFilePath());
    if (!file.open(QIODevice::ReadOnly))
        return {};
    const auto options=QJsonDocument::fromJson(file.read(65537)).object()["runtimeOptions"].toObject();
    auto items=options["frameworks"].toArray();
    if (options["framework"].isObject())
        items.append(options["framework"]);
    if (items.size()>16)
        return {};
    static const QRegularExpression version(QStringLiteral(R"(^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$)"));
    QJsonArray result;
    for (const auto &item : items) {
        const auto framework=item.toObject();
        const auto name=value(framework,"name");
        const auto minimum=value(framework,"version");
        if ((name=="Microsoft.NETCore.App" || name=="Microsoft.WindowsDesktop.App" || name=="Microsoft.AspNetCore.App")
                && version.match(minimum).hasMatch())
            result.append(QJsonObject{{"name",name},{"version",minimum}});
        else
            result.append(QJsonObject{{"name","unsupported"},{"version",""}});
    }
    return result;
}

bool declaresDesktopDotnet(const QString &entry,const QString &prefix)
{
    const auto frameworks=declaredFrameworks(entry,prefix);
    return std::any_of(frameworks.begin(),frameworks.end(),[](const auto &item) {
        return item.toObject()["name"]=="Microsoft.WindowsDesktop.App";
    });
}

bool wineMonoLoadedForEntry(const QByteArray &log,const QString &entry)
{
    if (entry.isEmpty())
        return false;
    static const QRegularExpression loaded(QStringLiteral(
        R"rx(^([0-9a-f]{4,8}):trace:loaddll:\w+ Loaded L"([^"\r\n]+)")rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression monoModule(QStringLiteral(
        R"rx(\A[a-z]:/windows/mono/mono-2\.0/bin/libmono-2\.0-x86(?:_64)?\.dll\z)rx"),
        QRegularExpression::CaseInsensitiveOption);
    const auto image=QFileInfo(entry).fileName();
    QSet<QString> entryThreads, monoThreads;
    auto records=loaded.globalMatch(QString::fromUtf8(log));
    while (records.hasNext()) {
        const auto record=records.next();
        const auto module=QDir::cleanPath(record.captured(2).replace('\\','/'));
        if (QFileInfo(module).fileName().compare(image,Qt::CaseInsensitive)==0)
            entryThreads.insert(record.captured(1).toLower());
        if (monoModule.match(module).hasMatch())
            monoThreads.insert(record.captured(1).toLower());
    }
    return entryThreads.intersects(monoThreads);
}

QJsonObject directWriteFontFailure(const QString &text)
{
    if (!text.contains("88985002",Qt::CaseInsensitive)
            || !text.contains("trace:dwrite:dwritefontcollection_FindFamilyName "))
        return {};
    static const QRegularExpression diagnostic(QStringLiteral(
        R"rx(^([0-9a-f]{4,8}):trace:(?:dwrite:dwritefontcollection_FindFamilyName [^,]+, L"([A-Za-z0-9][A-Za-z0-9 ._+-]{0,63})",|seh:dispatch_exception\s+(?:code=([a-f0-9]+)\b|info\[2\]=([a-f0-9]+)\b)))rx"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression terminal(QStringLiteral(
        R"rx(^wine: Unhandled exception 0x0eedfade in thread [a-f0-9]+ at address [a-f0-9]+ \(thread ([a-f0-9]{4,8})\), starting debugger\.\.\.)rx"),
        QRegularExpression::CaseInsensitiveOption);
    struct ThreadEvidence {
        QString family;
        QString failedFamily;
        int lastLookup=-1;
        bool delphiException=false;
    };
    QHash<QString,ThreadEvidence> threads;
    const auto lines=text.split(QLatin1Char('\n'));
    for (int i=0;i<lines.size();++i) {
        const auto &line=lines[i];
        if (line==QStringLiteral("[...]")) {
            threads.clear();
            continue;
        }
        const auto match=diagnostic.match(line);
        if (match.hasMatch()) {
            auto &state=threads[match.captured(1).toLower()];
            if (!match.captured(2).isNull()) {
                state.family=match.captured(2).trimmed();
                state.lastLookup=i;
            } else if (!match.captured(3).isNull()) {
                const bool delphi=match.captured(3).toUInt(nullptr,16)==0x0eedfade;
                if (delphi)
                    state.failedFamily.clear();
                // Looking up a family can log hundreds of font enumeration lines.
                state.delphiException=delphi && state.lastLookup>=0 && i-state.lastLookup<=1024;
            } else if (state.delphiException) {
                if (match.captured(4).toULongLong(nullptr,16)==0x88985002)
                    state.failedFamily=state.family;
                state.delphiException=false;
            }
        } else if (line.startsWith(QStringLiteral("wine: Unhandled exception "))) {
            const auto fatal=terminal.match(line);
            const auto family=threads.value(fatal.captured(1).toLower()).failedFamily;
            if (fatal.hasMatch() && !family.isEmpty())
                return {{"reason","missing_font_family"},{"font_evidence","directwrite_no_font"},{"font_family",family},
                        {"exception_code","0x0eedfade"},{"font_runtime_hints",QJsonArray{}}};
        }
    }
    return {};
}

QStringList startupExceptionCodes(const QByteArray &log)
{
    static const QRegularExpression warning(QStringLiteral(
        R"rx(^(?:[a-f0-9]{4,8}:){1,2}warn:seh:dispatch_exception [a-z0-9_]{2,64} exception \(code=([a-f0-9]{8})\) raised[ \t\r]*$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    QStringList codes;
    auto matches=warning.globalMatch(startupText(log));
    while (matches.hasNext() && codes.size()<8) {
        const auto code="0x"+matches.next().captured(1).toLower();
        if (!codes.contains(code))
            codes.append(code);
    }
    return codes;
}

QJsonObject launchFailure(const QByteArray &log,const QString &entry,const QString &prefix)
{
    const auto text=startupText(log);
    static const QRegularExpression resourceArrayFailure(
        R"(FXC D3DCompile error[^\r\n]{0,230}E5017: Aborting due to not yet implemented feature: Shader model 5\.1\+ resource array\.)");
    if (resourceArrayFailure.match(text).hasMatch())
        return {{"reason","shader_compiler_resource_array"}};

    if ((text.contains("CreateWebview(WebView2Error(") && text.contains("0x80070002"))
            || text.contains("Cannot create WebViewEnvironment:",Qt::CaseInsensitive)
            || text.contains("WebView2: Failed to find an installed WebView2 runtime",Qt::CaseInsensitive))
        return {{"reason","webview2_runtime_candidate"}};
    if (text.contains("System.IO.IOException: Bad device type") && text.contains(R"(\\.\pipe\)")
            && text.contains("System.IO.Enumeration.FileSystemEnumerator"))
        return {{"reason","managed_pipe_enumeration_failed"}};
    static const QRegularExpression missingManagedField(
        R"rx(^(?:\[ERROR\] FATAL )?Unhandled Exception:[ \t\r\n]*System\.MissingFieldException:[ \t]*Field not found:)rx",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (missingManagedField.match(text).hasMatch())
        return {{"reason","managed_field_missing"},{"exception_kind","missing_field"}};
    static const QRegularExpression binding(R"rx(Could not load file or assembly '([A-Za-z0-9_+.-]{1,128})(?:, Version=([0-9.]{1,32}))?(?=,|'))rx");
    if (text.contains("Unhandled Exception",Qt::CaseInsensitive) || text.contains("System.TypeLoadException")) {
        const auto assembly=binding.match(text);
        if (assembly.hasMatch()) {
            QJsonObject result{{"reason","managed_assembly_binding_failed"},{"assembly",assembly.captured(1)},
                               {"assembly_version",assembly.captured(2)}};
            // Match the token only inside the same quoted assembly identity.
            static const QRegularExpression token(R"rx(^(?:, [^,'\r\n]{1,120}){0,4}, PublicKeyToken=([a-fA-F0-9]{16})(?=,|'))rx");
            const auto match=token.match(text.mid(assembly.capturedEnd(),512));
            if (match.hasMatch()) result["assembly_public_key_token"]=match.captured(1).toLower();
            return result;
        }
    }
    if (text.contains("Failed to initialize GCToOSInterface",Qt::CaseInsensitive)
            && text.contains("Failed to create CoreCLR",Qt::CaseInsensitive))
        return {{"reason","coreclr_gc_os_initialization_failed"}};
    if (text.contains("Developer mode is not enabled.",Qt::CaseInsensitive)
            && (text.contains("Failed to initialize:",Qt::CaseInsensitive)
                || text.contains("Enable it through Settings",Qt::CaseInsensitive)))
        return {{"reason","windows_developer_mode_required"}};
    const bool wpfFailFast=text.contains("MS.Internal.Invariant.FailFast(")
        || (text.contains("err:eventlog:ReportEventW") && text.contains("System.Environment.FailFast("));
    if (wpfFailFast) {
        if (text.contains("MS.Internal.Shaping.TypefaceMap.MapUnresolvedCharacters("))
            return {{"reason","missing_font_family"},{"font_evidence","wpf_unresolved_characters"}};
        if (text.contains("System.Windows.Media.FontFamily.get_FirstFontFamily("))
            return {{"reason","missing_font_family"},{"font_evidence","wpf_unresolved_font_family"}};
    }
    static const QRegularExpression missingSystemFont(QStringLiteral(
        R"rx(no usable system font found \(tried [^\r\n)]{0,440}C:\\Windows\\Fonts\\(?:arial|verdana)\.ttf(?:,|\)))rx"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression noUiFont(
        QStringLiteral(R"rx(^(?:[\w.+-]{1,80}:\s*)?no usable UI font[.!]?[ \t]*\r?$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (noUiFont.match(text).hasMatch()) {
        QJsonObject failure{{"reason","missing_font_family"},{"font_evidence","no_usable_ui_font"}};
        const auto path=QFileInfo(entry).canonicalFilePath();
        if (!prefix.isEmpty() && !path.isEmpty() && containedPath(path,prefix+"/drive_c")) {
            const auto candidates=declaredFontFileRepairs(path);
            if (!candidates.isEmpty()) failure["font_runtime_hints"]=jsonArray(candidates);
        }
        return failure;
    }
    if (missingSystemFont.match(text).hasMatch())
        return {{"reason","missing_font_family"},{"font_evidence","missing_system_font_file"},
                {"font_runtime_hints",QJsonArray{"corefonts"}}};
    if (text.contains("[GDI+ status: FontFamilyNotFound]",Qt::CaseInsensitive))
        return {{"reason","missing_font_family"}};
    static const QRegularExpression rustFontNotFound(QStringLiteral(
        R"rx(FontNotFound\(FontDesc\s*\{\s*name:\s*"([^"\r\n]{1,80})")rx"));
    if (const auto match = rustFontNotFound.match(text); match.hasMatch()) {
        QJsonObject failure{{"reason", "missing_font_family"},
                            {"font_evidence", "directwrite_no_font"},
                            {"font_family", match.captured(1)}};
        if (match.captured(1).compare(QStringLiteral("Consolas"), Qt::CaseInsensitive) == 0)
            failure["font_runtime_hints"] = QJsonArray{QStringLiteral("consolas")};
        return failure;
    }
    if (const auto directWrite=directWriteFontFailure(text); !directWrite.isEmpty())
        return directWrite;
    static const QRegularExpression missingPackages(QStringLiteral(
        R"rx(System\.IO\.DirectoryNotFoundException:\s*Could not find a part of the path 'C:\\users\\[^\\/'\r\n]+\\AppData\\Local\\Packages'[.\r\n])rx"),
        QRegularExpression::CaseInsensitiveOption);
    if (missingPackages.match(text).hasMatch())
        return {{"reason","local_packages_directory_missing"}};
    static const QRegularExpression unimplemented(QStringLiteral(
        R"rea((?:^|[\r\n])wine: Call from (?:0x)?[0-9a-f]+(?:\s+\([^)\r\n]{1,120}\))? to unimplemented function ([A-Za-z0-9_.@+-]{1,160}), aborting)rea"),
        QRegularExpression::CaseInsensitiveOption);
    if (text.contains(QStringLiteral("failed to create psuedo console"), Qt::CaseInsensitive)
            || text.contains(QStringLiteral("failed to create pseudo console"), Qt::CaseInsensitive))
        return {{"reason", "wine_conpty_unsupported"}};
    const auto api=unimplemented.match(text);
    if (api.hasMatch()) {
        if (api.captured(1).startsWith(QStringLiteral("mscoree.dll."), Qt::CaseInsensitive))
            return {{"reason","missing_runtime"},{"missing_dlls",QJsonArray{QStringLiteral("mscoree.dll")}},{"wine_mono_missing",true}};
        return {{"reason","wine_unimplemented_api"},{"wine_missing_api",api.captured(1)}};
    }
    static const QRegularExpression pageFault(QStringLiteral(
        R"rea((?:^|[\r\n])wine: Unhandled page fault on (read|write|execute) access to (?:0x)?[0-9a-f]+ at address (?:0x)?([0-9a-f]+))rea"),
        QRegularExpression::CaseInsensitiveOption);
    const auto fault=pageFault.match(text);
    if (fault.hasMatch()) {
        QJsonObject info{{"reason","startup_access_violation"},{"access",fault.captured(1).toLower()}};
        const QString faultAddrHex=fault.captured(2);
        static const QRegularExpression frameSymbol(QStringLiteral(
            R"rea((?:=>0|0)\s+(?:0x)?[0-9a-f]+\s+([A-Za-z_][A-Za-z0-9_@$.:]{1,120})\+(0x[0-9a-f]+)\s+in\s+([A-Za-z0-9_.-]{1,64}))rea"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression moduleOffset(QStringLiteral(
            R"rea((?:=>0|0)\s+(?:0x)?[0-9a-f]+\s+in\s+([A-Za-z0-9_.-]{1,64})\s+\(\+(0x[0-9a-f]+)\))rea"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression bangSymbol(QStringLiteral(
            R"rea(\b([A-Za-z0-9_.-]{1,48})!([A-Za-z_][A-Za-z0-9_@$.]{1,120})(?:\+(0x[0-9a-f]+))?)rea"),
            QRegularExpression::CaseInsensitiveOption);
        if (const auto m=frameSymbol.match(text); m.hasMatch()) {
            info["fault_symbol"]=m.captured(1);
            info["fault_offset"]=m.captured(2);
            info["fault_module"]=m.captured(3).toLower();
        } else if (const auto m=moduleOffset.match(text); m.hasMatch()) {
            info["fault_module"]=m.captured(1).toLower();
            info["fault_offset"]=m.captured(2);
        } else if (const auto m=bangSymbol.match(text); m.hasMatch()) {
            info["fault_module"]=m.captured(1).toLower();
            info["fault_symbol"]=m.captured(2);
            if (!m.captured(3).isEmpty())
                info["fault_offset"]=m.captured(3);
        }
        static const QRegularExpression fixmeRe(QStringLiteral(
            R"rea(\bfixme:([a-z0-9_]+:[A-Za-z0-9_]+)\b)rea"),
            QRegularExpression::CaseInsensitiveOption);
        QStringList stubs;
        for (auto it=fixmeRe.globalMatch(text); it.hasNext() && stubs.size()<8;) {
            const auto stub=it.next().captured(1);
            if (!stubs.contains(stub))
                stubs.append(stub);
        }
        if (!stubs.isEmpty())
            info["fixme_stubs"]=jsonArray(stubs);
        if (info["fault_module"].toString().isEmpty() && !prefix.isEmpty())
            enrichFaultFromWineDbg(info, prefix);
        if (info["fault_module"].toString().isEmpty() && !faultAddrHex.isEmpty()) {
            bool addrOk = false;
            const quint64 faultAddr = faultAddrHex.toULongLong(&addrOk, 16);
            if (addrOk && faultAddr >= 0x10000ULL) {
                static const QRegularExpression loadDllRe(QStringLiteral(
                    R"rea(trace:loaddll:build_module\s+Loaded\s+L"([^"\r\n]{1,512})"\s+at\s+(?:0x)?([0-9a-f]+):\s*(builtin|native))rea"),
                    QRegularExpression::CaseInsensitiveOption);
                quint64 bestDelta = 0x04000000ULL;
                QString bestModule;
                QString bestKind;
                for (auto it = loadDllRe.globalMatch(text); it.hasNext();) {
                    const auto m = it.next();
                    bool baseOk = false;
                    const quint64 baseAddr = m.captured(2).toULongLong(&baseOk, 16);
                    if (!baseOk || baseAddr < 0x10000ULL || baseAddr > faultAddr)
                        continue;
                    const quint64 delta = faultAddr - baseAddr;
                    if (delta < bestDelta) {
                        bestDelta = delta;
                        QString pathStr = m.captured(1);
                        pathStr.replace(QLatin1Char('\\'), QLatin1Char('/'));
                        const int slash = pathStr.lastIndexOf(QLatin1Char('/'));
                        bestModule = (slash >= 0 ? pathStr.mid(slash + 1) : pathStr).toLower();
                        bestKind = m.captured(3).toLower();
                    }
                }
                if (!bestModule.isEmpty()) {
                    info["fault_module"] = bestModule;
                    info["fault_offset"] = QStringLiteral("0x%1").arg(bestDelta, 0, 16);
                    if (!bestKind.isEmpty())
                        info["fault_module_kind"] = bestKind;
                }
            }
        }
        const auto mod=info["fault_module"].toString();
        const auto sym=info["fault_symbol"].toString();
        if ((mod=="ole32" || mod=="ole32.dll") && sym=="IDropTarget_Release") {
            info["known_wine_bug"]="ole32_idroptarget_release";
            info["failure_owner"]="wine_code";
        }
        return info;
    }
    static const QRegularExpression expired(QStringLiteral(
        R"rea((?:^|[\r\n])[ \t]*(?:error:[ \t]*)?(?:the |your )?licen[cs]e (?:has expired|is expired)[.!]?[ \t]*(?:[\r\n]|$))rea"),
        QRegularExpression::CaseInsensitiveOption);
    if (expired.match(text).hasMatch())
        return {{"reason","application_license_expired"}};
    static const QRegularExpression missingWebViewRuntime(
        QStringLiteral(R"rx(^(?:[\w.+ -]{1,80}:[ \t]*)?(?:the[ \t]+)?WebView2 runtime could not be started:[ \t]+File not found\.[ \t]*\(0x80070002\)(?:[ \t]*;[^\r\n]{1,160})?[ \t]*\r?$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (missingWebViewRuntime.match(text).hasMatch())
        return {{"reason","webview2_runtime_candidate"}};
    static const QRegularExpression downloadFailure(
        QStringLiteral(R"rx(^[ \t]*(?:error:[ \t]*)?(?:download failed|error sending request)\b[^\r\n]*(?:\r?\n(?:[ \t]*\r?\n)?[ \t]*(?:Caused by:|[0-9]{1,2}:)[^\r\n]*){0,8})rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    for (auto matches=downloadFailure.globalMatch(text);matches.hasNext();) {
        const auto failure=matches.next().captured();
        if (failure.contains("dns error",Qt::CaseInsensitive) || failure.contains("host not found",Qt::CaseInsensitive))
            return {{"reason","startup_download_dns_failed"}};
    }
    static const QRegularExpression resolverError(
        QStringLiteral(R"rx(^socket\.gaierror: \[(?:Errno|WinError) 1100[12]\] getaddrinfo failed\r?$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (resolverError.match(text).hasMatch() && text.contains("Failed to execute script")
            && text.contains("due to unhandled exception"))
        return {{"reason","startup_download_dns_failed"},{"network_evidence","fatal_python_name_resolution"}};
    static const QRegularExpression dotnetHost(
        R"rea(\bYou must install \.NET to run this application\.[\s\S]{0,560}?(?:\r?\n|\\n)Architecture:[ \t]+(x64|x86|arm64)(?:\r?\n|\\[nr]|[ \t])+App host version:[ \t]+([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4})(?:\r?\n|\\[nr]|[ \t])+\.NET location:[ \t]+Not found\b)rea",
        QRegularExpression::CaseInsensitiveOption);
    const auto host=dotnetHost.match(text);
    if (host.hasMatch()) {
        QJsonObject info{{"arch",host.captured(1).toLower()},{"version",host.captured(2)}};
        const auto frameworks=declaredFrameworks(entry,prefix);
        if (!frameworks.isEmpty())
            info["frameworks"]=frameworks;
        return {{"reason","dotnet_host_missing"},{"dotnet_host",info}};
    }
    static const QRegularExpression missing(QStringLiteral(
        R"rea(err:module:(?:import_dll|fixup_imports_ilonly)\s+(?:Library\s+)?([A-Za-z0-9_.+-]{1,76}\.dll)\b[^\r\n]*\bnot found\b)rea"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression importer(QStringLiteral(
        R"rx(\(which is needed by L"[^"\r\n]{0,1024}[\\/]([A-Za-z0-9_. +\-]{1,160}\.exe)"\))rx"),
        QRegularExpression::CaseInsensitiveOption);
    QStringList dlls;
    QJsonObject importers;
    auto matches=missing.globalMatch(text);
    while (matches.hasNext() && dlls.size()<16) {
        const auto match=matches.next();
        const auto name=match.captured(1).toLower();
        if (!dlls.contains(name))
            dlls.append(name);
        const auto image=importer.match(match.captured()).captured(1);
        auto images=importers.value(name).toArray();
        if (!image.isEmpty() && images.size()<4 && !images.contains(image)) {
            images.append(image);
            importers.insert(name,images);
        }
    }
    if (!dlls.isEmpty()) {
        QJsonObject failure{{"reason","missing_runtime"},{"missing_dlls",jsonArray(dlls)}};
        if (!importers.isEmpty())
            failure["missing_dll_importers"]=importers;
        if (!entry.isEmpty())
            failure["startup_entry"]=QFileInfo(entry).fileName();
        if (text.contains("net::ERR_NAME_NOT_RESOLVED"))
            failure["startup_dns_error_observed"]=true;
        return failure;
    }
    if (text.contains("Wine Mono is not installed",Qt::CaseInsensitive))
        return {{"reason","missing_runtime"},{"wine_mono_missing",true},{"missing_dlls",QJsonArray{"mscoree.dll"}}};
    static const QRegularExpression exception(
        QStringLiteral(R"rx(^wine: Unhandled exception (0x[0-9a-f]{8}) in thread [0-9a-f]+ at address [0-9a-f]+ \(thread [0-9a-f]+\), starting debugger\.\.\.)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    const auto crash=exception.match(text);
    if (crash.hasMatch())
        return {{"reason","launch_error_log"},{"exception_code",crash.captured(1).toLower()}};
    static const QRegularExpression mainPanic(
        QStringLiteral(R"rx(^thread 'main'(?: \([0-9]+\))? panicked at [^\r\n]{1,600}:[0-9]+:[0-9]+:\r?$)rx"),
        QRegularExpression::MultilineOption);
    const auto panic=mainPanic.match(text);
    if (panic.hasMatch()) {
        static const QRegularExpression missingState(
            QStringLiteral(R"rx(\A\r?\nstate\(\) called before manage\(\) for ([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*){1,12})\r?(?:\n|\z))rx"));
        const auto state=missingState.match(text.mid(panic.capturedEnd(),512));
        if (state.hasMatch())
            return {{"reason","application_state_uninitialized"},{"exception_kind","rust_main_panic"},
                    {"state_type",state.captured(1)}};
        return {{"reason","launch_error_log"},{"exception_kind","rust_main_panic"}};
    }
    static const QRegularExpression fatal(QStringLiteral(
        R"rea((?:err:module:import_dll[^\r\n]*\bnot found\b|Unhandled exception(?: in thread|:)|A JavaScript error occurred in the main process|An unhandled exception occurred at))rea"),
        QRegularExpression::CaseInsensitiveOption);
    return fatal.match(text).hasMatch()?QJsonObject{{"reason","launch_error_log"}}:QJsonObject{};
}

QString requiredMsiFramework(const QJsonArray &conditions,const QJsonObject &observedReleases,const QString &vsdVersion)
{
    // The server log supplies the version. A second condition could be the one that failed.
    if (conditions==QJsonArray{QStringLiteral("VSDFXAvailable")})
        return vsdVersion;
    static const QRegularExpression frameworkProperty(
        R"rea(\A\s*(?:Installed\s+OR\s+)?(NETFRAMEWORK45|WIX_IS_NETFRAMEWORK_(4\d{1,2})_OR_LATER_INSTALLED)\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression frameworkRelease48(
        R"rea(\A\s*(?:Installed\s+OR\s+)?\s*\(?(NETFXRELEASE|DOTNETVERSION48FULL|NETFRAMEWORK480)\s*>=\s*"#528040"\)?(?:\s+OR\s+IGNOREPREREQS)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression frameworkVersion48(
        R"rea(\A\s*\(?\s*AI_DOTNET48_SEARCH\s*>=\s*"4\.8"\s*\)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression frameworkRegistration(
        R"rea(\A\s*(?:Installed\s+OR\s+)?(?:NETFRAMEWORK40CLIENT|DOTNETVERSION40(CLIENT|FULL)\s*>=\s*"#1")\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression msiAssemblySupport(
        R"rea(\A\s*(?:(?:SKIPFX20CHECK|Installed)\s+OR\s+)?\(?\s*MsiNetAssemblySupport\s*~?>=\s*"([24])(?:\.0(?:\.50727)?)?"\s*\)?(?:\s+OR\s+Installed)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &value : conditions) {
        const auto condition=value.toString();
        const auto property=frameworkProperty.match(condition);
        if (property.hasMatch()) {
            const auto version=property.captured(2);
            if (version.isEmpty())
                return QStringLiteral("4.5");
            return version.size()==2?version.left(1)+'.'+version.mid(1):version.left(1)+'.'+version.mid(1,1)+'.'+version.right(1);
        }
        const auto release=frameworkRelease48.match(condition);
        if (release.hasMatch() && observedReleases.value(release.captured(1).toUpper()).toInt()>=528040)
            continue;
        if (release.hasMatch() || frameworkVersion48.match(condition).hasMatch())
            return QStringLiteral("4.8");
        const auto registration=frameworkRegistration.match(condition);
        if (registration.hasMatch())
            return registration.captured(1).compare("FULL",Qt::CaseInsensitive)==0
                ?QStringLiteral("4.5"):QStringLiteral("4.0");
        const auto assembly=msiAssemblySupport.match(condition);
        if (assembly.hasMatch())
            return assembly.captured(1)+QStringLiteral(".0");
    }
    return {};
}

QStringList requiredMsiComponents(const QJsonArray &conditions)
{
    static const QRegularExpression powershell(R"rea(\bPOWERSHELLEXE\b)rea", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression vcruntime(R"rea(\bVCRUNTIME\b)rea", QRegularExpression::CaseInsensitiveOption);
    QStringList components;
    for (const auto &value : conditions) {
        const auto condition=value.toString();
        if (powershell.match(condition).hasMatch() && !components.contains(PowerShellRuntime))
            components.append(PowerShellRuntime);
        if (vcruntime.match(condition).hasMatch() && !components.contains("vcruntime"))
            components.append("vcruntime");
    }
    return components;
}

bool requiresNewerMsiWindows(const QJsonArray &conditions)
{
    static const QRegularExpression mandatoryVersion(
        R"rea(\A\s*(?:Installed\s+OR\s+)?\(?\s*VersionNT\s*>=\s*(60[23]|1000)(?:\s+AND\s+NOT\s+CurrentBuild\s*=\s*"9600")?\s*\)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &condition : conditions)
        if (mandatoryVersion.match(condition.toString()).hasMatch())
            return true;
    return false;
}

QString classicFrameworkVersion(const QJsonObject &installerLog)
{
    const auto observed=value(installerLog,"framework_version");
    if (!observed.isEmpty())
        return observed;
    const auto declared=value(installerLog,"msi_required_framework");
    if (!declared.isEmpty())
        return declared;
    static const QRegularExpression payload(QStringLiteral(R"(^NetFx4([0-8])([0-9]?)(?:Client)?(?:Web|Redist|Full)$)"),
                                            QRegularExpression::CaseInsensitiveOption);
    const auto match=payload.match(value(installerLog,"framework_payload"));
    if (match.hasMatch())
        return "4."+match.captured(1)+(match.captured(2).isEmpty()?QString{}:"."+match.captured(2));
    return {};
}

bool supportsDotnet48Repair(const QString &version)
{
    static const QRegularExpression supported(
        QStringLiteral("\\A4\\.(?:[5-7](?:\\.[0-9]{1,2})?|8(?:\\.0)?)\\z"));
    return supported.match(version).hasMatch();
}

bool startupError(const QByteArray &log) { return !launchFailure(log).isEmpty(); }

qint64 nativeInstallerExit(const CommandResult &result)
{
    if (result.timedOut || result.exitCode<0)
        return -1;
    static const QRegularExpression nativeExit(R"((?:^|\n)exeharbor (?:msiexec|installer) exit=(\d{1,10})\s*$)");
    const auto match=nativeExit.match(QString::fromUtf8(result.output));
    bool valid=false;
    const auto code=match.captured(1).toLongLong(&valid);
    const auto lowByte=code&0xff;
    const bool matches=lowByte==result.exitCode || (code>0 && lowByte==0 && result.exitCode==1);
    return valid && code<=0xffffffffLL && matches?code:-1;
}

bool installerRejectedWin7(const QByteArray &previous,const QByteArray &current)
{
    if (current.isEmpty() || current==previous) return false;
    static const QRegularExpression rejection(QStringLiteral(
        R"rx((?:^|\n)(?:\[[0-9: -]+\] )?Detected Windows version: 6\.1 \(Build [0-9]+\)\r?\n(?:\[[0-9: -]+\] )?ERROR: Unsupported Windows version \(need 10 or 11\)[ \t\r\n]*\z)rx"),
        QRegularExpression::CaseInsensitiveOption);
    if (current.startsWith(previous))
        return rejection.match(QString::fromUtf8(current.mid(previous.size()))).hasMatch();
    return !rejection.match(QString::fromUtf8(previous)).hasMatch() && rejection.match(QString::fromUtf8(current)).hasMatch();
}

QJsonObject installerExecutionFailure(bool timedOut,int exitCode,const QJsonObject &installerLog,
                                      const QByteArray &diagnostics)
{
    if ((timedOut || exitCode!=0) && installerLog["required_host_application"]=="Internet Explorer"
            && installerLog["installer_host_minimum_version"].toInt()>0)
        return {{"reason","installer_host_application_required"},{"required_host_application","Internet Explorer"},
            {"installer_host_minimum_version",installerLog["installer_host_minimum_version"]}};
    if ((timedOut || exitCode!=0) && installerLog["installer_prerequisite_dialog"]==true)
        return {{"reason",installerLog["framework_installer_missing"]==true
            ?"installer_framework_missing":"installer_prerequisite_unidentified"}};
    const auto paused=diagnostics.lastIndexOf("wizard paused=manual_input reason=");
    if (timedOut && paused>=0 && paused>diagnostics.lastIndexOf("wizard resumed")) {
        const auto kind=diagnostics.mid(paused+sizeof("wizard paused=manual_input reason=")-1).split('\n').value(0).trimmed();
        if (kind=="license")
            return {{"reason","installer_license_required"}};
        if (kind=="input" || kind=="selection")
            return {{"reason","installer_user_input_required"},{"input_type",QString::fromLatin1(kind)}};
    }
    if (timedOut && (installerLog["framework_download_dialog"]==true || installerLog["inno_framework_wait"]==true
            || installerLog["framework_extraction_observed"]==true))
        return {{"reason","installer_framework_missing"}};
    if (!timedOut && exitCode!=0 && installerLog["burn_min_webview2_major"].toInt()>0)
        return {{"reason","webview2_runtime_missing"}};
    if (!timedOut && exitCode!=0 && installerLog.contains("inno_desktop_payload"))
        return {{"reason","installer_dotnet_download_failed"}};
    if ((!timedOut && exitCode!=0 && (installerLog.contains("burn_min_windows") || installerLog["inno_windows_rejected"]==true
            || installerLog["installer_required_windows"]=="win10"))
            || diagnostics.contains("is not supported on this Windows version"))
        return {{"reason","installer_windows_version_rejected"}};
    const auto failure=launchFailure(diagnostics);
    const auto reason=value(failure,"reason");
    if (reason=="wine_unimplemented_api")
        return failure;
    if (timedOut && reason=="missing_runtime" && diagnostics.contains("__wine_msi_call_dll_function failed to load dll"))
        return failure;
    if (installerLog["webview2_bootstrap_dns_failure"]==true && (timedOut || exitCode!=0))
        return {{"reason","webview2_runtime_candidate"}};
    if (timedOut)
        return {{"reason","installer_timeout"}};
    const int minimum=installerLog["msi_minimum_installer"].toInt();
    if (installerLog["msi_platform"]=="x64" && minimum>0 && minimum<200)
        return {{"reason","installer_msi_summary_invalid"}};
    if (reason=="dotnet_host_missing")
        return failure;
    const auto missingApi=value(installerLog,"wine_missing_api");
    if (!missingApi.isEmpty())
        return {{"reason","wine_unimplemented_api"},{"wine_missing_api",missingApi}};
    static const QRegularExpression licenseAction(QStringLiteral("^SNAC_IAccept[A-Za-z0-9_]{1,50}LicenseTerms$"),
                                                   QRegularExpression::CaseInsensitiveOption);
    if (installerLog["msi_action_result"]==1603 && licenseAction.match(value(installerLog,"msi_failed_action")).hasMatch())
        return {{"reason","installer_license_required"}};
    if (installerLog["required_host_application"]=="Outlook")
        return {{"reason","installer_host_application_required"}};
    if (installerLog["tauri_webview2_bootstrap"]==true || (exitCode!=0 && installerLog["msi_webview2_bootstrap"]==true))
        return {{"reason","webview2_runtime_candidate"}};
    if (installerLog["framework_installer_missing"]==true
            || (exitCode!=0 && installerLog["msi_mono_certificate_store_unimplemented"]==true))
        return {{"reason","installer_framework_missing"}};
    if ((installerLog["msi_failed_action"]=="LaunchConditions" || installerLog["framework_bundle_required"]==true)
            && !value(installerLog,"msi_required_framework").isEmpty())
        return {{"reason","installer_msi_framework_required"}};
    if (!installerLog["msi_required_components"].toArray().isEmpty())
        return {{"reason","installer_msi_dependency_required"}};
    if (installerLog["msi_failed_action"]=="LaunchConditions" && installerLog["msi_required_windows"]=="win10")
        return {{"reason","installer_msi_windows_required"}};
    if (installerLog["network_name_unresolved"]==true)
        return {{"reason","installer_network_unresolved"}};
    if (reason=="missing_runtime" || reason=="missing_font_family")
        return failure;
    return {{"reason",exitCode==0?"installer_error_log":"installer_failed"}};
}

static QString decodeWineRegistryString(const QString &input)
{
    QString decoded;
    for (int i=0;i<input.size();++i) {
        if (input[i]=='\\' && i+1<input.size()) {
            const auto next=input[i+1];
            if (next=='\\' || next=='"') { decoded+=next; ++i; continue; }
            if (next=='x' && i+5<input.size()) {
                const auto digits=input.mid(i+2,4);
                static const QRegularExpression hex(QStringLiteral("^[0-9a-fA-F]{4}$"));
                bool valid=false;
                const auto code=digits.toUShort(&valid,16);
                if (valid && code && hex.match(digits).hasMatch()) { decoded+=QChar(code); i+=5; continue; }
            }
        }
        decoded+=input[i];
    }
    return decoded;
}

QStringList installationRecords(const QString &prefix,QMap<QString,QString> *productIcons)
{
    QStringList records;
    for (const auto *hive : {"system.reg","user.reg"}) {
        QFile file(prefix+'/'+hive);
        if (!file.open(QIODevice::ReadOnly))
            continue;
        QString name,icon;
        bool uninstall=false, command=false;
        const auto finish=[&] {
            if (uninstall && command && !name.isEmpty()) {
                records.append(digest(name.toCaseFolded().toUtf8()));
                if (productIcons && !icon.isEmpty())
                    productIcons->insert(icon,name);
            }
        };
        while (!file.atEnd() && file.pos()<16*1024*1024) {
            auto line=QString::fromUtf8(file.readLine(16384)).trimmed();
            if (line.startsWith('[')) {
                finish();
                line.replace("\\\\","/");
                uninstall=line.contains("/Microsoft/Windows/CurrentVersion/Uninstall/",Qt::CaseInsensitive);
                name.clear();
                icon.clear();
                command=false;
            } else if (uninstall && line.startsWith("\"DisplayName\"=\"",Qt::CaseInsensitive) && line.endsWith('"')) {
                name=decodeWineRegistryString(line.mid(15,line.size()-16)).trimmed();
            } else if (productIcons && uninstall && line.startsWith("\"DisplayIcon\"=\"",Qt::CaseInsensitive) && line.endsWith('"')) {
                auto value=line.mid(15,line.size()-16).trimmed();
                value.replace("\\\\","/").replace("\\\"","\"");
                static const QRegularExpression executable(R"icon(^"?(C:/[^"\r\n]+\.exe)"?(?:\s*,\s*-?[0-9]+)?$)icon",
                                                          QRegularExpression::CaseInsensitiveOption);
                const auto match=executable.match(value);
                if (match.hasMatch()) {
                    const auto relative=match.captured(1).mid(3).toLower();
                    if (QDir::cleanPath(relative)==relative && !relative.startsWith("../"))
                        icon="drive_c/"+relative;
                }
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

QString controlPanelProgram(QString command)
{
    static const QRegularExpression executable(
        QStringLiteral(R"reg(^C:/(Program Files(?: \(x86\))?/[^"<>:|?*%\x00-\x1f]+\.exe)$)reg"),
        QRegularExpression::CaseInsensitiveOption);
    auto path=command.trimmed().replace('\\','/');
    if (path.startsWith('"') && path.endsWith('"'))
        path=path.mid(1,path.size()-2);
    const auto target=executable.match(path);
    if (!target.hasMatch() || QDir::cleanPath(path)!=path || path.contains(QStringLiteral(".exe "),Qt::CaseInsensitive))
        return {};
    return "drive_c/"+target.captured(1).toLower();
}

void enrichFaultFromWineDbg(QJsonObject &failure, const QString &prefix)
{
    if (prefix.isEmpty() || value(failure, "reason") != "startup_access_violation"
            || !value(failure, "fault_module").isEmpty())
        return;
    const QString drive = prefix + "/drive_c";
    QStringList folders{drive + "/windows/temp"};
    const QDir usersDir(drive + "/users");
    if (usersDir.exists()) {
        for (const auto &user : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) {
            folders.append(usersDir.filePath(user + "/Temp"));
            folders.append(usersDir.filePath(user + "/AppData/Local/Temp"));
        }
    }
    static const QRegularExpression frameRe(QStringLiteral(
        R"rea((?m)^\s*=>\s*0\s+(?:0x)?[0-9a-f]+\s+(?:([A-Za-z_][A-Za-z0-9_@$.:]{1,120})(?:\+0x[0-9a-f]+)?(?:\([^)\r\n]*\))?\s+)?in\s+([A-Za-z0-9_.+-]{1,90})(?:\s+\(\+(0x[0-9a-f]{1,12})\))?)rea"),
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &folder : folders) {
        const QFileInfo dirInfo(folder);
        if (!dirInfo.isDir() || dirInfo.isSymLink())
            continue;
        const auto reports = QDir(folder).entryInfoList(QStringList{"wdb*.tmp"}, QDir::Files | QDir::NoSymLinks, QDir::Time);
        int inspected = 0;
        for (const auto &report : reports) {
            if (++inspected > 12)
                break;
            QFile f(report.filePath());
            if (!f.open(QIODevice::ReadOnly))
                continue;
            const auto text = QString::fromUtf8(f.read(128 * 1024));
            const auto m = frameRe.match(text);
            if (!m.hasMatch())
                continue;
            const auto sym = m.captured(1);
            const auto mod = m.captured(2).toLower();
            const auto off = m.captured(3).toLower();
            if (!mod.isEmpty())
                failure["fault_module"] = mod;
            if (!sym.isEmpty())
                failure["fault_symbol"] = sym;
            if (!off.isEmpty())
                failure["fault_offset"] = off;
            if (mod == "ole32" && sym == "IDropTarget_Release") {
                failure["known_wine_bug"] = "ole32_idroptarget_release";
                failure["failure_owner"] = "wine_code";
            }
            return;
        }
    }
}

}
