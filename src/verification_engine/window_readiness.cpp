#include "readiness_internal.h"
#include "analysis.h"
#include "pluginhost.h"
#include "wineruntime.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QUrl>
#include <QXmlStreamReader>
#include <algorithm>

namespace ExeHarbor {

QString windowProbePath(const QString &arch)
{
    const QString requested = (arch == QLatin1String("x64") && !wineRuntimeSupportsX64Pe())
        ? QStringLiteral("x86") : arch;
    const auto file=QStringLiteral("window-probe-%1.exe").arg(requested);
    const QDir directory(QCoreApplication::applicationDirPath());
    for (const auto &base : {"probes","../probes","../../probes","../libexec/exeharbor/probes"}) {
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
QString startupText(const QByteArray &bytes)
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

} // namespace ExeHarbor
