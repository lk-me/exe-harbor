#include "analysis_internal.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>

namespace ExeHarbor {

const QJsonObject &installerProfiles()
{
    static const auto profiles=parseJson(readFile(":/exeharbor/installer-profiles.json")).toObject();
    return profiles;
}

bool installBuilderMarkers(const QString &blob)
{
    return blob.contains("bitrock-lzma-") && blob.contains("::bitrock::sha2::");
}

QString installerType(const QString &suffix, const QString &blob)
{
    if (suffix == "msi")
        return "msi";
    if (installBuilderMarkers(blob))
        return "installbuilder";
    if (blob.contains("<description>sse sfx</description>") && blob.contains("ssesetup.com"))
        return "sse-setup";
    if (blob.contains("wextract.exe") && blob.contains("win32 cabinet self-extractor"))
        return "iexpress";
    if (blob.contains("idc_eulacheck") && blob.contains("/extract:") && blob.contains("/quiet"))
        return "cabinet-setup";
    if (blob.contains("inno setup") || blob.contains("innosetup"))
        return blob.contains("visual studio code") ? QStringLiteral("inno-vscode") : QStringLiteral("inno");
    static const QRegularExpression nsisToken(R"((?<![a-z0-9])nsis(?![a-z0-9]))");
    if (blob.contains("nullsoft") || nsisToken.match(blob).hasMatch())
        return "nsis";
    if (blob.contains(";!@install@!utf-8!") && blob.contains("runprogram=\"setup")
            && (blob.contains("title=\"mozilla firefox") || blob.contains("title=\"mozilla thunderbird")
                || blob.contains("title=\"firefox")))
        return "mozilla-sfx";
    if (blob.contains(";!@install@!utf-8!")
            && (blob.contains("runprogram=\"") || blob.contains("executefile=\"")))
        return "sfx-wrapper";
    if (blob.contains("rar!\x1a\x07") && blob.contains("winrar")
            && (blob.contains("winrar.exe") || blob.contains("uninstall.exe") || blob.contains("rarreg")))
        return "winrar-sfx";
    if (blob.contains("autohotkey") && blob.contains("/silent") && blob.contains("install.ahk"))
        return "autohotkey-setup";
    if (blob.contains("bandizip") && blob.contains("bandisoft") && !blob.contains("inno setup"))
        return "bandizip-setup";
    if (blob.contains("sumatrapdf") && blob.contains("-install") && blob.contains("-with-filter"))
        return "sumatrapdf-installer";
    const QList<QPair<QStringList, QString>> types = {
        {{"installshield"},"installshield"}, {{"wixbundle","wix toolset"},"wix"},
        {{"squirrel"},"squirrel"}, {{"pyinstaller"},"pyinstaller"},
        {{"7-zip sfx","7z sfx"},"7z-sfx"},
    };
    for (const auto &type : types)
        for (const auto &marker : type.first)
            if (blob.contains(marker))
                return type.second;
    return "none";
}

QString framework(bool clr, const QStringList &imports, const QString &blob,
                  QJsonArray &deps, QJsonArray &notes)
{
    if (clr || imports.contains("mscoree.dll")) {
        if (blob.contains("hostfxr.dll") || blob.contains("hostpolicy.dll") || blob.contains(".net core")) {
            notes.append(QStringLiteral("检测到 .NET Core/5+ 宿主，通常随程序分发。"));
            return ".NET Core/5+";
        }
        const auto match = QRegularExpression("\\.net framework ([0-9.]+)").match(blob);
        deps.append(dependency("dotnet48", "winetricks", "dotnet48", "CLR/mscoree", "runtime", true));
        return ".NET Framework " + (match.hasMatch() ? match.captured(1) : QStringLiteral("4.x"));
    }
    if ((imports.contains("libegl.dll") && imports.contains("libglesv2.dll"))
            || blob.contains("app.asar") || blob.contains("electron"))
        return "Electron/CEF";
    if (imports.contains("qt5core.dll") || imports.contains("qt6core.dll"))
        return imports.contains("qt5core.dll") ? "Qt5" : "Qt6";
    if (imports.contains("unityplayer.dll") || blob.contains("unityplayer.dll"))
        return "Unity";
    if (imports.contains("jvm.dll"))
        return "Java";
    if (imports.contains("msvbvm60.dll"))
        return "VB6";
    for (const auto &name : imports)
        if (name.startsWith("borlndmm") || name.startsWith("rtl"))
            return "Delphi/C++Builder";
    if (imports.contains("mfc140.dll") || imports.contains("mfc120.dll") || imports.contains("mfc100.dll"))
        return "MFC/C++";
    return "Win32/C++";
}

QString silentArguments(const QString &installer, const QString &sha256)
{
    if (installer=="manifest-exe") {
        return value(installerProfiles().value(sha256).toObject(),"silent");
    }
    return QHash<QString,QString>{{"installbuilder","--mode unattended --unattendedmodeui none"},{"nsis","/S"},{"iexpress","/Q"},{"cabinet-setup","/quiet"},{"sse-setup","/SILENT"},{"7zip","/S"},{"mozilla-sfx","/S"},{"winrar-sfx","/S"},{"autohotkey-setup","/silent"},{"bandizip-setup","/S"},{"sumatrapdf-installer","-install -s"},{"inno","/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"},{"inno-vscode","/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /CURRENTUSER /MERGETASKS=!runcode"},
        {"installshield","/s /v\"/qn\""},{"msi","/qn /norestart"},{"wix","/quiet"},{"squirrel","--silent"},{"portable-python-sfx","-y"},{"office-c2r","/configure"}}
        .value(installer);
}

QJsonObject reviewedManagedInstaller(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_managed_installer"].toObject();
}

QJsonObject reviewedStartupData(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_startup_data"].toObject();
}

QJsonObject reviewedStartupGuide(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_startup_guide"].toObject();
}

QJsonObject reviewedVisualWizard(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["reviewed_visual_wizard"].toObject();
}

QJsonObject cabinetTool(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["cabinet_tool"].toObject();
}

QJsonObject embeddedInstaller(const QString &sha256, const QString &arch)
{
    return installerProfiles().value(sha256).toObject()["embedded_installers"].toObject()[arch].toObject();
}

QJsonObject bundledRuntimeFile(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["runtime_file"].toObject();
}

QString installerUserLog(const QString &digest)
{
    return value(installerProfiles().value(digest).toObject(),"installer_user_log");
}

QString reviewedObsDirectory(const QString &digest)
{
    return value(installerProfiles().value(digest).toObject(),"inno_obs_directory");
}

QJsonObject vulkanContract(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["vulkan_runtime"].toObject();
}

QJsonObject bundledComponentMsi(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["component_msi"].toObject();
}

QString installerLogFamily(const QString &installer, const QString &sha256)
{
    const auto family = installer == "manifest-exe"
        ? value(installerProfiles().value(sha256).toObject(), "log_family")
        : installer;
    if (family == "wix" || family == "inno" || family == "inno-vscode" || family == "installshield" || (family == "msi" && installer == "msi"))
        return family == "inno-vscode" ? QStringLiteral("inno") : family;
    return {};
}

QString installerTargetArchitecture(const QString &sha256,const QString &bootstrapArch)
{
    const auto profile=installerProfiles().value(sha256).toObject();
    if (bootstrapArch=="x86" && profile["payload_architecture"]=="x64" && !value(profile,"silent").isEmpty())
        return QStringLiteral("x64");
    return bootstrapArch;
}

QString installerWindowsVersion(const QString &sha256, const QString &arch)
{
    const auto configured=windowsVersion(arch);
    const auto minimum=value(installerProfiles().value(sha256).toObject(),"minimum_windows");
    return configured=="win7" && minimum=="win10"?minimum:configured;
}

bool installerRequiresStartupLogin(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["startup_requires_login"]==true;
}

QJsonObject installerApplicationWindows(const QString &sha256)
{
    const auto profile=installerProfiles().value(sha256).toObject()["application_windows"].toObject();
    static const QRegularExpression name(R"(\A[A-Za-z0-9][A-Za-z0-9 _.-]{0,100}\.exe\z)",
                                         QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression digestPattern(R"(\A[0-9a-f]{64}\z)");
    if (profile["version"]!="winxp" || !name.match(value(profile,"entry")).hasMatch()
            || !digestPattern.match(value(profile,"entry_sha256")).hasMatch())
        return {};
    return profile;
}

QJsonObject nativeMessagingContract(const QString &sha256)
{
    return installerProfiles().value(sha256).toObject()["native_messaging"].toObject();
}

QJsonObject nativeWindowsHostRequirement(const QString &sha256)
{
    const auto operation=value(installerProfiles().value(sha256).toObject(),"native_windows_operation");
    QString message;
    if (operation=="windows_feature_upgrade")
        message=QStringLiteral("此安装包执行 Windows 功能更新，需要原生 Windows 系统。");
    else if (operation=="windows_subsystem_for_linux")
        message=QStringLiteral("此程序需要 Windows 的 WSL 和已注册的 Linux 发行版。");
    if (message.isEmpty())
        return {};
    return {{"reason","native_windows_host_required"},{"failure_owner","external_host"},
            {"native_windows_operation",operation},{"sha256",sha256},
            {"message",message}};
}

QString installerFrameworkPrerequisite(const QString &sha256)
{
    return value(installerProfiles().value(sha256).toObject(),"framework_prerequisite");
}

QStringList installerArguments(const QJsonObject &plan)
{
    if (plan["installer"]=="manifest-exe")
        return splitCommandLine(silentArguments("manifest-exe",value(plan,"sha256")));
    return value(plan, "silent_args").split(' ', QString::SkipEmptyParts);
}

} // namespace ExeHarbor
