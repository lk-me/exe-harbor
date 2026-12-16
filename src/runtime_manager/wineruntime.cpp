#include "wineruntime.h"
#include "loongarch_runtime.h"
#include "wineselfheal.h"
#include <QCoreApplication>
#include "network.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QSet>
#include <QSaveFile>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTemporaryFile>

namespace ExeHarbor {
namespace {

struct Runtime {
    QString directory;
    QString library;
    QString nativeArch;
    bool wow64 = false;
    bool supportsX64Pe = false;
};

Runtime activeRuntime;
QString runtimeError;
constexpr auto BundledWine = "/usr/lib/exeharbor/wine";

QString setting(const Paths &paths) { return paths.config + "/wine-runtime.json"; }

Runtime inspectRuntime(const QString &selection)
{
    if (selection.isEmpty())
        return {};
    const QFileInfo selected(selection);
    if (!selected.isAbsolute())
        throw Error(bi("请输入 Wine 安装目录或 bin/wine 的绝对路径。",
                       "Please enter an absolute path to a Wine directory or bin/wine."));
    const auto directory=selected.isFile() && selected.fileName()=="wine"
        ? QFileInfo(selected.absolutePath()+"/..").canonicalFilePath()
        : selected.isDir()?selected.canonicalFilePath():QString{};
    if (directory.isEmpty() || directory=="/")
        throw Error(bi("Wine 安装目录不存在。", "The Wine installation directory does not exist."));
    for (const auto *tool : {"wine","wineboot","wineserver"}) {
        const QFileInfo file(directory+"/bin/"+tool);
        if (!file.isFile() || !file.isExecutable() || !containedPath(file.canonicalFilePath(),directory))
            throw Error(bi("Wine 安装目录缺少可执行的 bin/%1。",
                           "The Wine installation directory is missing an executable bin/%1.").arg(QString::fromLatin1(tool)));
    }
    for (const QString &library : wineLibraryRelativeCandidates()) {
        const auto path = directory + QLatin1Char('/') + library;
        for (const QString &arch : wineNativeArchCandidates()) {
            const auto unixDir = path + QLatin1Char('/') + arch + QStringLiteral("-unix");
            const auto winDir = path + QLatin1Char('/') + arch + QStringLiteral("-windows");
            const auto native = QFileInfo(unixDir).canonicalFilePath();
            if (!native.isEmpty() && containedPath(native, path)
                    && QFileInfo(unixDir).isDir() && QFileInfo(winDir).isDir()) {
                const bool wow64 = QFileInfo(path + QStringLiteral("/i386-windows")).isDir()
                    && !QFileInfo(path + QStringLiteral("/i386-unix")).isDir();
                const auto tl = inspectTranslationLayer(directory, library, arch);
                const bool supportsX64Pe = tl[QStringLiteral("supports_x86_64")] == true;
                return {directory, library, arch, wow64, supportsX64Pe};
            }
        }
    }
    throw Error(bi("请选择包含 64 位 Wine 库的完整安装目录。",
                   "Please choose a complete Wine directory containing 64-bit Wine libraries."));
}

Runtime selectedRuntime(const QJsonObject &configuration)
{
    const auto directory=value(configuration,"directory");
    if (!directory.isEmpty())
        return inspectRuntime(directory);
    const QString bundled=bundledWineDirectory();
    if (configuration["system"]!=true && QFileInfo(bundled+QStringLiteral("/bin/wine")).isFile())
        return inspectRuntime(bundled);
    if (isLoongArchHost() && configuration["system"]!=true) {
        const bool explicitLoongEnv = !qEnvironmentVariable("EXEHARBOR_LOONGARCH_WINE").trimmed().isEmpty();
        if (explicitLoongEnv || QStandardPaths::findExecutable(QStringLiteral("wine")).isEmpty()) {
            for (const QString &discovered : discoverLoongArchWineRuntimes()) {
                try {
                    return inspectRuntime(discovered);
                } catch (const Error &) {
                }
            }
        }
    }
    return {};
}

QString detectVersion(const Runtime &runtime)
{
    const auto path=runtime.directory.isEmpty()?QStandardPaths::findExecutable("wine"):runtime.directory+"/bin/wine";
    if (path.isEmpty())
        throw Error(bi("未找到可用的 Wine 运行时。", "No usable Wine runtime was found."));
    const auto result=command(path,{"--version"},15000);
    const auto version=QString::fromUtf8(result.output).trimmed();
    if (result.exitCode!=0 || !version.startsWith("wine-") || version.contains('\n'))
        throw Error(bi("无法运行所选 Wine。%1", "Failed to execute the selected Wine. %1").arg(result.detail().left(600)));
    return version;
}

}

QString bundledWineDirectory()
{
    const QString overrideDir = qEnvironmentVariable("EXEHARBOR_BUNDLED_WINE").trimmed();
    if (!overrideDir.isEmpty() && QFileInfo(overrideDir).isAbsolute())
        return QDir::cleanPath(overrideDir);
    return QString::fromLatin1(BundledWine);
}

QJsonObject wineRuntimeStatus(const Paths &paths)
{
    const auto configuration=readObject(setting(paths));
    const QString selfHealBound=boundWineSelfHealRuntimeDirectory(paths);
    const bool lockedBySelfHeal=!selfHealBound.isEmpty();
    const auto custom=lockedBySelfHeal ? selfHealBound : value(configuration,"directory");
    const auto bundled=bundledWineDirectory();
    const bool bundledAvailable=QFileInfo(bundled+QStringLiteral("/bin/wine")).isFile();
    QJsonObject status{
        {"directory",custom},
        {"configured_directory",custom},
        {"bundled_directory",bundled},
        {"bundled_available",bundledAvailable},
        {"locked_by_self_heal",lockedBySelfHeal},
        {"available",false}
    };
    try {
        const auto runtime=lockedBySelfHeal ? inspectRuntime(selfHealBound) : selectedRuntime(configuration);
        const QString bundledCanon = QFileInfo(bundled).canonicalFilePath();
        const bool isBundled = !runtime.directory.isEmpty()
            && (runtime.directory == bundled || (!bundledCanon.isEmpty() && runtime.directory == bundledCanon));
        const QString resolvedArch = runtime.nativeArch.isEmpty() ? hostWineArch() : runtime.nativeArch;
        const bool resolvedX64Pe = runtime.directory.isEmpty() ? (resolvedArch == QLatin1String("x86_64")) : runtime.supportsX64Pe;
        status["directory"]=runtime.directory;
        status["source"]=lockedBySelfHeal ? QStringLiteral("self_heal_source")
            : !custom.isEmpty() ? QStringLiteral("custom")
            : runtime.directory.isEmpty() ? QStringLiteral("system")
            : isBundled ? QStringLiteral("bundled") : QStringLiteral("discovered_loongarch");
        status["executable"]=runtime.directory.isEmpty()?QStandardPaths::findExecutable("wine"):runtime.directory+"/bin/wine";
        status["version"]=detectVersion(runtime);
        status["wow64"]=runtime.wow64;
        status["native_arch"]=resolvedArch;
        status["supports_x86_64_pe"]=resolvedX64Pe;
        if (!runtime.directory.isEmpty())
            status["translation_layer"]=inspectTranslationLayer(runtime.directory, runtime.library, resolvedArch);
        status["available"]=true;
        const auto mono = cachedWineMono(status["version"].toString());
        status["wine_mono"] = mono;
        status["wine_mono_available"] = !mono.isEmpty();
    } catch (const Error &error) {
        status["message"]=QString::fromUtf8(error.what());
    }
    return status;
}

void useBundledWineRuntime(const Paths &paths)
{
    const QString selfHealBound=boundWineSelfHealRuntimeDirectory(paths);
    if (!selfHealBound.isEmpty())
        throw Error(bi("当前已启用 Wine 代码自修复并锁定为源码 Wine（%1），请先在「设置 → Wine 代码自修复」中关闭自修复后再切换回自带 Wine。",
                       "Wine source self-healing is enabled and locks runtime to source Wine (%1). Disable self-healing before switching back to bundled Wine.")
                        .arg(selfHealBound));
    const QString bundled=bundledWineDirectory();
    if (!QFileInfo(bundled+QStringLiteral("/bin/wine")).isFile())
        throw Error(bi("未检测到 ExeHarbor 安装包自带的 Wine 运行时（%1）。",
                       "Bundled ExeHarbor Wine runtime was not found (%1).").arg(bundled));
    const auto runtime=inspectRuntime(bundled);
    detectVersion(runtime);
    writeFile(setting(paths),compact(QJsonObject{{"directory",QString{}},{"system",false}}).toUtf8());
}

void saveWineRuntime(const Paths &paths, const QString &directory, bool system)
{
    const QString selfHealBound=boundWineSelfHealRuntimeDirectory(paths);
    const auto runtime=inspectRuntime(directory);
    if (!selfHealBound.isEmpty() && runtime.directory!=selfHealBound)
        throw Error(bi("当前已启用 Wine 代码自修复，Wine 运行时必须保持为源码对应的 Wine（%1）。如需更换，请先在「设置 → Wine 代码自修复」中更换源码或关闭自修复。",
                       "Wine source self-healing is enabled, so the Wine runtime is locked to the source Wine (%1). Change the source or disable self-healing first.")
                        .arg(selfHealBound));
    if (!runtime.directory.isEmpty())
        detectVersion(runtime);
    writeFile(setting(paths),compact(QJsonObject{{"directory",runtime.directory},{"system",system}}).toUtf8());
}

void loadWineRuntime(const Paths &paths)
{
    activeRuntime={};
    runtimeError.clear();
    try {
        const QString selfHealBound=boundWineSelfHealRuntimeDirectory(paths);
        if (!selfHealBound.isEmpty())
            activeRuntime=inspectRuntime(selfHealBound);
        else
            activeRuntime=selectedRuntime(readObject(setting(paths)));
    } catch (const Error &error) {
        runtimeError=QString::fromUtf8(error.what());
    }
}

void loadTrialWineRuntime()
{
    if (qEnvironmentVariable("EXEHARBOR_TRIAL_WINE")=="1")
        activeRuntime=inspectRuntime(QStringLiteral("/opt/exeharbor-wine"));
}

ScopedWineRuntimeOverride::ScopedWineRuntimeOverride(const QString &directory)
    : previousDirectory(activeRuntime.directory),
      previousLibrary(activeRuntime.library),
      previousNativeArch(activeRuntime.nativeArch),
      previousWow64(activeRuntime.wow64),
      previousSupportsX64Pe(activeRuntime.supportsX64Pe),
      previousError(runtimeError)
{
    const QString trimmed = directory.trimmed();
    if (trimmed.isEmpty())
        return;
    try {
        const auto inspected = inspectRuntime(trimmed);
        if (inspected.directory.isEmpty())
            return;
        activeRuntime = inspected;
        runtimeError.clear();
        applied = true;
    } catch (const Error &) {
        return;
    }
}

ScopedWineRuntimeOverride::~ScopedWineRuntimeOverride()
{
    if (!applied)
        return;
    activeRuntime.directory = previousDirectory;
    activeRuntime.library = previousLibrary;
    activeRuntime.nativeArch = previousNativeArch;
    activeRuntime.wow64 = previousWow64;
    activeRuntime.supportsX64Pe = previousSupportsX64Pe;
    runtimeError = previousError;
}

QString winePrefixArchitecture(const QString &prefix)
{
    if (!prefix.isEmpty()) {
        QFile registry(prefix + "/system.reg");
        if (registry.open(QIODevice::ReadOnly) && registry.peek(1024).split('\n').contains("#arch=win32"))
            return QStringLiteral("win32");
    }
    return QStringLiteral("win64");
}

QString wineRuntimeDirectory(const QString &prefix)
{
    if (!runtimeError.isEmpty())
        throw Error(runtimeError);
    return activeRuntime.wow64 && winePrefixArchitecture(prefix) == "win32" ? QString{} : activeRuntime.directory;
}

QString wineRuntimeLibrary() { return activeRuntime.library; }

QString wineRuntimeNativeArch()
{
    return activeRuntime.nativeArch.isEmpty() ? hostWineArch() : activeRuntime.nativeArch;
}

bool wineRuntimeSupportsX64Pe()
{
    if (!activeRuntime.directory.isEmpty())
        return activeRuntime.supportsX64Pe;
    return hostWineArch() == QLatin1String("x86_64");
}

bool wineRuntimeWow64(const QString &prefix) { return activeRuntime.wow64 && winePrefixArchitecture(prefix) == "win64"; }

QString wineTool(const QString &name, const QString &prefix)
{
    const auto directory=wineRuntimeDirectory(prefix);
    return directory.isEmpty()?name:directory+"/bin/"+name;
}

QString wineProofRuntimeIdentity(const QString &prefix)
{
    const auto machine = QSysInfo::machineUniqueId();
    const auto cpu = QSysInfo::currentCpuArchitecture();
    const auto root = wineRuntimeDirectory(prefix);
    const auto executable = root.isEmpty() ? QStandardPaths::findExecutable("wine") : root + "/bin/wine";
    const auto loader = QFileInfo(executable).canonicalFilePath();
    if (machine.isEmpty() || cpu.isEmpty() || !QFileInfo(loader).isFile())
        return {};

    QJsonObject runtime{{"host", digest(QByteArray("ExeHarbor proof host:") + machine)},
                        {"cpu", cpu}, {"build_cpu", QSysInfo::buildCpuArchitecture()}, {"loader", loader}, {"directory", root}};
    try {
        runtime["loader_sha256"] = sha256(loader);
        if (cpu != "x86_64" && cpu != "i386") {
            // A Wine version alone cannot identify the cross-ISA backend. Only fingerprint
            // translation modules in the selected Wine installation, not arbitrary PATH tools.
            if (root.isEmpty() || activeRuntime.library.isEmpty())
                return {};
            const auto library = root + '/' + activeRuntime.library;
            QJsonObject translators;
            const auto machineName = cpu == "loong64" ? QStringLiteral("loongarch64") : cpu;
            const auto platform = machineName + "-windows";
            for (const auto *module : {"wow64cpu.dll", "xtajit.dll", "xtajit64.dll"}) {
                const auto relative = platform + '/' + module;
                const QFileInfo candidate(library + '/' + relative);
                if (candidate.isFile() && containedPath(candidate.canonicalFilePath(), library))
                    translators[relative] = sha256(candidate.canonicalFilePath());
            }
            if (translators.isEmpty())
                return {};
            runtime["translation_modules"] = translators;
        }
    } catch (const Error &) {
        return {};
    }
    const auto environment = QProcessEnvironment::systemEnvironment();
    QJsonObject settings;
    for (const auto &key : environment.keys()) {
        if (key.startsWith("BOX64_") || key.startsWith("BOX86_") || key.startsWith("LATX_")
                || key == "WINEDLLOVERRIDES" || key == "WINEDLLPATH" || key == "WINELOADER" || key == "WINESERVER")
            settings[key] = environment.value(key);
    }
    runtime["settings"] = settings;
    return digest(runtime);
}

QString winetricksPath()
{
    auto usable = [](const QString &candidate) -> QString {
        const QFileInfo info(candidate);
        if (candidate.isEmpty() || !info.isFile() || !info.isExecutable())
            return {};
        return info.canonicalFilePath().isEmpty() ? info.absoluteFilePath() : info.canonicalFilePath();
    };
    if (const auto overridePath = usable(qEnvironmentVariable("EXE_MANAGER_WINETRICKS")); !overridePath.isEmpty())
        return overridePath;
#ifdef EXEHARBOR_BUNDLED_WINETRICKS
    if (const auto installed = usable(QStringLiteral(EXEHARBOR_BUNDLED_WINETRICKS)); !installed.isEmpty())
        return installed;
#endif
    const auto appDir = QCoreApplication::applicationDirPath();
    for (const auto &rel : {QStringLiteral("tools/winetricks"),
                            QStringLiteral("../tools/winetricks"),
                            QStringLiteral("../libexec/exeharbor/tools/winetricks"),
                            QStringLiteral("../lib/exeharbor/tools/winetricks"),
                            QStringLiteral("../../tools/winetricks")}) {
        if (const auto found = usable(QDir(appDir).filePath(rel)); !found.isEmpty())
            return found;
    }
    return usable(QStandardPaths::findExecutable(QStringLiteral("winetricks")));
}

static bool hasFontFiles(const QString &dir)
{
    const QFileInfo info(dir);
    if (dir.isEmpty() || !info.isDir())
        return false;
    const QStringList filters{QStringLiteral("*.ttf"), QStringLiteral("*.TTF"),
                              QStringLiteral("*.ttc"), QStringLiteral("*.TTC"),
                              QStringLiteral("*.otf"), QStringLiteral("*.OTF")};
    return !QDir(dir).entryList(filters, QDir::Files | QDir::Readable).isEmpty();
}

QString bundledFontsDirectory()
{
    auto usableDir = [](const QString &candidate) -> QString {
        const QFileInfo info(candidate);
        if (candidate.isEmpty() || !info.isDir())
            return {};
        const auto resolved = info.canonicalFilePath().isEmpty() ? info.absoluteFilePath() : info.canonicalFilePath();
        return hasFontFiles(resolved) ? resolved : QString{};
    };
    const auto envDirs = qEnvironmentVariable("EXE_MANAGER_FONTS_DIR").split(QDir::listSeparator(), QString::SkipEmptyParts);
    for (const auto &entry : envDirs) {
        if (const auto found = usableDir(entry); !found.isEmpty())
            return found;
    }
#ifdef EXEHARBOR_BUNDLED_FONTS
    if (const auto installed = usableDir(QStringLiteral(EXEHARBOR_BUNDLED_FONTS)); !installed.isEmpty())
        return installed;
#endif
    const auto appDir = QCoreApplication::applicationDirPath();
    for (const auto &rel : {QStringLiteral("fonts"),
                            QStringLiteral("../fonts"),
                            QStringLiteral("../../fonts"),
                            QStringLiteral("../share/exeharbor/fonts"),
                            QStringLiteral("../../share/exeharbor/fonts")}) {
        if (const auto found = usableDir(QDir(appDir).filePath(rel)); !found.isEmpty())
            return found;
    }
    return {};
}

QStringList collectSeedFontFiles()
{
    QStringList files;
    QSet<QString> seenNames;
    auto addFile = [&](const QString &path) {
        const QFileInfo info(path);
        if (!info.isFile() || !info.isReadable())
            return;
        const auto lower = info.fileName().toLower();
        if (!lower.endsWith(QLatin1String(".ttf")) && !lower.endsWith(QLatin1String(".ttc"))
                && !lower.endsWith(QLatin1String(".otf")))
            return;
        if (seenNames.contains(lower))
            return;
        seenNames.insert(lower);
        const auto canonical = info.canonicalFilePath();
        files.append(canonical.isEmpty() ? info.absoluteFilePath() : canonical);
    };
    auto addDir = [&](const QString &dir) {
        if (dir.isEmpty() || !QFileInfo(dir).isDir())
            return;
        const QStringList filters{QStringLiteral("*.ttf"), QStringLiteral("*.TTF"),
                                  QStringLiteral("*.ttc"), QStringLiteral("*.TTC"),
                                  QStringLiteral("*.otf"), QStringLiteral("*.OTF")};
        const auto entries = QDir(dir).entryInfoList(filters, QDir::Files | QDir::Readable, QDir::Name);
        for (const auto &entry : entries)
            addFile(entry.absoluteFilePath());
    };

    const auto envDirs = qEnvironmentVariable("EXE_MANAGER_FONTS_DIR").split(QDir::listSeparator(), QString::SkipEmptyParts);
    for (const auto &entry : envDirs)
        addDir(entry);
    if (const auto bundled = bundledFontsDirectory(); !bundled.isEmpty())
        addDir(bundled);

    // Core open-source CJK & metric-compatible printing fonts fallback from host system directories.
    // Skipped if EXE_MANAGER_FONTS_NO_SYSTEM=1 (used by isolated unit tests).
    if (qEnvironmentVariable("EXE_MANAGER_FONTS_NO_SYSTEM") != QLatin1String("1")) {
        static const char *const SystemFallbacks[] = {
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
            "/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc",
            "/usr/share/fonts/opentype/noto/NotoSerifCJK-Bold.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSerif-Italic.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSerif-BoldItalic.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        };
        for (const char *candidate : SystemFallbacks)
            addFile(QString::fromLatin1(candidate));
    }
    return files;
}

QString winetricksCache()
{
    const auto standard=QStandardPaths::writableLocation(QStandardPaths::GenericCacheLocation)+"/winetricks";
    const auto path=QFileInfo(qEnvironmentVariable("EXEHARBOR_RUNTIME_CACHE",standard)).canonicalFilePath();
    return !path.isEmpty() && path!=QDir::rootPath() && QFileInfo(path).isDir()?path:QString{};
}

static QString cachedWineAddon(const QString &filename,qint64 size,const QString &digest,const QString &bundledSubdir = {})
{
    QStringList candidates;
    const QByteArray overrideCache = qgetenv("EXEHARBOR_WINE_ADDON_CACHE");
    if (!overrideCache.isEmpty())
        candidates.append(QString::fromLocal8Bit(overrideCache) + '/' + filename);

    // Bundled add-ons shipped inside the Wine runtime (e.g. /usr/lib/exeharbor/wine/share/wine/mono/
    // or /opt/exeharbor-wine/share/wine/mono/ inside Bubblewrap) work offline on brand-new hosts.
    if (!bundledSubdir.isEmpty() && qEnvironmentVariable("EXEHARBOR_WINE_ADDON_NO_BUNDLED") != QLatin1String("1")) {
        if (!activeRuntime.directory.isEmpty())
            candidates.append(activeRuntime.directory + QStringLiteral("/share/wine/") + bundledSubdir + '/' + filename);
        const QString bundledPath = QLatin1String(BundledWine) + QStringLiteral("/share/wine/") + bundledSubdir + '/' + filename;
        if (!candidates.contains(bundledPath))
            candidates.append(bundledPath);
    }

    if (overrideCache.isEmpty()) {
        const auto standard = QStandardPaths::writableLocation(QStandardPaths::GenericCacheLocation) + QStringLiteral("/wine");
        candidates.append(standard + '/' + filename);
    }

    for (const auto &candidate : candidates) {
        const QFileInfo package(candidate);
        if (!package.isFile() || !package.isReadable() || package.isSymLink() || package.size()!=size)
            continue;
        try {
            if (sha256(package.filePath())==digest)
                return package.canonicalFilePath();
        } catch (const Error &) {
        }
    }
    return {};
}

QString cachedWineMono(const QString &wine)
{
    // The filename and digest are the add-on pins in each Wine release's appwiz.cpl.
    // Distro builds append a suffix, e.g. "wine-10.0 (Debian 10.0~repack-6)".
    const auto release=wine.section(' ',0,0);
    QString filename;
    qint64 size=0;
    QString digest;
    if (release=="wine-11.16" || release=="wine-11.23" || release.startsWith("wine-11.")) {
        filename="wine-mono-11.3.0-x86.msi";
        size=83348992;
        digest="df2dfc1665c2511882e7cabd56eafd0c0a3d94e5a7e86f969277f6c189d418d3";
    } else if (release=="wine-10.0") {
        filename="wine-mono-10.2.0-x86.msi";
        size=85497856;
        digest="4e1ed3f02e92d053133d03ddfbefcf6db4a4dc231a9aed3367b17117a88847d8";
    } else {
        return {};
    }
    return cachedWineAddon(filename,size,digest,QStringLiteral("mono"));
}

QStringList cachedWineGecko(const QString &wine)
{
    const auto release = wine.section(' ',0,0);
    if (release!="wine-11.16" && release!="wine-11.23" && !release.startsWith("wine-11.")) return {};
    QStringList files;
    const auto x86=cachedWineAddon("wine-gecko-2.47.4-x86.msi",55187968,
        "26cecc47706b091908f7f814bddb074c61beb8063318e9efc5a7f789857793d6",QStringLiteral("gecko"));
    const auto x64=cachedWineAddon("wine-gecko-2.47.4-x86_64.msi",53898752,
        "e590b7d988a32d6aa4cf1d8aa3aa3d33766fdd4cf4c89c2dcc2095ecb28d066f",QStringLiteral("gecko"));
    if (!x86.isEmpty()) files.append(x86);
    if (!x64.isEmpty()) files.append(x64);
    return files;
}

static bool cachedWinetricksFile(const QString &relative,const QString &checksum)
{
    const auto cache=winetricksCache();
    const QFileInfo package(cache+'/'+relative);
    if (cache.isEmpty() || !package.isFile() || !package.isReadable() || package.isSymLink()
            || !containedPath(package.canonicalFilePath(),cache)) return false;
    try { return sha256(package.filePath())==checksum; }
    catch (const Error &) { return false; }
}

bool cachedShaderCompiler47()
{
    return cachedWinetricksFile("d3dcompiler_47/d3dcompiler_47_32.dll",
        "2ad0d4987fc4624566b190e747c9d95038443956ed816abfd1e2d389b5ec0851")
        && cachedWinetricksFile("d3dcompiler_47/d3dcompiler_47.dll",
        "4432bbd1a390874f3f0a503d45cc48d346abc3a8c0213c289f4b615bf0ee84f3");
}

bool cachedDotnet40()
{
    return cachedWinetricksFile("dotnet40/dotNetFx40_Full_x86_x64.exe",
        "65e064258f2e418816b304f646ff9e87af101e4c9552ab064bb74d281c38659f");
}

QString cachedDotnetDesktop(int major, const QString &arch)
{
    if (major < 6 || major > 20)
        return {};
    const auto cache = winetricksCache();
    if (cache.isEmpty())
        return {};
    const QString subdir = cache + QStringLiteral("/dotnetdesktop%1").arg(major);
    const QFileInfo dirInfo(subdir);
    if (!dirInfo.isDir() || dirInfo.isSymLink() || !containedPath(dirInfo.canonicalFilePath(), cache))
        return {};
    const bool allowX64 = wineRuntimeSupportsX64Pe();
    const QString primary = (!allowX64 || arch == QLatin1String("x86"))
        ? QStringLiteral("x86") : QStringLiteral("x64");
    QStringList archOrder{primary};
    if (primary == QLatin1String("x86") && allowX64 && wineRuntimeWow64())
        archOrder.append(QStringLiteral("x64"));
    const QString prefix = QStringLiteral("windowsdesktop-runtime-%1.").arg(major);
    for (const auto &a : archOrder) {
        const QString suffix = QStringLiteral("-win-%1.exe").arg(a);
        QStringList matches;
        for (const auto &entry : QDir(subdir).entryInfoList(QDir::Files | QDir::Readable | QDir::NoSymLinks)) {
            const auto name = entry.fileName();
            if (name.startsWith(prefix, Qt::CaseInsensitive) && name.endsWith(suffix, Qt::CaseInsensitive)
                    && entry.size() > 10 * 1024 * 1024)
                matches.append(entry.canonicalFilePath());
        }
        matches.sort();
        if (!matches.isEmpty())
            return matches.last();
    }
    return {};
}

bool cachedConsolas()
{
    return cachedWinetricksFile("PowerPointViewer/PowerPointViewer.exe",
        "249473568eba7a1e4f95498acba594e0f42e6581add4dead70c1dfb908a09423");
}

bool cachedDotnet48()
{
    return cachedDotnet40() && cachedWinetricksFile("dotnet48/ndp48-x86-x64-allos-enu.exe",
        "95889d6de3f2070c07790ad6cf2000d33d9a1bdfc6a381725ab82ab1c314fd53");
}

const QJsonObject &offlineRuntimeCatalog()
{
    static const auto catalog=[] {
        auto entries=parseJson(readFile(":/exeharbor/offline-dotnet.json")).toObject();
        const auto components=parseJson(readFile(":/exeharbor/offline-components.json")).toObject();
        for (auto profile=components.begin();profile!=components.end();++profile)
            entries.insert(profile.key(),profile.value());
        return entries;
    }();
    return catalog;
}

bool hasOfflineDotnet(const QStringList &verbs)
{
    for (const auto &verb : verbs)
        if (verb.startsWith(QStringLiteral("dotnetdesktop"))
                || !offlineRuntimeCatalog().value(verb).toObject()["frameworks"].toArray().isEmpty())
            return true;
    return false;
}

QString installerCacheFor(const QString &installerSha, const QString &kind, const QString &arch)
{
    if (installerSha.isEmpty()) return {};
    const auto &catalog=offlineRuntimeCatalog();
    for (auto it=catalog.begin();it!=catalog.end();++it) {
        const auto entry=it.value().toObject();
        if (entry["kind"]==kind && entry["installer_sha256"]==installerSha
                && (arch.isEmpty() || entry["arch"]==arch || entry["compatible_prefix_arches"].toArray().contains(arch)))
            return it.key();
    }
    return {};
}

static QString offlineInstallerDirectory()
{
    const auto standard=QStandardPaths::writableLocation(QStandardPaths::GenericCacheLocation)
        +"/exe-manager/offline-installers";
    return qEnvironmentVariable("EXEHARBOR_OFFLINE_INSTALLERS",standard);
}

QString cachedOfflineRuntime(const QString &verb)
{
    const auto profile=offlineRuntimeCatalog().value(verb).toObject();
    if (profile.isEmpty())
        return {};
    const QFileInfo package(offlineInstallerDirectory()+'/'+value(profile,"filename"));
    const auto bytes=jsonInt(profile["bytes"]);
    if (!package.isFile() || !package.isReadable() || package.isSymLink()
            || (bytes>0 ? package.size()!=bytes || bytes>512*1024*1024 : package.size()>256*1024*1024))
        return {};
    QFile file(package.canonicalFilePath());
    QCryptographicHash hash(QCryptographicHash::Sha512);
    if (!file.open(QIODevice::ReadOnly) || !hash.addData(&file))
        return {};
    return hash.result().toHex()==value(profile,"sha512").toLatin1()?package.canonicalFilePath():QString{};
}

void prepareVendorPayload(const QString &key,const QString &installer)
{
    const auto profile=offlineRuntimeCatalog().value(key).toObject();
    if (profile["delivery"]!="vendor_full_installer" || profile["fetch_before_trial"]!=true || !cachedOfflineRuntime(key).isEmpty())
        return;
    const auto filename=value(profile,"filename");
    const auto directory=offlineInstallerDirectory();
    const auto bytes=jsonInt(profile["bytes"]);
    const QUrl source(value(profile,"source"));
    if (filename.isEmpty() || QFileInfo(filename).fileName()!=filename || bytes<=0 || bytes>512*1024*1024
            || !isSha(value(profile,"sha256")) || !source.isValid() || source.scheme()!="https" || source.host().isEmpty())
        throw Error(bi("厂商完整包的来源或摘要记录不完整。", "The vendor package source or digest metadata is incomplete."));
    const FileLock lock(directory+'/'+filename+".download.lock");
    if (!cachedOfflineRuntime(key).isEmpty()) return;
    const auto destination=directory+'/'+filename;
    const auto failure=[&](const QString &message) {
        return Error(message,1,{{"reason","installer_payload_unavailable"},{"installer_payload_filename",filename}});
    };
    const auto sibling=QFileInfo(installer).absoluteDir().filePath(filename);
    QFile local(sibling);
    QTemporaryFile download(destination+".XXXXXX");
    QIODevice *content=&local;
    if (QFileInfo(sibling).isSymLink() || !local.open(QIODevice::ReadOnly) || local.size()!=bytes) {
        if (!download.open()) throw failure(bi("无法创建完整安装包的下载文件。", "Failed to create download file for the vendor package."));
        try {
            const auto response=http(source,"GET",{}, {},300000,bytes,&download);
            if (response.status!=200 || !download.flush() || download.size()!=bytes || !download.seek(0))
                throw Error(bi("厂商返回的文件长度不符。", "The vendor download length did not match."));
        } catch (const Error &) {
            throw failure(bi("未能从厂商下载 %1。也可以将正确版本的完整包放到引导器所在目录后重试。",
                             "Failed to download %1 from the vendor. You may also place the matching full package next to the bootstrapper and retry.").arg(filename));
        }
        content=&download;
    }
    QSaveFile cache(destination);
    if (!cache.open(QIODevice::WriteOnly)) throw failure(bi("无法写入安装包缓存。", "Failed to write package cache."));
    cache.setPermissions(QFile::ReadOwner|QFile::WriteOwner);
    QCryptographicHash sha256(QCryptographicHash::Sha256),sha512(QCryptographicHash::Sha512);
    qint64 received=0;
    while (!content->atEnd()) {
        taskCancellationPoint();
        const auto chunk=content->read(1024*1024);
        if (chunk.isEmpty() || (received+=chunk.size())>bytes || cache.write(chunk)!=chunk.size())
            throw failure(bi("无法完整读取厂商安装包。", "Failed to read the complete vendor package."));
        sha256.addData(chunk);
        sha512.addData(chunk);
    }
    if (received!=bytes || sha256.result().toHex()!=value(profile,"sha256").toLatin1()
            || sha512.result().toHex()!=value(profile,"sha512").toLatin1() || !cache.commit())
        throw failure(bi("完整安装包 %1 未通过厂商摘要校验。请换用与引导器对应的版本。",
                         "Full package %1 failed vendor digest verification. Provide the version matching this bootstrapper.").arg(filename));
}

}
