#include "wineselfheal_internal.h"
#include "i18n.h"
#include "loongarch_runtime.h"
#include "wineruntime.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QSysInfo>
#include <QThread>
#include <QUrl>

namespace ExeHarbor {

QString configFilePath(const Paths &paths)
{
    return paths.config + QStringLiteral("/wine-self-heal.json");
}

QString patchesDirectory(const Paths &paths)
{
    return paths.root + QStringLiteral("/patches");
}

QString overlaysDirectory(const Paths &paths)
{
    return paths.root + QStringLiteral("/wine-overlays");
}

QString defaultRemoteCacheDir(const Paths &paths)
{
    return paths.cache + QStringLiteral("/wine-source-cache");
}

QString defaultBuildRootDir(const Paths &paths)
{
    return paths.cache + QStringLiteral("/wine-self-heal/build");
}

QString defaultMirrorRootDir(const Paths &paths)
{
    return paths.cache + QStringLiteral("/wine-self-heal/mirror");
}

QString defaultSourceRuntimeRootDir(const Paths &paths)
{
    return paths.cache + QStringLiteral("/wine-self-heal/runtime");
}

QString defaultSourceRuntimeDir(const Paths &paths, const QString &sourceCanon)
{
    return defaultSourceRuntimeRootDir(paths) + QLatin1Char('/') + digest(sourceCanon.toUtf8()).left(16);
}

QString parseBuildDirPrefix(const QString &buildDir)
{
    const QString makefile = buildDir + QStringLiteral("/Makefile");
    if (!QFileInfo(makefile).isFile())
        return {};
    QFile file(makefile);
    if (!file.open(QIODevice::ReadOnly))
        return {};
    static const QRegularExpression re(QStringLiteral("^prefix\\s*=\\s*(.+)$"));
    int lines = 0;
    while (!file.atEnd() && lines++ < 140) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        const auto m = re.match(line);
        if (m.hasMatch()) {
            const QString raw = m.captured(1).trimmed();
            if (raw.isEmpty() || raw.contains(QLatin1Char('$')))
                return {};
            const QFileInfo resolved(raw);
            return resolved.isAbsolute() && resolved.isDir() ? resolved.canonicalFilePath() : QString{};
        }
    }
    return {};
}

QString probeWineRuntimeVersion(const QString &runtimeDir)
{
    const QString trimmed = runtimeDir.trimmed();
    if (trimmed.isEmpty())
        return {};
    const QFileInfo dirInfo(trimmed);
    if (!dirInfo.isAbsolute() || !dirInfo.isDir())
        return {};
    const QString canon = dirInfo.canonicalFilePath();
    if (canon.isEmpty() || canon == QLatin1String("/"))
        return {};
    for (const auto *tool : {"wine", "wineboot", "wineserver"}) {
        const QFileInfo f(canon + QStringLiteral("/bin/") + QLatin1String(tool));
        if (!f.isFile() || !f.isExecutable() || !containedPath(f.canonicalFilePath(), canon))
            return {};
    }
    bool hasLibs = false;
    for (const QString &lib : wineLibraryRelativeCandidates()) {
        const QString libPath = canon + QLatin1Char('/') + lib;
        for (const QString &arch : wineNativeArchCandidates()) {
            if (QFileInfo(libPath + QLatin1Char('/') + arch + QStringLiteral("-unix")).isDir()
                    && QFileInfo(libPath + QLatin1Char('/') + arch + QStringLiteral("-windows")).isDir()) {
                hasLibs = true;
                break;
            }
        }
        if (hasLibs)
            break;
    }
    if (!hasLibs)
        return {};
    const auto res = command(canon + QStringLiteral("/bin/wine"), {QStringLiteral("--version")}, 10000);
    const QString ver = QString::fromUtf8(res.output).trimmed();
    if (res.exitCode != 0 || !ver.startsWith(QStringLiteral("wine-")) || ver.contains(QLatin1Char('\n')))
        return {};
    return ver;
}

int defaultBuildJobs()
{
    const int cores = QThread::idealThreadCount();
    if (cores <= 0)
        return 4;
    return qBound(1, cores / 2 > 0 ? cores / 2 : 1, 8);
}

QJsonObject defaultSelfHealConfig(const Paths &paths)
{
    return QJsonObject{
        {QStringLiteral("enabled"), false},
        {QStringLiteral("source_mode"), QStringLiteral("local")},
        {QStringLiteral("source_dir"), QString{}},
        {QStringLiteral("remote_url"), QString{}},
        {QStringLiteral("remote_ref"), QString{}},
        {QStringLiteral("remote_cache_dir"), defaultRemoteCacheDir(paths)},
        {QStringLiteral("build_dir"), QString{}},
        {QStringLiteral("source_runtime_dir"), QString{}},
        {QStringLiteral("max_iterations"), 4},
        {QStringLiteral("build_jobs"), defaultBuildJobs()},
    };
}

bool isValidRemoteSourceUrl(const QString &urlText)
{
    const QString trimmed = urlText.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 1024 || trimmed.startsWith('-'))
        return false;
    for (QChar ch : trimmed) {
        if (ch.isSpace() || !ch.isPrint())
            return false;
    }
    const QUrl url(trimmed);
    if (!url.isValid())
        return false;
    const QString scheme = url.scheme().toLower();
    return (scheme == QLatin1String("https") || scheme == QLatin1String("http")
            || scheme == QLatin1String("git") || scheme == QLatin1String("ssh"))
        && !url.host().isEmpty();
}

bool isValidGitRef(const QString &ref)
{
    if (ref.isEmpty())
        return true;
    if (ref.size() > 128 || ref.startsWith('-') || ref.contains(QStringLiteral("..")))
        return false;
    static const QRegularExpression validRef(QStringLiteral("\\A[A-Za-z0-9._/+\\-]+\\z"));
    return validRef.match(ref).hasMatch();
}

QString resolvedSourceDirFromConfig(const Paths &paths, const QJsonObject &config)
{
    const QString mode = value(config, "source_mode");
    if (mode == QLatin1String("remote")) {
        const QString remoteUrl = value(config, "remote_url").trimmed();
        if (remoteUrl.isEmpty())
            return {};
        const QString cacheBase = value(config, "remote_cache_dir").trimmed().isEmpty()
            ? defaultRemoteCacheDir(paths)
            : absolutePath(value(config, "remote_cache_dir").trimmed());
        const QString key = digest(remoteUrl.toUtf8() + "|" + value(config, "remote_ref").toUtf8()).left(16);
        const QString candidate = cacheBase + QLatin1Char('/') + key;
        if (QFileInfo(candidate + QStringLiteral("/configure")).isFile())
            return QFileInfo(candidate).canonicalFilePath();
        // Also check one level deeper if extracted tarball produced wine-11.23/
        const QDir dir(candidate);
        if (dir.exists()) {
            for (const QFileInfo &sub : dir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                if (QFileInfo(sub.filePath() + QStringLiteral("/configure")).isFile())
                    return sub.canonicalFilePath();
            }
        }
        return {};
    }
    const QString local = value(config, "source_dir").trimmed();
    return local.isEmpty() ? QString{} : QFileInfo(local).canonicalFilePath();
}

QJsonObject inspectToolchain()
{
    const bool loongHost = isLoongArchHost();
    const QJsonObject loongTc = loongHost ? detectLoongArchToolchain() : QJsonObject{};
    const QString depsRoot = value(loongTc, "deps_root");
    const QProcessEnvironment probeEnv = loongHost
        ? loongArchBuildEnvironment(loongTc) : QProcessEnvironment::systemEnvironment();
    auto findHostTool = [&](const QString &name) -> QString {
        const QString sys = QStandardPaths::findExecutable(name);
        if (!sys.isEmpty())
            return sys;
        if (!depsRoot.isEmpty()) {
            const QFileInfo cand(depsRoot + QStringLiteral("/usr/bin/") + name);
            if (cand.isFile() && cand.isExecutable())
                return cand.canonicalFilePath();
        }
        return {};
    };
    const QString makeBin = findHostTool(QStringLiteral("make"));
    const QString gccBin = findHostTool(QStringLiteral("gcc"));
    const QString gitBin = findHostTool(QStringLiteral("git"));
    const QString flex = findHostTool(QStringLiteral("flex"));
    const QString bison = findHostTool(QStringLiteral("bison"));
    const QString pkgConfig = findHostTool(QStringLiteral("pkg-config"));
    const QString mingw64 = loongHost
        ? value(loongTc, "loongarch_pe_cc")
        : QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-gcc"));
    const QString mingw32 = loongHost
        ? value(loongTc, "i386_pe_cc")
        : QStandardPaths::findExecutable(QStringLiteral("i686-w64-mingw32-gcc"));
    const QString ccache = findHostTool(QStringLiteral("ccache"));
    const QString pkexec = QStandardPaths::findExecutable(QStringLiteral("pkexec"));
    const QString aptGet = QStandardPaths::findExecutable(QStringLiteral("apt-get"));
    const QString objdump = loongHost
        ? value(loongTc, "objdump")
        : (!QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump")).isEmpty()
            ? QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump"))
            : QStandardPaths::findExecutable(QStringLiteral("objdump")));

    QSet<QString> simulatedMissing;
    const QString simEnv = qEnvironmentVariable("EXEHARBOR_TEST_MISSING_BUILD_PKGS").trimmed();
    if (!simEnv.isEmpty()) {
        for (const QString &tok : simEnv.split(QLatin1Char(','), QString::SkipEmptyParts))
            simulatedMissing.insert(tok.trimmed());
    }

    QStringList missingTools;
    QStringList missingDevLibs;
    QStringList missingPackages;
    auto addPackage = [&](const QString &pkg) {
        if (!pkg.isEmpty() && !missingPackages.contains(pkg))
            missingPackages.append(pkg);
    };
    auto checkTool = [&](const QString &label, const QString &foundPath, const QString &debPkg) {
        if (foundPath.isEmpty() || simulatedMissing.contains(label) || (!debPkg.isEmpty() && simulatedMissing.contains(debPkg))) {
            missingTools.append(label);
            addPackage(debPkg);
        }
    };
    checkTool(QStringLiteral("make"), makeBin, QStringLiteral("make"));
    checkTool(QStringLiteral("gcc"), gccBin, QStringLiteral("gcc"));
    checkTool(QStringLiteral("git"), gitBin, QStringLiteral("git"));
    checkTool(QStringLiteral("flex"), flex, QStringLiteral("flex"));
    checkTool(QStringLiteral("bison"), bison, QStringLiteral("bison"));
    checkTool(QStringLiteral("pkg-config"), pkgConfig, QStringLiteral("pkg-config"));
    if (loongHost) {
        checkTool(QStringLiteral("loongarch64-w64-mingw32-clang"), mingw64, QString{});
        checkTool(QStringLiteral("i386-pe-cc"), mingw32, QString{});
    } else {
        checkTool(QStringLiteral("x86_64-w64-mingw32-gcc"), mingw64, QStringLiteral("gcc-mingw-w64-x86-64"));
        checkTool(QStringLiteral("i686-w64-mingw32-gcc"), mingw32, QStringLiteral("gcc-mingw-w64-i686"));
    }

    struct DevLibCheck {
        const char *pcModule;
        const char *headerPath;
        const char *debPackage;
    };
    static const DevLibCheck DevLibs[] = {
        {"freetype2",  "/usr/include/freetype2/ft2build.h",      "libfreetype-dev"},
        {"fontconfig", "/usr/include/fontconfig/fontconfig.h",   "libfontconfig-dev"},
        {"x11",        "/usr/include/X11/Xlib.h",                "libx11-dev"},
        {"xext",       "/usr/include/X11/extensions/Xext.h",     "libxext-dev"},
        {"xrender",    "/usr/include/X11/extensions/Xrender.h",  "libxrender-dev"},
        {"xrandr",     "/usr/include/X11/extensions/Xrandr.h",   "libxrandr-dev"},
        {"gnutls",     "/usr/include/gnutls/gnutls.h",           "libgnutls28-dev"},
        {"gl",         "/usr/include/GL/gl.h",                   "libgl-dev"},
    };
    for (const auto &lib : DevLibs) {
        const QString pkg = QString::fromLatin1(lib.debPackage);
        const QString mod = QString::fromLatin1(lib.pcModule);
        bool present = false;
        if (!simulatedMissing.contains(pkg) && !simulatedMissing.contains(mod)) {
            if (!pkgConfig.isEmpty()) {
                const auto res = command(pkgConfig, {QStringLiteral("--exists"), mod}, 3000, probeEnv);
                present = (res.exitCode == 0);
            }
            if (!present) {
                const QString hdr = QString::fromLatin1(lib.headerPath);
                present = QFileInfo(hdr).isFile()
                    || (!depsRoot.isEmpty() && QFileInfo(depsRoot + hdr).isFile());
            }
        }
        if (!present) {
            missingDevLibs.append(pkg);
            addPackage(pkg);
        }
    }

    QStringList missing = missingTools;
    for (const QString &d : missingDevLibs)
        if (!missing.contains(d))
            missing.append(d);

    const QString installCommand = missingPackages.isEmpty()
        ? QString{}
        : QStringLiteral("sudo apt-get update && sudo apt-get install -y %1").arg(missingPackages.join(QLatin1Char(' ')));

    QJsonObject result{
        {QStringLiteral("host_arch"), hostWineArch()},
        {QStringLiteral("ready"), missing.isEmpty()},
        {QStringLiteral("missing"), jsonArray(missing)},
        {QStringLiteral("missing_tools"), jsonArray(missingTools)},
        {QStringLiteral("missing_dev_libs"), jsonArray(missingDevLibs)},
        {QStringLiteral("missing_packages"), jsonArray(missingPackages)},
        {QStringLiteral("install_command"), installCommand},
        {QStringLiteral("can_pkexec_install"), !pkexec.isEmpty() && !aptGet.isEmpty()},
        {QStringLiteral("make"), makeBin},
        {QStringLiteral("gcc"), gccBin},
        {QStringLiteral("git"), gitBin},
        {QStringLiteral("flex"), flex},
        {QStringLiteral("bison"), bison},
        {QStringLiteral("pkg_config"), pkgConfig},
        {QStringLiteral("mingw64"), mingw64},
        {QStringLiteral("mingw32"), mingw32},
        {QStringLiteral("ccache"), ccache},
        {QStringLiteral("objdump"), objdump},
    };
    if (loongHost)
        result[QStringLiteral("loongarch_toolchain")] = loongTc;
    return result;
}


QJsonObject loadWineSelfHealConfig(const Paths &paths)
{
    auto merged = defaultSelfHealConfig(paths);
    const auto stored = readObject(configFilePath(paths));
    for (auto it = stored.begin(); it != stored.end(); ++it)
        merged.insert(it.key(), it.value());
    const QString mode = value(merged, "source_mode");
    if (mode != QLatin1String("local") && mode != QLatin1String("remote"))
        merged[QStringLiteral("source_mode")] = QStringLiteral("local");
    merged[QStringLiteral("enabled")] = merged[QStringLiteral("enabled")].toBool(false);
    merged[QStringLiteral("max_iterations")] = qBound(MinIterations, merged[QStringLiteral("max_iterations")].toInt(4), MaxIterations);
    merged[QStringLiteral("build_jobs")] = qBound(1, merged[QStringLiteral("build_jobs")].toInt(defaultBuildJobs()), 16);
    if (value(merged, "remote_cache_dir").trimmed().isEmpty())
        merged[QStringLiteral("remote_cache_dir")] = defaultRemoteCacheDir(paths);
    return merged;
}

QJsonObject inspectWineSourceTree(const QString &sourceDir)
{
    QJsonObject result{
        {QStringLiteral("valid"), false},
        {QStringLiteral("path"), sourceDir.trimmed()},
        {QStringLiteral("canonical_path"), QString{}},
        {QStringLiteral("version"), QString{}},
        {QStringLiteral("is_git"), false},
        {QStringLiteral("git_head"), QString{}},
        {QStringLiteral("message"), QString{}},
    };
    const QString trimmed = sourceDir.trimmed();
    if (trimmed.isEmpty()) {
        result[QStringLiteral("message")] = bi("尚未配置 Wine 源码目录。", "Wine source directory is not configured.");
        return result;
    }
    const QFileInfo dirInfo(trimmed);
    if (!dirInfo.exists() || !dirInfo.isDir()) {
        result[QStringLiteral("message")] = bi("Wine 源码目录不存在：%1", "Wine source directory does not exist: %1").arg(trimmed);
        return result;
    }
    const QString canon = dirInfo.canonicalFilePath();
    result[QStringLiteral("canonical_path")] = canon;
    const bool hasConfigure = QFileInfo(canon + QStringLiteral("/configure")).isFile();
    const bool hasDlls = QFileInfo(canon + QStringLiteral("/dlls")).isDir();
    const bool hasCore = QFileInfo(canon + QStringLiteral("/loader")).isDir() || QFileInfo(canon + QStringLiteral("/server")).isDir();
    if (!hasConfigure || !hasDlls || !hasCore) {
        result[QStringLiteral("message")] = bi("所选目录不是有效的 Wine 源码树（缺少 configure、dlls 或 server/loader 目录）。",
                                               "Selected directory is not a valid Wine source tree (missing configure, dlls, or server/loader).");
        return result;
    }
    const QString versionFile = canon + QStringLiteral("/VERSION");
    if (QFileInfo(versionFile).isFile()) {
        const QString raw = QString::fromUtf8(readFile(versionFile, 1024)).trimmed();
        result[QStringLiteral("version")] = raw;
    }
    const bool isGit = QFileInfo(canon + QStringLiteral("/.git")).exists();
    result[QStringLiteral("is_git")] = isGit;
    if (isGit) {
        const auto headRes = command(QStringLiteral("git"), {QStringLiteral("-C"), canon, QStringLiteral("rev-parse"), QStringLiteral("--short"), QStringLiteral("HEAD")}, 5000);
        if (headRes.exitCode == 0)
            result[QStringLiteral("git_head")] = QString::fromUtf8(headRes.output).trimmed();
    }
    result[QStringLiteral("valid")] = true;
    result[QStringLiteral("message")] = bi("已识别有效 Wine 源码树（%1）。", "Valid Wine source tree detected (%1).")
        .arg(value(result, "version").isEmpty() ? QStringLiteral("Wine") : value(result, "version"));
    return result;
}

QString parseWineMajorMinor(const QString &versionText)
{
    static const QRegularExpression re(QStringLiteral("\\b(\\d+\\.\\d+)\\b"));
    const auto m = re.match(versionText);
    return m.hasMatch() ? m.captured(1) : QString{};
}

bool wineVersionsMatch(const QString &a, const QString &b)
{
    const QString ma = parseWineMajorMinor(a);
    const QString mb = parseWineMajorMinor(b);
    return !ma.isEmpty() && !mb.isEmpty() && ma == mb;
}

QJsonObject inspectWineBuildEnvironment()
{
    return inspectToolchain();
}

QString resolveSourceBaselineRuntime(const Paths &paths, const QJsonObject &config,
                                     const QString &sourceCanon, const QString &sourceVersion,
                                     QString *detectedVersionOut)
{
    if (detectedVersionOut)
        detectedVersionOut->clear();
    if (sourceCanon.isEmpty())
        return {};
    QStringList candidates;
    auto addCand = [&](const QString &raw) {
        const QString trimmed = raw.trimmed();
        if (trimmed.isEmpty())
            return;
        const QString canon = QFileInfo(trimmed).canonicalFilePath();
        if (!canon.isEmpty() && !candidates.contains(canon))
            candidates.append(canon);
    };
    addCand(value(config, "source_runtime_dir"));
    addCand(defaultSourceRuntimeDir(paths, sourceCanon));
    const QString buildDir = value(config, "build_dir").trimmed();
    if (!buildDir.isEmpty()) {
        const QString buildCanon = QFileInfo(buildDir).canonicalFilePath();
        if (!buildCanon.isEmpty() && parseBuildDirSrcdir(buildCanon) == sourceCanon)
            addCand(parseBuildDirPrefix(buildCanon));
    }
    const QString srcVerMajorMinor = parseWineMajorMinor(sourceVersion);
    for (const QString &cand : candidates) {
        const QString ver = probeWineRuntimeVersion(cand);
        if (ver.isEmpty())
            continue;
        if (srcVerMajorMinor.isEmpty() || wineVersionsMatch(sourceVersion, ver)) {
            if (detectedVersionOut)
                *detectedVersionOut = ver;
            return cand;
        }
    }
    return {};
}

QString detectLibDirName(const QString &runtimeDir)
{
    for (const QString &rel : wineLibraryRelativeCandidates()) {
        const QString full = runtimeDir + QLatin1Char('/') + rel;
        for (const QString &arch : wineNativeArchCandidates()) {
            if (QFileInfo(full + QLatin1Char('/') + arch + QStringLiteral("-unix")).isDir()
                    && QFileInfo(full + QLatin1Char('/') + arch + QStringLiteral("-windows")).isDir())
                return rel;
        }
    }
    return QStringLiteral("lib/wine");
}


QString boundWineSelfHealRuntimeDirectory(const Paths &paths)
{
    const auto config = loadWineSelfHealConfig(paths);
    if (config[QStringLiteral("enabled")] != true)
        return {};
    const QString sourceCanon = resolvedSourceDirFromConfig(paths, config);
    if (sourceCanon.isEmpty())
        return {};
    const auto source = inspectWineSourceTree(sourceCanon);
    if (source[QStringLiteral("valid")] != true)
        return {};
    return resolveSourceBaselineRuntime(paths, config, sourceCanon, value(source, "version"));
}

QJsonObject saveWineSelfHealConfig(const Paths &paths, const QJsonObject &config)
{
    auto next = loadWineSelfHealConfig(paths);
    if (config.contains(QStringLiteral("enabled")))
        next[QStringLiteral("enabled")] = config[QStringLiteral("enabled")].toBool();
    if (config.contains(QStringLiteral("source_mode"))) {
        const QString mode = value(config, "source_mode").trimmed();
        if (mode != QLatin1String("local") && mode != QLatin1String("remote"))
            throw Error(bi("源码模式仅支持 local 或 remote。", "Source mode must be 'local' or 'remote'."), 2);
        next[QStringLiteral("source_mode")] = mode;
    }
    if (config.contains(QStringLiteral("source_dir")))
        next[QStringLiteral("source_dir")] = value(config, "source_dir").trimmed();
    if (config.contains(QStringLiteral("remote_url"))) {
        const QString url = value(config, "remote_url").trimmed();
        if (!url.isEmpty() && !isValidRemoteSourceUrl(url))
            throw Error(bi("远程 Wine 源码地址格式无效（仅支持 https/http/git/ssh）。",
                           "Invalid remote Wine source URL (only https/http/git/ssh allowed)."), 2);
        next[QStringLiteral("remote_url")] = url;
    }
    if (config.contains(QStringLiteral("remote_ref"))) {
        const QString ref = value(config, "remote_ref").trimmed();
        if (!isValidGitRef(ref))
            throw Error(bi("远程源码分支或标签名包含非法字符。", "Remote ref contains invalid characters."), 2);
        next[QStringLiteral("remote_ref")] = ref;
    }
    if (config.contains(QStringLiteral("remote_cache_dir"))) {
        const QString dir = value(config, "remote_cache_dir").trimmed();
        next[QStringLiteral("remote_cache_dir")] = dir.isEmpty() ? defaultRemoteCacheDir(paths) : dir;
    }
    if (config.contains(QStringLiteral("build_dir")))
        next[QStringLiteral("build_dir")] = value(config, "build_dir").trimmed();
    if (config.contains(QStringLiteral("source_runtime_dir")))
        next[QStringLiteral("source_runtime_dir")] = value(config, "source_runtime_dir").trimmed();
    if (config.contains(QStringLiteral("max_iterations")))
        next[QStringLiteral("max_iterations")] = qBound(MinIterations, config[QStringLiteral("max_iterations")].toInt(4), MaxIterations);
    if (config.contains(QStringLiteral("build_jobs")))
        next[QStringLiteral("build_jobs")] = qBound(1, config[QStringLiteral("build_jobs")].toInt(defaultBuildJobs()), 16);

    QString boundRuntime;
    if (next[QStringLiteral("enabled")].toBool()) {
        const QString mode = value(next, "source_mode");
        QString sourceCanon;
        QString sourceVersion;
        if (mode == QLatin1String("local")) {
            const auto inspected = inspectWineSourceTree(value(next, "source_dir"));
            if (inspected[QStringLiteral("valid")] != true)
                throw Error(value(inspected, "message"), 1);
            sourceCanon = value(inspected, "canonical_path");
            sourceVersion = value(inspected, "version");
            next[QStringLiteral("source_dir")] = sourceCanon;
        } else {
            if (value(next, "remote_url").isEmpty())
                throw Error(bi("启用远程服务器 Wine 源码模式时必须填写源码地址。",
                               "Remote Wine source URL is required when remote source mode is enabled."), 2);
            sourceCanon = resolvedSourceDirFromConfig(paths, next);
            if (!sourceCanon.isEmpty()) {
                const auto inspected = inspectWineSourceTree(sourceCanon);
                if (inspected[QStringLiteral("valid")] == true)
                    sourceVersion = value(inspected, "version");
            }
        }
        if (!sourceCanon.isEmpty()) {
            boundRuntime = resolveSourceBaselineRuntime(paths, next, sourceCanon, sourceVersion);
            next[QStringLiteral("source_runtime_dir")] = boundRuntime;
        } else {
            next[QStringLiteral("source_runtime_dir")] = QString{};
        }
    }
    makeDirectory(paths.config);
    writeFile(configFilePath(paths), compact(next).toUtf8());
    if (next[QStringLiteral("enabled")].toBool() && !boundRuntime.isEmpty()) {
        saveWineRuntime(paths, boundRuntime, false);
        loadWineRuntime(paths);
    } else if (!next[QStringLiteral("enabled")].toBool() && config[QStringLiteral("restore_bundled_wine")].toBool()) {
        try {
            useBundledWineRuntime(paths);
            loadWineRuntime(paths);
        } catch (const Error &) {
        }
    }
    return wineSelfHealStatus(paths);
}

QJsonObject installWineBuildDependencies(const Paths &paths)
{
    Q_UNUSED(paths);
    const auto before = inspectToolchain();
    if (before[QStringLiteral("ready")].toBool()) {
        return QJsonObject{
            {QStringLiteral("ok"), true},
            {QStringLiteral("already_ready"), true},
            {QStringLiteral("installed_packages"), QJsonArray{}},
            {QStringLiteral("toolchain"), before},
            {QStringLiteral("message"), bi("Wine 编译环境已完整就绪，无需重复安装。",
                                           "Wine build environment is already ready.")},
        };
    }
    const QStringList pkgs = strings(before[QStringLiteral("missing_packages")].toArray());
    if (pkgs.isEmpty()) {
        throw Error(bi("未解析到可安装的编译依赖包列表。", "No installable build packages resolved."), 1);
    }
    static const QRegularExpression safePkg(QStringLiteral("\\A[a-z0-9][a-z0-9+.-]{0,63}\\z"));
    for (const QString &pkg : pkgs) {
        if (!safePkg.match(pkg).hasMatch())
            throw Error(bi("拒绝非法软件包名：%1", "Rejected invalid package name: %1").arg(pkg), 2);
    }
    const QString pkexec = QStandardPaths::findExecutable(QStringLiteral("pkexec"));
    const QString aptGet = QStandardPaths::findExecutable(QStringLiteral("apt-get"));
    if (pkexec.isEmpty() || aptGet.isEmpty()) {
        throw Error(bi("当前系统缺少 pkexec 或 apt-get，请手动在终端执行：\n%1",
                       "pkexec or apt-get is unavailable; please run in a terminal:\n%1")
                        .arg(value(before, "install_command")), 1);
    }
    QStringList args{
        QStringLiteral("env"),
        QStringLiteral("DEBIAN_FRONTEND=noninteractive"),
        QStringLiteral("sh"),
        QStringLiteral("-c"),
        QStringLiteral("apt-get update && apt-get install -y \"$@\""),
        QStringLiteral("_"),
    };
    args << pkgs;
    const auto res = command(pkexec, args, 900000);
    const auto after = inspectToolchain();
    const bool ok = (res.exitCode == 0) && after[QStringLiteral("ready")].toBool();
    const QString outTail = QString::fromUtf8(res.error + "\n" + res.output).trimmed().right(4000);
    if (!ok) {
        throw Error(bi("安装编译环境失败（退出码 %1）。可在终端手动运行：\n%2\n%3",
                       "Failed to install build environment (exit code %1). You can run manually:\n%2\n%3")
                        .arg(res.exitCode)
                        .arg(value(after, "install_command"), outTail.left(600)), 1);
    }
    return QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("already_ready"), false},
        {QStringLiteral("installed_packages"), jsonArray(pkgs)},
        {QStringLiteral("toolchain"), after},
        {QStringLiteral("output"), outTail},
        {QStringLiteral("message"), bi("已成功安装 Wine 编译环境（%1）。",
                                       "Successfully installed Wine build environment (%1).")
                                        .arg(pkgs.join(QStringLiteral(", ")))},
    };
}

QJsonObject prepareWineSourceRuntime(const Paths &paths, const QJsonObject &configOverride)
{
    auto config = loadWineSelfHealConfig(paths);
    for (auto it = configOverride.begin(); it != configOverride.end(); ++it)
        config.insert(it.key(), it.value());
    const QString sourceCanon = resolvedSourceDirFromConfig(paths, config);
    const auto source = inspectWineSourceTree(sourceCanon);
    if (source[QStringLiteral("valid")] != true)
        throw Error(value(source, "message"), 1);
    const QString sourceVersion = value(source, "version");
    const bool forceRebuild = configOverride[QStringLiteral("force_rebuild")].toBool();

    QString detectedVersion;
    const QString existingRuntime = forceRebuild
        ? QString{}
        : resolveSourceBaselineRuntime(paths, config, sourceCanon, sourceVersion, &detectedVersion);
    if (!existingRuntime.isEmpty()) {
        config.remove(QStringLiteral("force_rebuild"));
        config[QStringLiteral("enabled")] = true;
        config[QStringLiteral("source_runtime_dir")] = existingRuntime;
        makeDirectory(paths.config);
        writeFile(configFilePath(paths), compact(config).toUtf8());
        saveWineRuntime(paths, existingRuntime, false);
        loadWineRuntime(paths);
        return QJsonObject{
            {QStringLiteral("ok"), true},
            {QStringLiteral("reused"), true},
            {QStringLiteral("runtime_dir"), existingRuntime},
            {QStringLiteral("runtime_version"), detectedVersion},
            {QStringLiteral("status"), wineSelfHealStatus(paths)},
            {QStringLiteral("message"), bi("已绑定源码对应的 Wine 运行时（%1）。",
                                           "Bound active Wine runtime to source Wine (%1).").arg(detectedVersion)},
        };
    }

    const auto toolchain = inspectToolchain();
    if (toolchain[QStringLiteral("ready")] != true) {
        throw Error(bi("缺少编译 Wine 源码所需的编译环境（%1）。请先安装编译依赖：\n%2",
                       "Missing build environment required to compile Wine source (%1). Install first:\n%2")
                        .arg(strings(toolchain[QStringLiteral("missing")].toArray()).join(QStringLiteral(", ")),
                             value(toolchain, "install_command")), 1);
    }

    makeDirectory(paths.cache + QStringLiteral("/wine-self-heal"));
    const FileLock buildLock(paths.cache + QStringLiteral("/wine-self-heal/build.lock"));

    const QString key = digest(sourceCanon.toUtf8()).left(16);
    const QString runtimeDir = defaultSourceRuntimeDir(paths, sourceCanon);
    QString buildDir;
    const QString configuredBuild = value(config, "build_dir").trimmed();
    if (!configuredBuild.isEmpty()) {
        const QString absBuild = absolutePath(configuredBuild);
        const QString mkSrc = parseBuildDirSrcdir(absBuild);
        if (mkSrc.isEmpty() || mkSrc == sourceCanon)
            buildDir = absBuild;
    }
    if (buildDir.isEmpty())
        buildDir = defaultBuildRootDir(paths) + QLatin1Char('/') + key;

    makeDirectory(buildDir);
    makeDirectory(defaultSourceRuntimeRootDir(paths));

    const bool loongHost = isLoongArchHost();
    const QJsonObject loongTc = loongHost ? detectLoongArchToolchain() : QJsonObject{};
    if (loongHost)
        ensureLoongArchCrtSysroot(loongTc);
    QProcessEnvironment buildEnv = loongHost
        ? loongArchBuildEnvironment(loongTc) : QProcessEnvironment::systemEnvironment();

    if (!QFileInfo(buildDir + QStringLiteral("/Makefile")).isFile()) {
        QProcessEnvironment cfgEnv = buildEnv;
        const QString ccache = QStandardPaths::findExecutable(QStringLiteral("ccache"));
        if (!ccache.isEmpty()) {
            cfgEnv.insert(QStringLiteral("CC"), QStringLiteral("ccache gcc"));
            cfgEnv.insert(QStringLiteral("CXX"), QStringLiteral("ccache g++"));
        }
        QProcess cfgProc;
        cfgProc.setWorkingDirectory(buildDir);
        cfgProc.setProcessEnvironment(cfgEnv);
        QString archOpt;
        if (loongHost) {
            archOpt = !value(loongTc, "i386_pe_cc").isEmpty()
                ? QStringLiteral("--enable-archs=i386,loongarch64")
                : QStringLiteral("--enable-archs=loongarch64");
        } else {
            archOpt = !QStandardPaths::findExecutable(QStringLiteral("i686-w64-mingw32-gcc")).isEmpty()
                ? QStringLiteral("--enable-archs=i386,x86_64")
                : QStringLiteral("--enable-archs=x86_64");
        }
        cfgProc.start(sourceCanon + QStringLiteral("/configure"), {
            QStringLiteral("--prefix=") + runtimeDir,
            archOpt,
            QStringLiteral("--disable-tests"),
            QStringLiteral("--without-oss"),
        });
        if (!cfgProc.waitForFinished(600000) || cfgProc.exitStatus() != QProcess::NormalExit || cfgProc.exitCode() != 0) {
            if (cfgProc.state() != QProcess::NotRunning) {
                cfgProc.kill();
                cfgProc.waitForFinished(3000);
            }
            const QString out = QString::fromUtf8(cfgProc.readAllStandardError() + cfgProc.readAllStandardOutput()).right(2000);
            throw Error(bi("配置 Wine 源码失败：%1", "Wine configure failed: %1").arg(out), 1);
        }
    }
    if (loongHost)
        applyLoongArchMakefileFixes(buildDir);

    const int jobs = qBound(1, config[QStringLiteral("build_jobs")].toInt(defaultBuildJobs()), 16);
    const auto buildRes = command(QStringLiteral("make"), {
        QStringLiteral("-C"), buildDir, QStringLiteral("-j%1").arg(jobs)
    }, 2700000, buildEnv);
    if (buildRes.exitCode != 0) {
        const QString out = QString::fromUtf8(buildRes.error + "\n" + buildRes.output).trimmed().right(2000);
        throw Error(bi("编译 Wine 源码失败（退出码 %1）：%2", "Compiling Wine source failed (exit code %1): %2")
                        .arg(buildRes.exitCode).arg(out), 1);
    }

    QDir(runtimeDir).removeRecursively();
    const auto instRes = command(QStringLiteral("make"), {
        QStringLiteral("-C"), buildDir, QStringLiteral("install"), QStringLiteral("prefix=") + runtimeDir
    }, 600000, buildEnv);
    if (instRes.exitCode != 0) {
        QDir(runtimeDir).removeRecursively();
        const QString out = QString::fromUtf8(instRes.error + "\n" + instRes.output).trimmed().right(2000);
        throw Error(bi("安装编译后的 Wine 运行时失败（退出码 %1）：%2", "Installing built Wine runtime failed (exit code %1): %2")
                        .arg(instRes.exitCode).arg(out), 1);
    }

    if (loongHost) {
        const QString libDirName = detectLibDirName(runtimeDir);
        const QString dstDll = runtimeDir + QLatin1Char('/') + libDirName + QStringLiteral("/loongarch64-windows/wow64cpu.dll");
        if (!QFileInfo(dstDll).isFile()) {
            QString srcDll;
            const QString builtWow = QDir::homePath() + QStringLiteral("/loongarch-wine/build-wowbox64/wowbox64.dll");
            if (QFileInfo(builtWow).isFile())
                srcDll = builtWow;
            if (srcDll.isEmpty()) {
                for (const QString &rt : discoverLoongArchWineRuntimes()) {
                    const auto tl = inspectTranslationLayer(rt, detectLibDirName(rt), QStringLiteral("loongarch64"));
                    const QString cand = value(tl, "wow64cpu_path");
                    if (!cand.isEmpty() && QFileInfo(cand).isFile()) {
                        srcDll = cand;
                        break;
                    }
                }
            }
            if (!srcDll.isEmpty()) {
                makeDirectory(QFileInfo(dstDll).absolutePath());
                QFile::copy(srcDll, dstDll);
            }
        }
    }

    const QString builtVersion = probeWineRuntimeVersion(runtimeDir);
    if (builtVersion.isEmpty() || (!parseWineMajorMinor(sourceVersion).isEmpty() && !wineVersionsMatch(sourceVersion, builtVersion))) {
        QDir(runtimeDir).removeRecursively();
        throw Error(bi("编译产物校验失败：预期 %1，实际 %2。", "Built Wine runtime verification failed: expected %1, got %2.")
                        .arg(sourceVersion, builtVersion), 1);
    }

    const QString canonRuntime = QFileInfo(runtimeDir).canonicalFilePath();
    config.remove(QStringLiteral("force_rebuild"));
    config[QStringLiteral("enabled")] = true;
    config[QStringLiteral("build_dir")] = QFileInfo(buildDir).canonicalFilePath();
    config[QStringLiteral("source_runtime_dir")] = canonRuntime;
    makeDirectory(paths.config);
    writeFile(configFilePath(paths), compact(config).toUtf8());
    saveWineRuntime(paths, canonRuntime, false);
    loadWineRuntime(paths);

    return QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("reused"), false},
        {QStringLiteral("runtime_dir"), canonRuntime},
        {QStringLiteral("runtime_version"), builtVersion},
        {QStringLiteral("build_dir"), value(config, "build_dir")},
        {QStringLiteral("status"), wineSelfHealStatus(paths)},
        {QStringLiteral("message"), bi("已完成源码 Wine 编译并自动切换运行环境（%1）。",
                                       "Built source Wine and automatically switched active runtime (%1).").arg(builtVersion)},
    };
}

QJsonObject syncRemoteWineSource(const Paths &paths, const QJsonObject &configOverride)
{
    auto config = loadWineSelfHealConfig(paths);
    for (auto it = configOverride.begin(); it != configOverride.end(); ++it)
        config.insert(it.key(), it.value());
    const QString url = value(config, "remote_url").trimmed();
    const QString ref = value(config, "remote_ref").trimmed();
    if (!isValidRemoteSourceUrl(url))
        throw Error(bi("远程 Wine 源码地址无效。", "Invalid remote Wine source URL."), 2);
    if (!isValidGitRef(ref))
        throw Error(bi("远程源码分支/标签名无效。", "Invalid remote Wine source ref."), 2);
    const QString cacheBase = value(config, "remote_cache_dir").trimmed().isEmpty()
        ? defaultRemoteCacheDir(paths)
        : absolutePath(value(config, "remote_cache_dir").trimmed());
    makeDirectory(cacheBase);
    const QString key = digest(url.toUtf8() + "|" + ref.toUtf8()).left(16);
    const QString targetDir = cacheBase + QLatin1Char('/') + key;
    const FileLock lock(cacheBase + QStringLiteral("/.sync-") + key + QStringLiteral(".lock"));

    const bool isArchive = url.endsWith(QStringLiteral(".tar.xz"), Qt::CaseInsensitive)
        || url.endsWith(QStringLiteral(".tar.gz"), Qt::CaseInsensitive)
        || url.endsWith(QStringLiteral(".tgz"), Qt::CaseInsensitive);
    if (isArchive) {
        if (resolvedSourceDirFromConfig(paths, config).isEmpty()) {
            QDir(targetDir).removeRecursively();
            makeDirectory(targetDir);
            const QString archivePath = targetDir + QStringLiteral("/wine-source.tar");
            const auto dl = command(QStringLiteral("curl"), {
                QStringLiteral("-fL"), QStringLiteral("--retry"), QStringLiteral("3"),
                QStringLiteral("--connect-timeout"), QStringLiteral("20"),
                QStringLiteral("--max-time"), QStringLiteral("600"),
                QStringLiteral("-o"), archivePath, QStringLiteral("--"), url
            }, 620000);
            if (dl.exitCode != 0) {
                QDir(targetDir).removeRecursively();
                throw Error(bi("拉取远程 Wine 源码包失败：%1", "Failed to download remote Wine source archive: %1").arg(dl.detail().left(400)));
            }
            const auto untar = command(QStringLiteral("tar"), {QStringLiteral("-xf"), archivePath, QStringLiteral("-C"), targetDir}, 180000);
            QFile::remove(archivePath);
            if (untar.exitCode != 0) {
                QDir(targetDir).removeRecursively();
                throw Error(bi("解压远程 Wine 源码包失败：%1", "Failed to extract remote Wine source archive: %1").arg(untar.detail().left(400)));
            }
        }
    } else {
        if (QFileInfo(targetDir + QStringLiteral("/.git")).exists()) {
            QStringList fetchArgs{QStringLiteral("-C"), targetDir, QStringLiteral("fetch"), QStringLiteral("--depth"), QStringLiteral("1"), QStringLiteral("origin")};
            if (!ref.isEmpty())
                fetchArgs << ref;
            const auto fetched = command(QStringLiteral("git"), fetchArgs, 300000);
            if (fetched.exitCode != 0)
                throw Error(bi("更新远程 Wine 源码仓库失败：%1", "Failed to fetch remote Wine git repository: %1").arg(fetched.detail().left(400)));
            command(QStringLiteral("git"), {QStringLiteral("-C"), targetDir, QStringLiteral("checkout"), QStringLiteral("--force"), QStringLiteral("FETCH_HEAD")}, 60000);
        } else {
            QDir(targetDir).removeRecursively();
            QStringList cloneArgs{QStringLiteral("clone"), QStringLiteral("--depth"), QStringLiteral("1")};
            if (!ref.isEmpty())
                cloneArgs << QStringLiteral("--branch") << ref;
            cloneArgs << QStringLiteral("--") << url << targetDir;
            const auto cloned = command(QStringLiteral("git"), cloneArgs, 600000);
            if (cloned.exitCode != 0) {
                QDir(targetDir).removeRecursively();
                throw Error(bi("克隆远程 Wine 源码仓库失败：%1", "Failed to clone remote Wine git repository: %1").arg(cloned.detail().left(400)));
            }
        }
    }
    const QString resolved = resolvedSourceDirFromConfig(paths, config);
    const auto inspected = inspectWineSourceTree(resolved);
    if (inspected[QStringLiteral("valid")] != true)
        throw Error(value(inspected, "message"));
    return inspected;
}

QJsonObject wineSelfHealStatus(const Paths &paths)
{
    const auto config = loadWineSelfHealConfig(paths);
    const QString resolvedSource = resolvedSourceDirFromConfig(paths, config);
    const auto source = inspectWineSourceTree(resolvedSource);
    const auto toolchain = inspectToolchain();
    const auto patches = listWineSelfHealPatches(paths);
    const bool enabled = config[QStringLiteral("enabled")].toBool();
    const bool sourceValid = source[QStringLiteral("valid")].toBool();
    const bool toolchainReady = toolchain[QStringLiteral("ready")].toBool();
    const QString sourceVersion = value(source, "version");

    QString sourceRuntimeVersion;
    const QString sourceRuntimeDir = sourceValid
        ? resolveSourceBaselineRuntime(paths, config, resolvedSource, sourceVersion, &sourceRuntimeVersion)
        : QString{};
    const bool sourceRuntimeReady = !sourceRuntimeDir.isEmpty();

    const auto activeStatus = wineRuntimeStatus(paths);
    const QString activeWineDir = value(activeStatus, "directory");
    const QString activeWineVersion = value(activeStatus, "version");

    bool runtimeBoundToSource = false;
    if (sourceValid) {
        if (sourceRuntimeReady) {
            const QString activeCanon = activeWineDir.isEmpty() ? QString{} : QFileInfo(activeWineDir).canonicalFilePath();
            runtimeBoundToSource = (!activeCanon.isEmpty() && activeCanon == sourceRuntimeDir);
        } else if (!parseWineMajorMinor(sourceVersion).isEmpty()) {
            runtimeBoundToSource = !activeWineVersion.isEmpty() && wineVersionsMatch(sourceVersion, activeWineVersion);
        } else {
            runtimeBoundToSource = activeStatus[QStringLiteral("available")].toBool();
        }
    }
    const bool runtimeMismatch = enabled && sourceValid && !runtimeBoundToSource;
    const bool needsBaselineBuild = enabled && sourceValid && !sourceRuntimeReady
        && !parseWineMajorMinor(sourceVersion).isEmpty()
        && !wineVersionsMatch(sourceVersion, activeWineVersion);
    const bool ready = enabled && sourceValid && toolchainReady && !runtimeMismatch;

    QString message;
    if (!enabled) {
        message = bi("Wine 代码自修复已关闭。可在「设置 → Wine 代码自修复」中启用并提供 Wine 源码。",
                     "Wine source self-healing is disabled. Enable it and configure Wine source in Settings → Wine Self-Heal.");
    } else if (!sourceValid) {
        message = value(config, "source_mode") == QLatin1String("remote")
            ? bi("已配置远程源码模式，请先同步远程 Wine 源码到本地缓存。",
                 "Remote Wine source mode is selected; sync the remote Wine source to local cache first.")
            : value(source, "message");
    } else if (!toolchainReady) {
        message = bi("缺少 Wine 编译环境：%1（请点击「安装编译环境」或在终端安装）。",
                     "Missing Wine build environment: %1 (click Install Build Tools or install via terminal).")
            .arg(strings(toolchain[QStringLiteral("missing")].toArray()).join(QStringLiteral(", ")));
    } else if (runtimeMismatch) {
        message = bi("源码版本（%1）与当前 Wine 运行时（%2）不一致。启用源码修复时必须使用源码对应的 Wine，请点击「编译并绑定源码 Wine」。",
                     "Wine source (%1) does not match active Wine runtime (%2). Self-healing requires running the source's Wine — click Build & Bind Source Wine.")
            .arg(sourceVersion.isEmpty() ? QStringLiteral("Wine") : sourceVersion,
                 activeWineVersion.isEmpty() ? bi("未检测到", "unknown") : activeWineVersion);
    } else {
        const QString verDisplay = !sourceRuntimeVersion.isEmpty() ? sourceRuntimeVersion
            : (!sourceVersion.isEmpty() ? sourceVersion : QStringLiteral("Wine"));
        message = bi("Wine 代码自修复已就绪，当前运行环境已锁定为源码 Wine（%1）。",
                     "Wine source self-healing is ready; active runtime is locked to source Wine (%1).")
            .arg(verDisplay);
    }
    return QJsonObject{
        {QStringLiteral("enabled"), enabled},
        {QStringLiteral("ready"), ready},
        {QStringLiteral("config"), config},
        {QStringLiteral("resolved_source_dir"), resolvedSource},
        {QStringLiteral("source"), source},
        {QStringLiteral("source_version"), sourceVersion},
        {QStringLiteral("source_runtime_dir"), sourceRuntimeDir},
        {QStringLiteral("source_runtime_version"), sourceRuntimeVersion},
        {QStringLiteral("source_runtime_ready"), sourceRuntimeReady},
        {QStringLiteral("active_wine_dir"), activeWineDir},
        {QStringLiteral("active_wine_version"), activeWineVersion},
        {QStringLiteral("runtime_bound_to_source"), runtimeBoundToSource},
        {QStringLiteral("runtime_mismatch"), runtimeMismatch},
        {QStringLiteral("needs_baseline_build"), needsBaselineBuild},
        {QStringLiteral("toolchain"), toolchain},
        {QStringLiteral("patch_count"), patches.size()},
        {QStringLiteral("message"), message},
    };
}

} // namespace ExeHarbor
