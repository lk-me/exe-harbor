#include "wineselfheal.h"

#include "analysis.h"
#include "i18n.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QThread>
#include <QUrl>
#include <algorithm>
#include <unistd.h>

namespace ExeHarbor {

namespace {

constexpr int MaxPatchFiles = 12;
constexpr int MaxPatchDiffBytes = 256 * 1024;
constexpr int MaxReadLines = 200;
constexpr int MaxSearchOutputBytes = 16 * 1024;
constexpr int MinIterations = 1;
constexpr int MaxIterations = 8;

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
    for (const auto *lib : {"lib/wine", "lib64/wine", "lib/x86_64-linux-gnu/wine"}) {
        const QString libPath = canon + QLatin1Char('/') + QLatin1String(lib);
        if (QFileInfo(libPath + QStringLiteral("/x86_64-unix")).isDir()
                && QFileInfo(libPath + QStringLiteral("/x86_64-windows")).isDir()) {
            hasLibs = true;
            break;
        }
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
    const QString makeBin = QStandardPaths::findExecutable(QStringLiteral("make"));
    const QString gccBin = QStandardPaths::findExecutable(QStringLiteral("gcc"));
    const QString gitBin = QStandardPaths::findExecutable(QStringLiteral("git"));
    const QString flex = QStandardPaths::findExecutable(QStringLiteral("flex"));
    const QString bison = QStandardPaths::findExecutable(QStringLiteral("bison"));
    const QString pkgConfig = QStandardPaths::findExecutable(QStringLiteral("pkg-config"));
    const QString mingw64 = QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-gcc"));
    const QString mingw32 = QStandardPaths::findExecutable(QStringLiteral("i686-w64-mingw32-gcc"));
    const QString ccache = QStandardPaths::findExecutable(QStringLiteral("ccache"));
    const QString pkexec = QStandardPaths::findExecutable(QStringLiteral("pkexec"));
    const QString aptGet = QStandardPaths::findExecutable(QStringLiteral("apt-get"));
    const QString objdump = !QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump")).isEmpty()
        ? QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump"))
        : QStandardPaths::findExecutable(QStringLiteral("objdump"));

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
        if (foundPath.isEmpty() || simulatedMissing.contains(label) || simulatedMissing.contains(debPkg)) {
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
    checkTool(QStringLiteral("x86_64-w64-mingw32-gcc"), mingw64, QStringLiteral("gcc-mingw-w64-x86-64"));
    checkTool(QStringLiteral("i686-w64-mingw32-gcc"), mingw32, QStringLiteral("gcc-mingw-w64-i686"));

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
                const auto res = command(pkgConfig, {QStringLiteral("--exists"), mod}, 3000);
                present = (res.exitCode == 0);
            } else {
                present = QFileInfo(QString::fromLatin1(lib.headerPath)).isFile();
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

    return QJsonObject{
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
}

QString parseBuildDirSrcdir(const QString &buildDir)
{
    const QString makefile = buildDir + QStringLiteral("/Makefile");
    if (!QFileInfo(makefile).isFile())
        return {};
    QFile file(makefile);
    if (!file.open(QIODevice::ReadOnly))
        return {};
    static const QRegularExpression re(QStringLiteral("^srcdir\\s*=\\s*(.+)$"));
    int lines = 0;
    while (!file.atEnd() && lines++ < 120) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        const auto m = re.match(line);
        if (m.hasMatch()) {
            const QString raw = m.captured(1).trimmed();
            if (raw.isEmpty())
                return {};
            const QFileInfo resolved(QDir(buildDir).filePath(raw));
            return resolved.canonicalFilePath();
        }
    }
    return {};
}

bool createSymlinkOverlayTree(const QString &baseDir, const QString &targetDir)
{
    const QString baseCanon = QFileInfo(baseDir).canonicalFilePath();
    if (baseCanon.isEmpty() || !QFileInfo(baseCanon).isDir())
        return false;
    makeDirectory(targetDir);
    QDirIterator it(baseCanon, QDir::AllEntries | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString entry = it.next();
        const QFileInfo info = it.fileInfo();
        const QString rel = QDir(baseCanon).relativeFilePath(entry);
        if (rel.isEmpty() || rel.contains(QStringLiteral("..")))
            continue;
        const QString dest = targetDir + QLatin1Char('/') + rel;
        if (info.isDir() && !info.isSymLink()) {
            makeDirectory(dest);
        } else {
            makeDirectory(QFileInfo(dest).absolutePath());
            QFile::remove(dest);
            if (rel == QLatin1String("bin/wine") || rel == QLatin1String("bin/wineserver")
                    || rel.endsWith(QStringLiteral("/x86_64-unix/wine"))
                    || rel.endsWith(QStringLiteral("/x86_64-unix/wine-preloader"))
                    || rel.endsWith(QStringLiteral("/x86_64-unix/ntdll.so"))) {
                // Copy loader binaries, wine-preloader, and ntdll.so into the overlay so /proc/self/exe
                // and ntdll.so's dladdr()+realpath() stay inside the overlay instead of jumping back
                // to the base Wine runtime directory.
                if (!QFile::copy(entry, dest))
                    return false;
                QFile::setPermissions(dest, QFile::permissions(entry));
            } else if (info.isSymLink() && rel.startsWith(QStringLiteral("bin/"))
                       && QFileInfo(info.symLinkTarget()).fileName() == QLatin1String("wine")) {
                if (!QFile::link(QStringLiteral("wine"), dest))
                    return false;
            } else {
                const QString linkTarget = info.isSymLink() ? info.symLinkTarget() : entry;
                if (linkTarget.isEmpty())
                    continue;
                if (!QFile::link(linkTarget, dest))
                    return false;
            }
        }
    }
    return true;
}

bool replaceOverlayFile(const QString &overlayRoot, const QString &relativePath, const QString &srcFile)
{
    if (!QFileInfo(srcFile).isFile())
        return false;
    const QString dest = overlayRoot + QLatin1Char('/') + relativePath;
    makeDirectory(QFileInfo(dest).absolutePath());
    QFile::remove(dest);
    if (!QFile::copy(srcFile, dest))
        return false;
    QFile::setPermissions(dest, QFile::permissions(srcFile));
    return true;
}

struct ScopedMirrorRestore {
    QString repoDir;
    bool active = false;
    ~ScopedMirrorRestore() { restore(); }
    void restore() {
        if (!active || repoDir.isEmpty())
            return;
        command(QStringLiteral("git"), {QStringLiteral("-C"), repoDir, QStringLiteral("checkout"), QStringLiteral("--"), QStringLiteral(".")}, 30000);
        command(QStringLiteral("git"), {QStringLiteral("-C"), repoDir, QStringLiteral("clean"), QStringLiteral("-fd")}, 30000);
        active = false;
    }
};

QString ensureManagedMirror(const Paths &paths, const QString &sourceRoot, QString &errorOut)
{
    errorOut.clear();
    const QString key = digest(sourceRoot.toUtf8()).left(16);
    const QString mirrorDir = defaultMirrorRootDir(paths) + QLatin1Char('/') + key;
    if (QFileInfo(mirrorDir + QStringLiteral("/configure")).isFile() && QFileInfo(mirrorDir + QStringLiteral("/.git")).exists()) {
        command(QStringLiteral("git"), {QStringLiteral("-C"), mirrorDir, QStringLiteral("checkout"), QStringLiteral("--"), QStringLiteral(".")}, 30000);
        command(QStringLiteral("git"), {QStringLiteral("-C"), mirrorDir, QStringLiteral("clean"), QStringLiteral("-fd")}, 30000);
        return QFileInfo(mirrorDir).canonicalFilePath();
    }
    makeDirectory(defaultMirrorRootDir(paths));
    QDir(mirrorDir).removeRecursively();
    if (QFileInfo(sourceRoot + QStringLiteral("/.git")).exists()) {
        const auto cloneRes = command(QStringLiteral("git"), {
            QStringLiteral("clone"), QStringLiteral("--local"), QStringLiteral("--no-hardlinks"),
            QStringLiteral("--depth"), QStringLiteral("1"), sourceRoot, mirrorDir
        }, 180000);
        if (cloneRes.exitCode != 0) {
            QDir(mirrorDir).removeRecursively();
            errorOut = bi("无法建立 Wine 源码隔离镜像：%1", "Failed to create isolated Wine source mirror: %1").arg(cloneRes.detail().left(400));
            return {};
        }
    } else {
        const auto cpRes = command(QStringLiteral("cp"), {QStringLiteral("-a"), sourceRoot, mirrorDir}, 180000);
        if (cpRes.exitCode != 0) {
            QDir(mirrorDir).removeRecursively();
            errorOut = bi("无法复制 Wine 源码镜像：%1", "Failed to copy Wine source mirror: %1").arg(cpRes.detail().left(400));
            return {};
        }
        command(QStringLiteral("git"), {QStringLiteral("-C"), mirrorDir, QStringLiteral("init"), QStringLiteral("-q")}, 30000);
        command(QStringLiteral("git"), {QStringLiteral("-C"), mirrorDir, QStringLiteral("config"), QStringLiteral("user.name"), QStringLiteral("ExeHarbor")}, 10000);
        command(QStringLiteral("git"), {QStringLiteral("-C"), mirrorDir, QStringLiteral("config"), QStringLiteral("user.email"), QStringLiteral("exeharbor@localhost")}, 10000);
        command(QStringLiteral("git"), {QStringLiteral("-C"), mirrorDir, QStringLiteral("add"), QStringLiteral("-A")}, 120000);
        const auto commitRes = command(QStringLiteral("git"), {
            QStringLiteral("-C"), mirrorDir, QStringLiteral("commit"), QStringLiteral("-q"), QStringLiteral("-m"), QStringLiteral("baseline")
        }, 120000);
        if (commitRes.exitCode != 0) {
            QDir(mirrorDir).removeRecursively();
            errorOut = bi("无法初始化 Wine 源码镜像基线：%1", "Failed to initialize Wine source mirror baseline: %1").arg(commitRes.detail().left(400));
            return {};
        }
    }
    return QFileInfo(mirrorDir).canonicalFilePath();
}

QString formatPatchHeader(const QJsonObject &record)
{
    QStringList header;
    header << QStringLiteral("# ExeHarbor Verified Wine Self-Heal Patch");
    header << QStringLiteral("# Application: %1").arg(value(record, "app_name"));
    header << QStringLiteral("# Installer SHA-256: %1").arg(value(record, "sha256"));
    header << QStringLiteral("# Wine Version: %1").arg(value(record, "wine_version"));
    header << QStringLiteral("# Original Failure: %1").arg(value(record, "original_failure_code"));
    header << QStringLiteral("# Verified Target: %1").arg(value(record, "verified_target"));
    if (!value(record, "summary").isEmpty())
        header << QStringLiteral("# Summary: %1").arg(value(record, "summary").replace('\n', ' '));
    header << QString();
    return header.join(QLatin1Char('\n')) + value(record, "diff_text");
}

QString selfHealSystemPrompt()
{
    return QStringLiteral(
        "You are ExeHarbor's Preinstall Wine Source Self-Heal Engineer.\n"
        "An application failed preinstall verification under Wine after standard runtime and recipe retries.\n"
        "You have read-only reverse-engineering & Wine source inspection tools, plus an isolated incremental patch/build/verify tool.\n"
        "Return EXACTLY ONE JSON object per turn with \"action\" chosen from:\n"
        "  1. {\"action\":\"re_analyze_binary\",\"target\":\"installer\"|\"entry\"}\n"
        "     Runs bundled REA/Ghidra reverse analysis on the installer or installed Windows entrypoint.\n"
        "  2. {\"action\":\"re_inspect_pe\",\"target\":\"installer\"|\"entry\"|\"wine_dll\",\"dll_name\":\"ole32.dll\",\"fault_rva\":\"0x3bf18\",\"symbol_filter\":\"RevokeDragDrop\"}\n"
        "     Disassembles around fault_rva or inspects PE imports/exports.\n"
        "  3. {\"action\":\"wine_trace_probe\",\"channels\":\"+server,+virtual,+file\"}\n"
        "     Runs a fast isolated Wine probe reusing the installed snapshot with extra WINEDEBUG channels and returns ~180 focused trace lines immediately before the crash/FATAL anchor (filters dump_view and lock/TLS/heap relay spam; restarts wineserver -d when +server is included).\n"
        "  4. {\"action\":\"inspect_snapshot_path\",\"path\":\"drive_c/Program Files (x86)/App\"}\n"
        "     Read-only inspection of a file or directory inside the installed Wine prefix snapshot (directory listing with byte sizes, or file size, permissions, first 64-byte hex header, and SHA-256).\n"
        "  5. {\"action\":\"wine_source_search\",\"query\":\"RevokeDragDrop\",\"subdir\":\"dlls/ole32\"}\n"
        "     Searches the Wine source tree for symbols, stubs, or FIXME lines (subdir may be a directory or a single relative file path).\n"
        "  6. {\"action\":\"wine_source_read\",\"file\":\"dlls/ole32/ole2.c\",\"start_line\":620,\"line_count\":80}\n"
        "     Reads numbered source lines from the Wine source tree.\n"
        "  7. {\"action\":\"apply_and_verify_patch\",\"summary\":\"...\",\"modules\":[\"dlls/ole32\"],"
        "\"edits\":[{\"file\":\"dlls/ole32/ole2.c\",\"target\":\"exact old lines\",\"replacement\":\"exact new lines\"}]}\n"
        "     Applies minimal safe C/H edits in an isolated Wine source tree, incrementally compiles only affected modules,\n"
        "     overlays the rebuilt DLLs/binaries onto a temporary Wine runtime, and re-runs full preinstall verification\n"
        "     (strictly checking main window or login input controls when require_login=true).\n"
        "  8. {\"action\":\"stop_self_heal\",\"summary\":\"reason why no safe Wine patch applies\"}\n\n"
        "Diagnostic workflow & safety rules:\n"
        "- Step 1 (Pinpoint before reading): Check host_arch, host_page_size, target_arch, windows_version, and launch_log_tail first. Run targeted wine_trace_probe BEFORE browsing many source files so you observe the exact failing API/syscall and exact NTSTATUS right before the crash.\n"
        "  - For file/section/mapping/memory/V8/process failures, use \"+server,+virtual,+file\" (or \"+relay,+file,+seh\" when you need exact Win32/NT API return values — high-frequency lock/TLS/heap spam is filtered automatically!).\n"
        "  - Use inspect_snapshot_path to verify installed file sizes/presence/headers if a data/snapshot/DLL file is suspected.\n"
        "  - For missing DLL/COM/font/UI/network failures, use narrow channels such as \"+loaddll,+module,+seh\", \"+ole,+combase,+seh\", \"+dwrite,+font,+seh\", or \"+winhttp,+winsock,+seh\".\n"
        "- Step 2 (Read only the failing path): Once the trace identifies the exact failing syscall/API/handler/stub, inspect that exact Wine function. Never waste turns on unrelated paths (e.g. 16KB-page code when host_page_size is 4096) or repeat the same probe/search.\n"
        "- Step 3 (Act decisively): Propose a minimal, upstream-quality Wine patch with apply_and_verify_patch while turns_remaining still allows compile/verify iteration. If trace evidence proves the root cause is not a Wine source bug (e.g. missing/corrupt app file, DRM/anti-cheat, host constraint), call stop_self_heal with exact syscall/NTSTATUS evidence.\n"
        "- Never hardcode app names, fake window handles, bypass login/license checks, or modify build scripts.\n"
        "- If compilation fails, read the compiler error carefully and fix the patch on the next turn.\n"
        "- Preserve all JSON keys and tool names in exact English; write concise, factual summary text.\n");
}

QString resolveTargetBinaryPath(const WineSelfHealRequest &request, const QString &target,
                                const QString &dllName, const QString &preferredArch = {})
{
    if (target == QLatin1String("installer"))
        return request.installerPath;
    if (target == QLatin1String("entry")) {
        const QString attempted = value(request.initialEvidence, "attempted_entry");
        if (!request.snapshotDir.isEmpty() && !attempted.isEmpty()) {
            const QString candidate = request.snapshotDir + QStringLiteral("/prefix/") + attempted;
            const QString canon = QFileInfo(candidate).canonicalFilePath();
            const QString snapCanon = QFileInfo(request.snapshotDir).canonicalFilePath();
            if (!canon.isEmpty() && !snapCanon.isEmpty() && containedPath(canon, snapCanon) && QFileInfo(canon).isFile())
                return canon;
        }
        return {};
    }
    if (target == QLatin1String("wine_dll")) {
        const QString clean = QFileInfo(dllName.trimmed()).fileName();
        if (clean.isEmpty() || !clean.endsWith(QStringLiteral(".dll"), Qt::CaseInsensitive))
            return {};
        const QString wineDir = wineRuntimeDirectory();
        if (wineDir.isEmpty())
            return {};
        const QString libSub = wineRuntimeLibrary().isEmpty() ? QStringLiteral("lib/wine") : wineRuntimeLibrary();
        const QString libDir = wineDir + QLatin1Char('/') + libSub;
        const QString archHint = preferredArch.trimmed().toLower().isEmpty()
            ? value(request.plan, "arch").trimmed().toLower()
            : preferredArch.trimmed().toLower();
        const bool prefer32 = (archHint == QLatin1String("win32") || archHint == QLatin1String("x86")
                               || archHint == QLatin1String("i386"));
        const QStringList subdirs = prefer32
            ? QStringList{QStringLiteral("i386-windows"), QStringLiteral("x86_64-windows")}
            : QStringList{QStringLiteral("x86_64-windows"), QStringLiteral("i386-windows")};
        for (const QString &sub : subdirs) {
            const QString cand = libDir + QLatin1Char('/') + sub + QLatin1Char('/') + clean;
            if (QFileInfo(cand).isFile())
                return QFileInfo(cand).canonicalFilePath();
        }
    }
    return {};
}

QStringList discoverWineMakeTargets(const QString &buildDir, const QStringList &modules)
{
    QStringList targets;
    QSet<QString> seen;
    auto addTarget = [&](const QString &t) {
        if (!t.isEmpty() && !seen.contains(t)) {
            seen.insert(t);
            targets.append(t);
        }
    };

    const QString makefilePath = buildDir + QStringLiteral("/Makefile");
    QFile makefile(makefilePath);
    QSet<QString> moduleSet;
    for (const QString &mod : modules) {
        if (mod == QLatin1String("server"))
            addTarget(QStringLiteral("server/wineserver"));
        else if (mod == QLatin1String("loader"))
            addTarget(QStringLiteral("loader/wine"));
        else
            moduleSet.insert(mod);
    }

    if (!moduleSet.isEmpty() && makefile.open(QIODevice::ReadOnly)) {
        static const QRegularExpression winTargetRe(
            QStringLiteral("\\A((?:dlls|programs)/[A-Za-z0-9_.-]+)/(x86_64-windows|i386-windows)/([^/:\\s]+\\.(?:dll|drv|ocx|cpl|sys|acm|ax|ds|exe|com)):"));
        static const QRegularExpression unixTargetRe(
            QStringLiteral("\\A(dlls/[A-Za-z0-9_.-]+)/([^/:\\s]+\\.so):"));
        while (!makefile.atEnd()) {
            const QByteArray raw = makefile.readLine();
            if (!raw.startsWith("dlls/") && !raw.startsWith("programs/"))
                continue;
            const QString line = QString::fromUtf8(raw);
            const auto wm = winTargetRe.match(line);
            if (wm.hasMatch() && moduleSet.contains(wm.captured(1))) {
                addTarget(wm.captured(1) + QLatin1Char('/') + wm.captured(2) + QLatin1Char('/') + wm.captured(3));
                continue;
            }
            const auto um = unixTargetRe.match(line);
            if (um.hasMatch() && moduleSet.contains(um.captured(1))) {
                addTarget(um.captured(1) + QLatin1Char('/') + um.captured(2));
            }
        }
    }

    // Fallback if Makefile didn't list a custom/mock target directly.
    for (const QString &mod : modules) {
        bool hasAny = false;
        for (const QString &t : targets) {
            if (t.startsWith(mod + QLatin1Char('/'))) {
                hasAny = true;
                break;
            }
        }
        if (hasAny)
            continue;
        if (mod.startsWith(QStringLiteral("dlls/"))) {
            const QString dll = mod.mid(5);
            const QString file = dll.contains(QLatin1Char('.')) ? dll : (dll + QStringLiteral(".dll"));
            addTarget(QStringLiteral("%1/x86_64-windows/%2").arg(mod, file));
            if (QFileInfo(buildDir + QStringLiteral("/%1/i386-windows").arg(mod)).isDir())
                addTarget(QStringLiteral("%1/i386-windows/%2").arg(mod, file));
        } else if (mod.startsWith(QStringLiteral("programs/"))) {
            const QString prog = mod.mid(9);
            const QString file = prog.contains(QLatin1Char('.')) ? prog : (prog + QStringLiteral(".exe"));
            addTarget(QStringLiteral("%1/x86_64-windows/%2").arg(mod, file));
        }
    }
    return targets;
}

QJsonObject summarizeTrialEvidenceForAi(const QJsonObject &ev)
{
    QJsonObject out;
    for (const auto *k : {"status", "reason", "failure_stage", "failure_owner", "attempted_entry",
                          "fault_module", "fault_symbol", "fault_offset", "wine_missing_api",
                          "known_wine_bug", "window_observed", "mode", "exit_code", "launch_exit_code"}) {
        if (ev.contains(k) && !ev[k].isNull())
            out[k] = ev[k];
    }
    if (ev["fixme_stubs"].isArray())
        out["fixme_stubs"] = ev["fixme_stubs"];
    if (ev["missing_dlls"].isArray())
        out["missing_dlls"] = ev["missing_dlls"];
    if (ev["startup_exception_codes"].isArray())
        out["startup_exception_codes"] = ev["startup_exception_codes"];
    if (ev["windows"].isArray())
        out["windows"] = ev["windows"];
    if (ev["installer_log_evidence"].isObject())
        out["installer_log_evidence"] = ev["installer_log_evidence"];
    const QString tail = value(ev, "launch_log_tail");
    if (!tail.isEmpty())
        out["launch_log_tail"] = tail.right(14000);
    const QString detail = value(ev, "detail");
    if (!detail.isEmpty())
        out["detail"] = detail.right(1200);
    return out;
}

} // namespace

bool validateWinePatchPath(const QString &relativePath)
{
    if (relativePath.isEmpty() || relativePath.size() > 260)
        return false;
    if (relativePath.startsWith('/') || relativePath.contains('\\')
            || relativePath.contains(QStringLiteral(".."))
            || relativePath.contains(QStringLiteral("//")))
        return false;
    for (QChar ch : relativePath) {
        if (!ch.isPrint() || ch == QLatin1Char('\n') || ch == QLatin1Char('\r'))
            return false;
    }
    static const QStringList allowedRoots{
        QStringLiteral("dlls/"), QStringLiteral("include/"), QStringLiteral("libs/"),
        QStringLiteral("loader/"), QStringLiteral("programs/"), QStringLiteral("server/")
    };
    bool rootOk = false;
    for (const auto &prefix : allowedRoots) {
        if (relativePath.startsWith(prefix)) {
            rootOk = true;
            break;
        }
    }
    if (!rootOk)
        return false;
    const QString base = QFileInfo(relativePath).fileName().toLower();
    if (base == QLatin1String("makefile") || base == QLatin1String("makefile.in")
            || base == QLatin1String("configure") || base == QLatin1String("configure.ac"))
        return false;
    static const QStringList allowedExts{
        QStringLiteral(".c"), QStringLiteral(".h"), QStringLiteral(".cpp"), QStringLiteral(".hpp"),
        QStringLiteral(".idl"), QStringLiteral(".spec"), QStringLiteral(".rc"), QStringLiteral(".rh"),
        QStringLiteral(".mc"), QStringLiteral(".inl")
    };
    for (const auto &ext : allowedExts) {
        if (base.endsWith(ext))
            return true;
    }
    return false;
}

bool validateWineDebugChannels(const QString &channels)
{
    const QString trimmed = channels.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 128)
        return false;
    static const QSet<QString> allowedChannels{
        QStringLiteral("all"), QStringLiteral("seh"), QStringLiteral("ole"), QStringLiteral("loaddll"),
        QStringLiteral("fixme"), QStringLiteral("err"), QStringLiteral("warn"), QStringLiteral("tid"),
        QStringLiteral("pid"), QStringLiteral("timestamp"), QStringLiteral("relay"), QStringLiteral("server"),
        QStringLiteral("ntdll"), QStringLiteral("kernelbase"), QStringLiteral("kernel32"), QStringLiteral("advapi32"),
        QStringLiteral("user32"), QStringLiteral("gdi32"), QStringLiteral("win32u"), QStringLiteral("combase"),
        QStringLiteral("ole32"), QStringLiteral("oleaut"), QStringLiteral("d3d11"), QStringLiteral("dxgi"),
        QStringLiteral("opengl"), QStringLiteral("vulkan"), QStringLiteral("dwrite"), QStringLiteral("font"),
        QStringLiteral("winhttp"), QStringLiteral("wininet"), QStringLiteral("urlmon"), QStringLiteral("winsock"),
        QStringLiteral("msi"), QStringLiteral("rpc"), QStringLiteral("shell"), QStringLiteral("shlwapi"),
        QStringLiteral("shdocvw"), QStringLiteral("crypt"), QStringLiteral("bcrypt"), QStringLiteral("ncrypt"),
        QStringLiteral("netapi"), QStringLiteral("secur32"), QStringLiteral("schannel"), QStringLiteral("sec"),
        QStringLiteral("security"), QStringLiteral("mshtml"), QStringLiteral("wined3d"), QStringLiteral("winmm"),
        QStringLiteral("dsound"), QStringLiteral("avrt"), QStringLiteral("mfplat"), QStringLiteral("module"),
        QStringLiteral("mscoree"), QStringLiteral("winediag"), QStringLiteral("reg"), QStringLiteral("file"),
        QStringLiteral("process"), QStringLiteral("thread"), QStringLiteral("sync"), QStringLiteral("ntsync"),
        QStringLiteral("esync"), QStringLiteral("fsync"), QStringLiteral("virtual"), QStringLiteral("heap"),
        QStringLiteral("wow"), QStringLiteral("wow64"), QStringLiteral("environ"), QStringLiteral("debugstr"),
        QStringLiteral("msvcrt"), QStringLiteral("ucrtbase"), QStringLiteral("msvcp"), QStringLiteral("comctl32"),
        QStringLiteral("comdlg32"), QStringLiteral("uxtheme"), QStringLiteral("dwmapi"), QStringLiteral("imm"),
        QStringLiteral("win"), QStringLiteral("msg"), QStringLiteral("event"), QStringLiteral("clipboard"),
        QStringLiteral("exec"), QStringLiteral("actctx"), QStringLiteral("sxs"), QStringLiteral("ver"),
        QStringLiteral("version"), QStringLiteral("psapi"), QStringLiteral("dbghelp"), QStringLiteral("toolhelp"),
        QStringLiteral("wer"),
    };
    static const QRegularExpression itemRe(QStringLiteral("\\A(?:(fixme|err|warn|trace))?([+-])([a-z0-9_]+)\\z"));
    const QStringList parts = trimmed.split(QLatin1Char(','), QString::SkipEmptyParts);
    if (parts.isEmpty() || parts.size() > 12)
        return false;
    for (const QString &part : parts) {
        const auto m = itemRe.match(part.trimmed());
        if (!m.hasMatch())
            return false;
        if (!allowedChannels.contains(m.captured(3)))
            return false;
    }
    return true;
}

QStringList inferWineModulesFromPaths(const QStringList &relativeFiles)
{
    QStringList modules;
    for (const QString &path : relativeFiles) {
        const QStringList parts = path.split(QLatin1Char('/'), QString::SkipEmptyParts);
        if (parts.isEmpty())
            continue;
        QString mod;
        if ((parts[0] == QLatin1String("dlls") || parts[0] == QLatin1String("programs") || parts[0] == QLatin1String("libs"))
                && parts.size() >= 2) {
            mod = parts[0] + QLatin1Char('/') + parts[1];
        } else if (parts[0] == QLatin1String("server") || parts[0] == QLatin1String("loader")) {
            mod = parts[0];
        }
        if (!mod.isEmpty() && !modules.contains(mod))
            modules.append(mod);
    }
    return modules;
}

bool isWineSelfHealEligibleFailure(const QString &reason, const QString &failureOwner)
{
    if (failureOwner == QLatin1String("wine_code"))
        return true;
    if (failureOwner == QLatin1String("user_configuration")
            || failureOwner == QLatin1String("external_host")
            || failureOwner == QLatin1String("external_artifact")
            || failureOwner == QLatin1String("package"))
        return false;
    static const QSet<QString> eligibleReasons{
        QStringLiteral("wine_unimplemented_api"),
        QStringLiteral("startup_access_violation"),
        QStringLiteral("application_error_window"),
        QStringLiteral("blank_window"),
        QStringLiteral("window_timeout"),
        QStringLiteral("launch_window_timeout"),
        QStringLiteral("window_stability_unverified"),
        QStringLiteral("application_exited"),
        QStringLiteral("launch_error_log"),
        QStringLiteral("installer_failed"),
        QStringLiteral("installer_timeout"),
        QStringLiteral("no_program_entry"),
        QStringLiteral("coreclr_gc_os_initialization_failed"),
        QStringLiteral("wine_conpty_unsupported"),
        QStringLiteral("shader_compiler_resource_array"),
        QStringLiteral("unverified"),
    };
    return eligibleReasons.contains(reason);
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

namespace {

QString resolveSourceBaselineRuntime(const Paths &paths, const QJsonObject &config,
                                     const QString &sourceCanon, const QString &sourceVersion,
                                     QString *detectedVersionOut = nullptr)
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
    for (const auto *lib : {"lib/wine", "lib64/wine", "lib/x86_64-linux-gnu/wine"}) {
        const QString rel = QString::fromLatin1(lib);
        const QString full = runtimeDir + QLatin1Char('/') + rel;
        if (QFileInfo(full + QStringLiteral("/x86_64-unix")).isDir()
                && QFileInfo(full + QStringLiteral("/x86_64-windows")).isDir())
            return rel;
    }
    return QStringLiteral("lib/wine");
}

} // namespace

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

    if (!QFileInfo(buildDir + QStringLiteral("/Makefile")).isFile()) {
        QProcessEnvironment cfgEnv = QProcessEnvironment::systemEnvironment();
        const QString ccache = QStandardPaths::findExecutable(QStringLiteral("ccache"));
        if (!ccache.isEmpty()) {
            cfgEnv.insert(QStringLiteral("CC"), QStringLiteral("ccache gcc"));
            cfgEnv.insert(QStringLiteral("CXX"), QStringLiteral("ccache g++"));
        }
        QProcess cfgProc;
        cfgProc.setWorkingDirectory(buildDir);
        cfgProc.setProcessEnvironment(cfgEnv);
        const QString archOpt = !QStandardPaths::findExecutable(QStringLiteral("i686-w64-mingw32-gcc")).isEmpty()
            ? QStringLiteral("--enable-archs=i386,x86_64")
            : QStringLiteral("--enable-archs=x86_64");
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

    const int jobs = qBound(1, config[QStringLiteral("build_jobs")].toInt(defaultBuildJobs()), 16);
    const auto buildRes = command(QStringLiteral("make"), {
        QStringLiteral("-C"), buildDir, QStringLiteral("-j%1").arg(jobs)
    }, 2700000);
    if (buildRes.exitCode != 0) {
        const QString out = QString::fromUtf8(buildRes.error + "\n" + buildRes.output).trimmed().right(2000);
        throw Error(bi("编译 Wine 源码失败（退出码 %1）：%2", "Compiling Wine source failed (exit code %1): %2")
                        .arg(buildRes.exitCode).arg(out), 1);
    }

    QDir(runtimeDir).removeRecursively();
    const auto instRes = command(QStringLiteral("make"), {
        QStringLiteral("-C"), buildDir, QStringLiteral("install"), QStringLiteral("prefix=") + runtimeDir
    }, 600000);
    if (instRes.exitCode != 0) {
        QDir(runtimeDir).removeRecursively();
        const QString out = QString::fromUtf8(instRes.error + "\n" + instRes.output).trimmed().right(2000);
        throw Error(bi("安装编译后的 Wine 运行时失败（退出码 %1）：%2", "Installing built Wine runtime failed (exit code %1): %2")
                        .arg(instRes.exitCode).arg(out), 1);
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

QJsonObject toolSearchWineSource(const QString &sourceRoot, const QString &query,
                                 const QString &subdir, int maxResults)
{
    const QString rootCanon = QFileInfo(sourceRoot).canonicalFilePath();
    if (rootCanon.isEmpty() || !QFileInfo(rootCanon).isDir())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_source_root")}};
    const QString trimmedQuery = query.trimmed();
    if (trimmedQuery.isEmpty() || trimmedQuery.size() > 200)
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_query")}};
    QString searchBase = rootCanon;
    if (!subdir.trimmed().isEmpty()) {
        const QString cleanSub = subdir.trimmed();
        if (cleanSub.startsWith('/') || cleanSub.contains(QStringLiteral("..")) || cleanSub.contains('\\'))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_subdir")}};
        const QString cand = QFileInfo(rootCanon + QLatin1Char('/') + cleanSub).canonicalFilePath();
        if (cand.isEmpty() || !containedPath(cand, rootCanon))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("subdir_not_found")}};
        searchBase = cand;
    }
    const int limit = qBound(1, maxResults, 60);
    const bool singleFile = QFileInfo(searchBase).isFile();
    QJsonArray matches;
    bool truncated = false;
    const QString rgBin = QStandardPaths::findExecutable(QStringLiteral("rg"));
    if (!rgBin.isEmpty()) {
        QStringList rgArgs{
            QStringLiteral("--with-filename"), QStringLiteral("--no-heading"),
            QStringLiteral("--line-number"), QStringLiteral("--fixed-strings"),
            QStringLiteral("--max-count"), singleFile ? QStringLiteral("30") : QStringLiteral("8"),
        };
        if (!singleFile) {
            rgArgs << QStringLiteral("--glob") << QStringLiteral("!*tests*")
                   << QStringLiteral("--glob") << QStringLiteral("*.{c,h,cpp,hpp,idl,spec}");
        }
        rgArgs << QStringLiteral("--") << trimmedQuery << searchBase;
        const auto res = command(rgBin, rgArgs, 15000);
        int totalBytes = 0;
        const QString out = QString::fromUtf8(res.output);
        for (const QString &line : out.split(QLatin1Char('\n'), QString::SkipEmptyParts)) {
            if (matches.size() >= limit || totalBytes >= MaxSearchOutputBytes) {
                truncated = true;
                break;
            }
            const int firstColon = line.indexOf(QLatin1Char(':'));
            const int secondColon = firstColon > 0 ? line.indexOf(QLatin1Char(':'), firstColon + 1) : -1;
            if (firstColon <= 0 || secondColon <= firstColon)
                continue;
            const QString fileAbs = line.left(firstColon);
            const int lineNo = line.mid(firstColon + 1, secondColon - firstColon - 1).toInt();
            const QString snippet = line.mid(secondColon + 1).trimmed().left(240);
            const QString rel = QDir(rootCanon).relativeFilePath(fileAbs);
            matches.append(QJsonObject{
                {QStringLiteral("file"), rel},
                {QStringLiteral("line"), lineNo},
                {QStringLiteral("text"), snippet},
            });
            totalBytes += rel.size() + snippet.size() + 16;
        }
    } else {
        int totalBytes = 0;
        auto scanFile = [&](const QString &fp, int perFileCap) {
            QFile f(fp);
            if (!f.open(QIODevice::ReadOnly))
                return;
            int lineNo = 0;
            int perFile = 0;
            while (!f.atEnd() && perFile < perFileCap) {
                if (matches.size() >= limit || totalBytes >= MaxSearchOutputBytes) {
                    truncated = true;
                    break;
                }
                ++lineNo;
                const QString line = QString::fromUtf8(f.readLine());
                if (line.contains(trimmedQuery)) {
                    const QString rel = QDir(rootCanon).relativeFilePath(fp);
                    const QString snippet = line.trimmed().left(240);
                    matches.append(QJsonObject{
                        {QStringLiteral("file"), rel},
                        {QStringLiteral("line"), lineNo},
                        {QStringLiteral("text"), snippet},
                    });
                    totalBytes += rel.size() + snippet.size() + 16;
                    ++perFile;
                }
            }
        };
        if (singleFile) {
            scanFile(searchBase, 30);
        } else {
            QDirIterator it(searchBase, QStringList{QStringLiteral("*.c"), QStringLiteral("*.h"), QStringLiteral("*.idl"), QStringLiteral("*.spec")},
                            QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
            while (it.hasNext() && matches.size() < limit && totalBytes < MaxSearchOutputBytes) {
                const QString fp = it.next();
                if (fp.contains(QStringLiteral("/tests/")))
                    continue;
                scanFile(fp, 5);
            }
        }
    }
    return QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("query"), trimmedQuery},
        {QStringLiteral("count"), matches.size()},
        {QStringLiteral("truncated"), truncated},
        {QStringLiteral("matches"), matches},
    };
}

QJsonObject toolReadWineSource(const QString &sourceRoot, const QString &relativePath,
                               int startLine, int lineCount)
{
    const QString rootCanon = QFileInfo(sourceRoot).canonicalFilePath();
    if (rootCanon.isEmpty() || !QFileInfo(rootCanon).isDir())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_source_root")}};
    if (relativePath.isEmpty() || relativePath.startsWith('/') || relativePath.contains(QStringLiteral("..")) || relativePath.contains('\\'))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_path")}};
    const QString target = QFileInfo(rootCanon + QLatin1Char('/') + relativePath).canonicalFilePath();
    if (target.isEmpty() || !containedPath(target, rootCanon) || !QFileInfo(target).isFile())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("file_not_found")}};
    QFile file(target);
    if (!file.open(QIODevice::ReadOnly))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("open_failed")}};
    const int begin = qMax(1, startLine);
    const int count = qBound(1, lineCount, MaxReadLines);
    const int end = begin + count - 1;
    QStringList lines;
    int current = 0;
    while (!file.atEnd()) {
        const QByteArray raw = file.readLine();
        ++current;
        if (current < begin)
            continue;
        if (current > end)
            break;
        QString text = QString::fromUtf8(raw);
        while (text.endsWith('\n') || text.endsWith('\r'))
            text.chop(1);
        lines.append(QStringLiteral("%1: %2").arg(current).arg(text.left(400)));
    }
    return QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("file"), relativePath},
        {QStringLiteral("start_line"), begin},
        {QStringLiteral("end_line"), lines.isEmpty() ? 0 : (begin + lines.size() - 1)},
        {QStringLiteral("content"), lines.join(QLatin1Char('\n'))},
    };
}

QJsonObject toolInspectBinaryPe(const QString &binaryPath, const QString &faultRvaHex,
                                const QString &symbolFilter)
{
    const QString canon = QFileInfo(binaryPath).canonicalFilePath();
    if (canon.isEmpty() || !QFileInfo(canon).isFile())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("binary_not_found")}};
    QJsonObject out{
        {QStringLiteral("ok"), true},
        {QStringLiteral("file"), QFileInfo(canon).fileName()},
        {QStringLiteral("size"), double(QFileInfo(canon).size())},
    };
    const QString objdump = !QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump")).isEmpty()
        ? QStandardPaths::findExecutable(QStringLiteral("x86_64-w64-mingw32-objdump"))
        : QStandardPaths::findExecutable(QStringLiteral("objdump"));
    if (objdump.isEmpty()) {
        out[QStringLiteral("note")] = QStringLiteral("objdump_unavailable");
        return out;
    }

    const auto hdrRes = command(objdump, {QStringLiteral("-p"), canon}, 15000);
    quint64 imageBase = 0x180000000ULL;
    if (hdrRes.exitCode == 0) {
        const QString hdr = QString::fromUtf8(hdrRes.output);
        static const QRegularExpression baseRe(QStringLiteral("ImageBase\\s+([0-9A-Fa-f]+)"));
        const auto m = baseRe.match(hdr);
        if (m.hasMatch()) {
            bool ok = false;
            const quint64 parsed = m.captured(1).toULongLong(&ok, 16);
            if (ok)
                imageBase = parsed;
        }
        out[QStringLiteral("image_base")] = QStringLiteral("0x%1").arg(imageBase, 0, 16);
        QStringList imports;
        static const QRegularExpression dllRe(QStringLiteral("DLL Name:\\s*(\\S+)"));
        auto it = dllRe.globalMatch(hdr);
        while (it.hasNext() && imports.size() < 40)
            imports.append(it.next().captured(1));
        out[QStringLiteral("imported_dlls")] = jsonArray(imports);
    }

    const QString rvaClean = faultRvaHex.trimmed();
    if (!rvaClean.isEmpty()) {
        QString hex = rvaClean;
        if (hex.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
            hex = hex.mid(2);
        bool ok = false;
        const quint64 rva = hex.toULongLong(&ok, 16);
        if (ok && rva > 0 && rva < 0x40000000ULL) {
            const quint64 targetAddr = imageBase + rva;
            const quint64 startAddr = targetAddr > 0x60 ? targetAddr - 0x60 : imageBase;
            const quint64 stopAddr = targetAddr + 0x60;
            const auto disRes = command(objdump, {
                QStringLiteral("-d"),
                QStringLiteral("--start-address=0x%1").arg(startAddr, 0, 16),
                QStringLiteral("--stop-address=0x%1").arg(stopAddr, 0, 16),
                canon
            }, 15000);
            if (disRes.exitCode == 0)
                out[QStringLiteral("disassembly")] = QString::fromUtf8(disRes.output).left(6000);
        }
    }

    const QString sym = symbolFilter.trimmed();
    if (!sym.isEmpty() && sym.size() <= 120) {
        const auto symRes = command(objdump, {QStringLiteral("-t"), canon}, 15000);
        if (symRes.exitCode == 0) {
            QStringList matched;
            for (const QString &line : QString::fromUtf8(symRes.output).split(QLatin1Char('\n'), QString::SkipEmptyParts)) {
                if (line.contains(sym, Qt::CaseInsensitive)) {
                    matched.append(line.trimmed().left(200));
                    if (matched.size() >= 25)
                        break;
                }
            }
            out[QStringLiteral("symbols")] = jsonArray(matched);
        }
    }
    return out;
}

QJsonObject toolAnalyzeBinaryRea(const Paths &paths, const QString &binaryPath)
{
    const QString canon = QFileInfo(binaryPath).canonicalFilePath();
    if (canon.isEmpty() || !QFileInfo(canon).isFile())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("binary_not_found")}};
    try {
        const bool hasRea = !findRea(paths).isEmpty();
        const auto analysis = analyze(paths, canon, hasRea, false);
        QJsonObject summary{
            {QStringLiteral("ok"), true},
            {QStringLiteral("rea_used"), hasRea},
            {QStringLiteral("arch"), analysis.plan[QStringLiteral("arch")]},
            {QStringLiteral("installer"), analysis.plan[QStringLiteral("installer")]},
            {QStringLiteral("framework"), analysis.plan[QStringLiteral("framework")]},
            {QStringLiteral("evidence"), analysis.plan[QStringLiteral("evidence")]},
            {QStringLiteral("imports"), analysis.plan[QStringLiteral("imports")]},
            {QStringLiteral("delay_imports"), analysis.plan[QStringLiteral("delay_imports")]},
            {QStringLiteral("notes"), analysis.plan[QStringLiteral("notes")]},
        };
        return summary;
    } catch (const Error &error) {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromUtf8(error.what()).left(600)}};
    }
}

QJsonObject toolInspectSnapshotPath(const QString &snapshotDir, const QString &relativePath)
{
    if (snapshotDir.trimmed().isEmpty())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("snapshot_unavailable")}};
    const QString prefixRoot = QFileInfo(snapshotDir + QStringLiteral("/prefix")).canonicalFilePath();
    if (prefixRoot.isEmpty() || !QFileInfo(prefixRoot).isDir())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("snapshot_prefix_not_found")}};
    QString cleanRel = relativePath.trimmed();
    cleanRel.replace(QLatin1Char('\\'), QLatin1Char('/'));
    while (cleanRel.startsWith(QStringLiteral("./")))
        cleanRel = cleanRel.mid(2);
    if (cleanRel.startsWith(QLatin1Char('/')) || cleanRel.contains(QStringLiteral("..")))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_path")}};
    for (QChar ch : cleanRel) {
        if (!ch.isPrint() || ch == QLatin1Char('\n') || ch == QLatin1Char('\r'))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_path")}};
    }
    const QString candidate = cleanRel.isEmpty() ? prefixRoot : (prefixRoot + QLatin1Char('/') + cleanRel);
    const QFileInfo info(candidate);
    if (!info.exists())
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("path_not_found")}, {QStringLiteral("path"), cleanRel}};
    const QString canon = info.canonicalFilePath();
    if (canon.isEmpty() || (canon != prefixRoot && !containedPath(canon, prefixRoot)))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("path_outside_snapshot")}};
    if (info.isDir()) {
        QJsonArray entries;
        const QDir dir(canon);
        const auto list = dir.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot, QDir::Name);
        int count = 0;
        for (const QFileInfo &e : list) {
            if (count >= 80)
                break;
            entries.append(QJsonObject{
                {QStringLiteral("name"), e.fileName()},
                {QStringLiteral("type"), e.isDir() ? QStringLiteral("dir") : QStringLiteral("file")},
                {QStringLiteral("size"), double(e.isFile() ? e.size() : 0)},
            });
            ++count;
        }
        return QJsonObject{
            {QStringLiteral("ok"), true},
            {QStringLiteral("type"), QStringLiteral("dir")},
            {QStringLiteral("path"), cleanRel},
            {QStringLiteral("total_entries"), list.size()},
            {QStringLiteral("truncated"), list.size() > 80},
            {QStringLiteral("entries"), entries},
        };
    }
    QJsonObject out{
        {QStringLiteral("ok"), true},
        {QStringLiteral("type"), QStringLiteral("file")},
        {QStringLiteral("path"), cleanRel},
        {QStringLiteral("size"), double(info.size())},
        {QStringLiteral("readable"), info.isReadable()},
        {QStringLiteral("executable"), info.isExecutable()},
    };
    QFile f(canon);
    if (f.open(QIODevice::ReadOnly)) {
        const QByteArray head = f.read(64);
        out[QStringLiteral("head_hex")] = QString::fromLatin1(head.toHex());
    }
    if (info.size() >= 0 && info.size() <= 32LL * 1024 * 1024) {
        out[QStringLiteral("sha256")] = sha256(canon);
    }
    return out;
}

WineBuildResult applyAndBuildWinePatch(const Paths &paths, const QJsonObject &config,
                                       const QString &sourceRoot, const QJsonArray &edits,
                                       const QStringList &requestedModules,
                                       const QString &overlayOutputDir)
{
    WineBuildResult result;
    const QString srcCanon = QFileInfo(sourceRoot).canonicalFilePath();
    if (srcCanon.isEmpty() || !QFileInfo(srcCanon + QStringLiteral("/configure")).isFile()) {
        result.error = bi("无效的 Wine 源码目录。", "Invalid Wine source directory.");
        return result;
    }
    if (edits.isEmpty() || edits.size() > MaxPatchFiles * 4) {
        result.error = bi("补丁修改列表为空或超过单次允许数量。", "Patch edit list is empty or exceeds safety limit.");
        return result;
    }

    QStringList touchedFiles;
    for (const auto &item : edits) {
        const auto edit = item.toObject();
        const QString rel = value(edit, "file").trimmed();
        if (!validateWinePatchPath(rel)) {
            result.error = bi("拒绝修改受限或非法路径：%1", "Rejected restricted or invalid patch path: %1").arg(rel);
            return result;
        }
        if (value(edit, "target").isEmpty()) {
            result.error = bi("补丁项缺少精确的 target 原文：%1", "Patch edit missing exact target snippet: %1").arg(rel);
            return result;
        }
        if (!touchedFiles.contains(rel))
            touchedFiles.append(rel);
    }
    if (touchedFiles.size() > MaxPatchFiles) {
        result.error = bi("单次补丁最多修改 %1 个文件。", "A single patch may modify at most %1 files.").arg(MaxPatchFiles);
        return result;
    }

    makeDirectory(paths.cache + QStringLiteral("/wine-self-heal"));
    const FileLock buildLock(paths.cache + QStringLiteral("/wine-self-heal/build.lock"));

    const QString configuredBuild = value(config, "build_dir").trimmed();
    QString buildDir;
    QString workSrc;
    bool usingUserSrcDirectly = false;
    if (!configuredBuild.isEmpty() && QFileInfo(configuredBuild + QStringLiteral("/Makefile")).isFile()) {
        buildDir = QFileInfo(configuredBuild).canonicalFilePath();
        const QString makefileSrc = parseBuildDirSrcdir(buildDir);
        if (!makefileSrc.isEmpty() && makefileSrc == srcCanon) {
            // User explicitly provided a pre-warmed build dir pointing at sourceRoot.
            // Refuse if sourceRoot is not a clean git repo so user edits can never be lost.
            if (!QFileInfo(srcCanon + QStringLiteral("/.git")).exists()) {
                result.error = bi("预热构建目录指向非 Git 源码树，为保护原源码已拒绝原地修改。",
                                  "Pre-warmed build directory points to a non-Git source tree; refusing in-place edits.");
                return result;
            }
            const auto st = command(QStringLiteral("git"), {QStringLiteral("-C"), srcCanon, QStringLiteral("status"), QStringLiteral("--porcelain")}, 10000);
            if (st.exitCode != 0 || !st.output.trimmed().isEmpty()) {
                result.error = bi("所选 Wine 源码树存在未提交改动，为保护您的工作已中止原地补丁编译。",
                                  "Wine source tree has uncommitted changes; aborting to protect local work.");
                return result;
            }
            workSrc = srcCanon;
            usingUserSrcDirectly = true;
        }
    }

    if (workSrc.isEmpty()) {
        QString mirrorErr;
        workSrc = ensureManagedMirror(paths, srcCanon, mirrorErr);
        if (workSrc.isEmpty()) {
            result.error = mirrorErr;
            return result;
        }
        const QString key = digest(workSrc.toUtf8()).left(16);
        buildDir = configuredBuild.isEmpty()
            ? (defaultBuildRootDir(paths) + QLatin1Char('/') + key)
            : absolutePath(configuredBuild);
    }

    ScopedMirrorRestore restoreGuard{workSrc, true};

    // Apply all edits cleanly and verify uniqueness.
    for (const auto &item : edits) {
        const auto edit = item.toObject();
        const QString rel = value(edit, "file").trimmed();
        const QString target = value(edit, "target");
        const QString replacement = edit[QStringLiteral("replacement")].toString();
        const QString absPath = QFileInfo(workSrc + QLatin1Char('/') + rel).canonicalFilePath();
        if (absPath.isEmpty() || !containedPath(absPath, workSrc) || !QFileInfo(absPath).isFile()) {
            result.error = bi("补丁目标文件不存在：%1", "Patch target file does not exist: %1").arg(rel);
            return result;
        }
        QString content = QString::fromUtf8(readFile(absPath, 4 * 1024 * 1024));
        const int idx = content.indexOf(target);
        if (idx < 0) {
            result.error = bi("在 %1 中未找到精确匹配的 target 代码片段。", "Exact target snippet not found in %1.").arg(rel);
            return result;
        }
        if (content.indexOf(target, idx + target.size()) >= 0) {
            result.error = bi("在 %1 中匹配到多处相同 target，请提供更多上下文行。", "Multiple occurrences of target found in %1; provide more surrounding context.").arg(rel);
            return result;
        }
        content.replace(idx, target.size(), replacement);
        writeFile(absPath, content.toUtf8());
    }

    // Generate clean unified git diff.
    const auto diffRes = command(QStringLiteral("git"), {QStringLiteral("-C"), workSrc, QStringLiteral("diff")}, 30000);
    if (diffRes.exitCode != 0 || diffRes.output.trimmed().isEmpty()) {
        result.error = bi("补丁未产生有效源码差异。", "Patch produced no effective source diff.");
        return result;
    }
    if (diffRes.output.size() > MaxPatchDiffBytes) {
        result.error = bi("补丁体积超过安全上限（256 KiB）。", "Patch diff exceeds 256 KiB safety limit.");
        return result;
    }
    result.diffText = QString::fromUtf8(diffRes.output);
    result.changedFiles = touchedFiles;

    // Configure out-of-tree build directory if not yet configured.
    makeDirectory(buildDir);
    if (!QFileInfo(buildDir + QStringLiteral("/Makefile")).isFile()) {
        QProcessEnvironment cfgEnv = QProcessEnvironment::systemEnvironment();
        const QString ccache = QStandardPaths::findExecutable(QStringLiteral("ccache"));
        if (!ccache.isEmpty()) {
            cfgEnv.insert(QStringLiteral("CC"), QStringLiteral("ccache gcc"));
            cfgEnv.insert(QStringLiteral("CXX"), QStringLiteral("ccache g++"));
        }
        QProcess cfgProc;
        cfgProc.setWorkingDirectory(buildDir);
        cfgProc.setProcessEnvironment(cfgEnv);
        const QString archOpt = !QStandardPaths::findExecutable(QStringLiteral("i686-w64-mingw32-gcc")).isEmpty()
            ? QStringLiteral("--enable-archs=i386,x86_64")
            : QStringLiteral("--enable-archs=x86_64");
        cfgProc.start(workSrc + QStringLiteral("/configure"), {
            archOpt,
            QStringLiteral("--disable-tests"),
            QStringLiteral("--without-oss"),
        });
        if (!cfgProc.waitForFinished(600000) || cfgProc.exitCode() != 0) {
            result.buildOutput = QString::fromUtf8(cfgProc.readAllStandardError() + cfgProc.readAllStandardOutput()).right(4000);
            result.error = bi("Wine configure 失败。", "Wine configure failed.");
            return result;
        }
    }

    QStringList modules = inferWineModulesFromPaths(touchedFiles);
    static const QRegularExpression validModRe(QStringLiteral("\\A(?:(?:dlls|programs)/[A-Za-z0-9_.-]+|server|loader)\\z"));
    for (const QString &m : requestedModules) {
        const QString clean = m.trimmed();
        if (validModRe.match(clean).hasMatch() && !clean.contains(QStringLiteral("..")) && !modules.contains(clean)) {
            modules.append(clean);
        }
    }
    if (modules.isEmpty()) {
        result.error = bi("无法从修改的文件推导需要编译的 Wine 模块。", "Could not infer Wine modules to compile from modified files.");
        return result;
    }

    // Build exact incremental targets discovered from Wine's Makefile for modified modules.
    const QStringList makeTargets = discoverWineMakeTargets(buildDir, modules);
    if (makeTargets.isEmpty()) {
        result.error = bi("在 Wine 构建目录中未找到对应的可编译目标。", "No buildable Wine targets found in build directory.");
        return result;
    }

    const int jobs = qBound(1, config[QStringLiteral("build_jobs")].toInt(defaultBuildJobs()), 16);
    QStringList makeArgs{QStringLiteral("-C"), buildDir, QStringLiteral("-j%1").arg(jobs)};
    makeArgs << makeTargets;
    const auto makeRes = command(QStringLiteral("make"), makeArgs, 600000);
    result.buildOutput = QString::fromUtf8(makeRes.error + "\n" + makeRes.output).trimmed().right(6000);
    if (makeRes.exitCode != 0) {
        result.error = bi("Wine 模块增量编译失败（退出码 %1）。", "Incremental Wine module compilation failed (exit code %1).").arg(makeRes.exitCode);
        return result;
    }

    // Materialize runtime overlay directory from the source's baseline Wine + freshly built patched artifacts.
    const auto srcInfo = inspectWineSourceTree(srcCanon);
    const QString srcVersion = value(srcInfo, "version");
    QString baseRuntimeVersion;
    QString baseRuntime = resolveSourceBaselineRuntime(paths, config, srcCanon, srcVersion, &baseRuntimeVersion);
    if (baseRuntime.isEmpty()) {
        baseRuntime = wineRuntimeDirectory();
        baseRuntimeVersion = probeWineRuntimeVersion(baseRuntime);
    }
    if (baseRuntime.isEmpty()) {
        result.error = bi("未检测到基础 Wine 运行时目录，无法构建补丁叠加层。", "Base Wine runtime directory not found; cannot build patched overlay.");
        return result;
    }
    if (!parseWineMajorMinor(srcVersion).isEmpty() && !parseWineMajorMinor(baseRuntimeVersion).isEmpty()
            && !wineVersionsMatch(srcVersion, baseRuntimeVersion)) {
        result.error = bi("源码版本（%1）与基础 Wine 运行时（%2）不一致，已拒绝混合叠加；请先编译并绑定源码对应的 Wine 运行时。",
                          "Wine source (%1) does not match base Wine runtime (%2); refusing mixed-version overlay. Build and bind the source Wine runtime first.")
            .arg(srcVersion, baseRuntimeVersion);
        return result;
    }
    QDir(overlayOutputDir).removeRecursively();
    if (!createSymlinkOverlayTree(baseRuntime, overlayOutputDir)) {
        QDir(overlayOutputDir).removeRecursively();
        result.error = bi("无法创建临时 Wine 运行时叠加层。", "Failed to create temporary Wine runtime overlay.");
        return result;
    }

    const QString libDirName = detectLibDirName(baseRuntime);
    QStringList copiedArtifacts;
    for (const QString &target : makeTargets) {
        const QString builtPath = buildDir + QLatin1Char('/') + target;
        if (!QFileInfo(builtPath).isFile())
            continue;
        QString destRel;
        if (target == QLatin1String("server/wineserver")) {
            destRel = QStringLiteral("bin/wineserver");
        } else if (target == QLatin1String("loader/wine")) {
            destRel = QStringLiteral("bin/wine");
        } else {
            const QStringList parts = target.split(QLatin1Char('/'));
            if (parts.size() == 4) {
                // dlls|programs/<mod>/<arch>/<file> -> <lib/wine>/<arch>/<file>
                destRel = libDirName + QLatin1Char('/') + parts[2] + QLatin1Char('/') + parts[3];
            } else if (parts.size() == 3 && parts[2].endsWith(QStringLiteral(".so"))) {
                // dlls/<mod>/<name>.so -> <lib/wine>/x86_64-unix/<name>.so
                destRel = libDirName + QStringLiteral("/x86_64-unix/") + parts[2];
            }
        }
        if (!destRel.isEmpty() && replaceOverlayFile(overlayOutputDir, destRel, builtPath))
            copiedArtifacts.append(destRel);
    }

    // Always restore clean source mirror BEFORE returning (RAII also covers early exits).
    restoreGuard.restore();
    // If we used user's pre-warmed buildDir directly, rebuild the clean baseline object after copying
    // artifacts so future clean builds never inherit stale patched binaries.
    if (usingUserSrcDirectly)
        command(QStringLiteral("make"), QStringList{QStringLiteral("-C"), buildDir, QStringLiteral("-j%1").arg(jobs)} + makeTargets, 300000);

    if (copiedArtifacts.isEmpty()) {
        QDir(overlayOutputDir).removeRecursively();
        result.error = bi("编译完成但未产出可叠加的 Wine 二进制模块。", "Compilation succeeded but produced no overlayable Wine artifacts.");
        return result;
    }

    result.ok = true;
    result.compiledModules = modules;
    result.builtArtifacts = copiedArtifacts;
    result.overlayDir = QFileInfo(overlayOutputDir).canonicalFilePath();
    return result;
}

QJsonObject recordWineSelfHealPatch(Database *db, const Paths &paths, const QJsonObject &record)
{
    const QString sha = value(record, "sha256");
    const QString taskId = value(record, "task_id");
    const QString diffText = value(record, "diff_text");
    if (sha.isEmpty() || diffText.isEmpty())
        throw Error(bi("无效的 Wine 补丁记录。", "Invalid Wine patch record."));

    makeDirectory(patchesDirectory(paths));
    const QString stem = QStringLiteral("%1-%2")
        .arg(sha.left(12), taskId.isEmpty() ? randomHex().left(8) : taskId.left(8));
    const QString patchPath = patchesDirectory(paths) + QLatin1Char('/') + stem + QStringLiteral(".patch");
    const QByteArray fullPatch = formatPatchHeader(record).toUtf8();
    writeFile(patchPath, fullPatch, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    const QString patchDigest = digest(fullPatch);

    QJsonObject stored = record;
    stored[QStringLiteral("patch_path")] = patchPath;
    stored[QStringLiteral("patch_sha256")] = patchDigest;
    stored[QStringLiteral("created_at")] = now();

    if (db) {
        auto nonNull = [](const QString &s) { return s.isNull() ? QStringLiteral("") : s; };
        db->query(
            "INSERT INTO wine_self_heal_patches(task_id,sha256,app_name,wine_version,original_failure_code,"
            "verified_target,changed_files_json,compiled_modules_json,summary,patch_path,patch_sha256,"
            "diff_text,runtime_overlay_dir,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            {
                nonNull(taskId),
                nonNull(sha),
                nonNull(value(record, "app_name")),
                nonNull(value(record, "wine_version")),
                nonNull(value(record, "original_failure_code")),
                nonNull(value(record, "verified_target")),
                nonNull(compact(record[QStringLiteral("changed_files")].toArray())),
                nonNull(compact(record[QStringLiteral("compiled_modules")].toArray())),
                nonNull(value(record, "summary")),
                nonNull(patchPath),
                nonNull(patchDigest),
                nonNull(QString::fromUtf8(fullPatch)),
                nonNull(value(record, "runtime_overlay_dir")),
                stored[QStringLiteral("created_at")].toDouble(),
            });
        const auto row = db->one(QStringLiteral("SELECT last_insert_rowid() AS id"));
        stored[QStringLiteral("id")] = row[QStringLiteral("id")];
    }
    return stored;
}

QJsonArray listWineSelfHealPatches(const Paths &paths, const QString &sha256Filter)
{
    QJsonArray list;
    if (!QFileInfo(paths.database()).isFile())
        return list;
    try {
        Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
        const auto rows = sha256Filter.trimmed().isEmpty()
            ? db.all(QStringLiteral("SELECT * FROM wine_self_heal_patches ORDER BY id DESC LIMIT 100"))
            : db.all(QStringLiteral("SELECT * FROM wine_self_heal_patches WHERE sha256=? ORDER BY id DESC LIMIT 50"),
                     {sha256Filter.trimmed()});
        for (const auto &item : rows) {
            auto obj = item.toObject();
            obj[QStringLiteral("changed_files")] = parseJson(value(obj, "changed_files_json").toUtf8()).toArray();
            obj[QStringLiteral("compiled_modules")] = parseJson(value(obj, "compiled_modules_json").toUtf8()).toArray();
            obj.remove(QStringLiteral("changed_files_json"));
            obj.remove(QStringLiteral("compiled_modules_json"));
            list.append(obj);
        }
    } catch (const Error &) {
        return {};
    }
    return list;
}

QJsonObject exportWineSelfHealPatch(const Paths &paths, const QString &patchIdOrTask,
                                    const QString &destination, bool overwrite)
{
    const QString dest = absolutePath(destination);
    if (!dest.endsWith(QStringLiteral(".patch"), Qt::CaseInsensitive)
            && !dest.endsWith(QStringLiteral(".diff"), Qt::CaseInsensitive))
        throw Error(bi("导出路径须使用 .patch 或 .diff 扩展名。", "Export path must end with .patch or .diff."), 2);
    if (QFileInfo::exists(dest) && !overwrite)
        throw Error(bi("目标补丁文件已存在，请确认覆盖或使用 --overwrite。",
                       "Destination patch file already exists; confirm overwrite or pass --overwrite."), 1);

    Database db(paths.database(), QStringLiteral(":/exeharbor/manager.sql"));
    QJsonObject row;
    bool numeric = false;
    const qint64 idVal = patchIdOrTask.trimmed().toLongLong(&numeric);
    if (numeric && idVal > 0)
        row = db.one(QStringLiteral("SELECT * FROM wine_self_heal_patches WHERE id=?"), {idVal});
    if (row.isEmpty())
        row = db.one(QStringLiteral("SELECT * FROM wine_self_heal_patches WHERE task_id=? ORDER BY id DESC LIMIT 1"), {patchIdOrTask.trimmed()});
    if (row.isEmpty())
        row = db.one(QStringLiteral("SELECT * FROM wine_self_heal_patches WHERE sha256=? ORDER BY id DESC LIMIT 1"), {patchIdOrTask.trimmed()});
    if (row.isEmpty())
        throw Error(bi("未找到对应的已验证 Wine 补丁记录。", "No matching verified Wine patch record was found."), 1);

    QByteArray content = value(row, "diff_text").toUtf8();
    const QString storedPath = value(row, "patch_path");
    if (content.isEmpty() && !storedPath.isEmpty() && QFileInfo(storedPath).isFile())
        content = readFile(storedPath, MaxPatchDiffBytes * 2);
    if (content.isEmpty())
        throw Error(bi("补丁内容为空，无法导出。", "Patch content is empty and cannot be exported."), 1);

    makeDirectory(QFileInfo(dest).absolutePath());
    writeFile(dest, content, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    return QJsonObject{
        {QStringLiteral("id"), row[QStringLiteral("id")]},
        {QStringLiteral("path"), dest},
        {QStringLiteral("sha256"), digest(content)},
        {QStringLiteral("bytes"), double(content.size())},
        {QStringLiteral("app_name"), row[QStringLiteral("app_name")]},
        {QStringLiteral("verified_target"), row[QStringLiteral("verified_target")]},
    };
}

WineSelfHealOutcome runPreinstallWineSelfHeal(const Paths &paths, Database *db,
                                              const WineSelfHealRequest &request,
                                              const WineSelfHealCallbacks &callbacks)
{
    WineSelfHealOutcome outcome;
    if (!callbacks.askModel || !callbacks.runTrial || !callbacks.verifyReadiness) {
        outcome.failureSummary = bi("自修复回调未完整配置。", "Self-heal callbacks are incomplete.");
        return outcome;
    }

    const auto config = loadWineSelfHealConfig(paths);
    if (config[QStringLiteral("enabled")] != true) {
        outcome.failureSummary = bi("未启用 Wine 代码自修复。", "Wine self-healing is disabled.");
        return outcome;
    }
    QString sourceRoot = resolvedSourceDirFromConfig(paths, config);
    if (sourceRoot.isEmpty() && value(config, "source_mode") == QLatin1String("remote")) {
        try {
            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("sync_source"),
                                     bi("正在同步远程服务器 Wine 源码…", "Syncing remote server Wine source…"), {});
            const auto synced = syncRemoteWineSource(paths, config);
            sourceRoot = value(synced, "canonical_path");
        } catch (const Error &err) {
            outcome.failureSummary = QString::fromUtf8(err.what());
            return outcome;
        }
    }
    const auto sourceInfo = inspectWineSourceTree(sourceRoot);
    if (sourceInfo[QStringLiteral("valid")] != true) {
        outcome.failureSummary = value(sourceInfo, "message");
        return outcome;
    }
    if (!callbacks.buildPatch) {
        const auto tc = inspectToolchain();
        if (tc[QStringLiteral("ready")] != true) {
            outcome.failureSummary = bi("缺少 Wine 编译环境（%1），请先安装编译依赖：%2",
                                        "Missing Wine build environment (%1). Install first: %2")
                .arg(strings(tc[QStringLiteral("missing")].toArray()).join(QStringLiteral(", ")),
                     value(tc, "install_command"));
            return outcome;
        }
        const QString srcVer = value(sourceInfo, "version");
        if (!parseWineMajorMinor(srcVer).isEmpty() && !parseWineMajorMinor(request.wineVersion).isEmpty()
                && !wineVersionsMatch(srcVer, request.wineVersion)) {
            outcome.failureSummary = bi("已启用 Wine 源码自修复（%1），但当前运行的 Wine 为 %2；请先在「设置 → Wine 代码自修复」中编译并绑定源码对应的 Wine。",
                                        "Wine source self-heal is configured for %1, but active Wine is %2. Build and bind the source Wine runtime first.")
                .arg(srcVer, request.wineVersion);
            return outcome;
        }
    }

    const int maxPatchRounds = qBound(MinIterations, config[QStringLiteral("max_iterations")].toInt(4), MaxIterations);
    const int maxToolTurns = qMax(32, maxPatchRounds * 8);

    QJsonArray conversation;
    const QString sysPrompt = selfHealSystemPrompt();
    conversation.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("system")}, {QStringLiteral("content"), sysPrompt}});
    if (callbacks.onDialogue)
        callbacks.onDialogue(QStringLiteral("system"), sysPrompt);

    const long pageSize = ::sysconf(_SC_PAGESIZE);
    const QJsonObject initialPayload{
        {QStringLiteral("stage"), QStringLiteral("wine_self_heal")},
        {QStringLiteral("app_name"), request.appName},
        {QStringLiteral("sha256"), request.sha256},
        {QStringLiteral("host_arch"), QSysInfo::currentCpuArchitecture()},
        {QStringLiteral("host_page_size"), pageSize > 0 ? int(pageSize) : 4096},
        {QStringLiteral("target_arch"), value(request.plan, "arch")},
        {QStringLiteral("windows_version"), value(request.plan, "win_version")},
        {QStringLiteral("recipe"), request.plan[QStringLiteral("recipe")].toObject()},
        {QStringLiteral("snapshot_available"), !request.snapshotDir.isEmpty()},
        {QStringLiteral("wine_version"), request.wineVersion},
        {QStringLiteral("wine_source_version"), sourceInfo[QStringLiteral("version")]},
        {QStringLiteral("acceptance_target"), request.acceptanceTarget},
        {QStringLiteral("require_login"), request.requireLogin},
        {QStringLiteral("original_failure_code"), request.originalFailureCode},
        {QStringLiteral("original_failure_owner"), request.originalFailureOwner},
        {QStringLiteral("max_patch_iterations"), maxPatchRounds},
        {QStringLiteral("max_tool_turns"), maxToolTurns},
        {QStringLiteral("evidence"), summarizeTrialEvidenceForAi(request.initialEvidence)},
    };
    const QString initialUser = compact(initialPayload);
    conversation.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("user")}, {QStringLiteral("content"), initialUser}});
    if (callbacks.onDialogue)
        callbacks.onDialogue(QStringLiteral("user"), initialUser);

    int patchRounds = 0;
    for (int turn = 1; turn <= maxToolTurns; ++turn) {
        taskCancellationPoint();
        const QJsonObject reply = callbacks.askModel(conversation);
        taskCancellationPoint();
        const QString replyText = compact(reply);
        conversation.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("assistant")}, {QStringLiteral("content"), replyText}});
        if (callbacks.onDialogue)
            callbacks.onDialogue(QStringLiteral("assistant"), replyText);

        const QString action = value(reply, "action");
        ++outcome.toolCalls;
        QJsonObject toolResult;

        if (action == QLatin1String("stop_self_heal")) {
            outcome.failureSummary = value(reply, "summary").isEmpty()
                ? bi("AI 判断当前故障不适合通过 Wine 源码补丁修复。", "AI concluded this failure cannot be safely fixed by a Wine source patch.")
                : value(reply, "summary");
            return outcome;
        }
        if (action == QLatin1String("re_analyze_binary")) {
            const QString target = value(reply, "target").isEmpty() ? QStringLiteral("entry") : value(reply, "target");
            const QString binPath = resolveTargetBinaryPath(request, target, {});
            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("re_analyze_binary"),
                                     bi("AI 正在调用 REA/Ghidra 逆向分析目标二进制…", "AI running REA/Ghidra reverse analysis on target binary…"),
                                     {{QStringLiteral("target"), target}});
            toolResult = binPath.isEmpty()
                ? QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("target_binary_unavailable")}}
                : toolAnalyzeBinaryRea(paths, binPath);
        } else if (action == QLatin1String("re_inspect_pe")) {
            const QString target = value(reply, "target").isEmpty() ? QStringLiteral("wine_dll") : value(reply, "target");
            const QString dllName = value(reply, "dll_name");
            const QString binPath = resolveTargetBinaryPath(request, target, dllName, value(reply, "arch"));
            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("re_inspect_pe"),
                                     bi("AI 正在反汇编与分析 PE/DLL 符号（%1）…", "AI inspecting PE/DLL disassembly and symbols (%1)…")
                                         .arg(dllName.isEmpty() ? target : dllName),
                                     {{QStringLiteral("target"), target}, {QStringLiteral("dll_name"), dllName}});
            toolResult = binPath.isEmpty()
                ? QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("target_binary_unavailable")}}
                : toolInspectBinaryPe(binPath, value(reply, "fault_rva"), value(reply, "symbol_filter"));
        } else if (action == QLatin1String("wine_trace_probe")) {
            const QString channels = value(reply, "channels").trimmed();
            if (!validateWineDebugChannels(channels)) {
                toolResult = QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_winedebug_channels")}};
            } else {
                if (callbacks.onProgress)
                    callbacks.onProgress(QStringLiteral("wine_trace_probe"),
                                         bi("AI 正在沙箱中采集定向 Wine 调试日志（%1）…", "AI collecting isolated Wine debug trace (%1)…").arg(channels),
                                         {{QStringLiteral("channels"), channels}});
                try {
                    const QJsonObject probeReport = callbacks.runTrial(QString{}, channels);
                    toolResult = QJsonObject{
                        {QStringLiteral("ok"), true},
                        {QStringLiteral("channels"), channels},
                        {QStringLiteral("evidence"), summarizeTrialEvidenceForAi(probeReport)},
                    };
                } catch (const Error &err) {
                    toolResult = QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromUtf8(err.what()).left(600)}};
                }
            }
        } else if (action == QLatin1String("inspect_snapshot_path")) {
            const QString relPath = value(reply, "path");
            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("inspect_snapshot_path"),
                                     bi("AI 正在检查试装容器快照路径：%1", "AI inspecting installed snapshot path: %1")
                                         .arg(relPath.isEmpty() ? QStringLiteral("/") : relPath),
                                     {{QStringLiteral("path"), relPath}});
            toolResult = toolInspectSnapshotPath(request.snapshotDir, relPath);
        } else if (action == QLatin1String("wine_source_search")) {
            const QString query = value(reply, "query");
            const QString subdir = !value(reply, "subdir").trimmed().isEmpty()
                ? value(reply, "subdir")
                : value(reply, "file");
            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("wine_source_search"),
                                     bi("AI 正在检索 Wine 源码：%1", "AI searching Wine source: %1").arg(query),
                                     {{QStringLiteral("query"), query}, {QStringLiteral("subdir"), subdir}});
            toolResult = toolSearchWineSource(sourceRoot, query, subdir);
        } else if (action == QLatin1String("wine_source_read")) {
            const QString file = value(reply, "file");
            const int startLine = reply[QStringLiteral("start_line")].toInt(1);
            const int lineCount = reply[QStringLiteral("line_count")].toInt(100);
            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("wine_source_read"),
                                     bi("AI 正在精读 Wine 源码：%1:%2", "AI reading Wine source: %1:%2").arg(file).arg(startLine),
                                     {{QStringLiteral("file"), file}, {QStringLiteral("start_line"), startLine}});
            toolResult = toolReadWineSource(sourceRoot, file, startLine, lineCount);
        } else if (action == QLatin1String("apply_and_verify_patch")) {
            if (patchRounds >= maxPatchRounds) {
                outcome.failureSummary = bi("已达到预安装 Wine 代码自修复最大验证轮数（%1 轮）。",
                                            "Reached maximum preinstall Wine self-heal verification rounds (%1).").arg(maxPatchRounds);
                return outcome;
            }
            ++patchRounds;
            outcome.iterations = patchRounds;
            const QJsonArray edits = reply[QStringLiteral("edits")].toArray();
            const QStringList requestedMods = strings(reply[QStringLiteral("modules")].toArray());
            const QString summary = value(reply, "summary").trimmed();

            if (callbacks.onProgress)
                callbacks.onProgress(QStringLiteral("compiling"),
                                     bi("第 %1/%2 轮：正在增量编译修补后的 Wine 模块…",
                                        "Round %1/%2: incrementally compiling patched Wine module(s)…").arg(patchRounds).arg(maxPatchRounds),
                                     {{QStringLiteral("round"), patchRounds}, {QStringLiteral("max_rounds"), maxPatchRounds}});

            makeDirectory(paths.cache + QStringLiteral("/wine-self-heal"));
            QTemporaryDir stagingOverlay(paths.cache + QStringLiteral("/wine-self-heal/overlay-XXXXXX"));
            if (!stagingOverlay.isValid()) {
                outcome.failureSummary = bi("无法创建临时 Wine 补丁叠加目录。", "Failed to create temporary Wine patch overlay directory.");
                return outcome;
            }
            const QString overlayWorkDir = stagingOverlay.filePath(QStringLiteral("runtime"));
            const WineBuildResult buildRes = callbacks.buildPatch
                ? callbacks.buildPatch(sourceRoot, edits, requestedMods, overlayWorkDir)
                : applyAndBuildWinePatch(paths, config, sourceRoot, edits, requestedMods, overlayWorkDir);

            if (!buildRes.ok) {
                toolResult = QJsonObject{
                    {QStringLiteral("ok"), false},
                    {QStringLiteral("phase"), QStringLiteral("compile")},
                    {QStringLiteral("error"), buildRes.error},
                    {QStringLiteral("build_output"), buildRes.buildOutput.right(3000)},
                };
            } else {
                if (callbacks.onProgress)
                    callbacks.onProgress(QStringLiteral("verifying"),
                                         bi("第 %1/%2 轮：编译成功，正在使用修补版 Wine 执行隔离预安装验证…",
                                            "Round %1/%2: build succeeded; running isolated preinstall verification with patched Wine…")
                                             .arg(patchRounds).arg(maxPatchRounds),
                                         {{QStringLiteral("round"), patchRounds},
                                          {QStringLiteral("compiled_modules"), jsonArray(buildRes.compiledModules)}});
                try {
                    taskCancellationPoint();
                    const QJsonObject trialReport = callbacks.runTrial(buildRes.overlayDir, QString{});
                    const QString verifyErr = callbacks.verifyReadiness(trialReport);
                    if (verifyErr.isEmpty()) {
                        // Verification passed! Persist runtime overlay and unified .patch for user delivery.
                        makeDirectory(overlaysDirectory(paths));
                        const QString persistId = QStringLiteral("%1-%2")
                            .arg(request.sha256.left(12), request.taskId.isEmpty() ? randomHex().left(8) : request.taskId.left(8));
                        const QString persistedOverlay = overlaysDirectory(paths) + QLatin1Char('/') + persistId;
                        QDir(persistedOverlay).removeRecursively();
                        if (!QDir().rename(buildRes.overlayDir, persistedOverlay)) {
                            // Cross-filesystem fallback (e.g. cache on different mount than data dir).
                            const auto mvRes = command(QStringLiteral("cp"), {QStringLiteral("-a"), buildRes.overlayDir, persistedOverlay}, 60000);
                            if (mvRes.exitCode != 0)
                                throw Error(bi("无法持久化已验证的 Wine 运行时叠加层。", "Failed to persist verified Wine runtime overlay."));
                        }
                        try {
                            const QString verifiedTarget = request.requireLogin
                                ? QStringLiteral("login_window")
                                : (value(trialReport, "mode").isEmpty() ? QStringLiteral("main_window") : value(trialReport, "mode"));
                            const QJsonObject patchInput{
                                {QStringLiteral("task_id"), request.taskId},
                                {QStringLiteral("sha256"), request.sha256},
                                {QStringLiteral("app_name"), request.appName},
                                {QStringLiteral("wine_version"), request.wineVersion},
                                {QStringLiteral("original_failure_code"), request.originalFailureCode},
                                {QStringLiteral("verified_target"), verifiedTarget},
                                {QStringLiteral("changed_files"), jsonArray(buildRes.changedFiles)},
                                {QStringLiteral("compiled_modules"), jsonArray(buildRes.compiledModules)},
                                {QStringLiteral("summary"), summary.isEmpty()
                                    ? bi("已修复 %1 并通过预安装验收。", "Fixed %1 and passed preinstall verification.").arg(request.originalFailureCode)
                                    : summary},
                                {QStringLiteral("diff_text"), buildRes.diffText},
                                {QStringLiteral("runtime_overlay_dir"), persistedOverlay},
                            };
                            outcome.patchRecord = recordWineSelfHealPatch(db, paths, patchInput);
                        } catch (...) {
                            QDir(persistedOverlay).removeRecursively();
                            throw;
                        }
                        outcome.verified = true;
                        outcome.verifiedReport = trialReport;
                        outcome.runtimeOverlayDir = persistedOverlay;
                        return outcome;
                    }
                    toolResult = QJsonObject{
                        {QStringLiteral("ok"), false},
                        {QStringLiteral("phase"), QStringLiteral("verify")},
                        {QStringLiteral("verify_error"), verifyErr},
                        {QStringLiteral("compiled_modules"), jsonArray(buildRes.compiledModules)},
                        {QStringLiteral("evidence"), summarizeTrialEvidenceForAi(trialReport)},
                    };
                } catch (const Error &err) {
                    toolResult = QJsonObject{
                        {QStringLiteral("ok"), false},
                        {QStringLiteral("phase"), QStringLiteral("verify")},
                        {QStringLiteral("error"), QString::fromUtf8(err.what()).left(800)},
                    };
                }
            }
        } else {
            toolResult = QJsonObject{
                {QStringLiteral("ok"), false},
                {QStringLiteral("error"), QStringLiteral("unknown_action")},
                {QStringLiteral("allowed_actions"), QJsonArray{
                    QStringLiteral("re_analyze_binary"), QStringLiteral("re_inspect_pe"),
                    QStringLiteral("wine_trace_probe"), QStringLiteral("inspect_snapshot_path"),
                    QStringLiteral("wine_source_search"),
                    QStringLiteral("wine_source_read"), QStringLiteral("apply_and_verify_patch"),
                    QStringLiteral("stop_self_heal"),
                }},
            };
        }

        const QString feedback = compact(QJsonObject{
            {QStringLiteral("stage"), QStringLiteral("wine_self_heal")},
            {QStringLiteral("turn"), turn},
            {QStringLiteral("turns_remaining"), maxToolTurns - turn},
            {QStringLiteral("patch_rounds_used"), patchRounds},
            {QStringLiteral("max_patch_iterations"), maxPatchRounds},
            {QStringLiteral("tool"), action},
            {QStringLiteral("result"), toolResult},
        });
        conversation.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("user")}, {QStringLiteral("content"), feedback}});
        if (callbacks.onDialogue)
            callbacks.onDialogue(QStringLiteral("user"), feedback);
    }

    outcome.failureSummary = bi("预安装 Wine 代码自修复已达最大分析轮次，未通过验证。",
                                "Preinstall Wine self-healing reached maximum turns without passing verification.");
    return outcome;
}

} // namespace ExeHarbor
