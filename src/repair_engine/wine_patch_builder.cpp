#include "wineselfheal_internal.h"
#include "i18n.h"
#include "loongarch_runtime.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QThread>
#include <algorithm>
#include <unistd.h>

namespace ExeHarbor {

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
                    || rel.endsWith(QStringLiteral("/x86_64-unix/ntdll.so"))
                    || rel.endsWith(QStringLiteral("/loongarch64-unix/wine"))
                    || rel.endsWith(QStringLiteral("/loongarch64-unix/wine-preloader"))
                    || rel.endsWith(QStringLiteral("/loongarch64-unix/ntdll.so"))
                    || rel.endsWith(QStringLiteral("/aarch64-unix/wine"))
                    || rel.endsWith(QStringLiteral("/aarch64-unix/wine-preloader"))
                    || rel.endsWith(QStringLiteral("/aarch64-unix/ntdll.so"))) {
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
            QStringLiteral("\\A((?:dlls|programs)/[A-Za-z0-9_.-]+)/(x86_64-windows|loongarch64-windows|aarch64-windows|i386-windows)/([^/:\\s]+\\.(?:dll|drv|ocx|cpl|sys|acm|ax|ds|exe|com)):"));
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
        const QString nativeWinDir = hostWineArch() + QStringLiteral("-windows");
        if (mod.startsWith(QStringLiteral("dlls/"))) {
            const QString dll = mod.mid(5);
            const QString file = dll.contains(QLatin1Char('.')) ? dll : (dll + QStringLiteral(".dll"));
            addTarget(QStringLiteral("%1/%2/%3").arg(mod, nativeWinDir, file));
            if (QFileInfo(buildDir + QStringLiteral("/%1/i386-windows").arg(mod)).isDir())
                addTarget(QStringLiteral("%1/i386-windows/%2").arg(mod, file));
        } else if (mod.startsWith(QStringLiteral("programs/"))) {
            const QString prog = mod.mid(9);
            const QString file = prog.contains(QLatin1Char('.')) ? prog : (prog + QStringLiteral(".exe"));
            addTarget(QStringLiteral("%1/%2/%3").arg(mod, nativeWinDir, file));
        }
    }
    return targets;
}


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
    const bool loongHost = isLoongArchHost();
    const QJsonObject loongTc = loongHost ? detectLoongArchToolchain() : QJsonObject{};
    if (loongHost)
        ensureLoongArchCrtSysroot(loongTc);
    const QProcessEnvironment buildEnv = loongHost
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
    if (loongHost)
        applyLoongArchMakefileFixes(buildDir);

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
    const auto makeRes = command(QStringLiteral("make"), makeArgs, 600000, buildEnv);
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
    QString runtimeNativeArch = hostWineArch();
    for (const QString &candArch : wineNativeArchCandidates()) {
        if (QFileInfo(baseRuntime + QLatin1Char('/') + libDirName + QLatin1Char('/') + candArch + QStringLiteral("-unix")).isDir()) {
            runtimeNativeArch = candArch;
            break;
        }
    }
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
                // dlls/<mod>/<name>.so -> <lib/wine>/<nativeArch>-unix/<name>.so
                destRel = libDirName + QLatin1Char('/') + runtimeNativeArch + QStringLiteral("-unix/") + parts[2];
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
        command(QStringLiteral("make"), QStringList{QStringLiteral("-C"), buildDir, QStringLiteral("-j%1").arg(jobs)} + makeTargets, 300000, buildEnv);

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

} // namespace ExeHarbor
