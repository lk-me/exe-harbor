#include "loongarch_runtime.h"
#include "i18n.h"
#include "wineruntime.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QSysInfo>

namespace ExeHarbor {

namespace {

QString usableExecutable(const QString &candidate)
{
    if (candidate.trimmed().isEmpty())
        return {};
    const QFileInfo info(candidate.trimmed());
    if (!info.isFile() || !info.isExecutable())
        return {};
    return info.canonicalFilePath().isEmpty() ? info.absoluteFilePath() : info.canonicalFilePath();
}

QString firstMatchingExecutable(const QStringList &candidates)
{
    for (const QString &c : candidates) {
        if (const QString found = usableExecutable(c); !found.isEmpty())
            return found;
    }
    return {};
}

bool hasLoongArchWineLayout(const QString &directory, QString *libOut = nullptr)
{
    if (libOut)
        libOut->clear();
    const QFileInfo dirInfo(directory);
    if (!dirInfo.isDir())
        return false;
    const QString canon = dirInfo.canonicalFilePath();
    if (canon.isEmpty() || !usableExecutable(canon + QStringLiteral("/bin/wine")).size()
            || !usableExecutable(canon + QStringLiteral("/bin/wineserver")).size())
        return false;
    for (const QString &lib : wineLibraryRelativeCandidates()) {
        const QString base = canon + QLatin1Char('/') + lib;
        if (QFileInfo(base + QStringLiteral("/loongarch64-unix")).isDir()
                && QFileInfo(base + QStringLiteral("/loongarch64-windows")).isDir()) {
            if (libOut)
                *libOut = lib;
            return true;
        }
    }
    return false;
}

} // namespace

QString hostWineArch()
{
    const QString cpu = QSysInfo::currentCpuArchitecture().trimmed().toLower();
    if (cpu == QLatin1String("loong64") || cpu == QLatin1String("loongarch64"))
        return QStringLiteral("loongarch64");
    if (cpu == QLatin1String("arm64") || cpu == QLatin1String("aarch64"))
        return QStringLiteral("aarch64");
    return QStringLiteral("x86_64");
}

bool isLoongArchHost()
{
    return hostWineArch() == QLatin1String("loongarch64");
}

QStringList wineLibraryRelativeCandidates()
{
    return {
        QStringLiteral("lib/wine"),
        QStringLiteral("lib64/wine"),
        QStringLiteral("lib/loongarch64-linux-gnu/wine"),
        QStringLiteral("lib/x86_64-linux-gnu/wine"),
        QStringLiteral("lib/aarch64-linux-gnu/wine"),
    };
}

QStringList wineNativeArchCandidates()
{
    QStringList order;
    const QString host = hostWineArch();
    order.append(host);
    for (const QString &arch : {QStringLiteral("x86_64"), QStringLiteral("loongarch64"), QStringLiteral("aarch64")}) {
        if (!order.contains(arch))
            order.append(arch);
    }
    return order;
}

QString loongArchAssetsDirectory()
{
    const QString envOverride = qEnvironmentVariable("EXEHARBOR_LOONGARCH_ASSETS").trimmed();
    if (!envOverride.isEmpty() && QFileInfo(envOverride + QStringLiteral("/wowbox64.cmake-args")).isFile())
        return QFileInfo(envOverride).canonicalFilePath();

    const QDir appDir(QCoreApplication::applicationDirPath());
    const QStringList candidates{
        appDir.absoluteFilePath(QStringLiteral("tools/loongarch")),
        appDir.absoluteFilePath(QStringLiteral("../tools/loongarch")),
        appDir.absoluteFilePath(QStringLiteral("../../tools/loongarch")),
        appDir.absoluteFilePath(QStringLiteral("../libexec/exeharbor/loongarch")),
        appDir.absoluteFilePath(QStringLiteral("../lib/exeharbor/loongarch")),
        appDir.absoluteFilePath(QStringLiteral("../../third_party/loongarch")),
        appDir.absoluteFilePath(QStringLiteral("../third_party/loongarch")),
        QStringLiteral("/usr/libexec/exeharbor/loongarch"),
    };
    for (const QString &cand : candidates) {
        if (QFileInfo(cand + QStringLiteral("/wowbox64.cmake-args")).isFile())
            return QFileInfo(cand).canonicalFilePath();
    }
    return {};
}

QJsonObject detectLoongArchToolchain()
{
    const QString home = QDir::homePath();
    const QString envTc = qEnvironmentVariable("EXEHARBOR_LOONGARCH_TOOLCHAIN").trimmed();
    const QString tcEnv = qEnvironmentVariable("TOOLCHAIN").trimmed();

    QStringList tcRoots;
    if (!envTc.isEmpty()) tcRoots.append(envTc);
    if (!tcEnv.isEmpty()) tcRoots.append(tcEnv);
    tcRoots << (home + QStringLiteral("/loongarch-wine/toolchain-new"))
            << (home + QStringLiteral("/loongarch-wine/toolchain"))
            << QStringLiteral("/opt/winebuild/toolchain")
            << QStringLiteral("/data/opt/winebuild/toolchain");

    QString toolchainDir;
    QString peClang;
    for (const QString &root : tcRoots) {
        const QString cc = usableExecutable(root + QStringLiteral("/bin/loongarch64-w64-mingw32-clang"));
        if (!cc.isEmpty()) {
            toolchainDir = QFileInfo(root).canonicalFilePath();
            peClang = cc;
            break;
        }
    }
    if (peClang.isEmpty()) {
        peClang = usableExecutable(QStandardPaths::findExecutable(QStringLiteral("loongarch64-w64-mingw32-clang")));
        if (!peClang.isEmpty())
            toolchainDir = QFileInfo(QFileInfo(peClang).absolutePath() + QStringLiteral("/..")).canonicalFilePath();
    }

    QStringList i386Candidates;
    const QString envI386 = qEnvironmentVariable("i386_CC").trimmed();
    if (!envI386.isEmpty()) i386Candidates.append(envI386);
    i386Candidates << QStandardPaths::findExecutable(QStringLiteral("i686-w64-mingw32-gcc"))
                   << (home + QStringLiteral("/loongarch-wine/bin/clang-i386"));
    const QString i386Cc = firstMatchingExecutable(i386Candidates);

    QStringList cmakeCandidates;
    const QString envCmake = qEnvironmentVariable("CMAKE").trimmed();
    if (!envCmake.isEmpty()) cmakeCandidates.append(envCmake);
    cmakeCandidates << (home + QStringLiteral("/cmake-boot/install/bin/cmake"))
                    << QStandardPaths::findExecutable(QStringLiteral("cmake"));
    const QString cmakeBin = firstMatchingExecutable(cmakeCandidates);

    const QString depsRoot = QFileInfo(home + QStringLiteral("/deps/usr")).isDir()
        ? QFileInfo(home + QStringLiteral("/deps")).canonicalFilePath() : QString{};

    QStringList ninjaCandidates;
    ninjaCandidates << QStandardPaths::findExecutable(QStringLiteral("ninja"));
    if (!depsRoot.isEmpty())
        ninjaCandidates << (depsRoot + QStringLiteral("/usr/bin/ninja"));
    const QString ninjaBin = firstMatchingExecutable(ninjaCandidates);

    QStringList objdumpCandidates;
    if (!toolchainDir.isEmpty())
        objdumpCandidates << (toolchainDir + QStringLiteral("/bin/llvm-objdump"));
    objdumpCandidates << QStandardPaths::findExecutable(QStringLiteral("llvm-objdump"))
                      << QStandardPaths::findExecutable(QStringLiteral("objdump"));
    const QString objdumpBin = firstMatchingExecutable(objdumpCandidates);

    const bool crtReady = !toolchainDir.isEmpty()
        && QFileInfo(toolchainDir + QStringLiteral("/sysroot/loongarch64-w64-mingw32/lib/crt2.o")).isFile();

    return QJsonObject{
        {QStringLiteral("toolchain_dir"), toolchainDir},
        {QStringLiteral("loongarch_pe_cc"), peClang},
        {QStringLiteral("i386_pe_cc"), i386Cc},
        {QStringLiteral("cmake"), cmakeBin},
        {QStringLiteral("ninja"), ninjaBin},
        {QStringLiteral("objdump"), objdumpBin},
        {QStringLiteral("deps_root"), depsRoot},
        {QStringLiteral("crt_ready"), crtReady},
        {QStringLiteral("wine_build_ready"), !peClang.isEmpty()},
        {QStringLiteral("wowbox64_build_ready"), !peClang.isEmpty() && !cmakeBin.isEmpty()},
    };
}

QProcessEnvironment loongArchBuildEnvironment(const QJsonObject &toolchain)
{
    const QJsonObject tc = toolchain.isEmpty() ? detectLoongArchToolchain() : toolchain;
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    QStringList pathParts;
    const QString tcDir = value(tc, "toolchain_dir");
    if (!tcDir.isEmpty()) {
        pathParts.append(tcDir + QStringLiteral("/bin"));
        env.insert(QStringLiteral("TOOLCHAIN"), tcDir);
        env.insert(QStringLiteral("LLVM_BIN_DIR"), tcDir + QStringLiteral("/bin"));
    }
    const QString depsRoot = value(tc, "deps_root");
    if (!depsRoot.isEmpty()) {
        if (QFileInfo(depsRoot + QStringLiteral("/usr/bin")).isDir())
            pathParts.append(depsRoot + QStringLiteral("/usr/bin"));
        const QString libDir = depsRoot + QStringLiteral("/usr/lib/loongarch64-linux-gnu");
        if (QFileInfo(libDir).isDir()) {
            const QString pc = libDir + QStringLiteral("/pkgconfig:") + depsRoot + QStringLiteral("/usr/share/pkgconfig");
            const QString prevPc = env.value(QStringLiteral("PKG_CONFIG_PATH"));
            env.insert(QStringLiteral("PKG_CONFIG_PATH"), prevPc.isEmpty() ? pc : (pc + QLatin1Char(':') + prevPc));
            const QString inc = QStringLiteral("-I%1/usr/include -I%1/usr/include/freetype2").arg(depsRoot);
            const QString prevCpp = env.value(QStringLiteral("CPPFLAGS"));
            env.insert(QStringLiteral("CPPFLAGS"), prevCpp.isEmpty() ? inc : (inc + QLatin1Char(' ') + prevCpp));
            const QString ldf = QStringLiteral("-L%1 -Wl,-rpath-link,%1").arg(libDir);
            const QString prevLd = env.value(QStringLiteral("LDFLAGS"));
            env.insert(QStringLiteral("LDFLAGS"), prevLd.isEmpty() ? ldf : (ldf + QLatin1Char(' ') + prevLd));
            const QString prevLlp = env.value(QStringLiteral("LD_LIBRARY_PATH"));
            env.insert(QStringLiteral("LD_LIBRARY_PATH"), prevLlp.isEmpty() ? libDir : (libDir + QLatin1Char(':') + prevLlp));
        }
        if (QFileInfo(depsRoot + QStringLiteral("/usr/share/bison")).isDir())
            env.insert(QStringLiteral("BISON_PKGDATADIR"), depsRoot + QStringLiteral("/usr/share/bison"));
        if (QFileInfo(depsRoot + QStringLiteral("/usr/bin/m4")).isExecutable())
            env.insert(QStringLiteral("M4"), depsRoot + QStringLiteral("/usr/bin/m4"));
    }
    const QString prevPath = env.value(QStringLiteral("PATH"));
    if (!prevPath.isEmpty())
        pathParts.append(prevPath);
    if (!pathParts.isEmpty())
        env.insert(QStringLiteral("PATH"), pathParts.join(QLatin1Char(':')));
    const QString i386Cc = value(tc, "i386_pe_cc");
    if (!i386Cc.isEmpty())
        env.insert(QStringLiteral("i386_CC"), i386Cc);
    const QString cmakeBin = value(tc, "cmake");
    if (!cmakeBin.isEmpty())
        env.insert(QStringLiteral("CMAKE"), cmakeBin);
    return env;
}

void ensureLoongArchCrtSysroot(const QJsonObject &toolchain)
{
    const QString tcDir = value(toolchain, "toolchain_dir");
    const QString peCc = value(toolchain, "loongarch_pe_cc");
    const QString assets = loongArchAssetsDirectory();
    if (tcDir.isEmpty() || peCc.isEmpty() || assets.isEmpty())
        return;
    const QString sysrootLib = tcDir + QStringLiteral("/sysroot/loongarch64-w64-mingw32/lib");
    if (QFileInfo(sysrootLib + QStringLiteral("/crt2.o")).isFile())
        return;
    const QString crt0 = assets + QStringLiteral("/crt/crt0.S");
    const QString emptyS = assets + QStringLiteral("/crt/empty.S");
    if (!QFileInfo(crt0).isFile() || !QFileInfo(emptyS).isFile())
        return;
    makeDirectory(tcDir + QStringLiteral("/sysroot/loongarch64-w64-mingw32/include"));
    makeDirectory(sysrootLib);
    const QProcessEnvironment env = loongArchBuildEnvironment(toolchain);
    command(peCc, {QStringLiteral("-c"), crt0, QStringLiteral("-o"), sysrootLib + QStringLiteral("/crt2.o")}, 30000, env);
    command(peCc, {QStringLiteral("-c"), emptyS, QStringLiteral("-o"), sysrootLib + QStringLiteral("/crtbegin.o")}, 30000, env);
    command(peCc, {QStringLiteral("-c"), emptyS, QStringLiteral("-o"), sysrootLib + QStringLiteral("/crtend.o")}, 30000, env);
    const QString arBin = firstMatchingExecutable({
        tcDir + QStringLiteral("/bin/loongarch64-w64-mingw32-ar"),
        tcDir + QStringLiteral("/bin/llvm-ar"),
    });
    if (!arBin.isEmpty()) {
        for (const auto *lib : {"advapi32", "gcc", "gcc_eh", "kernel32", "mingw32",
                                "mingwex", "moldname", "msvcrt", "shell32", "user32"}) {
            const QString dst = sysrootLib + QStringLiteral("/lib%1.a").arg(QString::fromLatin1(lib));
            if (!QFileInfo(dst).isFile())
                command(arBin, {QStringLiteral("rcs"), dst}, 10000, env);
        }
    }
}

void applyLoongArchMakefileFixes(const QString &buildDir)
{
    const QString makefilePath = buildDir + QStringLiteral("/Makefile");
    const QString crtLib = buildDir + QStringLiteral("/libs/compiler-rt/loongarch64-windows/libcompiler-rt.a");
    if (!QFileInfo(makefilePath).isFile() || !QFileInfo(crtLib).isFile())
        return;
    QFile file(makefilePath);
    if (!file.open(QIODevice::ReadOnly))
        return;
    QString text = QString::fromUtf8(file.readAll());
    file.close();
    static const QRegularExpression emptyCrtRe(QStringLiteral("(?m)^COMPILER_RT_PE_LIBS *= *$"));
    if (!emptyCrtRe.match(text).hasMatch())
        return;
    text.replace(emptyCrtRe, QStringLiteral("COMPILER_RT_PE_LIBS = ") + crtLib);
    QSaveFile out(makefilePath);
    if (out.open(QIODevice::WriteOnly)) {
        out.write(text.toUtf8());
        out.commit();
    }
}

QJsonObject inspectTranslationLayer(const QString &wineDir, const QString &libDir, const QString &nativeArch)
{
    QJsonObject info{
        {QStringLiteral("native_arch"), nativeArch},
        {QStringLiteral("available"), false},
        {QStringLiteral("backend"), QStringLiteral("native")},
        {QStringLiteral("supports_i386"), false},
        {QStringLiteral("supports_x86_64"), nativeArch == QLatin1String("x86_64")},
    };
    if (wineDir.isEmpty() || libDir.isEmpty())
        return info;
    const QString libRoot = QFileInfo(wineDir + QLatin1Char('/') + libDir).canonicalFilePath();
    if (libRoot.isEmpty())
        return info;
    const bool hasI386 = QFileInfo(libRoot + QStringLiteral("/i386-windows")).isDir();
    const bool hasX64 = QFileInfo(libRoot + QStringLiteral("/x86_64-windows")).isDir();
    info[QStringLiteral("supports_i386")] = hasI386;
    info[QStringLiteral("supports_x86_64")] = hasX64;

    if (nativeArch == QLatin1String("x86_64")) {
        info[QStringLiteral("available")] = true;
        info[QStringLiteral("backend")] = hasI386 ? QStringLiteral("native_wow64") : QStringLiteral("native_x64");
        return info;
    }

    const QString peDir = libRoot + QLatin1Char('/') + nativeArch + QStringLiteral("-windows");
    QJsonObject modules;
    for (const auto *mod : {"wow64cpu.dll", "xtajit.dll", "xtajit64.dll"}) {
        const QString modName = QString::fromLatin1(mod);
        const QFileInfo fi(peDir + QLatin1Char('/') + modName);
        if (fi.isFile() && containedPath(fi.canonicalFilePath(), libRoot)) {
            QString hash;
            try {
                hash = sha256(fi.canonicalFilePath());
            } catch (const Error &) {
                continue;
            }
            modules[modName] = QJsonObject{
                {QStringLiteral("path"), fi.canonicalFilePath()},
                {QStringLiteral("sha256"), hash},
                {QStringLiteral("size"), fi.size()},
            };
            if (modName == QLatin1String("wow64cpu.dll")) {
                info[QStringLiteral("wow64cpu_path")] = fi.canonicalFilePath();
                info[QStringLiteral("wow64cpu_sha256")] = hash;
                info[QStringLiteral("wow64cpu_size")] = fi.size();
            }
        }
    }
    info[QStringLiteral("modules")] = modules;
    if (modules.contains(QStringLiteral("wow64cpu.dll"))) {
        info[QStringLiteral("available")] = true;
        info[QStringLiteral("backend")] = nativeArch == QLatin1String("loongarch64")
            ? QStringLiteral("wowbox64") : QStringLiteral("wow64cpu");
    } else if (modules.contains(QStringLiteral("xtajit.dll")) || modules.contains(QStringLiteral("xtajit64.dll"))) {
        info[QStringLiteral("available")] = true;
        info[QStringLiteral("backend")] = QStringLiteral("xtajit");
    }
    if (modules.contains(QStringLiteral("xtajit64.dll")))
        info[QStringLiteral("supports_x86_64")] = true;
    return info;
}

QStringList discoverLoongArchWineRuntimes()
{
    QStringList candidates;
    const QString envWine = qEnvironmentVariable("EXEHARBOR_LOONGARCH_WINE").trimmed();
    if (!envWine.isEmpty())
        candidates.append(envWine);

    const QString home = QDir::homePath();
    candidates << (home + QStringLiteral("/loongarch-wine/install11-gl"))
               << (home + QStringLiteral("/loongarch-wine/install11"))
               << QStringLiteral("/opt/winebuild/install11")
               << QStringLiteral("/opt/winebuild/install")
               << QStringLiteral("/data/opt/winebuild/install11");

    // Also probe ~/.local/opt/wine-* packages (loongarch-wine-kit portable packs with install11 subdir).
    const QDir localOpt(home + QStringLiteral("/.local/opt"));
    if (localOpt.exists()) {
        const auto dirs = localOpt.entryInfoList({QStringLiteral("wine-*")}, QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
        for (const QFileInfo &entry : dirs) {
            candidates.append(entry.absoluteFilePath() + QStringLiteral("/install11"));
            candidates.append(entry.absoluteFilePath());
        }
    }

    QStringList withTranslator;
    QStringList withoutTranslator;
    QSet<QString> seen;
    for (const QString &cand : candidates) {
        QString libDir;
        if (!hasLoongArchWineLayout(cand, &libDir))
            continue;
        const QString canon = QFileInfo(cand).canonicalFilePath();
        if (seen.contains(canon))
            continue;
        seen.insert(canon);
        const auto tl = inspectTranslationLayer(canon, libDir, QStringLiteral("loongarch64"));
        if (tl[QStringLiteral("available")] == true)
            withTranslator.append(canon);
        else
            withoutTranslator.append(canon);
    }
    return withTranslator + withoutTranslator;
}

bool syncTranslationLayerIntoPrefix(const QString &prefix, const QString &wineDir,
                                    const QString &libDir, const QString &nativeArch)
{
    if (nativeArch != QLatin1String("loongarch64") || prefix.isEmpty() || wineDir.isEmpty() || libDir.isEmpty())
        return false;
    const QString wineRoot = QFileInfo(wineDir).canonicalFilePath();
    const QString prefixRoot = QFileInfo(prefix).canonicalFilePath();
    if (wineRoot.isEmpty() || prefixRoot.isEmpty())
        return false;
    const QFileInfo srcInfo(wineRoot + QLatin1Char('/') + libDir + QStringLiteral("/loongarch64-windows/wow64cpu.dll"));
    if (!srcInfo.isFile() || !containedPath(srcInfo.canonicalFilePath(), wineRoot))
        return false;
    const QString sys32 = prefixRoot + QStringLiteral("/drive_c/windows/system32");
    const QFileInfo sys32Info(sys32);
    if (!sys32Info.isDir() || sys32Info.isSymLink() || !containedPath(sys32Info.canonicalFilePath(), prefixRoot))
        return false;
    const QString dst = sys32Info.canonicalFilePath() + QStringLiteral("/wow64cpu.dll");
    const QFileInfo dstInfo(dst);
    if (dstInfo.isSymLink())
        return false;
    try {
        const QString srcHash = sha256(srcInfo.canonicalFilePath());
        if (dstInfo.isFile() && sha256(dstInfo.canonicalFilePath()) == srcHash)
            return true;
    } catch (const Error &) {
        return false;
    }
    QFile src(srcInfo.canonicalFilePath());
    if (!src.open(QIODevice::ReadOnly))
        return false;
    QSaveFile out(dst);
    if (!out.open(QIODevice::WriteOnly))
        return false;
    while (!src.atEnd()) {
        const QByteArray chunk = src.read(1024 * 1024);
        if (chunk.isEmpty() && !src.atEnd())
            return false;
        if (!chunk.isEmpty() && out.write(chunk) != chunk.size())
            return false;
    }
    return out.commit();
}

QJsonObject translationLayerStatus(const Paths &paths)
{
    const QString hostArch = hostWineArch();
    const auto runtime = wineRuntimeStatus(paths);
    const auto tc = detectLoongArchToolchain();
    const QString assets = loongArchAssetsDirectory();
    const QString home = QDir::homePath();

    QString detectedBox64Src;
    for (const QString &cand : {home + QStringLiteral("/loongarch-wine/wowbox64"),
                                home + QStringLiteral("/loongarch-wine/box64")}) {
        if (QFileInfo(cand + QStringLiteral("/wine/wow64/CMakeLists.txt")).isFile()) {
            detectedBox64Src = QFileInfo(cand).canonicalFilePath();
            break;
        }
    }
    QString detectedWineSrc;
    for (const QString &cand : {home + QStringLiteral("/loongarch-wine/wine-11.16"),
                                home + QStringLiteral("/loongarch-wine/wine")}) {
        if (QFileInfo(cand + QStringLiteral("/include/ntdef.h")).isFile()) {
            detectedWineSrc = QFileInfo(cand).canonicalFilePath();
            break;
        }
    }
    QString detectedWineInclude;
    for (const QString &cand : {home + QStringLiteral("/loongarch-wine/build-wine11-gl/include"),
                                home + QStringLiteral("/loongarch-wine/build-wine11/include"),
                                home + QStringLiteral("/loongarch-wine/build-wine/include")}) {
        if (QFileInfo(cand + QStringLiteral("/config.h")).isFile()) {
            detectedWineInclude = QFileInfo(cand).canonicalFilePath();
            break;
        }
    }

    return QJsonObject{
        {QStringLiteral("host_arch"), hostArch},
        {QStringLiteral("is_loongarch"), hostArch == QLatin1String("loongarch64")},
        {QStringLiteral("active_wine"), runtime},
        {QStringLiteral("discovered_loongarch_runtimes"), jsonArray(discoverLoongArchWineRuntimes())},
        {QStringLiteral("toolchain"), tc},
        {QStringLiteral("assets_dir"), assets},
        {QStringLiteral("build_wowbox64_script"), assets.isEmpty() ? QString{} : (assets + QStringLiteral("/build-wowbox64.sh"))},
        {QStringLiteral("build_wine_script"), assets.isEmpty() ? QString{} : (assets + QStringLiteral("/build-loongarch-wine.sh"))},
        {QStringLiteral("detected_box64_source"), detectedBox64Src},
        {QStringLiteral("detected_wine_source"), detectedWineSrc},
        {QStringLiteral("detected_wine_build_include"), detectedWineInclude},
    };
}

QJsonObject buildWowBox64TranslationLayer(const Paths &paths, const QString &box64Src,
                                          const QString &wineSrc, const QString &wineBuildInclude,
                                          const QString &outputDir, const QString &installWineDir)
{
    const QString assets = loongArchAssetsDirectory();
    const QString script = assets.isEmpty() ? QString{} : (assets + QStringLiteral("/build-wowbox64.sh"));
    if (script.isEmpty() || !QFileInfo(script).isFile())
        throw Error(bi("未找到 LoongArch 翻译层构建脚本（build-wowbox64.sh）。",
                       "LoongArch translation layer build script (build-wowbox64.sh) was not found."), 1);

    const QString box64Canon = QFileInfo(absolutePath(box64Src)).canonicalFilePath();
    const QString wineCanon = QFileInfo(absolutePath(wineSrc)).canonicalFilePath();
    const QString incCanon = QFileInfo(absolutePath(wineBuildInclude)).canonicalFilePath();
    if (box64Canon.isEmpty() || !QFileInfo(box64Canon + QStringLiteral("/wine/wow64/CMakeLists.txt")).isFile())
        throw Error(bi("无效的 Box64 / WowBox64 源码目录（缺少 wine/wow64/CMakeLists.txt）。",
                       "Invalid Box64 / WowBox64 source directory (missing wine/wow64/CMakeLists.txt)."), 1);
    if (wineCanon.isEmpty() || !QFileInfo(wineCanon + QStringLiteral("/include/ntdef.h")).isFile())
        throw Error(bi("无效的 Wine 源码目录（缺少 include/ntdef.h）。",
                       "Invalid Wine source directory (missing include/ntdef.h)."), 1);
    if (incCanon.isEmpty() || !QFileInfo(incCanon + QStringLiteral("/config.h")).isFile())
        throw Error(bi("无效的 Wine 构建头文件目录（缺少 config.h，请先配置 Wine 构建目录）。",
                       "Invalid Wine build include directory (missing config.h; configure Wine build first)."), 1);

    const auto tc = detectLoongArchToolchain();
    if (tc[QStringLiteral("wowbox64_build_ready")] != true)
        throw Error(bi("缺少 LoongArch PE 编译器或 CMake，无法编译 wowbox64.dll。",
                       "Missing LoongArch PE compiler or CMake required to build wowbox64.dll."), 1);

    const QString buildOut = outputDir.trimmed().isEmpty()
        ? (paths.cache + QStringLiteral("/wowbox64-build/") + digest(box64Canon.toUtf8()).left(16))
        : absolutePath(outputDir);
    makeDirectory(buildOut);

    QProcessEnvironment env = loongArchBuildEnvironment(tc);
    env.insert(QStringLiteral("BOX64_SRC"), box64Canon);
    env.insert(QStringLiteral("WINE_SRC"), wineCanon);
    env.insert(QStringLiteral("WINE_BUILD_INCLUDE"), incCanon);
    env.insert(QStringLiteral("WOWBOX64_BUILD"), buildOut);

    QStringList args{script};
    QString installCanon;
    if (!installWineDir.trimmed().isEmpty()) {
        installCanon = QFileInfo(absolutePath(installWineDir)).canonicalFilePath();
        if (installCanon.isEmpty() || !QFileInfo(installCanon).isDir())
            throw Error(bi("目标 Wine 安装目录不存在。", "Target Wine installation directory does not exist."), 1);
        args << QStringLiteral("--install-wine") << installCanon;
    }

    const auto res = command(QStringLiteral("bash"), args, 900000, env);
    if (res.exitCode != 0)
        throw Error(bi("编译 WowBox64 翻译层失败（退出码 %1）：%2",
                       "Building WowBox64 translation layer failed (exit code %1): %2")
                        .arg(res.exitCode)
                        .arg(QString::fromUtf8(res.error + "\n" + res.output).trimmed().right(2000)), 1);

    const QString dllPath = buildOut + QStringLiteral("/wowbox64.dll");
    const QFileInfo dllInfo(dllPath);
    if (!dllInfo.isFile() || dllInfo.size() <= 0)
        throw Error(bi("构建结束但未生成 wowbox64.dll。", "Build completed without producing wowbox64.dll."), 1);

    return QJsonObject{
        {QStringLiteral("status"), QStringLiteral("ok")},
        {QStringLiteral("dll_path"), dllInfo.canonicalFilePath()},
        {QStringLiteral("sha256"), sha256(dllInfo.canonicalFilePath())},
        {QStringLiteral("size"), dllInfo.size()},
        {QStringLiteral("installed_wine"), installCanon},
    };
}

} // namespace ExeHarbor
