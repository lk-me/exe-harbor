#include "prefix_manager.h"
#include "deb_manifest.h"
#include "lifecycle.h"
#include "loongarch_runtime.h"
#include "readiness.h"
#include "wineruntime.h"

#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTemporaryFile>

namespace ExeHarbor {

QVariant field(const QJsonObject &object, const char *name)
{
    return object.value(QLatin1String(name)).toVariant();
}

qint64 identifier(const QJsonObject &object, const char *name)
{
    return field(object, name).toLongLong();
}

bool safeComponent(const QString &value)
{
    return !value.isEmpty() && value != "." && value != ".." && !value.contains('/') && !value.contains('\\')
        && !value.contains(QChar(0));
}

QString prefixPath(const Paths &paths, const QString &id, const QString &version, const QString &arch)
{
    if (!safeComponent(id) || !safeComponent(version) || !QStringList{"x86","x64"}.contains(arch))
        throw Error(QStringLiteral("容器路径无效。"));
    return paths.containers() + '/' + id + '/' + version + '-' + arch;
}

QString applicationLockPath(const Paths &paths, const QString &id)
{
    const auto encoded=compact(QJsonArray{id}).toUtf8();
    return paths.root+"/locks/managed-"+digest(encoded.mid(1,encoded.size()-2));
}

QString validatedPrefix(const Paths &paths, const QJsonObject &record)
{
    if (record.isEmpty())
        throw Error(QStringLiteral("容器记录缺失。"));
    if (value(record, "source_kind") == QLatin1String("deb"))
        return validateDebContainerPrefix(record);
    const auto appid = value(record, "appid");
    const auto winVer = value(record, "win_version");
    const auto arch = value(record, "arch");
    const auto prefix = prefixPath(paths, appid, winVer, arch);
    const auto root = QFileInfo(paths.containers()).canonicalFilePath();
    const auto parent = QFileInfo(QFileInfo(prefix).absolutePath()).canonicalFilePath();
    const auto canonical = QFileInfo(prefix).canonicalFilePath();
    const auto expected = root + prefix.mid(paths.containers().size());
    const auto stored = absolutePath(value(record, "path"));
    const auto expectedSuffix = QStringLiteral("/containers/%1/%2-%3").arg(appid, winVer, arch);
    const bool migratedMatch = stored != prefix && stored.endsWith(expectedSuffix)
        && QFileInfo(prefix).isDir() && !QFileInfo(prefix).isSymLink();
    if ((stored != prefix && !migratedMatch) || QFileInfo(prefix).isSymLink()
            || (!parent.isEmpty() && parent != QFileInfo(expected).absolutePath())
            || (!canonical.isEmpty() && canonical != expected))
        throw Error(QStringLiteral("容器路径超出 ExeHarbor 管理范围。"));
    return prefix;
}

QString relocateDriveSubpath(const QString &prefix, const QString &input)
{
    if (prefix.isEmpty() || input.isEmpty())
        return input;
    const auto drive = prefix + "/drive_c";
    const auto cleaned = absolutePath(input);
    if (containedPath(cleaned, drive, true))
        return cleaned;
    const int marker = cleaned.indexOf(QStringLiteral("/drive_c/"));
    if (marker >= 0) {
        const QString rel = cleaned.mid(marker + QStringLiteral("/drive_c/").size());
        if (!rel.isEmpty() && !rel.startsWith('/') && !rel.split('/').contains(QStringLiteral("..")))
            return QDir::cleanPath(drive + '/' + rel);
    }
    return cleaned;
}

QString drivePath(const QString &prefix, const QString &input)
{
    const auto drive = prefix + "/drive_c";
    const auto path = input.isEmpty() ? drive : absolutePath(input);
    if (!containedPath(path, drive, true) || QFileInfo(drive).isSymLink()
            || path.mid(drive.size() + 1).section('/',0,0).compare("windows", Qt::CaseInsensitive) == 0)
        throw Error(QStringLiteral("路径超出应用容器的可管理范围。"));
    const auto canonical = QFileInfo(prefix).canonicalFilePath();
    for (QString part = path; containedPath(part, drive, true); part = QFileInfo(part).absolutePath()) {
        const QFileInfo info(part);
        if (info.isSymLink() || (info.exists() && info.canonicalFilePath() != canonical + part.mid(prefix.size())))
            throw Error(QStringLiteral("路径包含跳出应用容器的链接。"));
    }
    return path;
}

QString archFor(const QJsonObject &plan)
{
    auto arch = value(plan, "arch");
    return arch == "unknown" || arch.isEmpty() ? QStringLiteral("x64") : arch;
}

QProcessEnvironment wineEnv(const QString &prefix, const QString &arch, bool trace)
{
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert("WINEPREFIX", prefix);
    QString debugChannels = trace ? QStringLiteral("-all,trace+loaddll,err+module,err+msi,err+mscoree,err+winediag,warn+seh")
                                  : env.value("WINEDEBUG", QStringLiteral("-all"));
    if (trace) {
        const QString extraDebug = qEnvironmentVariable("EXEHARBOR_SELF_HEAL_WINEDEBUG").trimmed();
        static const QRegularExpression validDebug(QStringLiteral("\\A[A-Za-z0-9_,+-]{1,128}\\z"));
        if (!extraDebug.isEmpty() && validDebug.match(extraDebug).hasMatch())
            debugChannels += QLatin1Char(',') + extraDebug;
    }
    env.insert("WINEDEBUG", debugChannels);
    auto overrides=env.value("WINEDLLOVERRIDES");
    if (!overrides.contains("winemenubuilder",Qt::CaseInsensitive)) {
        if (!overrides.isEmpty())
            overrides+=';';
        env.insert("WINEDLLOVERRIDES",overrides+"winemenubuilder.exe=");
    }
    // New prefixes use win64 even for 32-bit installers. Wine requires existing prefixes to keep their architecture.
    Q_UNUSED(arch);
    env.insert("WINEARCH",winePrefixArchitecture(prefix));
    const auto directory=wineRuntimeDirectory(prefix);
    if (!directory.isEmpty()) {
        const auto loader=directory+"/bin/wine";
        env.insert("WINE",loader);
        env.insert("WINELOADER",loader);
        env.insert("WINESERVER",directory+"/bin/wineserver");
        env.remove("WINEDLLPATH");
    }
    return env;
}

void appendLog(const Paths &paths, const QString &filename, const QByteArray &data)
{
    QFile file(paths.logs() + '/' + filename);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Append) || file.write(data) != data.size())
        throw Error(QStringLiteral("无法写入运行日志。"));
}

bool healthy(const QString &prefix)
{
    return QFileInfo(prefix + "/system.reg").isFile() && QFileInfo(prefix + "/drive_c").isDir();
}

bool savePrefixSnapshot(const QString &prefix, const QString &snapshotPath,
                        const QString &installerSha, const QMap<QString, QString> &before,
                        const QMap<QString, QString> &beforeRegistry, const QStringList &beforeRecords,
                        const QJsonObject &extraMeta)
{
    if (snapshotPath.isEmpty() || !healthy(prefix))
        return false;
    const auto metaPath = snapshotPath + ".meta.json";
    if (QFileInfo(metaPath).exists() && !QFile::remove(metaPath))
        return false;
    if (!QDir(snapshotPath).removeRecursively())
        return false;
    makeDirectory(QFileInfo(snapshotPath).absolutePath());
    const auto copied = command("cp", {"-a", "--reflink=auto", prefix, snapshotPath}, 120000);
    if (copied.exitCode != 0 || !healthy(snapshotPath))
        return false;
    const auto encode = [](const QMap<QString, QString> &map) {
        QJsonObject object;
        for (auto it = map.cbegin(); it != map.cend(); ++it)
            object.insert(it.key(), it.value());
        return object;
    };
    QJsonObject meta{{"sha256", installerSha}, {"before", encode(before)},
                     {"before_registry", encode(beforeRegistry)}, {"before_records", jsonArray(beforeRecords)}};
    for (auto it = extraMeta.constBegin(); it != extraMeta.constEnd(); ++it) {
        if (!meta.contains(it.key()))
            meta.insert(it.key(), it.value());
    }
    const auto data = QJsonDocument(meta).toJson(QJsonDocument::Compact);
    QSaveFile metaFile(metaPath);
    return metaFile.open(QIODevice::WriteOnly) && metaFile.write(data) == data.size() && metaFile.commit();
}

QJsonObject readPrefixSnapshotMeta(const QString &snapshotPath)
{
    if (snapshotPath.isEmpty() || QFileInfo(snapshotPath).isSymLink() || !healthy(snapshotPath))
        return {};
    const QString metaPath = snapshotPath + QStringLiteral(".meta.json");
    const QFileInfo metaInfo(metaPath);
    if (!metaInfo.isFile() || metaInfo.isSymLink())
        return {};
    QFile metaFile(metaPath);
    if (!metaFile.open(QIODevice::ReadOnly))
        return {};
    const auto doc = QJsonDocument::fromJson(metaFile.readAll());
    return doc.isObject() ? doc.object() : QJsonObject{};
}

namespace {

bool isBwrapUserFolderSymlink(const QString &driveC, const QFileInfo &info)
{
    if (!info.isSymLink())
        return false;
    const QString target = info.symLinkTarget();
    const QString cleanTarget = QDir::cleanPath(target);
    const QString rel = QDir(driveC).relativeFilePath(info.absoluteFilePath());
    if (!rel.startsWith(QStringLiteral("users/"), Qt::CaseInsensitive))
        return false;
    const QStringList parts = rel.split(QLatin1Char('/'), QString::SkipEmptyParts);
    if (parts.size() < 3 || !safeComponent(parts[1]))
        return false;
    if (cleanTarget == QStringLiteral("/work/home") || cleanTarget.startsWith(QStringLiteral("/work/home/")))
        return true;
    // Wine initializes standard user shell folders as symlinks into $HOME (including test tmp homes).
    const auto isStandardShellFolder = [&]() -> bool {
        if (parts.size() == 3) {
            static const QSet<QString> standardFolders{
                QStringLiteral("desktop"), QStringLiteral("documents"), QStringLiteral("downloads"),
                QStringLiteral("music"), QStringLiteral("pictures"), QStringLiteral("videos"),
                QStringLiteral("templates"), QStringLiteral("my documents"), QStringLiteral("my music"),
                QStringLiteral("my pictures"), QStringLiteral("my videos"), QStringLiteral("links"),
                QStringLiteral("favorites"), QStringLiteral("searches"), QStringLiteral("contacts"),
                QStringLiteral("saved games"),
            };
            return standardFolders.contains(parts[2].toLower());
        }
        // Wine 9+/11+ also links XDG Templates at AppData/Roaming/Microsoft/Windows/Templates.
        if (parts.size() == 7
                && parts[2].compare(QStringLiteral("appdata"), Qt::CaseInsensitive) == 0
                && parts[3].compare(QStringLiteral("roaming"), Qt::CaseInsensitive) == 0
                && parts[4].compare(QStringLiteral("microsoft"), Qt::CaseInsensitive) == 0
                && parts[5].compare(QStringLiteral("windows"), Qt::CaseInsensitive) == 0
                && parts[6].compare(QStringLiteral("templates"), Qt::CaseInsensitive) == 0)
            return true;
        if (parts.size() == 6
                && parts[2].compare(QStringLiteral("application data"), Qt::CaseInsensitive) == 0
                && parts[3].compare(QStringLiteral("microsoft"), Qt::CaseInsensitive) == 0
                && parts[4].compare(QStringLiteral("windows"), Qt::CaseInsensitive) == 0
                && parts[5].compare(QStringLiteral("templates"), Qt::CaseInsensitive) == 0)
            return true;
        return false;
    };
    if (!isStandardShellFolder())
        return false;
    // Restrict standard shell folder symlink targets to $HOME so symlinks cannot escape to arbitrary system paths.
    const QString envHome = QDir::cleanPath(qEnvironmentVariable("HOME"));
    const QString qtHome = QDir::cleanPath(QDir::homePath());
    const auto underDir = [&](const QString &base) {
        return !base.isEmpty() && base != QStringLiteral("/")
            && (cleanTarget == base || cleanTarget.startsWith(base + QLatin1Char('/')));
    };
    return underDir(envHome) || underDir(qtHome);
}

void moveDirectoryTreeMergeNoSymlinks(const QString &srcDir, const QString &dstDir)
{
    if (!QFileInfo(srcDir).isDir() || QFileInfo(srcDir).isSymLink())
        return;
    makeDirectory(dstDir);
    const QDir source(srcDir);
    for (const QFileInfo &entry : source.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
        if (entry.isSymLink())
            continue;
        const QString dstPath = dstDir + QLatin1Char('/') + entry.fileName();
        const QFileInfo dstInfo(dstPath);
        if (dstInfo.isSymLink())
            continue;
        if (entry.isDir()) {
            moveDirectoryTreeMergeNoSymlinks(entry.absoluteFilePath(), dstPath);
        } else if (entry.isFile()) {
            if (dstInfo.exists())
                QFile::remove(dstPath);
            if (!QFile::rename(entry.absoluteFilePath(), dstPath)) {
                if (QFile::copy(entry.absoluteFilePath(), dstPath))
                    QFile::remove(entry.absoluteFilePath());
            }
        }
    }
}

void rewriteRegistryProfileUser(const QString &regPath, const QString &fromUser, const QString &toUser)
{
    const QFileInfo info(regPath);
    if (!info.isFile() || info.isSymLink() || info.size() > 64 * 1024 * 1024)
        return;
    QFile in(regPath);
    if (!in.open(QIODevice::ReadOnly))
        return;
    const QString text = QString::fromUtf8(in.readAll());
    in.close();
    if (text.isEmpty())
        return;
    const QRegularExpression doubleBackslashRx(
        QStringLiteral(R"(\\\\users\\\\)") + QRegularExpression::escape(fromUser) + QStringLiteral(R"(\\\\)"),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpression singleBackslashRx(
        QStringLiteral(R"(\\users\\)") + QRegularExpression::escape(fromUser) + QStringLiteral(R"(\\)"),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpression singleSlashRx(
        QStringLiteral(R"(/users/)") + QRegularExpression::escape(fromUser) + QStringLiteral(R"(/)"),
        QRegularExpression::CaseInsensitiveOption);
    QString updated = text;
    updated.replace(doubleBackslashRx, QStringLiteral(R"(\\users\\)") + toUser + QStringLiteral(R"(\\)"));
    updated.replace(singleBackslashRx, QStringLiteral(R"(\users\)") + toUser + QStringLiteral(R"(\)"));
    updated.replace(singleSlashRx, QStringLiteral("/users/") + toUser + QLatin1Char('/'));
    if (updated == text)
        return;
    const QByteArray bytes = updated.toUtf8();
    QSaveFile out(regPath);
    if (out.open(QIODevice::WriteOnly) && out.write(bytes) == bytes.size())
        out.commit();
}

} // namespace

bool promotePreinstallSnapshot(const QString &snapshotPath, const QString &targetPrefix,
                               const QString &installerSha, const QString &arch,
                               const QString &expectedWinVersion, const QString &expectedWineVersion,
                               const QStringList &requiredVerbs, QString *failureReason)
{
    if (failureReason)
        failureReason->clear();
    const auto fail = [&](const QString &reason) {
        if (failureReason)
            *failureReason = reason;
        return false;
    };
    if (snapshotPath.isEmpty() || targetPrefix.isEmpty() || !isSha(installerSha))
        return fail(QStringLiteral("invalid_arguments"));
    if (QFileInfo(snapshotPath).isSymLink() || !healthy(snapshotPath))
        return fail(QStringLiteral("snapshot_unhealthy"));
    if (QFileInfo(targetPrefix).isSymLink() || QFileInfo::exists(targetPrefix))
        return fail(QStringLiteral("target_exists"));

    const QJsonObject meta = readPrefixSnapshotMeta(snapshotPath);
    if (meta.isEmpty() || value(meta, "sha256") != installerSha)
        return fail(QStringLiteral("snapshot_meta_mismatch"));
    const QString snapWinVer = value(meta, "win_version");
    if (!snapWinVer.isEmpty() && !expectedWinVersion.isEmpty() && snapWinVer != expectedWinVersion)
        return fail(QStringLiteral("snapshot_win_version_mismatch"));
    const QString snapWineVer = value(meta, "wine_version");
    if (!snapWineVer.isEmpty() && !expectedWineVersion.isEmpty() && snapWineVer != expectedWineVersion)
        return fail(QStringLiteral("snapshot_wine_version_mismatch"));
    if (meta.contains(QStringLiteral("verbs")) && meta[QStringLiteral("verbs")].isArray()) {
        const QStringList snapVerbs = strings(meta[QStringLiteral("verbs")].toArray());
        for (const QString &verb : requiredVerbs) {
            if (!verb.isEmpty() && !snapVerbs.contains(verb))
                return fail(QStringLiteral("snapshot_missing_verb:") + verb);
        }
    }

    // Security check: ensure no unexpected symlinks escape snapshot drive_c.
    const QString snapDriveC = snapshotPath + QStringLiteral("/drive_c");
    const QString snapCanonical = QFileInfo(snapshotPath).canonicalFilePath();
    if (snapCanonical.isEmpty() || QFileInfo(snapDriveC).isSymLink())
        return fail(QStringLiteral("snapshot_drive_c_invalid"));
    QDirIterator it(snapDriveC, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        const QFileInfo fi = it.fileInfo();
        if (!fi.isSymLink())
            continue;
        if (isBwrapUserFolderSymlink(snapDriveC, fi))
            continue;
        const QString target = fi.canonicalFilePath();
        if (target.isEmpty() || !containedPath(target, snapCanonical, true))
            return fail(QStringLiteral("snapshot_unsafe_symlink"));
    }

    makeDirectory(QFileInfo(targetPrefix).absolutePath());
    const auto copied = command("cp", {"-a", "--reflink=auto", "--", snapshotPath, targetPrefix}, 300000);
    if (copied.exitCode != 0 || !healthy(targetPrefix)) {
        if (!QFileInfo(targetPrefix).isSymLink())
            QDir(targetPrefix).removeRecursively();
        return fail(QStringLiteral("snapshot_copy_failed"));
    }

    // Remove stale sandbox user-folder symlinks pointing to /work/home.
    const QString targetDriveC = targetPrefix + QStringLiteral("/drive_c");
    QString snapUser = value(meta, "user");
    const QString hostUser = qEnvironmentVariable("USER").trimmed();
    if (snapUser.isEmpty() && QFileInfo(targetDriveC + QStringLiteral("/users/harbor")).isDir())
        snapUser = QStringLiteral("harbor");
    if (safeComponent(snapUser)) {
        const QString snapUserDir = targetDriveC + QStringLiteral("/users/") + snapUser;
        const QDir udir(snapUserDir);
        for (const QFileInfo &entry : udir.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
            if (entry.isSymLink() && entry.symLinkTarget().startsWith(QStringLiteral("/work/home")))
                QFile::remove(entry.absoluteFilePath());
        }
        const QFileInfo roamingTemplates(snapUserDir + QStringLiteral("/AppData/Roaming/Microsoft/Windows/Templates"));
        if (roamingTemplates.isSymLink() && roamingTemplates.symLinkTarget().startsWith(QStringLiteral("/work/home")))
            QFile::remove(roamingTemplates.absoluteFilePath());
        if (safeComponent(hostUser) && snapUser.compare(hostUser, Qt::CaseInsensitive) != 0) {
            const QString hostUserDir = targetDriveC + QStringLiteral("/users/") + hostUser;
            moveDirectoryTreeMergeNoSymlinks(snapUserDir, hostUserDir);
            if (!QFileInfo(snapUserDir).isSymLink() && QFileInfo(snapUserDir).isDir())
                QDir(snapUserDir).removeRecursively();
            rewriteRegistryProfileUser(targetPrefix + QStringLiteral("/user.reg"), snapUser, hostUser);
            rewriteRegistryProfileUser(targetPrefix + QStringLiteral("/system.reg"), snapUser, hostUser);
        }
    }

    // Best-effort host Wine prefix refresh (recreates user shell links and syncs fonts/translation layer).
    try {
        const auto env = wineEnv(targetPrefix, arch);
        auto boot = env;
        boot.insert("WINEDLLOVERRIDES", env.value("WINEDLLOVERRIDES") + ";mscoree,mshtml=");
        command(wineTool("wineboot", targetPrefix), {"-u"}, 30000, boot);
        command(wineTool("wineserver", targetPrefix), {"-w"}, 15000, env);
        syncTranslationLayerIntoPrefix(targetPrefix, wineRuntimeDirectory(targetPrefix), wineRuntimeLibrary(), wineRuntimeNativeArch());
        seedPrefixFonts(targetPrefix, arch, true);
        command(wineTool("wineserver", targetPrefix), {"-w"}, 15000, env);
    } catch (const Error &) {
    }
    return healthy(targetPrefix);
}

bool restorePrefixSnapshot(const QString &snapshotPath, const QString &prefix,
                           const QString &installerSha, const QString &portableEntry,
                           QMap<QString, QString> &before, QMap<QString, QString> &beforeRegistry,
                           QStringList &beforeRecords)
{
    if (snapshotPath.isEmpty() || !healthy(snapshotPath))
        return false;
    QFile metaFile(snapshotPath + ".meta.json");
    if (!metaFile.open(QIODevice::ReadOnly))
        return false;
    const auto meta = QJsonDocument::fromJson(metaFile.readAll()).object();
    if (!isSha(installerSha) || meta["sha256"] != installerSha || !meta["before"].isObject()
            || !meta["before_registry"].isObject() || !meta["before_records"].isArray())
        return false;
    const auto registryBaseline = meta["before_registry"].toObject();
    if (!isSha(value(registryBaseline,"system.reg")))
        return false;
    for (const auto &hash : registryBaseline)
        if (!isSha(hash.toString()))
            return false;
    const auto files = meta["before"].toObject();
    const auto records = meta["before_records"].toArray();
    for (const auto &file : files)
        if (!file.isString())
            return false;
    for (const auto &record : records)
        if (!record.isString())
            return false;
    // Copy into the empty trial directory. A failed restore must not contaminate a fresh install.
    const auto copied = command("cp", {"-a", "--reflink=auto", snapshotPath + "/.", prefix}, 120000);
    bool restored = copied.exitCode == 0 && healthy(prefix);
    if (restored && !portableEntry.isEmpty()) {
        try {
            const auto executable = drivePath(prefix, portableEntry);
            restored = QFileInfo(executable).isFile() && sha256(executable) == installerSha;
        } catch (const Error &) { restored = false; }
    }
    if (!restored) {
        if (!QDir(prefix).removeRecursively())
            throw Error(QStringLiteral("无法清理未完整恢复的试装前缀。"));
        makeDirectory(prefix);
        return false;
    }
    const auto decode = [](const QJsonObject &object, QMap<QString, QString> &map) {
        for (auto it = object.begin(); it != object.end(); ++it)
            map.insert(it.key(), it.value().toString());
    };
    decode(files, before);
    decode(registryBaseline, beforeRegistry);
    beforeRecords = strings(records);
    return true;
}

void initialize(const QString &prefix, const QString &arch, const QString &version)
{
    makeDirectory(prefix);
    const auto env = wineEnv(prefix, arch);
    auto boot=env;
    boot.insert("WINEDLLOVERRIDES",env.value("WINEDLLOVERRIDES")+";mscoree,mshtml=");
    checkedCommand(wineTool("wineboot",prefix), {"--init"}, 600000, boot);
    checkedCommand(wineTool("wineserver",prefix), {"-w"}, 60000, env);
    if (!healthy(prefix))
        throw Error(QStringLiteral("Wine 前缀初始化不完整。"));
    syncTranslationLayerIntoPrefix(prefix, wineRuntimeDirectory(prefix), wineRuntimeLibrary(), wineRuntimeNativeArch());
    checkedCommand(wineTool("wine",prefix), {"reg","add",R"(HKCU\Software\Wine)","/v","Version","/d",version,"/f"}, 120000, env);
    seedPrefixFonts(prefix, arch, true);
    // Wine can flush the initialized prefix and registry after the command exits.
    checkedCommand(wineTool("wineserver",prefix), {"-w"}, 60000, env);
}

QString userProfilePath(const QString &prefix,const QProcessEnvironment &env,const QString &relative)
{
    const auto home=checkedCommand(wineTool("wine",prefix),{"cmd","/d","/c","echo","%USERPROFILE%"},10000,env).trimmed();
    static const QRegularExpression localUser(QStringLiteral(R"rx(^C:\\users\\([^\\/:\r\n]+)$)rx"),QRegularExpression::CaseInsensitiveOption);
    const auto user=localUser.match(home);
    if (!user.hasMatch() || !safeComponent(user.captured(1)))
        throw Error(QStringLiteral("无法识别当前前缀的用户目录。"));
    return drivePath(prefix,prefix+"/drive_c/users/"+user.captured(1)+'/'+relative);
}

void applyRecipeWebView2Policy(const QString &prefix, const QString &entry,
                               const QProcessEnvironment &env, const QJsonObject &recipe)
{
    const auto args = value(recipe["env_vars"].toObject(), "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").trimmed();
    if (args.isEmpty() || prefix.isEmpty())
        return;
    const QString key = QStringLiteral("HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments");
    QStringList names{QStringLiteral("*")};
    const auto exeName = QFileInfo(entry).fileName();
    if (!exeName.isEmpty() && !names.contains(exeName, Qt::CaseInsensitive))
        names.append(exeName);
    auto regEnv = env;
    regEnv.insert("WINEDEBUG", "-all");
    const bool hasSysWow64 = QDir(prefix + QStringLiteral("/drive_c/windows/syswow64")).exists();
    QList<QStringList> views{QStringList{}};
    if (hasSysWow64)
        views.append(QStringList{QStringLiteral("/reg:32")});
    for (const auto &viewArgs : views) {
        for (const auto &name : names) {
            QStringList regArgs{QStringLiteral("reg"), QStringLiteral("add"), key,
                                QStringLiteral("/v"), name, QStringLiteral("/t"), QStringLiteral("REG_SZ"),
                                QStringLiteral("/d"), args, QStringLiteral("/f")};
            regArgs.append(viewArgs);
            QProcess reg;
            reg.setProcessEnvironment(regEnv);
            reg.start(wineTool("wine", prefix), regArgs);
            if (!reg.waitForFinished(10000)) {
                reg.kill();
                reg.waitForFinished(2000);
            }
        }
    }
}

QString wineVersion()
{
    const auto version = command(wineTool("wine"),{"--version"},15000);
    return version.exitCode == 0 ? QString::fromUtf8(version.output).trimmed() : QString{};
}

bool matchesApplicationWindows(const QString &entry,const QJsonObject &profile)
{
    return QFileInfo(entry).fileName().compare(value(profile,"entry"),Qt::CaseInsensitive)==0
        && sha256(entry)==value(profile,"entry_sha256");
}

void applyApplicationWindows(const QString &prefix,const QString &arch,const QJsonObject &profile)
{
    const auto key=QStringLiteral("HKCU\\Software\\Wine\\AppDefaults\\")+value(profile,"entry");
    const auto version=value(profile,"version");
    const auto wine=wineTool("wine",prefix);
    const auto env=wineEnv(prefix,arch);
    const QStringList query{"reg","query",key,"/v","Version"};
    auto current=command(wine,query,10000,env);
    if (current.exitCode==1 && !current.timedOut) {
        // Omitting /f protects an existing value even if a separate Wine tool created it after the query.
        checkedCommand(wine,{"reg","add",key,"/v","Version","/t","REG_SZ","/d",version},10000,env);
        current=command(wine,query,10000,env);
    }
    static const QRegularExpression row(
        R"(^[ \t]+Version[ \t]+REG_SZ[ \t]+([^\r\n]+)\r?$)",
        QRegularExpression::CaseInsensitiveOption|QRegularExpression::MultilineOption);
    const auto verified=row.match(QString::fromUtf8(current.output)).captured(1).trimmed();
    if (current.timedOut || current.exitCode!=0 || verified.compare(version,Qt::CaseInsensitive)!=0)
        throw Error(QStringLiteral("无法核实应用级 Windows 版本，保留已有的 Wine 设置。"),1,
                    {{"reason","application_windows_version_conflict"}});
}

QString validatedWineOverlayDir(const Paths &paths, const QString &overrideDir)
{
    const QString trimmed = overrideDir.trimmed();
    if (trimmed.isEmpty())
        return QStringLiteral("");
    const QString overlayRoot = QFileInfo(paths.root + QStringLiteral("/wine-overlays")).canonicalFilePath();
    const QString canonical = QFileInfo(trimmed).canonicalFilePath();
    if (overlayRoot.isEmpty() || canonical.isEmpty() || !containedPath(canonical, overlayRoot))
        return QStringLiteral("");
    if (!QFileInfo(canonical + QStringLiteral("/bin/wine")).isFile())
        return QStringLiteral("");
    return canonical;
}

QString validatedAppWineRuntimeDir(const Paths &paths, const QJsonObject &appRecord)
{
    if (value(appRecord, "source_kind") == QLatin1String("deb"))
        return validateDebWineRuntime(appRecord);
    return validatedWineOverlayDir(paths, value(appRecord, "wine_runtime_override"));
}

QString validatedContainerWineRuntimeDir(const QJsonObject &containerRecord)
{
    if (value(containerRecord, "source_kind") != QLatin1String("deb"))
        return {};
    const auto manifest = loadDebPackageManifest(value(containerRecord, "deb_manifest").trimmed(), true);
    if (!manifest.valid || !manifest.runtimeBundled)
        return {};
    const QString expectedWine = QDir::cleanPath(manifest.installRoot + QStringLiteral("/wine"));
    const QFileInfo dirInfo(expectedWine);
    const QFileInfo binInfo(expectedWine + QStringLiteral("/bin/wine"));
    if (!dirInfo.isDir() || dirInfo.isSymLink() || !binInfo.isFile() || !binInfo.isExecutable())
        return {};
    return dirInfo.canonicalFilePath().isEmpty() ? expectedWine : dirInfo.canonicalFilePath();
}


void prepareBootstrapCache(const QString &prefix,const QString &package,const QString &work,
                           const QString &root,QProcessEnvironment &env)
{
    checkedCommand("tar",{"--no-same-owner","--no-same-permissions","-xf",package,"-C",work},60000);
    const auto cache=work+"/cache";
    if (!QFileInfo(cache).isDir() || !QFileInfo(work+"/wheels").isDir())
        throw Error(QStringLiteral("离线引导缓存缺少目录。"));
    QDirIterator files(cache,QDir::Files|QDir::Hidden|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
    while (files.hasNext()) {
        const auto source=files.next();
        const auto target=drivePath(prefix,root+'/'+QDir(cache).relativeFilePath(source));
        if (files.fileInfo().isSymLink() || !files.fileInfo().isFile())
            throw Error(QStringLiteral("离线引导缓存的文件类型无效。"));
        if (QFileInfo::exists(target)) {
            if (!QFileInfo(target).isFile() || sha256(target)!=sha256(source))
                throw Error(QStringLiteral("当前用户缓存与已校验的离线依赖不一致。"));
            continue;
        }
        makeDirectory(QFileInfo(target).absolutePath());
        if (!QFile::rename(source,target))
            throw Error(QStringLiteral("无法写入当前容器的离线引导依赖。"));
    }
    const auto wheelPath=windowsEntry(prefix,work+"/wheels");
    // These settings reach the current bootstrapper and its children only.
    const auto config=work+"/uv.toml";
    writeFile(config,"no-index = true\nfind-links = ['"+wheelPath.toUtf8()+"']\n");
    env.insert("UV_CONFIG_FILE",windowsEntry(prefix,config));
    env.insert("UV_NO_INDEX","true");
    env.insert("UV_FIND_LINKS",wheelPath);
}

void verifyBootstrap(const QString &prefix,const QString &root,const QJsonObject &profile,const QProcessEnvironment &env)
{
    const auto entry=drivePath(prefix,root+'/'+value(profile,"entry"));
    const auto interpreter=drivePath(prefix,root+'/'+value(profile,"python"));
    if (!QFileInfo(entry).isFile() || !QFileInfo(interpreter).isFile())
        throw Error(QStringLiteral("安装器退出，但未生成产品入口或内部运行环境。"));
    // Check the product's own interpreter. A bootstrapper can return zero despite a failed child installer.
    const auto script=QStringLiteral("import importlib.metadata as m,json,sys; expected=json.loads(sys.argv[1]); "
                                     "sys.exit(0 if all(m.version(k)==v for k,v in expected.items()) else 1)");
    const auto packages=profile["requirements"].toObject();
    if (packages.isEmpty() || command(wineTool("wine",prefix),{windowsEntry(prefix,interpreter),"-I","-c",script,compact(packages)},30000,env).exitCode!=0)
        throw Error(QStringLiteral("安装器退出，但产品内部依赖未通过版本校验。"));
}

} // namespace ExeHarbor
