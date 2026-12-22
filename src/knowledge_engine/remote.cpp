#include "remote.h"
#include "analysis.h"
#include "lifecycle.h"
#include "network.h"
#include "readiness.h"
#include "recipe.h"
#include "pluginhost.h"
#include "wineruntime.h"

#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHostAddress>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QTextStream>
#include <QThread>
#include <QThreadPool>
#include <QTimer>
#include <QUrl>
#include <algorithm>
#include <optional>
#include <sys/resource.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace ExeHarbor {
namespace {

constexpr qint64 ArtifactLimit = 64*1024*1024;
constexpr qint64 JsonLimit = 24*1024;

QString bubblewrapExecutable()
{
#ifdef EXEHARBOR_BUBBLEWRAP
    const QString bundled=QStringLiteral(EXEHARBOR_BUBBLEWRAP);
    if (QFileInfo(bundled).isExecutable())
        return bundled;
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    if (!appDir.isEmpty()) {
        for (const QString &rel : {QStringLiteral("../lib/exeharbor/bwrap"),
                                   QStringLiteral("../../../lib/exeharbor/bwrap")}) {
            const QString candidate = QDir::cleanPath(appDir + QLatin1Char('/') + rel);
            if (QFileInfo(candidate).isExecutable())
                return candidate;
        }
    }
    return QStandardPaths::findExecutable("bwrap");
}

bool directorySupportsUserXattr(const QString &dirPath)
{
    QTemporaryFile probe(dirPath + QStringLiteral("/.xattr-probe-XXXXXX"));
    if (!probe.open())
        return false;
    const QByteArray native = QFile::encodeName(probe.fileName());
    if (native.isEmpty())
        return false;
    const int rc = ::lsetxattr(native.constData(), "user.exeharbor.probe", "1", 1, 0);
    if (rc == 0)
        ::lremovexattr(native.constData(), "user.exeharbor.probe");
    return rc == 0;
}

void forceRemoveDirectoryTree(const QString &root)
{
    if (root.isEmpty() || !QFileInfo::exists(root))
        return;
    if (QDir(root).removeRecursively())
        return;
    // Windows installers inside Wine may leave read-only (0555) directories that block unlink().
    QStringList dirs{root};
    QDirIterator it(root, QDir::Dirs | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString entry = it.next();
        if (!it.fileInfo().isSymLink())
            dirs.append(entry);
    }
    for (const QString &d : dirs)
        QFile::setPermissions(d, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    QDir(root).removeRecursively();
}

struct ScopedWorkDir {
    std::optional<QTemporaryDir> dir;
    ~ScopedWorkDir() { reset(); }
    void reset() {
        if (!dir)
            return;
        const QString path = dir->path();
        dir->setAutoRemove(false);
        dir.reset();
        forceRemoveDirectoryTree(path);
    }
    bool emplace(const QString &templatePath) {
        reset();
        dir.emplace(templatePath);
        if (!dir->isValid()) {
            reset();
            return false;
        }
        return true;
    }
    QString path() const { return dir ? dir->path() : QString(); }
};

QStringList sandboxSystemPaths()
{
    QStringList arguments{"--ro-bind","/usr","/usr"};
    for (const auto *name : {"bin","lib","lib64"}) {
        const auto alias=QStringLiteral("/")+QLatin1String(name);
        const QFileInfo entry(alias);
        if (entry.isSymLink() && entry.canonicalFilePath().startsWith("/usr/"))
            arguments << "--symlink" << entry.canonicalFilePath().mid(1) << alias;
        else if (entry.isDir())
            arguments << "--ro-bind" << alias << alias;
    }
    return arguments;
}
constexpr int TrialRuntimeSeconds = 50;
constexpr int TrialRuntimeRecoverySeconds = 110;
// The verified offline recipe installs both .NET 4.0 and 4.8 before the application MSI.
constexpr int TrialFrameworkRecoverySeconds = 720;
constexpr auto TrialCapability = "trial:approved-installers";
const QStringList BaseCapabilities{"analyze:features","artifacts:download","fingerprints:install"};
const QRegularExpression Token(QStringLiteral("\\A[A-Za-z0-9._~+/-]{1,512}={0,2}\\z"));
const QRegularExpression Dll(QStringLiteral("\\A[a-z0-9_.+-]{1,76}\\.dll\\z"));

QString hashValue(const QJsonObject &object, const char *field)
{
    const auto result = value(object,field);
    if (!isSha(result))
        throw Error("invalid_digest",400);
    return result;
}

QString environmentHash(const QJsonObject &environment)
{
    if (environment.size()!=3 || !QStringList{"x86","x64"}.contains(value(environment,"arch"))
            || !QStringList{"win7","win10","win11"}.contains(value(environment,"win_version"))
            || value(environment,"wine").isEmpty() || value(environment,"wine").size()>100)
        throw Error("invalid_environment",400);
    return digest(environment);
}

QJsonObject summary(const QJsonObject &plan)
{
    int expected = 3;
    if (plan.contains("win_version")) ++expected;
    if (plan.contains("recipe")) ++expected;
    if (plan.size()!=expected || !plan.value("dependencies").isArray()
            || !plan.value("installer").isString() || !plan.value("framework").isString()
            || value(plan,"installer").size()>80 || value(plan,"framework").size()>80
            || plan.value("dependencies").toArray().size()>32)
        throw Error("invalid_summary",400);
    const auto allowed = allowedRuntimes();
    QStringList result;
    for (const auto &item : plan["dependencies"].toArray()) {
        if (!allowed.contains(item.toString()))
            throw Error("invalid_summary",400);
        result.append(item.toString());
    }
    result.removeDuplicates();
    result.sort();
    QJsonObject out{{"installer",plan["installer"]},{"framework",plan["framework"]},{"dependencies",jsonArray(result)}};
    if (plan.contains("win_version")) {
        const auto winVer = value(plan, "win_version");
        if (winVer != "win7" && winVer != "win10" && winVer != "win11" && winVer != "winxp")
            throw Error("invalid_summary", 400);
        out["win_version"] = winVer;
    }
    if (plan.contains("recipe")) {
        if (!plan["recipe"].isObject())
            throw Error("invalid_summary", 400);
        const auto checked = validateRecipe(plan["recipe"].toObject(), allowed);
        if (!checked.ok)
            throw Error("invalid_summary", 400);
        if (!checked.recipe.isEmpty())
            out["recipe"] = checked.recipe;
    }
    return out;
}

QJsonObject spec(const QJsonObject &request,bool allowPortable=false)
{
    int expected=4;
    if (allowPortable && request.contains("recipe")) {
        if (!request["recipe"].isObject())
            throw Error("invalid_trial",400);
        ++expected;
    }
    if (allowPortable && request.contains("reuse_snapshot")) {
        if (!request["reuse_snapshot"].isBool())
            throw Error("invalid_trial",400);
        ++expected;
    }
    if (allowPortable && request.contains("accept_installer_license")) {
        if (!request["accept_installer_license"].isBool())
            throw Error("invalid_trial",400);
        ++expected;
    }
    if (allowPortable && request.contains("portable_bundle")) {
        if (!request["portable_bundle"].isBool())
            throw Error("invalid_trial",400);
        ++expected;
    }
    if (request.size()!=expected)
        throw Error("invalid_trial",400);
    hashValue(request,"sha256");
    environmentHash(request["environment"].toObject());
    auto validated=request;
    if (validated.contains("recipe")) {
        const auto check=validateRecipe(validated["recipe"].toObject(),allowedRuntimes());
        if (!check.ok && !validated["recipe"].toObject().isEmpty())
            throw Error("invalid_trial_recipe",400);
        validated["recipe"]=check.recipe;
    }
    if (allowPortable && (validated["installer"]=="none" || validated["installer"]=="pyinstaller") && validated.value("args").toArray().isEmpty())
        return validated;
    const auto arguments = silentArguments(value(validated,"installer"),value(validated,"sha256"));
    if (arguments.isEmpty() || validated.value("args").toArray() != jsonArray(installerArguments({{"installer",validated["installer"]},{"sha256",validated["sha256"]},{"silent_args",arguments}})))
        throw Error("unsupported_silent_profile",400);
    return validated;
}

bool safeFilename(const QString &name)
{
    return !name.isEmpty() && name.size()<=160 && QFileInfo(name).fileName()==name
        && !name.contains(QRegularExpression("[\\\\/:*?\"<>|\\x00-\\x1f\\x7f]"))
        && QStringList{"dll","exe","msi"}.contains(QFileInfo(name).suffix().toLower());
}

QString catalogPath(const Paths &paths) { return paths.root + "/catalog.db"; }
QString artifactPath(const Paths &paths, const QString &hash) { return paths.root + "/published/" + hash; }

QJsonObject artifact(Database &db, const Paths &paths, const QString &hash, bool trial = false)
{
    const auto record = db.one("SELECT name,sha256,kind,arch,size FROM artifacts WHERE sha256=? AND trial=?",
                               {hash,int(trial)});
    if (record.isEmpty())
        throw Error("artifact_missing",404);
    const QFileInfo info(artifactPath(paths,hash));
    if (info.isSymLink() || !info.isFile() || info.size()!=record.value("size").toVariant().toLongLong())
        throw Error("artifact_unavailable",503);
    return record;
}

void serverAudit(Database &db, const QString &action, const QString &target, const QString &status)
{
    db.query("INSERT INTO audit(action,target,result,created_at) VALUES(?,?,?,?)",{action,target,status,now()});
}

QJsonObject features(const Paths &paths, const QJsonObject &data)
{
    const QStringList labels{"kind","architecture","windows_version","installer","framework"};
    if (data.size()!=10 || data["schema_version"]!=1 || !data["size"].isDouble() || data["size"].toDouble()<0
            || !data["imports"].isArray() || data["imports"].toArray().size()>100)
        throw Error("invalid_features",400);
    const auto hash = hashValue(data,"sha256");
    hashValue(data,"key_hash");
    QJsonObject result{{"analysis_id",randomHex().left(32)},{"sha256",hash}};
    for (const auto &label : labels) {
        const auto text = data[label].toString();
        if (!data[label].isString() || text.size()>80 || std::any_of(text.begin(),text.end(),[](QChar c) {return !c.isPrint();}))
            throw Error("invalid_features",400);
        result.insert(label,text);
    }
    QStringList imports;
    for (const auto &entry : data["imports"].toArray()) {
        const auto dll=entry.toString();
        if (!Dll.match(dll).hasMatch())
            throw Error("invalid_features",400);
        imports.append(dll);
    }
    auto hints=runtimeHints(imports);
    QStringList dlls;
    QString engine="rules";
    const auto model=modelName(paths);
    if (!model.isEmpty()) {
        auto allowed=allowedRuntimes().values();
        allowed.sort();
        const auto suggestions=modelSuggestions(paths,model,{{"architecture",data["architecture"]},
            {"installer",data["installer"]},{"framework",data["framework"]},{"imports",jsonArray(imports)},
            {"identified_dependencies",jsonArray(hints)},{"known_runtimes",jsonArray(allowed)},{"rea_used",false}},10000);
        if (!suggestions.isEmpty()) {
            for (const auto &name : strings(suggestions["dlls_to_confirm"].toArray()))
                if (imports.contains(name))
                    dlls.append(name);
            for (const auto &name : strings(suggestions["runtime_hints"].toArray()))
                if (allowed.contains(name))
                    hints.append(name);
            engine="rules+ollama";
        }
    }
    dlls.removeDuplicates();
    hints.removeDuplicates();
    dlls.sort();
    hints.sort();
    result.insert("engine",engine);
    result.insert("runtime_hints",jsonArray(hints));
    result.insert("dlls_to_confirm",jsonArray(dlls));
    return result;
}

QJsonObject fingerprintRoute(Database &db, const QJsonObject &request, bool query)
{
    const auto hash=hashValue(request,"sha256");
    const auto structure=hashValue(request,"key_hash");
    const auto environment=environmentHash(request["environment"].toObject());
    if (!query) {
        if (request["installed"]!=true)
            throw Error("successful_install_required",400);
        const auto plan=summary(request["plan"].toObject());
        const auto planHash=digest(plan);
        db.query("INSERT OR IGNORE INTO fingerprints(sha256,key_hash,environment,plan_hash,plan_json,created_at) "
                 "VALUES(?,?,?,?,?,?)",{hash,structure,environment,planHash,compact(plan),now()});
        const auto entry=db.one("SELECT id,key_hash FROM fingerprints WHERE sha256=? AND environment=? AND plan_hash=?",
                                {hash,environment,planHash});
        if (value(entry,"key_hash")!=structure)
            throw Error("fingerprint_conflict",409);
        serverAudit(db,"fingerprint.publish",hash,"ok");
        return {{"fingerprint_id",entry["id"]}};
    }
    auto rows=db.all("SELECT * FROM fingerprints WHERE sha256=? AND environment=? ORDER BY id DESC LIMIT 2",
                     {hash,environment});
    QString hit="sha256";
    if (rows.isEmpty()) {
        hit="key_hash";
        rows=db.all("SELECT *,MAX(id) FROM fingerprints WHERE key_hash=? AND environment=? GROUP BY plan_hash "
                    "ORDER BY MAX(id) DESC LIMIT 2",{structure,environment});
    }
    QJsonObject response;
    if (rows.isEmpty())
        hit="miss";
    else if (rows.size()>1)
        hit="conflict";
    else {
        const auto selected=rows.first().toObject();
        response["fingerprint_id"]=selected["id"];
        response["plan"]=parseJson(value(selected,"plan_json").toUtf8());
    }
    response["hit"]=hit;
    serverAudit(db,"fingerprint.query",hash,hit);
    return response;
}

QString subject(const QJsonObject &request)
{
    if (!isIdentifier(value(request,"job_id")))
        throw Error("invalid_job",400);
    return digest(QJsonObject{{"job_id",request["job_id"]},{"trial",spec(request["trial"].toObject())},
        {"plan_hash",hashValue(request,"plan_hash")},{"artifacts",request["artifacts"]},{"verbs",request["verbs"]}});
}

QJsonObject approvalRoute(Database &db, const QJsonObject &request, bool consume)
{
    const auto bound=subject(request);
    const auto job=value(request,"job_id");
    if (consume) {
        auto outcome=db.query("DELETE FROM approvals WHERE token_hash=? AND subject=? AND expires_at>=?",
            {digest(hashValue(request,"approval_token").toUtf8()),bound,now()});
        const auto accepted=outcome.numRowsAffected()==1;
        serverAudit(db,"plan.consume",job,accepted?"ok":"deny");
        return {{"consumed",accepted}};
    }
    if (request["artifacts"]!=QJsonArray{} || request["verbs"]!=QJsonArray{})
        return {{"decision","need_review"},{"reason","dependencies_not_trialed"}};
    const auto prior=db.one("SELECT * FROM jobs WHERE id=?",{job});
    if (value(prior,"status")!="ok" || prior["created_at"].toDouble()<now()-86400
            || value(prior,"spec_hash")!=digest(request["trial"].toObject()))
        return {{"decision","deny"},{"reason","matching_trial_required"}};
    const auto report=parseJson(value(prior,"report").toUtf8()).toObject();
    if (!report["risk_flags"].toArray().isEmpty())
        return {{"decision","need_review"},{"reason","trial_risk_flags"}};
    const auto token=randomHex();
    const auto expires=now()+300;
    db.query("DELETE FROM approvals WHERE expires_at<?",{now()});
    db.query("INSERT INTO approvals(token_hash,subject,expires_at) VALUES(?,?,?)",
             {digest(token.toUtf8()),bound,expires});
    serverAudit(db,"plan.approve",job,"allow");
    return {{"decision","allow"},{"approval_token",token},{"expires_at",expires}};
}

// Only this new network namespace admits low ports. The Windows process inherits no capabilities.
QStringList isolatedLoopback()
{
    static const QStringList wrapper=[] {
        QStringList args{"--user","--map-current-user","--keep-caps","--net","/bin/sh","-ec",
            "ip link set lo up; echo 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; "
            "exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- \"$@\"","exeharbor-loopback"};
        // Some installations prohibit unprivileged network namespaces. Keep their existing bwrap isolation.
        if (command("unshare",args+QStringList{"/bin/true"},4000).exitCode!=0)
            return QStringList{};
        args.prepend("unshare");
        return args;
    }();
    return wrapper;
}

QJsonObject sandbox(const QString &path, const QString &kind, const QJsonObject &request, const QString &xvfb,
                    const QString &window = {}, const QStringList &verbs = {},
                    TrialExtension extension = TrialExtension::None,
                    const QString &snapshotDir = {},
                    const QString &wineOverlayDir = {},
                    const QString &extraWineDebug = {})
{
    const auto hash=sha256(path);
    if (hash!=value(request,"sha256"))
        throw Error("installer_hash_mismatch");
    auto nativeHost=nativeWindowsHostRequirement(hash);
    if (!nativeHost.isEmpty()) {
        nativeHost["status"]="failed";
        nativeHost["failure_stage"]="analysis";
        return nativeHost;
    }
    const auto host=QCoreApplication::applicationFilePath();
    const auto name=QFileInfo(path).fileName();
    const bool portableBundle = request["portable_bundle"].toBool();
    const QString bundleSourceDir = portableBundle ? QFileInfo(path).canonicalPath() : QString{};
    if (portableBundle && (bundleSourceDir.isEmpty() || !QFileInfo(bundleSourceDir).isDir() || QFileInfo(bundleSourceDir).isSymLink()))
        throw Error("portable_bundle_dir_invalid");
    if (portableBundle && !safeFilename(name))
        throw Error("portable_bundle_filename_invalid");
    const auto target = portableBundle
        ? (QStringLiteral("/input/bundle/") + name)
        : ("/input/" + (!window.isEmpty() && safeFilename(name) ? name : "setup." + kind));
    // Apply the task limit after Bubblewrap enters the sandbox user namespace.
    // Applying it to Bubblewrap itself also counts threads in the host desktop session.
    const QString processLimit=window.isEmpty()?QStringLiteral("--nproc=384"):QStringLiteral("--nproc=1024");
    const bool widePrefix=wineRuntimeWow64() || (!window.isEmpty() && request["environment"].toObject()["arch"]=="x64");
    const bool dotnet=hasOfflineDotnet(verbs);
    const bool webview=verbs.contains(WebView2Runtime);
    const bool classicFramework=verbs.contains("dotnet48") || verbs.contains("dotnet40");
    const auto payload=installerCacheFor(value(request,"sha256"),"installer-payload",widePrefix?"x64":"x86");
    const bool innoArchive=offlineRuntimeCatalog().value(payload).toObject().contains("inno_temporary_archive");
    // A WoW64 prefix, the installer's staging files and the installed payload share this tmpfs.
    // A debug build of Wine can use most of 2 GiB just to populate a fresh prefix.
    constexpr qint64 GiB=1024LL*1024*1024;
    const qint64 prefixBudget=innoArchive?4*GiB:widePrefix?3*GiB:3*GiB/2;
    const qint64 runtimeBudget=classicFramework?5*GiB:webview?4*GiB:dotnet?5*GiB/2:0;
    const auto workLimit=QString::number(qMax(prefixBudget,runtimeBudget));
    // Wineserver opens descriptors for all Wine processes, including browser children.
    constexpr rlim_t descriptorBudget=4096;
    struct rlimit descriptorLimit{};
    const auto descriptors=getrlimit(RLIMIT_NOFILE,&descriptorLimit)==0
        ? qMin(descriptorBudget,descriptorLimit.rlim_max) : descriptorBudget;
    const auto launcher=bubblewrapExecutable();
    ScopedWorkDir diskWorkDir;
    bool useDiskWork=false;
    {
        const QString base = Paths::fromEnvironment().cache + QStringLiteral("/preinstall");
        try {
            makeDirectory(base);
            if (diskWorkDir.emplace(base + QStringLiteral("/bwrap-work-XXXXXX"))
                    && directorySupportsUserXattr(diskWorkDir.path())
                    && QFile::setPermissions(diskWorkDir.path(), QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner)
                    && QDir(diskWorkDir.path()).mkdir(QStringLiteral("home"))
                    && QDir(diskWorkDir.path()).mkdir(QStringLiteral("run"))) {
                useDiskWork = true;
            } else {
                diskWorkDir.reset();
            }
        } catch (...) {
            diskWorkDir.reset();
        }
    }
    qint64 bundleBytes = 0;
    if (portableBundle) {
        QDirIterator bit(bundleSourceDir, QDir::Files | QDir::Hidden | QDir::NoSymLinks, QDirIterator::Subdirectories);
        int count = 0;
        while (bit.hasNext()) {
            bit.next();
            bundleBytes += bit.fileInfo().size();
            if (++count > 50000 || bundleBytes > 4LL * 1024 * 1024 * 1024)
                throw Error("portable_bundle_too_large");
        }
    }
    const bool isOfficeC2r = value(request, "installer") == QLatin1String("office-c2r");
    const bool largeInstaller = QFileInfo(path).size() > 100LL * 1024 * 1024 || bundleBytes > 100LL * 1024 * 1024;
    const QString cpuLimit = isOfficeC2r ? QStringLiteral("--cpu=1200")
        : (webview || classicFramework || dotnet || largeInstaller) ? QStringLiteral("--cpu=360")
        : (!verbs.isEmpty() || !extraWineDebug.isEmpty()) ? QStringLiteral("--cpu=240")
        : QStringLiteral("--cpu=120");
    const QString fsizeLimit = (webview || isOfficeC2r || largeInstaller) ? QStringLiteral("--fsize=1073741824")
        : QStringLiteral("--fsize=268435456");
    QStringList args{cpuLimit,fsizeLimit,
        "--nofile="+QString::number(qulonglong(descriptors)),"--",
        launcher,"--unshare-user","--unshare-pid","--unshare-net","--unshare-ipc","--unshare-uts",
        "--disable-userns","--die-with-parent","--new-session","--clearenv"};
    args << sandboxSystemPaths();
    args << QStringList{"--ro-bind-try","/etc/ld.so.cache","/etc/ld.so.cache",
        "--ro-bind-try","/etc/fonts","/etc/fonts","--ro-bind-try","/etc/alternatives","/etc/alternatives",
        "--dev","/dev","--proc","/proc","--size","67108864","--tmpfs","/tmp"};
    if (useDiskWork) {
        args << "--bind" << diskWorkDir.path() << "/work" << "--dir" << "/dev/shm";
    } else {
        args << "--size" << workLimit << "--tmpfs" << "/work"
             << "--dir" << "/work/home" << "--dir" << "/work/run" << "--dir" << "/dev/shm";
    }
    args << QStringList{
        "--chdir","/work","--ro-bind",host,"/opt/exe-manager","--ro-bind",xvfb,"/opt/harbor-xvfb",
        "--ro-bind", portableBundle ? bundleSourceDir : path, portableBundle ? QStringLiteral("/input/bundle") : target,
        "--setenv","PATH","/usr/bin:/bin","--setenv","HOME","/work/home",
        "--setenv","USER","harbor","--setenv","LOGNAME","harbor",
        "--setenv","XDG_RUNTIME_DIR","/work/run","--setenv","LANG","C.UTF-8",
        "--setenv","WINEDLLOVERRIDES","winemenubuilder.exe="};
    // Wine rebuilds Windows processor groups and NUMA information from these two sysfs subtrees.
    // CoreCLR can install correctly yet fail during GC initialization when they are absent.
    for (const auto *topology : {"/sys/devices/system/cpu","/sys/devices/system/node"})
        args << "--ro-bind-try" << topology << topology;
    std::optional<QTemporaryDir> decoderIdentity;
    const auto child=embeddedInstaller(value(request,"sha256"),widePrefix?"x64":"x86");
    if (child["kind"]=="msi" && child["format"]=="rar") {
        // GNUstep needs a local account record when unar extracts an archive member.
        decoderIdentity.emplace();
        if (!decoderIdentity->isValid()) throw Error("sandbox_account_setup_failed");
        const auto passwd=decoderIdentity->filePath("passwd");
        const auto group=decoderIdentity->filePath("group");
        const auto uid=QByteArray::number(geteuid());
        const auto gid=QByteArray::number(getegid());
        writeFile(passwd,"harbor:x:"+uid+':'+gid+":Harbor:/work/home:/bin/sh\n");
        writeFile(group,"harbor:x:"+gid+":\n");
        args << "--ro-bind" << passwd << "/etc/passwd" << "--ro-bind" << group << "/etc/group";
    }
    if (!verbs.isEmpty()) {
        const auto wt=winetricksPath();
        if (!wt.isEmpty())
            args << "--ro-bind" << wt << "/opt/harbor-tools/winetricks"
                 << "--setenv" << "EXE_MANAGER_WINETRICKS" << "/opt/harbor-tools/winetricks";
        const auto packages=winetricksCache();
        if (!packages.isEmpty())
            args << "--ro-bind" << packages << "/opt/harbor-runtime-cache"
                 << "--setenv" << "W_CACHE" << "/opt/harbor-runtime-cache"
                 << "--setenv" << "EXEHARBOR_RUNTIME_CACHE" << "/opt/harbor-runtime-cache";
    }
    const auto bundledFonts = bundledFontsDirectory();
    if (!bundledFonts.isEmpty()) {
        args << "--ro-bind" << bundledFonts << "/opt/harbor-fonts"
             << "--setenv" << "EXE_MANAGER_FONTS_DIR" << "/opt/harbor-fonts";
    }
    // appwiz.cpl discovers Gecko in the Wine user's cache on the first MSHTML request.
    for (const auto &addon : cachedWineGecko(value(request["environment"].toObject(),"wine")))
        args << "--ro-bind" << addon << "/work/home/.cache/wine/"+QFileInfo(addon).fileName();
    if (verbs.contains("wine-mono")) {
        const auto addon=cachedWineMono(value(request["environment"].toObject(),"wine"));
        if (addon.isEmpty())
            throw Error(QStringLiteral("离线 Wine Mono 缓存校验失败。"));
        const auto directory=QStringLiteral("/opt/harbor-wine-addons");
        args << "--ro-bind" << addon << directory+'/'+QFileInfo(addon).fileName()
             << "--setenv" << "EXEHARBOR_WINE_ADDON_CACHE" << directory;
    }
    const auto bootstrap=installerCacheFor(value(request,"sha256"),"user-bootstrap-cache");
    const auto consoleBootstrap=installerCacheFor(value(request,"sha256"),"console-bootstrap-cache",
                                                   value(request["environment"].toObject(),"arch"));
    const auto pluginHost=value(winMergeContract(value(request,"sha256")),"host");
    for (const auto &verb : offlineRuntimeCatalog().keys()) {
        const bool optional=verb==bootstrap || verb==consoleBootstrap || verb==payload || verb==pluginHost;
        if (!verbs.contains(verb) && !optional)
            continue;
        const auto package=cachedOfflineRuntime(verb);
        if (package.isEmpty() && optional) continue;
        if (package.isEmpty())
            throw Error(QStringLiteral("离线运行库 %1 缓存校验失败。").arg(verb));
        const auto directory=QStringLiteral("/opt/harbor-offline-installers");
        args << "--ro-bind" << package << directory+'/'+QFileInfo(package).fileName()
             << "--setenv" << "EXEHARBOR_OFFLINE_INSTALLERS" << directory;
    }
    const auto runtime=wineRuntimeDirectory();
    if (!runtime.isEmpty()) {
        const QString mount="/opt/exeharbor-wine";
        for (const auto *tool : {"wine","wineboot","wineserver"}) {
            const auto relative=QStringLiteral("/bin/")+tool;
            args << "--ro-bind" << runtime+relative << mount+relative;
        }
        const auto library='/'+wineRuntimeLibrary();
        args << "--ro-bind" << runtime+library << mount+library;
        const auto shared=runtime+"/share/wine";
        if (QFileInfo(shared).isDir() && containedPath(QFileInfo(shared).canonicalFilePath(),runtime))
            args << "--ro-bind" << shared << mount+"/share/wine";
        if (!wineOverlayDir.isEmpty()) {
            const QString overlayRoot = QFileInfo(wineOverlayDir).canonicalFilePath();
            if (!overlayRoot.isEmpty() && QFileInfo(overlayRoot).isDir()) {
                QDirIterator it(overlayRoot, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
                const QString libDirName = wineRuntimeLibrary();
                while (it.hasNext()) {
                    const QString candidate = it.next();
                    const QString canonical = QFileInfo(candidate).canonicalFilePath();
                    if (canonical.isEmpty() || !containedPath(canonical, overlayRoot))
                        continue;
                    QString rel = QDir(overlayRoot).relativeFilePath(canonical);
                    if (rel.isEmpty() || rel.contains(QStringLiteral("..")) || rel.startsWith('/'))
                        continue;
                    if (rel.startsWith(QStringLiteral("lib/wine/")) && libDirName != QLatin1String("lib/wine"))
                        rel = libDirName + rel.mid(8);
                    const bool allowedTarget = rel.startsWith(QStringLiteral("bin/"))
                        || rel.startsWith(libDirName + QLatin1Char('/'))
                        || rel.startsWith(QStringLiteral("share/wine/"));
                    if (!allowedTarget)
                        continue;
                    if (!QFileInfo(runtime + QLatin1Char('/') + rel).exists())
                        continue;
                    args << "--ro-bind" << canonical << mount + QLatin1Char('/') + rel;
                }
            }
        }
        args << "--setenv" << "EXEHARBOR_TRIAL_WINE" << "1";
    }
    if (!extraWineDebug.isEmpty()) {
        static const QRegularExpression validDebug(QStringLiteral("\\A[A-Za-z0-9_,+-]{1,128}\\z"));
        if (validDebug.match(extraWineDebug).hasMatch())
            args << "--setenv" << "EXEHARBOR_SELF_HEAL_WINEDEBUG" << extraWineDebug;
    }
    if (kind=="msi" || detectsWindow(window)) {
        QSet<QString> boundProbes;
        for (const auto *arch : {"x86","x64"}) {
            const auto probe=windowProbePath(QString::fromLatin1(arch));
            if (probe.isEmpty())
                throw Error(QStringLiteral("安装缺少 Windows 窗口探针。"));
            const QString fileName = QFileInfo(probe).fileName();
            if (boundProbes.contains(fileName))
                continue;
            boundProbes.insert(fileName);
            args << "--ro-bind" << probe << "/opt/probes/"+fileName;
        }
    }
    if (!snapshotDir.isEmpty()) {
        makeDirectory(snapshotDir);
        args << "--bind" << snapshotDir << "/work/snapshot";
    }
    const auto loopback=isolatedLoopback();
    if (!loopback.isEmpty()) {
        args.removeOne("--unshare-net");
        const int launcherIndex=args.indexOf(launcher);
        for (int i=0;i<loopback.size();++i)
            args.insert(launcherIndex+i,loopback[i]);
        args.insert(launcherIndex+loopback.size()+1,"--cap-drop");
        args.insert(launcherIndex+loopback.size()+2,"ALL");
    }
    args << "/usr/bin/prlimit" << processLimit << "--"
         << "/opt/exe-manager" << "_trial-worker" << "--" << target << compact(request) << "/opt/harbor-xvfb";
    if (!window.isEmpty())
        args << window << compact(jsonArray(verbs));
    if (extension!=TrialExtension::None)
        args << (extension==TrialExtension::Installer ? QStringLiteral("installer") : QStringLiteral("startup"));
    const int trialTimeout=extension!=TrialExtension::None?300000:window.isEmpty()?120000:180000;
    const int largeBudget=isOfficeC2r?960000:largeInstaller?180000:0;
    const int snapshotBudget=!snapshotDir.isEmpty()?60000:0;
    const int verbBudget=!verbs.isEmpty()?(TrialRuntimeRecoverySeconds-TrialRuntimeSeconds)*1000:0;
    const auto result=command("prlimit",args,trialTimeout+largeBudget+snapshotBudget+(kind=="msi"?30000:0)+verbBudget
                              +(dotnet?TrialRuntimeRecoverySeconds*1000+15000:0)
                              +((classicFramework || webview)?TrialFrameworkRecoverySeconds*1000:0));
    if (result.exitCode!=0) {
        if (!result.detail().isEmpty())
            QTextStream(stderr) << "Isolated trial process: " << result.detail().right(240) << '\n' << flush;
        throw Error(result.timedOut?"isolated_trial_timeout":"isolated_trial_failed");
    }
    const auto report=parseJson(result.output).toObject();
    if (value(report,"status")!="ok" && !result.error.isEmpty())
        QTextStream(stderr) << "Isolated trial process: " << QString::fromUtf8(result.error).trimmed().right(400) << '\n' << flush;
    return report;
}

struct Response {
    int code = 200;
    QJsonObject json;
    QByteArray bytes;
    QHash<QByteArray,QByteArray> headers;
};

class Server
{
public:
    Server(const Paths &paths, int port) : paths(paths), db(catalogPath(paths),":/exeharbor/server.sql"),
        xvfb(QStandardPaths::findExecutable("Xvfb")), capabilities(BaseCapabilities)
    {
        pool.setMaxThreadCount(1);
        if (!xvfb.isEmpty() && !bubblewrapExecutable().isEmpty()
                && !QStandardPaths::findExecutable("prlimit").isEmpty() && !wineVersion().isEmpty())
            capabilities.append(TrialCapability);
        db.query("UPDATE jobs SET status='failed' WHERE status IN ('queued','running')");
        if (!listener.listen(QHostAddress::LocalHost,port))
            throw Error(listener.errorString());
        QObject::connect(&listener,&QTcpServer::newConnection,&listener,[this] {
            while (auto *socket=listener.nextPendingConnection()) {
                auto *timer=new QTimer(socket);
                timer->setSingleShot(true);
                QObject::connect(timer,&QTimer::timeout,socket,&QTcpSocket::abort);
                QObject::connect(socket,&QTcpSocket::disconnected,socket,&QObject::deleteLater);
                QObject::connect(socket,&QTcpSocket::readyRead,socket,[this,socket,buffer=QByteArray{}]() mutable {
                    if (socket->property("answered").toBool())
                        return;
                    buffer+=socket->read(JsonLimit + 8193);
                    parse(socket,buffer);
                });
                timer->start(12000);
            }
        });
    }
    ~Server() { pool.waitForDone(); }
    quint16 port() const { return listener.serverPort(); }

private:
    Paths paths;
    Database db;
    QString xvfb;
    QStringList capabilities;
    QTcpServer listener;
    QThreadPool pool;

    void reply(QTcpSocket *socket, Response result)
    {
        socket->setProperty("answered",true);
        if (!result.headers.contains("Content-Type")) {
            result.json.insert("schema_version",1);
            result.json.insert("request_id",randomHex().left(32));
            result.bytes=compact(result.json).toUtf8();
            result.headers.insert("Content-Type","application/json");
        }
        QByteArray header = "HTTP/1.1 " + QByteArray::number(result.code) +
            (result.code==200 ? " OK" : result.code==206 ? " Partial Content" : " Error") +
            "\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: " +
            QByteArray::number(result.bytes.size()) + "\r\n";
        for (auto it=result.headers.cbegin();it!=result.headers.cend();++it)
            header += it.key()+": "+it.value()+"\r\n";
        socket->write(header+"\r\n");
        socket->write(result.bytes);
        socket->disconnectFromHost();
    }

    void parse(QTcpSocket *socket, const QByteArray &buffer)
    {
        try {
            const auto boundary=buffer.indexOf("\r\n\r\n");
            if (boundary<0 && buffer.size()<=8192)
                return;
            if (boundary<0 || boundary>8192)
                throw Error("header_limit",400);
            const auto lines=buffer.left(boundary).split('\n');
            const auto first=lines.first().trimmed().split(' ');
            if (first.size()!=3 || (first[0]!="GET" && first[0]!="POST"))
                throw Error("invalid_request",400);
            QHash<QByteArray,QByteArray> headers;
            for (int index=1;index<lines.size();++index) {
                const auto offset=lines[index].indexOf(':');
                if (offset<1)
                    throw Error("invalid_request",400);
                const auto key=lines[index].left(offset).trimmed().toLower();
                if (headers.contains(key) && (key=="content-length" || key=="authorization" || key=="range"))
                    throw Error("invalid_request",400);
                headers.insert(key,lines[index].mid(offset+1).trimmed());
            }
            bool validLength=false;
            const auto length=headers.value("content-length","0").toLongLong(&validLength);
            if (!validLength || length<0 || headers.contains("transfer-encoding"))
                throw Error("invalid_request",400);
            if (length>JsonLimit)
                throw Error("payload_too_large",413);
            if (buffer.size()-boundary-4<length)
                return;
            socket->setProperty("answered",true);
            const auto path=QString::fromLatin1(first[1]);
            if (first[0]=="GET" && path=="/v1/health") {
                reply(socket,{200,{{"version",EXEHARBOR_VERSION},{"backend","remote"},
                    {"capabilities",jsonArray(capabilities)},{"max_feature_bytes",double(JsonLimit)},
                    {"feature_retention_seconds",0}}});
                return;
            }
            const auto auth=headers.value("authorization");
            const auto token=QString::fromLatin1(auth.mid(7));
            if (!auth.startsWith("Bearer ") || !Token.match(token).hasMatch() || !checkKey(paths,token))
                throw Error("unauthorized",401);
            if (first[0]=="GET") {
                reply(socket,get(path,headers.value("range")));
                return;
            }
            if (path=="/v1/auth/verify") {
                reply(socket,{200,{{"valid",true},{"backend","remote"},{"capabilities",jsonArray(capabilities)}}});
                return;
            }
            if (headers.value("content-type").split(';').first().trimmed()!="application/json")
                throw Error("invalid_request",400);
            const auto json=parseJson(buffer.mid(boundary+4,length));
            if (!json.isObject())
                throw Error("invalid_request",400);
            reply(socket,{200,post(path,json.toObject())});
        } catch (const Error &error) {
            const auto code=error.status>=400 && error.status<=599 ? error.status
                : QString::fromUtf8(error.what())==QStringLiteral("JSON 格式无效。") ? 400 : 500;
            reply(socket,{code,{{"error",code<500 ? QString::fromUtf8(error.what()) : QStringLiteral("server_error")}}});
        }
    }

    Response get(const QString &path, const QByteArray &range)
    {
        const auto job=QRegularExpression("^/v1/jobs/([0-9a-f]{32})$").match(path);
        if (job.hasMatch()) {
            const auto row=db.one("SELECT status,report FROM jobs WHERE id=?",{job.captured(1)});
            if (row.isEmpty())
                throw Error("job_missing",404);
            const auto report=value(row,"report");
            return {200,{{"job_id",job.captured(1)},{"status",row["status"]},
               {"report",report.isEmpty()?QJsonValue(QJsonValue::Null):parseJson(report.toUtf8())}}};
        }
        const auto match=QRegularExpression("^/v1/artifacts/([0-9a-f]{64})(/download)?$").match(path);
        if (!match.hasMatch())
            throw Error("not_found",404);
        const auto hash=match.captured(1);
        const auto manifest=artifact(db,paths,hash);
        if (match.captured(2).isEmpty())
            return {200,manifest};
        const auto total=manifest.value("size").toVariant().toLongLong();
        qint64 offset=0;
        Response result;
        if (!range.isEmpty()) {
            const auto requested=QRegularExpression("^bytes=([0-9]{1,10})-$").match(QString::fromLatin1(range));
            if (!requested.hasMatch() || (offset=requested.captured(1).toLongLong())>=total)
                throw Error("invalid_range",416);
            result.code=206;
            result.headers.insert("Content-Range",QString("bytes %1-%2/%3").arg(offset).arg(total-1).arg(total).toLatin1());
        }
        QFile file(artifactPath(paths,hash));
        if (!file.open(QIODevice::ReadOnly) || !file.seek(offset))
            throw Error("artifact_unavailable",503);
        result.bytes=file.read(total-offset);
        if (result.bytes.size()!=total-offset)
            throw Error("artifact_unavailable",503);
        result.headers.insert("Content-Type","application/octet-stream");
        result.headers.insert("Accept-Ranges","bytes");
        serverAudit(db,"artifact.download",hash,"ok");
        return result;
    }

    QJsonObject post(const QString &path, const QJsonObject &request)
    {
        if (path=="/v1/analyze")
            return features(paths,request);
        if (path=="/v1/fingerprints" || path=="/v1/fingerprints/query")
            return fingerprintRoute(db,request,path.endsWith("/query"));
        if (path=="/v1/plans/approve" || path=="/v1/plans/consume")
            return approvalRoute(db,request,path.endsWith("/consume"));
        if (path!="/v1/preinstall")
            throw Error("not_found",404);
        if (!capabilities.contains(TrialCapability))
            throw Error("trial_worker_unavailable",503);
        const auto trial=spec(request);
        const auto hash=value(trial,"sha256");
        const auto manifest=artifact(db,paths,hash,true);
        const auto target=value(trial["environment"].toObject(),"arch");
        if (value(manifest,"arch")!="unknown" && value(manifest,"arch")!=target)
            throw Error("installer_arch_mismatch",400);
        db.query("DELETE FROM jobs WHERE created_at<? AND status NOT IN ('queued','running')",{now()-86400});
        const auto specHash=digest(trial);
        const auto prior=db.one("SELECT id FROM jobs WHERE spec_hash=? AND status IN ('queued','running','ok') "
                                "ORDER BY created_at DESC LIMIT 1",{specHash});
        if (!prior.isEmpty())
            return {{"job_id",prior["id"]}};
        if (db.one("SELECT count(*) AS n FROM jobs WHERE status IN ('queued','running')")["n"].toInt()>=2
                || db.one("SELECT count(*) AS n FROM jobs WHERE created_at>=?",{now()-3600})["n"].toInt()>=20)
            throw Error("trial_quota",429);
        const auto job=randomHex().left(32);
        db.query("INSERT INTO jobs(id,spec_hash,status,created_at) VALUES(?,?,'queued',?)",{job,specHash,now()});
        serverAudit(db,"trial.enqueue",job,"ok");
        const auto file=artifactPath(paths,hash);
        const auto kind=value(manifest,"kind");
        startOnPool(pool, [this,job,file,kind,trial] {
            try {
                Database worker(catalogPath(paths));
                worker.query("UPDATE jobs SET status='running' WHERE id=?",{job});
                QJsonObject report;
                try { report=sandbox(file,kind,trial,xvfb); }
                catch (const Error &) { report={{"status","failed"},{"reason","isolated_trial_failed"}}; }
                const auto status=value(report,"status")=="ok" ? "ok" : "failed";
                worker.query("UPDATE jobs SET status=?,report=? WHERE id=?",{status,compact(report),job});
                serverAudit(worker,"trial.finished",job,status);
            } catch (const Error &error) {
                QTextStream(stderr) << error.what() << '\n' << flush;
            }
        });
        return {{"job_id",job}};
    }
};

}

QString endpoint(const QString &input)
{
    const auto clean=input.trimmed();
    const QUrl url(clean,QUrl::StrictMode);
    if (!url.isValid() || clean.size()>512 || url.host().isEmpty() || !url.userInfo().isEmpty() || clean.contains('@')
            || url.port()==0 || url.hasQuery() || url.hasFragment() || (!url.path().isEmpty() && url.path()!="/")
            || (url.scheme()!="http" && url.scheme()!="https"))
        throw Error(QStringLiteral("请输入服务根地址，不含路径、参数或凭证。"));
    if (url.scheme()=="http" && !QStringList{"127.0.0.1","::1"}.contains(url.host()))
        throw Error(QStringLiteral("远程服务须使用 HTTPS。本机测试可使用回环 HTTP。"));
    auto normalized=url.adjusted(QUrl::RemovePath);
    if (url.port()==(url.scheme()=="https"?443:80))
        normalized.setPort(-1);
    return normalized.toString(QUrl::FullyEncoded);
}

QJsonObject remoteRequest(const QJsonObject &settings, const QString &route,
                          const QJsonObject *payload, int timeoutMs)
{
    const auto token=value(settings,"token");
    QHash<QByteArray,QByteArray> headers;
    if (!token.isEmpty())
        headers.insert("Authorization","Bearer "+token.toLatin1());
    auto data=payload ? compact(*payload).toUtf8() : QByteArray{};
    if (data.size()>JsonLimit)
        throw Error(QStringLiteral("分析特征包超过大小限制。"));
    if (payload)
        headers.insert("Content-Type","application/json");
    const auto response=http(QUrl(endpoint(value(settings,"url"))+"/v1/"+route),
                             payload?"POST":"GET",data,headers,timeoutMs,JsonLimit);
    if (response.status==401 || response.status==403)
        throw Error(QStringLiteral("远程分析服务拒绝了 API Token。"));
    if (response.status!=200)
        throw Error(QStringLiteral("远程分析服务返回 HTTP %1。").arg(response.status));
    const auto result=parseJson(response.body).toObject();
    if (result["schema_version"]!=1 || !result["request_id"].isString())
        throw Error(QStringLiteral("远程分析服务响应格式不受支持。"));
    return result;
}

QJsonObject switchProvider(const Paths &paths, const QString &mode, const QJsonObject &details)
{
    if (mode=="set-local" || mode=="set-offline") {
        saveProvider(paths,{{"provider",mode=="set-local"?"local":"offline"},{"url",provider(paths)["url"]}});
    } else if (mode=="set-remote") {
        const auto url=endpoint(value(details,"url"));
        const auto token=value(details,"token");
        if (!Token.match(token).hasMatch())
            throw Error(QStringLiteral("请输入有效的远程 API Token。"));
        const auto health=remoteRequest({{"url",url}},"health");
        const auto capabilities=health["capabilities"].toArray();
        if (!capabilities.contains("analyze:features"))
            throw Error(QStringLiteral("服务不支持特征包分析。"));
        const auto retention=health["feature_retention_seconds"].toInt(-1);
        if (retention<0)
            throw Error(QStringLiteral("服务未声明有效的特征包保留期限。"));
        const QJsonObject empty;
        if (remoteRequest({{"url",url},{"token",token}},"auth/verify",&empty)["valid"]!=true)
            throw Error(QStringLiteral("远程 API Token 校验失败。"));
        saveProvider(paths,{{"provider","remote"},{"url",url},{"token",token},
                            {"retention_seconds",retention},{"capabilities",capabilities}});
    } else if (mode!="status") {
        throw Error(QStringLiteral("分析后端设置操作无效。"),2);
    }
    const auto active=provider(paths);
    return {{"provider",active["provider"]},{"url",active["url"]}};
}

QJsonObject remoteAnalyze(const Paths &, const QJsonObject &settings, Analysis &result, const QString &wine)
{
    auto &plan=result.plan;
    const auto hash=value(plan,"sha256");
    const auto structure=value(result.binary,"key_hash");
    const auto arch=value(plan,"arch");
    const auto configured=strings(settings["capabilities"].toArray());
    if (!wine.isEmpty() && configured.contains("fingerprints:install")) {
        const QJsonObject request{{"sha256",hash},{"key_hash",structure},{"environment",
           QJsonObject{{"arch",arch=="x86"?"x86":"x64"},{"win_version",plan["win_version"]},{"wine",wine}}}};
        const auto history=remoteRequest(settings,"fingerprints/query",&request);
        const auto hit=value(history,"hit");
        if (hit=="sha256" || hit=="key_hash") {
            const auto record=summary(history["plan"].toObject());
            for (const auto &item : strings(record["dependencies"].toArray()))
                addHint(plan,item,QStringLiteral("共享安装记录中的依赖，需确认"));
            if (hit=="sha256" && record["installer"]==plan["installer"] && record["framework"]==plan["framework"]
                    && history["fingerprint_id"].toDouble()>0) {
                auto evidence=plan["evidence"].toArray();
                evidence.append("remote:sha256-fingerprint");
                plan["evidence"]=evidence;
                plan["backend"]="remote+fingerprint";
                return {{"fingerprint_id",history["fingerprint_id"]}};
            }
        } else if (hit=="conflict") {
            auto notes=plan["notes"].toArray();
            notes.append(QStringLiteral("服务存在多个历史计划，继续分析当前文件。"));
            plan["notes"]=notes;
        }
    }
    QStringList imports;
    for (const auto &name : result.imports)
        if (Dll.match(name).hasMatch() && imports.size()<100)
            imports.append(name);
    const QJsonObject packet{{"schema_version",1},{"sha256",hash},{"key_hash",structure},{"size",plan["size"]},
        {"kind",plan["kind"]},{"architecture",arch},{"windows_version",plan["win_version"]},
        {"installer",plan["installer"]},{"framework",value(plan,"framework").left(80)},{"imports",jsonArray(imports)}};
    const auto report=remoteRequest(settings,"analyze",&packet,18000);
    const auto engine=value(report,"engine");
    if (value(report,"sha256")!=hash || !isIdentifier(value(report,"analysis_id"))
            || (engine!="rules" && engine!="rules+ollama")
            || !report["runtime_hints"].isArray() || !report["dlls_to_confirm"].isArray())
        throw Error(QStringLiteral("远程分析结果与当前文件或协议不匹配。"));
    const auto allowed=allowedRuntimes();
    for (const auto &hint : strings(report["runtime_hints"].toArray()).mid(0,100))
        if (allowed.contains(hint))
            addHint(plan,hint,QStringLiteral("远程分析建议检查，需确认"));
    for (const auto &hint : strings(report["dlls_to_confirm"].toArray()).mid(0,100))
        if (imports.contains(hint))
            addHint(plan,hint,QStringLiteral("远程分析建议检查，需确认"));
    auto evidence=plan["evidence"].toArray();
    evidence.append("remote:features");
    plan["evidence"]=evidence;
    plan["backend"]="remote+"+engine;
    return {{"analysis_id",report["analysis_id"]}};
}

QJsonObject authorizeRemoteTrial(const QJsonObject &settings, const QJsonObject &trial, const QString &hash)
{
    const auto job=value(remoteRequest(settings,"preinstall",&trial),"job_id");
    if (!isIdentifier(job))
        throw Error(QStringLiteral("服务端未返回有效试装编号。"));
    QElapsedTimer timer;
    timer.start();
    QJsonObject report;
    while (timer.elapsed()<205000) {
        const auto current=remoteRequest(settings,"jobs/"+job);
        const auto state=value(current,"status");
        if (value(current,"job_id")!=job || !QStringList{"queued","running","ok"}.contains(state))
            throw Error(QStringLiteral("服务端隔离试装未成功。"));
        if (state=="ok") {
            report=current["report"].toObject();
            break;
        }
        QThread::msleep(1000);
    }
    const auto risks=report.value("risk_flags");
    if (value(report,"status")!="ok" || report["exit_code"].toInt(-1)!=0 || !risks.isArray() || !risks.toArray().isEmpty())
        throw Error(QStringLiteral("服务端试装证据需要人工复核。"));
    QJsonObject request{{"job_id",job},{"trial",trial},{"plan_hash",hash},{"verbs",QJsonArray{}},{"artifacts",QJsonArray{}}};
    const auto approval=remoteRequest(settings,"plans/approve",&request);
    if (value(approval,"decision")!="allow" || !isSha(value(approval,"approval_token")))
        throw Error(QStringLiteral("服务端未放行当前安装计划。"));
    request["approval_token"]=approval["approval_token"];
    if (remoteRequest(settings,"plans/consume",&request)["consumed"]!=true)
        throw Error(QStringLiteral("服务端放行已失效，请重新试装。"));
    return {{"status","remote"},{"job_id",job},{"exit_code",0}};
}

QJsonObject publishArtifact(const Paths &paths, const QString &source, bool trial)
{
    const auto manifest=inspectDependency(source,ArtifactLimit);
    const auto kind=value(manifest,"kind");
    if (trial && kind=="dll")
        throw Error(QStringLiteral("试装制品须使用 EXE 或 MSI。"));
    makeDirectory(paths.root+"/published");
    const auto hash=value(manifest,"sha256");
    const auto target=artifactPath(paths,hash);
    const FileLock lock(target+".lock");
    Database db(catalogPath(paths),":/exeharbor/server.sql");
    const auto prior=db.one("SELECT trial,kind FROM artifacts WHERE sha256=?",{hash});
    if (!prior.isEmpty() && (prior["trial"].toInt()!=int(trial) || value(prior,"kind")!=kind))
        throw Error("artifact_purpose_conflict");
    if (!QFileInfo(target).isFile() || QFileInfo(target).isSymLink() || sha256(target)!=hash) {
        const auto bytes=readFile(value(manifest,"path"),ArtifactLimit+1);
        if (bytes.size()>ArtifactLimit || digest(bytes)!=hash)
            throw Error(QStringLiteral("制品在发布前变化。"));
        writeFile(target,bytes,QFile::ReadOwner);
    }
    db.query("INSERT OR IGNORE INTO artifacts(sha256,name,kind,arch,size,trial) VALUES(?,?,?,?,?,?)",
             {hash,value(manifest,"name"),kind,value(manifest,"arch"),manifest["size"].toVariant(),int(trial)});
    serverAudit(db,"artifact.publish",hash,"ok");
    return artifact(db,paths,hash,trial);
}

QJsonObject downloadArtifact(const Paths &paths, const QString &hash, const QString &expectedUrl)
{
    const auto settings=provider(paths);
    const auto url=value(settings,"url");
    if (value(settings,"provider")!="remote" || (!expectedUrl.isEmpty() && url!=expectedUrl) || !isSha(hash))
        throw Error(QStringLiteral("远程下载设置或制品 SHA-256 无效。"));
    const auto route="artifacts/"+hash;
    const auto metadata=remoteRequest(settings,route);
    const auto name=value(metadata,"name");
    const auto length=metadata["size"].toVariant().toLongLong();
    if (!safeFilename(name) || length<=0 || length>ArtifactLimit || value(metadata,"sha256")!=hash)
        throw Error(QStringLiteral("远程制品元数据无效。"));
    const auto root=paths.cache+"/remote-deps/"+hash;
    const FileLock lock(root+"/.lock");
    const auto target=root+'/'+name;
    const auto partial=root+"/.partial";
    if (QFileInfo(target).isFile() && !QFileInfo(target).isSymLink() && sha256(target)==hash)
        return inspectDependency(target,ArtifactLimit);
    if (QFileInfo(partial).isSymLink() || QFileInfo(partial).size()>length)
        QFile::remove(partial);
    const auto offset=QFileInfo(partial).size();
    if (offset!=length) {
        QFile file(partial);
        if (!file.open(QIODevice::Append))
            throw Error(QStringLiteral("无法暂存远程制品。"));
        QHash<QByteArray,QByteArray> headers{{"Authorization","Bearer "+value(settings,"token").toLatin1()}};
        if (offset)
            headers["Range"]="bytes="+QByteArray::number(offset)+"-";
        const auto response=http(QUrl(endpoint(url)+"/v1/"+route+"/download"),"GET",{},headers,12000,length-offset,&file);
        if (response.status!=(offset?206:200) || response.headers.value("content-length").toLongLong()!=length-offset
                || (offset && response.headers.value("content-range")!=QString("bytes %1-%2/%3").arg(offset).arg(length-1).arg(length).toLatin1())) {
            file.resize(offset);
            throw Error(QStringLiteral("远程制品服务返回无效的下载范围。"));
        }
    }
    if (QFileInfo(partial).size()!=length || sha256(partial)!=hash) {
        QFile::remove(partial);
        throw Error(QStringLiteral("远程制品 SHA-256 或大小与清单不符。"));
    }
    QTemporaryDir staged(root+"/verify-XXXXXX");
    if (!staged.isValid() || !QFile::rename(partial,staged.filePath(name)))
        throw Error(QStringLiteral("无法校验下载制品。"));
    const auto dep=inspectDependency(staged.filePath(name),ArtifactLimit);
    if (dep["kind"]!=metadata["kind"] || dep["arch"]!=metadata["arch"])
        throw Error(QStringLiteral("远程制品类型或架构与清单不符。"));
    writeFile(target,readFile(staged.filePath(name),ArtifactLimit),QFile::ReadOwner);
    return inspectDependency(target,ArtifactLimit);
}

int serve(const Paths &paths, int port, bool json)
{
    const FileLock lock(paths.root+"/service.lock",false);
    ensureKey(paths);
    Server server(paths,port);
    const auto url=QString("http://127.0.0.1:%1").arg(server.port());
    QTextStream(stdout) << (json?compact(QJsonObject{{"url",url}}):QStringLiteral("分析服务已监听 ")+url) << '\n' << flush;
    return QCoreApplication::exec();
}

QJsonObject runLocalModelTrial(const QString &file, const QJsonObject &plan, const QString &wine,
                               const QString &expectedWindow, TrialExtension extension,
                               const QString &snapshotDir, bool reuseSnapshot,
                               bool acceptInstallerLicense,
                               const QString &wineOverlayDir,
                               const QString &extraWineDebug)
{
    const auto xvfb=QStandardPaths::findExecutable("Xvfb");
    const auto suffix=QFileInfo(file).suffix().toLower();
    if (suffix!="exe" && suffix!="msi")
        throw Error(QStringLiteral("试装文件必须是 EXE 或 MSI。"));
    if (xvfb.isEmpty() || QStandardPaths::findExecutable("xwininfo").isEmpty()
            || QStandardPaths::findExecutable("xprop").isEmpty() || bubblewrapExecutable().isEmpty()
            || QStandardPaths::findExecutable("prlimit").isEmpty())
        throw Error(QStringLiteral("隔离窗口验证需要 Bubblewrap、Xvfb、x11-utils 和 prlimit。"));
    const auto arch=value(plan,"arch");
    QJsonObject request{{"sha256",plan["sha256"]},{"installer",plan["installer"]},
        {"args",jsonArray(installerArguments(plan))},{"environment",QJsonObject{
            {"arch",arch=="unknown"?QStringLiteral("x64"):arch},{"win_version",plan["win_version"]},{"wine",wine}}}};
    if (plan.contains("recipe") && plan["recipe"].isObject() && !plan["recipe"].toObject().isEmpty())
        request["recipe"]=plan["recipe"].toObject();
    if (reuseSnapshot && !snapshotDir.isEmpty())
        request["reuse_snapshot"]=true;
    if (acceptInstallerLicense)
        request["accept_installer_license"]=true;
    if (plan["portable_bundle"].toBool())
        request["portable_bundle"]=true;
    try {
        const QString effectiveOverlay = !wineOverlayDir.isEmpty()
            ? wineOverlayDir
            : qEnvironmentVariable("EXEHARBOR_WINE_OVERLAY").trimmed();
        return sandbox(file,suffix,spec(request,true),xvfb,expectedWindow,offlineAvailableRuntimeVerbs(plan),extension,snapshotDir,
                       effectiveOverlay,extraWineDebug);
    } catch (const Error &error) {
        throw Error(QStringLiteral("无法运行隔离试装。%1").arg(QString::fromUtf8(error.what())));
    }
}

QJsonObject runTrialWorker(const QString &installer, const QJsonObject &requested, const QString &xvfb,
                           const QString &expectedWindow, const QStringList &verbs, TrialExtension extension)
{
    const auto trial=spec(requested,!expectedWindow.isEmpty());
    const auto env=trial["environment"].toObject();
    const Paths paths=Paths::under("/work/state");
    paths.ensure();
    QFile::setPermissions("/work/run",QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner);
    auto analysis=analyze(paths,installer,false).plan;
    const bool wow64=!expectedWindow.isEmpty() && analysis["installer"]=="nsis"
        && analysis["arch"]=="x86" && env["arch"]=="x64";
    const bool portable=!expectedWindow.isEmpty() && analysis["kind"]=="executable"
        && (analysis["installer"]=="none" || analysis["installer"]=="pyinstaller");
    if (analysis["sha256"]!=trial["sha256"] || analysis["installer"]!=trial["installer"]
            || (!portable && analysis["kind"]!="installer") || (!wow64 && analysis["arch"]!="unknown" && analysis["arch"]!=env["arch"])
            || jsonArray(installerArguments(analysis))!=trial["args"].toArray() || wineVersion()!=value(env,"wine"))
        return {{"status","failed"},{"reason","installer_or_environment_mismatch"}};
    QProcess display;
    display.setStandardErrorFile(QProcess::nullDevice());
    const auto screen=expectedWindow.isEmpty()?QStringLiteral("800x600x24"):QStringLiteral("1024x768x24");
    display.start(xvfb,{"-displayfd","1","-screen","0",screen,"-nolisten","tcp","-ac"});
    QElapsedTimer timer;
    timer.start();
    if (display.waitForStarted(3000))
        while (display.state()!=QProcess::NotRunning && timer.elapsed()<10000 && !display.canReadLine())
            display.waitForReadyRead(int(qMax<qint64>(1,10000-timer.elapsed())));
    bool displayValid = false;
    const auto displayNumber = display.readLine(32).trimmed().toUInt(&displayValid);
    if (!displayValid) {
        display.kill();
        display.waitForFinished(1000);
        return {{"status","failed"},{"reason","display_unavailable"}};
    }
    qputenv("DISPLAY",":"+QByteArray::number(displayNumber));
    analysis["win_version"]=env["win_version"];
    analysis["arch"]=env["arch"];
    const auto allowed=allowedRuntimes();
    if (std::any_of(verbs.begin(),verbs.end(),[&](const auto &verb) { return !allowed.contains(verb); }))
        throw Error(QStringLiteral("试装依赖不在支持的运行库范围内。"));
    const bool isOfficeC2r = value(analysis, "installer") == QLatin1String("office-c2r");
    const bool isLargeInstaller = QFileInfo(installer).size() > 100LL * 1024 * 1024;
    const int installerSeconds = isOfficeC2r ? 900
        : (extension==TrialExtension::Installer ? (isLargeInstaller ? 180 : 90) : (isLargeInstaller ? 120 : 50));
    const int startupMilliseconds = isOfficeC2r ? 45000 : (extension==TrialExtension::Startup?30000:18000);
    const bool runtimeRecovery=!verbs.isEmpty();
    const int runtimeSeconds=(verbs.contains("dotnet48") || verbs.contains("dotnet40") || verbs.contains(WebView2Runtime))?TrialFrameworkRecoverySeconds:
        runtimeRecovery?TrialRuntimeRecoverySeconds:TrialRuntimeSeconds;
    TrialTimeouts limits{runtimeSeconds,installerSeconds,startupMilliseconds};
    if (trial.contains("recipe") && trial["recipe"].isObject())
        limits.recipe=trial["recipe"].toObject();
    if (QFileInfo("/work/snapshot").isDir()) {
        limits.snapshotPath=QStringLiteral("/work/snapshot/prefix");
        limits.reuseSnapshot=trial["reuse_snapshot"].toBool();
    }
    const auto outcome=performTrial(paths,installer,analysis,verbs,limits,
                                    nullptr,{},expectedWindow,trial["accept_installer_license"].toBool());
    if (value(outcome,"status")!="ok" && !value(outcome,"log_tail").isEmpty())
        QTextStream(stderr) << value(outcome,"log_tail").right(400) << '\n' << flush;
    if (display.state()!=QProcess::NotRunning) {
        display.kill();
        display.waitForFinished(1000);
    }
    QJsonObject diff;
    QJsonArray risks;
    const auto keys=outcome["diff"].toObject();
    const auto diffCounts=outcome["diff_counts"].toObject();
    if (outcome["diff_risk_startup_or_driver"].toBool() && !risks.contains("startup_or_driver_path"))
        risks.append("startup_or_driver_path");
    for (auto it=keys.constBegin();it!=keys.constEnd();++it) {
        const auto list=it.value().toArray();
        const qsizetype totalCount=diffCounts.contains(it.key()) ? diffCounts[it.key()].toInt() : list.size();
        if (totalCount>=50000 && !risks.contains("diff_limit"))
            risks.append("diff_limit");
        QJsonArray limited;
        for (const auto &item : list) {
            const auto path=item.toString();
            if ((it.key()=="added" || it.key()=="modified") &&
                    (path.contains("/startup/",Qt::CaseInsensitive)
                     || path.contains("/system32/drivers/",Qt::CaseInsensitive))
                    && !risks.contains("startup_or_driver_path"))
                risks.append("startup_or_driver_path");
            if (limited.size()<8)
                limited.append(path.left(96));
        }
        diff.insert(it.key(),limited);
    }
    QJsonObject result{{"status",outcome["status"]},{"exit_code",outcome["exit_code"]},{"duration_ms",outcome["duration_ms"]},
                      {"diff",diff},{"risk_flags",risks}};
    if (outcome.contains("installer_native_exit_code"))
        result["installer_native_exit_code"]=outcome["installer_native_exit_code"];
    if (outcome.contains("installer_execution"))
        result["installer_execution"]=outcome["installer_execution"];
    if (!expectedWindow.isEmpty()) {
        result["window_observed"]=outcome["window_observed"].toBool();
        result["installer_timeout_seconds"]=installerSeconds;
        result["startup_timeout_seconds"]=startupMilliseconds/1000;
        if (outcome["status"]!="ok")
            result["detail"]=value(outcome,"log_tail").right(1200);
        for (const auto *key : {"verified_entry","profile_entry","entry_sha256","resolved_name","icon_png_base64","reason","observed_window_titles",
                               "assembly","assembly_version","assembly_public_key_token","installer_payload",
                               "missing_dlls","wine_missing_api","dotnet_host","launch_exit_code","launch_log_tail","startup_exception_codes","attempted_entry","entry_attempts",
                               "loader_api_version","device_enumeration","probe_step","shell_handlers","shell_fixture","probe_arch","probe_exit",
                               "required_host_application","module_interface","host_files_present","plugin_sha256","host_profile","host_sha256","unpacked_markers","baseline_has_markers","plugin_loaded",
                               "package_sha256","activated_handlers","lossless_bgr24","decoded_bytes",
                               "mode","window","windows","browser_route","registered_process","registration","service","product_code","product_name","installed_files","verified_key_files","verified_payload_files","console_probe","entry_managed","font_runtime_hints",
                               "registry_install_records","install_observation","installer_error_log","failure_stage","managed_runtime","portable_archive_files",
                               "font_evidence","font_family","required_fonts","entry_font_profile","trial_notice_acknowledged",
                               "startup_services",
                               "declared_entry_scan","products","architecture_exclusions","verified_product_count","verified_registry_files","framework_sdk","msbuild_tools",
                               "fault_module","fault_module_kind","fault_symbol","fault_offset","fixme_stubs","known_wine_bug","failure_owner",
                               "recipe","runtime_verbs","snapshot_saved","snapshot_reused",
                               "nsis_crc_mismatch","pe_checksum_mismatch","electron_observed","qt_observed","webview2_process_observed",
                               "installer_log_evidence"})
            if (outcome.contains(key))
                result[key]=outcome[key];
    }
    return result;
}

}
