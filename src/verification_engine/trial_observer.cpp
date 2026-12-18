#include "trial_observer.h"
#include "analysis.h"
#include "browserreadiness.h"
#include "prefix_manager.h"
#include "prefix_process.h"
#include "readiness.h"
#include "recipe.h"
#include "registry_records.h"
#include "wineruntime.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QThread>
#include <QUuid>
#include <algorithm>
#include <memory>

namespace ExeHarbor {

namespace {

QString resolveDriveCCaseInsensitive(const QString &prefix, const QString &relPath)
{
    if (prefix.isEmpty() || relPath.isEmpty())
        return {};
    const QFileInfo driveInfo(prefix + QStringLiteral("/drive_c"));
    if (!driveInfo.isDir() || driveInfo.isSymLink())
        return {};
    const QString driveC = driveInfo.canonicalFilePath();
    if (driveC.isEmpty())
        return {};
    QString current = driveC;
    const QStringList parts = QDir::cleanPath(relPath).split(QLatin1Char('/'), QString::SkipEmptyParts);
    if (parts.isEmpty())
        return {};
    for (const QString &part : parts) {
        if (part == QLatin1String(".") || part == QLatin1String("..") || part.contains(QChar(0)))
            return {};
        const QDir dir(current);
        QFileInfo fi(dir.filePath(part));
        if (!fi.exists()) {
            bool found = false;
            for (const QFileInfo &cand : dir.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
                if (cand.fileName().compare(part, Qt::CaseInsensitive) == 0) {
                    fi = cand;
                    found = true;
                    break;
                }
            }
            if (!found)
                return {};
        }
        if (fi.isSymLink())
            return {};
        const QString canon = fi.canonicalFilePath();
        if (canon.isEmpty() || !containedPath(canon, driveC, true))
            return {};
        current = canon;
    }
    const QFileInfo finalInfo(current);
    return finalInfo.isFile() && !finalInfo.isSymLink() ? current : QString{};
}

bool isExcludedDelegatedChildExe(const QString &baseLower)
{
    if (baseLower.isEmpty() || !baseLower.endsWith(QStringLiteral(".exe")))
        return true;
    if (isWineInfrastructureExe(baseLower) || bundledHelperEntry(baseLower, {}) || installerMaintenanceEntry(baseLower, {}))
        return true;
    static const QStringList noisyTokens{
        QStringLiteral("crash"), QStringLiteral("dump"), QStringLiteral("cloudsvr"),
        QStringLiteral("updater"), QStringLiteral("update"), QStringLiteral("helper"),
        QStringLiteral("service"), QStringLiteral("daemon"), QStringLiteral("pluginhost"),
        QStringLiteral("cef"), QStringLiteral("webview"), QStringLiteral("report"),
        QStringLiteral("feedback"), QStringLiteral("notifier"), QStringLiteral("tray"),
        QStringLiteral("uninstall"), QStringLiteral("setup"), QStringLiteral("install"),
    };
    for (const QString &tok : noisyTokens) {
        if (baseLower.contains(tok))
            return true;
    }
    return false;
}

QStringList findDelegatedChildGuiEntries(const QString &prefix, const QString &entry)
{
    const QString entryCanon = QFileInfo(entry).canonicalFilePath();
    const QString entryDir = QFileInfo(entryCanon.isEmpty() ? entry : entryCanon).canonicalPath();
    if (entryDir.isEmpty())
        return {};
    const QString driveC = QFileInfo(prefix + QStringLiteral("/drive_c")).canonicalFilePath();
    if (driveC.isEmpty() || !containedPath(entryDir, driveC, true) || entryDir == driveC)
        return {};
    const QString relDirLower = QDir(driveC).relativeFilePath(entryDir).toLower();
    if (relDirLower.isEmpty() || relDirLower == QLatin1String("program files")
            || relDirLower == QLatin1String("program files (x86)")
            || relDirLower == QLatin1String("windows")
            || relDirLower.endsWith(QStringLiteral("/appdata/local"))
            || relDirLower.endsWith(QStringLiteral("/appdata/roaming")))
        return {};

    QStringList candidates;
    QSet<QString> seen;
    for (const auto &proc : runningProcessesInPrefix(prefix)) {
        if (proc.driveCRelLower.isEmpty() || isExcludedDelegatedChildExe(proc.exeNameLower))
            continue;
        const QString resolved = resolveDriveCCaseInsensitive(prefix, proc.driveCRelLower);
        if (resolved.isEmpty() || resolved == entryCanon || seen.contains(resolved))
            continue;
        if (!containedPath(resolved, entryDir, true))
            continue;
        if (isConsoleExecutable(resolved))
            continue;
        seen.insert(resolved);
        candidates.append(resolved);
    }
    return candidates;
}

} // namespace

void verifyMsiStartupServices(QJsonObject &readiness,const QString &entry,const QString &prefix,const QJsonObject &plan,
                              const QMap<QString,QString> &before)
{
    if (plan["installer"]!="msi" || !backgroundProof(readiness) || readiness.value("registration")!="run")
        return;
    const auto declared=msiDesktopEntries(prefix,plan);
    if (std::none_of(declared.cbegin(),declared.cend(),[](const auto &item) { return !item.startupServices.isEmpty(); }))
        return;
    const auto files=snapshot(prefix);
    QMap<QString,QSet<QString>> services;
    for (auto file=files.cbegin();file!=files.cend();++file) {
        const auto relative=file.key().toLower();
        if (before.value(file.key())==file.value() || relative.startsWith("drive_c/windows/") || installerCachePath(relative))
            continue;
        const auto key=qMakePair(QFileInfo(relative).fileName(),file.value().section(':',0,0).toLongLong());
        const auto declaredFile=declared.constFind(key);
        if (declaredFile==declared.cend() || declaredFile->startupServices.isEmpty())
            continue;
        const auto path=drivePath(prefix,prefix+'/'+file.key());
        for (const auto &service : declaredFile->startupServices)
            services[service].insert(path);
    }
    const auto arch=archFor(plan);
    const auto env=wineEnv(prefix,arch);
    QJsonArray receipts;
    bool ready=true;
    for (auto service=services.cbegin();service!=services.cend();++service) {
        QJsonObject receipt{{"name",service.key()},{"ready",false}};
        if (service->size()==1) {
            const auto path=*service->cbegin();
            const auto proof=inspectBackground(path,arch,env,true);
            receipt["entry_sha256"]=sha256(path);
            receipt["ready"]=backgroundProof(proof) && value(proof,"service").compare(service.key(),Qt::CaseInsensitive)==0;
            for (const auto *field : {"service_state","service_exit"})
                if (proof.contains(field)) receipt[field]=proof[field];
        }
        ready&=receipt["ready"].toBool();
        receipts.append(receipt);
    }
    if (receipts.isEmpty()) return;
    readiness["startup_services"]=receipts;
    if (!ready) {
        readiness.remove("mode");
        readiness["reason"]="companion_service_not_running";
        return;
    }
    const auto current=inspectBackground(entry,arch,env);
    if (!backgroundProof(current) || current["registration"]!="run") {
        readiness.remove("mode");
        readiness["registered_process"]=false;
        readiness["reason"]="application_exited";
    }
}

bool visibleApplicationWindow(const QString &entry, const QString &title, const QProcessEnvironment &env,
                              bool verifyPrefix, QStringList *observed)
{
    const auto titlePattern=observed?QStringLiteral("([^\\r\\n]*?)"):
        QStringLiteral("(%1)").arg(QRegularExpression::escape(title));
    const QRegularExpression window(QStringLiteral("^\\s*(0x[0-9a-f]+) \\\"%1\\\"[ \\t]*:[ \\t]*\\(([^\\r\\n]*?)\\)[ \\t]+")
        .arg(titlePattern),QRegularExpression::MultilineOption);
    const auto image='"'+QFileInfo(entry).fileName()+'"';
    const auto tree=command("xwininfo",{"-root","-tree"},1000,env);
    auto matches=window.globalMatch(QString::fromUtf8(tree.output));
    while (matches.hasNext()) {
        const auto match=matches.next();
        const auto id=match.captured(1);
        const auto properties=command("xprop",{"-id",id,"WM_CLASS","_NET_WM_PID"},1000,env);
        if (properties.exitCode!=0 || (!QString::fromUtf8(properties.output).contains(image,Qt::CaseInsensitive)
                && !match.captured(3).contains(image,Qt::CaseInsensitive)))
            continue;
        if (verifyPrefix) {
            static const QRegularExpression owner(QStringLiteral("_NET_WM_PID\\(CARDINAL\\) = ([1-9][0-9]*)"));
            const auto pid=owner.match(QString::fromUtf8(properties.output));
            if (!pid.hasMatch())
                continue;
            QFile process("/proc/"+pid.captured(1)+"/environ");
            if (!process.open(QIODevice::ReadOnly) || !process.read(128*1024).split('\0').contains(
                    "WINEPREFIX="+env.value("WINEPREFIX").toUtf8()))
                continue;
        }
        const auto details=command("xwininfo",{"-id",id,"-stats"},1000,env);
        if (!details.output.contains("Map State: IsViewable"))
            continue;
        const auto actual=match.captured(2);
        if (actual==title)
            return true;
        if (observed && !actual.isEmpty() && actual.size()<=160
                && !observed->contains(actual) && observed->size()<8
                && std::all_of(actual.begin(),actual.end(),[](QChar c) { return c.isPrint(); }))
            observed->append(actual);
    }
    return false;
}

struct WindowObservation {
    bool disqualifying=false;
    QSet<QString> setupWindows;
    qint64 backgroundSince=-1;
    qint64 readySince=-1;
    int readySamples=0;
    QString lastReadyWindow;
    QJsonObject counts;

    void observe(const QJsonObject &report,qint64 elapsed)
    {
        const auto state=value(report,"reason").isEmpty()?value(report,"mode"):value(report,"reason");
        counts[state]=counts[state].toInt()+1;
        const auto w=report["window"].toObject();
        if ((state=="main" || state=="login") && !w.isEmpty()) {
            const auto identity=state+'\n'+value(w,"title")+'\n'+value(w,"observation_window");
            if (identity!=lastReadyWindow || readySince<0) {
                lastReadyWindow=identity;
                readySince=elapsed;
                readySamples=0;
            }
            ++readySamples;
        } else {
            readySince=-1;
            readySamples=0;
        }
        const auto windows=report["windows"].toArray();
        // Require a continuous sequence of valid snapshots with no product window to accept.
        // An informational page can coexist with a separately verified background registration.
        const bool informationOnly=report["reason"]=="information_window_only";
        for (const auto &item : windows) {
            const auto w=item.toObject();
            const bool blocked=w["error"]==true || w["blank"]==true || w["login_hint"]==true
                || w["password"]==true || w["server"]==true;
            if (installerWindow(w)) {
                const auto identity=value(w,"observation_window");
                if (blocked || identity.isEmpty())
                    disqualifying=true;
                else
                    setupWindows.insert(identity);
            } else if (blocked || (w["loading"]!=true && report["mode"]!="main" && !informationOnly)) {
                disqualifying=true;
            }
        }
        if (report["windows"].isArray() && (informationOnly || (report["reason"]=="window_timeout" && windows.isEmpty()))) {
            if (backgroundSince<0) backgroundSince=elapsed;
        } else {
            backgroundSince=-1;
        }
    }

    bool stable(QJsonObject &report,qint64 elapsed) const
    {
        const bool login=report["mode"]=="login";
        const auto duration=elapsed-readySince;
        if (readySince<0 || readySamples<2 || (!login && elapsed<5500) || duration<(login?1000:2500))
            return false;
        auto window=report["window"].toObject();
        window["stable_ms"]=duration;
        window["stable_samples"]=readySamples;
        report["window"]=window;
        return true;
    }

    bool permitsBackground(qint64 elapsed,const ReadinessActions &actions) const
    {
        const bool setupComplete=setupWindows.isEmpty()
            || (actions.guideComplete && setupWindows.size()==1 && setupWindows.contains(actions.guideWindow));
        return setupComplete && !disqualifying && backgroundSince>=0 && elapsed-backgroundSince>=5000;
    }
};

QByteArray startupLogSample(QFile &file,qint64 limit)
{
    file.seek(0);
    if (file.size()<=limit)
        return file.read(limit);
    auto text=file.read(limit/2);
    file.seek(file.size()-limit/2);
    return text+"\n[...]\n"+file.read(limit/2);
}

QByteArray extractFocusedSelfHealTrace(QFile &errors, QFile &output, int maxBytes)
{
    auto readTail = [](QFile &f, qint64 cap) -> QByteArray {
        const qint64 sz = f.size();
        if (sz <= 0 || cap <= 0)
            return {};
        const qint64 start = sz > cap ? (sz - cap) : 0;
        if (!f.seek(start))
            return {};
        return f.read(sz - start);
    };
    auto isVerboseTraceNoise = [](const QByteArray &ln) -> bool {
        if (ln.contains("trace:virtual:dump_view") && !ln.contains("View:"))
            return true;
        if (ln.contains("trace:seh:dump_unwind_info") || ln.contains("trace:seh:dwarf_virtual_unwind"))
            return true;
        if (ln.contains(":Call ") || ln.contains(":Ret  ")) {
            static const char *const RelayNoise[] = {
                "RtlTryAcquireSRWLock", "RtlAcquireSRWLock", "RtlReleaseSRWLock",
                "RtlEnterCriticalSection", "RtlLeaveCriticalSection", "RtlTryEnterCriticalSection",
                "RtlWakeAllConditionVariable", "RtlWakeConditionVariable",
                "FlsGetValue", "RtlFlsGetValue", "TlsGetValue", "GetLastError",
                "RtlAllocateHeap", "RtlFreeHeap", "RtlSizeHeap", "RtlReAllocateHeap",
                "HeapAlloc", "HeapFree", "QueryPerformanceCounter", "RtlQueryPerformanceCounter",
                "GetTickCount", "NtQuerySystemTime", "RtlSystemTimeToLocalTime",
                "RtlTimeToTimeFields", "GetLocalTime",
            };
            for (const char *tok : RelayNoise) {
                if (ln.contains(tok))
                    return true;
            }
        }
        return false;
    };
    const QByteArray errData = readTail(errors, 4 * 1024 * 1024);
    const QByteArray outData = readTail(output, 256 * 1024);
    const QList<QByteArray> lines = errData.split('\n');
    int primaryAnchor = -1;
    int secondaryAnchor = -1;
    for (int i = 0; i < lines.size(); ++i) {
        const QByteArray &ln = lines.at(i);
        if (primaryAnchor < 0 && (ln.contains("FATAL:") || ln.contains("Unhandled page fault")
                || ln.contains("Unhandled exception") || ln.contains("Unimplemented function")
                || ln.contains("wine: Call from") || ln.contains("Assertion failed")
                || ln.contains("assertion failed"))) {
            primaryAnchor = i;
            break;
        }
        if (secondaryAnchor < 0 && (ln.contains("EXCEPTION_BREAKPOINT")
                || ln.contains("EXCEPTION_ACCESS_VIOLATION")
                || ln.contains("STATUS_ASSERTION_FAILURE"))) {
            secondaryAnchor = i;
        }
    }
    const int anchor = primaryAnchor >= 0 ? primaryAnchor : secondaryAnchor;
    QByteArray focused;
    if (anchor >= 0 && anchor < lines.size()) {
        QList<QByteArray> preLines;
        preLines.reserve(180);
        for (int i = anchor - 1; i >= 0 && preLines.size() < 180; --i) {
            const QByteArray &ln = lines.at(i);
            if (!isVerboseTraceNoise(ln))
                preLines.append(ln);
        }
        for (int i = preLines.size() - 1; i >= 0; --i) {
            focused += preLines.at(i);
            focused += '\n';
        }
        focused += lines.at(anchor);
        focused += '\n';
        int postCount = 0;
        for (int i = anchor + 1; i < lines.size() && postCount < 25; ++i) {
            const QByteArray &ln = lines.at(i);
            if (!isVerboseTraceNoise(ln)) {
                focused += ln;
                focused += '\n';
                ++postCount;
            }
        }
        if (focused.size() > maxBytes)
            focused = focused.right(maxBytes);
    } else {
        QList<QByteArray> tailLines;
        tailLines.reserve(200);
        for (int i = lines.size() - 1; i >= 0 && tailLines.size() < 200; --i) {
            const QByteArray &ln = lines.at(i);
            if (!isVerboseTraceNoise(ln))
                tailLines.append(ln);
        }
        for (int i = tailLines.size() - 1; i >= 0; --i) {
            focused += tailLines.at(i);
            focused += '\n';
        }
        if (focused.size() > maxBytes)
            focused = focused.right(maxBytes);
    }
    if (!outData.trimmed().isEmpty()) {
        const QByteArray outTail = outData.trimmed().right(1200);
        if (!focused.contains(outTail.left(80))) {
            focused += "\n--- stdout ---\n";
            focused += outTail;
        }
    }
    return focused.trimmed().right(maxBytes);
}

void refineDirectWriteFailure(QJsonObject &failure,QFile &log,bool traced)
{
    if (!traced || failure.value("reason")!="launch_error_log" || failure.value("exception_code")!="0x0eedfade")
        return;
    // SEH unwinding can emit enough detail to separate the lookup from the final debugger message.
    const auto font=directWriteFontFailure(QString::fromUtf8(startupLogSample(log,2*1024*1024)));
    if (!font.isEmpty())
        failure=font;
}

bool missingJavaGuiRuntime(const QString &entry,const QString &arch,const QProcessEnvironment &env)
{
    if (javaGuiJar(entry).isEmpty()) return false;
    const auto prefix=env.value("WINEPREFIX");
    const auto probe=windowProbePath(arch=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    return !probe.isEmpty() && command(wineTool("wine",prefix),{probe,"--java-gui-availability"},5000,env).exitCode==3;
}

QJsonObject observeTrialWindow(const QString &entry,const QString &title,const QString &arch,const QProcessEnvironment &env,
                               int deadline,const QString &installerSha,bool traceMono,const QJsonObject &plan,
                               const QMap<QString,QString> &before)
{
    // Windows apps under Wine can expect inherited standard error to be a file or console.
    const auto prefix=env.value("WINEPREFIX");
    const bool automatic=detectsWindow(title);
    if (missingJavaGuiRuntime(entry,arch,env)) return {{"reason","windows_java_runtime_missing"}};
    QTemporaryFile errors(prefix+"/.trial-stderr-XXXXXX");
    QTemporaryFile output(prefix+"/.trial-stdout-XXXXXX");
    if (!errors.open() || !output.open())
        return {{"reason","launch_unavailable"}};
    const auto launchLog=[&] {
        QByteArray log;
        for (auto *stream : {&errors,&output}) {
            log+=startupLogSample(*stream)+'\n';
        }
        return log;
    };
    QProcess application;
    auto logging=env;
    const bool managed=isManagedExecutable(entry);
    const bool traceDirectWrite=!managed && automatic && referencesDirectWrite(entry);
    const bool managedEventLog=managed || declaresDesktopDotnet(entry,prefix);
    QByteArray debug=managedEventLog
        ? "-all,err+module,err+mscoree,warn+seh,err+eventlog" : "-all,err+module,err+mscoree,warn+seh";
    if (managed && traceMono && automatic)
        debug+=",trace+loaddll";
    if (traceDirectWrite)
        debug+=",trace+dwrite,trace+seh";
    const QString extraSelfHealDebug = qEnvironmentVariable("EXEHARBOR_SELF_HEAL_WINEDEBUG").trimmed();
    static const QRegularExpression validSelfHealDebug(QStringLiteral("\\A[A-Za-z0-9_,+-]{1,128}\\z"));
    const bool hasSelfHealDebug = !extraSelfHealDebug.isEmpty() && validSelfHealDebug.match(extraSelfHealDebug).hasMatch();
    if (hasSelfHealDebug)
        debug += ',' + extraSelfHealDebug.toLatin1();
    logging.insert("WINEDEBUG",QString::fromLatin1(debug));
    const auto activeRecipe=plan["recipe"].toObject();
    applyRecipeToEnvironment(logging,activeRecipe);
    applyRecipeWebView2Policy(prefix,entry,logging,activeRecipe);
    auto launchArgs=entryArguments(prefix,entry);
    applyRecipeToEntryArguments(launchArgs,activeRecipe);
    if (hasSelfHealDebug && extraSelfHealDebug.contains(QStringLiteral("server"))) {
        // Wine's +server channel is only activated when ntdll's start_server(TRUE) spawns a fresh
        // wineserver -d that inherits this process's stderr; stop any lingering silent wineserver first.
        command(wineTool("wineserver", prefix), {QStringLiteral("-k")}, 10000, env);
        command(wineTool("wineserver", prefix), {QStringLiteral("-w")}, 10000, env);
    }
    application.setProcessEnvironment(logging);
    application.setWorkingDirectory(QFileInfo(entry).absolutePath());
    application.setStandardInputFile(QProcess::nullDevice());
    application.setStandardOutputFile(output.fileName());
    application.setStandardErrorFile(errors.fileName());
    application.start(wineTool("wine",prefix),launchArgs);
    if (!application.waitForStarted(5000))
        return {{"reason","launch_unavailable"}};
    QElapsedTimer wait;
    wait.start();
    bool observed = false;
    QStringList titles;
    QJsonObject readiness;
    WindowObservation observation;
    ReadinessActions actions{installerSha,{},{}};
    QByteArray startup;
    QJsonObject failure;
    QString probeEntry = entry;
    while (wait.elapsed()<deadline && !observed) {
        taskCancellationPoint();
        if (automatic) {
            startup=launchLog();
            failure=launchFailure(startup,probeEntry,prefix);
            if (!failure.isEmpty())
                break;
            readiness=inspectReadiness(probeEntry,arch,env,&actions);
            if (probeEntry == entry && readiness["windows"].toArray().isEmpty()
                    && (application.state() == QProcess::NotRunning || wait.elapsed() >= 1500)) {
                for (const QString &childEntry : findDelegatedChildGuiEntries(prefix, entry)) {
                    const auto childReadiness = inspectReadiness(childEntry, arch, env, &actions);
                    if (!childReadiness["windows"].toArray().isEmpty()) {
                        probeEntry = childEntry;
                        readiness = childReadiness;
                        break;
                    }
                }
            }
            observation.observe(readiness,wait.elapsed());
            observed=(title!=DetectLogin || readiness["mode"]=="login") && observation.stable(readiness,wait.elapsed());
            const auto reason=value(readiness,"reason");
            if (reason=="application_error_window" || reason=="managed_entry_framework_required" || reason=="webview2_runtime_missing"
                    || reason=="first_run_vault_creation" || reason=="first_run_input_required")
                break;
        } else {
            observed=visibleApplicationWindow(probeEntry,title,env,false,&titles);
        }
        if (!observed && (application.state()==QProcess::NotRunning || application.waitForFinished(200)))
            QThread::msleep(200);
    }
    const bool exited=application.state()==QProcess::NotRunning;
    const int exitCode=application.exitCode();
    if (automatic) {
        startup=launchLog();
        failure=launchFailure(startup,probeEntry,prefix);
        refineDirectWriteFailure(failure,errors,traceDirectWrite);
        if (managed && traceMono && failure.value("reason")=="managed_field_missing"
                && errors.seek(0) && wineMonoLoadedForEntry(errors.read(128*1024),entry))
            failure["managed_runtime"]="wine-mono";
    }
    if (title==DetectWindow && observation.permitsBackground(wait.elapsed(),actions) && failure.isEmpty()) {
        const auto background=inspectBackground(entry,arch,env);
        if ((backgroundProof(background) && (!actions.guideComplete || background["registration"]=="tray"))
                || background["reason"]=="service_not_running")
            readiness=background;
    }
    if (actions.guideComplete && (observed || backgroundProof(readiness)))
        readiness["reviewed_startup_guide_steps"]=actions.guideSteps;
    verifyMsiStartupServices(readiness,entry,prefix,plan,before);
    command(wineTool("wineserver",prefix),{"-k"},15000,env);
    if (!application.waitForFinished(2000) && application.state()!=QProcess::NotRunning) {
        application.kill();
        application.waitForFinished(2000);
    }
    if (automatic) {
        readiness["window_observed"]=observed && failure.isEmpty();
        if (observed && failure.isEmpty() && probeEntry != entry)
            readiness["resolved_window_entry"] = probeEntry;
        if (!failure.isEmpty()) {
            for (auto it=failure.constBegin();it!=failure.constEnd();++it)
                readiness.insert(it.key(),it.value());
        }
        else if (!observed && title==DetectLogin && readiness["mode"]=="main")
            readiness["reason"]="login_required_main_window";
        else if (!observed && exited && readiness["reason"]=="window_timeout" && readiness["windows"].toArray().isEmpty())
            readiness["reason"]="application_exited";
        if (exited)
            readiness["launch_exit_code"]=exitCode;
        if (readiness["window_observed"]!=true) {
            readiness["launch_log_tail"]=hasSelfHealDebug
                ? QString::fromUtf8(extractFocusedSelfHealTrace(errors, output, 14000))
                : QString::fromUtf8(startup).trimmed().right(1200);
            if (readiness["reason"]=="application_exited") {
                const auto codes=startupExceptionCodes(startup);
                if (!codes.isEmpty())
                    readiness["startup_exception_codes"]=jsonArray(codes);
            }
        }
        const auto jar=javaGuiJar(entry);
        if (readiness["window_observed"]==true && !jar.isEmpty()) readiness["java_jar_sha256"]=sha256(jar);
        if (readiness["window_observed"]==true && !actions.selectedData.isEmpty())
            readiness["selected_startup_data"]=actions.selectedData;
        return readiness;
    }
    if (observed)
        return {{"window_observed",true}};
    const auto log=launchLog();
    static const QRegularExpression missing(QStringLiteral(R"rea(\bLibrary ([A-Za-z0-9_.+-]{1,76}\.dll)\b[^\r\n]*\bnot found\b)rea"),
                                            QRegularExpression::CaseInsensitiveOption);
    QStringList dlls;
    auto matches=missing.globalMatch(QString::fromUtf8(log));
    while (matches.hasNext() && dlls.size()<16) {
        const auto name=matches.next().captured(1).toLower();
        if (!dlls.contains(name))
            dlls.append(name);
    }
    const bool errorDialog=!titles.isEmpty() && std::all_of(titles.begin(),titles.end(),[](const QString &name) {
        return name.compare("Error",Qt::CaseInsensitive)==0 || name==QStringLiteral("错误");
    });
    const QString reason=!dlls.isEmpty()?QStringLiteral("missing_runtime"):errorDialog?QStringLiteral("application_error_window"):
        !titles.isEmpty()?QStringLiteral("window_title_mismatch"):exited?QStringLiteral("application_exited"):QStringLiteral("window_timeout");
    return {{"reason",reason},{"observed_window_titles",jsonArray(titles)},{"missing_dlls",jsonArray(dlls)},
            {"launch_log_tail",QString::fromUtf8(log).trimmed().right(1200)},
            {"launch_exit_code",exited?QJsonValue(exitCode):QJsonValue(QJsonValue::Null)}};
}

QJsonObject observeRegisteredPythonLauncher(const QString &entry,QProcessEnvironment env)
{
    const auto prefix=env.value("WINEPREFIX");
    const auto wine=wineTool("wine",prefix);
    const auto target=windowsEntry(prefix,entry);
    bool registered=false;
    for (const auto *hive : {"HKCU","HKLM"}) {
        for (const auto *bitness : {"/reg:32","/reg:64"}) {
            const auto key=QString::fromLatin1(hive)+R"(\Software\Python\PyLauncher)";
            const auto query=command(wine,{"reg","query",key,"/ve",bitness},3000,env);
            if (query.exitCode!=0 || query.timedOut) continue;
            for (const auto &line : QString::fromUtf8(query.output).split('\n')) {
                const auto start=line.indexOf("REG_SZ");
                if (start>=0 && line.mid(start+6).trimmed().compare(target,Qt::CaseInsensitive)==0)
                    registered=true;
            }
            if (registered) break;
        }
        if (registered) break;
    }
    const auto fixture=windowProbePath("x86");
    if (!registered || fixture.isEmpty()) return {};
    const auto temp=QFileInfo(prefix+"/drive_c/windows/temp").canonicalFilePath();
    if (temp.isEmpty() || !containedPath(temp,prefix+"/drive_c")) return {};
    QTemporaryDir privateVenv(temp+"/exeharbor-launcher-XXXXXX");
    if (!privateVenv.isValid() || !QDir(privateVenv.path()).mkdir("Scripts")
            || !QFile::copy(fixture,privateVenv.filePath("Scripts/python.exe")))
        return {};
    for (const auto &key : env.keys())
        if (key.startsWith("PYLAUNCHER_",Qt::CaseInsensitive) || key.startsWith("PY_PYTHON",Qt::CaseInsensitive))
            env.remove(key);
    env.insert("VIRTUAL_ENV",windowsEntry(prefix,privateVenv.path()));
    const auto nonce=QUuid::createUuid().toString(QUuid::Id128);
    const auto result=command(wine,{target,"--exeharbor-launcher-probe",nonce},15000,env,QFileInfo(entry).absolutePath());
    if (result.exitCode!=17 || result.timedOut || result.output.trimmed()!="exeharbor-launcher:"+nonce.toLatin1())
        return {};
    return {{"mode","console"},{"console_probe",QJsonObject{{"argument","--exeharbor-launcher-probe"},
        {"evidence","python_launcher_dispatch"},{"exit_code",17},{"registry_matches_entry",true}}}};
}

QJsonObject observeOfflineSdk(const QString &entry,QProcessEnvironment env,const QString &key,
                              const QJsonObject &profile,const QString &verifiedArgument)
{
    const QString argument="--exeharbor-sdk-probe";
    const auto contract=profile["console_check"].toObject();
    const QJsonObject failure{{"reason","installer_payload_unverified"}};
    if ((!verifiedArgument.isEmpty() && verifiedArgument!=argument)
            || profile["entry_sha256"]!=sha256(entry) || !safeComponent(value(contract,"script")))
        return failure;
    const auto prefix=env.value("WINEPREFIX");
    const auto wine=wineTool("wine",prefix);
    const auto bin=QFileInfo(entry).absolutePath();
    const auto registered=[&](const QString &name) {
        const auto result=command(wine,{"reg","query",R"(HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment)",
                                      "/v",name},10000,env);
        const QRegularExpression line("^[ \\t]*"+QRegularExpression::escape(name)
            +"[ \\t]+REG_(?:EXPAND_)?SZ[ \\t]+([^\\r\\n]+)",QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
        return result.exitCode==0?line.match(QString::fromUtf8(result.output)).captured(1).trimmed():QString{};
    };
    const auto path=registered("Path").split(';',QString::SkipEmptyParts);
    const auto windowsBin=windowsEntry(prefix,bin);
    if (registered(value(contract,"environment_root")).compare(windowsEntry(prefix,QFileInfo(bin).absolutePath()),Qt::CaseInsensitive)
            || !std::any_of(path.begin(),path.end(),[&](const QString &part) { return !part.trimmed().compare(windowsBin,Qt::CaseInsensitive); }))
        return failure;
    const auto version=command(wine,entryArguments(prefix,entry,{"--version"}),15000,env,bin);
    const auto reported=QString::fromUtf8(version.output+version.error).trimmed();
    if (version.exitCode!=0 || !reported.startsWith(value(contract,"version_prefix")) || reported.contains('\n'))
        return failure;
    QTemporaryDir work(drivePath(prefix,prefix+"/drive_c/.exeharbor-sdk-XXXXXX"));
    if (!work.isValid())
        return failure;
    const auto script=work.filePath(value(contract,"script"));
    writeFile(script,value(contract,"source").toUtf8());
    const auto variables=contract["environment"].toObject();
    for (auto it=variables.begin();it!=variables.end();++it)
        env.insert(it.key(),it.value().toString());
    const auto test=command(wine,entryArguments(prefix,entry,{windowsEntry(prefix,script)}),45000,env,work.path());
    const auto output=QString::fromUtf8(test.output).trimmed();
    if (test.exitCode!=0 || !test.error.trimmed().isEmpty() || output!=value(contract,"output"))
        return failure;
    // Wine can defer writing the registry hive files until after this check.
    const auto probe=windowProbePath(profile["arch"]=="x86" && !wineRuntimeWow64(prefix)?"x86":"x64");
    if (probe.isEmpty())
        return failure;
    const auto queried=command(wine,{probe,"--installed-product-registrations"},10000,env);
    if (queried.exitCode!=0)
        return failure;
    const auto names=strings(parseJson(queried.output).toObject()["registrations"].toArray());
    QStringList records;
    for (const auto &name : names)
        if (!name.trimmed().isEmpty())
            records.append(digest(name.trimmed().toCaseFolded().toUtf8()));
    records.removeDuplicates();
    records.sort();
    return {{"mode","console"},{"installed_records",jsonArray(records)},
        {"console_probe",QJsonObject{{"argument",argument},{"evidence","publisher_sdk_script"},
        {"profile",key},{"entry_sha256",profile["entry_sha256"]},{"version",profile["version"]},
        {"output",output},{"registry_environment_verified",true},{"exit_code",0}}}};
}

QJsonObject observeConsole(const QString &entry,QProcessEnvironment env,
                           const QString &verifiedArgument,QByteArray *diagnostics,
                           const QString &installerSha)
{
    const bool script=javaConsoleLauncher(entry);
    if (!script && !isConsoleExecutable(entry))
        return {};
    const auto prefix=env.value("WINEPREFIX");
    env.insert("LC_ALL","C.UTF-8");
    const auto sdk=installerCacheFor(installerSha,"installer-payload");
    const auto sdkProfile=offlineRuntimeCatalog().value(sdk).toObject();
    if (sdkProfile.contains("console_check"))
        return observeOfflineSdk(entry,env,sdk,sdkProfile,verifiedArgument);
    QStringList arguments{"--version","version","--help","/?"};
    const QFileInfo executable(entry);
    const auto bootstrap=installerCacheFor(installerSha,"console-bootstrap-cache");
    const auto profile=offlineRuntimeCatalog().value(bootstrap).toObject();
    std::unique_ptr<QTemporaryDir> bootstrapWork;
    QJsonObject bootstrapReceipt;
    if (!profile.isEmpty() && sha256(entry)==profile["entry_sha256"].toString()) {
        const auto archive=cachedOfflineRuntime(bootstrap);
        if (!archive.isEmpty()) {
            bootstrapWork=std::make_unique<QTemporaryDir>(drivePath(prefix,prefix+"/drive_c/.exeharbor-console-XXXXXX"));
            if (!bootstrapWork->isValid())
                throw Error(QStringLiteral("无法创建离线命令行引导目录。"),1,{{"reason","console_bootstrap_unavailable"}});
            const auto root=userProfilePath(prefix,env,value(profile,"cache_root"));
            prepareBootstrapCache(prefix,archive,bootstrapWork->path(),root,env);
            env.insert("UV_OFFLINE","1");
            bootstrapReceipt={{"profile",bootstrap},{"sha512",profile["sha512"]},{"entry_sha256",profile["entry_sha256"]}};
            arguments=QStringList{"--version"};
        }
    }
    if (!script && executable.fileName().compare("py.exe",Qt::CaseInsensitive)==0
            && (verifiedArgument.isEmpty() || verifiedArgument=="--exeharbor-launcher-probe")) {
        const auto dispatch=observeRegisteredPythonLauncher(entry,env);
        if (!dispatch.isEmpty() || !verifiedArgument.isEmpty()) return dispatch;
    }
    const auto relative=QDir(prefix+"/drive_c").relativeFilePath(entry).toCaseFolded();
    const auto directory=executable.dir().dirName();
    if (directory.startsWith("ExeHarbor-Tool-")) {
        const auto tool=cabinetTool(directory.mid(QStringLiteral("ExeHarbor-Tool-").size()));
        if (!tool.isEmpty() && executable.fileName()==value(tool,"entry"))
            arguments=QStringList{"/?"};
    }
    if (relative=="program files/dotnet/dotnet.exe" || relative=="program files (x86)/dotnet/dotnet.exe")
        arguments.prepend("--list-runtimes");
    if (!verifiedArgument.isEmpty()) {
        if (!arguments.contains(verifiedArgument))
            return {};
        arguments=QStringList{verifiedArgument};
    }
    bool triedDeveloperMode = false;
    for (int idx = 0; idx < arguments.size(); ++idx) {
        const auto arg = arguments.at(idx);
        const auto result=command(wineTool("wine",prefix),entryArguments(prefix,entry,{arg}),
                                  bootstrapReceipt.isEmpty()?15000:75000,env,QFileInfo(entry).absolutePath());
        const auto output=result.output.left(32*1024)+'\n'+result.error.left(8192);
        if (!triedDeveloperMode && launchFailure(output, entry, prefix).value("reason") == "windows_developer_mode_required") {
            triedDeveloperMode = true;
            QStringList regArgs{"reg", "add", R"(HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock)",
                                "/v", "AllowDevelopmentWithoutDevLicense", "/t", "REG_DWORD", "/d", "1", "/f"};
            if (wineRuntimeWow64(prefix) || env.value("WINEARCH") != "win32")
                regArgs.append("/reg:64");
            if (command(wineTool("wine", prefix), regArgs, 10000, env).exitCode == 0) {
                --idx;
                continue;
            }
        }
        if (arg=="--list-runtimes" && result.exitCode==0 && !result.timedOut) {
            const QRegularExpression line(QStringLiteral(
                R"(^((?:Microsoft\.NETCore|Microsoft\.WindowsDesktop|Microsoft\.AspNetCore)\.App) ([0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?) \[([^\]]+)\]$)"));
            QStringList frameworks;
            for (const auto &raw : result.output.left(32768).split('\n')) {
                const auto match=line.match(QString::fromUtf8(raw).trimmed());
                if (!match.hasMatch())
                    continue;
                const auto name=match.captured(1), version=match.captured(2);
                const auto folder=executable.absolutePath()+"/shared/"+name;
                if (windowsEntry(prefix,folder).compare(match.captured(3),Qt::CaseInsensitive)!=0)
                    continue;
                const QFileInfo deps(folder+'/'+version+'/'+name+".deps.json");
                if (deps.isFile() && deps.size()>0 && deps.canonicalFilePath().startsWith(executable.canonicalPath()+'/'))
                    frameworks.append(name+' '+version);
            }
            if (!frameworks.isEmpty()) {
                frameworks.removeDuplicates();
                frameworks.sort();
                return {{"mode","console"},{"console_probe",QJsonObject{{"argument",arg},{"evidence","runtime_inventory"},
                      {"frameworks",jsonArray(frameworks)},{"exit_code",0}}}};
            }
            continue;
        }
        if (script) {
            const auto message=output.toLower();
            if (message.contains("your environment variables to see if") && message.contains("java.exe"))
                return {{"reason","windows_java_runtime_missing"}};
            if (!message.contains(executable.completeBaseName().toLower().toUtf8())) continue;
        }
        const auto type=consoleProbeOutput(arg,output);
        const bool helpNonZeroOk = (arg == "--help" || arg == "/?")
            && (result.exitCode == 1 || result.exitCode == 2)
            && type == "help"
            && launchFailure(output, entry, prefix).isEmpty()
            && !output.toLower().contains("license has expired")
            && !output.toLower().contains("not enabled");
        if (!result.timedOut && (result.exitCode==0 || helpNonZeroOk) && !type.isEmpty() && !startupError(output)) {
            QJsonObject probe{{"argument",arg},{"evidence",type},{"exit_code",result.exitCode}};
            if (!bootstrapReceipt.isEmpty()) {
                if (arg!="--version" || QString::fromUtf8(result.output).trimmed()!=profile["version_output"].toString())
                    throw Error(QStringLiteral("离线引导后的产品版本与发行记录不符。"),1,{{"reason","console_bootstrap_version_mismatch"}});
                probe["offline_bootstrap"]=bootstrapReceipt;
            }
            return {{"mode","console"},{"console_probe",probe}};
        }
        // Some publishers deliberately use a nonzero status for an exact version query.
        if (arg=="--version" && !result.timedOut && result.exitCode>0 && result.error.trimmed().isEmpty() && type=="version") {
            const auto &contracts=consoleContracts();
            for (auto it=contracts.begin();it!=contracts.end();++it) {
                const auto contract=it.value().toObject();
                if (value(contract,"entry").compare(executable.fileName(),Qt::CaseInsensitive)!=0
                        || contract["output"]!=QString::fromUtf8(result.output).trimmed() || contract["exit_code"]!=result.exitCode
                        || contract["argument"]!=arg || sha256(entry)!=it.key()) continue;
                return {{"mode","console"},{"console_probe",QJsonObject{{"argument",arg},{"evidence","publisher_version"},
                    {"entry_sha256",it.key()},{"output",contract["output"]},{"exit_code",result.exitCode}}}};
            }
        }
        if (diagnostics)
            *diagnostics+=QStringLiteral("Console verification %1 exit=%2 timeout=%3\n")
                .arg(arg).arg(result.exitCode).arg(result.timedOut?1:0).toUtf8()+output.left(1600)+'\n';
    }
    return {};
}

void verifyInstalledWindow(const Paths &paths, const QString &entry, const QString &title,
                           const QString &prefix, const QString &arch)
{
    const auto env=wineEnv(prefix,arch);
    if (visibleApplicationWindow(entry,title,env,true))
        return;
    detached(paths,wineTool("wine",prefix),entryArguments(prefix,entry),"launch.log",env,QFileInfo(entry).absolutePath());
    QElapsedTimer wait;
    wait.start();
    while (wait.elapsed()<45000) {
        if (visibleApplicationWindow(entry,title,env,true))
            return;
        QThread::msleep(250);
    }
    throw Error(QStringLiteral("正式安装后未在目标 Wine 前缀观察到「%1」。请查看审计和 launch.log。")
        .arg(title));
}

QJsonObject publisherBrowser(const Paths &paths,const QString &package,const QString &entry,
                             const QString &prefix,const QString &arch,int timeoutMs,bool render)
{
    const auto contract=browserContract(package,entry,prefix);
    if (contract.isEmpty())
        return {};
    auto evidence=observeBrowserReadiness(contract,entry,[&] {
        detached(paths,wineTool("wine",prefix),entryArguments(prefix,entry),"launch.log",
                 wineEnv(prefix,arch),QFileInfo(entry).absolutePath());
    },timeoutMs,render);
    if (evidence["window_observed"]==true)
        evidence["installed_records"]=jsonArray(installationRecords(prefix));
    return evidence;
}

QJsonObject verifyDetectedWindow(const Paths &paths,const QString &entry,const QString &prefix,
                                 const QString &arch,const QString &mode,bool reuseRunning,
                                 const QString &expectedTitle,const QString &packageSha,
                                 const QJsonObject &recipe,int timeoutMs)
{
    QTemporaryFile log(paths.logs()+"/formal-startup-XXXXXX");
    if (!log.open())
        throw Error(QStringLiteral("无法创建正式启动日志。"));
    auto env=wineEnv(prefix,arch);
    const bool managed=isManagedExecutable(entry);
    const bool traceDirectWrite=!managed && referencesDirectWrite(entry);
    const bool managedEventLog=managed || declaresDesktopDotnet(entry,prefix);
    QString debug=managedEventLog?"-all,err+module,err+mscoree,err+eventlog":"-all,err+module,err+mscoree";
    if (traceDirectWrite)
        debug+=",trace+dwrite,trace+seh";
    env.insert("WINEDEBUG",debug);
    applyRecipeToEnvironment(env,recipe);
    applyRecipeWebView2Policy(prefix,entry,env,recipe);
    if (missingJavaGuiRuntime(entry,arch,env))
        throw Error(QStringLiteral("产品图形启动脚本需要 Windows Java 运行时。"),1,{{"reason","windows_java_runtime_missing"}});
    const bool alreadyVisible=reuseRunning && running(prefix,arch)
        && !inspectReadiness(entry,arch,env)["windows"].toArray().isEmpty();
    auto launchArgs=entryArguments(prefix,entry);
    applyRecipeToEntryArguments(launchArgs,recipe);
    if (!alreadyVisible)
        detached(paths,wineTool("wine",prefix),launchArgs,QFileInfo(log.fileName()).fileName(),
                 env,QFileInfo(entry).absolutePath());
    QElapsedTimer wait;
    wait.start();
    QJsonObject evidence;
    WindowObservation observation;
    ReadinessActions actions{packageSha,{},{}};
    QString probeEntry = entry;
    while (wait.elapsed()<timeoutMs) {
        evidence=inspectReadiness(probeEntry,arch,env,&actions);
        if (probeEntry == entry && evidence["windows"].toArray().isEmpty() && wait.elapsed() >= 1500) {
            for (const QString &childEntry : findDelegatedChildGuiEntries(prefix, entry)) {
                const auto childEvidence = inspectReadiness(childEntry, arch, env, &actions);
                if (!childEvidence["windows"].toArray().isEmpty()) {
                    probeEntry = childEntry;
                    evidence = childEvidence;
                    break;
                }
            }
        }
        observation.observe(evidence,wait.elapsed());
        const auto output=startupLogSample(log);
        auto failure=launchFailure(output,entry,prefix);
        refineDirectWriteFailure(failure,log,traceDirectWrite);
        if (!failure.isEmpty() || evidence["reason"]=="application_error_window" || evidence["reason"]=="managed_entry_framework_required" || evidence["reason"]=="webview2_runtime_missing" || evidence["reason"]=="first_run_executable_required") {
            if (failure.isEmpty()) {
                failure.insert("reason",evidence["reason"]);
                if (evidence.contains("required_executable")) failure.insert("required_executable",evidence["required_executable"]);
                if (evidence.contains("installer_log_evidence"))
                    failure.insert("installer_log_evidence",evidence["installer_log_evidence"]);
                if (evidence["startup_connection_dialog"]==true)
                    failure["startup_connection_dialog"]=true;
                if (!actions.selectedData.isEmpty()) failure["selected_startup_data"]=actions.selectedData;
            }
            appendLog(paths,"launch.log",output);
            QString message=QStringLiteral("正式启动失败（%1）。请检查 launch.log。").arg(value(failure,"reason"));
            if (failure["reason"]=="windows_developer_mode_required")
                message=QStringLiteral("程序报告需要 Windows 开发者模式，启动未通过。");
            if (failure["reason"]=="dotnet_host_missing") {
                const auto host=failure["dotnet_host"].toObject();
                message=QStringLiteral("程序找不到 .NET 宿主，架构 %1，宿主版本 %2。").arg(value(host,"arch"),value(host,"version"));
            }
            throw Error(message,1,failure);
        }
        if (evidence["reason"]=="first_run_vault_creation")
            throw Error(QStringLiteral("程序等待用户创建本地密码库，尚未到达登录或解锁界面。"),1,{{"reason",evidence["reason"]}});
        const auto observed=value(evidence,"mode");
        const bool titleMatches=expectedTitle.isEmpty() || evidence["window"].toObject()["title"]==expectedTitle;
        if (titleMatches && !observed.isEmpty() && (observed==mode || mode.isEmpty())
                && observation.stable(evidence,wait.elapsed())) {
            appendLog(paths,"launch.log",output);
            const auto jar=javaGuiJar(entry);
            if (!jar.isEmpty()) evidence["java_jar_sha256"]=sha256(jar);
            if (!actions.selectedData.isEmpty()) evidence["selected_startup_data"]=actions.selectedData;
            if (actions.guideComplete) evidence["reviewed_startup_guide_steps"]=actions.guideSteps;
            return evidence;
        }
        QThread::msleep(350);
    }
    appendLog(paths,"launch.log",startupLogSample(log));
    if (observation.permitsBackground(wait.elapsed(),actions) && expectedTitle.isEmpty() && (mode.isEmpty() || mode=="background")) {
        auto background=inspectBackground(entry,arch,env);
        if (backgroundProof(background) && (!actions.guideComplete || background["registration"]=="tray")) {
            if (actions.guideComplete) background["reviewed_startup_guide_steps"]=actions.guideSteps;
            return background;
        }
        if (background["reason"]=="service_not_running")
            throw Error(QStringLiteral("服务 %1 已注册，但未持续运行。").arg(value(background,"service")),1,background);
    }
    if (evidence["reason"]=="product_activation_required")
        throw Error(QStringLiteral("正式启动停在产品注册或激活页。"),1,{{"reason",evidence["reason"]}});
    if (evidence["reason"]=="introductory_window_only")
        throw Error(QStringLiteral("正式启动只看到欢迎、声明或等待页面。"),1,{{"reason",evidence["reason"]}});
    if (evidence["reason"]=="blank_window")
        throw Error(QStringLiteral("正式启动后应用持续白屏，安装未通过验收。"),1,{{"reason","blank_window"}});
    auto reason=value(evidence,"reason");
    if (reason=="interactive_installer_window" && isSha(packageSha))
        reason=startupSetupReason(reason,packageSha,sha256(entry));
    if (reason=="first_run_input_required")
        throw Error(QStringLiteral("程序首次运行等待用户填写本地设置，尚未完成启动验收。"),1,
                    {{"reason",reason},{"window_observations",observation.counts}});
    if (reason=="first_run_review_required")
        throw Error(QStringLiteral("已安装程序仍停在首启设置或确认页面，尚未达到要求的验收状态。"),1,
                    {{"reason",reason},{"window_observations",observation.counts}});
    if (!expectedTitle.isEmpty())
        throw Error(QStringLiteral("正式启动未验证目标窗口「%1」。请查看 launch.log。").arg(expectedTitle),1,{{"reason","window_title_mismatch"}});
    if (reason.isEmpty())
        reason=mode=="login"?QStringLiteral("login_controls_unverified"):QStringLiteral("window_timeout");
    throw Error((mode=="login" || reason=="login_controls_unverified")?QStringLiteral("正式启动未验证登录所需的输入控件。"):
                              QStringLiteral("正式启动未验证应用主窗口。"),1,{{"reason",reason},{"window_observations",observation.counts}});
}

} // namespace ExeHarbor
