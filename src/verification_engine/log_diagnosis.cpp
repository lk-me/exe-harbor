#include "readiness_internal.h"
#include "analysis.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QUrl>
#include <QXmlStreamReader>
#include <algorithm>

namespace ExeHarbor {

bool webViewBootstrapDnsFailure(const QByteArray &log)
{
    const QString text=decodeAutoText(log);
    static const QRegularExpression event(
        R"(^\[[^\]\r\n]+\]\[MicrosoftEdgeUpdate:msedgeupdate\]\[([0-9]+):[0-9]+\](.*)$)",
        QRegularExpression::CaseInsensitiveOption);
    QSet<QString> downloading;
    for (const auto &line : text.split(QLatin1Char('\n'))) {
        const auto match=event.match(line.trimmed());
        if (!match.hasMatch()) continue;
        const auto pid=match.captured(1);
        const QString message=match.captured(2);
        if (message.startsWith(QStringLiteral("[CheckForUpdate]"))) {
            if (message.contains(QStringLiteral("[app_id {F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}]"),Qt::CaseInsensitive)
                    && message.contains(QStringLiteral("[version ]")))
                downloading.insert(pid);
            else
                downloading.remove(pid);
        } else if (downloading.contains(pid) && message.startsWith(QStringLiteral("[WinHttp status callback]"))
                   && message.contains(QStringLiteral("[request error][API: 5, Error: 0x2ee7]"),Qt::CaseInsensitive))
            return true;
    }
    return false;
}

QString squirrelMachineRun(const QString &value)
{
    static const QRegularExpression quoted(
        R"re(^"%ProgramFiles(?:\(x86\))?%\\([\p{L}\p{N} ._+-]{1,90} Installer)\\([\p{L}\p{N}][\p{L}\p{N} ._+-]{0,90}\.exe)"[ \t]+--checkInstall$)re",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression plain(
        R"(^%ProgramFiles(?:\(x86\))?%\\([\p{L}\p{N} ._+-]{1,90} Installer)\\([\p{L}\p{N}][\p{L}\p{N} ._+-]{0,90}\.exe)[ \t]+--checkInstall$)",
        QRegularExpression::CaseInsensitiveOption);
    auto path=quoted.match(value.trimmed());
    if (!path.hasMatch()) path=plain.match(value.trimmed());
    return path.hasMatch()?path.captured(1)+'/'+path.captured(2):QString{};
}

QJsonObject burnApplyFailure(const QByteArray &log)
{
    const auto text=decodeAutoText(log);
    static const QRegularExpression apply(
        R"(^\[[0-9a-f]{1,8}:[0-9a-f]{1,8}\]\[[0-9TZ:+.-]{10,35}\]i399: Apply complete, result: 0x([0-9a-f]{1,8}), restart: (?:None|Required|Initiated), ba requested restart:[^\r\n]{0,80}\r?$)",
        QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    QRegularExpressionMatch ended;
    for (auto hits=apply.globalMatch(text);hits.hasNext();)
        ended=hits.next();
    if (!ended.hasMatch() || !(ended.captured(1).toUInt(nullptr,16)&0x80000000U)) return {};
    QJsonObject result{{"burn_apply_hresult","0x"+ended.captured(1).toLower()}};
    static const QRegularExpression execute(
        R"(^\[[0-9a-f]{1,8}:[0-9a-f]{1,8}\]\[[0-9TZ:+.-]{10,35}\]i319: Applied execute package: ([A-Za-z0-9_.-]{1,160}), result: 0x([0-9a-f]{1,8}), restart:[^\r\n]{0,80}\r?$)",
        QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
    for (auto hits=execute.globalMatch(text);hits.hasNext();) {
        const auto package=hits.next();
        if (package.capturedStart()>=ended.capturedStart()) break;
        if (package.captured(2).compare(ended.captured(1),Qt::CaseInsensitive)==0)
            result["burn_failed_package"]=package.captured(1);
    }
    return result;
}

QJsonObject installShieldPrerequisiteFailure(const QByteArray &log)
{
    // Reject a sampled log: another prerequisite or a later handoff could be missing.
    if (log.isEmpty() || log.size()>=256*1024) return {};
    const QString text=decodeAutoText(log);
    const QString name=QStringLiteral("Microsoft .NET Framework 4.8 Full.prq");
    if (text.count("]: Checking setup prerequisite '")!=1
            || !text.contains("]: Checking setup prerequisite '"+name+"'")
            || !text.contains("]: Prerequisite '"+name+"' scheduled before feature selection")
            || !text.contains(QStringLiteral("\\ndp48-x86-x64-allos-enu.exe,"),Qt::CaseInsensitive)
            || text.count("]: Prerequisites returning ")!=1 || text.contains("]: Launch result "))
        return {};
    static const QRegularExpression stopped(R"(\]: Prerequisites returning 2[ \t\r]*$)",QRegularExpression::MultilineOption);
    if (!stopped.match(text).hasMatch()) return {};
    return {{"reason","installer_framework_missing"},{"installer_log_evidence",QJsonObject{
        {"framework_version","4.8"},{"installshield_prerequisite_result",2}}}};
}

QByteArray redactPowerShellArguments(const QByteArray &log)
{
    static const QRegularExpression arguments(
        QStringLiteral(R"(^[0-9a-fA-F]+:fixme:powershell:wmain argv\[[0-9]+\])"));
    QByteArray result;
    const auto lines=log.split('\n');
    for (qsizetype i=0;i<lines.size();++i) {
        if (arguments.match(QString::fromLatin1(lines[i])).hasMatch())
            result+="[Wine PowerShell argument redacted]";
        else
            result+=lines[i];
        if (i+1<lines.size()) result+='\n';
    }
    return result;
}

static bool burnEmptyInstallPlan(const QString &log)
{
    const auto primary=log.section(u'\f',0,0);
    static const QRegularExpression begin(R"(\]i200: Plan begin, ([1-9][0-9]{0,3}) packages, action: Install\b)");
    static const QRegularExpression end(R"(\]i299: Plan complete, result: 0x0\b)");
    static const QRegularExpression apply(R"(\]i399: Apply complete, result: 0x0\b)");
    static const QRegularExpression executed(R"(\]i301: Applying execute package:)");
    static const QRegularExpression packageLine(R"(\]i201: Planned package:)");
    static const QRegularExpression unselectedPackage(
        R"(\]i201: Planned package: ([A-Za-z0-9_.-]{1,128}), state: Absent, default requested: Present, ba requested: None, execute: None,)");
    const auto start=begin.match(primary);
    if (!start.hasMatch() || begin.match(primary,start.capturedEnd()).hasMatch())
        return false;
    const auto finish=end.match(primary,start.capturedEnd());
    if (!finish.hasMatch() || !apply.match(primary,finish.capturedEnd()).hasMatch()
            || executed.match(primary,start.capturedEnd()).hasMatch())
        return false;
    const QString plan=primary.mid(start.capturedEnd(),finish.capturedStart()-start.capturedEnd());
    QSet<QString> unselected;
    for (auto packages=packageLine.globalMatch(plan);packages.hasNext();) {
        const auto line=packages.next();
        const auto item=unselectedPackage.match(plan,line.capturedStart(),QRegularExpression::NormalMatch,
                                                QRegularExpression::AnchoredMatchOption);
        if (!item.hasMatch() || unselected.contains(item.captured(1)))
            return false;
        unselected.insert(item.captured(1));
    }
    return unselected.size()==start.captured(1).toInt();
}

QJsonObject installerLogEvidence(const QByteArray &log,const QByteArray &diagnostics,bool timedOut,const QString &installerSha)
{
    const QString text=decodeAutoText(log);
    static const QRegularExpression msiResult(R"(\bMainEngineThread is returning (\d{1,5})\b)",
                                             QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression errors(R"(\b(?:error|result\s*:)\s+(0x[0-9a-f]{8}|\d{3,5})\b)",
                                          QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression missingFrameworkInstaller(
        R"rea(\bPrepareToInstall failed:[ \t]+Failed to launch \.NET Framework Installer with error[ \t]+"File not found")rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression missingBurnFramework(
        R"rea(\be313:[ \t]+Failed to acquire payload:[ \t]+(NetFx4\d{1,2}(?:Client)?(?:Web|Redist|Full))[ \t]+to working path:[^\r\n]*, error: 0x80072ee7\b)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression failedMsiAction(
        R"rea(:err:msi:(?:ITERATE_Actions Execution halted,|execute_script Execution of script [01] halted;) action L"([A-Za-z_][A-Za-z0-9_.]{0,71})" returned (\d{1,5})\b)rea");
    static const QRegularExpression failedMsiService(
        R"rea(:err:msi:ITERATE_StartService failed to start service L"([^"\\/\x00-\x1f]{1,128})" \((\d{1,5})\))rea");
    static const QRegularExpression unimplementedFirewallLookup(
        R"rea(^[ \t]*ExecFirewallExceptions:[ \t]+Error 0x80004001:[ \t]+failed trying to find existing (?:app|port rule|firewall exception '[^'\r\n]{1,128}')[ \t\r]*$)rea",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression msiFrameworkRequirement(
        R"rea(^[ \t]*This setup requires the \.NET Framework version v?(4\.\d{1,2}(?:\.\d{1,2})?)\.[ \t]+Please install the \.NET Framework)rea",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    QJsonObject evidence;
    // Burn also logs optional package detection conditions. Only the terminating
    // bundle error identifies the prerequisite that actually blocked this run.
    static const QRegularExpression burnWindows(
        R"(\be000: Error 0x81f40001: Bundle condition evaluated to false:[ \t]*VersionNT[ \t]*>=[ \t]*v(6\.2|6\.3|10\.0)[ \t\r]*$)",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression burnWebView(
        R"(\be000: Error 0x81f40001: [^\r\n]{1,150}\brequires WebView2 version ([1-9][0-9]{0,3}) or later\.?[ \t\r]*$)",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    const auto windowsMinimum=burnWindows.match(text);
    const auto webViewMinimum=burnWebView.match(text);
    if (windowsMinimum.hasMatch())
        evidence["burn_min_windows"]=windowsMinimum.captured(1);
    if (webViewMinimum.hasMatch())
        evidence["burn_min_webview2_major"]=webViewMinimum.captured(1).toInt();
    static const QRegularExpression suppressedFramework(
        R"rea(Defaulting to OK for suppressed message box \(OK\):[ \t]*\r?\n[ \t]*[^\r\n]{1,150}\b(?:needs|requires) (?:the )?\.NET Framework (4\.[5-8](?:\.[0-9])?) or later\.[^\r\n]*\r?\n[^\r\n]{0,80}InitializeSetup returned False; aborting\.)rea",
        QRegularExpression::CaseInsensitiveOption);
    const auto innoFramework=suppressedFramework.match(text);
    if (innoFramework.hasMatch()) {
        evidence["framework_installer_missing"]=true;
        evidence["framework_version"]=innoFramework.captured(1);
        evidence["inno_prerequisite_abort"]=true;
    } else {
        static const QRegularExpression suppressedModernDotnet(
            R"rea((?:No \.NET (\d{1,2})\.x runtime found|requires (?:the )?\.NET (\d{1,2})(?:\.\d+)?(?: Desktop)? Runtime))rea",
            QRegularExpression::CaseInsensitiveOption);
        const auto innoModernDotnet = suppressedModernDotnet.match(text);
        if (innoModernDotnet.hasMatch()) {
            const auto ver = !innoModernDotnet.captured(1).isEmpty() ? innoModernDotnet.captured(1) : innoModernDotnet.captured(2);
            const int maj = ver.toInt();
            if (maj >= 6) {
                evidence["framework_installer_missing"] = true;
                evidence["framework_version"] = ver + QStringLiteral(".0");
                evidence["modern_dotnet_major"] = maj;
                evidence["inno_prerequisite_abort"] = true;
                static const QRegularExpression blockingMsgBox(
                    R"rea(\bMessage box \((?:OK|Yes/No|OK/Cancel)\):)rea",
                    QRegularExpression::CaseInsensitiveOption);
                if (timedOut && blockingMsgBox.match(text).hasMatch())
                    evidence["inno_framework_wait"] = true;
            }
        } else {
            static const QRegularExpression isxdlAbort(
                R"rea(\bisxdl_(?:AddFile|DownloadFiles)\b[\s\S]{0,4000}\bInitializeSetup (?:raised an exception \(fatal\)|returned False; aborting)\.)rea",
                QRegularExpression::CaseInsensitiveOption);
            if (isxdlAbort.match(text).hasMatch()) {
                evidence["framework_installer_missing"] = true;
                evidence["inno_prerequisite_abort"] = true;
            }
        }
    }
    if (timedOut) {
        static const QRegularExpression clientDialog(
            R"(Message box \(OK\):[ \t]*\r?\n[ \t]*[^\r\n]{1,150}\brequires \.NET Framework 4\.0 Client Profile to be installed on your system\.)",
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression downloadDialog(
            R"(Message box \(Yes/No\):[ \t]*\r?\n[ \t]*[^\r\n]{1,150}\brequires the Microsoft \.NET (4\.[5-8](?:\.[0-9])?) Framework\. Please download and install the framework then run this setup again\.)",
            QRegularExpression::CaseInsensitiveOption);
        const auto download=downloadDialog.match(text);
        const bool client=clientDialog.match(text).hasMatch();
        if (client || download.hasMatch()) {
            evidence["inno_framework_wait"]=true;
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]=client?QStringLiteral("4.0"):download.captured(1);
            if (client) evidence["framework_client_profile"]=true;
        }
    }
    static const QRegularExpression suppressedWindows(
        R"(Defaulting to OK for suppressed message box \(OK\):[ \t]*\r?\n[ \t]*This program does not support the version of Windows your computer is running\.[ \t]*\r?\n[^\r\n]{0,80}(?:Got|Caught) EAbort exception\.)",
        QRegularExpression::CaseInsensitiveOption);
    if (suppressedWindows.match(text).hasMatch())
        evidence["inno_windows_rejected"]=true;
    static const QRegularExpression innoDesktopPayload(
        R"(\bDownloading temporary file from https://builds\.dotnet\.microsoft\.com/dotnet/WindowsDesktop/([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3})/(windowsdesktop-runtime-\1-win-(?:x64|x86)\.exe):[^\r\n]*\r?\n)");
    static const QRegularExpression prepareDnsFailure(
        R"(\bPrepareToInstall failed:[^\r\n]{0,500}\(12007\))");
    const auto downloads=innoDesktopPayload.match(text);
    if (downloads.hasMatch() && prepareDnsFailure.match(text,downloads.capturedEnd()).hasMatch()
            && text.indexOf("Downloading temporary file from ",downloads.capturedEnd())<0)
        evidence["inno_desktop_payload"]=downloads.captured(2);
    if (timedOut) {
        static const QRegularExpression actionLine(
            R"(^Action (start|ended) [0-9:]+: ([A-Za-z_][A-Za-z0-9_.-]{0,100})\.(?: Return value [0-9]+\.)?[ \t\r]*$)",
            QRegularExpression::MultilineOption|QRegularExpression::CaseInsensitiveOption);
        for (auto matches=actionLine.globalMatch(text);matches.hasNext();) {
            const auto match=matches.next();
            evidence["msi_last_action"]=match.captured(2);
            evidence["msi_last_action_completed"]=match.captured(1).compare("ended",Qt::CaseInsensitive)==0;
        }
    }
    for (auto results=msiResult.globalMatch(text);results.hasNext();)
        evidence["msi_result"]=results.next().captured(1).toInt();
    const auto trace=QString::fromUtf8(diagnostics);
    static const QRegularExpression emptyPackageTransaction(
        R"(^solving: 0 tasks, update: (?:yes|no), use test packages: (?:yes|no)[ \t]*\r?\nAugmented Transaction List: is empty[ \t\r]*$)",
        QRegularExpression::MultilineOption);
    if (!timedOut && (emptyPackageTransaction.match(trace).hasMatch() || burnEmptyInstallPlan(text)))
        evidence["empty_package_transaction_observed"]=true;
    static const QRegularExpression powerShellStub(
        QStringLiteral(R"(^[0-9a-fA-F]+:fixme:powershell:wmain stub\.[ \t\r]*$)"),
        QRegularExpression::MultilineOption);
    if (powerShellStub.match(trace).hasMatch())
        evidence["wine_powershell_stub_observed"]=true;
    const auto action=failedMsiAction.match(trace);
    if (!timedOut && action.hasMatch() && (action.captured(2)=="1603" || action.captured(2)=="1627")) {
        static const QRegularExpression customActionException(
            R"(^[0-9a-fA-F]+:err:msi:__wine_msi_call_dll_function Custom action )"
            R"rea(\(L"[^"\r\n]{1,1024}":"([A-Za-z_][A-Za-z0-9_@?$.]{0,95})"\))rea"
            R"( caused an exception: (0x[0-9a-fA-F]{8})[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        // The first reported installation halt bounds this evidence. Rollback can invoke
        // another export and raise a second exception after the installation has failed.
        const QString beforeHalt=trace.left(action.capturedStart());
        auto exceptions=customActionException.globalMatch(beforeHalt);
        if (exceptions.hasNext()) {
            const auto first=exceptions.next();
            if (!exceptions.hasNext()) {
                evidence["msi_custom_action_entry"]=first.captured(1);
                evidence["msi_custom_action_exception"]=first.captured(2).toLower();
            }
        }
    }
    if (!timedOut) {
        // A deferred action can fail while the Wine trace names only InstallFinalize.
        // Keep an error only when the verbose log brackets it with the same failed action.
        static const QRegularExpression customAction(
            R"(^Action start [0-9:]{4,12}: ([A-Za-z_][A-Za-z0-9_.]{0,71})\.[ \t]*\r?\n)"
            R"((?:(?!Action (?:start|ended) )[^\r\n]{0,2048}\r?\n){0,32}?)"
            R"(\1:[ \t]+Error (0x[89a-fA-F][0-9a-fA-F]{7}):[^\r\n]{0,2048}\r?\n)"
            R"((?:(?!Action (?:start|ended) )[^\r\n]{0,2048}\r?\n){0,32}?)"
            R"(Action ended [0-9:]{4,12}: \1\. Return value [03]\.[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        static const QRegularExpression failedInstall(
            R"(^Action ended [0-9:]{4,12}: INSTALL\. Return value [03]\.[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        QRegularExpressionMatch failure;
        bool ambiguous=false;
        const auto nativeResult=action.captured(2).toInt();
        for (const auto &part : text.split(QLatin1Char('\f'))) {
            int msiExit=0;
            for (auto results=msiResult.globalMatch(part);results.hasNext();)
                msiExit=results.next().captured(1).toInt();
            // Wine's child MSI log can omit MainEngineThread. Correlate its failed
            // INSTALL action with the actual native failure in the same attempt.
            const bool wineFailure=!msiExit && (nativeResult==1603 || nativeResult==1627)
                && failedInstall.match(part).hasMatch();
            if (msiExit!=1603 && msiExit!=1627 && !wineFailure)
                continue;
            for (auto matches=customAction.globalMatch(part);matches.hasNext();) {
                const auto candidate=matches.next();
                if (failure.hasMatch() && (failure.captured(1)!=candidate.captured(1)
                        || failure.captured(2).compare(candidate.captured(2),Qt::CaseInsensitive)!=0)) {
                    ambiguous=true;
                    break;
                }
                failure=candidate;
            }
        }
        if (!ambiguous && failure.hasMatch()) {
            evidence["msi_custom_action"]=failure.captured(1);
            evidence["msi_custom_action_hresult"]=failure.captured(2).toLower();
        }
    }
    QJsonArray codes;
    for (auto matches=errors.globalMatch(text);matches.hasNext() && codes.size()<16;) {
        const auto code=matches.next().captured(1).toLower();
        if (code!="0x00000000" && !codes.contains(code))
            codes.append(code);
    }
    if (!codes.isEmpty())
        evidence["error_codes"]=codes;
    if (codes.contains("0x80072ee7"))
        evidence["network_name_unresolved"]=true;
    if (text.contains("Return value 3.",Qt::CaseInsensitive))
        evidence["msi_action_failed"]=true;
    if (unimplementedFirewallLookup.match(text).hasMatch())
        evidence["wine_missing_api"]="INetFwRules::Item";
    static const QRegularExpression releaseProperty(
        R"(^Property\(S\): (NETFXRELEASE|DOTNETVERSION48FULL|NETFRAMEWORK480) = #([0-9]{6})[ \t\r]*$)",
        QRegularExpression::MultilineOption);
    QJsonObject observedReleases;
    for (auto matches=releaseProperty.globalMatch(text);matches.hasNext();) {
        const auto match=matches.next();
        observedReleases.insert(match.captured(1),match.captured(2).toInt());
    }
    if (!observedReleases.isEmpty())
        evidence["msi_framework_releases"]=observedReleases;
    static const QRegularExpression prerequisiteDialog(
        QStringLiteral(R"((?:^|\n)exeharbor installer prerequisite=missing-requirement\r?(?:\n|$))"));
    if (prerequisiteDialog.match(trace).hasMatch()) {
        evidence["installer_prerequisite_dialog"]=true;
        const auto framework=installerFrameworkPrerequisite(installerSha);
        if (!framework.isEmpty()) {
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]=framework;
        }
    }
    static const QRegularExpression wizardDownload(QStringLiteral(R"((?:^|\n)exeharbor framework download=NDP4([5-8])([0-9]?)[\r]*(?:\n|$))"));
    const auto prerequisite=wizardDownload.match(trace);
    if (prerequisite.hasMatch()) {
        evidence["framework_installer_missing"]=true;
        evidence["framework_download_dialog"]=true;
        evidence["framework_version"]="4."+prerequisite.captured(1)
            +(prerequisite.captured(2).isEmpty()?QString{}:"."+prerequisite.captured(2));
    }
    if (timedOut) {
        static const QRegularExpression extraction(
            QStringLiteral(R"(^exeharbor framework extraction=(NDP45|finished)[\r]*$)"),
            QRegularExpression::MultilineOption);
        QString last;
        for (auto matches=extraction.globalMatch(trace);matches.hasNext();)
            last=matches.next().captured(1);
        if (last=="NDP45") {
            evidence["framework_extraction_observed"]=true;
            evidence["framework_unregistered_at_timeout"]=true;
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]="4.5";
            evidence["framework_payload"]="dotNetFx45_Full_Setup.exe";
        }
    }
    if (trace.contains("Could not resolve host",Qt::CaseInsensitive)) {
        evidence["network_name_unresolved"]=true;
        static const QRegularExpression failedUrl(R"(download of (https://[^\s<>]{1,1024}) failed)",
                                                   QRegularExpression::CaseInsensitiveOption);
        const QUrl source(failedUrl.match(trace).captured(1));
        static const QRegularExpression filename(R"(^[A-Za-z0-9._+\-]{1,160}$)");
        if (source.isValid() && !source.host().isEmpty() && source.userInfo().isEmpty() && !source.hasQuery()
                && filename.match(source.fileName()).hasMatch()) {
            evidence["download_host"]=source.host();
            evidence["download_file"]=source.fileName();
        }
    }
    if (action.hasMatch()) {
        evidence["msi_failed_action"]=action.captured(1);
        evidence["msi_action_result"]=action.captured(2).toInt();
        evidence["msi_action_failed"]=true;
        // Correlate the publisher's minimum version with the action Wine actually stopped.
        // A requirement in a property description or a successful check is only informational.
        static const QRegularExpression windowsCheck(
            R"(^Action start [0-9:]{4,10}: ([A-Za-z_][A-Za-z0-9_.]{0,71})\.[ \t]*\r?\n[\p{L}\p{N}][\p{L}\p{N} ._+-]{0,119} requires Windows (?:>=|≥|=)?10(?: or (?:later|newer))?\.[ \t]*\r?\nAction ended [0-9:]{4,10}: \1\. Return value [03]\.[ \t\r]*$)",
            QRegularExpression::MultilineOption);
        static const QRegularExpression reportedWin7(R"(^Property\(S\): VersionNT = 601[ \t\r]*$)",
                                                     QRegularExpression::MultilineOption);
        if (!timedOut && action.captured(2)=="1603" && reportedWin7.match(text).hasMatch()) {
            for (auto checks=windowsCheck.globalMatch(text);checks.hasNext();) {
                if (checks.next().captured(1)==action.captured(1)) {
                    evidence["installer_required_windows"]="win10";
                    break;
                }
            }
        }
        static const QRegularExpression monoStore(
            R"(^(?:\[ERROR\] FATAL UNHANDLED EXCEPTION: )?System\.NotImplementedException: Mono\.Security\.X509\.X509Store\.Import\(X509Certificate\)[ \t\r]*\n[ \t]+at System\.Security\.Cryptography\.X509Certificates\.X509Store\.Add\b)",
            QRegularExpression::MultilineOption);
        if (!timedOut && (action.captured(2)=="1603" || action.captured(2)=="1627")
                && (monoStore.match(trace).hasMatch() || monoStore.match(text).hasMatch()))
            evidence["msi_mono_certificate_store_unimplemented"]=true;
        if (action.captured(1)=="StartServices") {
            const auto producer=[&trace](int position) {
                const int start=trace.lastIndexOf(QLatin1Char('\n'),position)+1;
                return trace.mid(start,position-start);
            };
            const auto source=producer(action.capturedStart());
            QRegularExpressionMatch named;
            for (auto items=failedMsiService.globalMatch(trace);items.hasNext();) {
                const auto candidate=items.next();
                if (candidate.capturedStart()>=action.capturedStart())
                    break;
                if (!source.isEmpty() && source==producer(candidate.capturedStart()))
                    named=candidate;
            }
            if (named.hasMatch()) {
                evidence["msi_failed_service"]=named.captured(1);
                evidence["msi_service_result"]=named.captured(2).toInt();
            }
        }
        const auto requirement=msiFrameworkRequirement.match(text);
        if (action.captured(1)=="VSDCA_VsdLaunchConditions" && requirement.hasMatch()) {
            evidence["framework_installer_missing"]=true;
            evidence["framework_version"]=requirement.captured(1);
        }
        if (action.captured(1)=="LaunchConditions") {
            static const QRegularExpression requiredAdvancedFramework(
                R"rea(^Property\(S\): AI_REQUIRED_DOTNET_VERSION = (4\.\d{1,2}(?:\.\d{1,2})?)\s*$)rea",
                QRegularExpression::MultilineOption);
            static const QRegularExpression vsdVersion(
                R"(^Property\(S\): VSDFrameworkVersion = v(4\.(?:0|5(?:\.[12])?|6(?:\.[12])?|7(?:\.[12])?|8))[ \t\r]*$)",
                QRegularExpression::MultilineOption);
            const auto declared=vsdVersion.match(text);
            if (!timedOut && action.captured(2)=="1603" && declared.hasMatch())
                evidence["vsd_framework_version"]=declared.captured(1);
            const auto advanced=requiredAdvancedFramework.match(text);
            if (advanced.hasMatch())
                evidence["advanced_framework_version"]=advanced.captured(1);
        }
    }
    const bool missingClrRoot=action.hasMatch() && action.captured(2)=="1603"
        && trace.contains(":err:mscoree:CLRRuntimeInfo_GetRuntimeDirectory error reading registry key for installroot");
    if (missingClrRoot || text.contains("SFXCA: Failed to load mscoree.dll (Error code 126). This custom action requires the .NET Framework",Qt::CaseInsensitive)) {
        evidence["custom_action_clr_missing"]=true;
        evidence["framework_installer_missing"]=true;
    }
    static const QRegularExpression windows10Dialog(
        R"(^exeharbor wizard prerequisite=windows10-x64\r?$)",QRegularExpression::MultilineOption);
    if (!timedOut && windows10Dialog.match(trace).hasMatch())
        evidence["installer_required_windows"]="win10";
    static const QRegularExpression ieDialog(
        R"(^exeharbor wizard host=internet-explorer minimum=(6|7|8|9|10|11)\r?$)",
        QRegularExpression::MultilineOption);
    if (const auto ie=ieDialog.match(trace);ie.hasMatch()) {
        evidence["required_host_application"]="Internet Explorer";
        evidence["installer_host_minimum_version"]=ie.captured(1).toInt();
    }
    if (text.contains("Failed to find path to MAPISVC.INF",Qt::CaseInsensitive)
            && text.contains("Cannot open Outlook path in registry",Qt::CaseInsensitive))
        evidence["required_host_application"]="Outlook";
    if (missingFrameworkInstaller.match(text).hasMatch())
        evidence["framework_installer_missing"]=true;
    const auto frameworkPayload=missingBurnFramework.match(text);
    if (frameworkPayload.hasMatch()) {
        evidence["framework_installer_missing"]=true;
        evidence["framework_payload"]=frameworkPayload.captured(1);
    }
    // Burn 引导程序的前置检查失败只写自身日志，例如 Delinea 的 Netfx48Release >= 528040。
    static const QRegularExpression bundleFrameworkCondition(
        R"rea(\bCondition[ \t]+'[^'\r\n]{0,240}\bNetfx4(\d)Release[ \t]*>=[ \t]*\d+[^'\r\n]{0,80}'[ \t]+evaluates to false)rea",
        QRegularExpression::CaseInsensitiveOption);
    const auto bundleCondition=bundleFrameworkCondition.match(text);
    if (bundleCondition.hasMatch()) {
        evidence["framework_bundle_required"]=true;
        evidence["msi_required_framework"]=QStringLiteral("4.")+bundleCondition.captured(1);
    }
    // Burn 的子 MSI 用 AppSearch 查找运行库：日志会记录查询属性，而 Property(S) 中没有取值即表示未找到。
    static const QRegularExpression searchedProperty(
        R"rea(\bProperty: (POWERSHELLEXE|VCRUNTIME[A-Z0-9_]{0,40}), Signature:)rea",
        QRegularExpression::CaseInsensitiveOption);
    QJsonArray requiredComponents;
    QStringList seenProperties;
    for (auto matches=searchedProperty.globalMatch(text);matches.hasNext();) {
        const auto name=matches.next().captured(1);
        if (seenProperties.contains(name,Qt::CaseInsensitive))
            continue;
        seenProperties.append(name);
        if (text.contains("Property(S): "+name+" =",Qt::CaseInsensitive))
            continue;
        const auto component=name.startsWith("VCRUNTIME",Qt::CaseInsensitive)
            ?QStringLiteral("vcruntime"):QStringLiteral("powershell");
        if (!requiredComponents.contains(component))
            requiredComponents.append(component);
    }
    if (!requiredComponents.isEmpty())
        evidence["msi_required_components"]=requiredComponents;
    return evidence;
}

// The apphost version identifies the launcher build. The sidecar names the actual shared frameworks.
static QJsonArray declaredFrameworks(const QString &entry,const QString &prefix)
{
    if (entry.isEmpty() || prefix.isEmpty())
        return {};
    const QFileInfo binary(entry);
    const QFileInfo spec(binary.dir(),binary.completeBaseName()+".runtimeconfig.json");
    const auto root=QFileInfo(prefix+"/drive_c").canonicalFilePath();
    if (root.isEmpty() || !spec.isFile() || spec.isSymLink() || spec.size()>65536
            || !containedPath(spec.canonicalFilePath(),root))
        return {};
    QFile file(spec.absoluteFilePath());
    if (!file.open(QIODevice::ReadOnly))
        return {};
    const auto options=QJsonDocument::fromJson(file.read(65537)).object()["runtimeOptions"].toObject();
    auto items=options["frameworks"].toArray();
    if (options["framework"].isObject())
        items.append(options["framework"]);
    if (items.size()>16)
        return {};
    static const QRegularExpression version(QStringLiteral(R"(^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$)"));
    QJsonArray result;
    for (const auto &item : items) {
        const auto framework=item.toObject();
        const auto name=value(framework,"name");
        const auto minimum=value(framework,"version");
        if ((name=="Microsoft.NETCore.App" || name=="Microsoft.WindowsDesktop.App" || name=="Microsoft.AspNetCore.App")
                && version.match(minimum).hasMatch())
            result.append(QJsonObject{{"name",name},{"version",minimum}});
        else
            result.append(QJsonObject{{"name","unsupported"},{"version",""}});
    }
    return result;
}

bool declaresDesktopDotnet(const QString &entry,const QString &prefix)
{
    const auto frameworks=declaredFrameworks(entry,prefix);
    return std::any_of(frameworks.begin(),frameworks.end(),[](const auto &item) {
        return item.toObject()["name"]=="Microsoft.WindowsDesktop.App";
    });
}

bool wineMonoLoadedForEntry(const QByteArray &log,const QString &entry)
{
    if (entry.isEmpty())
        return false;
    static const QRegularExpression loaded(QStringLiteral(
        R"rx(^([0-9a-f]{4,8}):trace:loaddll:\w+ Loaded L"([^"\r\n]+)")rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression monoModule(QStringLiteral(
        R"rx(\A[a-z]:/windows/mono/mono-2\.0/bin/libmono-2\.0-x86(?:_64)?\.dll\z)rx"),
        QRegularExpression::CaseInsensitiveOption);
    const auto image=QFileInfo(entry).fileName();
    QSet<QString> entryThreads, monoThreads;
    auto records=loaded.globalMatch(QString::fromUtf8(log));
    while (records.hasNext()) {
        const auto record=records.next();
        const auto module=QDir::cleanPath(record.captured(2).replace('\\','/'));
        if (QFileInfo(module).fileName().compare(image,Qt::CaseInsensitive)==0)
            entryThreads.insert(record.captured(1).toLower());
        if (monoModule.match(module).hasMatch())
            monoThreads.insert(record.captured(1).toLower());
    }
    return entryThreads.intersects(monoThreads);
}

QJsonObject directWriteFontFailure(const QString &text)
{
    if (!text.contains("88985002",Qt::CaseInsensitive)
            || !text.contains("trace:dwrite:dwritefontcollection_FindFamilyName "))
        return {};
    static const QRegularExpression diagnostic(QStringLiteral(
        R"rx(^([0-9a-f]{4,8}):trace:(?:dwrite:dwritefontcollection_FindFamilyName [^,]+, L"([A-Za-z0-9][A-Za-z0-9 ._+-]{0,63})",|seh:dispatch_exception\s+(?:code=([a-f0-9]+)\b|info\[2\]=([a-f0-9]+)\b)))rx"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression terminal(QStringLiteral(
        R"rx(^wine: Unhandled exception 0x0eedfade in thread [a-f0-9]+ at address [a-f0-9]+ \(thread ([a-f0-9]{4,8})\), starting debugger\.\.\.)rx"),
        QRegularExpression::CaseInsensitiveOption);
    struct ThreadEvidence {
        QString family;
        QString failedFamily;
        int lastLookup=-1;
        bool delphiException=false;
    };
    QHash<QString,ThreadEvidence> threads;
    const auto lines=text.split(QLatin1Char('\n'));
    for (int i=0;i<lines.size();++i) {
        const auto &line=lines[i];
        if (line==QStringLiteral("[...]")) {
            threads.clear();
            continue;
        }
        const auto match=diagnostic.match(line);
        if (match.hasMatch()) {
            auto &state=threads[match.captured(1).toLower()];
            if (!match.captured(2).isNull()) {
                state.family=match.captured(2).trimmed();
                state.lastLookup=i;
            } else if (!match.captured(3).isNull()) {
                const bool delphi=match.captured(3).toUInt(nullptr,16)==0x0eedfade;
                if (delphi)
                    state.failedFamily.clear();
                // Looking up a family can log hundreds of font enumeration lines.
                state.delphiException=delphi && state.lastLookup>=0 && i-state.lastLookup<=1024;
            } else if (state.delphiException) {
                if (match.captured(4).toULongLong(nullptr,16)==0x88985002)
                    state.failedFamily=state.family;
                state.delphiException=false;
            }
        } else if (line.startsWith(QStringLiteral("wine: Unhandled exception "))) {
            const auto fatal=terminal.match(line);
            const auto family=threads.value(fatal.captured(1).toLower()).failedFamily;
            if (fatal.hasMatch() && !family.isEmpty())
                return {{"reason","missing_font_family"},{"font_evidence","directwrite_no_font"},{"font_family",family},
                        {"exception_code","0x0eedfade"},{"font_runtime_hints",QJsonArray{}}};
        }
    }
    return {};
}

QStringList startupExceptionCodes(const QByteArray &log)
{
    static const QRegularExpression warning(QStringLiteral(
        R"rx(^(?:[a-f0-9]{4,8}:){1,2}warn:seh:dispatch_exception [a-z0-9_]{2,64} exception \(code=([a-f0-9]{8})\) raised[ \t\r]*$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    QStringList codes;
    auto matches=warning.globalMatch(startupText(log));
    while (matches.hasNext() && codes.size()<8) {
        const auto code="0x"+matches.next().captured(1).toLower();
        if (!codes.contains(code))
            codes.append(code);
    }
    return codes;
}

QJsonObject launchFailure(const QByteArray &log,const QString &entry,const QString &prefix)
{
    const auto text=startupText(log);
    static const QRegularExpression resourceArrayFailure(
        R"(FXC D3DCompile error[^\r\n]{0,230}E5017: Aborting due to not yet implemented feature: Shader model 5\.1\+ resource array\.)");
    if (resourceArrayFailure.match(text).hasMatch())
        return {{"reason","shader_compiler_resource_array"}};

    if ((text.contains("CreateWebview(WebView2Error(") && text.contains("0x80070002"))
            || text.contains("Cannot create WebViewEnvironment:",Qt::CaseInsensitive)
            || text.contains("WebView2: Failed to find an installed WebView2 runtime",Qt::CaseInsensitive))
        return {{"reason","webview2_runtime_candidate"}};
    if (text.contains("System.IO.IOException: Bad device type") && text.contains(R"(\\.\pipe\)")
            && text.contains("System.IO.Enumeration.FileSystemEnumerator"))
        return {{"reason","managed_pipe_enumeration_failed"}};
    static const QRegularExpression missingManagedField(
        R"rx(^(?:\[ERROR\] FATAL )?Unhandled Exception:[ \t\r\n]*System\.MissingFieldException:[ \t]*Field not found:)rx",
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (missingManagedField.match(text).hasMatch())
        return {{"reason","managed_field_missing"},{"exception_kind","missing_field"}};
    static const QRegularExpression binding(R"rx(Could not load file or assembly '([A-Za-z0-9_+.-]{1,128})(?:, Version=([0-9.]{1,32}))?(?=,|'))rx");
    if (text.contains("Unhandled Exception",Qt::CaseInsensitive) || text.contains("System.TypeLoadException")) {
        const auto assembly=binding.match(text);
        if (assembly.hasMatch()) {
            QJsonObject result{{"reason","managed_assembly_binding_failed"},{"assembly",assembly.captured(1)},
                               {"assembly_version",assembly.captured(2)}};
            // Match the token only inside the same quoted assembly identity.
            static const QRegularExpression token(R"rx(^(?:, [^,'\r\n]{1,120}){0,4}, PublicKeyToken=([a-fA-F0-9]{16})(?=,|'))rx");
            const auto match=token.match(text.mid(assembly.capturedEnd(),512));
            if (match.hasMatch()) result["assembly_public_key_token"]=match.captured(1).toLower();
            return result;
        }
    }
    if (text.contains("Failed to initialize GCToOSInterface",Qt::CaseInsensitive)
            && text.contains("Failed to create CoreCLR",Qt::CaseInsensitive))
        return {{"reason","coreclr_gc_os_initialization_failed"}};
    if (text.contains("Developer mode is not enabled.",Qt::CaseInsensitive)
            && (text.contains("Failed to initialize:",Qt::CaseInsensitive)
                || text.contains("Enable it through Settings",Qt::CaseInsensitive)))
        return {{"reason","windows_developer_mode_required"}};
    const bool wpfFailFast=text.contains("MS.Internal.Invariant.FailFast(")
        || (text.contains("err:eventlog:ReportEventW") && text.contains("System.Environment.FailFast("));
    if (wpfFailFast) {
        if (text.contains("MS.Internal.Shaping.TypefaceMap.MapUnresolvedCharacters("))
            return {{"reason","missing_font_family"},{"font_evidence","wpf_unresolved_characters"}};
        if (text.contains("System.Windows.Media.FontFamily.get_FirstFontFamily("))
            return {{"reason","missing_font_family"},{"font_evidence","wpf_unresolved_font_family"}};
    }
    static const QRegularExpression missingSystemFont(QStringLiteral(
        R"rx(no usable system font found \(tried [^\r\n)]{0,440}C:\\Windows\\Fonts\\(?:arial|verdana)\.ttf(?:,|\)))rx"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression noUiFont(
        QStringLiteral(R"rx(^(?:[\w.+-]{1,80}:\s*)?no usable UI font[.!]?[ \t]*\r?$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (noUiFont.match(text).hasMatch()) {
        QJsonObject failure{{"reason","missing_font_family"},{"font_evidence","no_usable_ui_font"}};
        const auto path=QFileInfo(entry).canonicalFilePath();
        if (!prefix.isEmpty() && !path.isEmpty() && containedPath(path,prefix+"/drive_c")) {
            const auto candidates=declaredFontFileRepairs(path);
            if (!candidates.isEmpty()) failure["font_runtime_hints"]=jsonArray(candidates);
        }
        return failure;
    }
    if (missingSystemFont.match(text).hasMatch())
        return {{"reason","missing_font_family"},{"font_evidence","missing_system_font_file"},
                {"font_runtime_hints",QJsonArray{"corefonts"}}};
    if (text.contains("[GDI+ status: FontFamilyNotFound]",Qt::CaseInsensitive))
        return {{"reason","missing_font_family"}};
    static const QRegularExpression rustFontNotFound(QStringLiteral(
        R"rx(FontNotFound\(FontDesc\s*\{\s*name:\s*"([^"\r\n]{1,80})")rx"));
    if (const auto match = rustFontNotFound.match(text); match.hasMatch()) {
        QJsonObject failure{{"reason", "missing_font_family"},
                            {"font_evidence", "directwrite_no_font"},
                            {"font_family", match.captured(1)}};
        if (match.captured(1).compare(QStringLiteral("Consolas"), Qt::CaseInsensitive) == 0)
            failure["font_runtime_hints"] = QJsonArray{QStringLiteral("consolas")};
        return failure;
    }
    if (const auto directWrite=directWriteFontFailure(text); !directWrite.isEmpty())
        return directWrite;
    static const QRegularExpression missingPackages(QStringLiteral(
        R"rx(System\.IO\.DirectoryNotFoundException:\s*Could not find a part of the path 'C:\\users\\[^\\/'\r\n]+\\AppData\\Local\\Packages'[.\r\n])rx"),
        QRegularExpression::CaseInsensitiveOption);
    if (missingPackages.match(text).hasMatch())
        return {{"reason","local_packages_directory_missing"}};
    static const QRegularExpression unimplemented(QStringLiteral(
        R"rea((?:^|[\r\n])wine: Call from (?:0x)?[0-9a-f]+(?:\s+\([^)\r\n]{1,120}\))? to unimplemented function ([A-Za-z0-9_.@+-]{1,160}), aborting)rea"),
        QRegularExpression::CaseInsensitiveOption);
    if (text.contains(QStringLiteral("failed to create psuedo console"), Qt::CaseInsensitive)
            || text.contains(QStringLiteral("failed to create pseudo console"), Qt::CaseInsensitive))
        return {{"reason", "wine_conpty_unsupported"}};
    const auto api=unimplemented.match(text);
    if (api.hasMatch()) {
        if (api.captured(1).startsWith(QStringLiteral("mscoree.dll."), Qt::CaseInsensitive))
            return {{"reason","missing_runtime"},{"missing_dlls",QJsonArray{QStringLiteral("mscoree.dll")}},{"wine_mono_missing",true}};
        return {{"reason","wine_unimplemented_api"},{"wine_missing_api",api.captured(1)}};
    }
    static const QRegularExpression pageFault(QStringLiteral(
        R"rea((?:^|[\r\n])wine: Unhandled page fault on (read|write|execute) access to (?:0x)?[0-9a-f]+ at address (?:0x)?([0-9a-f]+))rea"),
        QRegularExpression::CaseInsensitiveOption);
    const auto fault=pageFault.match(text);
    if (fault.hasMatch()) {
        QJsonObject info{{"reason","startup_access_violation"},{"access",fault.captured(1).toLower()}};
        const QString faultAddrHex=fault.captured(2);
        static const QRegularExpression frameSymbol(QStringLiteral(
            R"rea((?:=>0|0)\s+(?:0x)?[0-9a-f]+\s+([A-Za-z_][A-Za-z0-9_@$.:]{1,120})\+(0x[0-9a-f]+)\s+in\s+([A-Za-z0-9_.-]{1,64}))rea"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression moduleOffset(QStringLiteral(
            R"rea((?:=>0|0)\s+(?:0x)?[0-9a-f]+\s+in\s+([A-Za-z0-9_.-]{1,64})\s+\(\+(0x[0-9a-f]+)\))rea"),
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression bangSymbol(QStringLiteral(
            R"rea(\b([A-Za-z0-9_.-]{1,48})!([A-Za-z_][A-Za-z0-9_@$.]{1,120})(?:\+(0x[0-9a-f]+))?)rea"),
            QRegularExpression::CaseInsensitiveOption);
        if (const auto m=frameSymbol.match(text); m.hasMatch()) {
            info["fault_symbol"]=m.captured(1);
            info["fault_offset"]=m.captured(2);
            info["fault_module"]=m.captured(3).toLower();
        } else if (const auto m=moduleOffset.match(text); m.hasMatch()) {
            info["fault_module"]=m.captured(1).toLower();
            info["fault_offset"]=m.captured(2);
        } else if (const auto m=bangSymbol.match(text); m.hasMatch()) {
            info["fault_module"]=m.captured(1).toLower();
            info["fault_symbol"]=m.captured(2);
            if (!m.captured(3).isEmpty())
                info["fault_offset"]=m.captured(3);
        }
        static const QRegularExpression fixmeRe(QStringLiteral(
            R"rea(\bfixme:([a-z0-9_]+:[A-Za-z0-9_]+)\b)rea"),
            QRegularExpression::CaseInsensitiveOption);
        QStringList stubs;
        for (auto it=fixmeRe.globalMatch(text); it.hasNext() && stubs.size()<8;) {
            const auto stub=it.next().captured(1);
            if (!stubs.contains(stub))
                stubs.append(stub);
        }
        if (!stubs.isEmpty())
            info["fixme_stubs"]=jsonArray(stubs);
        if (info["fault_module"].toString().isEmpty() && !prefix.isEmpty())
            enrichFaultFromWineDbg(info, prefix);
        if (info["fault_module"].toString().isEmpty() && !faultAddrHex.isEmpty()) {
            bool addrOk = false;
            const quint64 faultAddr = faultAddrHex.toULongLong(&addrOk, 16);
            if (addrOk && faultAddr >= 0x10000ULL) {
                static const QRegularExpression loadDllRe(QStringLiteral(
                    R"rea(trace:loaddll:build_module\s+Loaded\s+L"([^"\r\n]{1,512})"\s+at\s+(?:0x)?([0-9a-f]+):\s*(builtin|native))rea"),
                    QRegularExpression::CaseInsensitiveOption);
                quint64 bestDelta = 0x04000000ULL;
                QString bestModule;
                QString bestKind;
                for (auto it = loadDllRe.globalMatch(text); it.hasNext();) {
                    const auto m = it.next();
                    bool baseOk = false;
                    const quint64 baseAddr = m.captured(2).toULongLong(&baseOk, 16);
                    if (!baseOk || baseAddr < 0x10000ULL || baseAddr > faultAddr)
                        continue;
                    const quint64 delta = faultAddr - baseAddr;
                    if (delta < bestDelta) {
                        bestDelta = delta;
                        QString pathStr = m.captured(1);
                        pathStr.replace(QLatin1Char('\\'), QLatin1Char('/'));
                        const int slash = pathStr.lastIndexOf(QLatin1Char('/'));
                        bestModule = (slash >= 0 ? pathStr.mid(slash + 1) : pathStr).toLower();
                        bestKind = m.captured(3).toLower();
                    }
                }
                if (!bestModule.isEmpty()) {
                    info["fault_module"] = bestModule;
                    info["fault_offset"] = QStringLiteral("0x%1").arg(bestDelta, 0, 16);
                    if (!bestKind.isEmpty())
                        info["fault_module_kind"] = bestKind;
                }
            }
        }
        const auto mod=info["fault_module"].toString();
        const auto sym=info["fault_symbol"].toString();
        if ((mod=="ole32" || mod=="ole32.dll") && sym=="IDropTarget_Release") {
            info["known_wine_bug"]="ole32_idroptarget_release";
            info["failure_owner"]="wine_code";
        }
        return info;
    }
    static const QRegularExpression expired(QStringLiteral(
        R"rea((?:^|[\r\n])[ \t]*(?:error:[ \t]*)?(?:the |your )?licen[cs]e (?:has expired|is expired)[.!]?[ \t]*(?:[\r\n]|$))rea"),
        QRegularExpression::CaseInsensitiveOption);
    if (expired.match(text).hasMatch())
        return {{"reason","application_license_expired"}};
    static const QRegularExpression missingWebViewRuntime(
        QStringLiteral(R"rx(^(?:[\w.+ -]{1,80}:[ \t]*)?(?:the[ \t]+)?WebView2 runtime could not be started:[ \t]+File not found\.[ \t]*\(0x80070002\)(?:[ \t]*;[^\r\n]{1,160})?[ \t]*\r?$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (missingWebViewRuntime.match(text).hasMatch())
        return {{"reason","webview2_runtime_candidate"}};
    static const QRegularExpression downloadFailure(
        QStringLiteral(R"rx(^[ \t]*(?:error:[ \t]*)?(?:download failed|error sending request)\b[^\r\n]*(?:\r?\n(?:[ \t]*\r?\n)?[ \t]*(?:Caused by:|[0-9]{1,2}:)[^\r\n]*){0,8})rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    for (auto matches=downloadFailure.globalMatch(text);matches.hasNext();) {
        const auto failure=matches.next().captured();
        if (failure.contains("dns error",Qt::CaseInsensitive) || failure.contains("host not found",Qt::CaseInsensitive))
            return {{"reason","startup_download_dns_failed"}};
    }
    static const QRegularExpression resolverError(
        QStringLiteral(R"rx(^socket\.gaierror: \[(?:Errno|WinError) 1100[12]\] getaddrinfo failed\r?$)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    if (resolverError.match(text).hasMatch() && text.contains("Failed to execute script")
            && text.contains("due to unhandled exception"))
        return {{"reason","startup_download_dns_failed"},{"network_evidence","fatal_python_name_resolution"}};
    static const QRegularExpression dotnetHost(
        R"rea(\bYou must install \.NET to run this application\.[\s\S]{0,560}?(?:\r?\n|\\n)Architecture:[ \t]+(x64|x86|arm64)(?:\r?\n|\\[nr]|[ \t])+App host version:[ \t]+([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4})(?:\r?\n|\\[nr]|[ \t])+\.NET location:[ \t]+Not found\b)rea",
        QRegularExpression::CaseInsensitiveOption);
    const auto host=dotnetHost.match(text);
    if (host.hasMatch()) {
        QJsonObject info{{"arch",host.captured(1).toLower()},{"version",host.captured(2)}};
        const auto frameworks=declaredFrameworks(entry,prefix);
        if (!frameworks.isEmpty())
            info["frameworks"]=frameworks;
        return {{"reason","dotnet_host_missing"},{"dotnet_host",info}};
    }
    static const QRegularExpression missing(QStringLiteral(
        R"rea(err:module:(?:import_dll|fixup_imports_ilonly)\s+(?:Library\s+)?([A-Za-z0-9_.+-]{1,76}\.dll)\b[^\r\n]*\bnot found\b)rea"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression importer(QStringLiteral(
        R"rx(\(which is needed by L"[^"\r\n]{0,1024}[\\/]([A-Za-z0-9_. +\-]{1,160}\.exe)"\))rx"),
        QRegularExpression::CaseInsensitiveOption);
    QStringList dlls;
    QJsonObject importers;
    auto matches=missing.globalMatch(text);
    while (matches.hasNext() && dlls.size()<16) {
        const auto match=matches.next();
        const auto name=match.captured(1).toLower();
        if (!dlls.contains(name))
            dlls.append(name);
        const auto image=importer.match(match.captured()).captured(1);
        auto images=importers.value(name).toArray();
        if (!image.isEmpty() && images.size()<4 && !images.contains(image)) {
            images.append(image);
            importers.insert(name,images);
        }
    }
    if (!dlls.isEmpty()) {
        QJsonObject failure{{"reason","missing_runtime"},{"missing_dlls",jsonArray(dlls)}};
        if (!importers.isEmpty())
            failure["missing_dll_importers"]=importers;
        if (!entry.isEmpty())
            failure["startup_entry"]=QFileInfo(entry).fileName();
        if (text.contains("net::ERR_NAME_NOT_RESOLVED"))
            failure["startup_dns_error_observed"]=true;
        return failure;
    }
    if (text.contains("Wine Mono is not installed",Qt::CaseInsensitive))
        return {{"reason","missing_runtime"},{"wine_mono_missing",true},{"missing_dlls",QJsonArray{"mscoree.dll"}}};
    static const QRegularExpression exception(
        QStringLiteral(R"rx(^wine: Unhandled exception (0x[0-9a-f]{8}) in thread [0-9a-f]+ at address [0-9a-f]+ \(thread [0-9a-f]+\), starting debugger\.\.\.)rx"),
        QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
    const auto crash=exception.match(text);
    if (crash.hasMatch())
        return {{"reason","launch_error_log"},{"exception_code",crash.captured(1).toLower()}};
    static const QRegularExpression mainPanic(
        QStringLiteral(R"rx(^thread 'main'(?: \([0-9]+\))? panicked at [^\r\n]{1,600}:[0-9]+:[0-9]+:\r?$)rx"),
        QRegularExpression::MultilineOption);
    const auto panic=mainPanic.match(text);
    if (panic.hasMatch()) {
        static const QRegularExpression missingState(
            QStringLiteral(R"rx(\A\r?\nstate\(\) called before manage\(\) for ([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*){1,12})\r?(?:\n|\z))rx"));
        const auto state=missingState.match(text.mid(panic.capturedEnd(),512));
        if (state.hasMatch())
            return {{"reason","application_state_uninitialized"},{"exception_kind","rust_main_panic"},
                    {"state_type",state.captured(1)}};
        return {{"reason","launch_error_log"},{"exception_kind","rust_main_panic"}};
    }
    static const QRegularExpression fatal(QStringLiteral(
        R"rea((?:err:module:import_dll[^\r\n]*\bnot found\b|Unhandled exception(?: in thread|:)|A JavaScript error occurred in the main process|An unhandled exception occurred at))rea"),
        QRegularExpression::CaseInsensitiveOption);
    return fatal.match(text).hasMatch()?QJsonObject{{"reason","launch_error_log"}}:QJsonObject{};
}

QString requiredMsiFramework(const QJsonArray &conditions,const QJsonObject &observedReleases,const QString &vsdVersion)
{
    // The server log supplies the version. A second condition could be the one that failed.
    if (conditions==QJsonArray{QStringLiteral("VSDFXAvailable")})
        return vsdVersion;
    static const QRegularExpression frameworkProperty(
        R"rea(\A\s*(?:Installed\s+OR\s+)?(NETFRAMEWORK45|WIX_IS_NETFRAMEWORK_(4\d{1,2})_OR_LATER_INSTALLED)\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression frameworkRelease48(
        R"rea(\A\s*(?:Installed\s+OR\s+)?\s*\(?(NETFXRELEASE|DOTNETVERSION48FULL|NETFRAMEWORK480)\s*>=\s*"#528040"\)?(?:\s+OR\s+IGNOREPREREQS)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression frameworkVersion48(
        R"rea(\A\s*\(?\s*AI_DOTNET48_SEARCH\s*>=\s*"4\.8"\s*\)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression frameworkRegistration(
        R"rea(\A\s*(?:Installed\s+OR\s+)?(?:NETFRAMEWORK40CLIENT|DOTNETVERSION40(CLIENT|FULL)\s*>=\s*"#1")\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression msiAssemblySupport(
        R"rea(\A\s*(?:(?:SKIPFX20CHECK|Installed)\s+OR\s+)?\(?\s*MsiNetAssemblySupport\s*~?>=\s*"([24])(?:\.0(?:\.50727)?)?"\s*\)?(?:\s+OR\s+Installed)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &value : conditions) {
        const auto condition=value.toString();
        const auto property=frameworkProperty.match(condition);
        if (property.hasMatch()) {
            const auto version=property.captured(2);
            if (version.isEmpty())
                return QStringLiteral("4.5");
            return version.size()==2?version.left(1)+'.'+version.mid(1):version.left(1)+'.'+version.mid(1,1)+'.'+version.right(1);
        }
        const auto release=frameworkRelease48.match(condition);
        if (release.hasMatch() && observedReleases.value(release.captured(1).toUpper()).toInt()>=528040)
            continue;
        if (release.hasMatch() || frameworkVersion48.match(condition).hasMatch())
            return QStringLiteral("4.8");
        const auto registration=frameworkRegistration.match(condition);
        if (registration.hasMatch())
            return registration.captured(1).compare("FULL",Qt::CaseInsensitive)==0
                ?QStringLiteral("4.5"):QStringLiteral("4.0");
        const auto assembly=msiAssemblySupport.match(condition);
        if (assembly.hasMatch())
            return assembly.captured(1)+QStringLiteral(".0");
    }
    return {};
}

QStringList requiredMsiComponents(const QJsonArray &conditions)
{
    static const QRegularExpression powershell(R"rea(\bPOWERSHELLEXE\b)rea", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression vcruntime(R"rea(\bVCRUNTIME\b)rea", QRegularExpression::CaseInsensitiveOption);
    QStringList components;
    for (const auto &value : conditions) {
        const auto condition=value.toString();
        if (powershell.match(condition).hasMatch() && !components.contains(PowerShellRuntime))
            components.append(PowerShellRuntime);
        if (vcruntime.match(condition).hasMatch() && !components.contains("vcruntime"))
            components.append("vcruntime");
    }
    return components;
}

bool requiresNewerMsiWindows(const QJsonArray &conditions)
{
    static const QRegularExpression mandatoryVersion(
        R"rea(\A\s*(?:Installed\s+OR\s+)?\(?\s*VersionNT\s*>=\s*(60[23]|1000)(?:\s+AND\s+NOT\s+CurrentBuild\s*=\s*"9600")?\s*\)?\s*\z)rea",
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &condition : conditions)
        if (mandatoryVersion.match(condition.toString()).hasMatch())
            return true;
    return false;
}

QString classicFrameworkVersion(const QJsonObject &installerLog)
{
    const auto observed=value(installerLog,"framework_version");
    if (!observed.isEmpty())
        return observed;
    const auto declared=value(installerLog,"msi_required_framework");
    if (!declared.isEmpty())
        return declared;
    static const QRegularExpression payload(QStringLiteral(R"(^NetFx4([0-8])([0-9]?)(?:Client)?(?:Web|Redist|Full)$)"),
                                            QRegularExpression::CaseInsensitiveOption);
    const auto match=payload.match(value(installerLog,"framework_payload"));
    if (match.hasMatch())
        return "4."+match.captured(1)+(match.captured(2).isEmpty()?QString{}:"."+match.captured(2));
    return {};
}

bool supportsDotnet48Repair(const QString &version)
{
    static const QRegularExpression supported(
        QStringLiteral("\\A4\\.(?:[5-7](?:\\.[0-9]{1,2})?|8(?:\\.0)?)\\z"));
    return supported.match(version).hasMatch();
}

bool startupError(const QByteArray &log) { return !launchFailure(log).isEmpty(); }

qint64 nativeInstallerExit(const CommandResult &result)
{
    if (result.timedOut || result.exitCode<0)
        return -1;
    static const QRegularExpression nativeExit(R"((?:^|\n)exeharbor (?:msiexec|installer) exit=(\d{1,10})\s*$)");
    const auto match=nativeExit.match(QString::fromUtf8(result.output));
    bool valid=false;
    const auto code=match.captured(1).toLongLong(&valid);
    const auto lowByte=code&0xff;
    const bool matches=lowByte==result.exitCode || (code>0 && lowByte==0 && result.exitCode==1);
    return valid && code<=0xffffffffLL && matches?code:-1;
}

bool installerRejectedWin7(const QByteArray &previous,const QByteArray &current)
{
    if (current.isEmpty() || current==previous) return false;
    static const QRegularExpression rejection(QStringLiteral(
        R"rx((?:^|\n)(?:\[[0-9: -]+\] )?Detected Windows version: 6\.1 \(Build [0-9]+\)\r?\n(?:\[[0-9: -]+\] )?ERROR: Unsupported Windows version \(need 10 or 11\)[ \t\r\n]*\z)rx"),
        QRegularExpression::CaseInsensitiveOption);
    if (current.startsWith(previous))
        return rejection.match(QString::fromUtf8(current.mid(previous.size()))).hasMatch();
    return !rejection.match(QString::fromUtf8(previous)).hasMatch() && rejection.match(QString::fromUtf8(current)).hasMatch();
}

QJsonObject installerExecutionFailure(bool timedOut,int exitCode,const QJsonObject &installerLog,
                                      const QByteArray &diagnostics)
{
    if ((timedOut || exitCode!=0) && installerLog["required_host_application"]=="Internet Explorer"
            && installerLog["installer_host_minimum_version"].toInt()>0)
        return {{"reason","installer_host_application_required"},{"required_host_application","Internet Explorer"},
            {"installer_host_minimum_version",installerLog["installer_host_minimum_version"]}};
    if ((timedOut || exitCode!=0) && installerLog["installer_prerequisite_dialog"]==true)
        return {{"reason",installerLog["framework_installer_missing"]==true
            ?"installer_framework_missing":"installer_prerequisite_unidentified"}};
    const auto paused=diagnostics.lastIndexOf("wizard paused=manual_input reason=");
    if (timedOut && paused>=0 && paused>diagnostics.lastIndexOf("wizard resumed")) {
        const auto kind=diagnostics.mid(paused+sizeof("wizard paused=manual_input reason=")-1).split('\n').value(0).trimmed();
        if (kind=="license")
            return {{"reason","installer_license_required"}};
        if (kind=="input" || kind=="selection")
            return {{"reason","installer_user_input_required"},{"input_type",QString::fromLatin1(kind)}};
    }
    if (timedOut && (installerLog["framework_download_dialog"]==true || installerLog["inno_framework_wait"]==true
            || installerLog["framework_extraction_observed"]==true))
        return {{"reason","installer_framework_missing"}};
    if (!timedOut && exitCode!=0 && installerLog["burn_min_webview2_major"].toInt()>0)
        return {{"reason","webview2_runtime_missing"}};
    if (!timedOut && exitCode!=0 && installerLog.contains("inno_desktop_payload"))
        return {{"reason","installer_dotnet_download_failed"}};
    if ((!timedOut && exitCode!=0 && (installerLog.contains("burn_min_windows") || installerLog["inno_windows_rejected"]==true
            || installerLog["installer_required_windows"]=="win10"))
            || diagnostics.contains("is not supported on this Windows version"))
        return {{"reason","installer_windows_version_rejected"}};
    const auto failure=launchFailure(diagnostics);
    const auto reason=value(failure,"reason");
    if (reason=="wine_unimplemented_api")
        return failure;
    if (timedOut && reason=="missing_runtime" && diagnostics.contains("__wine_msi_call_dll_function failed to load dll"))
        return failure;
    if (installerLog["webview2_bootstrap_dns_failure"]==true && (timedOut || exitCode!=0))
        return {{"reason","webview2_runtime_candidate"}};
    if (timedOut)
        return {{"reason","installer_timeout"}};
    const int minimum=installerLog["msi_minimum_installer"].toInt();
    if (installerLog["msi_platform"]=="x64" && minimum>0 && minimum<200)
        return {{"reason","installer_msi_summary_invalid"}};
    if (reason=="dotnet_host_missing")
        return failure;
    const auto missingApi=value(installerLog,"wine_missing_api");
    if (!missingApi.isEmpty())
        return {{"reason","wine_unimplemented_api"},{"wine_missing_api",missingApi}};
    static const QRegularExpression licenseAction(QStringLiteral("^SNAC_IAccept[A-Za-z0-9_]{1,50}LicenseTerms$"),
                                                   QRegularExpression::CaseInsensitiveOption);
    if (installerLog["msi_action_result"]==1603 && licenseAction.match(value(installerLog,"msi_failed_action")).hasMatch())
        return {{"reason","installer_license_required"}};
    if (installerLog["required_host_application"]=="Outlook")
        return {{"reason","installer_host_application_required"}};
    if (installerLog["tauri_webview2_bootstrap"]==true || (exitCode!=0 && installerLog["msi_webview2_bootstrap"]==true))
        return {{"reason","webview2_runtime_candidate"}};
    if (installerLog["framework_installer_missing"]==true
            || (exitCode!=0 && installerLog["msi_mono_certificate_store_unimplemented"]==true))
        return {{"reason","installer_framework_missing"}};
    if ((installerLog["msi_failed_action"]=="LaunchConditions" || installerLog["framework_bundle_required"]==true)
            && !value(installerLog,"msi_required_framework").isEmpty())
        return {{"reason","installer_msi_framework_required"}};
    if (!installerLog["msi_required_components"].toArray().isEmpty())
        return {{"reason","installer_msi_dependency_required"}};
    if (installerLog["msi_failed_action"]=="LaunchConditions" && installerLog["msi_required_windows"]=="win10")
        return {{"reason","installer_msi_windows_required"}};
    if (installerLog["network_name_unresolved"]==true)
        return {{"reason","installer_network_unresolved"}};
    if (reason=="missing_runtime" || reason=="missing_font_family")
        return failure;
    return {{"reason",exitCode==0?"installer_error_log":"installer_failed"}};
}

void enrichFaultFromWineDbg(QJsonObject &failure, const QString &prefix)
{
    if (prefix.isEmpty() || value(failure, "reason") != "startup_access_violation"
            || !value(failure, "fault_module").isEmpty())
        return;
    const QString drive = prefix + "/drive_c";
    QStringList folders{drive + "/windows/temp"};
    const QDir usersDir(drive + "/users");
    if (usersDir.exists()) {
        for (const auto &user : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) {
            folders.append(usersDir.filePath(user + "/Temp"));
            folders.append(usersDir.filePath(user + "/AppData/Local/Temp"));
        }
    }
    static const QRegularExpression frameRe(QStringLiteral(
        R"rea((?m)^\s*=>\s*0\s+(?:0x)?[0-9a-f]+\s+(?:([A-Za-z_][A-Za-z0-9_@$.:]{1,120})(?:\+0x[0-9a-f]+)?(?:\([^)\r\n]*\))?\s+)?in\s+([A-Za-z0-9_.+-]{1,90})(?:\s+\(\+(0x[0-9a-f]{1,12})\))?)rea"),
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &folder : folders) {
        const QFileInfo dirInfo(folder);
        if (!dirInfo.isDir() || dirInfo.isSymLink())
            continue;
        const auto reports = QDir(folder).entryInfoList(QStringList{"wdb*.tmp"}, QDir::Files | QDir::NoSymLinks, QDir::Time);
        int inspected = 0;
        for (const auto &report : reports) {
            if (++inspected > 12)
                break;
            QFile f(report.filePath());
            if (!f.open(QIODevice::ReadOnly))
                continue;
            const auto text = QString::fromUtf8(f.read(128 * 1024));
            const auto m = frameRe.match(text);
            if (!m.hasMatch())
                continue;
            const auto sym = m.captured(1);
            const auto mod = m.captured(2).toLower();
            const auto off = m.captured(3).toLower();
            if (!mod.isEmpty())
                failure["fault_module"] = mod;
            if (!sym.isEmpty())
                failure["fault_symbol"] = sym;
            if (!off.isEmpty())
                failure["fault_offset"] = off;
            if (mod == "ole32" && sym == "IDropTarget_Release") {
                failure["known_wine_bug"] = "ole32_idroptarget_release";
                failure["failure_owner"] = "wine_code";
            }
            return;
        }
    }
}

} // namespace ExeHarbor
