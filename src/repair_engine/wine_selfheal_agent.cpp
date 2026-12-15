#include "wineselfheal_internal.h"
#include "i18n.h"
#include "wineruntime.h"

#include <QDir>
#include <QFileInfo>
#include <QSet>
#include <QTemporaryDir>
#include <unistd.h>

namespace ExeHarbor {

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
