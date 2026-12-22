#include "analysis_internal.h"
#include "network.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QUrl>
#include <sys/stat.h>

namespace ExeHarbor {

namespace {

const QString ReaRelativePath = QStringLiteral("/npm/node_modules/.bin/rea");

QString bundledAnalysisDirectory()
{
#ifdef EXEHARBOR_BUNDLED_ANALYSIS
    const QString directory=QStringLiteral(EXEHARBOR_BUNDLED_ANALYSIS);
    if (QFileInfo(directory+ReaRelativePath).isExecutable())
        return directory;
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    if (!appDir.isEmpty()) {
        for (const QString &rel : {QStringLiteral("../lib/exeharbor/analysis-runtime"),
                                   QStringLiteral("../../../lib/exeharbor/analysis-runtime")}) {
            const QString candidate = QDir::cleanPath(appDir + QLatin1Char('/') + rel);
            if (QFileInfo(candidate + ReaRelativePath).isExecutable())
                return candidate;
        }
    }
    return {};
}

QProcessEnvironment reaEnvironment(const QString &runtime = {})
{
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert("NO_COLOR", "1");
    if (!runtime.isEmpty()) {
        const auto config = readObject(runtime + "/runtime.json");
        const QDir directory(runtime);
        env.insert("JAVA_HOME", directory.absoluteFilePath(value(config, "java_home")));
        env.insert("GHIDRA_INSTALL_DIR", directory.absoluteFilePath(value(config, "ghidra")));
        env.insert("PATH", directory.absoluteFilePath(value(config, "node_bin")) + ':' + env.value("PATH"));
    }
    if (env.contains("GHIDRA_INSTALL_DIR") && !env.contains("REA_ANALYSIS_PROVIDER"))
        env.insert("REA_ANALYSIS_PROVIDER", "ghidra");
    return env;
}

QJsonObject reaResult(const QString &binary, const QStringList &args, int timeout,
                      const QProcessEnvironment &env)
{
    const auto result = command(binary, args, timeout, env);
    if (result.exitCode != 0)
        return {};
    const auto data = result.output.trimmed();
    for (const auto &candidate : {data, data.mid(data.indexOf('{'), data.lastIndexOf('}') - data.indexOf('{') + 1)}) {
        try { return parseJson(candidate).toObject(); } catch (const Error &) {}
    }
    return {};
}

// REA 对原生 PE 的 analyze 只返回结构概览（节区/函数数/字符串数），不含导入导出与字符串内容。
QJsonObject structureFacts(const QJsonObject &parsed)
{
    if (parsed.isEmpty() || !parsed.contains("procedure_count"))
        return {};
    const auto segments = parsed["segments"].toArray();
    QStringList names;
    QStringList suspicious;
    QJsonArray layout;
    qint64 codeBytes = 0;
    static const QRegularExpression packedName(
        QStringLiteral("^(upx|aspack|mpress|petite|themida|vmp|enigma|\\.packed)"),
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &item : segments) {
        const auto segment = item.toObject();
        const QString name = value(segment, "name");
        if (name.isEmpty())
            continue;
        names.append(name);
        layout.append(QJsonObject{{"name", name}, {"length", segment["length"].toInt()}});
        if (name.compare(QLatin1String(".text"), Qt::CaseInsensitive) == 0)
            codeBytes = segment["length"].toInt();
        if (packedName.match(name).hasMatch())
            suspicious.append(QStringLiteral("异常节 ") + name);
    }
    const int procedures = parsed["procedure_count"].toInt();
    const int strings = parsed["string_count"].toInt();
    if (procedures <= 0)
        suspicious.append(QStringLiteral("未识别到函数"));
    else if (codeBytes >= 16 * 1024 && procedures < 5)
        suspicious.append(QStringLiteral("代码段 %1 字节仅 %2 个函数").arg(codeBytes).arg(procedures));
    if (strings <= 0)
        suspicious.append(QStringLiteral("无可读字符串"));
    return QJsonObject{
        {"image_base", value(parsed, "image_base")},
        {"segment_count", segments.size()},
        {"procedure_count", procedures},
        {"string_count", strings},
        {"sections", jsonArray(names)},
        {"layout", layout},
        {"packed", !suspicious.isEmpty()},
        {"packed_reason", suspicious.join(QStringLiteral("；"))},
    };
}


} // namespace

void enrich(const Paths &paths, const QString &path, Analysis &result, bool useModel)
{
    auto &plan = result.plan;
    auto evidence = plan["evidence"].toArray();
    auto imports = result.imports;
    const QString rea = findRea(paths);
    if (!rea.isEmpty()) {
        const auto env = reaCommandEnvironment(paths,rea);
        qint64 executableCodeBytes = 0;
        const auto secRaw = value(result.binary, "sections_json");
        if (!secRaw.isEmpty()) {
            try {
                for (const auto &v : parseJson(secRaw.toUtf8()).toArray()) {
                    const auto sec = v.toObject();
                    const QString sname = value(sec, "name").toLower();
                    const quint32 ch = quint32(sec.value("characteristics").toDouble());
                    if ((ch & 0x20000000u) != 0 || sname == QLatin1String(".text") || sname == QLatin1String("code"))
                        executableCodeBytes += qint64(sec.value("raw_size").toDouble());
                }
            } catch (const Error &) {}
        }
        constexpr qint64 MaxGhidraCodeBytes = 8LL * 1024 * 1024;
        if (executableCodeBytes > MaxGhidraCodeBytes) {
            evidence.append("rea:structure-skipped-large-code");
        } else {
            QStringList arguments = splitCommandLine(qEnvironmentVariable(
                "EXE_MANAGER_REA_ARGS", QStringLiteral("analyze {file} --json")));
            for (auto &argument : arguments)
                argument.replace("{file}", path);
            const auto report = reaResult(rea, arguments, 120000, env);
            if (!report.isEmpty()) {
                const auto facts = structureFacts(report.value("normalized_result").toObject());
                if (!facts.isEmpty()) {
                    plan.insert("backend", "rea+rules");
                    evidence.append("rea:structure");
                    plan.insert("structure_facts", facts);
                    if (facts.value("packed").toBool())
                        addHint(plan, "packed",
                                QStringLiteral("REA 结构特征疑似加壳：") + facts.value("packed_reason").toString(),
                                "structure");
                }
            }
        }
        QStringList delayed;
        int staticCount = 0;
        bool inspected = false;
        const auto parsed = reaResult(rea, {"inspect-pe-imports", path, "--json"}, 30000, env)
            .value("normalized_result").toObject();
        if (parsed.value("imports").isArray() && parsed.value("delay_imports").isArray()) {
            inspected = true;
            plan.insert("backend", "rea+rules");
            evidence.append("rea:pe-imports");
            for (const QString field : {QStringLiteral("imports"), QStringLiteral("delay_imports")}) {
                for (const auto &item : parsed[field].toArray()) {
                    const QString name = value(item.toObject(), "name").toLower();
                    if (!dllNameRegex().match(name).hasMatch())
                        continue;
                    imports.append(name);
                    if (field == "imports")
                        ++staticCount;
                    else
                        delayed.append(name);
                    if (field == "delay_imports")
                        addHint(plan, name, QStringLiteral("REA 检测到延迟加载，需确认"), "dll");
                }
            }
        }
        int exports = -1;
        const auto exported = reaResult(rea, {"inspect-native-exports", path, "--json"}, 30000, env)
            .value("normalized_result").toObject();
        if (exported.value("exports").isArray()) {
            inspected = true;
            plan.insert("backend", "rea+rules");
            evidence.append("rea:exports");
            exports = exported["exports"].toArray().size();
            plan.insert("rea_exports", QJsonObject{{"count", exports}});
        }
        if (inspected) {
            delayed.removeDuplicates();
            delayed.sort();
            const QString summary = QStringLiteral("静态导入 %1 个 DLL，延迟加载 %2 个，导出 %3")
                                        .arg(staticCount).arg(delayed.size())
                                        .arg(exports < 0 ? QStringLiteral("不可用") : QString::number(exports));
            plan.insert("rea_evidence", QJsonObject{{"dlls", jsonArray(delayed)}, {"summary", summary}});
        }
    }
    const auto model = useModel ? modelName(paths) : QString{};
    if (!model.isEmpty()) {
        imports.removeDuplicates();
        imports.sort();
        imports = imports.mid(0, 100);
        QStringList validImports;
        for (const auto &name : imports)
            if (dllNameRegex().match(name).hasMatch())
                validImports.append(name);
        QStringList names;
        for (const auto &item : plan["dependencies"].toArray())
            names.append(value(item.toObject(), "name").toLower());
        names.sort();
        auto runtimes = allowedRuntimes().values();
        runtimes.sort();
        const auto reaObject = plan["rea_evidence"].toObject();
        const auto reaNames = strings(reaObject["dlls"].toArray());
        const auto facts = plan["structure_facts"].toObject();
        const auto report = modelSuggestions(paths, model, {
            {"architecture",plan["arch"]},{"installer",plan["installer"]},{"framework",plan["framework"]},
            {"imports",jsonArray(validImports)},{"identified_dependencies",jsonArray(names)},
            {"known_runtimes",jsonArray(runtimes)},{"rea_used",value(plan,"backend").startsWith("rea")},
            {"rea_detected",jsonArray(reaNames)},{"rea_summary",value(reaObject,"summary")},
            {"procedure_count",facts["procedure_count"]},{"string_count",facts["string_count"]},
            {"packed",facts["packed"]},
        });
        if (report.isEmpty()) {
            auto notes = plan["notes"].toArray();
            notes.append(QStringLiteral("本机模型不可用，继续采用现有分析结果。"));
            plan.insert("notes", notes);
        } else {
            plan.insert("backend", value(plan, "backend") + "+ollama");
            plan.insert("model", model);
            evidence.append("ollama:dependency-suggestions");
            for (const auto &name : strings(report["dlls_to_confirm"].toArray()))
                if (validImports.contains(name) || reaNames.contains(name))
                    addHint(plan, name, QStringLiteral("本机模型基于逆向证据建议检查，需确认"));
            for (const auto &name : strings(report["runtime_hints"].toArray()))
                if (runtimes.contains(name))
                    addHint(plan, name, QStringLiteral("本机模型建议检查，需确认"));
        }
    }
    plan.insert("evidence", evidence);
}

QString findRea(const Paths &paths)
{
    if (qEnvironmentVariableIsSet("EXE_MANAGER_REA"))
        return QStandardPaths::findExecutable(qEnvironmentVariable("EXE_MANAGER_REA"));
    const auto bundled=bundledAnalysisDirectory();
    if (!bundled.isEmpty())
        return bundled+ReaRelativePath;
    const auto managed=paths.root+"/analysis-runtime"+ReaRelativePath;
    return QFileInfo(managed).isExecutable() ? managed : QStandardPaths::findExecutable("rea");
}

QProcessEnvironment reaCommandEnvironment(const Paths &paths, const QString &rea)
{
    for (const auto &candidate : {bundledAnalysisDirectory(), paths.root+"/analysis-runtime"}) {
        if (!candidate.isEmpty() && rea==candidate+ReaRelativePath)
            return reaEnvironment(candidate);
    }
    return reaEnvironment();
}

QString modelName(const Paths &paths)
{
    return (qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_MODEL") ? qEnvironmentVariable("EXEHARBOR_OLLAMA_MODEL")
        : value(readObject(paths.config + "/ollama.json"), "model")).trimmed();
}

QJsonObject modelSuggestions(const Paths &paths, const QString &model, const QJsonObject &evidence, int timeoutMs)
{
    const int port = qEnvironmentVariableIsSet("EXEHARBOR_OLLAMA_PORT") ? qEnvironmentVariableIntValue("EXEHARBOR_OLLAMA_PORT")
        : readObject(paths.config + "/ollama.json").value("port").toInt(11434);
    if (port < 1 || port > 65535)
        return {};
    QJsonObject context = evidence;
    QJsonArray dllCandidates = context["imports"].toArray();
    for (const auto &item : context["rea_detected"].toArray())
        if (!dllCandidates.contains(item))
            dllCandidates.append(item);
    context.insert("imports", dllCandidates);
    QJsonObject properties;
    QJsonArray fields;
    for (const auto &pair : QList<QPair<QString,QString>>{{"dlls_to_confirm","imports"},{"runtime_hints","known_runtimes"}}) {
        const auto candidates = context[pair.second].toArray();
        QJsonObject items{{"type","string"}};
        if (!candidates.isEmpty())
            items.insert("enum", candidates);
        properties.insert(pair.first,QJsonObject{{"type","array"},{"items",items},
                                                  {"maxItems",qMin(8,int(candidates.size()))}});
        fields.append(pair.first);
    }
    QJsonObject payload{{"model",model},{"stream",false},
        {"messages",QJsonArray{QJsonObject{{"role","system"},{"content","Return only observed DLL names and allowed runtime identifiers. Names in rea_detected are delay-load entries reported by REA; keep one only when the evidence supports it. packed=true means REA structure facts suggest packing, so prefer no runtime hint."}},
                               QJsonObject{{"role","user"},{"content",compact(context)}}}},
        {"format",QJsonObject{{"type","object"},{"properties",properties},{"required",fields},{"additionalProperties",false}}},
        {"options",QJsonObject{{"temperature",0},{"num_predict",256}}}};
    try {
        const auto reply = http(QUrl(QString("http://127.0.0.1:%1/api/chat").arg(port)), "POST",
                                compact(payload).toUtf8(), {{"Content-Type","application/json"}}, timeoutMs, 65536);
        if (reply.status != 200)
            return {};
        const auto report = parseJson(reply.body).toObject()["message"].toObject();
        const auto result = parseJson(value(report, "content").toUtf8()).toObject();
        if (result.value("dlls_to_confirm").isArray() && result.value("runtime_hints").isArray())
            return result;
    } catch (const Error &) {}
    return {};
}

QJsonObject setupAnalysis(const Paths &paths, const QString &ghidra, const QString &archive)
{
    const auto runtime = paths.root + "/analysis-runtime";
    const auto bundled=bundledAnalysisDirectory();
    if (!bundled.isEmpty() && ghidra.isEmpty() && archive.isEmpty()) {
        checkedCommand(bundled+ReaRelativePath, {"doctor","--provider","ghidra","--json"}, 180000, reaEnvironment(bundled));
        return {{"path",bundled},{"ready",true}};
    }
    const auto &rea=ReaRelativePath;
    const FileLock lock(paths.root + "/.analysis-setup.lock");
    if (!QFileInfo(runtime).isDir()) {
        const auto node = QStandardPaths::findExecutable("node");
        const auto npm = QStandardPaths::findExecutable("npm");
        auto java = qEnvironmentVariable("JAVA_HOME");
        const auto javac = java.isEmpty() ? QStandardPaths::findExecutable("javac") : java + "/bin/javac";
        if (node.isEmpty() || npm.isEmpty() || javac.isEmpty())
            throw Error(QStringLiteral("请准备 Node.js、npm 和 64 位 JDK 25 或更新版本。"));
        const auto javaVersion = QRegularExpression("^javac (\\d+)").match(checkedCommand(javac, {"--version"}, 10000));
        const auto nodeVersion = QRegularExpression("^v(\\d+)\\.(\\d+)\\.(\\d+)$")
            .match(checkedCommand(node, {"--version"}, 10000));
        const int major = nodeVersion.captured(1).toInt();
        const int minorPatch = nodeVersion.captured(2).toInt()*1000 + nodeVersion.captured(3).toInt();
        if (javaVersion.captured(1).toInt() < 25 || !((major == 22 && minorPatch >= 23004)
                || (major == 24 && minorPatch >= 22001) || (major == 26 && minorPatch >= 12001) || major > 26))
            throw Error(QStringLiteral("Node.js 或 JDK 版本不符合 REA/Ghidra 要求。"),1,{{"reason","analysis_tool_unavailable"}});
        if (java.isEmpty())
            java = QFileInfo(QFileInfo(javac).canonicalFilePath()).absoluteDir().absoluteFilePath("..");
        QTemporaryDir temporary(paths.root + "/.analysis-setup-XXXXXX");
        if (!temporary.isValid())
            throw Error(QStringLiteral("无法创建分析部署临时目录。"));
        const auto stage = temporary.filePath("bundle");
        makeDirectory(stage);
        auto ghidraFolder = ghidra.isEmpty() ? QStringLiteral("ghidra_12.2_PUBLIC") : absolutePath(ghidra);
        if (ghidra.isEmpty()) {
            const auto release = archive.isEmpty() ? temporary.filePath("ghidra.zip") : absolutePath(archive);
            if (archive.isEmpty())
                checkedCommand("curl", {"--fail","--location","--max-time","600","--max-filesize","569712708",
                    "--output",release,"https://github.com/NationalSecurityAgency/ghidra/releases/download/"
                    "Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"}, 610000);
            if (QFileInfo(release).size() != 569712708 || sha256(release) !=
                    "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67")
                throw Error(QStringLiteral("Ghidra 发布包的 SHA-256 或文件大小不符。"));
            checkedCommand("unzip", {"-q",release,"-d",stage}, 600000);
        }
        if (!QFileInfo(QDir(stage).absoluteFilePath(ghidraFolder + "/support/analyzeHeadless")).isFile())
            throw Error(QStringLiteral("找不到 Ghidra 的 support/analyzeHeadless。"));
        writeFile(stage + "/runtime.json", compact(QJsonObject{{"node_bin",QFileInfo(node).absolutePath()},
                  {"java_home",java},{"ghidra",ghidraFolder}}).toUtf8());
        auto env = reaEnvironment(stage);
        env.insert("npm_config_cache", temporary.filePath("npm-cache"));
        checkedCommand(npm, {"install","--prefix",stage+"/npm","--no-audit","--no-fund","--engine-strict","rea-agents@6.10.1"},
                       600000, env);
        checkedCommand(stage + rea, {"doctor","--provider","ghidra","--json"}, 180000, env);
        if (!QDir().rename(stage, runtime))
            throw Error(QStringLiteral("无法发布分析运行时。"));
    } else {
        checkedCommand(runtime + rea, {"doctor","--provider","ghidra","--json"}, 180000, reaEnvironment(runtime));
    }
    return {{"path",runtime},{"ready",true}};
}


} // namespace ExeHarbor
