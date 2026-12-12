#include "installpipeline.h"

#include <QJsonDocument>

namespace ExeHarbor {

namespace {

QVariant safeText(const QString &value)
{
    return value.isNull() ? QStringLiteral("") : value;
}

bool hasInstallTasksTable(Database &db)
{
    return !db.one(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='install_tasks'")).isEmpty();
}

InstallCheckpoint checkpointFromRow(const QJsonObject &row)
{
    InstallCheckpoint cp;
    if (row.isEmpty())
        return cp;
    cp.taskId = value(row, "task_id");
    cp.sha256 = value(row, "sha256");
    cp.sourceExe = value(row, "source_exe");
    cp.appid = value(row, "appid");
    cp.status = value(row, "status");
    cp.currentStage = parseInstallStage(value(row, "current_stage"));
    cp.lastCompletedStage = parseInstallStage(value(row, "last_completed_stage"));
    const auto completedRaw = value(row, "completed_stages_json");
    if (!completedRaw.isEmpty()) {
        const auto doc = QJsonDocument::fromJson(completedRaw.toUtf8());
        if (doc.isArray())
            cp.completedStages = strings(doc.array());
    }
    const auto stateRaw = value(row, "state_json");
    if (!stateRaw.isEmpty()) {
        const auto doc = QJsonDocument::fromJson(stateRaw.toUtf8());
        if (doc.isObject())
            cp.state = doc.object();
    }
    cp.errorMessage = value(row, "error_message");
    cp.rulesVersion = row.value(QStringLiteral("rules_version")).toInt();
    cp.createdAt = row.value(QStringLiteral("created_at")).toDouble();
    cp.updatedAt = row.value(QStringLiteral("updated_at")).toDouble();
    return cp;
}

} // namespace

QString installStageName(InstallStage stage)
{
    switch (stage) {
    case InstallStage::None: return {};
    case InstallStage::Resolve: return QStringLiteral("resolve");
    case InstallStage::Plan: return QStringLiteral("plan");
    case InstallStage::Approve: return QStringLiteral("approve");
    case InstallStage::Trial: return QStringLiteral("trial");
    case InstallStage::Provision: return QStringLiteral("provision");
    case InstallStage::Formal: return QStringLiteral("formal");
    case InstallStage::Verify: return QStringLiteral("verify");
    case InstallStage::Register: return QStringLiteral("register");
    }
    return {};
}

InstallStage parseInstallStage(const QString &name)
{
    const auto lower = name.trimmed().toLower();
    if (lower == QStringLiteral("resolve")) return InstallStage::Resolve;
    if (lower == QStringLiteral("plan")) return InstallStage::Plan;
    if (lower == QStringLiteral("approve")) return InstallStage::Approve;
    if (lower == QStringLiteral("trial")) return InstallStage::Trial;
    if (lower == QStringLiteral("provision")) return InstallStage::Provision;
    if (lower == QStringLiteral("formal")) return InstallStage::Formal;
    if (lower == QStringLiteral("verify")) return InstallStage::Verify;
    if (lower == QStringLiteral("register")) return InstallStage::Register;
    return InstallStage::None;
}

QStringList allInstallStageNames()
{
    return {
        QStringLiteral("resolve"),
        QStringLiteral("plan"),
        QStringLiteral("approve"),
        QStringLiteral("trial"),
        QStringLiteral("provision"),
        QStringLiteral("formal"),
        QStringLiteral("verify"),
        QStringLiteral("register")
    };
}

int installStageOrder(InstallStage stage)
{
    return static_cast<int>(stage);
}

ResumeDecision computeResumeStage(const InstallCheckpoint &checkpoint,
                                  const ResumeValidation &v)
{
    if (!checkpoint.isValid())
        return {false, true, InstallStage::Resolve, QStringLiteral("任务检查点无效或不存在。")};
    if (checkpoint.status == QStringLiteral("completed"))
        return {false, true, InstallStage::Resolve, QStringLiteral("该安装任务已完成，无需续跑。")};
    if (!isSha(v.currentFileSha) || checkpoint.sha256 != v.currentFileSha)
        return {false, true, InstallStage::Resolve, QStringLiteral("安装文件 SHA-256 与检查点不一致，无法续跑。")};

    // R6: Prevent cross-origin resume (e.g., CLI picking up an AI task stream checkpoint).
    const QString cpOrigin = value(checkpoint.state, "origin").isEmpty()
        ? QStringLiteral("cli") : value(checkpoint.state, "origin");
    if (!v.expectedOrigin.isEmpty() && cpOrigin != v.expectedOrigin) {
        return {false, true, InstallStage::Resolve,
                QStringLiteral("检查点来源（%1）与当前安装模式（%2）不匹配，禁止跨流程续跑。")
                    .arg(cpOrigin, v.expectedOrigin)};
    }

    if (checkpoint.lastCompletedStage == InstallStage::Register)
        return {false, true, InstallStage::Resolve, QStringLiteral("该安装任务已完成登记。")};
    if (checkpoint.lastCompletedStage == InstallStage::None)
        return {false, false, InstallStage::Resolve, QStringLiteral("检查点尚未完成任何阶段，从头执行。")};

    // R4: Validate rules version, Wine version, and full options fingerprint.
    if (v.currentRulesVersion > 0 && checkpoint.rulesVersion > 0
            && checkpoint.rulesVersion != v.currentRulesVersion) {
        return {true, false, InstallStage::Plan,
                QStringLiteral("规则版本已从 v%1 变更为 v%2，回退至 plan 从头规划。")
                    .arg(checkpoint.rulesVersion).arg(v.currentRulesVersion)};
    }
    const QString savedWine = value(checkpoint.state, "wine_version");
    if (!v.currentWineVersion.isEmpty() && !savedWine.isEmpty() && savedWine != v.currentWineVersion) {
        return {true, false, InstallStage::Plan,
                QStringLiteral("Wine 运行时已变更（%1 → %2），回退至 plan 从头执行。")
                    .arg(savedWine, v.currentWineVersion)};
    }
    const QString savedOptsFp = value(checkpoint.state, "options_fingerprint");
    if (!v.expectedOptionsFingerprint.isEmpty()
            && (savedOptsFp.isEmpty() || savedOptsFp != v.expectedOptionsFingerprint)) {
        return {true, false, InstallStage::Plan,
                QStringLiteral("安装选项（验收要求/依赖/运行模式）与检查点不一致，回退至 plan 重新规划。")};
    }

    // R2: Verify plan hash against initial confirmed plan.
    const QString savedPlanHash = !value(checkpoint.state, "initial_plan_hash").isEmpty()
        ? value(checkpoint.state, "initial_plan_hash")
        : value(checkpoint.state, "hash_plan");
    if (!v.expectedPlanHash.isEmpty() && !savedPlanHash.isEmpty() && savedPlanHash != v.expectedPlanHash) {
        if (v.explicitTaskResume) {
            return {false, true, InstallStage::Plan,
                    QStringLiteral("当前确认的安装计划与检查点计划哈希不一致，请去掉 --resume 重新安装。")};
        }
        return {true, false, InstallStage::Plan,
                QStringLiteral("当前安装计划已变更，回退至 plan 重新执行。")};
    }

    // R7: Reject/downgrade if persisted prefix escapes managed containers root.
    const QString savedPrefix = value(checkpoint.state, "prefix");
    if (!savedPrefix.isEmpty() && !v.prefixInsideManagedRoot) {
        return {true, false, InstallStage::Plan,
                QStringLiteral("检查点记录的容器路径越界或包含非法符号链接，回退至 plan 重新规划。")};
    }

    const bool rolledBack = checkpoint.state.value(QStringLiteral("rolled_back")).toBool();
    const bool safePrefix = !rolledBack && v.prefixInsideManagedRoot && v.prefixHealthy;
    const bool safeEntry = safePrefix && v.entryInsidePrefix && v.entryExistsWithMatchingSha;
    const bool needsVerifyBaseline = checkpoint.state.value(QStringLiteral("requires_verify_baseline")).toBool();

    InstallStage stage = InstallStage::Resolve;
    QString reason;

    switch (checkpoint.lastCompletedStage) {
    case InstallStage::Verify:
        if (safeEntry) {
            stage = InstallStage::Register;
            reason = QStringLiteral("从 verify 检查点恢复，跳过安装与验收直接进入 register。");
        } else if (safePrefix) {
            stage = InstallStage::Formal;
            reason = QStringLiteral("入口文件已缺失或校验失败，回退至 formal 重新执行安装器。");
        } else {
            stage = InstallStage::Provision;
            reason = QStringLiteral("容器状态已变更，回退至 provision 重建容器。");
        }
        break;

    case InstallStage::Formal:
        if (safeEntry && !needsVerifyBaseline) {
            stage = InstallStage::Verify;
            reason = QStringLiteral("从 formal 检查点恢复，复用已安装入口进入 verify。");
        } else if (safePrefix) {
            stage = InstallStage::Formal;
            reason = needsVerifyBaseline
                ? QStringLiteral("当前验收需要安装前快照基线，回退至 formal 重新执行安装器。")
                : QStringLiteral("容器健康但入口缺失或校验失败，从 formal 重新执行安装器。");
        } else {
            stage = InstallStage::Provision;
            reason = QStringLiteral("容器状态已变更，回退至 provision。");
        }
        break;

    case InstallStage::Provision:
        if (safePrefix) {
            stage = InstallStage::Formal;
            reason = QStringLiteral("从 provision 检查点恢复，复用已初始化容器进入 formal。");
        } else {
            stage = InstallStage::Provision;
            reason = QStringLiteral("容器未就绪或已回滚，从 provision 恢复。");
        }
        break;

    case InstallStage::Trial:
        stage = InstallStage::Provision;
        reason = QStringLiteral("从 trial 检查点恢复，跳过重复试装直接进入 provision。");
        break;

    case InstallStage::Approve:
        stage = InstallStage::Trial;
        reason = QStringLiteral("从 approve 检查点恢复，进入 trial。");
        break;

    case InstallStage::Plan:
        stage = InstallStage::Approve;
        reason = QStringLiteral("从 plan 检查点恢复，进入 approve。");
        break;

    case InstallStage::Resolve:
        stage = InstallStage::Plan;
        reason = QStringLiteral("从 resolve 检查点恢复，进入 plan。");
        break;

    case InstallStage::None:
    case InstallStage::Register:
        return {false, false, InstallStage::Resolve, QStringLiteral("检查点尚未完成任何阶段，从头执行。")};
    }

    // R3: Never skip Trial if current request requires preinstall but checkpoint has no matching trial proof!
    if (v.requiresTrial && installStageOrder(stage) > installStageOrder(InstallStage::Trial)) {
        const bool trialPerformed = checkpoint.state.value(QStringLiteral("trial_performed")).toBool();
        const QString savedTrialSig = value(checkpoint.state, "trial_env_sig");
        if (!trialPerformed || (!v.currentTrialEnvSig.isEmpty() && savedTrialSig != v.currentTrialEnvSig)) {
            stage = InstallStage::Trial;
            reason = QStringLiteral("检查点未记录与当前环境匹配的隔离试装，回退至 trial 重新试装。");
        }
    }

    return {true, false, stage, reason};
}

ResumeDecision computeResumeStage(const InstallCheckpoint &checkpoint,
                                  const QString &currentFileSha,
                                  bool prefixHealthy,
                                  bool entryExistsWithMatchingSha)
{
    ResumeValidation v;
    v.currentFileSha = currentFileSha;
    v.expectedOrigin = value(checkpoint.state, "origin").isEmpty()
        ? QStringLiteral("cli") : value(checkpoint.state, "origin");
    v.expectedOptionsFingerprint = value(checkpoint.state, "options_fingerprint");
    v.currentWineVersion = value(checkpoint.state, "wine_version");
    v.currentRulesVersion = checkpoint.rulesVersion > 0 ? checkpoint.rulesVersion : RulesVersion;
    v.prefixInsideManagedRoot = true;
    v.prefixHealthy = prefixHealthy;
    v.entryInsidePrefix = true;
    v.entryExistsWithMatchingSha = entryExistsWithMatchingSha;
    return computeResumeStage(checkpoint, v);
}

void saveInstallCheckpoint(Database &db, const InstallCheckpoint &checkpoint)
{
    if (!checkpoint.isValid())
        throw Error(QStringLiteral("安装任务检查点缺少有效的 task_id 或 sha256。"));
    const QStringList validStatuses{
        QStringLiteral("running"), QStringLiteral("interrupted"),
        QStringLiteral("failed"), QStringLiteral("cancelled"), QStringLiteral("completed")
    };
    if (!validStatuses.contains(checkpoint.status))
        throw Error(QStringLiteral("安装任务检查点状态无效。"));

    const double created = checkpoint.createdAt > 0 ? checkpoint.createdAt : now();
    const double updated = checkpoint.updatedAt >= created ? checkpoint.updatedAt : now();
    db.query(
        "INSERT INTO install_tasks(task_id,sha256,source_exe,appid,status,current_stage,last_completed_stage,"
        "completed_stages_json,state_json,error_message,rules_version,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(task_id) DO UPDATE SET "
        "appid=excluded.appid,status=excluded.status,current_stage=excluded.current_stage,"
        "last_completed_stage=excluded.last_completed_stage,completed_stages_json=excluded.completed_stages_json,"
        "state_json=excluded.state_json,error_message=excluded.error_message,"
        "rules_version=excluded.rules_version,updated_at=excluded.updated_at",
        {checkpoint.taskId, checkpoint.sha256, safeText(checkpoint.sourceExe), safeText(checkpoint.appid),
         checkpoint.status, safeText(installStageName(checkpoint.currentStage)),
         safeText(installStageName(checkpoint.lastCompletedStage)),
         compact(jsonArray(checkpoint.completedStages)), compact(checkpoint.state),
         safeText(checkpoint.errorMessage), checkpoint.rulesVersion, created, updated});
}

void saveInstallCheckpointQuietly(Database *db, const InstallCheckpoint &checkpoint) noexcept
{
    if (!db || !checkpoint.isValid())
        return;
    try {
        saveInstallCheckpoint(*db, checkpoint);
    } catch (...) {
    }
}

InstallCheckpoint loadInstallCheckpoint(Database &db, const QString &taskId)
{
    if (taskId.isEmpty() || !hasInstallTasksTable(db))
        return {};
    const auto row = db.one(QStringLiteral("SELECT * FROM install_tasks WHERE task_id=?"), {taskId});
    return checkpointFromRow(row);
}

InstallCheckpoint findResumableCheckpoint(Database &db, const QString &sha256, const QString &origin)
{
    if (!isSha(sha256) || !hasInstallTasksTable(db))
        return {};
    const auto rows = db.all(
        QStringLiteral("SELECT * FROM install_tasks WHERE sha256=? "
                       "AND status IN ('interrupted','failed','cancelled','running') "
                       "AND last_completed_stage<>'' "
                       "ORDER BY updated_at DESC, rowid DESC LIMIT 20"),
        {sha256});
    for (const auto &item : rows) {
        const auto cp = checkpointFromRow(item.toObject());
        const QString cpOrigin = value(cp.state, "origin").isEmpty()
            ? QStringLiteral("cli") : value(cp.state, "origin");
        if (origin.isEmpty() || cpOrigin == origin)
            return cp;
    }
    return {};
}

int pruneInstallTasks(Database &db, int keepTotal, int keepCompletedPerSha)
{
    if (!hasInstallTasksTable(db))
        return 0;
    keepTotal = qMax(0, keepTotal);
    keepCompletedPerSha = qMax(0, keepCompletedPerSha);

    int deleted = 0;
    // 1. Prune excess completed rows per sha256
    const auto shas = db.all(
        QStringLiteral("SELECT DISTINCT sha256 FROM install_tasks WHERE status='completed'"));
    for (const auto &item : shas) {
        const QString sha = value(item.toObject(), "sha256");
        const auto rows = db.all(
            QStringLiteral("SELECT task_id FROM install_tasks WHERE sha256=? AND status='completed' "
                           "ORDER BY updated_at DESC, rowid DESC"),
            {sha});
        for (int i = keepCompletedPerSha; i < rows.size(); ++i) {
            db.query(QStringLiteral("DELETE FROM install_tasks WHERE task_id=?"),
                     {value(rows.at(i).toObject(), "task_id")});
            ++deleted;
        }
    }

    // 2. Cap total non-running rows to keepTotal
    const auto allTerminal = db.all(
        QStringLiteral("SELECT task_id FROM install_tasks WHERE status IN ('completed','failed','cancelled','interrupted') "
                       "ORDER BY updated_at DESC, rowid DESC"));
    for (int i = keepTotal; i < allTerminal.size(); ++i) {
        db.query(QStringLiteral("DELETE FROM install_tasks WHERE task_id=?"),
                 {value(allTerminal.at(i).toObject(), "task_id")});
        ++deleted;
    }
    return deleted;
}

int pruneInstallTasksQuietly(Database *db, int keepTotal, int keepCompletedPerSha) noexcept
{
    if (!db)
        return 0;
    try {
        return pruneInstallTasks(*db, keepTotal, keepCompletedPerSha);
    } catch (...) {
        return 0;
    }
}

QJsonArray listInstallTasks(Database &db, const QString &statusFilter, int limit)
{
    if (!hasInstallTasksTable(db))
        return {};
    QString sql = QStringLiteral(
        "SELECT task_id,sha256,source_exe,appid,status,current_stage,last_completed_stage,"
        "completed_stages_json,error_message,rules_version,created_at,updated_at "
        "FROM install_tasks");
    QVariantList args;
    if (!statusFilter.isEmpty()) {
        sql += QStringLiteral(" WHERE status=?");
        args.append(statusFilter);
    }
    sql += QStringLiteral(" ORDER BY updated_at DESC, rowid DESC");
    if (limit > 0) {
        sql += QStringLiteral(" LIMIT ?");
        args.append(limit);
    }
    const auto rows = db.all(sql, args);
    QJsonArray result;
    for (const auto &item : rows) {
        auto row = item.toObject();
        const auto completed = value(row, "completed_stages_json");
        row.remove(QStringLiteral("completed_stages_json"));
        const auto doc = QJsonDocument::fromJson(completed.toUtf8());
        row.insert(QStringLiteral("completed_stages"), doc.isArray() ? doc.array() : QJsonArray{});
        result.append(row);
    }
    return result;
}

} // namespace ExeHarbor
