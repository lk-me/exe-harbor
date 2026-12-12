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
                                  const QString &currentFileSha,
                                  bool prefixHealthy,
                                  bool entryExistsWithMatchingSha)
{
    if (!checkpoint.isValid())
        return {false, InstallStage::Resolve, QStringLiteral("任务检查点无效或不存在。")};
    if (checkpoint.status == QStringLiteral("completed"))
        return {false, InstallStage::Resolve, QStringLiteral("该安装任务已完成，无需续跑。")};
    if (!isSha(currentFileSha) || checkpoint.sha256 != currentFileSha)
        return {false, InstallStage::Resolve, QStringLiteral("安装文件 SHA-256 与检查点不一致，无法续跑。")};

    const bool rolledBack = checkpoint.state.value(QStringLiteral("rolled_back")).toBool();

    switch (checkpoint.lastCompletedStage) {
    case InstallStage::Register:
        return {false, InstallStage::Resolve, QStringLiteral("该安装任务已完成登记。")};

    case InstallStage::Verify:
        if (!rolledBack && prefixHealthy && entryExistsWithMatchingSha)
            return {true, InstallStage::Register, QStringLiteral("从 verify 检查点恢复，跳过安装与验收直接进入 register。")};
        if (!rolledBack && prefixHealthy)
            return {true, InstallStage::Formal, QStringLiteral("入口文件已缺失，回退至 formal 重新执行安装器。")};
        return {true, InstallStage::Provision, QStringLiteral("容器状态已变更，回退至 provision 重建容器。")};

    case InstallStage::Formal:
        if (!rolledBack && prefixHealthy && entryExistsWithMatchingSha)
            return {true, InstallStage::Verify, QStringLiteral("从 formal 检查点恢复，复用已安装入口进入 verify。")};
        if (!rolledBack && prefixHealthy)
            return {true, InstallStage::Formal, QStringLiteral("容器健康但入口缺失，从 formal 重新执行安装器。")};
        return {true, InstallStage::Provision, QStringLiteral("容器状态已变更，回退至 provision。")};

    case InstallStage::Provision:
        if (!rolledBack && prefixHealthy)
            return {true, InstallStage::Formal, QStringLiteral("从 provision 检查点恢复，复用已初始化容器进入 formal。")};
        return {true, InstallStage::Provision, QStringLiteral("容器未就绪或已回滚，跳过试装从 provision 恢复。")};

    case InstallStage::Trial:
        return {true, InstallStage::Provision, QStringLiteral("从 trial 检查点恢复，跳过重复试装直接进入 provision。")};

    case InstallStage::Approve:
        return {true, InstallStage::Trial, QStringLiteral("从 approve 检查点恢复，进入 trial。")};

    case InstallStage::Plan:
        return {true, InstallStage::Approve, QStringLiteral("从 plan 检查点恢复，进入 approve。")};

    case InstallStage::Resolve:
        return {true, InstallStage::Plan, QStringLiteral("从 resolve 检查点恢复，进入 plan。")};

    case InstallStage::None:
        break;
    }
    return {false, InstallStage::Resolve, QStringLiteral("检查点尚未完成任何阶段，从头执行。")};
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

InstallCheckpoint findResumableCheckpoint(Database &db, const QString &sha256)
{
    if (!isSha(sha256) || !hasInstallTasksTable(db))
        return {};
    const auto row = db.one(
        QStringLiteral("SELECT * FROM install_tasks WHERE sha256=? "
                       "AND status IN ('interrupted','failed','cancelled','running') "
                       "AND last_completed_stage<>'' "
                       "ORDER BY updated_at DESC, rowid DESC LIMIT 1"),
        {sha256});
    return checkpointFromRow(row);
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
