#include "migrations.h"

namespace ExeHarbor {

namespace {

void ensureColumn(Database &db, const QString &table, const QString &column, const QString &definition)
{
    const auto columns = db.all("PRAGMA table_info(" + table + ")");
    for (const auto &item : columns)
        if (item.toObject()["name"].toString() == column)
            return;
    db.query("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition);
}

// Columns that older builds added on every open before user_version was managed.
void ensureLegacyColumns(Database &db)
{
    ensureColumn(db, "binaries", "md5", "TEXT");
    ensureColumn(db, "binaries", "ai_rules_revision", "INTEGER");
    ensureColumn(db, "verified_installations", "md5", "TEXT");
    ensureColumn(db, "verified_installations", "arch", "TEXT");
    ensureColumn(db, "verified_installations", "framework", "TEXT");
    ensureColumn(db, "verified_installations", "installer", "TEXT");
    ensureColumn(db, "verified_installations", "win_version", "TEXT");
    ensureColumn(db, "verified_installations", "recipe_json", "TEXT");
    ensureColumn(db, "verified_installations", "ai_rules_revision", "INTEGER");
    ensureColumn(db, "verified_installations", "analysis_json", "TEXT");
    ensureColumn(db, "verified_installations", "verified_entry", "TEXT");
    ensureColumn(db, "verified_installations", "profile_entry", "TEXT");
    ensureColumn(db, "verified_installations", "app_type", "TEXT");
    ensureColumn(db, "verified_installations", "has_main_window", "INTEGER");
    ensureColumn(db, "apps", "app_type", "TEXT");
    ensureColumn(db, "apps", "has_main_window", "INTEGER");
    db.query("CREATE INDEX IF NOT EXISTS idx_binaries_md5 ON binaries(md5)");
    db.query("CREATE INDEX IF NOT EXISTS idx_verified_md5 ON verified_installations(md5)");
    db.query("CREATE INDEX IF NOT EXISTS idx_verified_arch_fw ON verified_installations(arch, framework, installer)");
}

void createAttempts(Database &db)
{
    // Builds stamped user_version=3 before every legacy column existed; repair first.
    ensureLegacyColumns(db);
    // Enumerated text columns are validated in attempts.cpp instead of CHECK constraints,
    // so later builds can add values without rebuilding the table.
    db.query("CREATE TABLE IF NOT EXISTS attempts ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT,"
             "task_id TEXT NOT NULL DEFAULT '',"
             "source TEXT NOT NULL,"
             "sha256 TEXT NOT NULL,"
             "stage TEXT NOT NULL,"
             "attempt INTEGER NOT NULL DEFAULT 0,"
             "environment TEXT NOT NULL DEFAULT '',"
             "wine_version TEXT NOT NULL DEFAULT '',"
             "wine_runtime TEXT NOT NULL DEFAULT '',"
             "win_version TEXT NOT NULL DEFAULT '',"
             "arch TEXT NOT NULL DEFAULT '',"
             "installer TEXT NOT NULL DEFAULT '',"
             "framework TEXT NOT NULL DEFAULT '',"
             "recipe_json TEXT NOT NULL DEFAULT '{}',"
             "runtime_verbs_json TEXT NOT NULL DEFAULT '[]',"
             "snapshot_reused INTEGER NOT NULL DEFAULT 0,"
             "rules_version INTEGER NOT NULL DEFAULT 0,"
             "outcome TEXT NOT NULL,"
             "failure_code TEXT NOT NULL DEFAULT '',"
             "failure_category TEXT NOT NULL DEFAULT '',"
             "failure_owner TEXT NOT NULL DEFAULT '',"
             "taxonomy_revision INTEGER NOT NULL DEFAULT 0,"
             "evidence_json TEXT NOT NULL DEFAULT '{}',"
             "started_at REAL NOT NULL,"
             "finished_at REAL NOT NULL)");
    db.query("CREATE INDEX IF NOT EXISTS idx_attempts_sha ON attempts(sha256, started_at)");
    db.query("CREATE INDEX IF NOT EXISTS idx_attempts_failure ON attempts(failure_code, outcome)");
    db.query("CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id)");
}

void createInstallTasks(Database &db)
{
    // Phase 3.1/3.2: persisted state machine checkpoints for installation stage tracking and resume.
    db.query("CREATE TABLE IF NOT EXISTS install_tasks ("
             "task_id TEXT PRIMARY KEY,"
             "sha256 TEXT NOT NULL,"
             "source_exe TEXT NOT NULL DEFAULT '',"
             "appid TEXT NOT NULL DEFAULT '',"
             "status TEXT NOT NULL,"
             "current_stage TEXT NOT NULL DEFAULT '',"
             "last_completed_stage TEXT NOT NULL DEFAULT '',"
             "completed_stages_json TEXT NOT NULL DEFAULT '[]',"
             "state_json TEXT NOT NULL DEFAULT '{}',"
             "error_message TEXT NOT NULL DEFAULT '',"
             "rules_version INTEGER NOT NULL DEFAULT 0,"
             "created_at REAL NOT NULL,"
             "updated_at REAL NOT NULL)");
    db.query("CREATE INDEX IF NOT EXISTS idx_install_tasks_sha ON install_tasks(sha256, updated_at)");
    db.query("CREATE INDEX IF NOT EXISTS idx_install_tasks_status ON install_tasks(status, updated_at)");
}

void createWineSelfHealPatches(Database &db)
{
    db.query("CREATE TABLE IF NOT EXISTS wine_self_heal_patches ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT,"
             "task_id TEXT NOT NULL DEFAULT '',"
             "sha256 TEXT NOT NULL,"
             "app_name TEXT NOT NULL DEFAULT '',"
             "wine_version TEXT NOT NULL DEFAULT '',"
             "original_failure_code TEXT NOT NULL DEFAULT '',"
             "verified_target TEXT NOT NULL DEFAULT '',"
             "changed_files_json TEXT NOT NULL DEFAULT '[]',"
             "compiled_modules_json TEXT NOT NULL DEFAULT '[]',"
             "summary TEXT NOT NULL DEFAULT '',"
             "patch_path TEXT NOT NULL DEFAULT '',"
             "patch_sha256 TEXT NOT NULL DEFAULT '',"
             "diff_text TEXT NOT NULL DEFAULT '',"
             "runtime_overlay_dir TEXT NOT NULL DEFAULT '',"
             "created_at REAL NOT NULL)");
    db.query("CREATE INDEX IF NOT EXISTS idx_self_heal_patches_sha ON wine_self_heal_patches(sha256, created_at)");
    db.query("CREATE INDEX IF NOT EXISTS idx_self_heal_patches_task ON wine_self_heal_patches(task_id)");
    ensureColumn(db, "apps", "wine_runtime_override", "TEXT NOT NULL DEFAULT ''");
}

void addDebManagedAppColumns(Database &db)
{
    ensureColumn(db, "containers", "source_kind", "TEXT NOT NULL DEFAULT 'local'");
    ensureColumn(db, "containers", "deb_package", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "containers", "deb_manifest", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "apps", "source_kind", "TEXT NOT NULL DEFAULT 'local'");
    ensureColumn(db, "apps", "deb_package", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "apps", "deb_version", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "apps", "deb_manifest", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "apps", "deb_launcher", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "apps", "deb_icon", "TEXT NOT NULL DEFAULT ''");
    db.query("CREATE INDEX IF NOT EXISTS idx_apps_source_deb ON apps(source_kind, deb_package)");
    db.query("CREATE INDEX IF NOT EXISTS idx_containers_source_deb ON containers(source_kind, deb_package)");
}

}

const QVector<Migration> &managerMigrations()
{
    // Versions 1-2 were never stamped by any release; 3 matches the former ad-hoc stamp.
    static const QVector<Migration> steps{
        {3, QStringLiteral("legacy_columns"), ensureLegacyColumns},
        {4, QStringLiteral("attempts"), createAttempts},
        {5, QStringLiteral("install_tasks"), createInstallTasks},
        {6, QStringLiteral("plan_binary_lookup"), [](Database &db) {
            db.query("CREATE INDEX IF NOT EXISTS idx_plans_binary_id ON plans(binary_id,id)");
        }},
        {7, QStringLiteral("service_autostart"), [](Database &db) {
            ensureColumn(db, "apps", "autostart_with_container", "INTEGER NOT NULL DEFAULT 0");
        }},
        {8, QStringLiteral("wine_self_heal_patches"), createWineSelfHealPatches},
        {9, QStringLiteral("deb_managed_apps"), addDebManagedAppColumns},
        {10, QStringLiteral("app_launch_args"), [](Database &db) {
            ensureColumn(db, "apps", "launch_args", "TEXT NOT NULL DEFAULT ''");
        }},
    };
    return steps;
}

int managerSchemaVersion()
{
    return managerMigrations().isEmpty() ? 0 : managerMigrations().last().version;
}

int schemaVersion(Database &db)
{
    auto result = db.query("PRAGMA user_version");
    return result.next() ? result.value(0).toInt() : 0;
}

MigrationResult migrate(Database &db, const QVector<Migration> &migrations)
{
    int previous = 0;
    for (const auto &step : migrations) {
        if (step.version <= previous || !step.apply)
            throw Error(QStringLiteral("数据库迁移步骤的版本须严格递增。"));
        previous = step.version;
    }
    MigrationResult result;
    result.from = schemaVersion(db);
    result.to = result.from;
    if (result.from >= previous) {
        result.newerThanKnown = result.from > previous;
        return result;
    }

    db.query("BEGIN IMMEDIATE");
    try {
        // Another process may have migrated while this one waited for the write lock.
        int current = schemaVersion(db);
        result.from = current;
        if (current > previous)
            result.newerThanKnown = true;
        for (const auto &step : migrations) {
            if (step.version <= current)
                continue;
            step.apply(db);
            db.query(QStringLiteral("PRAGMA user_version = %1").arg(step.version));
            result.applied.append(step.name);
            current = step.version;
        }
        db.query("COMMIT");
        result.to = current;
    } catch (...) {
        try {
            db.query("ROLLBACK");
        } catch (const std::exception &) {
        }
        throw;
    }
    return result;
}

}
