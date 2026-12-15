#pragma once

#include "common.h"

#include <QStringList>
#include <QVector>
#include <functional>

namespace ExeHarbor {

// One ordered schema step. Versions are stored in SQLite's PRAGMA user_version.
// Rules (see docs/09-架构演进计划.md):
//   * never edit or renumber a released migration; append a new one;
//   * keep steps additive (new tables, columns, indexes) so older builds can
//     still open a newer database;
//   * steps must be idempotent, because a database stamped by an older build
//     can lack objects that a later build expects.
struct Migration {
    int version = 0;
    QString name;
    std::function<void(Database &)> apply;
};

struct MigrationResult {
    int from = 0;
    int to = 0;
    QStringList applied;
    bool newerThanKnown = false;
};

const QVector<Migration> &managerMigrations();
int managerSchemaVersion();
int schemaVersion(Database &db);

// Applies every step above the current user_version inside one
// BEGIN IMMEDIATE transaction. Any failure rolls back all steps and the
// version stamp, then rethrows. A database newer than the known steps is left
// untouched (newerThanKnown=true) and never stamped down.
MigrationResult migrate(Database &db, const QVector<Migration> &migrations);

}
