#pragma once

#include "common.h"

namespace ExeHarbor {

struct FailureInfo {
    QString code;
    QString category;
    QString owner;
    QString message;
    bool retryable = false;
    bool known = false;
};

// Registry loaded from :/exeharbor/failure-taxonomy.json.
QJsonObject failureTaxonomy();
int failureTaxonomyRevision();
QStringList failureOwners();
// Unknown or empty codes return category "unclassified", owner "unresolved", known=false.
FailureInfo failureInfo(const QString &code);

}
