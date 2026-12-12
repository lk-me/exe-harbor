#include "failuretaxonomy.h"

namespace ExeHarbor {

QJsonObject failureTaxonomy()
{
    static const auto taxonomy = parseJson(readFile(":/exeharbor/failure-taxonomy.json")).toObject();
    return taxonomy;
}

int failureTaxonomyRevision()
{
    return failureTaxonomy()["revision"].toInt();
}

QStringList failureOwners()
{
    return failureTaxonomy()["owners"].toObject().keys();
}

FailureInfo failureInfo(const QString &code)
{
    FailureInfo info;
    info.code = code;
    info.category = QStringLiteral("unclassified");
    info.owner = QStringLiteral("unresolved");
    if (code.isEmpty())
        return info;
    // Copy before indexing: operator[] on a temporary QJsonObject yields a dangling QJsonValueRef.
    const auto codes = failureTaxonomy().value(QStringLiteral("codes")).toObject();
    const auto entry = codes.value(code);
    if (!entry.isObject())
        return info;
    const auto object = entry.toObject();
    info.known = true;
    if (!value(object, "category").isEmpty())
        info.category = value(object, "category");
    if (failureOwners().contains(value(object, "owner")))
        info.owner = value(object, "owner");
    info.message = value(object, "message");
    info.retryable = object["retryable"].toBool();
    return info;
}

}
