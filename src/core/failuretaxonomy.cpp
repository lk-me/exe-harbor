#include "failuretaxonomy.h"

#include <QHash>
#include <QSet>

namespace ExeHarbor {

namespace {

struct TaxonomyCache {
    QJsonObject root;
    int revision = 0;
    QStringList ownerList;
    QSet<QString> ownerSet;
    QHash<QString, FailureInfo> byCode;
};

const TaxonomyCache &taxonomyCache()
{
    static const TaxonomyCache cache = [] {
        TaxonomyCache built;
        built.root = parseJson(readFile(":/exeharbor/failure-taxonomy.json")).toObject();
        built.revision = built.root.value(QStringLiteral("revision")).toInt();
        const auto ownersObj = built.root.value(QStringLiteral("owners")).toObject();
        built.ownerList = ownersObj.keys();
        built.ownerSet = QSet<QString>::fromList(built.ownerList);
        const auto codesObj = built.root.value(QStringLiteral("codes")).toObject();
        for (auto it = codesObj.begin(); it != codesObj.end(); ++it) {
            if (!it.value().isObject())
                continue;
            const auto obj = it.value().toObject();
            FailureInfo info;
            info.code = it.key();
            info.known = true;
            info.category = value(obj, "category").isEmpty() ? QStringLiteral("unclassified") : value(obj, "category");
            const auto owner = value(obj, "owner");
            info.owner = built.ownerSet.contains(owner) ? owner : QStringLiteral("unresolved");
            info.message = value(obj, "message");
            info.messageEn = value(obj, "message_en");
            info.retryable = obj.value(QStringLiteral("retryable")).toBool();
            built.byCode.insert(info.code, info);
        }
        return built;
    }();
    return cache;
}

} // namespace

QJsonObject failureTaxonomy()
{
    return taxonomyCache().root;
}

int failureTaxonomyRevision()
{
    return taxonomyCache().revision;
}

QStringList failureOwners()
{
    return taxonomyCache().ownerList;
}

FailureInfo failureInfo(const QString &code)
{
    if (!code.isEmpty()) {
        const auto &byCode = taxonomyCache().byCode;
        const auto found = byCode.constFind(code);
        if (found != byCode.constEnd())
            return found.value();
    }
    FailureInfo info;
    info.code = code;
    info.category = QStringLiteral("unclassified");
    info.owner = QStringLiteral("unresolved");
    return info;
}

}
