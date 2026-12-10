#pragma once
#include "common.h"

namespace ExeHarbor {
QJsonObject winMergeContract(const QString &digest);
bool winMergeProof(const QJsonObject &proof);
QJsonObject inspectWinMergePlugin(const QString &digest,const QProcessEnvironment &environment);
QJsonObject inspectNativeMessagingHost(const QString &digest,const QProcessEnvironment &environment);
QJsonObject nativeMessagingReceipt(const QString &digest);
bool nativeMessagingParseError(const QByteArray &response);
QJsonObject pluginHostEvidence(const QString &packageSha,const QString &moduleSha,const QString &arch,
                               const QString &hostExecutable,const QProcessEnvironment &environment);
}
