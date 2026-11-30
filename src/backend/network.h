#pragma once

#include "common.h"
#include <QUrl>

namespace ExeHarbor {

struct HttpReply {
    int status = 0;
    QByteArray body;
    QHash<QByteArray, QByteArray> headers;
};

HttpReply http(const QUrl &url, const QByteArray &method, const QByteArray &body = {},
               const QHash<QByteArray, QByteArray> &headers = {}, int timeoutMs = 5000,
               qint64 maximum = 24 * 1024, QIODevice *destination = nullptr);

}
