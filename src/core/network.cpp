#include "network.h"

#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>

namespace ExeHarbor {

HttpReply http(const QUrl &url, const QByteArray &method, const QByteArray &body,
               const QHash<QByteArray, QByteArray> &headers, int timeoutMs,
               qint64 maximum, QIODevice *destination)
{
    taskCancellationPoint();
    QNetworkAccessManager manager;
    manager.setProxy(QNetworkProxy::NoProxy);
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setRawHeader("Accept", "application/json");
    for (auto it = headers.cbegin(); it != headers.cend(); ++it)
        request.setRawHeader(it.key(), it.value());

    auto *reply = manager.sendCustomRequest(request, method, body);
    reply->setReadBufferSize(64 * 1024);
    QEventLoop eventLoop;
    QTimer timer;
    QTimer cancellation;
    timer.setSingleShot(true);
    HttpReply result;
    qint64 received = 0;
    bool invalid = false;
    const auto drain = [&] {
        const auto chunk = reply->readAll();
        received += chunk.size();
        if (received > maximum || (destination && destination->write(chunk) != chunk.size())) {
            invalid = true;
            if (reply->isRunning())
                reply->abort();
        } else if (!destination) {
            result.body.append(chunk);
        }
    };
    QObject::connect(reply, &QNetworkReply::readyRead, &eventLoop, drain);
    QObject::connect(reply, &QNetworkReply::finished, &eventLoop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, reply, &QNetworkReply::abort);
    if (taskCancellationEnabled()) {
        QObject::connect(&cancellation,&QTimer::timeout,reply,[reply] {
            if (taskCancellationRequested()) reply->abort();
        });
        cancellation.start(100);
    }
    timer.start(timeoutMs);
    if (!reply->isFinished())
        eventLoop.exec();
    taskCancellationPoint();
    drain();
    result.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    for (const auto &header : reply->rawHeaderPairs())
        result.headers.insert(header.first.toLower(), header.second);
    if (invalid || !timer.isActive() || !result.status ||
            (result.status < 400 && reply->error() != QNetworkReply::NoError))
        throw Error(QStringLiteral("无法连接远程分析服务或读取有效响应。"));
    return result;
}

}
