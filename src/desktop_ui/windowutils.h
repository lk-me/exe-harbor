#pragma once

#include <QCursor>
#include <QGuiApplication>
#include <QRect>
#include <QScreen>
#include <QWidget>

namespace ExeHarborGui {

inline QScreen *activeScreenFor(const QWidget *anchor = nullptr)
{
    if (anchor && anchor->isVisible()) {
        if (QScreen *s = QGuiApplication::screenAt(anchor->frameGeometry().center()))
            return s;
    }
    if (QScreen *s = QGuiApplication::screenAt(QCursor::pos()))
        return s;
    return QGuiApplication::primaryScreen();
}

inline void centerOnScreen(QWidget *window, const QWidget *anchor = nullptr)
{
    if (!window)
        return;
    QScreen *screen = activeScreenFor(anchor);
    if (!screen)
        return;
    const QRect avail = screen->availableGeometry();
    QRect geom = window->frameGeometry();
    if (geom.width() <= 0 || geom.height() <= 0)
        geom = QRect(QPoint(0, 0), window->sizeHint().expandedTo(window->size()));

    // Clamp window dimensions so it never exceeds the available screen area.
    const int targetW = qMin(geom.width(), qMax(320, avail.width() - 40));
    const int targetH = qMin(geom.height(), qMax(200, avail.height() - 40));
    if (targetW != geom.width() || targetH != geom.height())
        window->resize(targetW, targetH);

    QPoint topLeft;
    if (anchor && anchor->isVisible()) {
        topLeft = anchor->frameGeometry().center() - QPoint(targetW / 2, targetH / 2);
    } else {
        topLeft = avail.center() - QPoint(targetW / 2, targetH / 2);
    }
    topLeft.setX(qBound(avail.left(), topLeft.x(), qMax(avail.left(), avail.right() - targetW + 1)));
    topLeft.setY(qBound(avail.top(), topLeft.y(), qMax(avail.top(), avail.bottom() - targetH + 1)));
    window->move(topLeft);
}

inline bool isGeometryVisibleOnAnyScreen(const QRect &rect)
{
    if (!rect.isValid() || rect.width() < 200 || rect.height() < 150)
        return false;
    for (QScreen *screen : QGuiApplication::screens()) {
        if (screen->availableGeometry().intersects(rect.adjusted(24, 24, -24, -24)))
            return true;
    }
    return false;
}

} // namespace ExeHarborGui
