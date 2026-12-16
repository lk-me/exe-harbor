#pragma once

#include "theme.h"

#include <QAbstractScrollArea>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QCursor>
#include <QEvent>
#include <QFrame>
#include <QGuiApplication>
#include <QRect>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QVBoxLayout>
#include <QWheelEvent>
#include <QWidget>

namespace ExeHarborGui {

// Prevents unfocused QComboBox / QSpinBox widgets inside a QScrollArea from
// hijacking mouse wheel events, and chains wheel events from nested text/list
// viewports to the outer QScrollArea once the inner scrollbar reaches its limit.
class WheelScrollGuard final : public QObject
{
public:
    explicit WheelScrollGuard(QObject *parent = nullptr)
        : QObject(parent)
    {}

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (event->type() == QEvent::Wheel) {
            if (auto *widget = qobject_cast<QWidget *>(watched)) {
                if (qobject_cast<QComboBox *>(widget) || qobject_cast<QAbstractSpinBox *>(widget)) {
                    if (!widget->hasFocus()) {
                        event->ignore();
                        return true;
                    }
                } else if (auto *innerArea = qobject_cast<QAbstractScrollArea *>(widget->parentWidget())) {
                    if (auto *vbar = innerArea->verticalScrollBar()) {
                        const int dy = static_cast<QWheelEvent *>(event)->angleDelta().y();
                        const bool atBoundary = (vbar->maximum() <= vbar->minimum())
                            || (dy > 0 && vbar->value() <= vbar->minimum())
                            || (dy < 0 && vbar->value() >= vbar->maximum());
                        if (atBoundary) {
                            event->ignore();
                            return true;
                        }
                    }
                }
            }
        }
        return QObject::eventFilter(watched, event);
    }
};

inline void protectWheelInScrollArea(QWidget *container)
{
    if (!container)
        return;
    auto *guard = new WheelScrollGuard(container);
    for (auto *combo : container->findChildren<QComboBox *>()) {
        combo->setFocusPolicy(Qt::StrongFocus);
        combo->installEventFilter(guard);
    }
    for (auto *spin : container->findChildren<QAbstractSpinBox *>()) {
        spin->setFocusPolicy(Qt::StrongFocus);
        spin->installEventFilter(guard);
    }
    for (auto *inner : container->findChildren<QAbstractScrollArea *>()) {
        if (inner->viewport())
            inner->viewport()->installEventFilter(guard);
    }
}

inline QScrollArea *createTransparentScrollArea(QWidget *parent,
                                                QWidget **contentOut,
                                                QVBoxLayout **layoutOut,
                                                const QString &objectName = {},
                                                int spacing = 10,
                                                const QMargins &margins = QMargins(0, 0, 4, 0))
{
    if (contentOut)
        *contentOut = nullptr;
    if (layoutOut)
        *layoutOut = nullptr;
    auto *scroll = new QScrollArea(parent);
    if (!objectName.isEmpty())
        scroll->setObjectName(objectName);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    scroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    scroll->viewport()->setAutoFillBackground(false);
    ExeHarborTheme::setRole(scroll, "transparentScroll");

    auto *content = new QWidget(scroll);
    content->setAutoFillBackground(false);
    auto *layout = new QVBoxLayout(content);
    layout->setContentsMargins(margins);
    layout->setSpacing(spacing);
    scroll->setWidget(content);

    if (contentOut)
        *contentOut = content;
    if (layoutOut)
        *layoutOut = layout;
    return scroll;
}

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
