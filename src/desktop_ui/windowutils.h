#pragma once

#include "theme.h"

#include <QAbstractScrollArea>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QCursor>
#include <QEvent>
#include <QFrame>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QLineEdit>
#include <QRect>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QVBoxLayout>
#include <QWheelEvent>
#include <QWidget>

namespace ExeHarborGui {

inline bool containsLineBreak(const QString &text)
{
    for (const QChar ch : text) {
        if (ch == QLatin1Char('\r') || ch == QLatin1Char('\n')
                || ch == QChar::LineSeparator || ch == QChar::ParagraphSeparator)
            return true;
    }
    return false;
}

inline QString sanitizeSingleLineText(const QString &text, bool replaceWithSpace = false,
                                      int origCursor = -1, int *adjustedCursor = nullptr)
{
    if (!containsLineBreak(text)) {
        if (adjustedCursor)
            *adjustedCursor = origCursor;
        return text;
    }
    QString out;
    out.reserve(text.size());
    int newCursor = origCursor < 0 ? 0 : -1;
    for (int i = 0; i < text.size(); ++i) {
        if (origCursor >= 0 && i == origCursor)
            newCursor = out.size();
        const QChar ch = text.at(i);
        if (ch == QLatin1Char('\r') || ch == QLatin1Char('\n')
                || ch == QChar::LineSeparator || ch == QChar::ParagraphSeparator) {
            if (replaceWithSpace) {
                if (ch == QLatin1Char('\r') && i + 1 < text.size() && text.at(i + 1) == QLatin1Char('\n')) {
                    ++i;
                    if (origCursor >= 0 && i == origCursor)
                        newCursor = out.size();
                }
                if (!out.isEmpty() && out.back() != QLatin1Char(' '))
                    out.append(QLatin1Char(' '));
            }
            continue;
        }
        out.append(ch);
    }
    if (adjustedCursor)
        *adjustedCursor = newCursor >= 0 ? newCursor : out.size();
    return out;
}

// Ensures QLineEdit strictly stays single-line: ignores Return/Enter keys and strips
// line breaks from pasted/dropped/programmatically inserted text without breaking layout.
class SingleLineInputGuard final : public QObject
{
public:
    explicit SingleLineInputGuard(QObject *parent = nullptr)
        : QObject(parent)
    {}

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (event->type() == QEvent::KeyPress) {
            const auto *keyEvent = static_cast<const QKeyEvent *>(event);
            if (keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter) {
                event->accept();
                return true;
            }
        }
        return QObject::eventFilter(watched, event);
    }
};

inline void enforceSingleLineInput(QLineEdit *edit, bool replaceWithSpace = false)
{
    if (!edit || edit->property("_exeharbor_single_line_guarded").toBool())
        return;
    edit->setProperty("_exeharbor_single_line_guarded", true);
    auto *guard = new SingleLineInputGuard(edit);
    edit->installEventFilter(guard);
    QObject::connect(edit, &QLineEdit::textChanged, edit, [edit, replaceWithSpace](const QString &text) {
        if (!containsLineBreak(text))
            return;
        int adjusted = edit->cursorPosition();
        const QString cleaned = sanitizeSingleLineText(text, replaceWithSpace, edit->cursorPosition(), &adjusted);
        if (cleaned == text)
            return;
        edit->setText(cleaned);
        edit->setCursorPosition(qBound(0, adjusted, cleaned.size()));
    });
}

inline void enforceSingleLineInputs(QWidget *container, bool replaceWithSpace = false)
{
    if (!container)
        return;
    for (auto *edit : container->findChildren<QLineEdit *>()) {
        if (qobject_cast<QAbstractSpinBox *>(edit->parentWidget()))
            continue;
        enforceSingleLineInput(edit, replaceWithSpace);
    }
}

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
    enforceSingleLineInputs(container);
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
