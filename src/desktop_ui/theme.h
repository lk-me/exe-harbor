#pragma once

#include <QApplication>
#include <QFont>
#include <QPalette>
#include <QStyle>
#include <QStyleFactory>
#include <QWidget>

namespace ExeHarborTheme {

inline void setRole(QWidget *widget, const char *role)
{
    if (!widget)
        return;
    widget->setProperty("role", QString::fromLatin1(role));
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

inline void setState(QWidget *widget, const char *state)
{
    if (!widget)
        return;
    widget->setProperty("state", QString::fromLatin1(state));
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

inline QString styleSheet()
{
    return QStringLiteral(R"QSS(
/* ===== ExeHarbor Apple / macOS Inspired Light Design System ===== */
* {
    outline: 0;
}

QMainWindow, QDialog {
    background-color: #F5F5F7;
    color: #1D1D1F;
}

QDialogButtonBox {
    dialogbuttonbox-buttons-have-icons: 0;
}

QWidget#centralContainer {
    background-color: #F5F5F7;
}

/* Sidebar */
QWidget#macSidebar {
    background-color: #ECECF0;
    border-right: 1px solid #DFDFE5;
}

QLabel#brandTitle {
    font-size: 16px;
    font-weight: 700;
    color: #1D1D1F;
}

QLabel#brandSub {
    font-size: 11px;
    color: #6E6E73;
}

QLabel#sidebarSection {
    font-size: 11px;
    font-weight: 600;
    color: #86868B;
    padding: 8px 10px 4px 10px;
}

QPushButton[role="sidebar"] {
    text-align: left;
    padding: 8px 12px;
    border: none;
    border-radius: 8px;
    background-color: transparent;
    color: #2C2C2E;
    font-size: 13px;
    font-weight: 500;
}

QPushButton[role="sidebar"]:hover {
    background-color: #E2E2E8;
}

QPushButton[role="sidebar"]:checked,
QPushButton[role="sidebar"][state="active"] {
    background-color: #DCEBFF;
    color: #0066D6;
    font-weight: 600;
}

QPushButton[role="sidebarTool"] {
    text-align: left;
    padding: 7px 12px;
    border: none;
    border-radius: 8px;
    background-color: transparent;
    color: #48484A;
    font-size: 12px;
    font-weight: 500;
}

QPushButton[role="sidebarTool"]:hover {
    background-color: #E2E2E8;
    color: #1D1D1F;
}

QPushButton[role="sidebarTool"]:disabled {
    color: #AEAEB2;
}

/* Header & Cards */
QWidget#contentArea {
    background-color: #F5F5F7;
}

QLabel#pageTitle {
    font-size: 21px;
    font-weight: 700;
    color: #1D1D1F;
}

QLabel#pageSubtitle {
    font-size: 12px;
    color: #6E6E73;
}

QFrame#card, QWidget#card {
    background-color: #FFFFFF;
    border: 1px solid #E5E5EA;
    border-radius: 12px;
}

QFrame#dropZoneCard {
    background-color: #FFFFFF;
    border: 1.5px dashed #C7C7CC;
    border-radius: 16px;
}

QFrame#actionStrip {
    background-color: #FFFFFF;
    border: 1px solid #E5E5EA;
    border-radius: 10px;
}

QFrame#actionStrip QPushButton {
    padding: 5px 9px;
    font-size: 12px;
    border-radius: 7px;
    min-height: 18px;
}

QFrame#actionStrip QPushButton:checked {
    background-color: #EBF4FF;
    color: #0062CC;
    border: 1px solid #80BDFF;
    font-weight: 600;
}

QFrame#actionStrip QPushButton:checked:hover {
    background-color: #DCEBFF;
    border-color: #5CA8FF;
}

QFrame[role="toolbarDivider"] {
    background-color: #E5E5EA;
    border: none;
    max-width: 1px;
    min-width: 1px;
}

/* Menu Bar & Menus */
QMenuBar {
    background-color: #F5F5F7;
    border-bottom: 1px solid #E5E5EA;
    color: #1D1D1F;
    padding: 2px 6px;
}

QMenuBar::item {
    background: transparent;
    padding: 5px 10px;
    border-radius: 6px;
}

QMenuBar::item:selected {
    background-color: #E5E5EA;
}

QMenu {
    background-color: #FFFFFF;
    border: 1px solid #D8D8DF;
    border-radius: 10px;
    padding: 5px;
    color: #1D1D1F;
}

QMenu::item {
    padding: 6px 24px 6px 14px;
    border-radius: 6px;
}

QMenu::item:selected {
    background-color: #007AFF;
    color: #FFFFFF;
}

QMenu::item:disabled {
    color: #AEAEB2;
}

QMenu::separator {
    height: 1px;
    background-color: #E5E5EA;
    margin: 4px 8px;
}

/* Buttons */
QPushButton {
    background-color: #FFFFFF;
    color: #1D1D1F;
    border: 1px solid #D1D1D6;
    border-radius: 8px;
    padding: 6px 14px;
    font-size: 13px;
    font-weight: 500;
    min-height: 20px;
}

QPushButton:hover {
    background-color: #F9F9FB;
    border-color: #B8B8C0;
}

QPushButton:pressed {
    background-color: #EBEBF0;
}

QPushButton:disabled {
    background-color: #F2F2F7;
    color: #AEAEB2;
    border-color: #E5E5EA;
}

QPushButton[role="primary"] {
    background-color: #007AFF;
    color: #FFFFFF;
    border: 1px solid #0071EB;
    font-weight: 600;
}

QPushButton[role="primary"]:hover {
    background-color: #0066D6;
    border-color: #005EC4;
}

QPushButton[role="primary"]:pressed {
    background-color: #0051B5;
}

QPushButton[role="primary"]:disabled {
    background-color: #A6D0FF;
    border-color: #A6D0FF;
    color: #FFFFFF;
}

QPushButton[role="destructive"] {
    background-color: #FFF2F1;
    color: #D92B20;
    border: 1px solid #FFCDC9;
    font-weight: 500;
}

QPushButton[role="destructive"]:hover {
    background-color: #FFE4E1;
    border-color: #FFACA5;
}

QPushButton[role="destructive"]:disabled {
    background-color: #F2F2F7;
    color: #AEAEB2;
    border-color: #E5E5EA;
}

QPushButton[role="ghost"] {
    background-color: transparent;
    border: none;
    color: #007AFF;
    padding: 4px 8px;
    font-weight: 500;
}

QPushButton[role="ghost"]:hover {
    background-color: #EBF4FF;
    border-radius: 6px;
}

/* Inputs & Combos */
QLineEdit {
    background-color: #FFFFFF;
    color: #1D1D1F;
    border: 1px solid #C7C7CC;
    border-radius: 8px;
    padding: 4px 10px;
    min-height: 22px;
    selection-background-color: #007AFF;
    selection-color: #FFFFFF;
}

QPlainTextEdit, QTextEdit {
    background-color: #FFFFFF;
    color: #1D1D1F;
    border: 1px solid #D2D2D7;
    border-radius: 8px;
    padding: 6px 10px;
    selection-background-color: #007AFF;
    selection-color: #FFFFFF;
}

QLineEdit:focus {
    border: 2px solid #007AFF;
    padding: 3px 9px;
}

QPlainTextEdit:focus, QTextEdit:focus {
    border: 2px solid #007AFF;
    padding: 5px 9px;
}

QLineEdit:disabled, QPlainTextEdit:disabled {
    background-color: #F2F2F7;
    color: #8E8E93;
}

QLineEdit[role="search"] {
    background-color: #FFFFFF;
    border: 1px solid #D8D8DF;
    border-radius: 16px;
    padding: 5px 14px;
    font-size: 13px;
}

QLineEdit[role="search"]:focus {
    border: 2px solid #007AFF;
    padding: 4px 13px;
}

QComboBox {
    background-color: #FFFFFF;
    color: #1D1D1F;
    border: 1px solid #D2D2D7;
    border-radius: 8px;
    padding: 5px 28px 5px 10px;
    min-height: 20px;
}

QComboBox:hover {
    border-color: #B0B0B8;
}

QComboBox:focus {
    border: 2px solid #007AFF;
    padding: 4px 27px 4px 9px;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #FFFFFF;
    border: 1px solid #D8D8DF;
    border-radius: 8px;
    padding: 4px;
    selection-background-color: #007AFF;
    selection-color: #FFFFFF;
}

/* CheckBoxes */
QCheckBox {
    spacing: 8px;
    color: #1D1D1F;
    font-size: 13px;
    min-height: 22px;
}

QCheckBox:disabled {
    color: #8E8E93;
}

QCheckBox::indicator {
    width: 17px;
    height: 17px;
    border-radius: 5px;
    border: 1.5px solid #C7C7CC;
    background-color: #FFFFFF;
}

QCheckBox::indicator:hover {
    border-color: #007AFF;
}

QCheckBox::indicator:checked {
    background-color: #007AFF;
    border-color: #007AFF;
    image: url(:/exeharbor/check-white.png);
}

QCheckBox::indicator:checked:disabled {
    background-color: #A6D0FF;
    border-color: #A6D0FF;
    image: url(:/exeharbor/check-white.png);
}

/* GroupBox Cards */
QGroupBox {
    background-color: #FFFFFF;
    border: 1px solid #E5E5EA;
    border-radius: 12px;
    margin-top: 22px;
    padding: 14px 14px 12px 14px;
    font-weight: 600;
    color: #1D1D1F;
}

QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    top: 2px;
    padding: 0 4px;
    color: #1D1D1F;
    font-size: 13px;
    font-weight: 600;
}

/* Tables & Lists */
QTableWidget, QListWidget {
    background-color: #FFFFFF;
    alternate-background-color: #FAFAFC;
    border: 1px solid #E5E5EA;
    border-radius: 12px;
    gridline-color: #F0F0F5;
    selection-background-color: #E6F1FF;
    selection-color: #1D1D1F;
    color: #1D1D1F;
}

QTableWidget::item {
    padding: 8px 10px;
    border-bottom: 1px solid #F2F2F7;
}

QTableWidget::item:selected, QListWidget::item:selected {
    background-color: #E6F1FF;
    color: #0055B8;
}

QTableWidget::item:hover, QListWidget::item:hover {
    background-color: #F4F8FF;
}

QListWidget::item {
    padding: 7px 10px;
    border-radius: 6px;
}

QHeaderView::section {
    background-color: #FAFAFC;
    color: #6E6E73;
    border: none;
    border-bottom: 1px solid #E5E5EA;
    padding: 8px 10px;
    font-size: 12px;
    font-weight: 600;
    text-align: left;
}

/* Progress Bar (Apple Pill Style) */
QProgressBar {
    background-color: #E5E5EA;
    border: none;
    border-radius: 5px;
    min-height: 10px;
    max-height: 10px;
    text-align: center;
}

QProgressBar::chunk {
    border-radius: 5px;
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0A84FF, stop:1 #32ADE6);
}

QProgressBar[state="success"]::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #34C759, stop:1 #30D158);
}

QProgressBar[state="error"]::chunk {
    background-color: #FF3B30;
}

QProgressBar[state="paused"]::chunk {
    background-color: #FF9500;
}

/* Status Bar */
QStatusBar {
    background-color: #F5F5F7;
    border-top: 1px solid #E5E5EA;
    color: #6E6E73;
    font-size: 12px;
    padding: 2px 10px;
}

QStatusBar::item {
    border: none;
}

/* ScrollAreas & Scrollbars (macOS Minimalist) */
QScrollArea[role="transparentScroll"],
QScrollArea[role="transparentScroll"] > QWidget > QWidget {
    background: transparent;
    border: none;
}

QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 4px 2px 4px 2px;
}

QScrollBar::handle:vertical {
    background-color: #C7C7CC;
    border-radius: 4px;
    min-height: 28px;
}

QScrollBar::handle:vertical:hover {
    background-color: #A2A2AA;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
    height: 0px;
}

QScrollBar:horizontal {
    background: transparent;
    height: 8px;
    margin: 2px 4px 2px 4px;
}

QScrollBar::handle:horizontal {
    background-color: #C7C7CC;
    border-radius: 4px;
    min-width: 28px;
}

QScrollBar::handle:horizontal:hover {
    background-color: #A2A2AA;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    width: 0px;
}

/* Badges & Pills */
QLabel[role="badge-info"] {
    background-color: #E8F3FF;
    color: #0066D6;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}

QLabel[role="badge-success"] {
    background-color: #EAF9EE;
    color: #1F8A3D;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}

QLabel[role="badge-warning"] {
    background-color: #FFF4E5;
    color: #B86500;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}

QLabel[role="badge-error"] {
    background-color: #FFECEB;
    color: #C9241B;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
}

QLabel[role="muted"] {
    color: #6E6E73;
    font-size: 12px;
}
)QSS");
}

inline void apply(QApplication &app)
{
    if (QStyle *fusion = QStyleFactory::create(QStringLiteral("Fusion")))
        app.setStyle(fusion);

    QFont font = app.font();
    font.setFamily(QStringLiteral("Noto Sans CJK SC"));
    if (font.pointSize() <= 0 || font.pointSize() < 10)
        font.setPointSize(10);
    app.setFont(font);

    QPalette pal = app.palette();
    pal.setColor(QPalette::Window, QColor(QStringLiteral("#F5F5F7")));
    pal.setColor(QPalette::WindowText, QColor(QStringLiteral("#1D1D1F")));
    pal.setColor(QPalette::Base, QColor(QStringLiteral("#FFFFFF")));
    pal.setColor(QPalette::AlternateBase, QColor(QStringLiteral("#FAFAFC")));
    pal.setColor(QPalette::Text, QColor(QStringLiteral("#1D1D1F")));
    pal.setColor(QPalette::Button, QColor(QStringLiteral("#FFFFFF")));
    pal.setColor(QPalette::ButtonText, QColor(QStringLiteral("#1D1D1F")));
    pal.setColor(QPalette::Highlight, QColor(QStringLiteral("#007AFF")));
    pal.setColor(QPalette::HighlightedText, QColor(QStringLiteral("#FFFFFF")));
    app.setPalette(pal);

    app.setStyleSheet(styleSheet());
}

} // namespace ExeHarborTheme
