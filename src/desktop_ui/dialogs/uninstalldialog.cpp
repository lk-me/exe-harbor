#include "uninstalldialog.h"
#include "i18n.h"
#include "theme.h"
#include "windowutils.h"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QPixmap>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

using ExeHarborGui::bi;

QString jval(const QJsonObject &obj, const char *key)
{
    return obj.value(QLatin1String(key)).toString();
}

} // namespace

UninstallDialog::UninstallDialog(const QJsonObject &app, QWidget *parent)
    : QDialog(parent)
{
    const QString name = jval(app, "name").isEmpty() ? jval(app, "appid") : jval(app, "name");
    const QString winVer = jval(app, "win_version");
    const QString arch = jval(app, "arch");
    const QString envLabel = winVer.isEmpty() ? QString() : (winVer + QLatin1Char('-') + arch);
    const bool hasContainer = !jval(app, "container_path").isEmpty();
    const bool canPurge = app.value(QStringLiteral("can_purge")).toBool();
    const bool hasComponents = app.value(QStringLiteral("container_has_components")).toBool();
    const QJsonArray siblings = app.value(QStringLiteral("container_siblings")).toArray();
    const bool isDebApp = jval(app, "source_kind") == QLatin1String("deb");
    const QString debPkg = jval(app, "deb_package");
    const QString debVer = jval(app, "deb_version");

    setWindowTitle(bi("确认卸载 · %1", "Confirm Uninstall · %1").arg(name));
    setMinimumSize(460, 270);
    resize(520, 340);
    ExeHarborGui::centerOnScreen(this, parent);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(20, 18, 20, 18);
    root->setSpacing(14);

    // Header row
    auto *header = new QHBoxLayout;
    header->setSpacing(12);
    auto *iconLbl = new QLabel(this);
    iconLbl->setFixedSize(44, 44);
    const QString iconPath = jval(app, "icon");
    QPixmap pix(!iconPath.isEmpty() && QFileInfo(iconPath).isFile() ? iconPath : QStringLiteral(":/exeharbor/exeharbor.png"));
    if (!pix.isNull())
        iconLbl->setPixmap(pix.scaled(42, 42, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    header->addWidget(iconLbl);

    auto *titleCol = new QVBoxLayout;
    titleCol->setSpacing(3);
    auto *title = new QLabel(bi("卸载 %1？", "Uninstall %1?").arg(name), this);
    title->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 700; color: #1D1D1F;"));
    title->setWordWrap(true);
    auto *sub = new QLabel(
        isDebApp
            ? bi("将通过系统包管理器卸载 DEB 包 %1（版本 %2）并移除对应的桌面快捷方式与记录。",
                 "This will uninstall system DEB package %1 (version %2) via dpkg and remove its desktop shortcuts and records.")
                  .arg(debPkg, debVer.isEmpty() ? QStringLiteral("—") : debVer)
            : bi("将移除此应用的程序文件、桌面快捷方式与应用图标。",
                 "This will remove the application files, desktop shortcut, and application icon."),
        this);
    ExeHarborTheme::setRole(sub, "muted");
    sub->setWordWrap(true);
    titleCol->addWidget(title);
    titleCol->addWidget(sub);
    header->addLayout(titleCol, 1);
    root->addLayout(header);

    // Wine container explanation card inside responsive scroll area
    QWidget *scrollContent = nullptr;
    QVBoxLayout *scrollLayout = nullptr;
    auto *scroll = ExeHarborGui::createTransparentScrollArea(
        this, &scrollContent, &scrollLayout, QStringLiteral("uninstallScrollArea"), 10);
    root->addWidget(scroll, 1);

    auto *card = new QFrame(scrollContent);
    card->setObjectName(QStringLiteral("card"));
    auto *cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(14, 12, 14, 12);
    cardLayout->setSpacing(8);

    auto *whatIsContainer = new QLabel(bi(
        "什么是 Wine 容器？\n"
        "Wine 容器相当于该应用运行的独立 Windows C 盘与注册表环境（包含字体、运行库与应用数据）。",
        "What is a Wine container?\n"
        "A Wine container acts as a dedicated Windows C: drive and registry environment (fonts, runtimes, and app data)."),
        card);
    whatIsContainer->setWordWrap(true);
    whatIsContainer->setStyleSheet(QStringLiteral("font-size: 12px; color: #48484A;"));
    cardLayout->addWidget(whatIsContainer);

    purgeCheck = new QCheckBox(
        isDebApp
            ? bi("同时彻底清除 DEB 容器数据与配置（dpkg --purge 并清理用户容器）",
                 "Also purge DEB container data and configuration (dpkg --purge and clean user container)")
            : (envLabel.isEmpty()
                   ? bi("同时彻底删除所属 Wine 容器及其中的全部数据",
                        "Also permanently delete its Wine container and all data inside")
                   : bi("同时彻底删除所属 Wine 容器（%1）及其中的全部数据",
                        "Also permanently delete its Wine container (%1) and all data inside").arg(envLabel)),
        card);
    purgeCheck->setEnabled(canPurge);
    purgeCheck->setChecked(false);
    cardLayout->addWidget(purgeCheck);

    reason = new QLabel(card);
    reason->setWordWrap(true);
    if (isDebApp) {
        if (!siblings.isEmpty()) {
            QStringList names;
            for (int i = 0; i < siblings.size() && i < 4; ++i)
                names.append(siblings.at(i).toString());
            QString listText = names.join(bi("、", ", "));
            if (siblings.size() > 4)
                listText += bi(" 等", ", etc.");
            reason->setText(bi(
                "系统 DEB 多应用包（%1）：卸载将移除整个 DEB 包（同时移除同包内另外 %2 个应用：%3）。不勾选则仅执行 dpkg --remove 保留容器数据；勾选后将执行 dpkg --purge 并彻底清除容器数据。",
                "System DEB multi-app package (%1): uninstalling removes the whole DEB package (including %2 sibling app(s): %3). Leave unchecked for dpkg --remove (keep container data), or check for dpkg --purge.")
                .arg(debPkg).arg(siblings.size()).arg(listText));
            reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #B86500;"));
        } else {
            reason->setText(bi(
                "系统 DEB 纳管应用（%1 · %2）：不勾选则执行 dpkg --remove 保留容器数据；勾选后将执行 dpkg --purge 并彻底清理容器数据。",
                "System DEB managed app (%1 · %2): leave unchecked for dpkg --remove (keep container data), or check for dpkg --purge to delete all container data.")
                .arg(debPkg, debVer.isEmpty() ? QStringLiteral("—") : debVer));
            reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #1F8A3D;"));
        }
    } else if (canPurge) {
        reason->setText(bi(
            "可勾选：该容器目前仅包含这 1 个应用。勾选后可彻底删除整个容器目录以释放磁盘空间；不勾选则保留容器以便后续复用。",
            "Optional: this container currently holds only this application. Check to delete the entire prefix and reclaim disk space, or leave unchecked to keep it for reuse."));
        reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #1F8A3D;"));
    } else if (!hasContainer) {
        reason->setText(bi(
            "不可勾选：原 Wine 容器目录已不存在或路径已失效。本次卸载将直接清理此失效应用记录与残留快捷方式。",
            "Unavailable: the original Wine container directory no longer exists. Uninstalling will clean up the stale record and shortcut."));
        reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #B86500;"));
    } else if (!siblings.isEmpty()) {
        QStringList names;
        for (int i = 0; i < siblings.size() && i < 4; ++i)
            names.append(siblings.at(i).toString());
        QString listText = names.join(bi("、", ", "));
        if (siblings.size() > 4)
            listText += bi(" 等", ", etc.");
        reason->setText(bi(
            "不可勾选：当前 Wine 容器正与另外 %1 个应用共用（%2）。为防止误删其他软件的数据，本次将保留容器；若需删除该容器，请先卸载同容器的其他应用。",
            "Unavailable: this Wine container is shared with %1 other app(s) (%2). The container will be kept to protect their data; uninstall sibling apps first to delete it.")
            .arg(siblings.size()).arg(listText));
        reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #6E6E73;"));
    } else if (hasComponents) {
        reason->setText(bi(
            "不可勾选：当前 Wine 容器内仍有已登记的共享组件，本次卸载将保留容器，仅移除此应用。",
            "Unavailable: this Wine container still holds registered shared components. The container will be preserved."));
        reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #6E6E73;"));
    } else {
        reason->setText(bi(
            "不可勾选：当前容器暂不支持随此应用一并删除，卸载仅移除此应用本身。",
            "Unavailable: this container cannot be deleted alongside this app; only the application itself will be removed."));
        reason->setStyleSheet(QStringLiteral("font-size: 12px; color: #6E6E73;"));
    }
    cardLayout->addWidget(reason);
    scrollLayout->addWidget(card);
    scrollLayout->addStretch(1);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    ExeHarborGui::localizeButtonBox(buttons);
    auto *cancelBtn = buttons->button(QDialogButtonBox::Cancel);
    cancelBtn->setDefault(true);
    confirmBtn = buttons->addButton(bi("确认卸载", "Uninstall"), QDialogButtonBox::AcceptRole);
    ExeHarborTheme::setRole(confirmBtn, "destructive");
    root->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(confirmBtn, &QPushButton::clicked, this, &QDialog::accept);
}

bool UninstallDialog::purgeContainer() const
{
    return purgeCheck && purgeCheck->isEnabled() && purgeCheck->isChecked();
}
