#include "packagedialog.h"
#include "i18n.h"
#include "theme.h"
#include "windowutils.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>

namespace {

using ExeHarborGui::bi;

QString jstr(const QJsonObject &obj, const char *key)
{
    return obj.value(QLatin1String(key)).toString();
}

bool validDebPkg(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^[a-z0-9][a-z0-9+.-]{1,63}$"));
    return re.match(name).hasMatch();
}

bool validDebVer(const QString &ver)
{
    static const QRegularExpression re(QStringLiteral("^[0-9][0-9A-Za-z.+~:-]{0,47}$"));
    return re.match(ver).hasMatch();
}

constexpr const char *kDefaultReleaseDir = "/opt/exeharbor-apps";

bool validContainerReleaseDir(const QString &raw, QString *errorOut = nullptr)
{
    if (errorOut)
        errorOut->clear();
    auto fail = [&](const QString &msg) {
        if (errorOut)
            *errorOut = msg;
        return false;
    };
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()
            || trimmed == QString::fromLatin1(kDefaultReleaseDir)
            || trimmed == QStringLiteral("$HOME/.local/share/exeharbor-packaged")
            || trimmed == QStringLiteral("${HOME}/.local/share/exeharbor-packaged")
            || trimmed == QStringLiteral("~/.local/share/exeharbor-packaged")
            || trimmed == QStringLiteral("${XDG_DATA_HOME:-$HOME/.local/share}/exeharbor-packaged")) {
        return true;
    }
    if (trimmed.size() > 240)
        return fail(bi("容器释放路径过长（最多 240 个字符）。",
                       "Container release path is too long (maximum 240 characters)."));

    bool homeBased = false;
    QString body;
    if (trimmed == QStringLiteral("~")
            || trimmed == QStringLiteral("$HOME")
            || trimmed == QStringLiteral("${HOME}")) {
        homeBased = true;
    } else if (trimmed.startsWith(QStringLiteral("~/"))) {
        homeBased = true;
        body = trimmed.mid(2);
    } else if (trimmed.startsWith(QStringLiteral("$HOME/"))) {
        homeBased = true;
        body = trimmed.mid(6);
    } else if (trimmed.startsWith(QStringLiteral("${HOME}/"))) {
        homeBased = true;
        body = trimmed.mid(8);
    } else if (trimmed.startsWith(QLatin1Char('/'))) {
        homeBased = false;
        body = trimmed;
    } else {
        return fail(bi("容器释放路径必须是绝对路径（如 /opt/exeharbor-apps、/data/wine-apps），或以 $HOME/、~/ 开头。",
                       "Container release path must be an absolute path (e.g. /opt/exeharbor-apps, /data/wine-apps) or start with $HOME/ or ~/."));
    }

    static const QString forbiddenChars = QStringLiteral("`$;|&<>\"'\\*?[]{}()!~#");
    for (const QChar ch : body) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7f || forbiddenChars.contains(ch))
            return fail(bi("容器释放路径包含不允许的特殊字符或控制字符。",
                           "Container release path contains forbidden special or control characters."));
    }

    const QStringList segments = body.split(QLatin1Char('/'), QString::SkipEmptyParts);
    for (const QString &seg : segments) {
        if (seg == QStringLiteral(".") || seg == QStringLiteral(".."))
            return fail(bi("容器释放路径不能包含 . 或 .. 相对跳转段。",
                           "Container release path cannot contain '.' or '..' traversal segments."));
        if (seg.startsWith(QLatin1Char('-')))
            return fail(bi("容器释放路径中的目录名不能以 '-' 开头。",
                           "Directory names in the container release path cannot start with '-'."));
    }

    if (homeBased)
        return true;

    if (segments.isEmpty())
        return fail(bi("容器释放路径不能直接设置为根目录 /。",
                       "Container release path cannot be the root directory '/'."));

    static const QSet<QString> forbiddenTop{
        QStringLiteral("bin"), QStringLiteral("sbin"), QStringLiteral("usr"),
        QStringLiteral("lib"), QStringLiteral("lib32"), QStringLiteral("lib64"), QStringLiteral("libx32"),
        QStringLiteral("etc"), QStringLiteral("proc"), QStringLiteral("sys"), QStringLiteral("dev"),
        QStringLiteral("boot"), QStringLiteral("run"), QStringLiteral("root")
    };
    if (forbiddenTop.contains(segments.first().toLower()))
        return fail(bi("容器释放路径不能位于系统关键目录（/%1）下。",
                       "Container release path cannot be under system directory /%1.").arg(segments.first()));

    return true;
}

QString expandBrowseStartDir(const QString &configured)
{
    const QString home = QDir::homePath();
    QString s = configured.trimmed();
    if (s.isEmpty() || s == QStringLiteral("$HOME") || s == QStringLiteral("${HOME}") || s == QStringLiteral("~"))
        return home;
    if (s.startsWith(QStringLiteral("$HOME/")))
        s = home + s.mid(5);
    else if (s.startsWith(QStringLiteral("${HOME}/")))
        s = home + s.mid(7);
    else if (s.startsWith(QStringLiteral("~/")))
        s = home + s.mid(1);
    if (QFileInfo(s).isDir())
        return s;
    const QString parent = QFileInfo(s).absolutePath();
    return QFileInfo(parent).isDir() ? parent : QStringLiteral("/opt");
}

QString portableReleasePath(const QString &pickedDir)
{
    const QString clean = QDir::cleanPath(pickedDir);
    const QString home = QDir::cleanPath(QDir::homePath());
    if (clean == home)
        return QStringLiteral("$HOME");
    if (clean.startsWith(home + QLatin1Char('/')))
        return QStringLiteral("$HOME/") + clean.mid(home.size() + 1);
    return clean;
}

} // namespace

PackageDebDialog::PackageDebDialog(const QJsonArray &installedApps,
                                   const QStringList &preselectedAppIds,
                                   QString backendExecutable,
                                   QWidget *parent)
    : QDialog(parent), backend(std::move(backendExecutable))
{
    setWindowTitle(bi("打包应用为独立 DEB 安装包", "Package Applications as Standalone DEB"));
    setMinimumSize(800, 520);
    resize(940, 700);
    ExeHarborGui::centerOnScreen(this, parent);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(18, 16, 18, 16);
    root->setSpacing(12);

    auto *topTip = new QLabel(bi(
        "选择一个或多个已安装 Windows 应用：仅打包所选应用目录与对应的 Wine 运行时（自动裁剪共享容器中其他无关应用），"
        "DEB 控制信息默认从 PE 版本资源与 Wine 注册表读取，可在下方自由修改。",
        "Select one or more installed Windows applications: only the chosen application directories and matching Wine runtime are packaged "
        "(unrelated sibling apps in shared prefixes are pruned automatically). Debian control fields are pre-filled from PE version info and the Wine registry."),
        this);
    ExeHarborTheme::setRole(topTip, "muted");
    topTip->setWordWrap(true);
    root->addWidget(topTip);

    auto *split = new QHBoxLayout;
    root->addLayout(split, 1);

    // Left: checkable app selection list (supports single & multiple selection)
    auto *leftBox = new QGroupBox(bi("1. 选择要打包的应用（支持单选 / 多选）",
                                     "1. Select Applications to Package (Single / Multi)"), this);
    auto *leftLayout = new QVBoxLayout(leftBox);
    auto *selBtns = new QHBoxLayout;
    selectAllBtn = new QPushButton(bi("全选", "Select All"), leftBox);
    clearAllBtn = new QPushButton(bi("清空", "Clear"), leftBox);
    selectionSummary = new QLabel(leftBox);
    selBtns->addWidget(selectAllBtn);
    selBtns->addWidget(clearAllBtn);
    selBtns->addStretch();
    selBtns->addWidget(selectionSummary);
    leftLayout->addLayout(selBtns);

    appList = new QListWidget(leftBox);
    appList->setAccessibleName(bi("待打包应用列表", "Applications to package"));
    QSet<QString> preSet;
    for (const QString &id : preselectedAppIds)
        preSet.insert(id);
    for (const QJsonValue &val : installedApps) {
        const QJsonObject app = val.toObject();
        const QString id = jstr(app, "appid");
        const QString name = jstr(app, "name");
        const QString winVer = jstr(app, "win_version");
        const QString arch = jstr(app, "arch");
        const QString label = QStringLiteral("%1  [%2-%3]").arg(name, winVer.isEmpty() ? QStringLiteral("win") : winVer, arch);
        auto *item = new QListWidgetItem(label, appList);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setData(Qt::UserRole, id);
        item->setToolTip(QStringLiteral("%1\n%2").arg(id, jstr(app, "entry")));
        const QString iconPath = jstr(app, "icon");
        if (!iconPath.isEmpty() && QFileInfo(iconPath).isFile())
            item->setIcon(QIcon(iconPath));
        const bool checked = preSet.contains(id) || (preSet.isEmpty() && appList->count() == 1);
        item->setCheckState(checked ? Qt::Checked : Qt::Unchecked);
    }
    leftLayout->addWidget(appList, 1);
    split->addWidget(leftBox, 2);

    // Right: editable DEBIAN/control metadata form
    auto *rightBox = new QGroupBox(bi("2. DEB 包信息（DEBIAN/control）",
                                      "2. Package Metadata (DEBIAN/control)"), this);
    auto *rightLayout = new QVBoxLayout(rightBox);

    auto *srcRow = new QHBoxLayout;
    metadataSource = new QLabel(bi("默认元数据：等待读取…", "Default metadata: loading…"), rightBox);
    metadataSource->setWordWrap(true);
    reloadMetaBtn = new QPushButton(bi("重新读取 PE/注册表", "Reload PE / Registry"), rightBox);
    srcRow->addWidget(metadataSource, 1);
    srcRow->addWidget(reloadMetaBtn);
    rightLayout->addLayout(srcRow);

    QWidget *formHost = nullptr;
    QVBoxLayout *formHostLayout = nullptr;
    auto *formScroll = ExeHarborGui::createTransparentScrollArea(
        rightBox, &formHost, &formHostLayout, QStringLiteral("packageFormScrollArea"), 6, QMargins(0, 4, 6, 4));
    rightLayout->addWidget(formScroll, 1);

    auto *form = new QFormLayout;
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setRowWrapPolicy(QFormLayout::DontWrapRows);
    form->setVerticalSpacing(8);
    form->setHorizontalSpacing(10);
    packageEdit = new QLineEdit(formHost);
    packageEdit->setPlaceholderText(bi("例如 7-zip（小写字母、数字和 + . -）",
                                       "e.g. 7-zip (lowercase letters, digits, + . -)"));
    form->addRow(bi("包名 (Package) *", "Package *"), packageEdit);

    versionEdit = new QLineEdit(formHost);
    versionEdit->setPlaceholderText(bi("例如 24.09 或 1.0.0", "e.g. 24.09 or 1.0.0"));
    form->addRow(bi("版本号 (Version) *", "Version *"), versionEdit);

    publisherEdit = new QLineEdit(formHost);
    publisherEdit->setPlaceholderText(bi("发行商 / 公司名称（如 Igor Pavlov）",
                                         "Publisher / Company (e.g. Igor Pavlov)"));
    form->addRow(bi("发行商 (Publisher) *", "Publisher *"), publisherEdit);

    emailEdit = new QLineEdit(formHost);
    emailEdit->setPlaceholderText(QStringLiteral("packager@exeharbor.local"));
    form->addRow(bi("维护者邮箱 (Email)", "Maintainer Email"), emailEdit);

    auto *archSecRow = new QHBoxLayout;
    archCombo = new QComboBox(formHost);
    archCombo->addItems({QStringLiteral("amd64"), QStringLiteral("arm64"), QStringLiteral("loongarch64"), QStringLiteral("loong64"), QStringLiteral("i386"), QStringLiteral("all")});
    sectionCombo = new QComboBox(formHost);
    sectionCombo->setEditable(true);
    sectionCombo->addItems({QStringLiteral("utils"), QStringLiteral("editors"), QStringLiteral("net"),
                            QStringLiteral("office"), QStringLiteral("graphics"), QStringLiteral("sound"),
                            QStringLiteral("video"), QStringLiteral("devel"), QStringLiteral("games"), QStringLiteral("misc")});
    archSecRow->addWidget(new QLabel(bi("架构:", "Arch:"), formHost));
    archSecRow->addWidget(archCombo);
    archSecRow->addSpacing(12);
    archSecRow->addWidget(new QLabel(bi("分类:", "Section:"), formHost));
    archSecRow->addWidget(sectionCombo, 1);
    form->addRow(bi("架构 / 分类", "Arch / Section"), archSecRow);

    homepageEdit = new QLineEdit(formHost);
    homepageEdit->setPlaceholderText(bi("可选，如 https://www.7-zip.org/", "Optional, e.g. https://www.7-zip.org/"));
    form->addRow(bi("主页 (Homepage)", "Homepage"), homepageEdit);

    summaryEdit = new QLineEdit(formHost);
    summaryEdit->setPlaceholderText(bi("软件一句话简介", "One-line summary"));
    form->addRow(bi("简介 (Summary) *", "Summary *"), summaryEdit);

    descriptionEdit = new QPlainTextEdit(formHost);
    descriptionEdit->setMinimumHeight(72);
    descriptionEdit->setMaximumHeight(96);
    descriptionEdit->setPlaceholderText(bi("详细说明（多行）", "Detailed description (multi-line)"));
    form->addRow(bi("描述 (Description)", "Description"), descriptionEdit);

    includeWineCheck = new QCheckBox(bi("同时打包对应的 Wine 运行时（独立运行，目标机无需另装 Wine）",
                                        "Bundle matching Wine runtime (self-contained; target host needs no Wine)"),
                                     formHost);
    includeWineCheck->setChecked(true);
    form->addRow(QString(), includeWineCheck);

    auto *releaseRow = new QHBoxLayout;
    releaseDirCombo = new QComboBox(formHost);
    releaseDirCombo->setEditable(true);
    releaseDirCombo->setInsertPolicy(QComboBox::NoInsert);
    releaseDirCombo->addItems({
        QString::fromLatin1(kDefaultReleaseDir),
        QStringLiteral("/opt/exeharbor-containers"),
        QStringLiteral("$HOME/.local/share/exeharbor-packaged"),
        QStringLiteral("$HOME/ExeHarborApps"),
    });
    if (auto *edit = releaseDirCombo->lineEdit()) {
        edit->setPlaceholderText(bi("安装与容器释放根目录，默认 /opt/exeharbor-apps",
                                    "Install & container release base directory, default /opt/exeharbor-apps"));
        edit->setAccessibleName(bi("容器释放路径", "Container release path"));
    }
    const QString savedRelease = QSettings().value(
        QStringLiteral("packager/release_dir_v2"),
        QString::fromLatin1(kDefaultReleaseDir)).toString().trimmed();
    releaseDirCombo->setCurrentText(savedRelease.isEmpty() ? QString::fromLatin1(kDefaultReleaseDir) : savedRelease);
    releaseDirCombo->setToolTip(bi(
        "默认在 /opt/exeharbor-apps/<包名> 下安装并释放运行容器（<此路径>/<包名>/containers/<容器标识>），保证默认路径与实际释放路径一致。\n"
        "也可自定义绝对路径（如 /opt/my-apps、/data/wine-apps）或用户目录（$HOME/...）。",
        "By default, packages install and release runtime containers under /opt/exeharbor-apps/<package>/containers/<id>, "
        "keeping the configured path and actual release path identical.\n"
        "You may also choose another absolute path (e.g. /opt/my-apps, /data/wine-apps) or a per-user directory ($HOME/...)."));
    browseReleaseBtn = new QPushButton(bi("浏览…", "Browse…"), formHost);
    releaseRow->addWidget(releaseDirCombo, 1);
    releaseRow->addWidget(browseReleaseBtn);
    form->addRow(bi("容器释放路径", "Release Path"), releaseRow);

    auto *outRow = new QHBoxLayout;
    outputDirEdit = new QLineEdit(formHost);
    const QString defaultOut = QSettings().value(
        QStringLiteral("packager/last_output_dir"),
        QStandardPaths::writableLocation(QStandardPaths::DesktopLocation).isEmpty()
            ? QDir::homePath()
            : QStandardPaths::writableLocation(QStandardPaths::DesktopLocation)).toString();
    outputDirEdit->setText(defaultOut);
    browseOutputBtn = new QPushButton(bi("浏览…", "Browse…"), formHost);
    outRow->addWidget(outputDirEdit, 1);
    outRow->addWidget(browseOutputBtn);
    form->addRow(bi("输出目录 *", "Output Dir *"), outRow);

    formHostLayout->addLayout(form);
    formHostLayout->addStretch(1);
    ExeHarborGui::enforceSingleLineInput(publisherEdit, true);
    ExeHarborGui::enforceSingleLineInput(summaryEdit, true);
    ExeHarborGui::protectWheelInScrollArea(formHost);
    split->addWidget(rightBox, 3);

    progressBar = new QProgressBar(this);
    progressBar->setRange(0, 1000);
    progressBar->setValue(0);
    progressBar->setTextVisible(false);
    progressBar->hide();
    root->addWidget(progressBar);

    progressTimer = new QTimer(this);
    progressTimer->setInterval(150);
    connect(progressTimer, &QTimer::timeout, this, [this] { onProgressTick(); });

    statusLabel = new QLabel(this);
    statusLabel->setTextFormat(Qt::PlainText);
    statusLabel->setWordWrap(true);
    root->addWidget(statusLabel);

    buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    ExeHarborGui::localizeButtonBox(buttons);
    cancelBtn = buttons->button(QDialogButtonBox::Cancel);
    buildBtn = buttons->addButton(bi("开始打包 DEB", "Build DEB"), QDialogButtonBox::AcceptRole);
    ExeHarborTheme::setRole(buildBtn, "primary");
    buildBtn->setDefault(true);
    root->addWidget(buttons);

    // Track user edits so re-inspecting preserves manually customized fields
    auto trackLine = [this](QLineEdit *edit, const char *fieldName) {
        connect(edit, &QLineEdit::textEdited, this, [this, key = QString::fromLatin1(fieldName)] {
            if (!applyingProgrammatically)
                userEditedFields.insert(key);
            updateBuildButton();
        });
    };
    trackLine(packageEdit, "package");
    trackLine(versionEdit, "version");
    trackLine(publisherEdit, "publisher");
    trackLine(emailEdit, "email");
    trackLine(homepageEdit, "homepage");
    trackLine(summaryEdit, "summary");
    connect(descriptionEdit, &QPlainTextEdit::textChanged, this, [this] {
        if (!applyingProgrammatically)
            userEditedFields.insert(QStringLiteral("description"));
    });
    connect(outputDirEdit, &QLineEdit::textChanged, this, [this] { updateBuildButton(); });
    connect(releaseDirCombo, &QComboBox::currentTextChanged, this, [this] {
        if (!applyingProgrammatically)
            userEditedFields.insert(QStringLiteral("container_release_dir"));
        updateBuildButton();
    });

    connect(appList, &QListWidget::itemChanged, this, [this](QListWidgetItem *) {
        updateSelectionSummary();
        inspectSelection();
    });
    connect(selectAllBtn, &QPushButton::clicked, this, [this] {
        appList->blockSignals(true);
        for (int i = 0; i < appList->count(); ++i)
            appList->item(i)->setCheckState(Qt::Checked);
        appList->blockSignals(false);
        updateSelectionSummary();
        inspectSelection();
    });
    connect(clearAllBtn, &QPushButton::clicked, this, [this] {
        appList->blockSignals(true);
        for (int i = 0; i < appList->count(); ++i)
            appList->item(i)->setCheckState(Qt::Unchecked);
        appList->blockSignals(false);
        updateSelectionSummary();
        inspectSelection();
    });
    connect(reloadMetaBtn, &QPushButton::clicked, this, [this] {
        userEditedFields.clear();
        inspectSelection();
    });
    connect(browseReleaseBtn, &QPushButton::clicked, this, [this] {
        const QString dir = QFileDialog::getExistingDirectory(
            this, bi("选择程序容器释放路径", "Select Container Release Path"),
            expandBrowseStartDir(releaseDirCombo->currentText()));
        if (!dir.isEmpty())
            releaseDirCombo->setCurrentText(portableReleasePath(dir));
    });
    connect(browseOutputBtn, &QPushButton::clicked, this, [this] {
        const QString dir = QFileDialog::getExistingDirectory(
            this, bi("选择 DEB 输出目录", "Select DEB Output Directory"), outputDirEdit->text());
        if (!dir.isEmpty())
            outputDirEdit->setText(dir);
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &PackageDebDialog::reject);
    connect(buildBtn, &QPushButton::clicked, this, [this] { startBuild(); });

    updateSelectionSummary();
    inspectSelection();
}

PackageDebDialog::~PackageDebDialog()
{
    // A rapid selection change can leave a killed inspection waiting for
    // its finished signal even after the next one has started.
    for (auto *p : findChildren<QProcess *>(QString(), Qt::FindDirectChildrenOnly)) {
        if (p) {
            p->disconnect(this);
            if (p->state() != QProcess::NotRunning) {
                p->terminate();
                p->waitForFinished(1500);
            }
        }
    }
}

void PackageDebDialog::reject()
{
    if (!busy) {
        QDialog::reject();
        return;
    }
    if (buildProc && !cancelling) {
        cancelling = true;
        cancelBtn->setEnabled(false);
        statusLabel->setText(bi("正在取消打包并清理临时暂存目录…",
                                "Cancelling build and cleaning up temporary staging files…"));
        if (buildProc->state() == QProcess::Running)
            buildProc->terminate();
    }
}

QStringList PackageDebDialog::selectedAppIds() const
{
    QStringList ids;
    for (int i = 0; i < appList->count(); ++i) {
        const auto *item = appList->item(i);
        if (item->checkState() == Qt::Checked)
            ids.append(item->data(Qt::UserRole).toString());
    }
    return ids;
}

QString PackageDebDialog::containerReleaseDir() const
{
    const QString text = releaseDirCombo ? releaseDirCombo->currentText().trimmed() : QString();
    return text.isEmpty() ? QString::fromLatin1(kDefaultReleaseDir) : text;
}

QJsonObject PackageDebDialog::buildSpec() const
{
    QJsonArray idArray;
    for (const QString &id : selectedAppIds())
        idArray.append(id);
    return QJsonObject{
        {QStringLiteral("app_ids"), idArray},
        {QStringLiteral("package"), packageEdit->text().trimmed()},
        {QStringLiteral("version"), versionEdit->text().trimmed()},
        {QStringLiteral("publisher"), publisherEdit->text().trimmed()},
        {QStringLiteral("maintainer_email"), emailEdit->text().trimmed()},
        {QStringLiteral("architecture"), archCombo->currentText().trimmed()},
        {QStringLiteral("section"), sectionCombo->currentText().trimmed()},
        {QStringLiteral("homepage"), homepageEdit->text().trimmed()},
        {QStringLiteral("summary"), summaryEdit->text().trimmed()},
        {QStringLiteral("description"), descriptionEdit->toPlainText()},
        {QStringLiteral("include_wine"), includeWineCheck->isChecked()},
        {QStringLiteral("container_release_dir"), containerReleaseDir()},
        {QStringLiteral("output_dir"), outputDirEdit->text().trimmed()},
    };
}

void PackageDebDialog::updateSelectionSummary()
{
    const int n = selectedAppIds().size();
    selectionSummary->setText(bi("已选 %1 / %2", "Selected %1 / %2").arg(n).arg(appList->count()));
    updateBuildButton();
}

void PackageDebDialog::updateBuildButton()
{
    const QString pkg = packageEdit->text().trimmed();
    const QString ver = versionEdit->text().trimmed();
    const QString out = outputDirEdit->text().trimmed();
    const QString releaseDir = releaseDirCombo ? releaseDirCombo->currentText().trimmed() : QString();
    const bool hasApps = !selectedAppIds().isEmpty();
    QString releaseWarn;
    const bool releaseOk = validContainerReleaseDir(releaseDir, &releaseWarn);

    QString warn;
    if (!hasApps)
        warn = bi("请至少勾选一个要打包的应用。", "Please check at least one application to package.");
    else if (!pkg.isEmpty() && !validDebPkg(pkg))
        warn = bi("包名须以小写字母或数字开头，仅含小写字母、数字和 + . -（至少 2 字符）。",
                  "Package name must start with a lowercase letter or digit and contain only [a-z0-9+.-] (min 2 chars).");
    else if (!ver.isEmpty() && !validDebVer(ver))
        warn = bi("版本号须以数字开头，仅含字母、数字和 . + ~ : -。",
                  "Version must start with a digit and contain only alphanumerics and . + ~ : -.");
    else if (!releaseOk)
        warn = releaseWarn;
    else if (out.isEmpty())
        warn = bi("请选择输出目录。", "Please choose an output directory.");

    if (!busy)
        statusLabel->setText(warn);
    buildBtn->setEnabled(!busy && hasApps && validDebPkg(pkg) && validDebVer(ver) && releaseOk && !out.isEmpty());
}

void PackageDebDialog::inspectSelection()
{
    if (inspectProc) {
        inspectProc->disconnect(this);
        if (inspectProc->state() != QProcess::NotRunning) {
            connect(inspectProc, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                    inspectProc, &QObject::deleteLater);
            inspectProc->kill();
        } else {
            inspectProc->deleteLater();
        }
        inspectProc = nullptr;
    }
    const QStringList ids = selectedAppIds();
    if (ids.isEmpty()) {
        metadataSource->setText(bi("请先在左侧勾选应用。", "Select an application on the left first."));
        updateBuildButton();
        return;
    }

    metadataSource->setText(bi("正在从 PE 版本资源和 Wine 注册表读取默认包信息…",
                               "Reading default package metadata from PE resources and Wine registry…"));
    auto *proc = new QProcess(this);
    inspectProc = proc;
    connect(proc, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this, proc](int code, QProcess::ExitStatus st) {
        if (inspectProc == proc)
            inspectProc = nullptr;
        const QByteArray out = proc->readAllStandardOutput();
        const QString err = QString::fromUtf8(proc->readAllStandardError()).trimmed();
        proc->deleteLater();
        if (st != QProcess::NormalExit || code != 0) {
            metadataSource->setText(bi("读取元数据失败：%1", "Failed to read metadata: %1")
                                        .arg(err.isEmpty() ? QString::number(code) : err));
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(out).object();
        if (!obj.isEmpty())
            applyInspectedDefaults(obj, false);
    });
    QStringList args{QStringLiteral("--json"), QStringLiteral("package-deb"), QStringLiteral("inspect")};
    args.append(ids);
    proc->start(backend, args);
}

void PackageDebDialog::applyInspectedDefaults(const QJsonObject &info, bool forceReset)
{
    applyingProgrammatically = true;
    auto setIfAllowed = [&](QLineEdit *edit, const char *key, const QString &val) {
        if (forceReset || !userEditedFields.contains(QString::fromLatin1(key)))
            edit->setText(val);
    };
    setIfAllowed(packageEdit, "package", jstr(info, "package"));
    setIfAllowed(versionEdit, "version", jstr(info, "version"));
    setIfAllowed(publisherEdit, "publisher", jstr(info, "publisher"));
    setIfAllowed(emailEdit, "email", jstr(info, "maintainer_email"));
    setIfAllowed(homepageEdit, "homepage", jstr(info, "homepage"));
    setIfAllowed(summaryEdit, "summary", jstr(info, "summary"));
    if (forceReset || !userEditedFields.contains(QStringLiteral("description")))
        descriptionEdit->setPlainText(jstr(info, "description"));
    const QString arch = jstr(info, "architecture");
    if (!arch.isEmpty()) {
        const int idx = archCombo->findText(arch);
        if (idx >= 0)
            archCombo->setCurrentIndex(idx);
    }

    if (forceReset) {
        const QString defaultRelease = jstr(info, "container_release_dir");
        if (!defaultRelease.isEmpty())
            releaseDirCombo->setCurrentText(defaultRelease);
    }

    const QString wineVer = jstr(info, "wine_version");
    const QString wineDir = jstr(info, "wine_directory");
    if (!wineDir.isEmpty()) {
        includeWineCheck->setText(bi("同时打包对应 Wine 运行时（%1 · %2）",
                                     "Bundle matching Wine runtime (%1 · %2)")
                                      .arg(wineVer.isEmpty() ? QStringLiteral("Wine") : wineVer, wineDir));
    }

    QStringList srcs;
    for (const QJsonValue &v : info.value(QStringLiteral("metadata_sources")).toArray())
        srcs.append(v.toString());
    metadataSource->setText(srcs.isEmpty()
        ? bi("默认来源：已安装应用记录（可自由修改）", "Default source: installed app record (editable)")
        : bi("默认来源：%1（已自动填入，可自由修改）", "Default source: %1 (auto-filled, editable)")
              .arg(srcs.join(QStringLiteral(" + "))));

    applyingProgrammatically = false;
    updateBuildButton();
}

void PackageDebDialog::setBusy(bool running, const QString &message)
{
    busy = running;
    progressBar->setVisible(running);
    if (running) {
        buildProgress = 3.0;
        buildElapsed.start();
        ExeHarborTheme::setState(progressBar, "normal");
        progressBar->setValue(30);
        progressTimer->start();
    } else {
        progressTimer->stop();
    }
    statusLabel->setText(message);
    appList->setEnabled(!running);
    selectAllBtn->setEnabled(!running);
    clearAllBtn->setEnabled(!running);
    reloadMetaBtn->setEnabled(!running);
    packageEdit->setEnabled(!running);
    versionEdit->setEnabled(!running);
    publisherEdit->setEnabled(!running);
    emailEdit->setEnabled(!running);
    archCombo->setEnabled(!running);
    sectionCombo->setEnabled(!running);
    homepageEdit->setEnabled(!running);
    summaryEdit->setEnabled(!running);
    descriptionEdit->setEnabled(!running);
    includeWineCheck->setEnabled(!running);
    releaseDirCombo->setEnabled(!running);
    browseReleaseBtn->setEnabled(!running);
    outputDirEdit->setEnabled(!running);
    browseOutputBtn->setEnabled(!running);
    buildBtn->setEnabled(!running);
    if (!running)
        updateBuildButton();
}

void PackageDebDialog::onProgressTick()
{
    if (!busy || cancelling)
        return;
    const double secs = buildElapsed.elapsed() / 1000.0;
    const double expectedTotal = includeWineCheck->isChecked() ? 75.0 : 12.0;
    const double target = std::min(97.0, 97.0 * (1.0 - std::exp(-secs / (expectedTotal * 0.48))));
    if (target > buildProgress)
        buildProgress = target;
    progressBar->setValue(std::clamp(int(std::lround(buildProgress * 10.0)), 0, 1000));
    const int pct = std::clamp(int(std::lround(buildProgress)), 0, 99);
    QString stageMsg;
    if (pct < 26)
        stageMsg = bi("正在快照容器并裁剪无关应用目录…",
                      "Snapshotting Wine container and pruning unrelated applications…");
    else if (pct < 55 && includeWineCheck->isChecked())
        stageMsg = bi("正在打包对应的 Wine 运行时（保留相对符号链接）…",
                      "Bundling matching Wine runtime (preserving relative symlinks)…");
    else if (pct < 72)
        stageMsg = bi("正在生成独立启动脚本、桌面入口与 MD5 校验清单…",
                      "Generating standalone launcher, desktop entry, and MD5 checksums…");
    else
        stageMsg = bi("正在使用 dpkg-deb 压缩构建独立 .deb 安装包…",
                      "Compressing and building standalone .deb package with dpkg-deb…");
    statusLabel->setText(bi("%1  %2%（已用时 %3:%4）", "%1  %2% (elapsed %3:%4)")
        .arg(stageMsg)
        .arg(pct)
        .arg(int(secs) / 60, 2, 10, QLatin1Char('0'))
        .arg(int(secs) % 60, 2, 10, QLatin1Char('0')));
}

void PackageDebDialog::startBuild()
{
    const QStringList ids = selectedAppIds();
    if (ids.isEmpty())
        return;

    const QString outDir = outputDirEdit->text().trimmed();
    const QString releaseDir = containerReleaseDir();
    QSettings().setValue(QStringLiteral("packager/last_output_dir"), outDir);
    QSettings().setValue(QStringLiteral("packager/release_dir_v2"), releaseDir);

    const QJsonObject spec = buildSpec();
    const QByteArray payload = QJsonDocument(spec).toJson(QJsonDocument::Compact);

    cancelling = false;
    setBusy(true, includeWineCheck->isChecked()
        ? bi("正在快照容器、裁剪无关应用、打包对应 Wine 并构建 DEB（可能需要 1–3 分钟）…",
             "Snapshotting container, pruning siblings, bundling Wine, and building DEB (1–3 minutes)…")
        : bi("正在快照容器、裁剪无关应用并构建 DEB…",
             "Snapshotting container, pruning siblings, and building DEB…"));

    auto *proc = new QProcess(this);
    buildProc = proc;
    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError e) {
        if (e == QProcess::FailedToStart) {
            if (buildProc == proc)
                buildProc = nullptr;
            const QString msg = proc->errorString();
            proc->deleteLater();
            setBusy(false, bi("启动打包服务失败：%1", "Failed to start packaging backend: %1").arg(msg));
        }
    });
    connect(proc, &QProcess::started, this, [proc, payload] {
        proc->write(payload);
        proc->closeWriteChannel();
    });
    connect(proc, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this, proc, outDir, releaseDir](int code, QProcess::ExitStatus st) {
        if (buildProc == proc)
            buildProc = nullptr;
        const QByteArray out = proc->readAllStandardOutput();
        const QString err = QString::fromUtf8(proc->readAllStandardError()).trimmed();
        proc->deleteLater();
        if (cancelling) {
            cancelling = false;
            cancelBtn->setEnabled(true);
            setBusy(false, bi("已取消打包。", "Packaging cancelled."));
            return;
        }
        setBusy(false, QString());
        if (st != QProcess::NormalExit || code != 0) {
            QMessageBox::warning(this, bi("打包失败", "Packaging Failed"),
                                 err.isEmpty() ? bi("打包服务退出码：%1", "Packager exited with code: %1").arg(code) : err);
            statusLabel->setText(bi("打包失败", "Packaging failed"));
            return;
        }
        const QJsonObject res = QJsonDocument::fromJson(out).object();
        const QString debPath = jstr(res, "deb_path");
        const double mb = res.value(QStringLiteral("size_bytes")).toDouble() / (1024.0 * 1024.0);
        const int prunedCount = res.value(QStringLiteral("pruned_dirs")).toArray().size();
        const QString relShown = jstr(res, "container_release_dir").isEmpty()
            ? releaseDir : jstr(res, "container_release_dir");
        const QString regYaml = jstr(res, "registry_yaml_path");
        QMessageBox done(QMessageBox::Information, bi("DEB 打包完成", "DEB Package Built"),
                         bi("已生成独立安装包：\n%1\n\n体积：%2 MB\nSHA-256：%3\n容器释放路径：%4\n版本清单 (YAML)：%5\n已从容器快照裁剪无关应用目录：%6 个\n\n提示：该 DEB 在系统安装后，ExeHarbor 将通过 YAML 清单自动识别并纳管其启动、关闭与卸载。",
                            "Standalone package generated:\n%1\n\nSize: %2 MB\nSHA-256: %3\nContainer release path: %4\nVersion manifest (YAML): %5\nPruned sibling directories: %6\n\nTip: Once installed via dpkg/apt, ExeHarbor automatically discovers and manages this package using its YAML manifest.")
                             .arg(debPath)
                             .arg(mb, 0, 'f', 1)
                             .arg(jstr(res, "sha256"))
                             .arg(relShown)
                             .arg(regYaml.isEmpty() ? QStringLiteral("exeharbor-app.yaml") : regYaml)
                             .arg(prunedCount),
                         QMessageBox::Ok, this);
        if (auto *okBtn = done.button(QMessageBox::Ok))
            okBtn->setText(bi("确定", "OK"));
        auto *openDirBtn = done.addButton(bi("打开输出目录", "Open Output Folder"), QMessageBox::ActionRole);
        ExeHarborGui::centerOnScreen(&done, this);
        done.exec();
        if (done.clickedButton() == openDirBtn)
            QDesktopServices::openUrl(QUrl::fromLocalFile(outDir));
        accept();
    });
    proc->start(backend, {QStringLiteral("--json"), QStringLiteral("package-deb"),
                          QStringLiteral("build"), QStringLiteral("--spec-stdin")});
}
