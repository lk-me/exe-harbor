#include "settings_dialogs.h"
#include "backend_client.h"
#include "i18n.h"
#include "theme.h"
#include "windowutils.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>

namespace ExeHarborGui {

namespace {

class FirstRunDialog final : public QDialog
{
public:
    explicit FirstRunDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("首次启动 · 本机 API Key", "First Run · Local API Key"));
        resize(460, 185);
        setMinimumSize(420, 165);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        QWidget *scrollContent = nullptr;
        QVBoxLayout *scrollLayout = nullptr;
        auto *scroll = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &scrollLayout, QStringLiteral("firstRunScrollArea"), 8);
        layout->addWidget(scroll, 1);
        auto *prompt = new QLabel(bi("复制本机 API Key，粘贴后校验。", "Copy the local API Key, paste it below, and verify."), scrollContent);
        prompt->setWordWrap(true);
        scrollLayout->addWidget(prompt);
        key = new QLineEdit(scrollContent);
        key->setEchoMode(QLineEdit::Password);
        key->setMaxLength(256);
        scrollLayout->addWidget(key);
        status = new QLabel(scrollContent);
        status->setWordWrap(true);
        scrollLayout->addWidget(status);
        scrollLayout->addStretch(1);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        localizeButtonBox(buttons);
        copy = buttons->addButton(bi("复制本机 Key", "Copy Local Key"), QDialogButtonBox::ActionRole);
        verify = buttons->addButton(bi("校验", "Verify"), QDialogButtonBox::AcceptRole);
        ExeHarborTheme::setRole(verify, "primary");
        verify->setDefault(true);
        verify->setEnabled(false);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(key, &QLineEdit::textChanged, this, [this] { updateButtons(false); });
        connect(copy, &QPushButton::clicked, this, [this] { copyKey(); });
        connect(verify, &QPushButton::clicked, this, [this] { verifyKey(); });
        key->setFocus();
    }

private:
    void updateButtons(bool busy)
    {
        key->setEnabled(!busy);
        copy->setEnabled(!busy);
        verify->setEnabled(!busy && !key->text().trimmed().isEmpty());
    }

    void copyKey()
    {
        updateButtons(true);
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("init")},
                   this, [this](const ProcessResult &result) {
            updateButtons(false);
            const QString generated = value(result.json().object(), "key");
            if (!result.error.isEmpty() || generated.isEmpty()) {
                status->setText(bi("无法读取本机 API Key。", "Unable to read local API Key."));
                return;
            }
            QApplication::clipboard()->setText(generated);
            status->setText(bi("已复制本机 API Key。", "Local API Key copied."));
            key->setFocus();
        });
    }

    void verifyKey()
    {
        if (!verify->isEnabled())
            return;
        const QByteArray input = key->text().trimmed().toUtf8() + '\n';
        updateButtons(true);
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("verify")},
                   this, [this](const ProcessResult &result) {
            if (result.error.isEmpty() && result.json().object().value("verified").toBool()) {
                key->clear();
                accept();
                return;
            }
            updateButtons(false);
            status->setText(bi("本机 API Key 校验失败，请重新输入。", "Local API Key verification failed. Please re-enter."));
            key->setFocus();
            key->selectAll();
        }, input);
    }

    QLineEdit *key = nullptr;
    QLabel *status = nullptr;
    QPushButton *copy = nullptr;
    QPushButton *verify = nullptr;
};

class KeyRotationDialog final : public QDialog
{
public:
    explicit KeyRotationDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("更换本机 API Key", "Rotate Local API Key"));
        resize(460, 195);
        setMinimumSize(420, 170);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        QWidget *scrollContent = nullptr;
        QVBoxLayout *scrollLayout = nullptr;
        auto *scroll = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &scrollLayout, QStringLiteral("keyRotationScrollArea"), 8);
        layout->addWidget(scroll, 1);
        auto *label = new QLabel(bi("当前本机 API Key", "Current Local API Key"), scrollContent);
        oldKey = new QLineEdit(scrollContent);
        oldKey->setEchoMode(QLineEdit::Password);
        oldKey->setMaxLength(256);
        label->setBuddy(oldKey);
        scrollLayout->addWidget(label);
        scrollLayout->addWidget(oldKey);
        status = new QLabel(scrollContent);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        scrollLayout->addWidget(status);
        scrollLayout->addStretch(1);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        copy = buttons->addButton(bi("复制新 Key", "Copy New Key"), QDialogButtonBox::ActionRole);
        copy->hide();
        rotate = buttons->addButton(bi("校验并更换", "Verify && Rotate"), QDialogButtonBox::ActionRole);
        rotate->setDefault(true);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &KeyRotationDialog::reject);
        connect(oldKey, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(rotate, &QPushButton::clicked, this, [this, label] { rotateKey(label); });
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(newKey);
            status->setText(bi("已复制新 Key。", "New Key copied."));
        });
        updateButtons();
        oldKey->setFocus();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void updateButtons()
    {
        oldKey->setEnabled(!busy);
        closeButton->setEnabled(!busy);
        rotate->setEnabled(!busy && !oldKey->text().trimmed().isEmpty());
    }

    void rotateKey(QLabel *label)
    {
        if (!rotate->isEnabled())
            return;
        const QByteArray input = oldKey->text().trimmed().toUtf8() + '\n';
        busy = true;
        status->clear();
        updateButtons();
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("rotate")},
                   this, [this, label](const ProcessResult &result) {
            busy = false;
            const QJsonObject response = result.json().object();
            if (result.error.isEmpty() && response.value(QStringLiteral("rotated")).toBool())
                newKey = value(response, "key");
            if (newKey.isEmpty()) {
                status->setText(result.error.isEmpty()
                    ? bi("安装服务未返回新 Key。", "Installation service did not return a new key.") : result.error);
                updateButtons();
                oldKey->setFocus();
                oldKey->selectAll();
                return;
            }
            oldKey->clear();
            updateButtons();
            label->hide();
            oldKey->hide();
            rotate->hide();
            copy->show();
            copy->setDefault(true);
            copy->setFocus();
            status->setText(bi("本机 API Key 已更换。请复制并保存新 Key。", "Local API Key rotated. Copy and store the new key."));
        }, input);
    }

    QLineEdit *oldKey = nullptr;
    QLabel *status = nullptr;
    QPushButton *closeButton = nullptr;
    QPushButton *rotate = nullptr;
    QPushButton *copy = nullptr;
    QString newKey;
    bool busy = false;
};

class AnalysisProviderDialog final : public QDialog
{
public:
    explicit AnalysisProviderDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("分析后端", "Analysis Provider"));
        resize(490, 265);
        setMinimumSize(440, 220);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        QWidget *scrollContent = nullptr;
        QVBoxLayout *scrollLayout = nullptr;
        auto *scroll = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &scrollLayout, QStringLiteral("analysisProviderScrollArea"), 8);
        layout->addWidget(scroll, 1);
        provider = new QComboBox(scrollContent);
        provider->setAccessibleName(bi("后端类型", "Provider Type"));
        provider->addItems({bi("本地分析", "Local Analysis"), bi("远程分析", "Remote Analysis"), bi("离线分析", "Offline Analysis")});
        scrollLayout->addWidget(provider);
        auto *urlLabel = new QLabel(bi("服务根地址", "Server Base URL"), scrollContent);
        url = new QLineEdit(scrollContent);
        url->setAccessibleName(urlLabel->text());
        url->setPlaceholderText(QStringLiteral("http://127.0.0.1:8765"));
        url->setMaxLength(512);
        urlLabel->setBuddy(url);
        scrollLayout->addWidget(urlLabel);
        scrollLayout->addWidget(url);
        auto *tokenLabel = new QLabel(bi("远程 API Token", "Remote API Token"), scrollContent);
        token = new QLineEdit(scrollContent);
        token->setAccessibleName(tokenLabel->text());
        token->setEchoMode(QLineEdit::Password);
        token->setMaxLength(514);
        tokenLabel->setBuddy(token);
        scrollLayout->addWidget(tokenLabel);
        scrollLayout->addWidget(token);
        status = new QLabel(scrollContent);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        scrollLayout->addWidget(status);
        scrollLayout->addStretch(1);
        ExeHarborGui::protectWheelInScrollArea(scrollContent);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        save = buttons->addButton(bi("应用设置", "Apply"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &AnalysisProviderDialog::reject);
        connect(provider, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { updateActions(); });
        connect(url, &QLineEdit::textChanged, this, [this] { updateActions(); });
        connect(token, &QLineEdit::textChanged, this, [this] { updateActions(); });
        connect(save, &QPushButton::clicked, this, [this] { apply(); });
        request(QStringLiteral("status"));
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void updateActions()
    {
        const bool useRemote = provider->currentIndex() == 1;
        provider->setEnabled(!busy);
        url->setEnabled(!busy && useRemote);
        token->setEnabled(!busy && useRemote);
        closeButton->setEnabled(!busy);
        save->setEnabled(!busy && (!useRemote || (!url->text().trimmed().isEmpty()
                                                 && !token->text().trimmed().isEmpty())));
    }

    void apply()
    {
        if (provider->currentIndex() != 1) {
            request(provider->currentIndex() == 2 ? QStringLiteral("set-offline") : QStringLiteral("set-local"));
            return;
        }
        const QJsonObject values{{QStringLiteral("url"), url->text().trimmed()},
                                 {QStringLiteral("token"), token->text().trimmed()}};
        request(QStringLiteral("set-remote"), QJsonDocument(values).toJson(QJsonDocument::Compact));
    }

    void request(const QString &operation, const QByteArray &input = {})
    {
        busy = true;
        status->setText(operation == QStringLiteral("set-remote")
            ? bi("正在检查远程服务与 Token…", "Checking remote service and token…")
            : bi("正在读取分析设置…", "Loading analysis settings…"));
        updateActions();
        runBackend({QStringLiteral("--json"), QStringLiteral("analysis-provider"), operation}, this,
                   [this, operation](const ProcessResult &result) {
            busy = false;
            const QJsonObject data = result.json().object();
            const QString mode = value(data, "provider");
            if (!result.error.isEmpty() || (mode != QStringLiteral("local") && mode != QStringLiteral("remote")
                                           && mode != QStringLiteral("offline"))) {
                status->setText(result.error.isEmpty() ? bi("分析设置响应无效。", "Invalid analysis settings response.") : result.error);
                updateActions();
                if (operation == QStringLiteral("set-remote")) {
                    token->setFocus();
                    token->selectAll();
                }
                return;
            }
            provider->setCurrentIndex(mode == QStringLiteral("remote") ? 1 : mode == QStringLiteral("offline") ? 2 : 0);
            url->setText(value(data, "url"));
            token->clear();
            status->setText(bi("当前使用%1。", "Currently using %1.").arg(provider->currentText()));
            updateActions();
            if (operation == QStringLiteral("status"))
                provider->setFocus();
        }, input);
    }

    QComboBox *provider = nullptr;
    QLineEdit *url = nullptr;
    QLineEdit *token = nullptr;
    QLabel *status = nullptr;
    QPushButton *save = nullptr;
    QPushButton *closeButton = nullptr;
    bool busy = false;
};

} // namespace

std::unique_ptr<QDialog> createFirstRunDialog(QWidget *parent)
{
    return std::make_unique<FirstRunDialog>(parent);
}

std::unique_ptr<QDialog> createKeyRotationDialog(QWidget *parent)
{
    return std::make_unique<KeyRotationDialog>(parent);
}

std::unique_ptr<QDialog> createAnalysisProviderDialog(QWidget *parent)
{
    return std::make_unique<AnalysisProviderDialog>(parent);
}

} // namespace ExeHarborGui
