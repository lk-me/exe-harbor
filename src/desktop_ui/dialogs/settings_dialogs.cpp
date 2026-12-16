#include "settings_dialogs.h"
#include "backend_client.h"
#include "i18n.h"
#include "theme.h"
#include "windowutils.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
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
        ExeHarborGui::enforceSingleLineInput(key);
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
        setWindowTitle(bi("API Key 管理", "API Key Management"));
        resize(660, 620);
        setMinimumSize(520, 420);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(10);

        QWidget *scrollContent = nullptr;
        QVBoxLayout *scrollLayout = nullptr;
        auto *scroll = ExeHarborGui::createTransparentScrollArea(
            this, &scrollContent, &scrollLayout, QStringLiteral("keyRotationScrollArea"), 12);
        layout->addWidget(scroll, 1);

        // ===== Card 1: Mainstream AI Model API Keys =====
        auto *aiGroup = new QGroupBox(bi("AI 模型 API Key 管理", "AI Model API Keys"), scrollContent);
        aiGroup->setObjectName(QStringLiteral("aiKeyManagerCard"));
        aiGroup->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        auto *aiLayout = new QVBoxLayout(aiGroup);
        aiLayout->setSpacing(10);

        auto *aiHint = new QLabel(
            bi("统一管理各主流大模型（DeepSeek、智谱 GLM、通义千问、腾讯混元、OpenAI GPT、Google Gemini、Kimi 及自定义接口）的 API Key 与默认模型。保存后在 AI 智能安装中可直接复用。",
               "Manage API keys and default models for mainstream LLM providers (DeepSeek, Zhipu GLM, Qwen, Hunyuan, OpenAI GPT, Google Gemini, Kimi, and custom OpenAI-compatible endpoints)."),
            aiGroup);
        aiHint->setWordWrap(true);
        aiLayout->addWidget(aiHint);

        aiTable = new QTableWidget(0, 3, aiGroup);
        aiTable->setObjectName(QStringLiteral("aiKeyTable"));
        aiTable->setHorizontalHeaderLabels({
            bi("模型服务", "Provider"),
            bi("默认模型", "Model"),
            bi("API Key 状态", "API Key Status"),
        });
        aiTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        aiTable->setSelectionMode(QAbstractItemView::SingleSelection);
        aiTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        aiTable->verticalHeader()->setVisible(false);
        aiTable->horizontalHeader()->setStretchLastSection(true);
        aiTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        aiTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        aiTable->setMinimumHeight(180);
        aiTable->setMaximumHeight(220);
        aiLayout->addWidget(aiTable);

        auto *aiForm = new QFormLayout;
        aiForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        aiForm->setRowWrapPolicy(QFormLayout::DontWrapRows);
        aiForm->setVerticalSpacing(8);
        aiForm->setHorizontalSpacing(12);

        aiProviderCombo = new QComboBox(aiGroup);
        aiProviderCombo->setObjectName(QStringLiteral("apiMgrProviderCombo"));
        aiProviderCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        for (const auto &entry : defaultProviders())
            aiProviderCombo->addItem(entry.label, entry.id);
        aiForm->addRow(bi("模型服务", "Provider"), aiProviderCombo);

        aiModelEdit = new QLineEdit(aiGroup);
        aiModelEdit->setObjectName(QStringLiteral("apiMgrModelEdit"));
        aiModelEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        aiModelEdit->setMinimumWidth(0);
        aiModelEdit->setMaxLength(100);
        aiForm->addRow(bi("默认模型", "Default Model"), aiModelEdit);

        aiBaseUrlEdit = new QLineEdit(aiGroup);
        aiBaseUrlEdit->setObjectName(QStringLiteral("apiMgrBaseUrlEdit"));
        aiBaseUrlEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        aiBaseUrlEdit->setMinimumWidth(0);
        aiBaseUrlEdit->setMaxLength(512);
        aiForm->addRow(bi("接口地址", "Endpoint URL"), aiBaseUrlEdit);

        aiKeyEdit = new QLineEdit(aiGroup);
        aiKeyEdit->setObjectName(QStringLiteral("apiMgrKeyEdit"));
        aiKeyEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        aiKeyEdit->setMinimumWidth(0);
        aiKeyEdit->setEchoMode(QLineEdit::Password);
        aiKeyEdit->setMaxLength(512);
        aiForm->addRow(bi("API Key", "API Key"), aiKeyEdit);

        aiLayout->addLayout(aiForm);

        auto *aiBtnRow = new QHBoxLayout;
        saveAiKeyBtn = new QPushButton(bi("保存 / 更新 Key", "Save / Update Key"), aiGroup);
        saveAiKeyBtn->setObjectName(QStringLiteral("apiMgrSaveKeyBtn"));
        ExeHarborTheme::setRole(saveAiKeyBtn, "primary");
        setDefaultBtn = new QPushButton(bi("设为默认服务", "Set as Default"), aiGroup);
        setDefaultBtn->setObjectName(QStringLiteral("apiMgrSetDefaultBtn"));
        deleteAiKeyBtn = new QPushButton(bi("删除已保存 Key", "Delete Saved Key"), aiGroup);
        deleteAiKeyBtn->setObjectName(QStringLiteral("apiMgrDeleteKeyBtn"));
        ExeHarborTheme::setRole(deleteAiKeyBtn, "danger");
        aiBtnRow->addWidget(saveAiKeyBtn);
        aiBtnRow->addWidget(setDefaultBtn);
        aiBtnRow->addWidget(deleteAiKeyBtn);
        aiBtnRow->addStretch();
        aiLayout->addLayout(aiBtnRow);

        aiStatus = new QLabel(aiGroup);
        aiStatus->setObjectName(QStringLiteral("apiMgrStatusLabel"));
        aiStatus->setTextFormat(Qt::PlainText);
        aiStatus->setWordWrap(true);
        aiLayout->addWidget(aiStatus);

        scrollLayout->addWidget(aiGroup);

        // ===== Card 2: Local Access API Key Rotation =====
        auto *localGroup = new QGroupBox(bi("本机访问 API Key（安全凭证更换）", "Local Access API Key (Credential Rotation)"), scrollContent);
        localGroup->setObjectName(QStringLiteral("localKeyRotationCard"));
        localGroup->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        auto *localLayout = new QVBoxLayout(localGroup);
        localLayout->setSpacing(8);

        localLabel = new QLabel(bi("当前本机 API Key", "Current Local API Key"), localGroup);
        oldKey = new QLineEdit(localGroup);
        oldKey->setObjectName(QStringLiteral("localOldKeyEdit"));
        oldKey->setEchoMode(QLineEdit::Password);
        oldKey->setMaxLength(256);
        oldKey->setPlaceholderText(bi("输入当前本机 API Key 以校验并更换", "Enter current local API Key to verify and rotate"));
        localLabel->setBuddy(oldKey);
        localLayout->addWidget(localLabel);
        localLayout->addWidget(oldKey);

        auto *localBtnRow = new QHBoxLayout;
        rotate = new QPushButton(bi("校验并更换", "Verify && Rotate"), localGroup);
        rotate->setObjectName(QStringLiteral("localRotateKeyBtn"));
        copy = new QPushButton(bi("复制新 Key", "Copy New Key"), localGroup);
        copy->setObjectName(QStringLiteral("localCopyNewKeyBtn"));
        copy->hide();
        localBtnRow->addWidget(rotate);
        localBtnRow->addWidget(copy);
        localBtnRow->addStretch();
        localLayout->addLayout(localBtnRow);

        status = new QLabel(localGroup);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        localLayout->addWidget(status);

        scrollLayout->addWidget(localGroup);
        scrollLayout->addStretch(1);
        ExeHarborGui::protectWheelInScrollArea(scrollContent);

        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        layout->addWidget(buttons);

        connect(buttons, &QDialogButtonBox::rejected, this, &KeyRotationDialog::reject);
        connect(aiTable, &QTableWidget::currentCellChanged, this, [this](int row, int, int, int) {
            if (syncingTable || row < 0 || row >= aiTable->rowCount())
                return;
            if (auto *item = aiTable->item(row, 0)) {
                const QString pid = item->data(Qt::UserRole).toString();
                const int idx = aiProviderCombo->findData(pid);
                if (idx >= 0 && idx != aiProviderCombo->currentIndex())
                    aiProviderCombo->setCurrentIndex(idx);
            }
        });
        connect(aiProviderCombo, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
            populateEditorForSelectedProvider();
        });
        connect(aiKeyEdit, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(aiModelEdit, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(aiBaseUrlEdit, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(saveAiKeyBtn, &QPushButton::clicked, this, [this] { saveAiKey(); });
        connect(setDefaultBtn, &QPushButton::clicked, this, [this] { setDefaultProvider(); });
        connect(deleteAiKeyBtn, &QPushButton::clicked, this, [this] { deleteAiKey(); });

        connect(oldKey, &QLineEdit::textChanged, this, [this] { updateButtons(); });
        connect(rotate, &QPushButton::clicked, this, [this] { rotateKey(); });
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(newKey);
            status->setText(bi("已复制新 Key。", "New Key copied."));
        });

        populateEditorForSelectedProvider();
        updateButtons();
        loadAiProfile();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    struct ProviderMeta {
        QString id;
        QString label;
        QString defaultModel;
        QString defaultEndpoint;
    };

    static QList<ProviderMeta> defaultProviders()
    {
        return {
            {QStringLiteral("deepseek"), QStringLiteral("DeepSeek"), QStringLiteral("deepseek-chat"), QStringLiteral("https://api.deepseek.com/chat/completions")},
            {QStringLiteral("glm"), bi("智谱 GLM", "Zhipu GLM"), QStringLiteral("glm-4-flash"), QStringLiteral("https://open.bigmodel.cn/api/paas/v4/chat/completions")},
            {QStringLiteral("qwen"), bi("通义千问 (Qwen)", "Alibaba Qwen"), QStringLiteral("qwen-plus"), QStringLiteral("https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions")},
            {QStringLiteral("hunyuan"), bi("腾讯混元 (Hunyuan)", "Tencent Hunyuan"), QStringLiteral("hunyuan-turbos-latest"), QStringLiteral("https://api.hunyuan.cloud.tencent.com/v1/chat/completions")},
            {QStringLiteral("openai"), QStringLiteral("OpenAI (GPT)"), QStringLiteral("gpt-4o-mini"), QStringLiteral("https://api.openai.com/v1/chat/completions")},
            {QStringLiteral("gemini"), QStringLiteral("Google Gemini"), QStringLiteral("gemini-2.5-flash"), QStringLiteral("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")},
            {QStringLiteral("moonshot"), bi("月之暗面 (Kimi)", "Moonshot (Kimi)"), QStringLiteral("moonshot-v1-8k"), QStringLiteral("https://api.moonshot.cn/v1/chat/completions")},
            {QStringLiteral("custom"), bi("自定义 OpenAI 兼容", "Custom OpenAI-Compatible"), QString{}, QString{}},
        };
    }

    ProviderMeta metaFor(const QString &id) const
    {
        for (const auto &p : defaultProviders()) {
            if (p.id == id)
                return p;
        }
        return {id, id, {}, {}};
    }

    bool providerHasSavedKey(const QString &id) const
    {
        const auto hasKeys = aiProfile.value(QStringLiteral("has_keys")).toObject();
        if (hasKeys.contains(id))
            return hasKeys.value(id).toBool();
        return id == QLatin1String("deepseek") && aiProfile.value(QStringLiteral("has_key")).toBool();
    }

    QString providerKeyHint(const QString &id) const
    {
        return aiProfile.value(QStringLiteral("key_hints")).toObject().value(id).toString();
    }

    void refreshAiTable()
    {
        syncingTable = true;
        const QString defaultId = value(aiProfile, "provider");
        const auto models = aiProfile.value(QStringLiteral("models")).toObject();
        const auto providers = defaultProviders();
        aiTable->setRowCount(providers.size());
        int selectedRow = -1;
        const QString currentId = aiProviderCombo->currentData().toString();
        for (int i = 0; i < providers.size(); ++i) {
            const auto &p = providers[i];
            const bool isDefault = (p.id == defaultId);
            const bool hasKey = providerHasSavedKey(p.id);
            const QString hint = providerKeyHint(p.id);
            const QString savedModel = models.value(p.id).toString();
            const QString modelText = !savedModel.isEmpty() ? savedModel
                : (!p.defaultModel.isEmpty() ? p.defaultModel + bi("（默认）", " (default)") : bi("未设置", "Not set"));
            const QString nameText = isDefault ? (p.label + bi(" ★默认", " ★Default")) : p.label;
            const QString keyText = hasKey
                ? (hint.isEmpty() ? bi("已保存", "Saved") : bi("已保存 (%1)", "Saved (%1)").arg(hint))
                : bi("未配置", "Not configured");

            auto *nameItem = new QTableWidgetItem(nameText);
            nameItem->setData(Qt::UserRole, p.id);
            auto *modelItem = new QTableWidgetItem(modelText);
            auto *keyItem = new QTableWidgetItem(keyText);
            aiTable->setItem(i, 0, nameItem);
            aiTable->setItem(i, 1, modelItem);
            aiTable->setItem(i, 2, keyItem);
            if (p.id == currentId)
                selectedRow = i;
        }
        if (selectedRow >= 0)
            aiTable->selectRow(selectedRow);
        syncingTable = false;
    }

    void populateEditorForSelectedProvider()
    {
        const QString pid = aiProviderCombo->currentData().toString();
        const auto meta = metaFor(pid);
        const QString savedModel = aiProfile.value(QStringLiteral("models")).toObject().value(pid).toString();
        const QString savedUrl = aiProfile.value(QStringLiteral("base_urls")).toObject().value(pid).toString();
        const bool hasKey = providerHasSavedKey(pid);
        const QString hint = providerKeyHint(pid);

        aiModelEdit->setText(savedModel);
        aiModelEdit->setPlaceholderText(meta.defaultModel.isEmpty()
            ? bi("填写模型名称（必填）", "Enter model name")
            : bi("留空使用默认模型 %1", "Leave empty to use default %1").arg(meta.defaultModel));

        aiBaseUrlEdit->setText(savedUrl);
        aiBaseUrlEdit->setPlaceholderText(meta.defaultEndpoint.isEmpty()
            ? bi("填写 OpenAI 兼容接口地址，如 https://api.example.com/v1",
                 "Enter OpenAI-compatible URL, e.g. https://api.example.com/v1")
            : bi("留空使用官方地址 %1", "Leave empty to use official %1").arg(meta.defaultEndpoint));

        aiKeyEdit->clear();
        aiKeyEdit->setPlaceholderText(hasKey
            ? (hint.isEmpty()
                ? bi("已保存 API Key，留空保留原 Key 或输入新 Key 替换", "API Key saved; leave empty to keep or enter a new key to replace")
                : bi("已保存 (%1)，留空保留或输入新 Key 替换", "Saved (%1); leave empty to keep or enter a new key to replace").arg(hint))
            : bi("输入 %1 发放的 API Key", "Enter API Key for %1").arg(meta.label));

        if (!syncingTable) {
            syncingTable = true;
            for (int row = 0; row < aiTable->rowCount(); ++row) {
                if (auto *item = aiTable->item(row, 0); item && item->data(Qt::UserRole).toString() == pid) {
                    aiTable->selectRow(row);
                    break;
                }
            }
            syncingTable = false;
        }
        updateButtons();
    }

    void updateButtons()
    {
        const QString pid = aiProviderCombo->currentData().toString();
        const bool hasSaved = providerHasSavedKey(pid);
        const bool isDefault = value(aiProfile, "provider") == pid;
        const bool hasTypedKey = !aiKeyEdit->text().trimmed().isEmpty();
        const bool customNeedsUrl = (pid == QLatin1String("custom"))
            && aiBaseUrlEdit->text().trimmed().isEmpty()
            && aiProfile.value(QStringLiteral("base_urls")).toObject().value(pid).toString().isEmpty();

        aiTable->setEnabled(!busy);
        aiProviderCombo->setEnabled(!busy);
        aiModelEdit->setEnabled(!busy);
        aiBaseUrlEdit->setEnabled(!busy);
        aiKeyEdit->setEnabled(!busy);
        saveAiKeyBtn->setEnabled(!busy && (hasTypedKey || hasSaved) && !customNeedsUrl);
        setDefaultBtn->setEnabled(!busy && !isDefault);
        deleteAiKeyBtn->setEnabled(!busy && hasSaved);

        oldKey->setEnabled(!busy);
        rotate->setEnabled(!busy && !oldKey->text().trimmed().isEmpty());
        copy->setEnabled(!busy && !newKey.isEmpty());
        closeButton->setEnabled(!busy);
    }

    void loadAiProfile(const QString &selectProviderAfter = {})
    {
        busy = true;
        aiStatus->setText(bi("正在读取已保存的模型 API Key 配置…", "Loading saved AI model API keys…"));
        updateButtons();
        runBackend({QStringLiteral("ai-profile"), QStringLiteral("list")}, this,
                   [this, selectProviderAfter](const ProcessResult &result) {
            busy = false;
            if (!result.error.isEmpty()) {
                aiStatus->setText(result.error);
                updateButtons();
                return;
            }
            aiProfile = result.json().object();
            const QString target = !selectProviderAfter.isEmpty()
                ? selectProviderAfter
                : value(aiProfile, "provider");
            const int idx = aiProviderCombo->findData(target);
            if (idx >= 0)
                aiProviderCombo->setCurrentIndex(idx);
            refreshAiTable();
            populateEditorForSelectedProvider();
            aiStatus->setText(bi("已就绪。点击上方列表或下拉框切换模型服务，支持新增、更新或删除 API Key。",
                                 "Ready. Select a provider above to add, update, or delete its API Key."));
            updateButtons();
        });
    }

    void saveAiKey()
    {
        if (!saveAiKeyBtn->isEnabled())
            return;
        const QString pid = aiProviderCombo->currentData().toString();
        const auto meta = metaFor(pid);
        QJsonObject spec{
            {QStringLiteral("provider"), pid},
            {QStringLiteral("api_key"), aiKeyEdit->text().trimmed()},
            {QStringLiteral("model"), aiModelEdit->text().trimmed()},
            {QStringLiteral("base_url"), aiBaseUrlEdit->text().trimmed()},
            {QStringLiteral("set_default"), false},
        };
        busy = true;
        aiStatus->setText(bi("正在保存 %1 配置…", "Saving %1 settings…").arg(meta.label));
        updateButtons();
        runBackend({QStringLiteral("ai-profile"), QStringLiteral("set-key"), QStringLiteral("--spec-stdin")},
                   this, [this, pid, meta](const ProcessResult &result) {
            busy = false;
            if (!result.error.isEmpty()) {
                aiStatus->setText(result.error);
                updateButtons();
                return;
            }
            aiProfile = result.json().object();
            refreshAiTable();
            populateEditorForSelectedProvider();
            aiStatus->setText(bi("已保存 %1 的 API Key 与模型设置。", "Saved API Key and model settings for %1.").arg(meta.label));
            updateButtons();
        }, QJsonDocument(spec).toJson(QJsonDocument::Compact));
    }

    void setDefaultProvider()
    {
        if (!setDefaultBtn->isEnabled())
            return;
        const QString pid = aiProviderCombo->currentData().toString();
        const auto meta = metaFor(pid);
        busy = true;
        aiStatus->setText(bi("正在设置默认模型服务…", "Setting default AI provider…"));
        updateButtons();
        runBackend({QStringLiteral("ai-profile"), QStringLiteral("set-default"), pid},
                   this, [this, meta](const ProcessResult &result) {
            busy = false;
            if (!result.error.isEmpty()) {
                aiStatus->setText(result.error);
                updateButtons();
                return;
            }
            aiProfile = result.json().object();
            refreshAiTable();
            aiStatus->setText(bi("已将 %1 设为默认 AI 模型服务。", "Set %1 as the default AI provider.").arg(meta.label));
            updateButtons();
        });
    }

    void deleteAiKey()
    {
        if (!deleteAiKeyBtn->isEnabled())
            return;
        const QString pid = aiProviderCombo->currentData().toString();
        const auto meta = metaFor(pid);
        busy = true;
        aiStatus->setText(bi("正在删除 %1 的 API Key…", "Deleting API Key for %1…").arg(meta.label));
        updateButtons();
        runBackend({QStringLiteral("ai-profile"), QStringLiteral("delete-key"), pid},
                   this, [this, meta](const ProcessResult &result) {
            busy = false;
            if (!result.error.isEmpty()) {
                aiStatus->setText(result.error);
                updateButtons();
                return;
            }
            aiProfile = result.json().object();
            refreshAiTable();
            populateEditorForSelectedProvider();
            aiStatus->setText(bi("已删除 %1 保存的 API Key。", "Deleted saved API Key for %1.").arg(meta.label));
            updateButtons();
        });
    }

    void rotateKey()
    {
        if (!rotate->isEnabled())
            return;
        const QByteArray input = oldKey->text().trimmed().toUtf8() + '\n';
        busy = true;
        status->clear();
        updateButtons();
        runBackend({QStringLiteral("--json"), QStringLiteral("key"), QStringLiteral("rotate")},
                   this, [this](const ProcessResult &result) {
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
            localLabel->hide();
            oldKey->hide();
            rotate->hide();
            copy->show();
            copy->setFocus();
            status->setText(bi("本机 API Key 已更换。请复制并保存新 Key。", "Local API Key rotated. Copy and store the new key."));
            updateButtons();
        }, input);
    }

    QTableWidget *aiTable = nullptr;
    QComboBox *aiProviderCombo = nullptr;
    QLineEdit *aiModelEdit = nullptr;
    QLineEdit *aiBaseUrlEdit = nullptr;
    QLineEdit *aiKeyEdit = nullptr;
    QPushButton *saveAiKeyBtn = nullptr;
    QPushButton *setDefaultBtn = nullptr;
    QPushButton *deleteAiKeyBtn = nullptr;
    QLabel *aiStatus = nullptr;
    QJsonObject aiProfile;
    bool syncingTable = false;

    QLabel *localLabel = nullptr;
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
