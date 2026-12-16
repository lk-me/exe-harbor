#pragma once

#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>
#include <QProcess>
#include <functional>

class QCheckBox;
class QComboBox;
class QFrame;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QScrollArea;
class InstallProgressWidget;

void showAiTaskExport(QWidget *parent, const QString &backend, const QString &task);
void showWinePatchExport(QWidget *parent, const QString &backend, const QString &patchKey,
                         const QString &defaultStem = {});
void showWinePatchViewer(QWidget *parent, const QString &backend, const QJsonObject &patchRecord);

class AiTaskDialog final : public QDialog
{
public:
    AiTaskDialog(const QString &file, const QString &backend, QWidget *parent,
                 std::function<void(QWidget *)> configureWine);
    ~AiTaskDialog() override;
    bool useRules() const { return useBuiltinRules; }
    bool needsInteractiveInstaller() const { return interactiveInstaller; }
    bool requiresLoginAfterHandoff() const;
    QJsonObject recoveryContext() const;
    QString recoveryTask() const { return handoff.isEmpty()?QString{}:taskId; }

    void reject() override;

private:
    void acceptInput();
    void writeFrame(const QString &type, const QJsonObject &payload = {});
    void readFrames();
    void handleEvent(const QJsonObject &event);
    void stopWithMessage(const QString &message);
    void queryProfile(const QString &operation);
    void queryWineRuntime();
    void updateModelFields();
    void showVerifiedPatchBanner(const QJsonObject &patchRecord);

    QString file;
    QString backend;
    QString taskId;
    QString planToken;
    QByteArray pending;
    QProcess process;
    InstallProgressWidget *progress = nullptr;
    QScrollArea *scrollArea = nullptr;
    QFrame *retryCard = nullptr;
    QLabel *retryMessage = nullptr;
    QPushButton *retryConfirmBtn = nullptr;
    QPushButton *retryCancelBtn = nullptr;
    QFrame *patchCard = nullptr;
    QLabel *patchSummaryLabel = nullptr;
    QPushButton *viewPatchBtn = nullptr;
    QPushButton *exportPatchBtn = nullptr;
    QJsonObject verifiedPatch;
    QGroupBox *configCard = nullptr;
    QPushButton *toggleLogBtn = nullptr;
    QComboBox *provider;
    QLineEdit *model;
    QLineEdit *key;
    QCheckBox *allowSummary;
    QCheckBox *rememberProfile;
    QCheckBox *requireLogin;
    QComboBox *expectedState;
    QPlainTextEdit *conversation;
    QPushButton *submit;
    QPushButton *cancel;
    QPushButton *forgetKey;
    QPushButton *exportDialogue;
    QLabel *wineNotice;
    QPushButton *wineSettings;
    QJsonObject modelProfile;
    bool useBuiltinRules = false;
    bool interactiveInstaller = false;
    QJsonObject handoff;
    bool terminal = false;
    bool cancelling = false;
    bool auditWarning = false;
};
