#pragma once

#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>
#include <QProcess>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;

void showAiTaskExport(QWidget *parent, const QString &backend, const QString &task);

class AiTaskDialog final : public QDialog
{
public:
    AiTaskDialog(const QString &file, const QString &backend, QWidget *parent);
    bool useRules() const { return useBuiltinRules; }
    bool needsInteractiveInstaller() const { return interactiveInstaller; }
    bool requiresLoginAfterHandoff() const { return handoffRequireLogin; }
    QJsonArray recoveryRuntimes() const { return handoffRuntimes; }
    QString recoveryTask() const { return handoffRuntimes.isEmpty()?QString{}:taskId; }

    void reject() override;

private:
    void acceptInput();
    void writeFrame(const QString &type, const QJsonObject &payload = {});
    void readFrames();
    void handleEvent(const QJsonObject &event);
    void stopWithMessage(const QString &message);
    void queryProfile(const QString &operation);
    void updateModelFields();

    QString file;
    QString backend;
    QString taskId;
    QString planToken;
    QByteArray pending;
    QProcess process;
    QComboBox *provider;
    QLineEdit *model;
    QLineEdit *key;
    QCheckBox *allowSummary;
    QCheckBox *rememberProfile;
    QCheckBox *requireLogin;
    QPlainTextEdit *conversation;
    QPushButton *submit;
    QPushButton *cancel;
    QPushButton *forgetKey;
    QPushButton *exportDialogue;
    QJsonObject modelProfile;
    bool useBuiltinRules = false;
    bool interactiveInstaller = false;
    bool handoffRequireLogin = false;
    QJsonArray handoffRuntimes;
    bool terminal = false;
    bool auditWarning = false;
};
