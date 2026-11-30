#pragma once

#include <QDialog>
#include <QJsonObject>
#include <QProcess>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;

class AiTaskDialog final : public QDialog
{
public:
    AiTaskDialog(const QString &file, const QString &backend, QWidget *parent);
    bool useRules() const { return useBuiltinRules; }

    void reject() override;

private:
    void acceptInput();
    void writeFrame(const QString &type, const QJsonObject &payload = {});
    void readFrames();
    void handleEvent(const QJsonObject &event);
    void stopWithMessage(const QString &message);

    QString file;
    QString backend;
    QString taskId;
    QString planToken;
    QByteArray pending;
    QProcess process;
    QComboBox *provider;
    QLineEdit *model;
    QLineEdit *key;
    QLineEdit *windowTitle;
    QCheckBox *allowSummary;
    QPlainTextEdit *conversation;
    QPushButton *submit;
    QPushButton *cancel;
    bool useBuiltinRules = false;
    bool waitingForWindow = false;
    bool terminal = false;
    bool auditWarning = false;
};
