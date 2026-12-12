#pragma once

#include <QDialog>
#include <QJsonObject>

class QCheckBox;
class QLabel;
class QPushButton;

class UninstallDialog final : public QDialog
{
public:
    explicit UninstallDialog(const QJsonObject &app, QWidget *parent = nullptr);

    bool purgeContainer() const;
    QCheckBox *purgeCheckBox() const { return purgeCheck; }
    QLabel *reasonLabel() const { return reason; }
    QPushButton *confirmButton() const { return confirmBtn; }

private:
    QCheckBox *purgeCheck = nullptr;
    QLabel *reason = nullptr;
    QPushButton *confirmBtn = nullptr;
};
