#pragma once

#include <QDialog>
#include <QString>
#include <memory>

namespace ExeHarborGui {

std::unique_ptr<QDialog> createProcessDialog(const QString &appid, const QString &name, QWidget *parent = nullptr);
std::unique_ptr<QDialog> createAuditDialog(QWidget *parent = nullptr);
std::unique_ptr<QDialog> createDoctorDialog(QWidget *parent = nullptr);

} // namespace ExeHarborGui
