#pragma once

#include "mainwindow.h"

#include <QJsonObject>
#include <QString>
#include <memory>

namespace ExeHarborGui {

std::unique_ptr<QDialog> createRuleInstallDialog(const QString &file, QWidget *parent,
                                                 bool interactive = false, bool loginRequired = false,
                                                 const QString &taskId = {}, const QJsonObject &recovery = {});

} // namespace ExeHarborGui
