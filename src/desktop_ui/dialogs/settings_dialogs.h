#pragma once

#include <QDialog>
#include <memory>

namespace ExeHarborGui {

std::unique_ptr<QDialog> createFirstRunDialog(QWidget *parent = nullptr);
std::unique_ptr<QDialog> createKeyRotationDialog(QWidget *parent = nullptr);
std::unique_ptr<QDialog> createAnalysisProviderDialog(QWidget *parent = nullptr);

} // namespace ExeHarborGui
