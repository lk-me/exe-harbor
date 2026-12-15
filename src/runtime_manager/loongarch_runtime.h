#pragma once

#include "common.h"

#include <QProcessEnvironment>

namespace ExeHarbor {

QString hostWineArch();
bool isLoongArchHost();
QStringList wineLibraryRelativeCandidates();
QStringList wineNativeArchCandidates();
QString loongArchAssetsDirectory();

QJsonObject detectLoongArchToolchain();
QProcessEnvironment loongArchBuildEnvironment(const QJsonObject &toolchain = {});
void ensureLoongArchCrtSysroot(const QJsonObject &toolchain);
void applyLoongArchMakefileFixes(const QString &buildDir);

QJsonObject inspectTranslationLayer(const QString &wineDir, const QString &libDir, const QString &nativeArch);
QStringList discoverLoongArchWineRuntimes();
bool syncTranslationLayerIntoPrefix(const QString &prefix, const QString &wineDir,
                                    const QString &libDir, const QString &nativeArch);

QJsonObject translationLayerStatus(const Paths &paths);
QJsonObject buildWowBox64TranslationLayer(const Paths &paths, const QString &box64Src,
                                          const QString &wineSrc, const QString &wineBuildInclude,
                                          const QString &outputDir = {}, const QString &installWineDir = {});

} // namespace ExeHarbor
