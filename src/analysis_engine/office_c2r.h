#pragma once

#include "common.h"

#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace ExeHarbor {

struct OfficeC2rPackage {
    bool valid = false;
    QString mediaRoot;
    QString bootstrapper;
    QString productId;
    QString channel;
    QString edition;       // "32" or "64"
    QString language;      // e.g. "zh-cn", "en-us"
    QString build;         // e.g. "16.0.17928.20148"
    QString displayName;   // e.g. "Microsoft Office 2024"
    QStringList excludeApps;
    QString sourceXmlPath; // optional ODT XML beside setup.exe

    QJsonObject toJson() const;
    static OfficeC2rPackage fromJson(const QJsonObject &obj);
};

struct OfficeSuiteApp {
    QString suffix;       // "word", "excel", "powerpoint"
    QString displayName;  // e.g. "Microsoft Word 2024"
    QString entry;        // absolute path inside prefix
};

// Detects an offline Microsoft Office Click-to-Run (2019/2021/2024 Retail or LTSC Volume)
// installation layout from root Setup.exe, Office/Setup32.exe, Office/Setup64.exe, or odt/setup.exe.
// Always returns a cleanly initialized struct (valid=false on non-Office or invalid layouts).
OfficeC2rPackage detectOfficeC2rPackage(const QString &sourcePath, const QString &peBlob = {});

// Builds a strictly validated ODT configuration XML for unattended offline installation.
// On failure returns an empty string and writes a diagnostic message to *errorOut (if non-null).
QString buildOfficeC2rConfigXml(const OfficeC2rPackage &pkg,
                                const QString &sourcePathWin,
                                const QString &logDirWin = {},
                                QString *errorOut = nullptr);

// Locates installed Office Click-to-Run primary suite apps (WINWORD, EXCEL, POWERPNT)
// inside a Wine prefix, checking non-symlink containment inside prefix/drive_c.
QList<OfficeSuiteApp> findInstalledOfficeSuiteApps(const QString &prefix,
                                                   const QString &editionHint = {},
                                                   const QString &productHint = {});

// Reads a bounded tail summary of recent Office Click-to-Run / ODT logs for diagnostics.
QString summarizeOfficeC2rLogs(const QString &logDir);

// Returns a clean localized display name for well-known Office suite executables (WINWORD, EXCEL, POWERPNT),
// or an empty string if entry is not one of the core Office suite binaries.
QString officeSuiteDisplayName(const QString &entry, const QString &contextHint = {});

// Returns true for transient Office Click-to-Run installer/integrator worker processes,
// excluding the persistent ClickToRunSvc background service ("OfficeClickToRun.exe /service").
bool isOfficeC2rWorkerProcess(const QString &exeNameLower, const QString &cmdLineLower);

// Builds a Windows Registry Editor (.reg) payload that marks Office 16.0 first-run/privacy
// onboarding complete so Word/Excel/PowerPoint do not display blank WebView2 privacy popups.
QString officeC2rFirstRunRegContent();

} // namespace ExeHarbor
