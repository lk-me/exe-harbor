#pragma once

#include "common.h"

#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QSet>
#include <QStringList>

namespace ExeHarbor {

struct ParsedWindowsLnk {
    bool valid = false;
    QString targetPath;      // Resolved Windows path (e.g. "C:\\Program Files\\App\\app.exe")
    QString arguments;       // Raw arguments from StringData (e.g. "--writer", "/wps")
    QString workingDir;      // Working directory from StringData
    QString description;     // Name / Description from StringData
    QString iconLocation;    // IconLocation from StringData
};

struct RegistryLaunchEntry {
    QString source;          // "registry_app_paths", "registry_registered_app", "registry_clients", "registry_uninstall", "registry_classes_app"
    QString keyId;           // Stable key identifier for pre/post install diffing
    QString displayName;     // Friendly application name (if declared in registry)
    QString targetPath;      // Windows target path (e.g. "C:\\...\\app.exe")
    QString arguments;       // Optional fixed launch arguments (placeholders like %1 stripped)
};

struct DiscoveredSuiteApp {
    QString entry;           // Canonical Linux path inside prefix/drive_c
    QString entryRel;        // Relative path under prefix ("drive_c/...")
    QString launchArgs = QStringLiteral("");      // Optional fixed launch arguments (empty for distinct-.exe apps)
    QString displayName;     // Clean user-facing display name
    QString slug;            // Safe ASCII slug for companion appid suffix
    QString appType;         // "gui" or "console"
    bool hasMainWindow = true;
    int score = 0;
    QStringList sources;     // Contributing discovery signals (desktop_lnk, start_menu_lnk, registry_*, ...)
    bool isPrimary = false;
};

struct SuiteDiscoveryOptions {
    QString primaryEntry;                         // Primary entry already verified/registered
    QString primaryName;                          // Primary app display name
    QString primaryLaunchArgs;                    // Optional primary launch arguments
    QString installerKind;                        // e.g. "office-c2r", "inno", "nsis", "msi", "exe"
    QJsonObject plan;                             // Optional install plan
    const QMap<QString, QString> *beforeFiles = nullptr;      // Pre-install file snapshot (optional)
    const QSet<QString> *beforeRegistryKeys = nullptr;        // Pre-install registry launch key set (optional)
    QSet<QString> existingDbEntriesLower;         // Existing "drive_c/...|args" owned by OTHER appids in same container
    bool prefixExistedBeforeInstall = false;      // Enforce strict diff/ownership when sharing an existing prefix
    int maxApps = 12;                             // Hard cap to prevent SDK/tool dumps from flooding the app list
};

// Pure C++ MS-SHLLINK (.lnk) binary parser with strict sub-object bounds checking.
ParsedWindowsLnk parseWindowsLnkBytes(const QByteArray &blob,
                                      const QString &lnkDirWindows = {},
                                      const QString &userName = {},
                                      QString *errorOut = nullptr);
ParsedWindowsLnk parseWindowsLnkFile(const QString &lnkPath,
                                     const QString &prefix = {},
                                     QString *errorOut = nullptr);

// Scans Wine system.reg & user.reg for standard Windows application launch registrations:
// App Paths, RegisteredApplications + Software\Clients, Uninstall DisplayIcon, and Classes\Applications.
QList<RegistryLaunchEntry> scanRegistryLaunchEntries(const QString &prefix);
QSet<QString> snapshotRegistryLaunchKeys(const QString &prefix);

// Generic multi-application / suite discovery combining Windows Desktop .lnk, Start Menu .lnk,
// and Windows Registry launch registrations (plus Office C2R name enrichment when applicable).
QList<DiscoveredSuiteApp> discoverInstalledSuiteApps(const QString &prefix,
                                                     const SuiteDiscoveryOptions &options);

// Converts a discovered suite app list into JSON array for CLI / audit / API reporting.
QJsonArray discoveredSuiteAppsToJson(const QList<DiscoveredSuiteApp> &apps);

} // namespace ExeHarbor
