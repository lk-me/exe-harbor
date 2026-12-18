#pragma once

#include "common.h"

#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace ExeHarbor {

struct DebContainerSpec {
    QString key;
    QString winVersion;
    QString arch;
    QString wineVersion;
    QString templatePath;
    QString origUser;
};

struct DebAppSpec {
    QString appid;
    QString sourceAppid;
    QString slug;
    QString name;
    QString appType = QStringLiteral("gui");
    bool hasMainWindow = true;
    QString containerKey;
    QString entryRel;
    QString installDirRel;
    QString launchArgs = QStringLiteral("");
    QString launcher;
    QString wrapper;
    QString desktopFile;
    QString iconName;
    QString iconPath;
    QString exeSha256;
    QString sourceExeSha256;
    QString peProductName;
    QString peProductVersion;
    QString peFileVersion;
    QString peCompanyName;
    QString registryDisplayName;
    QString registryDisplayVersion;
    QString registryPublisher;
};

struct DebPackageManifest {
    bool valid = false;
    int schemaVersion = 1;
    QString format = QStringLiteral("exeharbor-wine-deb");
    QString manifestPath;

    // generator section
    QString generatorName = QStringLiteral("ExeHarbor");
    QString generatorVersion;
    int packagerRevision = 1;
    QString builtAt;

    // package section
    QString packageName;
    QString packageVersion;
    QString upstreamVersion;
    QString packagingRevision;
    QString architecture;
    QString section;
    QString publisher;
    QString maintainer;
    QString homepage;
    QString summary;
    QString installRoot;
    QString containerReleaseDir;
    QString releaseMode = QStringLiteral("system"); // "system" or "home"
    QString registryPath;

    // runtime section
    QString runtimeKind = QStringLiteral("wine");
    bool runtimeBundled = false;
    QString runtimeWineVersion;
    QString runtimeWinePath;
    bool runtimeWow64 = false;
    QString runtimeNativeArch;
    QString runtimeTranslationLayer;

    QList<DebContainerSpec> containers;
    QList<DebAppSpec> apps;

    const DebContainerSpec *findContainer(const QString &key) const;
    const DebAppSpec *findApp(const QString &appid) const;
    QJsonObject toJson() const;
};

constexpr const char *DefaultDebPackageRegistryDir = "/usr/share/exeharbor/packages";
constexpr const char *DefaultDebOptAppsDir = "/opt/exeharbor-apps";
constexpr const char *DebManifestFilename = "exeharbor-app.yaml";
constexpr int DebManifestSchemaVersion = 1;

// Returns the system registry directory where ExeHarbor-built .deb packages install <pkg>.yaml.
// Honors EXE_MANAGER_PACKAGE_REGISTRY_DIR for isolated test sandboxes.
QString debPackageRegistryDir(bool *overriddenOut = nullptr);

// Splits a Debian version string (e.g. "3.4.5-1", "24.09+exeharbor1") into upstream version and packaging revision.
void splitDebianVersion(const QString &debianVersion, QString &upstreamOut, QString &revisionOut);

// Deterministic container owner key stored in SQLite containers.appid for a DEB container.
QString debContainerOwnerId(const QString &packageName, const QString &containerKey);

// Deterministic managed appid stored in SQLite apps.appid for a DEB app entry.
QString debManagedAppId(const QString &packageName, const QString &slug);

// Serializes a DebPackageManifest to strict, human-readable YAML 1.2.
QString serializeDebPackageManifestYaml(const DebPackageManifest &manifest);

// Parses and validates a YAML manifest string. Clears errorOut on entry and populates it on failure.
DebPackageManifest parseDebPackageManifestYaml(const QString &yamlText,
                                               const QString &sourcePath = {},
                                               QString *errorOut = nullptr);

// Loads a YAML manifest file from disk. When requireTrustedLocation is true, enforces that the file
// is a non-symlink regular file under the trusted ExeHarbor package registry or /opt/exeharbor-apps/<pkg>/.
DebPackageManifest loadDebPackageManifest(const QString &path,
                                          bool requireTrustedLocation = false,
                                          QString *errorOut = nullptr);

// Discovers all valid installed ExeHarbor DEB manifests on the system.
QList<DebPackageManifest> discoverInstalledDebManifests();

// Computes the authoritative writable Wine prefix path for the current user from a validated manifest.
QString resolveDebContainerPath(const DebPackageManifest &manifest,
                                const DebContainerSpec &container,
                                QString *homeBaseOut = nullptr);

// Reads the deployed version stamp from <prefix>/.exeharbor-seeded (empty if unseeded or unversioned).
QString readDebContainerVersionStamp(const QString &prefix);

// Atomically seeds a DEB Wine container from container.templatePath if not yet seeded.
bool ensureDebContainerSeeded(const DebPackageManifest &manifest,
                              const DebContainerSpec &container,
                              const QString &targetPrefix,
                              QString *errorOut = nullptr);

// Re-validates a DEB container record against its trusted YAML manifest and returns its authoritative prefix path.
// Throws Error if tampered, missing, or outside trusted boundaries.
QString validateDebContainerPrefix(const QJsonObject &containerRecord,
                                   DebPackageManifest *manifestOut = nullptr,
                                   DebContainerSpec *specOut = nullptr);

// Re-validates a DEB app's bundled Wine directory against its trusted YAML manifest.
// Returns canonical Wine directory if bundled & valid, or empty string if system/configured Wine should be used.
QString validateDebWineRuntime(const QJsonObject &appRecord);

} // namespace ExeHarbor
