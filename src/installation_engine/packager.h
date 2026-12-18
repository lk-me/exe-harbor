#pragma once

#include "common.h"

#include <QJsonObject>
#include <QStringList>

namespace ExeHarbor {

struct PeVersionInfo {
    QString productName;
    QString fileDescription;
    QString companyName;
    QString productVersion;
    QString fileVersion;
    QString legalCopyright;
    QString originalFilename;
    bool found = false;
};

struct RegistryAppMetadata {
    QString displayName;
    QString displayVersion;
    QString publisher;
    QString urlInfoAbout;
    QString comments;
    QString installLocation;
    QString displayIcon;
    bool found = false;
};

struct WineReparseTarget {
    bool valid = false;
    quint32 tag = 0;          // IO_REPARSE_TAG_SYMLINK (0xA000000C) or IO_REPARSE_TAG_MOUNT_POINT (0xA0000003)
    bool relative = false;    // SYMLINK_FLAG_RELATIVE (0x1) for symlink reparse points
    QString substituteName;
    QString printName;
};

struct MaterializeReparseStats {
    int scanned = 0;
    int materialized = 0;
    int skipped = 0;
    QStringList materializedPaths;
    QStringList warnings;
};

// Pure C++ PE .rsrc RT_VERSION (VS_VERSION_INFO) parser.
PeVersionInfo extractPeVersionInfo(const QString &pePath);

// Parses Wine 11 user.WINEREPARSE (REPARSE_DATA_BUFFER) binary payloads.
WineReparseTarget parseWineReparseBuffer(const QByteArray &blob, QString *errorOut = nullptr);

// Materializes Wine 11 NTFS reparse points (trailing-'?' entries with user.WINEREPARSE xattr)
// inside dstPrefix/drive_c into portable relative POSIX symlinks before dpkg-deb archiving.
// Reads xattrs from srcPrefix first (fallback to dstPrefix) so staging on xattr-less /tmp still works.
MaterializeReparseStats materializeWineReparsePoints(const QString &srcPrefix, const QString &dstPrefix);

// Parses Wine prefix system.reg / user.reg Uninstall entries matching the installed app.
RegistryAppMetadata extractWineRegistryMetadata(const QString &prefix,
                                                const QString &installDir,
                                                const QString &entry,
                                                const QString &appName = {});

// Debian Policy compliant normalizers and validators.
constexpr const char *DefaultContainerReleaseDir = "/opt/exeharbor-apps";
QString normalizeDebianPackageName(const QString &raw);
QString normalizeDebianVersion(const QString &raw);
QString formatDebianMaintainer(const QString &publisher, const QString &email = {});
bool isValidDebianPackageName(const QString &name);
bool isValidDebianVersion(const QString &version);
bool isValidContainerReleaseDir(const QString &raw, QString *errorMessage = nullptr);

// Inspects 1..N installed apps, extracts PE & Wine registry metadata, and returns editable control defaults.
QJsonObject inspectPackageDeb(const Paths &paths, const QStringList &appIds);

// Builds a standalone .deb containing ONLY the selected app(s) (pruning sibling apps from shared containers)
// and their corresponding Wine runtime, using user-confirmed Debian control metadata.
QJsonObject buildPackageDeb(const Paths &paths, const QJsonObject &spec);

} // namespace ExeHarbor
