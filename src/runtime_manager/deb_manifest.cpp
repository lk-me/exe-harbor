#include "deb_manifest.h"
#include "prefix_manager.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>

#include <algorithm>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ExeHarbor {

namespace {

constexpr qint64 MaxManifestBytes = 256 * 1024;
constexpr int MaxContainersPerPackage = 32;
constexpr int MaxAppsPerPackage = 128;

bool isValidDebPkgName(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^[a-z0-9][a-z0-9+.-]{1,63}$"));
    return re.match(name).hasMatch();
}

bool isValidDebPkgVersion(const QString &version)
{
    static const QRegularExpression re(QStringLiteral("^[0-9][0-9A-Za-z.+~:-]{0,47}$"));
    return re.match(version).hasMatch();
}

bool isSafeAbsoluteInstallRoot(const QString &raw)
{
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty() || !trimmed.startsWith(QLatin1Char('/')) || trimmed.size() > 260)
        return false;
    const QString clean = QDir::cleanPath(trimmed);
    if (clean != trimmed || clean == QStringLiteral("/"))
        return false;
    const QStringList parts = clean.split(QLatin1Char('/'), QString::SkipEmptyParts);
    if (parts.size() < 2)
        return false;
    static const QSet<QString> forbiddenTop{
        QStringLiteral("bin"), QStringLiteral("sbin"), QStringLiteral("usr"),
        QStringLiteral("lib"), QStringLiteral("lib32"), QStringLiteral("lib64"), QStringLiteral("libx32"),
        QStringLiteral("etc"), QStringLiteral("proc"), QStringLiteral("sys"), QStringLiteral("dev"),
        QStringLiteral("boot"), QStringLiteral("run"), QStringLiteral("root")
    };
    if (forbiddenTop.contains(parts.first().toLower()))
        return false;
    for (const QString &seg : parts) {
        if (seg == QStringLiteral(".") || seg == QStringLiteral("..") || seg.startsWith(QLatin1Char('-')))
            return false;
    }
    return true;
}

bool isSafeReleaseDirExpr(const QString &raw, const QString &releaseMode)
{
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 240)
        return false;
    static const QString forbiddenChars = QStringLiteral("`$;|&<>\"'\\*?[]{}()!~#");
    if (releaseMode == QLatin1String("home")) {
        QString body;
        if (trimmed == QStringLiteral("$HOME")) {
            body.clear();
        } else if (trimmed.startsWith(QStringLiteral("$HOME/"))) {
            body = trimmed.mid(6);
        } else {
            return false;
        }
        for (const QChar ch : body) {
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f || forbiddenChars.contains(ch))
                return false;
        }
        for (const QString &seg : body.split(QLatin1Char('/'), QString::SkipEmptyParts)) {
            if (seg == QStringLiteral(".") || seg == QStringLiteral("..") || seg.startsWith(QLatin1Char('-')))
                return false;
        }
        return true;
    }
    if (releaseMode == QLatin1String("system")) {
        if (!trimmed.startsWith(QLatin1Char('/')))
            return false;
        for (const QChar ch : trimmed) {
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f || forbiddenChars.contains(ch))
                return false;
        }
        const QString clean = QDir::cleanPath(trimmed);
        if (clean != trimmed || clean == QStringLiteral("/"))
            return false;
        const QStringList parts = clean.split(QLatin1Char('/'), QString::SkipEmptyParts);
        if (parts.isEmpty())
            return false;
        static const QSet<QString> forbiddenTop{
            QStringLiteral("bin"), QStringLiteral("sbin"), QStringLiteral("usr"),
            QStringLiteral("lib"), QStringLiteral("lib32"), QStringLiteral("lib64"), QStringLiteral("libx32"),
            QStringLiteral("etc"), QStringLiteral("proc"), QStringLiteral("sys"), QStringLiteral("dev"),
            QStringLiteral("boot"), QStringLiteral("run"), QStringLiteral("root")
        };
        if (forbiddenTop.contains(parts.first().toLower()))
            return false;
        for (const QString &seg : parts) {
            if (seg == QStringLiteral(".") || seg == QStringLiteral("..") || seg.startsWith(QLatin1Char('-')))
                return false;
        }
        return true;
    }
    return false;
}

bool isSafeDriveCRelative(const QString &rel, bool allowBareDriveC)
{
    if (rel.isEmpty() || rel.startsWith(QLatin1Char('/')) || rel.contains(QLatin1Char('\\')))
        return false;
    for (const QChar ch : rel) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7f)
            return false;
    }
    const QString clean = QDir::cleanPath(rel);
    if (clean != rel)
        return false;
    if (allowBareDriveC && clean == QStringLiteral("drive_c"))
        return true;
    if (!clean.startsWith(QStringLiteral("drive_c/")))
        return false;
    for (const QString &seg : clean.split(QLatin1Char('/'), QString::SkipEmptyParts)) {
        if (seg == QStringLiteral(".") || seg == QStringLiteral(".."))
            return false;
    }
    return clean.size() > QStringLiteral("drive_c/").size();
}

QString yamlQuote(const QString &raw)
{
    QString out;
    out.reserve(raw.size() + 2);
    out.append(QLatin1Char('"'));
    for (const QChar ch : raw) {
        switch (ch.unicode()) {
        case '\\': out.append(QStringLiteral("\\\\")); break;
        case '"':  out.append(QStringLiteral("\\\"")); break;
        case '\n': out.append(QStringLiteral("\\n")); break;
        case '\r': out.append(QStringLiteral("\\r")); break;
        case '\t': out.append(QStringLiteral("\\t")); break;
        default:
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7f)
                out.append(QStringLiteral("\\u%1").arg(ch.unicode(), 4, 16, QLatin1Char('0')));
            else
                out.append(ch);
            break;
        }
    }
    out.append(QLatin1Char('"'));
    return out;
}

bool unquoteYamlScalar(const QString &raw, QString &out, QString *errorOut)
{
    out.clear();
    if (errorOut)
        errorOut->clear();
    const QString s = raw.trimmed();
    if (s.isEmpty() || s == QLatin1String("null") || s == QLatin1String("~")) {
        out.clear();
        return true;
    }
    if (s.startsWith(QLatin1Char('"'))) {
        if (s.size() < 2) {
            if (errorOut) *errorOut = QStringLiteral("Unterminated double-quoted YAML string.");
            return false;
        }
        QString res;
        res.reserve(s.size());
        bool closed = false;
        for (int i = 1; i < s.size(); ++i) {
            const QChar ch = s.at(i);
            if (ch == QLatin1Char('"')) {
                const QString trailing = s.mid(i + 1).trimmed();
                if (!trailing.isEmpty() && !trailing.startsWith(QLatin1Char('#'))) {
                    if (errorOut) *errorOut = QStringLiteral("Unexpected trailing tokens after double-quoted YAML string.");
                    return false;
                }
                closed = true;
                break;
            }
            if (ch == QLatin1Char('\\')) {
                if (i + 1 >= s.size()) {
                    if (errorOut) *errorOut = QStringLiteral("Truncated escape sequence in YAML string.");
                    return false;
                }
                const QChar esc = s.at(++i);
                switch (esc.unicode()) {
                case '\\': res.append(QLatin1Char('\\')); break;
                case '"':  res.append(QLatin1Char('"')); break;
                case 'n':  res.append(QLatin1Char('\n')); break;
                case 'r':  res.append(QLatin1Char('\r')); break;
                case 't':  res.append(QLatin1Char('\t')); break;
                case '/':  res.append(QLatin1Char('/')); break;
                case 'u': {
                    if (i + 4 >= s.size()) {
                        if (errorOut) *errorOut = QStringLiteral("Truncated \\uXXXX escape in YAML string.");
                        return false;
                    }
                    const QString hex = s.mid(i + 1, 4);
                    for (const QChar hx : hex) {
                        const ushort u = hx.unicode();
                        const bool isHex = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
                        if (!isHex) {
                            if (errorOut) *errorOut = QStringLiteral("Invalid \\uXXXX escape in YAML string.");
                            return false;
                        }
                    }
                    bool ok = false;
                    const uint code = hex.toUInt(&ok, 16);
                    if (!ok || code == 0) {
                        if (errorOut) *errorOut = QStringLiteral("Invalid or NUL \\uXXXX escape in YAML string.");
                        return false;
                    }
                    res.append(QChar(code));
                    i += 4;
                    break;
                }
                default:
                    res.append(esc);
                    break;
                }
            } else {
                res.append(ch);
            }
        }
        if (!closed) {
            if (errorOut) *errorOut = QStringLiteral("Unterminated double-quoted YAML string.");
            return false;
        }
        out = res;
        return true;
    }
    if (s.startsWith(QLatin1Char('\''))) {
        if (s.size() < 2) {
            if (errorOut) *errorOut = QStringLiteral("Unterminated single-quoted YAML string.");
            return false;
        }
        QString res;
        res.reserve(s.size());
        bool closed = false;
        for (int i = 1; i < s.size(); ++i) {
            const QChar ch = s.at(i);
            if (ch == QLatin1Char('\'')) {
                if (i + 1 < s.size() && s.at(i + 1) == QLatin1Char('\'')) {
                    res.append(QLatin1Char('\''));
                    ++i;
                    continue;
                }
                const QString trailing = s.mid(i + 1).trimmed();
                if (!trailing.isEmpty() && !trailing.startsWith(QLatin1Char('#'))) {
                    if (errorOut) *errorOut = QStringLiteral("Unexpected trailing tokens after single-quoted YAML string.");
                    return false;
                }
                closed = true;
                break;
            }
            res.append(ch);
        }
        if (!closed) {
            if (errorOut) *errorOut = QStringLiteral("Unterminated single-quoted YAML string.");
            return false;
        }
        out = res;
        return true;
    }
    // Plain scalar: strip inline comment when '#' is preceded by whitespace.
    int commentIdx = -1;
    for (int i = 0; i < s.size(); ++i) {
        if (s.at(i) == QLatin1Char('#') && (i == 0 || s.at(i - 1).isSpace())) {
            commentIdx = i;
            break;
        }
    }
    out = (commentIdx >= 0 ? s.left(commentIdx) : s).trimmed();
    return true;
}

bool parseYamlBool(const QString &val, bool defaultVal = false)
{
    const QString lower = val.trimmed().toLower();
    if (lower == QLatin1String("true") || lower == QLatin1String("yes") || lower == QLatin1String("1"))
        return true;
    if (lower == QLatin1String("false") || lower == QLatin1String("no") || lower == QLatin1String("0"))
        return false;
    return defaultVal;
}

bool splitKeyValue(const QString &content, QString &keyOut, QString &valOut)
{
    keyOut.clear();
    valOut.clear();
    const int colon = content.indexOf(QLatin1Char(':'));
    if (colon <= 0)
        return false;
    if (colon + 1 < content.size() && !content.at(colon + 1).isSpace())
        return false;
    keyOut = content.left(colon).trimmed();
    valOut = content.mid(colon + 1).trimmed();
    return !keyOut.isEmpty();
}

QString currentUnixUsername()
{
    if (const struct passwd *pw = ::getpwuid(::geteuid())) {
        const QString name = QString::fromLocal8Bit(pw->pw_name).trimmed();
        if (safeComponent(name))
            return name;
    }
    const QString envUser = qEnvironmentVariable("USER").trimmed();
    if (safeComponent(envUser))
        return envUser;
    return QStringLiteral("user");
}

QString effectiveHomeDir()
{
    const QString envHome = qEnvironmentVariable("HOME").trimmed();
    if (!envHome.isEmpty() && envHome.startsWith(QLatin1Char('/')))
        return QDir::cleanPath(envHome);
    return QDir::cleanPath(QDir::homePath());
}

bool isTrustedManifestFile(const QString &path)
{
    const QFileInfo fi(path);
    if (!fi.isAbsolute() || fi.isSymLink() || !fi.isFile() || fi.size() <= 0 || fi.size() > MaxManifestBytes)
        return false;

    bool overridden = false;
    const QString regDir = debPackageRegistryDir(&overridden);
    const QString regCanon = QFileInfo(regDir).canonicalFilePath();
    const QString parentCanon = QFileInfo(fi.absolutePath()).canonicalFilePath();
    const QString fname = fi.fileName();
    if (!regCanon.isEmpty() && parentCanon == regCanon && fname.endsWith(QStringLiteral(".yaml"))) {
        const QString pkg = fname.left(fname.size() - 5);
        if (isValidDebPkgName(pkg))
            return true;
    }
    if (!overridden) {
        const QString optBase = QFileInfo(QString::fromLatin1(DefaultDebOptAppsDir)).canonicalFilePath();
        const QFileInfo pkgDirInfo(fi.absolutePath());
        if (!optBase.isEmpty() && !pkgDirInfo.isSymLink() && fname == QLatin1String(DebManifestFilename)) {
            const QString grandCanon = QFileInfo(pkgDirInfo.absolutePath()).canonicalFilePath();
            if (grandCanon == optBase && isValidDebPkgName(pkgDirInfo.fileName()))
                return true;
        }
    }
    return false;
}

} // namespace

const DebContainerSpec *DebPackageManifest::findContainer(const QString &key) const
{
    for (const auto &c : containers) {
        if (c.key == key)
            return &c;
    }
    return nullptr;
}

const DebAppSpec *DebPackageManifest::findApp(const QString &appid) const
{
    for (const auto &a : apps) {
        if (a.appid == appid)
            return &a;
    }
    return nullptr;
}

QJsonObject DebPackageManifest::toJson() const
{
    QJsonArray containerArr;
    for (const auto &c : containers) {
        containerArr.append(QJsonObject{
            {QStringLiteral("key"), c.key},
            {QStringLiteral("win_version"), c.winVersion},
            {QStringLiteral("arch"), c.arch},
            {QStringLiteral("wine_version"), c.wineVersion},
            {QStringLiteral("template_path"), c.templatePath},
            {QStringLiteral("orig_user"), c.origUser},
        });
    }
    QJsonArray appArr;
    for (const auto &a : apps) {
        appArr.append(QJsonObject{
            {QStringLiteral("appid"), a.appid},
            {QStringLiteral("source_appid"), a.sourceAppid},
            {QStringLiteral("slug"), a.slug},
            {QStringLiteral("name"), a.name},
            {QStringLiteral("app_type"), a.appType},
            {QStringLiteral("has_main_window"), a.hasMainWindow},
            {QStringLiteral("container_key"), a.containerKey},
            {QStringLiteral("entry_rel"), a.entryRel},
            {QStringLiteral("install_dir_rel"), a.installDirRel},
            {QStringLiteral("launch_args"), a.launchArgs},
            {QStringLiteral("launcher"), a.launcher},
            {QStringLiteral("wrapper"), a.wrapper},
            {QStringLiteral("desktop_file"), a.desktopFile},
            {QStringLiteral("icon_name"), a.iconName},
            {QStringLiteral("icon_path"), a.iconPath},
            {QStringLiteral("exe_sha256"), a.exeSha256},
            {QStringLiteral("source_exe_sha256"), a.sourceExeSha256},
            {QStringLiteral("pe_product_name"), a.peProductName},
            {QStringLiteral("pe_product_version"), a.peProductVersion},
            {QStringLiteral("pe_file_version"), a.peFileVersion},
            {QStringLiteral("pe_company_name"), a.peCompanyName},
            {QStringLiteral("registry_display_name"), a.registryDisplayName},
            {QStringLiteral("registry_display_version"), a.registryDisplayVersion},
            {QStringLiteral("registry_publisher"), a.registryPublisher},
        });
    }
    return QJsonObject{
        {QStringLiteral("valid"), valid},
        {QStringLiteral("schema_version"), schemaVersion},
        {QStringLiteral("format"), format},
        {QStringLiteral("manifest_path"), manifestPath},
        {QStringLiteral("generator"), QJsonObject{
            {QStringLiteral("name"), generatorName},
            {QStringLiteral("version"), generatorVersion},
            {QStringLiteral("packager_revision"), packagerRevision},
            {QStringLiteral("built_at"), builtAt},
        }},
        {QStringLiteral("package"), QJsonObject{
            {QStringLiteral("name"), packageName},
            {QStringLiteral("version"), packageVersion},
            {QStringLiteral("upstream_version"), upstreamVersion},
            {QStringLiteral("packaging_revision"), packagingRevision},
            {QStringLiteral("architecture"), architecture},
            {QStringLiteral("section"), section},
            {QStringLiteral("publisher"), publisher},
            {QStringLiteral("maintainer"), maintainer},
            {QStringLiteral("homepage"), homepage},
            {QStringLiteral("summary"), summary},
            {QStringLiteral("install_root"), installRoot},
            {QStringLiteral("container_release_dir"), containerReleaseDir},
            {QStringLiteral("release_mode"), releaseMode},
            {QStringLiteral("registry_path"), registryPath},
        }},
        {QStringLiteral("runtime"), QJsonObject{
            {QStringLiteral("kind"), runtimeKind},
            {QStringLiteral("bundled"), runtimeBundled},
            {QStringLiteral("wine_version"), runtimeWineVersion},
            {QStringLiteral("wine_path"), runtimeWinePath},
            {QStringLiteral("wow64"), runtimeWow64},
            {QStringLiteral("native_arch"), runtimeNativeArch},
            {QStringLiteral("translation_layer"), runtimeTranslationLayer},
        }},
        {QStringLiteral("containers"), containerArr},
        {QStringLiteral("apps"), appArr},
    };
}

QString debPackageRegistryDir(bool *overriddenOut)
{
    const QString env = qEnvironmentVariable("EXE_MANAGER_PACKAGE_REGISTRY_DIR").trimmed();
    if (!env.isEmpty() && env.startsWith(QLatin1Char('/'))) {
        if (overriddenOut)
            *overriddenOut = true;
        return QDir::cleanPath(env);
    }
    if (overriddenOut)
        *overriddenOut = false;
    return QString::fromLatin1(DefaultDebPackageRegistryDir);
}

void splitDebianVersion(const QString &debianVersion, QString &upstreamOut, QString &revisionOut)
{
    upstreamOut.clear();
    revisionOut.clear();
    QString trimmed = debianVersion.trimmed();
    if (trimmed.isEmpty())
        return;
    // Strip optional Debian epoch prefix (e.g. "1:2.3.4-1" -> "2.3.4-1").
    const int colon = trimmed.indexOf(QLatin1Char(':'));
    if (colon > 0)
        trimmed = trimmed.mid(colon + 1);
    const int dash = trimmed.lastIndexOf(QLatin1Char('-'));
    if (dash > 0) {
        upstreamOut = trimmed.left(dash);
        revisionOut = trimmed.mid(dash + 1);
    } else {
        upstreamOut = trimmed;
        revisionOut = QStringLiteral("0");
    }
}

QString debContainerOwnerId(const QString &packageName, const QString &containerKey)
{
    return QStringLiteral("deb-pkg-%1-%2").arg(packageName, containerKey);
}

QString debManagedAppId(const QString &packageName, const QString &slug)
{
    return QStringLiteral("deb-%1-%2").arg(packageName, slug);
}

QString serializeDebPackageManifestYaml(const DebPackageManifest &m)
{
    QStringList lines;
    lines << QStringLiteral("# ExeHarbor Wine Application Package Manifest (v1)")
          << QStringLiteral("# Version & runtime provenance metadata for Linux DEB management")
          << QStringLiteral("schema_version: %1").arg(m.schemaVersion)
          << QStringLiteral("format: %1").arg(yamlQuote(m.format))
          << QStringLiteral("generator:")
          << QStringLiteral("  name: %1").arg(yamlQuote(m.generatorName))
          << QStringLiteral("  version: %1").arg(yamlQuote(m.generatorVersion))
          << QStringLiteral("  packager_revision: %1").arg(m.packagerRevision)
          << QStringLiteral("  built_at: %1").arg(yamlQuote(m.builtAt))
          << QStringLiteral("package:")
          << QStringLiteral("  name: %1").arg(yamlQuote(m.packageName))
          << QStringLiteral("  version: %1").arg(yamlQuote(m.packageVersion))
          << QStringLiteral("  upstream_version: %1").arg(yamlQuote(m.upstreamVersion))
          << QStringLiteral("  packaging_revision: %1").arg(yamlQuote(m.packagingRevision))
          << QStringLiteral("  architecture: %1").arg(yamlQuote(m.architecture))
          << QStringLiteral("  section: %1").arg(yamlQuote(m.section))
          << QStringLiteral("  publisher: %1").arg(yamlQuote(m.publisher))
          << QStringLiteral("  maintainer: %1").arg(yamlQuote(m.maintainer))
          << QStringLiteral("  homepage: %1").arg(yamlQuote(m.homepage))
          << QStringLiteral("  summary: %1").arg(yamlQuote(m.summary))
          << QStringLiteral("  install_root: %1").arg(yamlQuote(m.installRoot))
          << QStringLiteral("  container_release_dir: %1").arg(yamlQuote(m.containerReleaseDir))
          << QStringLiteral("  release_mode: %1").arg(yamlQuote(m.releaseMode))
          << QStringLiteral("  registry_path: %1").arg(yamlQuote(m.registryPath))
          << QStringLiteral("runtime:")
          << QStringLiteral("  kind: %1").arg(yamlQuote(m.runtimeKind))
          << QStringLiteral("  bundled: %1").arg(m.runtimeBundled ? QStringLiteral("true") : QStringLiteral("false"))
          << QStringLiteral("  wine_version: %1").arg(yamlQuote(m.runtimeWineVersion))
          << QStringLiteral("  wine_path: %1").arg(yamlQuote(m.runtimeWinePath))
          << QStringLiteral("  wow64: %1").arg(m.runtimeWow64 ? QStringLiteral("true") : QStringLiteral("false"))
          << QStringLiteral("  native_arch: %1").arg(yamlQuote(m.runtimeNativeArch))
          << QStringLiteral("  translation_layer: %1").arg(yamlQuote(m.runtimeTranslationLayer));

    if (m.containers.isEmpty()) {
        lines << QStringLiteral("containers: []");
    } else {
        lines << QStringLiteral("containers:");
        for (const auto &c : m.containers) {
            lines << QStringLiteral("  - key: %1").arg(yamlQuote(c.key))
                  << QStringLiteral("    win_version: %1").arg(yamlQuote(c.winVersion))
                  << QStringLiteral("    arch: %1").arg(yamlQuote(c.arch))
                  << QStringLiteral("    wine_version: %1").arg(yamlQuote(c.wineVersion))
                  << QStringLiteral("    template_path: %1").arg(yamlQuote(c.templatePath))
                  << QStringLiteral("    orig_user: %1").arg(yamlQuote(c.origUser));
        }
    }

    if (m.apps.isEmpty()) {
        lines << QStringLiteral("apps: []");
    } else {
        lines << QStringLiteral("apps:");
        for (const auto &a : m.apps) {
            lines << QStringLiteral("  - appid: %1").arg(yamlQuote(a.appid))
                  << QStringLiteral("    source_appid: %1").arg(yamlQuote(a.sourceAppid))
                  << QStringLiteral("    slug: %1").arg(yamlQuote(a.slug))
                  << QStringLiteral("    name: %1").arg(yamlQuote(a.name))
                  << QStringLiteral("    app_type: %1").arg(yamlQuote(a.appType))
                  << QStringLiteral("    has_main_window: %1").arg(a.hasMainWindow ? QStringLiteral("true") : QStringLiteral("false"))
                  << QStringLiteral("    container_key: %1").arg(yamlQuote(a.containerKey))
                  << QStringLiteral("    entry_rel: %1").arg(yamlQuote(a.entryRel))
                  << QStringLiteral("    install_dir_rel: %1").arg(yamlQuote(a.installDirRel))
                  << QStringLiteral("    launch_args: %1").arg(yamlQuote(a.launchArgs))
                  << QStringLiteral("    launcher: %1").arg(yamlQuote(a.launcher))
                  << QStringLiteral("    wrapper: %1").arg(yamlQuote(a.wrapper))
                  << QStringLiteral("    desktop_file: %1").arg(yamlQuote(a.desktopFile))
                  << QStringLiteral("    icon_name: %1").arg(yamlQuote(a.iconName))
                  << QStringLiteral("    icon_path: %1").arg(yamlQuote(a.iconPath))
                  << QStringLiteral("    exe_sha256: %1").arg(yamlQuote(a.exeSha256))
                  << QStringLiteral("    source_exe_sha256: %1").arg(yamlQuote(a.sourceExeSha256))
                  << QStringLiteral("    pe_product_name: %1").arg(yamlQuote(a.peProductName))
                  << QStringLiteral("    pe_product_version: %1").arg(yamlQuote(a.peProductVersion))
                  << QStringLiteral("    pe_file_version: %1").arg(yamlQuote(a.peFileVersion))
                  << QStringLiteral("    pe_company_name: %1").arg(yamlQuote(a.peCompanyName))
                  << QStringLiteral("    registry_display_name: %1").arg(yamlQuote(a.registryDisplayName))
                  << QStringLiteral("    registry_display_version: %1").arg(yamlQuote(a.registryDisplayVersion))
                  << QStringLiteral("    registry_publisher: %1").arg(yamlQuote(a.registryPublisher));
        }
    }
    return lines.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

DebPackageManifest parseDebPackageManifestYaml(const QString &yamlText,
                                               const QString &sourcePath,
                                               QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    auto fail = [&](const QString &msg) -> DebPackageManifest {
        if (errorOut)
            *errorOut = msg;
        return DebPackageManifest{};
    };

    if (yamlText.isEmpty())
        return fail(QStringLiteral("YAML manifest is empty."));
    if (yamlText.size() > MaxManifestBytes)
        return fail(QStringLiteral("YAML manifest exceeds maximum allowed size."));
    if (yamlText.contains(QChar(0)))
        return fail(QStringLiteral("YAML manifest contains NUL bytes."));

    DebPackageManifest m;
    m.schemaVersion = 0;
    m.format.clear();
    m.manifestPath = sourcePath;

    QString section;
    const QStringList rawLines = yamlText.split(QLatin1Char('\n'));
    int lineNo = 0;
    for (QString rawLine : rawLines) {
        ++lineNo;
        if (rawLine.endsWith(QLatin1Char('\r')))
            rawLine.chop(1);
        int indent = 0;
        while (indent < rawLine.size() && rawLine.at(indent) == QLatin1Char(' '))
            ++indent;
        if (indent < rawLine.size() && rawLine.at(indent) == QLatin1Char('\t'))
            return fail(QStringLiteral("Line %1: tabs are not allowed for YAML indentation.").arg(lineNo));
        const QString content = rawLine.mid(indent).trimmed();
        if (content.isEmpty() || content.startsWith(QLatin1Char('#')))
            continue;
        if (content == QLatin1String("---") || content == QLatin1String("..."))
            continue;

        if (indent == 0) {
            QString k, v;
            if (!splitKeyValue(content, k, v))
                return fail(QStringLiteral("Line %1: malformed top-level YAML entry.").arg(lineNo));
            if (k == QLatin1String("generator") || k == QLatin1String("package")
                    || k == QLatin1String("runtime") || k == QLatin1String("containers")
                    || k == QLatin1String("apps")) {
                section = k;
                if (!v.isEmpty() && v != QLatin1String("[]") && v != QLatin1String("{}"))
                    return fail(QStringLiteral("Line %1: unexpected inline value for section '%2'.").arg(lineNo).arg(k));
                continue;
            }
            section.clear();
            QString decoded;
            QString qErr;
            if (!unquoteYamlScalar(v, decoded, &qErr))
                return fail(QStringLiteral("Line %1: %2").arg(lineNo).arg(qErr));
            if (k == QLatin1String("schema_version")) {
                bool ok = false;
                m.schemaVersion = decoded.toInt(&ok);
                if (!ok)
                    return fail(QStringLiteral("Line %1: invalid schema_version.").arg(lineNo));
            } else if (k == QLatin1String("format")) {
                m.format = decoded;
            }
            continue;
        }

        if (section == QLatin1String("generator") || section == QLatin1String("package")
                || section == QLatin1String("runtime")) {
            QString k, v;
            if (!splitKeyValue(content, k, v))
                return fail(QStringLiteral("Line %1: malformed YAML mapping in '%2'.").arg(lineNo).arg(section));
            QString decoded;
            QString qErr;
            if (!unquoteYamlScalar(v, decoded, &qErr))
                return fail(QStringLiteral("Line %1: %2").arg(lineNo).arg(qErr));
            if (section == QLatin1String("generator")) {
                if (k == QLatin1String("name")) m.generatorName = decoded;
                else if (k == QLatin1String("version")) m.generatorVersion = decoded;
                else if (k == QLatin1String("packager_revision")) m.packagerRevision = decoded.toInt();
                else if (k == QLatin1String("built_at")) m.builtAt = decoded;
            } else if (section == QLatin1String("package")) {
                if (k == QLatin1String("name")) m.packageName = decoded;
                else if (k == QLatin1String("version")) m.packageVersion = decoded;
                else if (k == QLatin1String("upstream_version")) m.upstreamVersion = decoded;
                else if (k == QLatin1String("packaging_revision")) m.packagingRevision = decoded;
                else if (k == QLatin1String("architecture")) m.architecture = decoded;
                else if (k == QLatin1String("section")) m.section = decoded;
                else if (k == QLatin1String("publisher")) m.publisher = decoded;
                else if (k == QLatin1String("maintainer")) m.maintainer = decoded;
                else if (k == QLatin1String("homepage")) m.homepage = decoded;
                else if (k == QLatin1String("summary")) m.summary = decoded;
                else if (k == QLatin1String("install_root")) m.installRoot = decoded;
                else if (k == QLatin1String("container_release_dir")) m.containerReleaseDir = decoded;
                else if (k == QLatin1String("release_mode")) m.releaseMode = decoded;
                else if (k == QLatin1String("registry_path")) m.registryPath = decoded;
            } else if (section == QLatin1String("runtime")) {
                if (k == QLatin1String("kind")) m.runtimeKind = decoded;
                else if (k == QLatin1String("bundled")) m.runtimeBundled = parseYamlBool(decoded, false);
                else if (k == QLatin1String("wine_version")) m.runtimeWineVersion = decoded;
                else if (k == QLatin1String("wine_path")) m.runtimeWinePath = decoded;
                else if (k == QLatin1String("wow64")) m.runtimeWow64 = parseYamlBool(decoded, false);
                else if (k == QLatin1String("native_arch")) m.runtimeNativeArch = decoded;
                else if (k == QLatin1String("translation_layer")) m.runtimeTranslationLayer = decoded;
            }
            continue;
        }

        if (section == QLatin1String("containers") || section == QLatin1String("apps")) {
            QString itemContent = content;
            if (itemContent.startsWith(QStringLiteral("- ")) || itemContent == QLatin1String("-")) {
                if (section == QLatin1String("containers")) {
                    if (m.containers.size() >= MaxContainersPerPackage)
                        return fail(QStringLiteral("Too many containers declared in YAML manifest."));
                    m.containers.append(DebContainerSpec{});
                } else {
                    if (m.apps.size() >= MaxAppsPerPackage)
                        return fail(QStringLiteral("Too many apps declared in YAML manifest."));
                    m.apps.append(DebAppSpec{});
                }
                itemContent = itemContent.mid(1).trimmed();
                if (itemContent.isEmpty())
                    continue;
            }
            QString k, v;
            if (!splitKeyValue(itemContent, k, v))
                return fail(QStringLiteral("Line %1: malformed sequence mapping in '%2'.").arg(lineNo).arg(section));
            QString decoded;
            QString qErr;
            if (!unquoteYamlScalar(v, decoded, &qErr))
                return fail(QStringLiteral("Line %1: %2").arg(lineNo).arg(qErr));
            if (section == QLatin1String("containers")) {
                if (m.containers.isEmpty())
                    return fail(QStringLiteral("Line %1: container field before sequence item '-'.").arg(lineNo));
                auto &c = m.containers.last();
                if (k == QLatin1String("key")) c.key = decoded;
                else if (k == QLatin1String("win_version")) c.winVersion = decoded;
                else if (k == QLatin1String("arch")) c.arch = decoded;
                else if (k == QLatin1String("wine_version")) c.wineVersion = decoded;
                else if (k == QLatin1String("template_path")) c.templatePath = decoded;
                else if (k == QLatin1String("orig_user")) c.origUser = decoded;
            } else {
                if (m.apps.isEmpty())
                    return fail(QStringLiteral("Line %1: app field before sequence item '-'.").arg(lineNo));
                auto &a = m.apps.last();
                if (k == QLatin1String("appid")) a.appid = decoded;
                else if (k == QLatin1String("source_appid")) a.sourceAppid = decoded;
                else if (k == QLatin1String("slug")) a.slug = decoded;
                else if (k == QLatin1String("name")) a.name = decoded;
                else if (k == QLatin1String("app_type")) a.appType = decoded;
                else if (k == QLatin1String("has_main_window")) a.hasMainWindow = parseYamlBool(decoded, true);
                else if (k == QLatin1String("container_key")) a.containerKey = decoded;
                else if (k == QLatin1String("entry_rel")) a.entryRel = decoded;
                else if (k == QLatin1String("install_dir_rel")) a.installDirRel = decoded;
                else if (k == QLatin1String("launch_args")) a.launchArgs = decoded;
                else if (k == QLatin1String("launcher")) a.launcher = decoded;
                else if (k == QLatin1String("wrapper")) a.wrapper = decoded;
                else if (k == QLatin1String("desktop_file")) a.desktopFile = decoded;
                else if (k == QLatin1String("icon_name")) a.iconName = decoded;
                else if (k == QLatin1String("icon_path")) a.iconPath = decoded;
                else if (k == QLatin1String("exe_sha256")) a.exeSha256 = decoded;
                else if (k == QLatin1String("source_exe_sha256")) a.sourceExeSha256 = decoded;
                else if (k == QLatin1String("pe_product_name")) a.peProductName = decoded;
                else if (k == QLatin1String("pe_product_version")) a.peProductVersion = decoded;
                else if (k == QLatin1String("pe_file_version")) a.peFileVersion = decoded;
                else if (k == QLatin1String("pe_company_name")) a.peCompanyName = decoded;
                else if (k == QLatin1String("registry_display_name")) a.registryDisplayName = decoded;
                else if (k == QLatin1String("registry_display_version")) a.registryDisplayVersion = decoded;
                else if (k == QLatin1String("registry_publisher")) a.registryPublisher = decoded;
            }
            continue;
        }
        return fail(QStringLiteral("Line %1: unexpected indentation outside any YAML section.").arg(lineNo));
    }

    // Strict schema & security validation
    if (m.schemaVersion != DebManifestSchemaVersion)
        return fail(QStringLiteral("Unsupported YAML schema_version: %1").arg(m.schemaVersion));
    if (m.format != QLatin1String("exeharbor-wine-deb"))
        return fail(QStringLiteral("Unsupported manifest format: %1").arg(m.format));
    if (!isValidDebPkgName(m.packageName))
        return fail(QStringLiteral("Invalid Debian package name in manifest: %1").arg(m.packageName));
    if (!isValidDebPkgVersion(m.packageVersion))
        return fail(QStringLiteral("Invalid Debian package version in manifest: %1").arg(m.packageVersion));
    if (!isSafeAbsoluteInstallRoot(m.installRoot))
        return fail(QStringLiteral("Invalid package install_root in manifest: %1").arg(m.installRoot));
    if (m.releaseMode != QLatin1String("system") && m.releaseMode != QLatin1String("home"))
        return fail(QStringLiteral("Invalid release_mode in manifest: %1").arg(m.releaseMode));
    if (!isSafeReleaseDirExpr(m.containerReleaseDir, m.releaseMode))
        return fail(QStringLiteral("Invalid container_release_dir in manifest: %1").arg(m.containerReleaseDir));
    if (m.upstreamVersion.isEmpty())
        splitDebianVersion(m.packageVersion, m.upstreamVersion, m.packagingRevision);

    if (m.runtimeBundled) {
        const QString expectedWine = m.installRoot + QStringLiteral("/wine");
        if (QDir::cleanPath(m.runtimeWinePath) != expectedWine)
            return fail(QStringLiteral("Bundled runtime.wine_path escapes package install_root."));
    }

    if (m.containers.isEmpty())
        return fail(QStringLiteral("Manifest declares no containers."));
    QSet<QString> containerKeySet;
    for (const auto &c : m.containers) {
        if (!safeComponent(c.key) || !safeComponent(c.winVersion)
                || (c.arch != QLatin1String("x86") && c.arch != QLatin1String("x64")))
            return fail(QStringLiteral("Invalid container spec in manifest: %1").arg(c.key));
        if (containerKeySet.contains(c.key))
            return fail(QStringLiteral("Duplicate container key in manifest: %1").arg(c.key));
        const QString expectedTpl = m.installRoot + QStringLiteral("/template/") + c.key;
        if (QDir::cleanPath(c.templatePath) != expectedTpl)
            return fail(QStringLiteral("Container template_path escapes package install_root: %1").arg(c.templatePath));
        if (!c.origUser.isEmpty() && !safeComponent(c.origUser))
            return fail(QStringLiteral("Invalid container orig_user: %1").arg(c.origUser));
        containerKeySet.insert(c.key);
    }

    if (m.apps.isEmpty())
        return fail(QStringLiteral("Manifest declares no applications."));
    static const QSet<QString> validAppTypes{
        QStringLiteral("gui"), QStringLiteral("console"), QStringLiteral("service"), QStringLiteral("component")
    };
    QSet<QString> seenAppIds;
    for (auto &a : m.apps) {
        if (!safeComponent(a.slug))
            return fail(QStringLiteral("Invalid app slug in manifest: %1").arg(a.slug));
        if (a.appid.isEmpty())
            a.appid = debManagedAppId(m.packageName, a.slug);
        if (!safeComponent(a.appid) || !a.appid.startsWith(QStringLiteral("deb-") + m.packageName + QLatin1Char('-'))
                || seenAppIds.contains(a.appid))
            return fail(QStringLiteral("Invalid or duplicate appid in manifest: %1").arg(a.appid));
        seenAppIds.insert(a.appid);
        if (a.name.trimmed().isEmpty())
            return fail(QStringLiteral("Empty app name in manifest for %1").arg(a.appid));
        if (!containerKeySet.contains(a.containerKey))
            return fail(QStringLiteral("App %1 references unknown container_key '%2'.").arg(a.appid, a.containerKey));
        if (!isSafeDriveCRelative(a.entryRel, false))
            return fail(QStringLiteral("Invalid app entry_rel in manifest: %1").arg(a.entryRel));
        if (a.installDirRel.isEmpty()) {
            const QString parent = QFileInfo(a.entryRel).path();
            a.installDirRel = (parent.isEmpty() || parent == QStringLiteral(".")) ? QStringLiteral("drive_c") : parent;
        }
        if (!isSafeDriveCRelative(a.installDirRel, true))
            return fail(QStringLiteral("Invalid app install_dir_rel in manifest: %1").arg(a.installDirRel));
        if (a.appType.isEmpty())
            a.appType = QStringLiteral("gui");
        if (!validAppTypes.contains(a.appType))
            return fail(QStringLiteral("Invalid app_type in manifest: %1").arg(a.appType));
    }

    m.valid = true;
    return m;
}

DebPackageManifest loadDebPackageManifest(const QString &path,
                                          bool requireTrustedLocation,
                                          QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    auto fail = [&](const QString &msg) -> DebPackageManifest {
        if (errorOut)
            *errorOut = msg;
        return DebPackageManifest{};
    };
    const QFileInfo fi(path);
    if (path.isEmpty() || !fi.isFile() || fi.isSymLink())
        return fail(QStringLiteral("Manifest file does not exist or is a symlink: %1").arg(path));
    if (fi.size() <= 0 || fi.size() > MaxManifestBytes)
        return fail(QStringLiteral("Manifest file size out of bounds: %1").arg(path));
    if (requireTrustedLocation && !isTrustedManifestFile(path))
        return fail(QStringLiteral("Manifest file is outside trusted ExeHarbor package registry: %1").arg(path));

    QFile f(fi.canonicalFilePath());
    if (!f.open(QIODevice::ReadOnly))
        return fail(QStringLiteral("Unable to open manifest file: %1").arg(path));
    const QByteArray raw = f.read(MaxManifestBytes + 1);
    if (raw.isEmpty() || raw.size() > MaxManifestBytes)
        return fail(QStringLiteral("Manifest read failed or exceeded size limit: %1").arg(path));
    auto parsed = parseDebPackageManifestYaml(QString::fromUtf8(raw), fi.canonicalFilePath(), errorOut);
    if (!parsed.valid)
        return parsed;

    // When loaded from a trusted registry path <reg>/<pkg>.yaml, enforce filename matches package.name.
    if (requireTrustedLocation) {
        const QString fname = fi.fileName();
        if (fname != QLatin1String(DebManifestFilename)) {
            const QString expectedFname = parsed.packageName + QStringLiteral(".yaml");
            if (fname != expectedFname)
                return fail(QStringLiteral("Registry manifest filename '%1' does not match package.name '%2'.")
                                .arg(fname, parsed.packageName));
        } else {
            const QString parentName = QFileInfo(fi.absolutePath()).fileName();
            if (parentName != parsed.packageName)
                return fail(QStringLiteral("Manifest directory '%1' does not match package.name '%2'.")
                                .arg(parentName, parsed.packageName));
        }
    }
    return parsed;
}

QList<DebPackageManifest> discoverInstalledDebManifests()
{
    QList<DebPackageManifest> results;
    QSet<QString> seenPackages;

    bool overridden = false;
    const QString regDirPath = debPackageRegistryDir(&overridden);
    const QDir regDir(regDirPath);
    if (regDir.exists()) {
        const auto files = regDir.entryInfoList({QStringLiteral("*.yaml")},
                                                QDir::Files | QDir::NoSymLinks, QDir::Name);
        for (const QFileInfo &fi : files) {
            const auto m = loadDebPackageManifest(fi.absoluteFilePath(), true);
            if (!m.valid || seenPackages.contains(m.packageName))
                continue;
            const QFileInfo rootInfo(m.installRoot);
            if (!rootInfo.isDir() || rootInfo.isSymLink())
                continue;
            seenPackages.insert(m.packageName);
            results.append(m);
        }
    }

    // Fallback scan of /opt/exeharbor-apps/*/exeharbor-app.yaml when not running under an isolated test registry override.
    if (!overridden) {
        const QDir optDir(QString::fromLatin1(DefaultDebOptAppsDir));
        if (optDir.exists()) {
            const auto pkgDirs = optDir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks, QDir::Name);
            for (const QFileInfo &dirInfo : pkgDirs) {
                const QString pkgName = dirInfo.fileName();
                if (!isValidDebPkgName(pkgName) || seenPackages.contains(pkgName))
                    continue;
                const QString manifestPath = dirInfo.absoluteFilePath() + QLatin1Char('/') + QLatin1String(DebManifestFilename);
                const auto m = loadDebPackageManifest(manifestPath, true);
                if (!m.valid || m.packageName != pkgName)
                    continue;
                const QFileInfo rootInfo(m.installRoot);
                if (!rootInfo.isDir() || rootInfo.isSymLink())
                    continue;
                seenPackages.insert(m.packageName);
                results.append(m);
            }
        }
    }

    return results;
}

QString resolveDebContainerPath(const DebPackageManifest &manifest,
                                const DebContainerSpec &container,
                                QString *homeBaseOut)
{
    if (homeBaseOut)
        homeBaseOut->clear();
    if (!manifest.valid || !safeComponent(container.key))
        return {};

    if (manifest.releaseMode == QLatin1String("home")) {
        const QString home = effectiveHomeDir();
        QString base;
        if (manifest.containerReleaseDir == QLatin1String("$HOME/.local/share/exeharbor-packaged")) {
            const QString xdg = qEnvironmentVariable("XDG_DATA_HOME").trimmed();
            const QString xdgRoot = (!xdg.isEmpty() && xdg.startsWith(QLatin1Char('/')))
                ? QDir::cleanPath(xdg)
                : (home + QStringLiteral("/.local/share"));
            base = xdgRoot + QStringLiteral("/exeharbor-packaged");
        } else if (manifest.containerReleaseDir == QLatin1String("$HOME")) {
            base = home;
        } else if (manifest.containerReleaseDir.startsWith(QStringLiteral("$HOME/"))) {
            base = home + QLatin1Char('/') + manifest.containerReleaseDir.mid(6);
        } else {
            return {};
        }
        const QString cleanBase = QDir::cleanPath(base);
        if (homeBaseOut)
            *homeBaseOut = cleanBase + QLatin1Char('/') + manifest.packageName;
        return cleanBase + QLatin1Char('/') + manifest.packageName + QLatin1Char('/') + container.key;
    }

    const QString containersDir = manifest.containerReleaseDir + QLatin1Char('/') + manifest.packageName
        + QStringLiteral("/containers");
    const QString primary = QDir::cleanPath(containersDir + QLatin1Char('/') + container.key);
    struct stat st{};
    if (::lstat(QFile::encodeName(primary).constData(), &st) == 0 && st.st_uid != ::geteuid()) {
        return QDir::cleanPath(containersDir + QLatin1Char('/') + currentUnixUsername()
                               + QLatin1Char('/') + container.key);
    }
    return primary;
}

QString readDebContainerVersionStamp(const QString &prefix)
{
    if (prefix.isEmpty())
        return {};
    const QString marker = prefix + QStringLiteral("/.exeharbor-seeded");
    const QFileInfo fi(marker);
    if (!fi.isFile() || fi.isSymLink() || fi.size() > 1024)
        return {};
    QFile f(marker);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(f.read(256)).trimmed().section(QLatin1Char('\n'), 0, 0).trimmed();
}

bool ensureDebContainerSeeded(const DebPackageManifest &manifest,
                              const DebContainerSpec &container,
                              const QString &targetPrefix,
                              QString *errorOut)
{
    if (errorOut)
        errorOut->clear();
    auto fail = [&](const QString &msg) {
        if (errorOut)
            *errorOut = msg;
        return false;
    };

    if (!manifest.valid || targetPrefix.isEmpty())
        return fail(bi("无效的 DEB 容器清单或目标路径。", "Invalid DEB container manifest or target path."));
    if (QFileInfo(targetPrefix).isSymLink())
        return fail(bi("目标容器路径不能是符号链接。", "Target container path must not be a symlink."));

    const QString marker = targetPrefix + QStringLiteral("/.exeharbor-seeded");
    if (QFileInfo(marker).isFile()
            && QFileInfo(targetPrefix + QStringLiteral("/system.reg")).isFile()
            && QFileInfo(targetPrefix + QStringLiteral("/drive_c")).isDir())
        return true;

    const QFileInfo tplInfo(container.templatePath);
    if (!tplInfo.isDir() || tplInfo.isSymLink()
            || !QFileInfo(container.templatePath + QStringLiteral("/drive_c")).isDir())
        return fail(bi("DEB 模板容器缺失或损坏：%1", "DEB template container is missing or invalid: %1").arg(container.templatePath));

    const QString parentDir = QFileInfo(targetPrefix).absolutePath();
    try {
        makeDirectory(parentDir);
    } catch (const Error &e) {
        return fail(QString::fromUtf8(e.what()));
    }

    const QString tmpPrefix = targetPrefix + QStringLiteral(".tmp.%1").arg(::getpid());
    if (QFileInfo::exists(tmpPrefix) && !QFileInfo(tmpPrefix).isSymLink())
        QDir(tmpPrefix).removeRecursively();

    auto copied = command(QStringLiteral("cp"),
                          {QStringLiteral("-a"), QStringLiteral("--reflink=auto"), QStringLiteral("--"),
                           container.templatePath, tmpPrefix},
                          300000);
    if (copied.exitCode != 0) {
        QDir(tmpPrefix).removeRecursively();
        copied = command(QStringLiteral("cp"),
                         {QStringLiteral("-a"), QStringLiteral("--"), container.templatePath, tmpPrefix},
                         300000);
    }
    if (copied.exitCode != 0 || !QFileInfo(tmpPrefix + QStringLiteral("/drive_c")).isDir()) {
        QDir(tmpPrefix).removeRecursively();
        return fail(bi("无法释放 DEB 容器模板到 %1：%2", "Failed to seed DEB container template to %1: %2")
                        .arg(targetPrefix, QString::fromUtf8(copied.error + copied.output).trimmed()));
    }

    command(QStringLiteral("chmod"), {QStringLiteral("-R"), QStringLiteral("u+w"), QStringLiteral("--"), tmpPrefix}, 60000);
    try {
        makeDirectory(tmpPrefix + QStringLiteral("/dosdevices"));
    } catch (const Error &) {}
    const QString cLink = tmpPrefix + QStringLiteral("/dosdevices/c:");
    const QString zLink = tmpPrefix + QStringLiteral("/dosdevices/z:");
    ::unlink(QFile::encodeName(cLink).constData());
    ::unlink(QFile::encodeName(zLink).constData());
    ::symlink("../drive_c", QFile::encodeName(cLink).constData());
    ::symlink("/", QFile::encodeName(zLink).constData());

    const QString curUser = currentUnixUsername();
    QString origUser = container.origUser;
    const QDir usersDir(tmpPrefix + QStringLiteral("/drive_c/users"));
    if (origUser.isEmpty() && usersDir.exists()) {
        for (const QString &u : usersDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            if (u.compare(QStringLiteral("Public"), Qt::CaseInsensitive) == 0
                    || u.compare(QStringLiteral("Default"), Qt::CaseInsensitive) == 0
                    || u.compare(QStringLiteral("All Users"), Qt::CaseInsensitive) == 0
                    || u == curUser)
                continue;
            if (safeComponent(u)) {
                origUser = u;
                break;
            }
        }
    }
    if (!origUser.isEmpty() && origUser != curUser
            && QFileInfo(usersDir.filePath(origUser)).isDir()
            && !QFileInfo::exists(usersDir.filePath(curUser))) {
        ::symlink(QFile::encodeName(origUser).constData(),
                  QFile::encodeName(usersDir.filePath(curUser)).constData());
    }

    const QString stamp = manifest.packageName + QLatin1Char(':') + manifest.packageVersion + QLatin1Char('\n');
    try {
        writeFile(tmpPrefix + QStringLiteral("/.exeharbor-seeded"), stamp.toUtf8());
    } catch (const Error &e) {
        QDir(tmpPrefix).removeRecursively();
        return fail(QString::fromUtf8(e.what()));
    }

    if (QFileInfo::exists(targetPrefix) && !QFileInfo(targetPrefix).isSymLink())
        QDir(targetPrefix).removeRecursively();
    if (!QDir().rename(tmpPrefix, targetPrefix)) {
        QDir(tmpPrefix).removeRecursively();
        return fail(bi("无法将释放后的容器移动至 %1（可能缺少目录写权限）。",
                       "Failed to finalize seeded container at %1 (check directory permissions).").arg(targetPrefix));
    }
    return true;
}

QString validateDebContainerPrefix(const QJsonObject &containerRecord,
                                   DebPackageManifest *manifestOut,
                                   DebContainerSpec *specOut)
{
    if (manifestOut)
        *manifestOut = DebPackageManifest{};
    if (specOut)
        *specOut = DebContainerSpec{};

    if (value(containerRecord, "source_kind") != QLatin1String("deb"))
        throw Error(bi("容器记录不是受管 DEB 来源。", "Container record is not a managed DEB source."));

    const QString manifestPath = value(containerRecord, "deb_manifest").trimmed();
    QString err;
    const auto manifest = loadDebPackageManifest(manifestPath, true, &err);
    if (!manifest.valid)
        throw Error(bi("DEB 清单校验失败：%1", "DEB manifest validation failed: %1").arg(err));

    const QString owner = value(containerRecord, "appid");
    const QString winVer = value(containerRecord, "win_version");
    const QString arch = value(containerRecord, "arch");
    const QString stored = QDir::cleanPath(absolutePath(value(containerRecord, "path")));

    for (const auto &c : manifest.containers) {
        if (debContainerOwnerId(manifest.packageName, c.key) != owner)
            continue;
        if (c.winVersion != winVer || c.arch != arch)
            continue;
        const QString expected = QDir::cleanPath(resolveDebContainerPath(manifest, c));
        if (expected.isEmpty() || QFileInfo(expected).isSymLink())
            throw Error(bi("DEB 容器路径无效或包含符号链接。", "DEB container path is invalid or a symlink."));
        if (stored != expected)
            throw Error(bi("DEB 容器路径与可信 YAML 清单不符。", "DEB container path does not match trusted YAML manifest."));
        if (manifestOut)
            *manifestOut = manifest;
        if (specOut)
            *specOut = c;
        return expected;
    }
    throw Error(bi("DEB YAML 清单中未找到对应的受管容器记录。", "Matching managed container spec not found in DEB YAML manifest."));
}

QString validateDebWineRuntime(const QJsonObject &appRecord)
{
    if (value(appRecord, "source_kind") != QLatin1String("deb"))
        return {};
    const QString manifestPath = value(appRecord, "deb_manifest").trimmed();
    const auto manifest = loadDebPackageManifest(manifestPath, true);
    if (!manifest.valid || !manifest.runtimeBundled)
        return {};
    const QString expectedWine = QDir::cleanPath(manifest.installRoot + QStringLiteral("/wine"));
    const QString storedOverride = QDir::cleanPath(value(appRecord, "wine_runtime_override").trimmed());
    if (!storedOverride.isEmpty() && storedOverride != expectedWine)
        return {};
    const QFileInfo wineDirInfo(expectedWine);
    const QFileInfo wineBinInfo(expectedWine + QStringLiteral("/bin/wine"));
    if (!wineDirInfo.isDir() || wineDirInfo.isSymLink() || !wineBinInfo.isFile() || !wineBinInfo.isExecutable())
        return {};
    return wineDirInfo.canonicalFilePath().isEmpty() ? expectedWine : wineDirInfo.canonicalFilePath();
}

} // namespace ExeHarbor
