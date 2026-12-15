#pragma once

#include <QDialog>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QStringList>

class QCheckBox;
class QComboBox;
class QDialogButtonBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProcess;
class QProgressBar;
class QPushButton;
class QTimer;

class PackageDebDialog final : public QDialog
{
public:
    PackageDebDialog(const QJsonArray &installedApps,
                     const QStringList &preselectedAppIds,
                     QString backendExecutable,
                     QWidget *parent = nullptr);
    ~PackageDebDialog() override;

    void reject() override;

    // Public read-only accessors for automated GUI tests
    QComboBox *releaseDirInput() const { return releaseDirCombo; }
    QLineEdit *outputDirInput() const { return outputDirEdit; }
    QPushButton *buildButton() const { return buildBtn; }
    QLabel *statusInfoLabel() const { return statusLabel; }
    QString containerReleaseDir() const;
    QJsonObject buildSpec() const;

private:
    QStringList selectedAppIds() const;
    void inspectSelection();
    void applyInspectedDefaults(const QJsonObject &info, bool forceReset);
    void updateSelectionSummary();
    void updateBuildButton();
    void startBuild();
    void setBusy(bool running, const QString &message);
    void onProgressTick();

    QString backend;
    QListWidget *appList = nullptr;
    QLabel *selectionSummary = nullptr;
    QLabel *metadataSource = nullptr;
    QLineEdit *packageEdit = nullptr;
    QLineEdit *versionEdit = nullptr;
    QLineEdit *publisherEdit = nullptr;
    QLineEdit *emailEdit = nullptr;
    QComboBox *archCombo = nullptr;
    QComboBox *sectionCombo = nullptr;
    QLineEdit *homepageEdit = nullptr;
    QLineEdit *summaryEdit = nullptr;
    QPlainTextEdit *descriptionEdit = nullptr;
    QCheckBox *includeWineCheck = nullptr;
    QComboBox *releaseDirCombo = nullptr;
    QPushButton *browseReleaseBtn = nullptr;
    QLineEdit *outputDirEdit = nullptr;
    QPushButton *browseOutputBtn = nullptr;
    QPushButton *selectAllBtn = nullptr;
    QPushButton *clearAllBtn = nullptr;
    QPushButton *reloadMetaBtn = nullptr;
    QProgressBar *progressBar = nullptr;
    QLabel *statusLabel = nullptr;
    QDialogButtonBox *buttons = nullptr;
    QPushButton *buildBtn = nullptr;
    QPushButton *cancelBtn = nullptr;

    QProcess *inspectProc = nullptr;
    QProcess *buildProc = nullptr;
    QTimer *progressTimer = nullptr;
    QElapsedTimer buildElapsed;
    double buildProgress = 0.0;
    QSet<QString> userEditedFields;
    bool applyingProgrammatically = false;
    bool busy = false;
    bool cancelling = false;
};
