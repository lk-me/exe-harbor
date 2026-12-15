#pragma once

#include <QElapsedTimer>
#include <QFrame>
#include <QList>
#include <QStringList>

class QLabel;
class QProgressBar;
class QTimer;

class InstallProgressWidget final : public QFrame
{
public:
    enum Stage {
        Idle = 0,
        Analyzing,
        PreparingEnv,
        Preinstalling,
        WaitingApproval,
        Installing,
        Finalizing,
        Completed,
        Failed,
        Cancelled
    };

    explicit InstallProgressWidget(const QString &fileName, QWidget *parent = nullptr);

    void setFileName(const QString &fileName);
    void setStage(Stage stage, const QString &headline = {}, const QString &hint = {});
    void advanceToBackendStage(const QString &backendStage, const QString &customHint = {});
    void pauseWaiting(const QString &badgeText, const QString &headline, const QString &hint, int holdPercent = -1, int completedSteps = -1);
    void finishSuccess(const QString &headline, const QString &hint = {});
    void finishError(const QString &headline, const QString &hint = {});
    void finishCancelled(const QString &headline = {});

    int percent() const;

private:
    struct StepNode {
        QLabel *dot = nullptr;
        QLabel *text = nullptr;
        QFrame *lineAfter = nullptr;
    };

    void onTick();
    void updateStepper(int activeStepIndex, bool allDone, bool hasError);
    void setBadge(const QString &text, const char *role);
    void applyVisualProgress();
    void loadTipsForStage(Stage stage);

    QLabel *iconLabel = nullptr;
    QLabel *titleLabel = nullptr;
    QLabel *badgeLabel = nullptr;
    QLabel *percentLabel = nullptr;
    QLabel *elapsedLabel = nullptr;
    QProgressBar *bar = nullptr;
    QLabel *headlineLabel = nullptr;
    QLabel *hintLabel = nullptr;
    QList<StepNode> steps;

    QTimer *timer = nullptr;
    QElapsedTimer elapsed;
    Stage currentStage = Idle;
    double currentProgress = 0.0;
    double targetCeiling = 0.0;
    bool running = false;
    bool timerStarted = false;
    QStringList stageTips;
    int tipIndex = 0;
    int tipTickCounter = 0;
    bool customHintActive = false;
};
