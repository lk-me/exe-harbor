#include "ops_dialogs.h"
#include "aitaskdialog.h"
#include "backend_client.h"
#include "i18n.h"
#include "windowutils.h"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <utility>

namespace ExeHarborGui {

namespace {

class ProcessDialog final : public QDialog
{
public:
    ProcessDialog(QString appid, const QString &name, QWidget *parent)
        : QDialog(parent), appid(std::move(appid))
    {
        setWindowTitle(bi("%1 的容器进程", "Container Processes · %1").arg(name));
        resize(590, 360);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        table = new QTableWidget(0, 3, this);
        table->setHorizontalHeaderLabels({bi("进程", "Process"), QStringLiteral("PID"), bi("操作权限", "Control")});
        table->horizontalHeader()->setStretchLastSection(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table, 1);
        status = new QLabel(this);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        close = buttons->button(QDialogButtonBox::Close);
        reload = buttons->addButton(bi("刷新进程", "Refresh"), QDialogButtonBox::ActionRole);
        terminate = buttons->addButton(bi("结束进程", "Terminate"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(reload, &QPushButton::clicked, this, [this] { refresh(); });
        connect(terminate, &QPushButton::clicked, this, [this] { endProcess(); });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] { updateActions(); });
        refresh();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    void updateActions()
    {
        const QTableWidgetItem *item = table->item(table->currentRow(), 0);
        table->setEnabled(!busy);
        reload->setEnabled(!busy);
        close->setEnabled(!busy);
        terminate->setEnabled(!busy && item && item->isSelected() && item->data(Qt::UserRole).toBool());
    }

    void refresh()
    {
        busy = true;
        status->setText(bi("正在读取进程…", "Loading processes…"));
        updateActions();
        runBackend({QStringLiteral("--json"), QStringLiteral("processes"), appid}, this,
                   [this](const ProcessResult &result) {
            busy = false;
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                table->setRowCount(0);
                status->setText(result.error.isEmpty() ? bi("进程记录格式无效。", "Invalid process list format.") : result.error);
                updateActions();
                return;
            }
            const QJsonArray rows = data.array();
            table->setRowCount(rows.size());
            for (int row = 0; row < rows.size(); ++row) {
                const QJsonObject process = rows.at(row).toObject();
                const bool allowed = process.value(QStringLiteral("terminable")).toBool();
                auto *item = new QTableWidgetItem(value(process, "name"));
                item->setData(Qt::UserRole, allowed);
                table->setItem(row, 0, item);
                table->setItem(row, 1, new QTableWidgetItem(
                    QString::number(process.value(QStringLiteral("pid")).toVariant().toLongLong())));
                table->setItem(row, 2, new QTableWidgetItem(
                    allowed ? bi("可结束", "Terminable") : bi("受保护", "Protected")));
            }
            table->clearSelection();
            status->setText(rows.isEmpty() ? bi("容器中没有运行的进程。", "No running processes in this container.") : QString());
            updateActions();
        });
    }

    void endProcess()
    {
        const int row = table->currentRow();
        const QString image = table->item(row, 0)->text();
        const QString pid = table->item(row, 1)->text();
        if (QMessageBox::question(this, bi("结束进程", "Terminate Process"),
                bi("结束 %1（PID %2）？未保存的数据可能丢失。", "Terminate %1 (PID %2)? Unsaved data may be lost.").arg(image, pid))
                != QMessageBox::Yes)
            return;
        busy = true;
        updateActions();
        runBackend({QStringLiteral("terminate"), appid, pid, image, QStringLiteral("--yes")},
                   this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty())
                QMessageBox::warning(this, bi("结束进程失败", "Terminate Failed"), result.error);
            refresh();
        });
    }

    const QString appid;
    QTableWidget *table = nullptr;
    QLabel *status = nullptr;
    QPushButton *reload = nullptr;
    QPushButton *terminate = nullptr;
    QPushButton *close = nullptr;
    bool busy = false;
};

class AuditDialog final : public QDialog
{
public:
    explicit AuditDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("审计与日志", "Audit & Logs"));
        resize(850, 560);
        setMinimumSize(680, 420);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        table = new QTableWidget(0, 4, this);
        table->setHorizontalHeaderLabels({bi("时间", "Time"), bi("操作", "Action"),
                                          bi("目标", "Target"), bi("结果", "Result")});
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        layout->addWidget(table, 2);
        detail = new QPlainTextEdit(this);
        detail->setReadOnly(true);
        detail->setAccessibleName(bi("所选记录详情", "Selected Entry Details"));
        layout->addWidget(detail, 1);
        status = new QLabel(this);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto *buttons = new QDialogButtonBox(this);
        closeButton = buttons->addButton(bi("关闭", "Close"), QDialogButtonBox::RejectRole);
        reload = buttons->addButton(bi("刷新记录", "Refresh"), QDialogButtonBox::ActionRole);
        exportButton = buttons->addButton(bi("导出日志 ZIP…", "Export Logs ZIP…"), QDialogButtonBox::ActionRole);
        exportDialogue = buttons->addButton(bi("导出 AI 对话…", "Export AI Log…"), QDialogButtonBox::ActionRole);
        exportData = buttons->addButton(bi("导出本机数据…", "Export Local Data…"), QDialogButtonBox::ActionRole);
        importData = buttons->addButton(bi("导入本机数据…", "Import Local Data…"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &AuditDialog::reject);
        connect(reload, &QPushButton::clicked, this, [this] { refresh(); });
        connect(exportButton, &QPushButton::clicked, this, [this] { exportLogs(); });
        connect(exportData, &QPushButton::clicked, this, [this] { transferData(false); });
        connect(importData, &QPushButton::clicked, this, [this] { transferData(true); });
        connect(exportDialogue, &QPushButton::clicked, this, [this] {
            const auto task = selectedTask();
            if (!task.isEmpty())
                showAiTaskExport(this, backendPath(), task);
        });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] {
            const QTableWidgetItem *item = table->item(table->currentRow(), 0);
            detail->setPlainText(item && item->isSelected() ? item->data(Qt::UserRole).toString() : QString());
            exportDialogue->setEnabled(!busy && !selectedTask().isEmpty());
        });
        refresh();
    }

    void reject() override
    {
        if (!busy)
            QDialog::reject();
    }

private:
    QString selectedTask() const
    {
        const auto row = table->currentRow();
        const auto *action = table->item(row, 1);
        const auto *target = table->item(row, 2);
        if (action && target && action->isSelected() && action->text().startsWith(QStringLiteral("ai.task.")))
            return target->text();
        return {};
    }

    void setBusy(bool running, const QString &message)
    {
        busy = running;
        status->setText(message);
        reload->setEnabled(!busy);
        exportButton->setEnabled(!busy);
        exportData->setEnabled(!busy);
        importData->setEnabled(!busy);
        exportDialogue->setEnabled(!busy && !selectedTask().isEmpty());
        closeButton->setEnabled(!busy);
    }

    void refresh()
    {
        setBusy(true, bi("正在读取审计记录…", "Loading audit records…"));
        runBackend({QStringLiteral("--json"), QStringLiteral("audit")}, this,
                   [this](const ProcessResult &result) {
            const QJsonDocument data = result.json();
            if (!result.error.isEmpty() || !data.isArray()) {
                setBusy(false, result.error.isEmpty() ? bi("审计记录格式无效。", "Invalid audit log format.") : result.error);
                return;
            }
            const QJsonArray rows = data.array();
            table->setRowCount(0);
            table->setRowCount(rows.size());
            for (int row = 0; row < rows.size(); ++row) {
                const QJsonObject entry = rows.at(row).toObject();
                const auto milliseconds = qint64(entry.value(QStringLiteral("created_at")).toDouble() * 1000);
                auto *time = new QTableWidgetItem(QDateTime::fromMSecsSinceEpoch(milliseconds).toString(Qt::ISODate));
                time->setData(Qt::UserRole, QString::fromUtf8(QJsonDocument(entry).toJson()));
                table->setItem(row, 0, time);
                table->setItem(row, 1, new QTableWidgetItem(value(entry, "action")));
                table->setItem(row, 2, new QTableWidgetItem(value(entry, "target")));
                table->setItem(row, 3, new QTableWidgetItem(value(entry, "result")));
            }
            if (!rows.isEmpty())
                table->selectRow(0);
            setBusy(false, rows.isEmpty() ? bi("暂无审计记录。", "No audit entries yet.")
                                          : bi("显示最近 %1 条审计记录。", "Showing %1 recent audit entries.").arg(rows.size()));
        });
    }

    void exportLogs()
    {
        QFileDialog save(this, bi("保存审计与日志 ZIP", "Save Audit & Logs ZIP"), QDir::homePath(),
                         QStringLiteral("ZIP (*.zip)"));
        save.setAcceptMode(QFileDialog::AcceptSave);
        save.setDefaultSuffix(QStringLiteral("zip"));
        save.selectFile(QStringLiteral("exeharbor-logs.zip"));
        if (save.exec() != QDialog::Accepted)
            return;
        const QString destination = save.selectedFiles().first();
        setBusy(true, bi("正在导出审计与日志…", "Exporting audit and logs…"));
        runBackend({QStringLiteral("export-logs"), QStringLiteral("--overwrite"),
                    QStringLiteral("--"), destination}, this, [this, destination](const ProcessResult &result) {
            setBusy(false, result.error.isEmpty()
                ? bi("已导出到 %1", "Exported to %1").arg(destination) : result.error);
        });
    }

    void transferData(bool importing)
    {
        QFileDialog dialog(this, importing ? bi("导入本机数据包", "Import Local Data") : bi("导出本机数据包", "Export Local Data"),
                           QDir::homePath(), QStringLiteral("JSON (*.json)"));
        if (importing) {
            dialog.setFileMode(QFileDialog::ExistingFile);
        } else {
            dialog.setAcceptMode(QFileDialog::AcceptSave);
            dialog.setDefaultSuffix(QStringLiteral("json"));
            dialog.selectFile(QStringLiteral("exeharbor-data.json"));
        }
        if (dialog.exec() != QDialog::Accepted)
            return;
        const auto path = dialog.selectedFiles().first();
        QStringList args{importing ? QStringLiteral("import-data") : QStringLiteral("export-data")};
        if (!importing)
            args << QStringLiteral("--overwrite");
        args << QStringLiteral("--") << path;
        setBusy(true, importing ? bi("正在导入本机数据…", "Importing local data…") : bi("正在导出本机数据…", "Exporting local data…"));
        runBackend(args, this, [this, importing, path](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                setBusy(false, result.error);
                return;
            }
            if (!importing) {
                setBusy(false, bi("已导出到 %1", "Exported to %1").arg(path));
                return;
            }
            const auto counts = result.json().object();
            refresh();
            QMessageBox::information(this, bi("本机数据已导入", "Local Data Imported"),
                bi("新增 %1 份计划、%2 个导入库签名、%3 条 AI 事件和 %4 份可复用试装证据。",
                   "Added %1 plan(s), %2 import signature(s), %3 AI event(s), and %4 reusable trial evidence record(s).")
                    .arg(counts["plans"].toInt()).arg(counts["signatures"].toInt())
                    .arg(counts["task_events"].toInt()).arg(counts["trial_evidence"].toInt()));
        });
    }

    QTableWidget *table = nullptr;
    QPlainTextEdit *detail = nullptr;
    QLabel *status = nullptr;
    QPushButton *reload = nullptr;
    QPushButton *exportButton = nullptr;
    QPushButton *exportDialogue = nullptr;
    QPushButton *exportData = nullptr;
    QPushButton *importData = nullptr;
    QPushButton *closeButton = nullptr;
    bool busy = false;
};

class DoctorDialog final : public QDialog
{
public:
    explicit DoctorDialog(QWidget *parent)
        : QDialog(parent)
    {
        setWindowTitle(bi("环境自检 (Doctor)", "Environment Check (Doctor)"));
        resize(660, 440);
        setMinimumSize(520, 320);
        ExeHarborGui::centerOnScreen(this, parent);
        auto *layout = new QVBoxLayout(this);
        status = new QLabel(bi("正在检查本机运行环境…", "Checking local runtime environment…"), this);
        status->setWordWrap(true);
        layout->addWidget(status);
        output = new QPlainTextEdit(this);
        output->setReadOnly(true);
        output->setAccessibleName(bi("环境诊断详情", "Environment Diagnostics"));
        layout->addWidget(output, 1);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        localizeButtonBox(buttons);
        auto *copy = buttons->addButton(bi("复制报告", "Copy Report"), QDialogButtonBox::ActionRole);
        auto *recheck = buttons->addButton(bi("重新检查", "Recheck"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(copy, &QPushButton::clicked, this, [this] {
            QApplication::clipboard()->setText(output->toPlainText());
            status->setText(bi("已复制环境诊断报告。", "Diagnostics report copied."));
        });
        connect(recheck, &QPushButton::clicked, this, [this] { refresh(); });
        refresh();
    }

private:
    void refresh()
    {
        status->setText(bi("正在检查本机运行环境…", "Checking local runtime environment…"));
        output->clear();
        runBackend({QStringLiteral("--json"), QStringLiteral("doctor")}, this, [this](const ProcessResult &result) {
            if (!result.error.isEmpty()) {
                status->setText(bi("环境检查失败", "Environment check failed"));
                output->setPlainText(result.error);
                return;
            }
            const auto doc = result.json();
            const auto obj = doc.object();
            const bool ok = obj.value(QStringLiteral("ok")).toBool();
            status->setText(ok ? bi("环境检查通过：内置运行环境与依赖正常。", "Environment check passed: bundled runtimes and dependencies look healthy.")
                               : bi("环境检查发现异常项，请查看下方详情。", "Environment check found issues; see details below."));
            output->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        });
    }

    QLabel *status = nullptr;
    QPlainTextEdit *output = nullptr;
};


} // namespace

std::unique_ptr<QDialog> createProcessDialog(const QString &appid, const QString &name, QWidget *parent)
{
    return std::make_unique<ProcessDialog>(appid, name, parent);
}

std::unique_ptr<QDialog> createAuditDialog(QWidget *parent)
{
    return std::make_unique<AuditDialog>(parent);
}

std::unique_ptr<QDialog> createDoctorDialog(QWidget *parent)
{
    return std::make_unique<DoctorDialog>(parent);
}

} // namespace ExeHarborGui
