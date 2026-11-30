#include "aitaskdialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

QString stageName(const QString &stage)
{
    return QHash<QString,QString>{{"fingerprint",QObject::tr("查找本机指纹")},
        {"analyze",QObject::tr("分析安装程序")},{"review_dependencies",QObject::tr("核对依赖")},
        {"trial",QObject::tr("隔离静默试装")},{"reuse_trial",QObject::tr("复用验证结果")},
        {"record",QObject::tr("记录验证指纹")},{"install",QObject::tr("正式安装")},
        {"reuse_installed",QObject::tr("检查已安装程序")}}.value(stage,stage);
}

}

AiTaskDialog::AiTaskDialog(const QString &file, const QString &backend, QWidget *parent)
    : QDialog(parent), file(file), backend(backend)
{
    setWindowTitle(tr("AI 安装 · %1").arg(QFileInfo(file).fileName()));
    resize(640,520);
    auto *layout=new QVBoxLayout(this);
    auto *form=new QFormLayout;
    provider=new QComboBox(this);
    provider->setAccessibleName(tr("AI 模型服务选择"));
    provider->addItem("DeepSeek","deepseek");
    provider->addItem(tr("本机 Ollama"),"ollama");
    form->addRow(tr("AI 模型服务"),provider);
    model=new QLineEdit(this);
    model->setPlaceholderText(tr("留空使用已配置的默认模型"));
    form->addRow(tr("模型名称"),model);
    key=new QLineEdit(this);
    key->setEchoMode(QLineEdit::Password);
    key->setPlaceholderText(tr("输入模型服务发放的 API Key"));
    form->addRow(tr("模型 API Key"),key);
    allowSummary=new QCheckBox(tr("允许向 DeepSeek 发送脱敏后的分析摘要"),this);
    form->addRow(allowSummary);
    windowTitle=new QLineEdit(this);
    windowTitle->setAccessibleName(tr("目标窗口标题输入"));
    windowTitle->setPlaceholderText(tr("可留空，试装前再填写"));
    form->addRow(tr("目标登录窗口标题"),windowTitle);
    layout->addLayout(form);

    conversation=new QPlainTextEdit(this);
    conversation->setReadOnly(true);
    conversation->setAccessibleName(tr("AI 安装任务对话"));
    layout->addWidget(conversation,1);
    auto *actions=new QHBoxLayout;
    auto *rules=new QPushButton(tr("使用本地规则"),this);
    actions->addWidget(rules);
    actions->addStretch();
    submit=new QPushButton(tr("开始 AI 分析"),this);
    cancel=new QPushButton(tr("关闭"),this);
    actions->addWidget(submit);
    actions->addWidget(cancel);
    layout->addLayout(actions);

    connect(provider,&QComboBox::currentIndexChanged,this,[this] {
        const bool external=provider->currentData().toString()=="deepseek";
        key->setEnabled(external);
        allowSummary->setEnabled(external);
    });
    connect(rules,&QPushButton::clicked,this,[this] {
        if (process.state()==QProcess::NotRunning) {
            useBuiltinRules=true;
            QDialog::reject();
        }
    });
    connect(cancel,&QPushButton::clicked,this,&AiTaskDialog::reject);
    connect(submit,&QPushButton::clicked,this,&AiTaskDialog::acceptInput);
    connect(&process,&QProcess::readyReadStandardOutput,this,&AiTaskDialog::readFrames);
    connect(&process,&QProcess::readyReadStandardError,this,[this] { process.readAllStandardError(); });
    connect(&process,&QProcess::stateChanged,this,[this,rules](QProcess::ProcessState state) {
        rules->setEnabled(state==QProcess::NotRunning);
        if (state==QProcess::NotRunning)
            cancel->setEnabled(true);
    });
    connect(&process,&QProcess::errorOccurred,this,[this](QProcess::ProcessError error) {
        if (error==QProcess::FailedToStart)
            stopWithMessage(tr("无法启动本机 AI 安装服务。"));
    });
    connect(&process,&QProcess::finished,this,[this] {
        readFrames();
        if (!terminal)
            stopWithMessage(tr("本机 AI 安装服务在返回结果前退出。"));
    });
    provider->setFocus();
}

void AiTaskDialog::acceptInput()
{
    if (waitingForWindow) {
        if (windowTitle->text().trimmed().isEmpty()) {
            windowTitle->setFocus();
            return;
        }
        waitingForWindow=false;
        windowTitle->setEnabled(false);
        writeFrame("input",{{"ready_window",windowTitle->text().trimmed()}});
    } else if (!planToken.isEmpty()) {
        writeFrame("approve",{{"plan_token",planToken}});
        planToken.clear();
        process.closeWriteChannel();
    } else if (process.state()==QProcess::NotRunning && !terminal) {
        const bool external=provider->currentData().toString()=="deepseek";
        if (external && (key->text().trimmed().isEmpty() || !allowSummary->isChecked())) {
            conversation->appendPlainText(tr("请输入 DeepSeek API Key 并确认摘要授权。"));
            return;
        }
        QJsonObject configuration{{"provider",QJsonValue::fromVariant(provider->currentData())},
                                  {"model",model->text().trimmed()}};
        if (external) {
            configuration["api_key"]=key->text().trimmed();
            configuration["allow_external_summary"]=true;
        }
        process.start(backend,{"task-stream"});
        writeFrame("start",{{"file",file},{"model",configuration},{"ready_window",windowTitle->text().trimmed()}});
        key->clear();
        for (auto *field : QList<QWidget *>{provider,model,key,allowSummary,windowTitle})
            field->setEnabled(false);
    }
    submit->setEnabled(false);
    cancel->setEnabled(false);
}

void AiTaskDialog::writeFrame(const QString &type, const QJsonObject &payload)
{
    QJsonObject request{{"schema_version",1},{"type",type},{"payload",payload}};
    if (type=="start")
        request["operation"]="install";
    else
        request["task_id"]=taskId;
    process.write(QJsonDocument(request).toJson(QJsonDocument::Compact)+'\n');
}

void AiTaskDialog::readFrames()
{
    pending+=process.readAllStandardOutput();
    for (auto end=pending.indexOf('\n');end>=0;end=pending.indexOf('\n')) {
        const auto event=QJsonDocument::fromJson(pending.left(end)).object();
        pending.remove(0,end+1);
        if (event["schema_version"]==1)
            handleEvent(event);
    }
}

void AiTaskDialog::handleEvent(const QJsonObject &event)
{
    const auto type=event["type"].toString();
    const auto stage=event["stage"].toString();
    const auto payload=event["payload"].toObject();
    if (type=="accepted") {
        taskId=event["task_id"].toString();
        conversation->appendPlainText(tr("已启动本机 AI 安装任务。"));
    } else if (type=="progress") {
        conversation->appendPlainText(tr("AI 正在决定下一步 · %1").arg(stageName(stage)));
    } else if (type=="tool") {
        conversation->appendPlainText(tr("正在执行 · %1").arg(stageName(stage)));
    } else if (type=="evidence" && stage=="fingerprint") {
        const auto hit=payload["hit"].toString();
        if (hit=="installed")
            conversation->appendPlainText(tr("指纹命中已安装记录。"));
        else if (hit=="sha256")
            conversation->appendPlainText(tr("指纹命中本机分析计划。"));
        else
            conversation->appendPlainText(tr("本机没有可复用的分析计划。"));
    } else if (type=="evidence" && stage=="review_dependencies") {
        for (const auto &candidate : payload["user_review"].toArray())
            conversation->appendPlainText(tr("AI 建议复核依赖 · %1").arg(candidate.toString()));
    } else if (type=="evidence" && stage=="trial") {
        const auto report=payload["report"].toObject();
        conversation->appendPlainText(report["window_observed"]==true
            ?tr("试装已观察到指定窗口。") : tr("试装未观察到指定窗口。"));
    } else if (type=="input_required") {
        waitingForWindow=true;
        windowTitle->setEnabled(true);
        windowTitle->setFocus();
        submit->setText(tr("提交窗口标题"));
        submit->setEnabled(true);
        cancel->setEnabled(true);
        conversation->appendPlainText(payload["message"].toString());
    } else if (type=="approval_required") {
        planToken=payload["plan_token"].toString();
        const auto plan=payload["plan"].toObject();
        QStringList dependencies;
        for (const auto &entry : plan["dependencies"].toArray())
            dependencies.append(entry.toObject()["name"].toString());
        conversation->appendPlainText(tr("请确认安装 %1\n依赖：%2").arg(plan["name"].toString(),
            dependencies.isEmpty()?tr("无"):dependencies.join(", ")));
        submit->setText(tr("确认正式安装"));
        submit->setEnabled(true);
        cancel->setEnabled(true);
    } else if (type=="result") {
        const auto status=payload["status"].toString();
        if (status=="installed") {
            auto message=tr("安装完成，桌面启动项已创建。\n%1").arg(payload["entry"].toString());
            if (payload["launched"]==true)
                message+=tr("\n已启动 Windows 程序。");
            for (const auto &note : payload["notes"].toArray())
                message+='\n'+note.toString();
            stopWithMessage(message);
        } else if (status=="already-installed")
            stopWithMessage(tr("该文件已安装，可从主界面或桌面启动项启动。"));
        else
            stopWithMessage(tr("AI 安装任务已取消。"));
    } else if (type=="error") {
        stopWithMessage(payload["message"].toString());
    }
}

void AiTaskDialog::stopWithMessage(const QString &message)
{
    terminal=true;
    conversation->appendPlainText(message);
    submit->setEnabled(false);
    cancel->setEnabled(true);
}

void AiTaskDialog::reject()
{
    if (process.state()==QProcess::NotRunning || terminal) {
        QDialog::reject();
    } else if (waitingForWindow || !planToken.isEmpty()) {
        writeFrame("cancel");
        process.closeWriteChannel();
        waitingForWindow=false;
        planToken.clear();
        submit->setEnabled(false);
        cancel->setEnabled(false);
    }
}
