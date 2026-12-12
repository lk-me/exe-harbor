#include "aitaskdialog.h"
#include "installprogress.h"
#include "theme.h"
#include "windowutils.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace {

QString stageName(const QString &stage)
{
    return QHash<QString,QString>{{"fingerprint",QObject::tr("查找本机指纹")},
        {"analyze",QObject::tr("分析安装程序")},{"review_dependencies",QObject::tr("核对依赖")},
        {"vendor_payload",QObject::tr("下载或校验厂商完整安装包")},
        {"trial",QObject::tr("隔离静默试装")},{"reuse_trial",QObject::tr("复用验证结果")},
        {"diagnose_trial",QObject::tr("分析试装失败")},
        {"diagnose_formal",QObject::tr("分析正式安装失败")},
        {"verify_trial",QObject::tr("验收试装日志、注册表和窗口")},
        {"verify_formal",QObject::tr("验收正式安装")},
        {"formal_verification",QObject::tr("核对正式安装证据")},
        {"record",QObject::tr("记录验证指纹")},{"install",QObject::tr("正式安装")},
        {"reuse_installed",QObject::tr("检查已安装程序")},
        {"formal_prefix",QObject::tr("准备正式 Wine 前缀")},{"formal_dependencies",QObject::tr("安装正式依赖")},
        {"formal_installer",QObject::tr("运行安装程序")},{"formal_restart",QObject::tr("完成 Wine 前缀重启")},
        {"formal_entry",QObject::tr("核对程序入口")},
        {"formal_window",QObject::tr("启动并验证登录窗口")},{"formal_shortcut",QObject::tr("创建桌面启动项")}}.value(stage,stage);
}

}

void showAiTaskExport(QWidget *parent, const QString &backend, const QString &task)
{
    QFileDialog file(parent,QObject::tr("保存 AI 对话"),QDir::homePath(),QObject::tr("JSON (*.json)"));
    file.setAcceptMode(QFileDialog::AcceptSave);
    file.setDefaultSuffix("json");
    file.selectFile("exeharbor-ai-"+task.left(12)+".json");
    if (file.exec()!=QDialog::Accepted)
        return;
    const auto destination=file.selectedFiles().first();
    auto *save=new QProcess(parent);
    QObject::connect(save,&QProcess::errorOccurred,parent,[save,parent](QProcess::ProcessError error) {
        if (error==QProcess::FailedToStart) {
            QMessageBox::warning(parent,QObject::tr("导出失败"),save->errorString());
            save->deleteLater();
        }
    });
    QObject::connect(save,qOverload<int,QProcess::ExitStatus>(&QProcess::finished),parent,[save,parent,destination](int code,QProcess::ExitStatus status) {
        if (code==0 && status==QProcess::NormalExit)
            QMessageBox::information(parent,QObject::tr("AI 对话已导出"),destination);
        else
            QMessageBox::warning(parent,QObject::tr("导出失败"),QString::fromUtf8(save->readAllStandardError()));
        save->deleteLater();
    });
    save->start(backend,{"export-task","--overwrite","--",task,destination});
}

AiTaskDialog::AiTaskDialog(const QString &file, const QString &backend, QWidget *parent,
                           std::function<void(QWidget *)> configureWine)
    : QDialog(parent), file(file), backend(backend)
{
    setWindowTitle(tr("AI 智能安装 · %1").arg(QFileInfo(file).fileName()));
    resize(700, 620);
    setMinimumSize(620, 520);
    ExeHarborGui::centerOnScreen(this, parent);
    auto *layout=new QVBoxLayout(this);
    layout->setContentsMargins(18, 16, 18, 16);
    layout->setSpacing(12);

    progress = new InstallProgressWidget(QFileInfo(file).fileName(), this);
    progress->setStage(InstallProgressWidget::Idle,
                       tr("准备就绪 · 点击“开始 AI 分析”自动分析与隔离试装"),
                       tr("ExeHarbor 将自动分析安装程序结构、准备 Wine 容器并在安全沙箱中验证后完成安装。"));
    layout->addWidget(progress);

    wineNotice=new QLabel(tr("未检测到可用的 Wine。可以先进行本机分析，试装前请安装系统 Wine 或指定已有路径。"),this);
    wineNotice->setWordWrap(true);
    ExeHarborTheme::setRole(wineNotice, "badge-warning");
    wineNotice->hide();
    layout->addWidget(wineNotice);
    wineSettings=new QPushButton(tr("设置 Wine…"),this);
    wineSettings->hide();
    layout->addWidget(wineSettings,0,Qt::AlignLeft);
    connect(wineSettings,&QPushButton::clicked,this,[this,configureWine] {
        configureWine(this);
        queryWineRuntime();
    });

    configCard = new QGroupBox(tr("安装与 AI 模型配置"), this);
    configCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto *form=new QFormLayout(configCard);
    form->setVerticalSpacing(10);
    form->setHorizontalSpacing(12);
    provider=new QComboBox(configCard);
    provider->setAccessibleName(tr("AI 模型服务选择"));
    provider->addItem("DeepSeek","deepseek");
    provider->addItem(tr("本机 Ollama"),"ollama");
    form->addRow(tr("AI 模型服务"),provider);
    model=new QLineEdit(configCard);
    model->setPlaceholderText(tr("留空使用已配置的默认模型"));
    form->addRow(tr("模型名称"),model);
    key=new QLineEdit(configCard);
    key->setEchoMode(QLineEdit::Password);
    key->setPlaceholderText(tr("输入模型服务发放的 API Key"));
    form->addRow(tr("模型 API Key"),key);
    auto *profileActions=new QHBoxLayout;
    rememberProfile=new QCheckBox(tr("记住模型设置和 API Key"),configCard);
    rememberProfile->setChecked(true);
    profileActions->addWidget(rememberProfile);
    forgetKey=new QPushButton(tr("删除已保存的 Key"),configCard);
    profileActions->addWidget(forgetKey);
    profileActions->addStretch();
    form->addRow(profileActions);
    allowSummary=new QCheckBox(tr("允许向 DeepSeek 发送脱敏后的分析摘要"),configCard);
    allowSummary->setChecked(true);
    form->addRow(allowSummary);
    requireLogin=new QCheckBox(tr("必须验证登录输入框"),configCard);
    expectedState=new QComboBox(configCard);
    expectedState->setAccessibleName(tr("安装后预期状态"));
    expectedState->addItem(tr("自动判断"),"automatic");
    expectedState->addItem(tr("Windows 服务持续运行"),"service");
    expectedState->addItem(tr("无界面组件已注册并写入文件"),"component");
    form->addRow(tr("安装后预期状态"),expectedState);
    form->addRow(requireLogin);
    connect(expectedState,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
        const bool automatic=expectedState->currentData()=="automatic";
        if (!automatic) requireLogin->setChecked(false);
        requireLogin->setEnabled(automatic);
    });
    layout->addWidget(configCard);

    auto *logHeader = new QHBoxLayout;
    toggleLogBtn = new QPushButton(tr("查看详细过程日志 ▸"), this);
    ExeHarborTheme::setRole(toggleLogBtn, "ghost");
    logHeader->addWidget(toggleLogBtn);
    logHeader->addStretch();
    layout->addLayout(logHeader);

    conversation=new QPlainTextEdit(this);
    conversation->setReadOnly(true);
    conversation->setAccessibleName(tr("AI 安装任务对话"));
    conversation->setMinimumHeight(130);
    conversation->hide();
    layout->addWidget(conversation,1);
    connect(toggleLogBtn, &QPushButton::clicked, this, [this] {
        const bool nextVis = !conversation->isVisible();
        conversation->setVisible(nextVis);
        toggleLogBtn->setText(nextVis ? tr("收起详细过程日志 ▾") : tr("查看详细过程日志 ▸"));
    });

    auto *actions=new QHBoxLayout;
    auto *rules=new QPushButton(tr("使用本地规则"),this);
    actions->addWidget(rules);
    exportDialogue=new QPushButton(tr("导出 AI 对话…"),this);
    exportDialogue->setEnabled(false);
    actions->addWidget(exportDialogue);
    actions->addStretch();
    submit=new QPushButton(tr("开始 AI 分析"),this);
    ExeHarborTheme::setRole(submit, "primary");
    cancel=new QPushButton(tr("关闭"),this);
    actions->addWidget(cancel);
    actions->addWidget(submit);
    layout->addLayout(actions);

    connect(provider,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
        model->clear();
        updateModelFields();
    });
    connect(forgetKey,&QPushButton::clicked,this,[this] { queryProfile("forget-key"); });
    connect(exportDialogue,&QPushButton::clicked,this,[this] { showAiTaskExport(this,this->backend,taskId); });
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
    connect(&process,&QProcess::started,this,[this] {
        if (cancelling) {
            process.closeWriteChannel();
            process.terminate();
        }
    });
    connect(&process,&QProcess::stateChanged,this,[this,rules](QProcess::ProcessState state) {
        rules->setEnabled(state==QProcess::NotRunning);
        wineSettings->setEnabled(state==QProcess::NotRunning);
        if (state==QProcess::NotRunning)
            cancel->setEnabled(true);
    });
    connect(&process,&QProcess::errorOccurred,this,[this](QProcess::ProcessError error) {
        if (error==QProcess::FailedToStart)
            stopWithMessage(tr("无法启动本机 AI 安装服务。"));
    });
    connect(&process,qOverload<int,QProcess::ExitStatus>(&QProcess::finished),this,[this] {
        readFrames();
        if (!terminal)
            stopWithMessage(cancelling?tr("安装任务已结束。请在审计中查看本次结果。"):
                            tr("本机 AI 安装服务在返回结果前退出。"));
    });
    queryProfile("status");
    queryWineRuntime();
    provider->setFocus();
}

AiTaskDialog::~AiTaskDialog()
{
    process.disconnect(this);
    if (process.state() != QProcess::NotRunning) {
        process.closeWriteChannel();
        process.terminate();
        if (!process.waitForFinished(1200))
            process.kill();
    }
    for (QProcess *child : findChildren<QProcess *>()) {
        if (child == &process)
            continue;
        child->disconnect(this);
        if (child->state() != QProcess::NotRunning) {
            child->terminate();
            if (!child->waitForFinished(800))
                child->kill();
        }
    }
}

void AiTaskDialog::queryWineRuntime()
{
    auto *check=new QProcess(this);
    connect(check,&QProcess::errorOccurred,this,[check](QProcess::ProcessError error) {
        if (error==QProcess::FailedToStart)
            check->deleteLater();
    });
    connect(check,qOverload<int,QProcess::ExitStatus>(&QProcess::finished),this,[this,check](int code,QProcess::ExitStatus status) {
        if (code==0 && status==QProcess::NormalExit) {
            const auto available=QJsonDocument::fromJson(check->readAllStandardOutput()).object().value("available");
            wineNotice->setVisible(available==false);
            wineSettings->setVisible(available==false);
        }
        check->deleteLater();
    });
    check->start(backend,{"wine-runtime","status"});
}

void AiTaskDialog::queryProfile(const QString &operation)
{
    auto *readProfile=new QProcess(this);
    submit->setEnabled(false);
    forgetKey->setEnabled(false);
    const auto failed=[this,readProfile] {
        conversation->appendPlainText(tr("无法读取或更新本机模型设置。"));
        updateModelFields();
        submit->setEnabled(true);
        readProfile->deleteLater();
    };
    connect(readProfile,&QProcess::errorOccurred,this,[failed](auto error) {
        if (error==QProcess::FailedToStart) failed();
    });
    connect(readProfile,qOverload<int,QProcess::ExitStatus>(&QProcess::finished),this,
            [this,readProfile,operation,failed](int code,QProcess::ExitStatus status) {
        if (code!=0 || status!=QProcess::NormalExit) {
            failed();
            return;
        }
        modelProfile=QJsonDocument::fromJson(readProfile->readAllStandardOutput()).object();
        if (operation=="status") {
            const auto index=provider->findData(modelProfile["provider"].toString());
            if (index>=0)
                provider->setCurrentIndex(index);
        } else {
            key->clear();
            conversation->appendPlainText(tr("已删除保存的 DeepSeek API Key。"));
        }
        updateModelFields();
        submit->setEnabled(true);
        readProfile->deleteLater();
    });
    QTimer::singleShot(2400,readProfile,[readProfile] { readProfile->kill(); });
    readProfile->start(backend,{"ai-profile",operation});
}

void AiTaskDialog::updateModelFields()
{
    const auto selected=provider->currentData().toString();
    const bool external=selected=="deepseek";
    const auto savedModel=modelProfile["models"].toObject()[selected].toString();
    const bool savedKey=modelProfile["has_key"]==true;
    model->setPlaceholderText(savedModel.isEmpty()?tr("留空使用默认模型"):tr("留空使用已保存的 %1").arg(savedModel));
    key->setEnabled(external);
    key->setPlaceholderText(savedKey?tr("已保存 API Key，留空复用"):tr("输入模型服务发放的 API Key"));
    allowSummary->setEnabled(external);
    forgetKey->setEnabled(savedKey);
}

bool AiTaskDialog::requiresLoginAfterHandoff() const
{
    return handoff.isEmpty()?requireLogin->isChecked():handoff["require_login"]==true;
}

QJsonObject AiTaskDialog::recoveryContext() const
{
    if (!handoff.isEmpty() || expectedState->currentData()=="automatic")
        return handoff;
    return {{"expected_state",expectedState->currentData().toString()}};
}

void AiTaskDialog::acceptInput()
{
    if (!planToken.isEmpty()) {
        writeFrame("approve",{{"plan_token",planToken}});
        planToken.clear();
        progress->setStage(InstallProgressWidget::Installing,
                           tr("已确认方案，正在执行正式安装与快捷方式创建…"));
    } else if (process.state()==QProcess::NotRunning && !terminal) {
        const bool external=provider->currentData().toString()=="deepseek";
        const bool hasKey=!key->text().trimmed().isEmpty() || modelProfile["has_key"]==true;
        if (external && (!hasKey || !allowSummary->isChecked())) {
            conversation->appendPlainText(tr("请输入 DeepSeek API Key 并确认摘要授权。"));
            return;
        }
        QJsonObject configuration{{"provider",QJsonValue::fromVariant(provider->currentData())},
                                  {"model",model->text().trimmed()},{"remember",rememberProfile->isChecked()}};
        if (external) {
            configuration["api_key"]=key->text().trimmed();
            configuration["allow_external_summary"]=true;
        }
        auto environment=QProcessEnvironment::systemEnvironment();
        environment.insert("EXEHARBOR_CANCELLABLE","1");
        process.setProcessEnvironment(environment);
        process.start(backend,{"task-stream"});
        cancel->setText(tr("取消安装"));
        configCard->hide();
        conversation->show();
        toggleLogBtn->setText(tr("收起详细过程日志 ▾"));
        progress->setStage(InstallProgressWidget::Analyzing,
                           tr("正在分析安装程序与检索本机指纹库…"));
        writeFrame("start",{{"file",file},{"model",configuration},{"require_login",requireLogin->isChecked()},{"expected_state",expectedState->currentData().toString()}});
        key->clear();
        for (auto *field : QList<QWidget *>{provider,model,key,allowSummary,requireLogin,expectedState,rememberProfile,forgetKey})
            field->setEnabled(false);
    }
    submit->setEnabled(false);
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
    if (taskId.isEmpty()) {
        taskId=event["task_id"].toString();
        exportDialogue->setEnabled(!taskId.isEmpty());
    }
    if (event["audit_available"]==false && !auditWarning) {
        auditWarning=true;
        conversation->appendPlainText(tr("无法写入本机审计。请保留当前对话内的错误信息。"));
    }
    if (type=="accepted") {
        conversation->appendPlainText(tr("已启动本机 AI 安装任务 %1。可通过「工具 → 审计与日志」回查。").arg(taskId));
    } else if (type=="profile_saved") {
        conversation->appendPlainText(tr("模型设置已保存，下次可以复用。"));
    } else if (type=="profile_error") {
        conversation->appendPlainText(tr("模型设置未能保存，请检查配置目录权限。"));
    } else if (type=="progress") {
        const QString msg = (payload["status"]=="running"?tr("正在执行 · %1")
            :tr("AI 正在决定下一步 · %1")).arg(stageName(stage));
        conversation->appendPlainText(msg);
        progress->advanceToBackendStage(stage, msg);
    } else if (type=="tool") {
        const QString msg = tr("正在执行 · %1").arg(stageName(stage));
        conversation->appendPlainText(msg);
        progress->advanceToBackendStage(stage, msg);
    } else if (type=="evidence" && stage=="fingerprint") {
        const auto hit=payload["hit"].toString();
        if (payload["publisher_startup_login"]==true)
            conversation->appendPlainText(tr("该版本首次运行需要登录，本轮将核对登录输入控件。"));
        if (hit=="installed")
            conversation->appendPlainText(tr("指纹命中已安装记录。"));
        else if (hit=="sha256")
            conversation->appendPlainText(tr("指纹命中本机分析计划。"));
        else if (hit=="signature")
            conversation->appendPlainText(tr("导入库签名命中本机依赖清单。"));
        else
            conversation->appendPlainText(tr("本机没有可复用的分析计划。"));
    } else if (type=="evidence" && stage=="analyze") {
        const auto plan=payload["plan"].toObject();
        const auto evidence=plan["evidence"].toArray();
        const auto hint=plan["readiness_hint"].toString();
        if (hint=="pinned_component_msi")
            conversation->appendPlainText(tr("原包匹配已核对的组件 MSI，可核对产品注册和组件文件。"));
        else if (hint=="obs_module")
            conversation->appendPlainText(tr("此包将安装到容器内的 OBS 插件目录，需要在对应位宽的 OBS Studio 中验证。"));
        else if (hint=="vulkan_runtime")
            conversation->appendPlainText(tr("将核对运行库文件并在两个位宽下验证 Vulkan 版本和设备枚举。"));
        else if (hint=="shell_extension")
            conversation->appendPlainText(tr("此组件将用已登记的外壳处理器读取文档缩略图和属性。"));
        else if (hint=="native_messaging_host")
            conversation->appendPlainText(tr("此组件由浏览器启动。将核对浏览器注册和消息响应。"));
        else if (hint=="winmerge_plugin")
            conversation->appendPlainText(tr("此插件将用 WinMerge 比较两份样本，核对转换输出。"));
        else if (hint=="vfw_codec")
            conversation->appendPlainText(tr("原包已有 VfW 组件记录，试装将使用 32 位和 64 位宿主验证编解码。"));
        else if (hint=="pe_service_dispatcher")
            conversation->appendPlainText(tr("程序导入了 Windows 服务调度接口，可检查产品服务是否运行。"));
        else if (hint=="pe_console_subsystem")
            conversation->appendPlainText(tr("程序声明了控制台子系统，可检查命令行启动结果。"));
        if (payload["hit"]=="sha256" || payload["hit"]=="signature") {
            conversation->appendPlainText(payload["hit"]=="sha256"
                ? tr("文件内容相同，已跳过重新分析。")
                : tr("已复用导入库依赖，接下来验证当前程序。"));
            return;
        }
        QStringList rea;
        if (evidence.contains("rea:json") || evidence.contains("rea:structure"))
            rea.append(tr("逆向分析结果"));
        if (evidence.contains("rea:pe-imports"))
            rea.append(tr("PE 导入表结果"));
        conversation->appendPlainText(rea.isEmpty() ? tr("分析证据来自内置规则。")
            : tr("REA 证据 · %1").arg(rea.join(tr("、"))));
    } else if (type=="evidence" && stage=="vendor_payload") {
        conversation->appendPlainText(tr("已核对厂商完整安装包 %1。来源：%2")
            .arg(payload["filename"].toString(),payload["source"].toString()));
    } else if (type=="evidence" && stage=="compatibility") {
        const auto leads=payload["appdb_leads"].toArray();
        if (!leads.isEmpty())
            conversation->appendPlainText(tr("WineHQ AppDB 找到 %1 条按文件名匹配的排查线索，仅供参考。")
                .arg(leads.size()));
    } else if (type=="evidence" && stage=="review_dependencies") {
        for (const auto &candidate : payload["user_review"].toArray())
            conversation->appendPlainText(tr("AI 建议复核依赖 · %1").arg(candidate.toString()));
        for (const auto &source : payload["appdb_review_sources"].toArray())
            conversation->appendPlainText(tr("AI 建议复核 AppDB 报告 · %1").arg(source.toString()));
    } else if (type=="evidence" && stage=="trial") {
        const auto report=payload["report"].toObject();
        const auto writes=report["install_observation"].toObject();
        if (writes["installer_completed"]==true)
            conversation->appendPlainText(tr("安装器已完成。新产品注册记录 %1 条，新增文件 %2 个，修改文件 %3 个。")
                .arg(writes["new_product_registrations"].toInt()).arg(writes["files_added"].toInt()).arg(writes["files_modified"].toInt()));
        if (payload["reused"]==true)
            conversation->appendPlainText(tr("已返回上次成功的试装结果。"));
        else if (report["installer_execution"]=="timeout")
            conversation->appendPlainText(tr("安装器在 %1 秒内未完成。").arg(report["installer_timeout_seconds"].toInt()));
        else if (report["installer_execution"]=="error")
            conversation->appendPlainText(tr("安装器执行失败，退出码 %1。").arg(report["exit_code"].toInt()));
        else if (report["failure_stage"]=="installer" && report["installer_execution"]=="exited_zero")
            conversation->appendPlainText(tr("安装器退出码为 0，但安装日志或结果存在异常，试装未通过验收。"));
        else if (report["failure_stage"]=="installer")
            conversation->appendPlainText(tr("安装器未能完成试装。"));
        else if (report["module_interface"]=="obs_module")
            conversation->appendPlainText(report["host_files_present"].toBool()?tr("已找到 OBS 模块和宿主文件，仍需验证插件功能。")
                :tr("已识别 %1 OBS 模块。插件目录对应的宿主文件不完整。").arg(report["probe_arch"].toString()));
        else if (report["mode"]=="vulkan_runtime")
            conversation->appendPlainText(tr("试装已验证 Vulkan 加载器 %1 和物理设备枚举。").arg(report["loader_api_version"].toString()));
        else if (report["mode"]=="shell_extension")
            conversation->appendPlainText(tr("试装已验证两个位宽的文件关联、缩略图像素和文档尺寸。"));
        else if (report["mode"]=="native_messaging_host")
            conversation->appendPlainText(tr("试装已验证浏览器宿主注册和原生消息响应。"));
        else if (report["mode"]=="winmerge_plugin")
            conversation->appendPlainText(tr("试装已验证 WinMerge 插件加载及实际转换结果。"));
        else if (report["mode"]=="vfw_codec")
            conversation->appendPlainText(tr("试装已验证两个位宽的编解码器登记、驱动摘要和无损帧往返。"));
        else if (report["mode"]=="component_registry")
            conversation->appendPlainText(tr("试装已核实 MSI 产品登记和已安装组件文件。"));
        else if (report["mode"]=="background" && report["registered_process"]==true)
            conversation->appendPlainText(report["registration"]=="service"?tr("试装已核实产品服务正在运行。"):tr("试装已核实注册的后台进程。"));
        else if (report["console_probe"].isObject())
            conversation->appendPlainText(tr("试装已观察到命令行启动证据。"));
        else if (report["installer_execution"]=="exited_zero" && report["window_observed"]!=true)
            conversation->appendPlainText(tr("安装器返回成功，应用尚未通过启动验收。"));
        else
            conversation->appendPlainText(report["window_observed"]==true
                ? tr("试装已验证应用窗口。") : tr("试装未通过窗口验证。"));
    } else if (type=="input_required" && cancelling) {
        return;
    } else if (type=="input_required" && payload["field"]=="plan_source") {
        const auto builtin=payload["builtin"].toObject();
        const auto report=payload["appdb"].toObject();
        const auto runtimes=[this](const QJsonValue &items) {
            QStringList names;
            for (const auto &item : items.toArray())
                names.append(item.toString());
            return names.isEmpty()?tr("无"):names.join(tr("、"));
        };
        QMessageBox choice(QMessageBox::Question,tr("选择试装方案"),
            tr("ExeHarbor 推荐方案\nWine：%1 · Windows 配置：%2\n运行库：%3")
                .arg(builtin["wine_version"].toString(),builtin["win_version"].toString(),runtimes(builtin["runtime_verbs"]))
            +tr("\n\nWineHQ AppDB 方案 · %1 %2（%3）\n报告使用的 Wine：%4 · Windows 配置：%5\n"
                "在原有依赖上增加：%6\n报告来源：%7")
                .arg(report["product"].toString(),report["product_version"].toString(),report["rating"].toString(),
                     report["wine_version"].toString(),report["win_version"].toString(),runtimes(report["runtime_verbs"]),
                     report["source_url"].toString()),QMessageBox::NoButton,this);
        choice.setTextFormat(Qt::PlainText);
        choice.setTextInteractionFlags(Qt::TextSelectableByMouse|Qt::TextSelectableByKeyboard);
        auto *local=choice.addButton(tr("使用 ExeHarbor 方案"),QMessageBox::AcceptRole);
        auto *external=choice.addButton(tr("使用 AppDB 方案"),QMessageBox::ActionRole);
        auto *stop=choice.addButton(QMessageBox::Cancel);
        choice.setDefaultButton(local);
        choice.setEscapeButton(stop);
        choice.exec();
        if (choice.clickedButton()==local || choice.clickedButton()==external)
            writeFrame("input",{{"plan_source",choice.clickedButton()==external?"appdb":"builtin"}});
        else
            writeFrame("cancel");
    } else if (type=="input_received" && stage=="trial_source") {
        conversation->appendPlainText(payload["plan_source"]=="appdb"
            ?tr("已选择 WineHQ AppDB 方案。报告来源：%1").arg(payload["source_url"].toString())
            :tr("已选择 ExeHarbor 推荐方案。"));
    } else if (type=="input_required" && payload["field"]=="retry") {
        const auto previous=payload["previous"].toObject();
        QMessageBox retry(QMessageBox::Question,tr("是否重试安装"),
            tr("上一次安装任务失败。\n%1\n任务编号 %2\n\n是否重试？")
                .arg(previous["message"].toString(),previous["task"].toString()),
            QMessageBox::Yes|QMessageBox::No,this);
        retry.setTextFormat(Qt::PlainText);
        retry.setDefaultButton(QMessageBox::No);
        writeFrame("input",{{"retry",retry.exec()==QMessageBox::Yes}});
    } else if (type=="input_required" && payload["field"]=="ready_window") {
        QStringList titles;
        for (const auto &title : payload["observed_window_titles"].toArray())
            if (!title.toString().isEmpty()) titles.append(title.toString());
        bool accepted=false;
        const auto title=titles.isEmpty()?QString{}:QInputDialog::getItem(this,tr("确认已观察到的窗口"),
            payload["message"].toString(),titles,0,false,&accepted);
        if (accepted)
            writeFrame("input",{{"ready_window",title}});
        else
            reject();
    } else if (type=="input_required") {
        conversation->appendPlainText(tr("当前客户端无法处理此确认请求，正在取消任务。"));
        reject();
    } else if (type=="diagnosis") {
        conversation->appendPlainText((stage=="diagnose_formal"?tr("正式安装诊断 · %1"):tr("试装诊断 · %1"))
            .arg(payload["message"].toString()));
        const auto action=payload["action"].toString();
        if (payload["decision_source"]=="local_evidence" && action!="await_user_configuration")
            conversation->appendPlainText(tr("模型未给出有效决定，已按本机证据继续处理。"));
        if (action=="retry_x64")
            conversation->appendPlainText(tr("AI 选择使用 64 位 Wine 前缀重新试装。"));
        else if (action=="retry_win10")
            conversation->appendPlainText(tr("AI 选择改用 Windows 10 兼容配置进行隔离复验。"));
        else if (action=="retry_cached_runtime")
            conversation->appendPlainText(tr("AI 选择使用已缓存的运行库重新试装。"));
        else if (action=="retry_cached_mono")
            conversation->appendPlainText(tr("AI 选择用与当前 Wine 匹配的离线 Mono 重新试装。"));
        else if (action=="retry_timeout")
            conversation->appendPlainText(tr("延长超时阶段的等待时间并重新试装一次。"));
        else if (action=="open_interactive")
            conversation->appendPlainText(tr("转入交互安装向导，并沿用原任务的验收要求。"));
        else if (action=="confirm_window_title")
            conversation->appendPlainText(tr("AI 选择在本轮任务中重新确认目标窗口标题。"));
        for (const auto &dll : payload["missing_dlls"].toArray())
            conversation->appendPlainText(tr("Wine 报告缺少 · %1").arg(dll.toString()));
        for (const auto &runtime : payload["runtime_hints"].toArray())
            conversation->appendPlainText(tr("可核对的运行库 · %1").arg(runtime.toString()));
    } else if (type=="readiness") {
        conversation->appendPlainText(payload["mode"]=="login"
            ?(payload["server"]==true?tr("已验证登录界面的服务器地址输入框。"):tr("已验证登录界面的账号和密码输入框。"))
            :payload["mode"]=="console"?tr("已验证命令行程序能正常显示帮助、版本或交互菜单。")
            :payload["mode"]=="vulkan_runtime"?tr("已验证两个位宽的 Vulkan 实例和物理设备枚举。")
            :payload["mode"]=="shell_extension"?tr("已验证外壳处理器返回的缩略图和文档尺寸。")
            :payload["mode"]=="native_messaging_host"?tr("已验证浏览器宿主的注册与原生消息响应。")
            :payload["mode"]=="winmerge_plugin"?tr("已验证 WinMerge 加载插件并生成预期转换结果。")
            :payload["mode"]=="vfw_codec"?tr("已验证两个位宽的驱动，均通过无损编解码。")
            :payload["mode"]=="component_registry"?(payload["verified_payload_files"].toInt()>0
                ?tr("已验证产品登记和原包清单中的 %1 个文件。").arg(payload["verified_payload_files"].toInt())
                :tr("已验证产品登记和组件关键文件。"))
            :payload["mode"]=="background"?(payload["registration"]=="service"?tr("已验证产品服务正在运行。"):tr("已验证注册的后台进程。"))
            :tr("已验证程序主窗口。"));
        const auto records=payload["uninstall_registry_records"].toInt();
        conversation->appendPlainText(records>0?tr("检查到 %1 条卸载注册记录。").arg(records)
                                             :tr("本次没有新写入卸载注册项。"));
    } else if (type=="approval_required") {
        if (cancelling) return;
        planToken=payload["plan_token"].toString();
        const auto plan=payload["plan"].toObject();
        const auto vendorInstaller=payload["vendor_full_installer"].toString();
        if (!vendorInstaller.isEmpty())
            conversation->appendPlainText(tr("试装使用了已校验的同版本厂商完整安装包 %1。确认后，正式安装将使用同一文件。")
                .arg(vendorInstaller));
        QStringList dependencies;
        for (const auto &entry : plan["dependencies"].toArray())
            dependencies.append(entry.toObject()["name"].toString());
        conversation->appendPlainText(tr("请确认安装 %1\n依赖：%2").arg(plan["name"].toString(),
            dependencies.isEmpty()?tr("无"):dependencies.join(", ")));
        QStringList omitted;
        for (const auto &component : payload["omitted_optional_components"].toArray())
            omitted.append(component.toString());
        if (!omitted.isEmpty())
            conversation->appendPlainText(tr("本方案安装核心程序。可选组件 %1 需另行安装。").arg(omitted.join(", ")));
        submit->setText(tr("确认正式安装"));
        submit->setEnabled(true);
        cancel->setEnabled(true);
        progress->pauseWaiting(tr("等待确认"),
                               tr("隔离试装已通过，请点击“确认正式安装”完成部署"),
                               tr("方案已验证：%1 · 依赖：%2").arg(plan["name"].toString(),
                                   dependencies.isEmpty() ? tr("无") : dependencies.join(tr("、"))),
                               72, 3);
    } else if (type=="result") {
        const auto status=payload["status"].toString();
        if (status=="interactive-required") {
            terminal=true;
            handoff=payload;
            useBuiltinRules=true;
            interactiveInstaller=true;
            QMessageBox::information(this,tr("交互安装"),tr("接下来将打开交互安装向导。可以启用自动操作，协议和安装选项由你确认。"));
            QDialog::reject();
        } else if (status=="installed-component" && payload["component_verified"]==true) {
            const auto receipt=payload["readiness"].toObject();
            const auto message=receipt["mode"]=="vulkan_runtime"?tr("运行库已安装，两个位宽的 Vulkan 加载器和设备枚举均通过验收。\n%1")
                :receipt["mode"]=="shell_extension"?tr("组件已安装，两个位宽的缩略图和文档属性已验证。\n%1")
                :receipt["mode"]=="native_messaging_host"?tr("组件已安装，浏览器宿主注册和消息响应验证通过。\n%1")
                :receipt["mode"]=="winmerge_plugin"
                ?tr("组件已安装，WinMerge 已加载插件并完成比较。\n%1")
                :receipt["mode"]=="vfw_codec"
                ?tr("组件已安装，已核验两个位宽的驱动和无损编解码。\n%1")
                :tr("组件已安装，已核验 MSI 产品登记及其文件。\n%1");
            stopWithMessage(message.arg(receipt["product_name"].toString()));
            progress->finishSuccess(tr("组件安装完成"), receipt["product_name"].toString());
        } else if (status=="installed" && (payload["launch_verified"]==true || payload["window_verified"]==true)) {
            const auto summary=payload["launch_mode"]=="console"?
                tr("安装完成，已验证命令行启动并创建终端启动项。\n%1"):
                payload["launch_mode"]=="background"?tr("安装完成，已验证后台进程和对应的启动注册项。\n%1"):
                tr("安装完成，已验证正式启动的目标窗口并创建桌面启动项。\n%1");
            auto message=summary.arg(payload["entry"].toString());
            for (const auto &note : payload["notes"].toArray())
                message+='\n'+note.toString();
            stopWithMessage(message);
            progress->finishSuccess(tr("安装完成，应用已就绪"), payload["entry"].toString());
        } else if (status=="installed") {
            stopWithMessage(tr("正式安装尚未通过启动验证。请查看审计和启动日志。"));
            progress->finishError(tr("启动验证未通过"), tr("请在下方日志或审计中查看原因。"));
        } else if (status=="already-installed") {
            stopWithMessage(tr("该文件已安装，可从主界面或桌面启动项启动。"));
            progress->finishSuccess(tr("该程序已安装"), tr("可直接从主界面或桌面快捷方式启动。"));
        } else {
            stopWithMessage(tr("AI 安装任务已取消。"));
            progress->finishCancelled();
        }
    } else if (type=="error") {
        const auto title=stage=="diagnose_trial"?tr("试装未通过验收"):tr("%1失败").arg(stageName(stage));
        stopWithMessage(tr("%1\n%2\n任务编号 %3").arg(title,payload["message"].toString(),taskId));
        progress->finishError(title, payload["message"].toString());
    }
}

void AiTaskDialog::stopWithMessage(const QString &message)
{
    terminal=true;
    conversation->appendPlainText(message);
    submit->setEnabled(false);
    cancel->setText(tr("关闭"));
    cancel->setEnabled(true);
}

void AiTaskDialog::reject()
{
    if (process.state()==QProcess::NotRunning || terminal) {
        QDialog::reject();
    } else if (!cancelling) {
        cancelling=true;
        process.closeWriteChannel();
        process.terminate();
        planToken.clear();
        submit->setEnabled(false);
        cancel->setEnabled(false);
        conversation->appendPlainText(tr("正在取消安装。如果已开始写入容器，程序会先清理或回滚。"));
        progress->finishCancelled(tr("正在取消安装并回滚临时容器…"));
    }
}
