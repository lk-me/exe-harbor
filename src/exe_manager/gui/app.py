"""PyQt5 最小界面：首次 Key、安装向导、程序列表。"""

from __future__ import annotations

import os
import sys
import time

from PyQt5.QtCore import QThread, QTimer, Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QDialog, QDialogButtonBox, QFileDialog,
    QHBoxLayout, QLabel, QMainWindow, QMessageBox, QPlainTextEdit,
    QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from .. import desktop, security
from ..config import Paths
from ..core import InstallError, InstallerService


class KeyDialog(QDialog):
    def __init__(self, key: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle("本机 API Key（仅展示一次）")
        self.resize(520, 200)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(
            "已生成并保存到用户配置目录，权限 0600。\n"
            "本地模式无需联网；如切换远程服务，请在设置中填写该 Key。"))
        text = QPlainTextEdit(key)
        text.setReadOnly(True)
        layout.addWidget(text)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class PrepareWorker(QThread):
    done = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, service: InstallerService, path: str):
        super().__init__()
        self.service = service
        self.path = path

    def run(self):
        try:
            self.done.emit(self.service.prepare(self.path))
        except Exception as exc:
            self.failed.emit(str(exc))


class InstallWorker(QThread):
    done = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, service: InstallerService, path: str, options: dict):
        super().__init__()
        self.service = service
        self.path = path
        self.options = options

    def run(self):
        try:
            self.done.emit(self.service.install(self.path, **self.options))
        except Exception as exc:
            self.failed.emit(str(exc))


class InstallDialog(QDialog):
    installed = pyqtSignal()

    def __init__(self, service: InstallerService, path: str, parent=None):
        super().__init__(parent)
        self.service = service
        self.path = path
        self.prepared = None
        self.worker = None
        self.setWindowTitle("安装 %s" % os.path.basename(path))
        self.resize(640, 520)
        self._build()
        self._start_prepare()

    def _build(self):
        layout = QVBoxLayout(self)
        self.status = QLabel("正在分析（REA / 本地规则）…")
        layout.addWidget(self.status)
        self.plan_view = QPlainTextEdit()
        self.plan_view.setReadOnly(True)
        self.plan_view.setMinimumHeight(220)
        layout.addWidget(self.plan_view)

        self.deps_check = QCheckBox("安装检测到的运行库依赖（winetricks）")
        self.deps_check.setChecked(True)
        self.preinstall_check = QCheckBox("先做一次性容器预安装并记录文件 diff（较慢）")
        self.launch_check = QCheckBox("安装完成后自动启动")
        self.launch_check.setChecked(True)
        layout.addWidget(self.deps_check)
        layout.addWidget(self.preinstall_check)
        layout.addWidget(self.launch_check)

        row = QHBoxLayout()
        self.install_button = QPushButton("开始安装")
        self.install_button.setEnabled(False)
        self.install_button.clicked.connect(self._start_install)
        cancel = QPushButton("取消")
        cancel.clicked.connect(self._cancel)
        row.addStretch(1)
        row.addWidget(cancel)
        row.addWidget(self.install_button)
        layout.addLayout(row)

    def _set_plan(self, prepared) -> None:
        plan = prepared.plan
        lines = [
            "应用    : %s (%s)" % (plan.get("name"), plan.get("appid")),
            "文件    : %s" % plan.get("source_exe"),
            "SHA256  : %s" % plan.get("sha256"),
            "指纹命中: %s" % prepared.hit,
            "容器    : %s-%s" % (plan.get("win_version"), plan.get("arch")),
            "安装器  : %s / 运行时: %s" % (plan.get("installer"),
                                      plan.get("framework")),
            "静默参数: %s" % (plan.get("silent_args") or "无"),
            "依赖    : %s" % (", ".join(
                "%s[%s]" % (dep.get("name"), dep.get("source"))
                for dep in plan.get("dependencies", [])) or "无"),
        ]
        for note in plan.get("notes", []):
            lines.append("备注    : %s" % note)
        self.plan_view.setPlainText("\n".join(lines))

    def _start_prepare(self):
        self.worker = PrepareWorker(self.service, self.path)
        self.worker.done.connect(self._on_prepared)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_prepared(self, prepared):
        self.prepared = prepared
        if prepared.hit == "installed":
            app = prepared.installed_app or {}
            self.status.setText("该文件已安装：%s" % app.get("name", ""))
            self.install_button.setText("再次启动")
            self.install_button.setEnabled(True)
            return
        self.status.setText("分析完成，请确认安装计划")
        self._set_plan(prepared)
        self.install_button.setEnabled(True)

    def _start_install(self):
        if not self.prepared:
            return
        if self.prepared.hit == "installed":
            try:
                self.service.run_app(self.prepared.appid)
                self.accept()
            except InstallError as exc:
                QMessageBox.warning(self, "启动失败", str(exc))
            return
        self.install_button.setEnabled(False)
        self.install_button.setText("安装中…")
        self.status.setText("正在创建容器、安装依赖并运行安装程序…")
        options = {
            "assume_yes": True,
            "install_dependencies": self.deps_check.isChecked(),
            "do_preinstall": self.preinstall_check.isChecked(),
            "launch": self.launch_check.isChecked(),
        }
        self.worker = InstallWorker(self.service, self.path, options)
        self.worker.done.connect(self._on_installed)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_installed(self, outcome):
        self.installed.emit()
        message = "%s: %s" % (
            "已安装" if outcome.status != "already-installed" else "已存在",
            outcome.name)
        if outcome.entry:
            message += "\n入口: %s" % outcome.entry
        if outcome.notes:
            message += "\n\n" + "\n".join(outcome.notes)
        QMessageBox.information(self, "完成", message)
        self.accept()

    def _on_failed(self, message):
        self.status.setText("失败")
        self.install_button.setEnabled(True)
        self.install_button.setText("重试")
        QMessageBox.critical(self, "失败", message)

    def _cancel(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "请稍候", "任务正在执行，请等待完成。")
            return
        self.reject()


class MainWindow(QMainWindow):
    def __init__(self, service: InstallerService):
        super().__init__()
        self.service = service
        self.setWindowTitle("EXE Manager")
        self.resize(900, 560)
        self.setAcceptDrops(True)
        self._build()
        self.refresh()

    def _build(self):
        central = QWidget()
        layout = QVBoxLayout(central)
        row = QHBoxLayout()
        install = QPushButton("安装 exe…")
        install.clicked.connect(self._pick_install)
        self.run_button = QPushButton("启动")
        self.run_button.clicked.connect(self._run_selected)
        self.uninstall_button = QPushButton("卸载")
        self.uninstall_button.clicked.connect(self._uninstall_selected)
        open_button = QPushButton("打开容器目录")
        open_button.clicked.connect(self._open_selected)
        refresh = QPushButton("刷新")
        refresh.clicked.connect(self.refresh)
        for button in (install, self.run_button, self.uninstall_button,
                       open_button, refresh):
            row.addWidget(button)
        row.addStretch(1)
        layout.addLayout(row)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["名称", "APPID", "入口", "安装时间"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._update_buttons)
        layout.addWidget(self.table)
        self.setCentralWidget(central)

        menu = self.menuBar().addMenu("工具")
        doctor = menu.addAction("环境自检")
        doctor.triggered.connect(self._doctor)
        mime = menu.addAction("注册 .exe 双击处理器")
        mime.triggered.connect(self._register_mime)
        key = menu.addAction("显示本机 Key")
        key.triggered.connect(self._show_key)

    def refresh(self):
        apps = self.service.list_apps()
        self.table.setRowCount(len(apps))
        for row_index, app in enumerate(apps):
            values = [
                app["name"], app["appid"], app["entry"] or "-",
                time.strftime("%Y-%m-%d %H:%M",
                              time.localtime(app["installed_at"])),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.UserRole, app["appid"])
                self.table.setItem(row_index, column, item)
        self._update_buttons()

    def _update_buttons(self):
        has_selection = self._selected_appid() is not None
        for button in (self.run_button, self.uninstall_button):
            button.setEnabled(has_selection)

    def _selected_appid(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def install_file(self, path: str):
        dialog = InstallDialog(self.service, path, self)
        dialog.installed.connect(self.refresh)
        dialog.exec_()

    def _pick_install(self):
        path, _filter = QFileDialog.getOpenFileName(
            self, "选择 Windows 程序", os.path.expanduser("~"),
            "Windows 程序 (*.exe *.msi *.zip *.7z *.rar);;所有文件 (*)")
        if path:
            self.install_file(path)

    def _run_selected(self):
        appid = self._selected_appid()
        if not appid:
            return
        try:
            self.service.run_app(appid)
        except InstallError as exc:
            QMessageBox.warning(self, "启动失败", str(exc))

    def _uninstall_selected(self):
        appid = self._selected_appid()
        if not appid:
            return
        answer = QMessageBox.question(
            self, "确认卸载", "仅卸载该程序及其快捷方式，不删除其他程序。\n继续？",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        try:
            self.service.uninstall(appid)
        except InstallError as exc:
            QMessageBox.warning(self, "卸载失败", str(exc))
        self.refresh()

    def _open_selected(self):
        appid = self._selected_appid()
        if not appid:
            return
        try:
            self.service.open_container(appid)
        except InstallError as exc:
            QMessageBox.warning(self, "打开失败", str(exc))

    def _doctor(self):
        report = self.service.doctor()
        lines = ["%s: %s" % (key, value) for key, value in report.items()
                 if key not in ("paths", "ok")]
        lines.append("数据目录: %s" % report["paths"]["root"])
        QMessageBox.information(self, "环境自检", "\n".join(lines))

    def _register_mime(self):
        path = desktop.register_mime(self.service.paths)
        QMessageBox.information(self, "已注册", str(path))

    def _show_key(self):
        data = security.load_credentials(self.service.paths)
        if not data.get("api_key"):
            QMessageBox.information(self, "未初始化", "请执行 `exe-manager key init`。")
            return
        KeyDialog(str(data["api_key"]), self).exec_()

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if path and os.path.isfile(path):
                self.install_file(path)
                break


def run_gui(install_path=None) -> int:
    try:
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    except Exception:
        pass
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("EXE Manager")
    paths = Paths.default()
    paths.ensure()
    _key, created = security.ensure_local_key(paths)
    service = InstallerService(paths)
    app.aboutToQuit.connect(service.db.close)
    if created:
        KeyDialog(_key).exec_()
    window = MainWindow(service)
    window.show()
    if install_path:
        QTimer.singleShot(0, lambda: window.install_file(install_path))
    return app.exec_()
