"""Session-only live event view. Do not persist raw event XML or command lines."""
import csv
from collections import deque
from pathlib import Path
from queue import Queue, Empty, Full

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QFileDialog, QHBoxLayout,
                               QLabel, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)
from sigma_sysmon import analyze, EVENT_IDS
from sysmon_source import Subscription
from .widgets import PageHeader, make_button

KINDS = {1:"进程启动", 3:"网络连接", 5:"进程退出", 6:"驱动加载", 7:"模块加载", 8:"远程线程",
         10:"进程访问", 11:"创建文件", 12:"注册表对象", 13:"注册表写入", 14:"注册表重命名",
         15:"文件流", 17:"管道创建", 18:"管道连接", 19:"WMI", 20:"WMI", 21:"WMI",
         22:"DNS", 23:"文件删除", 26:"文件删除"}


class Monitoring(QThread):
    status = Signal(str)

    def __init__(self, queue, parent):
        super().__init__(parent)
        self.queue = queue

    def run(self):
        try:
            from sigma_compile import compile_rules
            pack = [r for r in compile_rules(Path(__file__).resolve().parents[1]/"rules")
                    if r["category"] in EVENT_IDS]
            if not pack:
                raise ValueError("无适用规则")
            source = Subscription()
            try:
                self.status.emit(f"监控中 · 已载入 {len(pack)} 条 Sysmon 类规则")
                while not self.isInterruptionRequested():
                    events = source.read()
                    if events:
                        result = analyze(pack, events)
                        while not self.isInterruptionRequested():
                            try:
                                self.queue.put(result, timeout=.2)
                                break
                            except Full:
                                continue
            finally:
                source.close()
        except ImportError:
            self.status.emit("缺少 Sigma 依赖，请使用 Python 3.11+ 安装 requirements.txt")
        except OSError as exc:
            code = getattr(exc, "winerror", None)
            self.status.emit(f"无法读取事件（{code}），请确认 Sysmon 已安装、日志可读且服务正在运行")
        except Exception as exc:
            self.status.emit(f"监控中止：{type(exc).__name__}，请检查规则及事件格式")


def safe_cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


class MonitorPage(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.rows = deque(maxlen=2000)
        self.queue = Queue(12)
        self.total = self.alerts = self.skipped = 0
        self.focus_guid = ""
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 22)
        root.addWidget(PageHeader("行为监控", "仅订阅启动后的本机 Sysmon 事件，不运行或拦截程序。"
                                  "保留最近 2,000 条摘要；双击进程查看关联时间线。"))
        tools = QHBoxLayout()
        self.start = make_button("启动监控", variant="primary")
        self.stop = make_button("停止监控", variant="danger")
        self.stop.setEnabled(False)
        self.only = QCheckBox("仅告警")
        self.clear = make_button("全部进程")
        self.export = make_button("导出当前列表")
        for w in (self.start, self.stop, self.only, self.clear, self.export):
            tools.addWidget(w)
        tools.addStretch()
        root.addLayout(tools)
        self.status = QLabel("未启动 · 需要 Windows Sysmon 日志读取权限")
        root.addWidget(self.status)
        self.summary = QLabel()
        root.addWidget(self.summary)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["时间 UTC", "事件", "PID", "进程", "父进程", "Sigma 告警"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        for i,width in enumerate((175,130,75,145,140)):
            self.table.setColumnWidth(i,width)
        self.table.horizontalHeader().setStretchLastSection(True)
        root.addWidget(self.table,1)
        self.detail = QLabel("选择一行查看进程标识与规则详情。")
        self.detail.setTextFormat(Qt.TextFormat.PlainText)
        self.detail.setWordWrap(True)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        root.addWidget(self.detail)
        self.start.clicked.connect(self.begin)
        self.stop.clicked.connect(self.halt)
        self.export.clicked.connect(self.save)
        self.only.toggled.connect(self.refresh)
        self.clear.clicked.connect(lambda: self.focus(""))
        self.table.cellDoubleClicked.connect(self.follow)
        self.table.itemSelectionChanged.connect(self.details)
        self.timer = QTimer(self)
        self.timer.setInterval(500)
        self.timer.timeout.connect(self.drain)
        self.refresh()

    def on_activated(self):
        self.refresh()

    def begin(self):
        if self.worker is not None:
            return
        self.rows.clear()
        self.total = self.alerts = self.skipped = 0
        self.focus("")
        self.status.setText("校验并编译 Sigma 规则…")
        self.start.setEnabled(False)
        self.stop.setEnabled(True)
        self.worker = Monitoring(self.queue,self)
        self.worker.status.connect(self.status.setText)
        self.worker.finished.connect(self.finished)
        self.timer.start()
        self.worker.start()

    def halt(self):
        if self.worker:
            self.worker.requestInterruption()
            self.stop.setEnabled(False)
            self.status.setText("正在停止…")

    def finished(self):
        self.timer.stop()
        self.drain()
        if self.worker.isInterruptionRequested():
            self.status.setText("已停止 · 摘要保留至下次启动或退出")
        self.worker.deleteLater()
        self.worker = None
        self.start.setEnabled(True)
        self.stop.setEnabled(False)

    def drain(self):
        changed = False
        for _ in range(self.queue.maxsize):
            try:
                rows, stats = self.queue.get_nowait()
            except Empty:
                break
            self.total += len(rows)
            self.alerts += stats["alerts"]
            self.skipped += sum(n for k,n in stats["skipped"].items()
                                if k not in ("no_events","other_logsource"))
            self.rows.extend(rows)
            changed = True
        if changed:
            self.refresh()

    def focus(self,guid):
        self.focus_guid = guid
        self.refresh()

    def follow(self,index,column):
        guid = self.visible[index]["guid"]
        if guid and guid.strip("{}0-"):
            self.focus(guid)

    def details(self):
        i = self.table.currentRow()
        if not 0 <= i < len(self.visible):
            return
        r = self.visible[i]
        names = "；".join(f"{name} [{rid}]" for rid,name in r["alerts"])
        self.detail.setText(f"记录 {r['record']} · GUID {r['guid'] or '—'} · 父 GUID {r['parent'] or '—'}"
                            + ("\n"+names if names else ""))

    def refresh(self):
        previous = self.table.currentRow()
        selected = self.visible[previous] if previous >= 0 and previous < len(self.visible) else None
        self.visible = [r for r in reversed(self.rows)
                        if (not self.only.isChecked() or r["alerts"]) and
                        (not self.focus_guid or self.focus_guid in (r["guid"],r["parent"]))]
        self.summary.setText(f"事件 {self.total}   ·   规则命中 {self.alerts}   ·   "
                             f"字段或查询缺失 {self.skipped} 次   ·   显示 {len(self.visible)}"
                             + ("   ·   所选进程及直接子进程创建事件" if self.focus_guid else ""))
        self.export.setEnabled(bool(self.visible))
        self.clear.setEnabled(bool(self.focus_guid))
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(self.visible))
        for i,r in enumerate(self.visible):
            eid = r["event"]
            values = (r["utc"][:19], f"{eid} {KINDS.get(eid,'其他')}", r["pid"], r["image"],
                      r["parent_image"], "；".join(name for _,name in r["alerts"]) or "—")
            for j,value in enumerate(values):
                item = self.table.item(i,j)
                if item is None:
                    item = QTableWidgetItem()
                    self.table.setItem(i,j,item)
                if item.text()!=value:
                    item.setText(value)
        if selected is not None and selected in self.visible:
            self.table.selectRow(self.visible.index(selected))
        else:
            self.table.setCurrentCell(-1, -1)
            self.detail.setText("选择一行查看进程标识与规则详情。")
        self.table.setUpdatesEnabled(True)
        self.details()

    def save(self):
        path,_ = QFileDialog.getSaveFileName(self,"导出当前列表","sysmon.csv","CSV (*.csv)")
        if not path:
            return
        try:
            with open(path,"w",encoding="utf-8-sig",newline="") as f:
                writer = csv.writer(f)
                fields = ("utc","record","event","pid","image","guid","parent","parent_image")
                writer.writerow((*fields,"rules"))
                for row in self.visible:
                    writer.writerow([safe_cell(row[k]) for k in fields]+
                                    [safe_cell(";".join(i for i,_ in row["alerts"]))])
            self.detail.setText("已导出当前列表。")
        except OSError:
            self.detail.setText("无法写入，请检查目录权限或关闭占用文件的程序。")
