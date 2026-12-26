"""Static and behavior evidence use independent denominators."""
import csv
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from PySide6.QtCore import QThread, Signal, Qt
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QProgressBar,
    QTableWidget, QTableWidgetItem, QAbstractItemView, QCheckBox, QComboBox, QFileDialog)
from experiment import read_rows, correlate
from .monitor_page import safe_cell
from .widgets import Card, PageHeader, StatTile, make_button

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "benchmarks/textbook.csv"
EVIDENCE = {"both":"双命中","model":"仅模型","yara":"仅规则","none":"未命中"}
BEHAVIOR = {"no_log":"无关联日志","unscored":"无适用规则","hit":"命中","no_hit":"未命中"}


def summary(rows):
    good = [r for r in rows if r["status"]=="ok"]
    linked = [r for r in good if r.get("dynamic") in ("hit","no_hit","unscored")]
    tested = [r for r in linked if r["dynamic"]!="unscored"]
    return [(sum(r["verdict"]=="hit" for r in good),len(good)),
            (sum(r["evidence"] in ("yara","both") for r in good),len(good)),
            (sum(r["evidence"] in ("model","both") for r in good),
             sum(r.get("ml_state")=="scored" for r in good)),
            (len(linked),len(good)),(sum(r["dynamic"]=="hit" for r in tested),len(tested))]


class LinkJob(QThread):
    ready = Signal(object, str)

    def __init__(self, rows, path, parent):
        super().__init__(parent)
        self.rows = [r.copy() for r in rows]
        self.path = path

    def run(self):
        try:
            from sigma_compile import compile_rules
            stats = correlate(self.rows,self.path,compile_rules(ROOT/"rules"))
            self.ready.emit(self.rows, f"已读取 {stats['events']:,} 条 Sysmon 事件，关联 {stats['linked_hashes']} 个文件摘要")
        except Exception as exc:
            self.ready.emit(None, f"关联失败：{type(exc).__name__}，请检查 Sysmon XML 和 Sigma 依赖。")


class Dashboard(QWidget):
    def __init__(self,navigate):
        super().__init__()
        self.job = None
        self.rows = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24,20,24,20)
        layout.setSpacing(12)
        layout.addWidget(PageHeader("实验看板","静态命中按成功扫描文件统计；动态命中只统计已有进程日志且实际评估过的样本。"))
        tools = QHBoxLayout()
        layout.addLayout(tools)
        self.actions = []
        for title,fn in (("扫描文件",lambda: navigate("scan")),("行为监控",lambda: navigate("monitor")),
                         ("教材结果",self.sample),("导入扫描 CSV",self.open_csv),
                         ("关联 Sysmon XML",self.link),("导出明细",self.save)):
            button = make_button(title,variant="primary" if not self.actions else "ghost")
            button.clicked.connect(fn)
            tools.addWidget(button)
            self.actions.append(button)
        tools.addStretch()
        self.notice = QLabel()
        self.notice.setTextFormat(Qt.TextFormat.PlainText)
        self.notice.setWordWrap(True)
        layout.addWidget(self.notice)
        top = QHBoxLayout()
        layout.addLayout(top)
        self.cards = []
        for name,color in zip(("静态联合","YARA","模型 · 已评分","日志关联覆盖","Sigma · 已评估"),
                              ("#2563eb","#0f766e","#7c3aed","#0284c7","#d97706")):
            tile = StatTile(name)
            bar = QProgressBar()
            bar.setTextVisible(False)
            bar.setRange(0,1000)
            bar.setFixedHeight(6)
            bar.setStyleSheet("QProgressBar{background:#e6edf5;border:none;border-radius:3px;}"
                              "QProgressBar::chunk{background:"+color+";border-radius:3px;}")
            tile.layout().addWidget(bar)
            self.cards.append((tile,bar))
            top.addWidget(tile,1)
        card = Card()
        layout.addWidget(card,1)
        filters = QHBoxLayout()
        card.body.addLayout(filters)
        self.count = QLabel()
        filters.addWidget(self.count)
        filters.addStretch()
        self.unique = QCheckBox("按 SHA-256 去重")
        self.unique.toggled.connect(self.refresh)
        filters.addWidget(self.unique)
        self.select = QComboBox()
        self.select.addItems(["全部文件","静态未命中","动态未评估","Sigma 命中","扫描失败"])
        self.select.currentIndexChanged.connect(self.refresh)
        filters.addWidget(self.select)
        self.table = QTableWidget(0,7)
        self.table.setHorizontalHeaderLabels(["样本","静态依据","模型","分数 / 阈值","动态结果","关联事件","Sigma 规则数"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().hide()
        for i,w in enumerate((188,115,95,130,135,88)):
            self.table.setColumnWidth(i,w)
        self.table.horizontalHeader().setStretchLastSection(True)
        card.body.addWidget(self.table,1)
        self.sample()

    def on_activated(self):
        pass

    def sample(self):
        self.load(SAMPLE,"教材复测快照 · 非实时数据   |   48,123 条事件，491 条含摘要的进程启动记录，未关联到样本。")

    def load(self,path,note):
        try:
            self.rows = read_rows(path)
        except (OSError,ValueError,csv.Error) as exc:
            self.notice.setText(f"导入失败，仍显示原数据：{exc}")
            return
        self.notice.setText(note)
        self.select.setCurrentIndex(0)
        self.refresh()

    def open_csv(self):
        path,_ = QFileDialog.getOpenFileName(self,"逐文件扫描报告","","CSV (*.csv)")
        if path:
            self.load(path,Path(path).name)

    def link(self):
        path,_ = QFileDialog.getOpenFileName(self,"选择已授权的 Sysmon 事件 XML","","XML (*.xml)")
        if not path or not self.rows:
            return
        for button in self.actions[2:]:
            button.setEnabled(False)
        self.notice.setText("正在核对进程摘要、关联进程 GUID 并匹配规则…")
        self.job = LinkJob(self.rows,path,self)
        self.job.ready.connect(self.update_rows)
        self.job.finished.connect(self.done)
        self.job.start()

    def update_rows(self,rows,note):
        if rows is not None:
            self.rows = rows
        self.notice.setText(note)
        self.refresh()

    def done(self):
        for button in self.actions[2:]:
            button.setEnabled(True)
        self.job.deleteLater()
        self.job = None

    def refresh(self):
        rows = self.rows
        if self.unique.isChecked():
            seen = set()
            unique = []
            for row in rows:
                if row["status"]=="ok":
                    if row["sha256"] in seen:
                        continue
                    seen.add(row["sha256"])
                unique.append(row)
            rows = unique
        for (tile,bar),(hits,n) in zip(self.cards,summary(rows)):
            percent = (Decimal(hits*100)/n).quantize(Decimal("0.01"),rounding=ROUND_HALF_UP) if n else None
            tile.set_value(f"{percent}%" if n else "—")
            tile.set_hint(f"{hits} / {n}" if n else "无可评估样本")
            bar.setValue(round(hits*1000/n) if n else 0)
        index = self.select.currentIndex()
        visible = [r for r in rows if (True,r["verdict"]=="no_hit",
            r.get("dynamic") not in ("hit","no_hit"),r.get("dynamic")=="hit",r["status"]!="ok")[index]]
        self.count.setText(f"文件明细   {len(visible)} / {len(rows)}    ·    筛选不改变上方统计")
        self.table.setRowCount(len(visible))
        for i,r in enumerate(visible):
            score = "—"
            try:
                score = f"{float(r['ml_score']):.3f} / {float(r['ml_threshold']):.2f}"
            except (KeyError,ValueError,TypeError):
                pass
            values = (r["name"], EVIDENCE.get(r["evidence"],r["status"]),r.get("ml_kind") or "—",
                      score, BEHAVIOR.get(r.get("dynamic"),"未关联"), r.get("related_events","—"),
                      r.get("sigma_rules","—") if r.get("dynamic") in ("hit","no_hit") else "—")
            for j,v in enumerate(values):
                item = QTableWidgetItem(str(v))
                item.setToolTip(r["sha256"])
                self.table.setItem(i,j,item)

    def save(self):
        path,_ = QFileDialog.getSaveFileName(self,"导出全批次明细","experiment.csv","CSV (*.csv)")
        if path and self.rows:
            try:
                with open(path,"w",newline="",encoding="utf-8-sig") as out:
                    w = csv.writer(out)
                    fields = list(self.rows[0])
                    w.writerow(map(safe_cell,fields))
                    for row in self.rows:
                        w.writerow(safe_cell(row.get(k) if row.get(k) is not None else "") for k in fields)
                self.notice.setText("已导出整个批次（不应用明细筛选或去重）。")
            except OSError:
                self.notice.setText("保存失败，请检查写入权限。")
