"""历史与统计页面：批次记录、D 的 evaluate 指标、QtCharts 图表与报告导出。

对齐 D 模块文档：
- 批次列表来自 Database.list_runs（由 DataService.list_runs 适配）；
- 选中单个批次调用 evaluation.evaluate(db, run_id) → Evaluation；
- 导出调用 reporting.export_report(db, run_id, output_dir)，返回四个文件路径，只在批次结束后允许。
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCharts import (
    QBarCategoryAxis,
    QBarSeries,
    QBarSet,
    QChart,
    QChartView,
    QValueAxis,
)
from PySide6.QtCore import QMargins, QStandardPaths, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .contracts import (
    BatchRecord,
    ChartData,
    ChartSeries,
    Evaluation,
    ExportReport,
    ScanStatus,
    Statistics,
)
from .formatting import (
    enum_text,
    format_datetime,
    format_duration,
    format_ratio,
    status_tone,
)
from .style import CHART_COLORS
from .widgets import (
    Card,
    InlineMessage,
    PageHeader,
    StatTile,
    make_button,
    make_card_title,
)

_BATCH_COLUMNS = [
    "批次号",
    "开始时间",
    "状态",
    "规则包版本",
    "文件总数",
    "命中",
    "未命中",
    "失败",
    "超时",
    "取消",
    "耗时",
]


class HistoryStatsPage(QWidget):
    view_results_requested = Signal(str)

    def __init__(self, data_service, parent: QWidget | None = None):
        super().__init__(parent)
        self.data_service = data_service
        self._batches: list[BatchRecord] = []
        self._page = 1
        self._page_size = 20
        self._total = 0
        self._suppress = False
        self._chart: QChart | None = None
        self._last_evaluation: Evaluation | None = None
        self._last_chart_data: ChartData | None = None
        self._build_ui()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 22)
        root.setSpacing(12)

        root.addWidget(
            PageHeader(
                "历史与统计",
                "查看批次记录与统计指标；选择一个批次后查看图表，并把报告导出到所选目录。",
            )
        )

        self.feedback_banner = InlineMessage()
        root.addWidget(self.feedback_banner)

        # ---- 批次记录 ----
        batch_card = Card()
        self.batch_card = batch_card
        header = QHBoxLayout()
        header.setSpacing(10)
        header.addWidget(make_card_title("批次记录"))
        self.batch_hint_label = QLabel("选中一个批次查看统计与图表；批次结束后才能导出报告。")
        self.batch_hint_label.setObjectName("hintText")
        header.addWidget(self.batch_hint_label)
        header.addStretch(1)
        self.refresh_button = make_button("刷新", compact=True)
        header.addWidget(self.refresh_button)
        batch_card.body.addLayout(header)

        self.batches_table = QTableWidget(0, len(_BATCH_COLUMNS))
        self.batches_table.setHorizontalHeaderLabels(_BATCH_COLUMNS)
        self.batches_table.verticalHeader().setVisible(False)
        self.batches_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.batches_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.batches_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.batches_table.setAlternatingRowColors(True)
        self.batches_table.setShowGrid(False)
        self.batches_table.verticalHeader().setDefaultSectionSize(30)
        self.batches_table.setHorizontalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
        self.batches_table.setMinimumHeight(160)
        header_view = self.batches_table.horizontalHeader()
        for col in range(len(_BATCH_COLUMNS)):
            header_view.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setStretchLastSection(True)
        batch_card.body.addWidget(self.batches_table, 1)

        pagination = QHBoxLayout()
        pagination.setSpacing(8)
        self.batch_summary_label = QLabel("共 0 个批次")
        self.batch_summary_label.setObjectName("mutedText")
        pagination.addWidget(self.batch_summary_label)
        pagination.addStretch(1)
        size_label = QLabel("每页")
        size_label.setObjectName("mutedText")
        pagination.addWidget(size_label)
        self.page_size_combo = QComboBox()
        for size in (20, 50, 100):
            self.page_size_combo.addItem(str(size), size)
        self.page_size_combo.setFixedWidth(70)
        pagination.addWidget(self.page_size_combo)
        self.prev_button = make_button("上一页", compact=True)
        self.next_button = make_button("下一页", compact=True)
        self.page_label = QLabel("第 0 / 0 页")
        self.page_label.setObjectName("mutedText")
        pagination.addWidget(self.prev_button)
        pagination.addWidget(self.page_label)
        pagination.addWidget(self.next_button)
        batch_card.body.addLayout(pagination)
        root.addWidget(batch_card, 2)

        # ---- 统计与图表 ----
        stats_card = Card()
        self.stats_card = stats_card
        stats_header = QHBoxLayout()
        stats_header.setSpacing(10)
        stats_header.addWidget(make_card_title("统计与图表"))
        self.scope_label = QLabel("未选择批次")
        self.scope_label.setObjectName("cardHint")
        stats_header.addWidget(self.scope_label)
        stats_header.addStretch(1)
        self.view_results_button = make_button(
            "查看批次结果", compact=True, tooltip="跳转到结果页并定位当前批次"
        )
        stats_header.addWidget(self.view_results_button)
        stats_card.body.addLayout(stats_header)

        export_row = QHBoxLayout()
        export_row.setSpacing(8)
        self.export_report_button = make_button(
            "导出报告…",
            compact=True,
            tooltip="选择保存目录；D 会在目录下新建子目录并生成逐文件 CSV、批次汇总 CSV、分组指标 CSV、SVG 对比图",
        )
        export_hint = QLabel("报告含 4 个文件：逐文件明细 CSV、批次汇总 CSV、分组指标 CSV、对比图 SVG")
        export_hint.setObjectName("mutedText")
        export_row.addWidget(self.export_report_button)
        export_row.addWidget(export_hint)
        export_row.addStretch(1)
        stats_card.body.addLayout(export_row)

        tiles = QHBoxLayout()
        tiles.setSpacing(10)
        self.accuracy_tile = StatTile("准确率", "—")
        self.fpr_tile = StatTile("误报率", "—")
        self.fnr_tile = StatTile("漏报率", "—")
        self.coverage_tile = StatTile("覆盖率", "—")
        self.elapsed_tile = StatTile("耗时", "—")
        for tile in (self.accuracy_tile, self.fpr_tile, self.fnr_tile, self.coverage_tile, self.elapsed_tile):
            tile.set_value("—", muted=True)
            tiles.addWidget(tile, 1)
        stats_card.body.addLayout(tiles)

        self.chart_stack = QStackedWidget()
        self.chart_empty_label = QLabel("请选择批次查看统计图表。")
        self.chart_empty_label.setObjectName("emptyState")
        self.chart_empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.chart_empty_label.setMinimumHeight(180)
        self.chart_empty_label.setWordWrap(True)
        self.chart_view = QChartView()
        self.chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.chart_view.setMinimumHeight(180)
        self.chart_view.setFrameShape(QFrame.Shape.NoFrame)
        self.chart_view.setStyleSheet("background: transparent; border: none;")
        self.chart_stack.addWidget(self.chart_empty_label)
        self.chart_stack.addWidget(self.chart_view)
        self.chart_stack.setCurrentWidget(self.chart_empty_label)
        stats_card.body.addWidget(self.chart_stack, 1)
        root.addWidget(stats_card, 3)

        # 信号
        self.refresh_button.clicked.connect(self.on_refresh_clicked)
        self.batches_table.itemSelectionChanged.connect(self._on_selection_changed)
        self.batches_table.cellDoubleClicked.connect(self._on_row_double_clicked)
        self.page_size_combo.currentIndexChanged.connect(self._on_page_size_changed)
        self.prev_button.clicked.connect(self._go_prev_page)
        self.next_button.clicked.connect(self._go_next_page)
        self.view_results_button.clicked.connect(self._on_view_results_clicked)
        self.export_report_button.clicked.connect(self._on_export_clicked)

        self._update_batch_pagination()
        self._update_actions()
        self._clear_stats("请选择批次查看统计图表。")

    # --------------------------------------------------------------- 数据加载
    def on_activated(self) -> None:
        self.feedback_banner.clear()
        self.reload_batches(keep_selection=True)

    def on_refresh_clicked(self) -> None:
        self.feedback_banner.clear()
        self.reload_batches(keep_selection=True)

    def reload_batches(self, keep_selection: bool = True) -> None:
        previous = self.selected_batch_id() if keep_selection else None
        try:
            page = self.data_service.list_runs(page=self._page, page_size=self._page_size)
        except Exception as exc:
            self.feedback_banner.show_message(f"读取批次列表失败：{exc}", "error")
            return

        total_pages = page.total_pages
        if page.total > 0 and self._page > total_pages:
            self._page = total_pages
            self.reload_batches(keep_selection=False)
            return

        self._batches = list(page.items)
        self._total = page.total
        self._suppress = True
        self.batches_table.blockSignals(True)
        self.batches_table.clearSelection()
        self.batches_table.setRowCount(len(self._batches))
        for row, batch in enumerate(self._batches):
            self._set_batch_row(row, batch)
        self.batches_table.blockSignals(False)

        selected_row = 0 if self._batches else -1
        if previous is not None:
            for row, batch in enumerate(self._batches):
                if batch.batch_id == previous:
                    selected_row = row
                    break
        if selected_row >= 0:
            self.batches_table.selectRow(selected_row)
        self._suppress = False

        self._update_batch_pagination()
        self._on_selection_changed()

    def _set_batch_row(self, row: int, batch: BatchRecord) -> None:
        values = [
            batch.batch_id,
            format_datetime(batch.created_at),
            enum_text(batch.status),
            batch.rule_package_version or "—",
            str(batch.total),
            str(batch.hit),
            str(batch.miss),
            str(batch.failed),
            str(batch.timeout),
            str(batch.cancelled),
            format_duration(batch.elapsed_ms, "—"),
        ]
        status_color = {
            "success": "#15803d",
            "danger": "#b91c1c",
            "warning": "#b45309",
            "info": "#1d4ed8",
            "muted": "#64748b",
        }.get(status_tone(batch.status), "#334155")
        for column, text in enumerate(values):
            item = QTableWidgetItem(text)
            if column == 0:
                item.setToolTip(batch.batch_id)
            if column == 2:
                item.setForeground(QBrush(QColor(status_color)))
            if column in (2, 4, 5, 6, 7, 8, 9, 10):
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.batches_table.setItem(row, column, item)

    def _update_batch_pagination(self) -> None:
        total_pages = (self._total + self._page_size - 1) // self._page_size if self._total > 0 else 0
        self.batch_summary_label.setText(f"共 {self._total} 个批次")
        self.prev_button.setEnabled(self._total > 0 and self._page > 1)
        self.next_button.setEnabled(self._total > 0 and self._page < total_pages)
        if self._total > 0:
            self.page_label.setText(f"第 {self._page} / {total_pages} 页")
        else:
            self.page_label.setText("第 0 / 0 页")
        index = self.page_size_combo.findData(self._page_size)
        if index >= 0 and self.page_size_combo.currentIndex() != index:
            self.page_size_combo.blockSignals(True)
            self.page_size_combo.setCurrentIndex(index)
            self.page_size_combo.blockSignals(False)

    def selected_batch_id(self) -> str | None:
        rows = sorted({index.row() for index in self.batches_table.selectionModel().selectedRows()})
        if not rows:
            return None
        row = rows[0]
        if 0 <= row < len(self._batches):
            return self._batches[row].batch_id
        return None

    # backward-compatible helper (single selection now)
    def selected_batch_ids(self) -> list[str]:
        batch_id = self.selected_batch_id()
        return [batch_id] if batch_id else []

    def _current_batch(self) -> BatchRecord | None:
        rows = sorted({index.row() for index in self.batches_table.selectionModel().selectedRows()})
        if not rows:
            return None
        row = rows[0]
        if 0 <= row < len(self._batches):
            return self._batches[row]
        return None

    # --------------------------------------------------------------- 选择/统计
    def _on_selection_changed(self) -> None:
        if self._suppress:
            return
        self._update_actions()
        self.feedback_banner.clear()
        batch = self._current_batch()
        if batch is None:
            self._clear_stats("请选择批次查看统计图表。")
            return
        self._load_evaluation(batch.batch_id)

    def _update_actions(self) -> None:
        batch = self._current_batch()
        has_selection = batch is not None
        self.view_results_button.setEnabled(has_selection)
        is_running = has_selection and batch.status == ScanStatus.RUNNING
        self.export_report_button.setEnabled(has_selection and not is_running)
        if is_running:
            self.export_report_button.setToolTip("批次尚未结束，结束后才能导出报告")
        else:
            self.export_report_button.setToolTip(
                "选择保存目录；D 会在目录下新建子目录并生成逐文件 CSV、批次汇总 CSV、分组指标 CSV、SVG 对比图"
            )
        if not has_selection:
            self.scope_label.setText("未选择批次")
        else:
            suffix = "（运行中）" if is_running else ""
            self.scope_label.setText(f"已选批次：{batch.batch_id}{suffix}")

    def _load_evaluation(self, run_id: str) -> None:
        try:
            evaluation = self.data_service.evaluate(run_id)
        except Exception as exc:
            self._last_evaluation = None
            self._set_statistics(None)
            self._show_empty_chart("读取统计指标失败。")
            self.feedback_banner.show_message(f"读取统计指标失败：{exc}", "error")
            return
        self._last_evaluation = evaluation
        self._set_statistics(evaluation.statistics)
        chart_data = self._build_chart_data(evaluation)
        self._last_chart_data = chart_data
        if chart_data is None:
            self._show_empty_chart("暂无分组指标（可能尚未导入标签或缺少可用评估样本）。")
        else:
            self._render_chart(chart_data)

    def _set_statistics(self, stats: Statistics | None) -> None:
        if stats is None:
            for tile in (
                self.accuracy_tile,
                self.fpr_tile,
                self.fnr_tile,
                self.coverage_tile,
                self.elapsed_tile,
            ):
                tile.set_value("—", muted=True)
            return
        self.accuracy_tile.set_value(
            format_ratio(stats.accuracy), muted=stats.accuracy is None
        )
        self.fpr_tile.set_value(
            format_ratio(stats.false_positive_rate), muted=stats.false_positive_rate is None
        )
        self.fnr_tile.set_value(
            format_ratio(stats.false_negative_rate), muted=stats.false_negative_rate is None
        )
        self.coverage_tile.set_value(
            format_ratio(stats.coverage), muted=stats.coverage is None
        )
        self.elapsed_tile.set_value(
            format_duration(stats.elapsed_ms), muted=stats.elapsed_ms is None
        )

    def _clear_stats(self, chart_text: str) -> None:
        for tile in (
            self.accuracy_tile,
            self.fpr_tile,
            self.fnr_tile,
            self.coverage_tile,
            self.elapsed_tile,
        ):
            tile.set_value("—", muted=True)
        self._last_evaluation = None
        self._last_chart_data = None
        self._show_empty_chart(chart_text)

    # --------------------------------------------------------------- 图表
    @staticmethod
    def _build_chart_data(evaluation: Evaluation) -> ChartData | None:
        groups = list(evaluation.groups)
        if not groups:
            return None
        def pct(value: float | None) -> float | None:
            return None if value is None else value * 100.0

        all_values = tuple(pct(g.accuracy) for g in groups)
        if all(value is None for value in all_values):
            return None
        series = [ChartSeries("综合判定", all_values)]
        if any(g.public_accuracy is not None for g in groups):
            series.append(
                ChartSeries(
                    "公开规则推算",
                    tuple(pct(g.public_accuracy) for g in groups),
                )
            )
        return ChartData(
            title="分组准确率对比（%）",
            categories=tuple(g.group_name for g in groups),
            series=tuple(series),
        )

    def _show_empty_chart(self, text: str) -> None:
        self.chart_empty_label.setText(text)
        self.chart_stack.setCurrentWidget(self.chart_empty_label)

    def _render_chart(self, data: ChartData | None) -> None:
        if data is None or not data.categories or not data.series:
            self._show_empty_chart("暂无可绘制的图表数据。")
            return

        chart = QChart()
        chart.setTitle(data.title or "统计图表")
        title_font = QFont("Microsoft YaHei UI", 11, QFont.Weight.DemiBold)
        chart.setTitleFont(title_font)
        chart.setTitleBrush(QBrush(QColor("#0f172a")))
        chart.setBackgroundBrush(QBrush(QColor("#ffffff")))
        chart.setBackgroundRoundness(0)
        chart.setAnimationOptions(QChart.AnimationOption.NoAnimation)
        chart.setMargins(QMargins(8, 8, 8, 4))
        chart.legend().setAlignment(Qt.AlignmentFlag.AlignBottom)
        chart.legend().setLabelColor(QColor("#475569"))
        chart.legend().setVisible(len(data.series) > 1)

        series = QBarSeries()
        series.setLabelsVisible(False)
        for idx, chart_series in enumerate(data.series):
            bar_set = QBarSet(chart_series.name or f"系列 {idx + 1}")
            for value in chart_series.values:
                bar_set.append(float(value) if value is not None else 0.0)
            color = QColor(CHART_COLORS[idx % len(CHART_COLORS)])
            bar_set.setColor(color)
            bar_set.setBorderColor(color)
            series.append(bar_set)
        chart.addSeries(series)

        axis_x = QBarCategoryAxis()
        axis_x.append([str(category) for category in data.categories])
        axis_x.setLabelsColor(QColor("#475569"))
        axis_x.setLabelsFont(QFont("Microsoft YaHei UI", 9))
        chart.addAxis(axis_x, Qt.AlignmentFlag.AlignBottom)
        series.attachAxis(axis_x)

        axis_y = QValueAxis()
        # 图表数据是 D 返回的 accuracy（0–1），C 仅做百分比显示换算（×100）。
        axis_y.setRange(0, 100)
        axis_y.setTickCount(3)
        axis_y.setLabelFormat("%.0f")
        axis_y.setLabelsColor(QColor("#64748b"))
        axis_y.setLabelsFont(QFont("Microsoft YaHei UI", 9))
        axis_y.setGridLineColor(QColor("#e2e8f0"))
        chart.addAxis(axis_y, Qt.AlignmentFlag.AlignLeft)
        series.attachAxis(axis_y)

        old_chart = self._chart
        self._chart = chart
        self.chart_view.setChart(chart)
        if old_chart is not None and old_chart is not chart:
            old_chart.deleteLater()
        self.chart_stack.setCurrentWidget(self.chart_view)

    # --------------------------------------------------------------- 翻页
    def _on_page_size_changed(self, index: int) -> None:
        if self._suppress:
            return
        self._page_size = int(self.page_size_combo.currentData())
        self._page = 1
        self.reload_batches(keep_selection=False)

    def _go_prev_page(self) -> None:
        if self._page <= 1:
            return
        self._page -= 1
        self.reload_batches(keep_selection=False)

    def _go_next_page(self) -> None:
        total_pages = (self._total + self._page_size - 1) // self._page_size if self._total > 0 else 0
        if self._page >= total_pages:
            return
        self._page += 1
        self.reload_batches(keep_selection=False)

    # --------------------------------------------------------------- 操作
    def _on_view_results_clicked(self) -> None:
        batch = self._current_batch()
        if batch is not None:
            self.view_results_requested.emit(batch.batch_id)

    def _on_row_double_clicked(self, row: int, column: int) -> None:
        if 0 <= row < len(self._batches):
            self.view_results_requested.emit(self._batches[row].batch_id)

    @staticmethod
    def _default_export_dir() -> str:
        base = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        return base or str(Path.home())

    def _on_export_clicked(self) -> None:
        batch = self._current_batch()
        if batch is None:
            self.feedback_banner.show_message("请先选择要导出的批次。", "warning")
            return
        if batch.status == ScanStatus.RUNNING:
            self.feedback_banner.show_message("批次尚未结束，不能导出报告。", "warning")
            return
        output_dir = QFileDialog.getExistingDirectory(
            self, "选择报告保存目录", self._default_export_dir()
        )
        if not output_dir:
            return
        self.export_report_to_dir(batch.batch_id, output_dir)

    def export_report_to_dir(self, run_id: str, output_dir: str) -> ExportReport | None:
        """调用 D 的 export_report（真实 D 返回四个绝对路径），供测试直接调用。"""
        try:
            report = self.data_service.export_report(run_id, output_dir)
        except Exception as exc:
            self.feedback_banner.show_message(f"导出报告失败：{exc}", "error")
            return None
        labels = ("逐文件明细", "批次汇总", "分组指标", "对比图")
        paths = report.paths()
        parent = Path(paths[0]).parent
        detail = " · ".join(
            f"{Path(path).name}（{label}）" for label, path in zip(labels, paths)
        )
        lines = [f"报告已导出（4 个文件）到：{parent}", f"文件：{detail}"]
        self.feedback_banner.show_message("\n".join(lines), "success")
        return report
