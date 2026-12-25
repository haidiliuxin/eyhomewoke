"""结果页面：当前扫描的实时结果 + D 的分页/筛选结果查询。"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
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
    FILE_STATUSES,
    FileResult,
    ResultQuery,
    ScanFinished,
    ScanStatus,
    Verdict,
)
from .formatting import (
    display_rule_ids,
    display_verdict,
    enum_text,
    format_duration,
    status_tone,
)
from .style import repolish
from .widgets import (
    Card,
    InlineMessage,
    PageHeader,
    make_button,
    make_card_title,
)


class ResultsPage(QWidget):
    """结果页。数据来源：扫描中的批次用 A 的 on_file_result 缓冲，其余用 D。"""

    def __init__(self, data_service, rule_service, parent: QWidget | None = None):
        super().__init__(parent)
        self.data_service = data_service
        self.rule_service = rule_service

        self._live_batch_id: str | None = None
        self._live_results: list[FileResult] = []
        self._selected_batch_id: str | None = None
        self._rows: list[FileResult] = []
        self._mode = "empty"  # empty / live / db
        self._page = 1
        self._page_size = 20
        self._total = 0
        self._updating = False
        self.last_query: ResultQuery | None = None

        self._build_ui()
        self._set_mode_controls()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 22)
        root.setSpacing(14)

        root.addWidget(
            PageHeader(
                "结果查询",
                "展示逐文件的扫描编号、状态、判定、命中规则与失败原因；支持筛选、分页和查看详情。",
            )
        )

        # ---- 筛选区 ----
        filter_card = Card()
        self.filter_card = filter_card
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)

        self.batch_combo = QComboBox()
        self.batch_combo.setMinimumWidth(220)
        self.verdict_combo = QComboBox()
        self.verdict_combo.addItem("全部判定", None)
        self.verdict_combo.addItem("命中", Verdict.HIT)
        self.verdict_combo.addItem("未命中", Verdict.MISS)
        self.rule_combo = QComboBox()
        self.rule_combo.addItem("全部规则", None)
        self.rule_combo.setMinimumWidth(190)
        self.status_combo = QComboBox()
        self.status_combo.addItem("全部状态", None)
        for status in FILE_STATUSES:
            self.status_combo.addItem(status.value, status)

        fields = QHBoxLayout()
        fields.setSpacing(12)
        fields.addWidget(self._field("批次", self.batch_combo), 2)
        fields.addWidget(self._field("判定", self.verdict_combo), 1)
        fields.addWidget(self._field("命中规则", self.rule_combo), 2)
        fields.addWidget(self._field("状态", self.status_combo), 1)
        grid.addLayout(fields, 0, 0, 1, 4)

        self.live_badge = QLabel("● 实时采集中")
        self.live_badge.setObjectName("liveBadge")
        self.live_badge.setVisible(False)
        grid.addWidget(self.live_badge, 1, 0, alignment=Qt.AlignmentFlag.AlignLeft)

        self.apply_button = make_button("应用筛选", variant="primary", compact=True)
        self.reset_button = make_button("重置", compact=True)
        self.refresh_button = make_button("刷新", compact=True)
        button_row = QHBoxLayout()
        button_row.addStretch(1)
        button_row.addWidget(self.apply_button)
        button_row.addWidget(self.reset_button)
        button_row.addWidget(self.refresh_button)
        grid.addLayout(button_row, 1, 1, 1, 3)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)
        grid.setColumnStretch(3, 1)
        filter_card.body.addLayout(grid)
        root.addWidget(filter_card)

        self.message_banner = InlineMessage()
        root.addWidget(self.message_banner)

        # ---- 结果表格 ----
        table_card = Card()
        self.table_card = table_card
        table_header = QHBoxLayout()
        table_header.addWidget(make_card_title("结果列表"))
        self.summary_label = QLabel("")
        self.summary_label.setObjectName("mutedText")
        table_header.addWidget(self.summary_label)
        table_header.addStretch(1)
        table_card.body.addLayout(table_header)

        self.table_stack = QStackedWidget()
        self.empty_label = QLabel("")
        self.empty_label.setObjectName("emptyState")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setWordWrap(True)
        self.empty_label.setMinimumHeight(180)
        self.results_table = QTableWidget(0, 7)
        self.results_table.setHorizontalHeaderLabels(
            ["文件编号", "文件名", "状态", "判定", "命中规则", "耗时(ms)", "失败原因"]
        )
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.results_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setShowGrid(False)
        self.results_table.verticalHeader().setDefaultSectionSize(30)
        self.results_table.setHorizontalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
        header = self.results_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.results_table.setColumnWidth(4, 190)
        self.table_stack.addWidget(self.empty_label)
        self.table_stack.addWidget(self.results_table)
        self.table_stack.setMinimumHeight(190)
        table_card.body.addWidget(self.table_stack, 1)

        pagination = QHBoxLayout()
        pagination.setSpacing(8)
        self.page_summary_label = QLabel("共 0 条")
        self.page_summary_label.setObjectName("mutedText")
        pagination.addWidget(self.page_summary_label)
        pagination.addStretch(1)
        page_size_label = QLabel("每页")
        page_size_label.setObjectName("mutedText")
        pagination.addWidget(page_size_label)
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
        table_card.body.addLayout(pagination)
        root.addWidget(table_card, 1)

        # ---- 详情区 ----
        detail_card = Card()
        self.detail_card = detail_card
        detail_header = QHBoxLayout()
        detail_header.addWidget(make_card_title("文件详情"))
        detail_hint = QLabel("选中结果行查看完整字段")
        detail_hint.setObjectName("hintText")
        detail_header.addWidget(detail_hint)
        detail_header.addStretch(1)
        detail_card.body.addLayout(detail_header)

        self.detail_stack = QStackedWidget()
        self.detail_placeholder = QLabel("尚未选择结果。选中上方任意一行即可查看 SHA-256、完整路径、命中规则与失败原因。")
        self.detail_placeholder.setObjectName("emptyState")
        self.detail_placeholder.setWordWrap(True)
        self.detail_placeholder.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.detail_placeholder.setMinimumHeight(90)
        self.detail_page = QWidget()
        detail_grid = QGridLayout(self.detail_page)
        detail_grid.setContentsMargins(0, 0, 0, 0)
        detail_grid.setHorizontalSpacing(12)
        detail_grid.setVerticalSpacing(4)
        self.detail_labels: dict[str, QLabel] = {}
        self._build_detail_grid(detail_grid)
        self.detail_stack.addWidget(self.detail_placeholder)
        self.detail_stack.addWidget(self.detail_page)
        detail_card.body.addWidget(self.detail_stack)
        root.addWidget(detail_card)

        # ---- 信号 ----
        self.batch_combo.currentIndexChanged.connect(self._on_batch_changed)
        self.apply_button.clicked.connect(self._apply_filters)
        self.reset_button.clicked.connect(self._reset_filters_and_reload)
        self.refresh_button.clicked.connect(self.refresh_current)
        self.page_size_combo.currentIndexChanged.connect(self._on_page_size_changed)
        self.prev_button.clicked.connect(self._go_prev_page)
        self.next_button.clicked.connect(self._go_next_page)
        self.results_table.itemSelectionChanged.connect(self._on_selection_changed)

    @staticmethod
    def _field(label_text: str, widget: QWidget) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        label = QLabel(label_text)
        label.setObjectName("mutedText")
        layout.addWidget(label)
        layout.addWidget(widget)
        return container

    def _build_detail_grid(self, grid: QGridLayout) -> None:
        def add_value(key: str) -> QLabel:
            label = QLabel("—")
            label.setObjectName("detailValue")
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.detail_labels[key] = label
            return label

        def add_label(text: str) -> QLabel:
            label = QLabel(text)
            label.setObjectName("detailLabel")
            label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
            return label

        grid.addWidget(add_label("批次号"), 0, 0)
        grid.addWidget(add_value("batch_id"), 0, 1)
        grid.addWidget(add_label("文件编号"), 0, 2)
        grid.addWidget(add_value("file_id"), 0, 3)
        grid.addWidget(add_label("状态"), 1, 0)
        grid.addWidget(add_value("status"), 1, 1)
        grid.addWidget(add_label("判定"), 1, 2)
        grid.addWidget(add_value("verdict"), 1, 3)
        grid.addWidget(add_label("耗时"), 2, 0)
        grid.addWidget(add_value("elapsed"), 2, 1)
        grid.addWidget(add_label("命中规则"), 2, 2)
        grid.addWidget(add_value("rules"), 2, 3)
        grid.addWidget(add_label("路径"), 3, 0)
        grid.addWidget(add_value("path"), 3, 1, 1, 3)
        grid.addWidget(add_label("SHA-256"), 4, 0)
        grid.addWidget(add_value("sha256"), 4, 1, 1, 3)
        grid.addWidget(add_label("失败原因"), 5, 0)
        grid.addWidget(add_value("error"), 5, 1, 1, 3)
        grid.addWidget(add_label("判定依据"), 6, 0)
        grid.addWidget(add_value("evidence"), 6, 1, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)

    # ------------------------------------------------------------- 属性/状态
    @property
    def mode(self) -> str:
        return self._mode

    @property
    def selected_batch_id(self) -> str | None:
        return self._selected_batch_id

    @property
    def live_batch_id(self) -> str | None:
        return self._live_batch_id

    @property
    def rows(self) -> list[FileResult]:
        return list(self._rows)

    @property
    def total(self) -> int:
        return self._total

    # --------------------------------------------------------------- 生命周期
    def on_activated(self) -> None:
        self._load_rule_candidates()
        self._refresh_batch_options(prefer=self._selected_batch_id)
        self._load_current_source()

    def show_batch(self, batch_id: str) -> None:
        """供扫描页/历史页跳转：定位到指定批次，并重置筛选。"""
        if not batch_id:
            return
        self.message_banner.clear()
        self._load_rule_candidates()
        self._refresh_batch_options(prefer=batch_id)
        self._selected_batch_id = batch_id
        self._reset_filter_widgets()
        self._page = 1
        self._load_current_source()

    # ------------------------------------------------------------- 批次选项
    def _format_batch_text(self, batch_id: str) -> str:
        if batch_id == self._live_batch_id:
            return f"{batch_id} · 扫描中"
        return batch_id

    def _populate_batch_combo(self, ids: list[str], selected: str | None) -> None:
        self._updating = True
        self.batch_combo.blockSignals(True)
        self.batch_combo.clear()
        if not ids:
            self.batch_combo.addItem("暂无批次", None)
            self.batch_combo.setEnabled(False)
        else:
            self.batch_combo.setEnabled(True)
            for bid in ids:
                self.batch_combo.addItem(self._format_batch_text(bid), bid)
            index = self.batch_combo.findData(selected)
            if index >= 0:
                self.batch_combo.setCurrentIndex(index)
        self.batch_combo.blockSignals(False)
        self._updating = False

    def _refresh_batch_options(self, prefer: str | None = None) -> None:
        """读取最近批次填充下拉框；不在这里触发结果查询。"""
        if prefer is None:
            prefer = self._selected_batch_id
        ids: list[str] = []
        try:
            page = self.data_service.list_runs(page=1, page_size=50)
            ids = [item.batch_id for item in page.items]
        except Exception as exc:
            self.message_banner.show_message(f"读取批次列表失败：{exc}", "error")
        if self._live_batch_id and self._live_batch_id not in ids:
            ids.insert(0, self._live_batch_id)
        if prefer and prefer not in ids:
            ids.insert(0, prefer)
        selected = prefer if prefer in ids else (ids[0] if ids else None)
        self._selected_batch_id = selected
        self._populate_batch_combo(ids, selected)

    def _load_rule_candidates(self) -> None:
        try:
            rules = self.rule_service.list_rules()
        except Exception:
            return
        current = self.rule_combo.currentData()
        ids = sorted({r.rule_id for r in rules})
        self._updating = True
        self.rule_combo.blockSignals(True)
        self.rule_combo.clear()
        self.rule_combo.addItem("全部规则", None)
        for rid in ids:
            self.rule_combo.addItem(rid, rid)
        index = self.rule_combo.findData(current) if current is not None else 0
        self.rule_combo.setCurrentIndex(index if index >= 0 else 0)
        self.rule_combo.blockSignals(False)
        self._updating = False

    def _reset_filter_widgets(self) -> None:
        self.verdict_combo.setCurrentIndex(0)
        self.rule_combo.setCurrentIndex(0)
        self.status_combo.setCurrentIndex(0)

    # ------------------------------------------------------------- 数据加载
    def _load_current_source(self) -> None:
        if self._selected_batch_id is None:
            self._mode = "empty"
            self._rows = []
            self._total = 0
            self._show_empty("暂无扫描结果。请先在「扫描任务」中开始一次扫描。")
            self._set_mode_controls()
            return
        if self._live_batch_id is not None and self._selected_batch_id == self._live_batch_id:
            self._show_live(self._selected_batch_id)
        else:
            self._load_db_results()

    def _show_live(self, batch_id: str) -> None:
        self._mode = "live"
        self._rows = self._live_results
        self._total = len(self._rows)
        self.message_banner.clear()
        if self._rows:
            self._populate_table(self._rows)
        else:
            self.table_stack.setCurrentWidget(self.empty_label)
            self.empty_label.setText("扫描进行中，等待 A 返回逐文件结果…")
            self._reset_detail()
        self._live_badge_visible(True)
        self._update_summary()
        self._set_mode_controls()

    def _load_db_results(self) -> None:
        # [默认约定 D-09] page 从 1 开始；None 条件不限制，其余条件 AND。
        batch_id = self._selected_batch_id
        if batch_id is None:
            self._load_current_source()
            return
        query = ResultQuery(
            batch_id=batch_id,
            verdict=self.verdict_combo.currentData(),
            rule_id=self.rule_combo.currentData(),
            status=self.status_combo.currentData(),
            page=self._page,
            page_size=self._page_size,
        )
        self.last_query = query
        try:
            page = self.data_service.query_results(query)
        except Exception as exc:
            self._mode = "db"
            self._rows = []
            self._total = 0
            self._live_badge_visible(False)
            self._show_empty(f"查询结果失败：{exc}")
            self.message_banner.show_message(f"查询结果失败：{exc}", "error")
            self._update_summary()
            self._set_mode_controls()
            return
        self.message_banner.clear()

        total_pages = max(1, page.total_pages) if page.total > 0 else 0
        if page.total > 0 and self._page > total_pages:
            self._page = total_pages
            self._load_db_results()
            return

        self._mode = "db"
        self._rows = list(page.items)
        self._total = page.total
        self._live_badge_visible(False)
        if self._rows:
            self._populate_table(self._rows)
        else:
            filters_on = any(
                value is not None
                for value in (query.verdict, query.rule_id, query.status)
            )
            if filters_on:
                self._show_empty("没有符合筛选条件的结果，可尝试重置筛选。")
            else:
                self._show_empty("该批次暂无结果。若扫描刚刚结束，请稍后点击“刷新”。")
        self._update_summary()
        self._set_mode_controls()

    def _populate_table(self, rows: list[FileResult]) -> None:
        self.results_table.blockSignals(True)
        self.results_table.clearSelection()
        self.results_table.setRowCount(len(rows))
        for row, result in enumerate(rows):
            self._set_table_row(row, result)
        self.results_table.blockSignals(False)
        self.table_stack.setCurrentWidget(self.results_table)
        self._reset_detail()

    def _set_table_row(self, row: int, result: FileResult) -> None:
        status_text = enum_text(result.status)
        verdict_text = display_verdict(result.status, result.verdict)
        rules_text = display_rule_ids(result.rule_ids) if verdict_text == Verdict.HIT.value else "—"
        if status_text != ScanStatus.COMPLETED.value:
            rules_text = "—"
        file_name = Path(result.path).name if result.path else "—"
        values = [
            result.file_id or "—",
            file_name,
            status_text,
            verdict_text,
            rules_text,
            str(result.elapsed_ms),
            result.error or "—",
        ]
        tooltips = [
            result.file_id,
            result.path,
            status_text,
            verdict_text,
            ", ".join(result.rule_ids) if result.rule_ids else rules_text,
            f"{result.elapsed_ms} ms",
            result.error or "",
        ]
        status_color = {
            "success": "#15803d",
            "danger": "#b91c1c",
            "warning": "#b45309",
            "muted": "#64748b",
        }.get(status_tone(result.status), "#334155")
        for column, (value, tip) in enumerate(zip(values, tooltips)):
            item = QTableWidgetItem(value)
            item.setToolTip(tip)
            if column in (2, 3, 5):
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if column == 2:
                item.setForeground(QBrush(QColor(status_color)))
            elif column == 3 and verdict_text == Verdict.HIT.value:
                item.setForeground(QBrush(QColor("#b91c1c")))
            self.results_table.setItem(row, column, item)

    def _append_live_row(self, result: FileResult) -> None:
        if self.table_stack.currentWidget() is not self.results_table:
            self._populate_table(self._live_results)
            return
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        self._set_table_row(row, result)

    # ------------------------------------------------------------- 实时流程
    def begin_live_scan(self, batch_id: str) -> None:
        """扫描页 start_scan 成功后由主窗口调用。"""
        self._live_batch_id = str(batch_id)
        self._live_results = []
        self.message_banner.clear()
        self._refresh_batch_options(prefer=self._live_batch_id)
        self._selected_batch_id = self._live_batch_id
        self._reset_filter_widgets()
        self._page = 1
        self._show_live(self._live_batch_id)

    def on_file_result(self, result: FileResult) -> None:
        if self._live_batch_id is None or result.batch_id != self._live_batch_id:
            return
        was_empty = not self._live_results
        self._live_results.append(result)
        if self._selected_batch_id == self._live_batch_id and self._mode == "live":
            if was_empty:
                self._populate_table(self._live_results)
            else:
                self._append_live_row(result)
            self._total = len(self._live_results)
            self._update_summary()

    def on_scan_finished(self, finished: ScanFinished) -> None:
        if finished.batch_id != self._live_batch_id:
            return
        finished_id = finished.batch_id
        viewing = self._selected_batch_id == finished_id
        self._live_batch_id = None
        self._live_results = []
        if viewing:
            # [默认约定 D-10] 扫描结束后改用 D 的分页/筛选结果；D 尚未写入时显示空态并允许刷新。
            self._refresh_batch_options(prefer=finished_id)
            self._selected_batch_id = finished_id
            self._page = 1
            self._load_current_source()
        else:
            self._refresh_batch_options(prefer=self._selected_batch_id)
            self._load_current_source()

    # ------------------------------------------------------------- 按钮/筛选
    def _apply_filters(self) -> None:
        if self._mode == "live":
            return
        self._page = 1
        self._load_current_source()

    def _reset_filters_and_reload(self) -> None:
        if self._mode == "live":
            return
        self._reset_filter_widgets()
        self._page = 1
        self._load_current_source()

    def refresh_current(self) -> None:
        self.message_banner.clear()
        if self._mode == "live" or (
            self._live_batch_id is not None and self._selected_batch_id == self._live_batch_id
        ):
            self._show_live(self._live_batch_id or self._selected_batch_id or "")
            return
        self._refresh_batch_options(prefer=self._selected_batch_id)
        self._load_current_source()

    def _on_batch_changed(self, index: int) -> None:
        if self._updating:
            return
        batch_id = self.batch_combo.currentData()
        if batch_id is None:
            return
        self._selected_batch_id = str(batch_id)
        self._reset_filter_widgets()
        self._page = 1
        self._page_size = int(self.page_size_combo.currentData())
        self.message_banner.clear()
        self._load_current_source()

    def _on_page_size_changed(self, index: int) -> None:
        if self._updating or self._mode == "live":
            return
        self._page_size = int(self.page_size_combo.currentData())
        self._page = 1
        self._load_current_source()

    def _go_prev_page(self) -> None:
        if self._mode != "db" or self._page <= 1:
            return
        self._page -= 1
        self._load_db_results()

    def _go_next_page(self) -> None:
        if self._mode != "db":
            return
        total_pages = (self._total + self._page_size - 1) // self._page_size if self._total > 0 else 0
        if self._page >= total_pages:
            return
        self._page += 1
        self._load_db_results()

    # ------------------------------------------------------------- 状态/汇总
    def _live_badge_visible(self, visible: bool) -> None:
        self.live_badge.setVisible(visible)

    def _show_empty(self, text: str) -> None:
        self.empty_label.setText(text)
        self.table_stack.setCurrentWidget(self.empty_label)
        self._reset_detail()

    def _reset_detail(self) -> None:
        self.detail_stack.setCurrentWidget(self.detail_placeholder)

    def _on_selection_changed(self) -> None:
        selected = self.results_table.selectionModel().selectedRows()
        if not selected:
            self._reset_detail()
            return
        row = selected[0].row()
        if 0 <= row < len(self._rows):
            self._show_detail(self._rows[row])

    def _show_detail(self, result: FileResult) -> None:
        verdict = display_verdict(result.status, result.verdict)
        evidence = {"both":"规则和模型均命中", "yara":"仅规则命中",
                    "model":"仅模型命中，建议复核", "none":"未命中"}.get(result.evidence, "—")
        if result.ml_score is not None and result.ml_threshold is not None:
            evidence += (f" · {result.ml_kind} 分数 {result.ml_score:.3f}"
                         f"（阈值 {result.ml_threshold:.3f}）")
        elif result.ml_state == "unsupported":
            evidence += " · 模型不适用"
        elif result.ml_state == "disabled":
            evidence += " · 模型未启用"
        values = {
            "evidence": evidence,
            "batch_id": result.batch_id or "—",
            "file_id": result.file_id or "—",
            "status": enum_text(result.status),
            "verdict": verdict,
            "elapsed": f"{result.elapsed_ms} ms",
            "rules": display_rule_ids(result.rule_ids) if verdict == Verdict.HIT.value else "—",
            "path": result.path or "—",
            "sha256": result.sha256 or "—",
            "error": result.error or "—",
        }
        for key, value in values.items():
            self.detail_labels[key].setText(value)
        self.detail_stack.setCurrentWidget(self.detail_page)

    def _update_summary(self) -> None:
        if self._mode == "live":
            count = len(self._rows)
            self.summary_label.setText(f"实时结果 {count} 条")
            self.page_summary_label.setText(f"实时采集 · 已收到 {count} 条")
        elif self._mode == "db":
            total = self._total
            start = (self._page - 1) * self._page_size + 1 if total > 0 else 0
            end = min(total, self._page * self._page_size) if total > 0 else 0
            self.summary_label.setText(f"共 {total} 条")
            self.page_summary_label.setText(f"第 {start}-{end} 条 · 共 {total} 条")
        else:
            self.summary_label.setText("")
            self.page_summary_label.setText("共 0 条")

    def _set_mode_controls(self) -> None:
        live = self._mode == "live"
        has_batches = self.batch_combo.count() > 0 and self.batch_combo.currentData() is not None
        self.batch_combo.setEnabled(has_batches)
        for widget in (
            self.verdict_combo,
            self.rule_combo,
            self.status_combo,
            self.apply_button,
            self.reset_button,
        ):
            widget.setEnabled(not live)
        self.refresh_button.setEnabled(True)
        if live:
            self.prev_button.setEnabled(False)
            self.next_button.setEnabled(False)
            self.page_size_combo.setEnabled(False)
            self.page_label.setText("实时")
        else:
            self.page_size_combo.setEnabled(True)
            if self._mode == "db":
                total_pages = max(1, (self._total + self._page_size - 1) // self._page_size) if self._total > 0 else 0
                self.prev_button.setEnabled(self._total > 0 and self._page > 1)
                self.next_button.setEnabled(self._total > 0 and self._page < total_pages)
                self.page_label.setText(f"第 {self._page if self._total > 0 else 0} / {total_pages} 页")
            else:
                self.prev_button.setEnabled(False)
                self.next_button.setEnabled(False)
                self.page_label.setText("第 0 / 0 页")
        # page_size combo 始终与内部值同步
        index = self.page_size_combo.findData(self._page_size)
        if index >= 0 and self.page_size_combo.currentIndex() != index:
            self.page_size_combo.blockSignals(True)
            self.page_size_combo.setCurrentIndex(index)
            self.page_size_combo.blockSignals(False)
