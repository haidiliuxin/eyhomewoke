"""扫描页面：扫描目标、规则配置、开始/停止、进度与运行状态。"""
from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .contracts import (
    RuleConfig,
    RulePackageInfo,
    ScanFinished,
    ScanProgress,
    ScanRequest,
    ScanStatus,
)
from .formatting import enum_text, status_tone
from .style import repolish
from .widgets import (
    Card,
    ElidedLabel,
    InlineMessage,
    PageHeader,
    make_button,
    make_card_title,
)


class ScanPage(QWidget):
    """扫描页。``state``: idle / scanning / stopping。"""

    scan_started = Signal(str)
    view_results_requested = Signal(str)
    open_rules_requested = Signal()

    def __init__(self, scan_service, rule_service, listener, parent: QWidget | None = None):
        super().__init__(parent)
        self.scan_service = scan_service
        self.rule_service = rule_service
        self._listener = listener

        self._target_items: list[tuple[str, str]] = []  # (类型, 绝对路径)
        self._state = "idle"
        self._batch_id: str | None = None
        self.last_finished: ScanFinished | None = None
        self._package_info: RulePackageInfo | None = None
        self._rule_config_ok = False
        self._rule_error: str | None = None
        self._progress_total = 0
        self._processed = 0
        self._last_processed = 0

        self._build_ui()
        self._update_controls()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 22)
        root.setSpacing(16)

        root.addWidget(
            PageHeader(
                "扫描任务",
                "选择文件或目录，使用当前启用规则包执行静态扫描。扫描在后台运行，可随时停止。",
            )
        )

        # ---- 扫描目标 ----
        targets_card = Card()
        self.targets_card = targets_card
        header_row = QHBoxLayout()
        header_row.setSpacing(8)
        header_row.addWidget(make_card_title("扫描目标"))
        header_row.addStretch(1)
        self.add_files_button = make_button("添加文件", compact=True)
        self.add_folder_button = make_button("添加文件夹", compact=True)
        self.remove_target_button = make_button("移除选中", compact=True)
        self.clear_targets_button = make_button("清空列表", compact=True)
        for button in (
            self.add_files_button,
            self.add_folder_button,
            self.remove_target_button,
            self.clear_targets_button,
        ):
            header_row.addWidget(button)
        targets_card.body.addLayout(header_row)

        self.targets_summary_label = QLabel("尚未添加目标")
        self.targets_summary_label.setObjectName("mutedText")
        targets_card.body.addWidget(self.targets_summary_label)

        self.targets_table = QTableWidget(0, 2)
        self.targets_table.setHorizontalHeaderLabels(["类型", "路径"])
        self.targets_table.verticalHeader().setVisible(False)
        self.targets_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.targets_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.targets_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.targets_table.setShowGrid(False)
        self.targets_table.setAlternatingRowColors(True)
        self.targets_table.setMinimumHeight(140)
        header = self.targets_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.targets_table.verticalHeader().setDefaultSectionSize(30)
        self.targets_stack = QStackedWidget()
        self.targets_empty_label = QLabel(
            "尚未添加扫描目标。\n点击右上角「添加文件」或「添加文件夹」开始；目录会由 A 递归扫描。"
        )
        self.targets_empty_label.setObjectName("emptyState")
        self.targets_empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.targets_empty_label.setWordWrap(True)
        self.targets_stack.addWidget(self.targets_empty_label)
        self.targets_stack.addWidget(self.targets_table)
        self.targets_stack.setCurrentWidget(self.targets_empty_label)
        targets_card.body.addWidget(self.targets_stack, 1)
        root.addWidget(targets_card, 1)

        # ---- 底部：规则配置 + 扫描控制 ----
        bottom = QHBoxLayout()
        bottom.setSpacing(16)

        rule_card = Card()
        rule_card.setMinimumWidth(285)
        rule_card.setMaximumWidth(320)
        self.rule_card = rule_card
        title_row = QHBoxLayout()
        title_row.addWidget(make_card_title("规则配置"))
        title_row.addStretch(1)
        self.refresh_rules_button = make_button("刷新", variant="ghost", compact=True)
        title_row.addWidget(self.refresh_rules_button)
        rule_card.body.addLayout(title_row)

        self.package_version_label = QLabel("—")
        self.package_version_label.setObjectName("detailValue")
        self.enabled_rules_label = QLabel("—")
        self.enabled_rules_label.setObjectName("detailValue")
        self.rule_hint_label = QLabel("")
        self.rule_hint_label.setObjectName("cardHint")
        self.rule_hint_label.setWordWrap(True)

        rule_card.body.addWidget(self._field_line("规则包版本", self.package_version_label))
        rule_card.body.addWidget(self._field_line("启用规则", self.enabled_rules_label))
        rule_card.body.addWidget(self.rule_hint_label)
        rule_card.body.addStretch(1)
        self.manage_rules_button = make_button("管理规则 →", variant="ghost", compact=True)
        rule_card.body.addWidget(self.manage_rules_button)
        bottom.addWidget(rule_card, 0)

        control_card = Card()
        self.control_card = control_card
        control_title = QHBoxLayout()
        control_title.addWidget(make_card_title("扫描控制"))
        control_title.addStretch(1)
        self.status_pill = QLabel("空闲")
        self.status_pill.setObjectName("statusPill")
        self.status_pill.setProperty("tone", "muted")
        control_title.addWidget(self.status_pill)
        control_card.body.addLayout(control_title)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        control_card.body.addWidget(self.progress_bar)

        detail_row = QHBoxLayout()
        self.progress_detail_label = QLabel("等待开始 · 尚未选择扫描目标")
        self.progress_detail_label.setObjectName("mutedText")
        self.batch_label = QLabel("批次号：—")
        self.batch_label.setObjectName("mutedText")
        detail_row.addWidget(self.progress_detail_label)
        detail_row.addStretch(1)
        detail_row.addWidget(self.batch_label)
        control_card.body.addLayout(detail_row)

        self.current_file_label = ElidedLabel("当前文件：—")
        self.current_file_label.setObjectName("mutedText")
        control_card.body.addWidget(self.current_file_label)

        self.message_banner = InlineMessage()
        control_card.body.addWidget(self.message_banner)

        control_card.body.addStretch(1)
        button_row = QHBoxLayout()
        button_row.setSpacing(10)
        self.start_button = make_button("开始扫描", variant="primary")
        self.start_button.setMinimumWidth(112)
        self.stop_button = make_button("停止扫描", variant="danger")
        self.stop_button.setMinimumWidth(96)
        self.view_results_button = make_button("查看结果 →")
        button_row.addWidget(self.start_button)
        button_row.addWidget(self.stop_button)
        self.model_check = QCheckBox("启用机器学习（试验）")
        self.model_check.setToolTip("PE、脚本、PDF 使用模型辅助判断；其他文件仅使用规则。")
        self.model_check.setVisible(hasattr(self.scan_service, "model_path"))
        self.model_check.setChecked(bool(getattr(self.scan_service, "model_default", False)))
        button_row.addWidget(self.model_check)
        button_row.addStretch(1)
        button_row.addWidget(self.view_results_button)
        control_card.body.addLayout(button_row)
        bottom.addWidget(control_card, 1)
        root.addLayout(bottom, 0)

        # ---- 信号 ----
        self.add_files_button.clicked.connect(self._choose_files)
        self.add_folder_button.clicked.connect(self._choose_folder)
        self.remove_target_button.clicked.connect(self._remove_selected_targets)
        self.clear_targets_button.clicked.connect(self.clear_targets)
        self.refresh_rules_button.clicked.connect(self.refresh_rule_config)
        self.manage_rules_button.clicked.connect(self.open_rules_requested.emit)
        self.start_button.clicked.connect(self._on_start_clicked)
        self.stop_button.clicked.connect(self._on_stop_clicked)
        self.view_results_button.clicked.connect(self._on_view_results_clicked)
        self.targets_table.itemSelectionChanged.connect(self._update_controls)

    @staticmethod
    def _field_line(label_text: str, value_widget: QWidget) -> QWidget:
        assert value_widget.parent() is None
        from PySide6.QtWidgets import QFormLayout

        container = QWidget()
        form = QFormLayout(container)
        form.setContentsMargins(0, 0, 0, 0)
        form.setSpacing(6)
        label = QLabel(label_text)
        label.setObjectName("mutedText")
        form.addRow(label, value_widget)
        return container

    # ----------------------------------------------------------- 对外属性
    @property
    def state(self) -> str:
        return self._state

    @property
    def batch_id(self) -> str | None:
        return self._batch_id

    @property
    def targets(self) -> list[str]:
        return [path for _, path in self._target_items]

    @property
    def package_version(self) -> str | None:
        return self._package_info.version if self._package_info else None

    # ----------------------------------------------------------- 目标管理
    def add_targets(self, paths, kind: str | None = None) -> int:
        """设置扫描目标。kind='文件'/'目录'；未给时按磁盘实际类型判断。

        A 的 ``Scanner.run(target, ...)`` 每次接收一个文件或目录，因此 C 的扫描目标按
        **单选**实现：添加新的文件/目录会替换当前目标。返回 1 表示目标已设置/替换。
        """
        if isinstance(paths, (str, os.PathLike)):
            paths = [paths]
        candidate: tuple[str, str] | None = None
        for raw in paths:
            text = str(raw or "").strip()
            if not text:
                continue
            absolute = os.path.abspath(text)
            actual_kind = kind or ("目录" if os.path.isdir(absolute) else "文件")
            candidate = (actual_kind, absolute)
            break  # 单选：对话框只取一个；即使传入多个也只保留第一个
        if candidate is None:
            return 0
        if self._target_items and self._target_items[0][1] == candidate[1]:
            return 0
        self._target_items = [candidate]
        self._refresh_targets_table()
        self._update_controls()
        return 1

    def _refresh_targets_table(self) -> None:
        self.targets_table.blockSignals(True)
        self.targets_table.setRowCount(len(self._target_items))
        for row, (kind, path) in enumerate(self._target_items):
            kind_item = QTableWidgetItem(kind)
            kind_item.setToolTip("目录会递归扫描所有文件" if kind == "目录" else "单个文件")
            path_item = QTableWidgetItem(path)
            path_item.setToolTip(path)
            self.targets_table.setItem(row, 0, kind_item)
            self.targets_table.setItem(row, 1, path_item)
        self.targets_table.clearSelection()
        self.targets_table.blockSignals(False)
        if self._target_items:
            self.targets_stack.setCurrentWidget(self.targets_table)
        else:
            self.targets_stack.setCurrentWidget(self.targets_empty_label)

        files = sum(1 for kind, _ in self._target_items if kind == "文件")
        dirs = len(self._target_items) - files
        if not self._target_items:
            self.targets_summary_label.setText("尚未添加目标")
        else:
            self.targets_summary_label.setText(
                f"已添加 {len(self._target_items)} 个目标（{dirs} 个目录、{files} 个文件）"
            )

    def _choose_files(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择扫描文件", "", "所有文件 (*)")
        if path:
            self.add_targets([path], "文件")

    def _choose_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择扫描目录")
        if path:
            self.add_targets([path], "目录")

    def _remove_selected_targets(self) -> None:
        rows = sorted(
            {index.row() for index in self.targets_table.selectionModel().selectedRows()},
            reverse=True,
        )
        if not rows:
            return
        for row in rows:
            if 0 <= row < len(self._target_items):
                del self._target_items[row]
        self._refresh_targets_table()
        self._update_controls()

    def clear_targets(self) -> None:
        if not self._target_items:
            return
        self._target_items.clear()
        self._refresh_targets_table()
        self._update_controls()

    # ----------------------------------------------------------- 规则配置
    def refresh_rule_config(self) -> None:
        """读取 B 当前规则包版本与启用规则（页面激活或点击刷新时调用）。

        对齐 B 文档：[默认约定 D-03] 点击扫描前必须独立校验规则包；
        有 verify_rule_pack 时优先用它（无包/损坏/版本不匹配会抛 ValueError）。"""
        verifier = getattr(self.rule_service, "verify_rule_pack", None)
        try:
            package = (
                verifier()
                if callable(verifier)
                else self.rule_service.get_package_info()
            )
        except Exception as exc:  # 接口失败不能崩溃界面
            self._package_info = None
            self._rule_config_ok = False
            self._rule_error = str(exc)
            self.package_version_label.setText("读取失败")
            self.enabled_rules_label.setText("—")
            self._set_rule_hint(f"读取规则配置失败：{exc}", warning=True)
            self._update_controls()
            return

        self._package_info = package
        self._rule_error = None
        rule_ids = tuple(getattr(package, "rule_ids", ()) or ())
        version = str(getattr(package, "version", "") or "")
        self._rule_config_ok = bool(version) and len(rule_ids) > 0
        self.package_version_label.setText(version or "—")
        total_rules_text = ""
        try:
            all_rules = [
                r for r in self.rule_service.list_rules()
                if getattr(r, "kind", "yara") == "yara"
            ]
            total_rules_text = f" / 共 {len(all_rules)} 条"
        except Exception:
            all_rules = []
        self.enabled_rules_label.setText(f"{len(rule_ids)} 条{total_rules_text}")
        if not self._rule_config_ok:
            self._set_rule_hint(
                "当前没有可用的启用规则（或规则包为空），无法开始扫描。请到「规则管理」启用规则后刷新。",
                warning=True,
            )
        else:
            self._set_rule_hint("扫描请求将携带该规则包版本；目录将由 A 递归扫描。", warning=False)
        self._update_controls()

    def _set_rule_hint(self, text: str, warning: bool) -> None:
        self.rule_hint_label.setText(text)
        self.rule_hint_label.setObjectName("warningText" if warning else "cardHint")
        repolish(self.rule_hint_label)

    # --------------------------------------------------------------- 控制
    def _set_status(self, text: str, tone: str) -> None:
        self.status_pill.setText(text)
        self.status_pill.setProperty("tone", tone)
        repolish(self.status_pill)

    def _update_controls(self) -> None:
        running = self._state in ("scanning", "stopping")
        self.start_button.setEnabled(
            self._state == "idle" and bool(self._target_items) and self._rule_config_ok
        )
        self.model_check.setEnabled(self._state == "idle")
        self.stop_button.setEnabled(self._state == "scanning")
        self.view_results_button.setEnabled(self._batch_id is not None)
        for button in (
            self.add_files_button,
            self.add_folder_button,
            self.remove_target_button,
            self.clear_targets_button,
        ):
            button.setEnabled(not running)
        self.remove_target_button.setEnabled(
            not running and bool(self.targets_table.selectionModel().selectedRows())
        )
        self.clear_targets_button.setEnabled(not running and bool(self._target_items))
        self.refresh_rules_button.setEnabled(True)

    def _on_start_clicked(self) -> None:
        if self._state != "idle" or not self._target_items or not self._rule_config_ok:
            return
        if self._package_info is None:
            return
        request = ScanRequest(
            targets=tuple(self.targets),
            use_model=self.model_check.isChecked() if hasattr(self.scan_service, "model_path") else None,
            # [默认约定 D-03] 取 B 当前规则包版本；None = 使用包内全部启用规则。
            rule_config=RuleConfig(
                package_version=self._package_info.version, enabled_rule_ids=None
            ),
        )
        self.message_banner.clear()
        verifier = getattr(self.rule_service, "verify_rule_pack", None)
        if callable(verifier):
            try:
                # 对齐 B 文档：列表/缓存不能作为允许启动的依据，启动前再独立校验一次。
                verified = verifier(self._package_info.version)
            except Exception as exc:
                self._set_status("启动失败", "danger")
                self.message_banner.show_message(f"规则包校验失败，无法开始扫描：{exc}", "error")
                self.refresh_rule_config()
                return
            if not getattr(verified, "rule_ids", ()):
                self._set_status("启动失败", "danger")
                self.message_banner.show_message("规则包为空，无法开始扫描。", "error")
                self.refresh_rule_config()
                return
        try:
            # [默认约定 D-14] start_scan 返回 batch_id 前不触发 listener 回调。
            batch_id = self.scan_service.start_scan(request, self._listener)
        except Exception as exc:
            self._set_status("启动失败", "danger")
            self.message_banner.show_message(f"无法开始扫描：{exc}", "error")
            self._update_controls()
            return
        if not batch_id:
            self._set_status("启动失败", "danger")
            self.message_banner.show_message("启动扫描失败：A 未返回批次号。", "error")
            self._update_controls()
            return

        self._batch_id = str(batch_id)
        self._state = "scanning"
        self.last_finished = None
        self._processed = 0
        self._last_processed = 0
        self._progress_total = 0
        self.progress_bar.setRange(0, 0)  # 等待第一条进度时显示忙碌动画
        self.progress_detail_label.setText("已提交扫描，等待进度…")
        self.current_file_label.setFullText("当前文件：—")
        self.batch_label.setText(f"批次号：{self._batch_id}")
        self._set_status("扫描中", "info")
        self._update_controls()
        self.scan_started.emit(self._batch_id)

    def _on_stop_clicked(self) -> None:
        if self._state != "scanning" or self._batch_id is None:
            return
        batch_id = self._batch_id
        self._state = "stopping"
        self._set_status("正在停止", "warning")
        self._update_controls()
        try:
            # [默认约定 D-02] stop_scan 只表示请求已受理，最终状态由 on_finished 给出。
            self.scan_service.stop_scan(batch_id)
        except Exception as exc:
            # 仅当回调没有把状态推进到结束时才恢复，支持 stop_scan 同步回调
            if self._state == "stopping" and self._batch_id == batch_id:
                self._state = "scanning"
                self._set_status("扫描中", "info")
                self.message_banner.show_message(f"停止扫描请求失败：{exc}", "error")
                self._update_controls()
            return

    def _on_view_results_clicked(self) -> None:
        if self._batch_id is not None:
            self.view_results_requested.emit(self._batch_id)

    # ------------------------------------------- A 回调（经 bridge 到主线程）
    def on_progress(self, progress: ScanProgress) -> None:
        if self._state not in ("scanning", "stopping") or progress.batch_id != self._batch_id:
            return  # 迟到/不属当前批次的进度忽略
        try:
            processed = int(progress.processed)
            total = int(progress.total)
        except (TypeError, ValueError):
            return
        processed = max(0, processed)
        if processed < self._last_processed:
            processed = self._last_processed  # 进度只增不倒退
        self._last_processed = processed
        self._processed = processed
        if total > 0:
            self._progress_total = total
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(min(processed, total))
            percent = min(100, int(processed / total * 100)) if total else 0
            self.progress_detail_label.setText(f"已处理 {processed} / {total}（{percent}%）")
        else:
            self.progress_bar.setRange(0, 0)
            self.progress_detail_label.setText(f"已处理 {processed} 个文件（总数未知）")
        if progress.current_path:
            self.current_file_label.setFullText(f"当前文件：{progress.current_path}")
        else:
            self.current_file_label.setFullText("当前文件：—")

    def on_finished(self, finished: ScanFinished) -> None:
        if finished.batch_id != self._batch_id or self._state not in ("scanning", "stopping"):
            return
        self._state = "idle"
        self.last_finished = finished
        label = enum_text(finished.status)
        self._set_status(label, status_tone(finished.status))
        if finished.error:
            tone = "error" if label == ScanStatus.FAILED.value else "warning"
            self.message_banner.show_message(f"扫描结束（{label}）：{finished.error}", tone)
        elif label == ScanStatus.CANCELLED.value:
            self.message_banner.show_message("扫描已取消。", "info")
        else:
            self.message_banner.clear()
        if self._progress_total > 0:
            if label == ScanStatus.COMPLETED.value:
                self.progress_bar.setValue(self.progress_bar.maximum())
        else:
            self.progress_bar.setRange(0, 1)
            self.progress_bar.setValue(1 if label == ScanStatus.COMPLETED.value else 0)
        self._update_controls()

    # --------------------------------------------------------------- 生命周期
    def on_activated(self) -> None:
        """主窗口切换到扫描页时刷新规则配置（不影响正在进行的扫描）。"""
        self.refresh_rule_config()
