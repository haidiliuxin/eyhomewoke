"""规则页面：调用 B 的接口展示规则分类、来源、启用状态与导入错误。"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QGridLayout,
)

from .contracts import RuleImportResult, RuleInfo
from .style import repolish
from .widgets import (
    Card,
    InlineMessage,
    PageHeader,
    StatTile,
    make_button,
    make_card_title,
)

_KIND_LABELS = {"yara": "YARA", "sigma": "Sigma"}
_ORIGIN_LABELS = {
    "public": "公开规则",
    "custom": "课程自编",
    "sigma": "Sigma",
    "local": "本地导入",
}


class RulesPage(QWidget):
    def __init__(self, rule_service, parent: QWidget | None = None):
        super().__init__(parent)
        self.rule_service = rule_service
        self._all_rules: list[RuleInfo] = []
        self._visible_rules: list[RuleInfo] = []
        self._version = ""
        self._populating = False
        self.last_import_result: RuleImportResult | None = None
        self._build_ui()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 22)
        root.setSpacing(14)

        root.addWidget(
            PageHeader(
                "规则管理",
                "查看规则的分类、来源、类型、启用状态与规则包版本；导入 YARA / Sigma 规则并处理重复 ID / 编译错误。",
            )
        )

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.total_tile = StatTile("规则总数", "—")
        self.enabled_tile = StatTile("已启用", "—")
        self.version_tile = StatTile("规则包版本", "—")
        self.error_tile = StatTile("编译错误", "—")
        for tile in (self.total_tile, self.enabled_tile, self.version_tile, self.error_tile):
            tiles.addWidget(tile, 1)
        root.addLayout(tiles)

        toolbar = Card()
        self.toolbar_card = toolbar
        row1 = QHBoxLayout()
        row1.setSpacing(10)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索规则 ID 或名称…")
        self.search_edit.setClearButtonEnabled(True)
        self.kind_filter = QComboBox()
        self.kind_filter.addItem("全部类型", None)
        self.kind_filter.addItem("YARA", "yara")
        self.kind_filter.addItem("Sigma", "sigma")
        self.state_filter = QComboBox()
        self.state_filter.addItem("全部状态", None)
        self.state_filter.addItem("已启用", True)
        self.state_filter.addItem("未启用", False)
        self.refresh_button = make_button("刷新", compact=True)
        row1.addWidget(self.search_edit, 1)
        row1.addWidget(self.kind_filter)
        row1.addWidget(self.state_filter)
        row1.addWidget(self.refresh_button)
        toolbar.body.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self.category_filter = QComboBox()
        self.category_filter.addItem("全部分类", None)
        self.category_filter.setMinimumWidth(140)
        self.origin_filter = QComboBox()
        self.origin_filter.addItem("全部来源类别", None)
        for _origin_value, _origin_label in (
            ("public", "公开规则"),
            ("custom", "课程自编"),
            ("sigma", "Sigma"),
            ("local", "本地导入"),
        ):
            self.origin_filter.addItem(_origin_label, _origin_value)
        self.origin_filter.setMinimumWidth(130)
        self.source_filter = QComboBox()
        self.source_filter.addItem("全部来源", None)
        self.source_filter.setMinimumWidth(190)
        self.validate_button = make_button("验证规则", compact=True)
        self.import_button = make_button("导入规则…", variant="primary", compact=True)
        row2.addWidget(self.category_filter)
        row2.addWidget(self.origin_filter)
        row2.addWidget(self.source_filter)
        row2.addStretch(1)
        row2.addWidget(self.validate_button)
        row2.addWidget(self.import_button)
        toolbar.body.addLayout(row2)
        root.addWidget(toolbar)

        self.feedback_banner = InlineMessage()
        self.import_banner = InlineMessage()
        root.addWidget(self.feedback_banner)
        root.addWidget(self.import_banner)

        table_card = Card()
        self.table_card = table_card
        table_header = QHBoxLayout()
        table_header.addWidget(make_card_title("规则列表"))
        self.count_label = QLabel("")
        self.count_label.setObjectName("mutedText")
        table_header.addWidget(self.count_label)
        table_header.addStretch(1)
        table_card.body.addLayout(table_header)

        self.rules_table = QTableWidget(0, 8)
        self.rules_table.setHorizontalHeaderLabels(
            ["启用", "规则 ID", "名称", "类型", "分类", "来源", "规则包版本", "编译错误"]
        )
        self.rules_table.verticalHeader().setVisible(False)
        self.rules_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.rules_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.rules_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.setShowGrid(False)
        self.rules_table.verticalHeader().setDefaultSectionSize(30)
        header = self.rules_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.ResizeToContents)
        self.rules_table.setColumnWidth(5, 180)
        self.rules_table.setMinimumHeight(180)
        table_card.body.addWidget(self.rules_table, 1)
        root.addWidget(table_card, 1)

        detail_card = Card()
        self.detail_card = detail_card
        detail_title = QHBoxLayout()
        detail_title.addWidget(make_card_title("规则详情"))
        detail_hint = QLabel("选中规则查看完整字段与编译错误")
        detail_hint.setObjectName("hintText")
        detail_title.addWidget(detail_hint)
        detail_title.addStretch(1)
        detail_card.body.addLayout(detail_title)

        self.detail_stack = QStackedWidget()
        self.detail_placeholder = QLabel("尚未选择规则。选中上方任意一行即可查看详情。")
        self.detail_placeholder.setObjectName("emptyState")
        self.detail_placeholder.setMinimumHeight(76)
        self.detail_page = QWidget()
        grid = QGridLayout(self.detail_page)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(4)
        self.detail_labels: dict[str, QLabel] = {}
        self._build_detail_grid(grid)
        self.detail_stack.addWidget(self.detail_placeholder)
        self.detail_stack.addWidget(self.detail_page)
        detail_card.body.addWidget(self.detail_stack)
        root.addWidget(detail_card)

        # 信号
        self.search_edit.textChanged.connect(self._apply_filters)
        self.category_filter.currentIndexChanged.connect(self._apply_filters)
        self.source_filter.currentIndexChanged.connect(self._apply_filters)
        self.kind_filter.currentIndexChanged.connect(self._apply_filters)
        self.origin_filter.currentIndexChanged.connect(self._apply_filters)
        self.state_filter.currentIndexChanged.connect(self._apply_filters)
        self.refresh_button.clicked.connect(self.on_refresh_clicked)
        self.validate_button.clicked.connect(self.validate_rules)
        self.import_button.clicked.connect(self._choose_import_file)
        self.rules_table.itemSelectionChanged.connect(self._on_selection_changed)

    def _build_detail_grid(self, grid: QGridLayout) -> None:
        def label(text: str) -> QLabel:
            lab = QLabel(text)
            lab.setObjectName("detailLabel")
            lab.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
            return lab

        def value(key: str) -> QLabel:
            lab = QLabel("—")
            lab.setObjectName("detailValue")
            lab.setWordWrap(True)
            lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.detail_labels[key] = lab
            return lab

        grid.addWidget(label("规则 ID"), 0, 0)
        grid.addWidget(value("rule_id"), 0, 1)
        grid.addWidget(label("名称"), 0, 2)
        grid.addWidget(value("name"), 0, 3)
        grid.addWidget(label("类型"), 1, 0)
        grid.addWidget(value("kind"), 1, 1)
        grid.addWidget(label("分类"), 1, 2)
        grid.addWidget(value("category"), 1, 3)
        grid.addWidget(label("来源"), 2, 0)
        grid.addWidget(value("source"), 2, 1)
        grid.addWidget(label("来源类别"), 2, 2)
        grid.addWidget(value("origin"), 2, 3)
        grid.addWidget(label("状态"), 3, 0)
        grid.addWidget(value("enabled"), 3, 1)
        grid.addWidget(label("规则包版本"), 3, 2)
        grid.addWidget(value("package_version"), 3, 3)
        grid.addWidget(label("停用原因"), 4, 0)
        grid.addWidget(value("reason"), 4, 1)
        grid.addWidget(label("联动规则"), 4, 2)
        grid.addWidget(value("group_ids"), 4, 3)
        grid.addWidget(label("编译错误"), 5, 0)
        grid.addWidget(value("compile_errors"), 5, 1, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)

    # --------------------------------------------------------------- 数据加载
    def on_activated(self) -> None:
        self.feedback_banner.clear()
        self.import_banner.clear()
        self.reload()

    def on_refresh_clicked(self) -> None:
        self.feedback_banner.clear()
        self.reload()

    def reload(self) -> bool:
        """从 B 重新加载规则列表与规则包信息，保留当前筛选条件。"""
        try:
            rules = list(self.rule_service.list_rules())
        except Exception as exc:
            self.feedback_banner.show_message(f"读取规则列表失败：{exc}", "error")
            return False
        version = ""
        try:
            package = self.rule_service.get_package_info()
            version = getattr(package, "version", "") or ""
        except Exception as exc:
            self.feedback_banner.show_message(f"读取规则包版本失败：{exc}", "warning")

        self._all_rules = rules
        self._version = version
        self.total_tile.set_value(str(len(rules)))
        enabled_count = sum(1 for r in rules if r.enabled)
        self.enabled_tile.set_value(str(enabled_count))
        error_count = sum(1 for r in rules if r.compile_errors)
        self.error_tile.set_value(str(error_count), muted=(error_count == 0))
        self.version_tile.set_value(version or "—", muted=not version)
        # 长版本号使用较小字体
        self.version_tile.value_label.setStyleSheet(
            "font-size: 18px;" if version and len(version) > 10 else ""
        )

        self._repopulate_choices()
        self._apply_filters()
        return True

    def _repopulate_choices(self) -> None:
        self._reset_combo(
            self.category_filter,
            "全部分类",
            sorted({r.category for r in self._all_rules if r.category}),
        )
        self._reset_combo(
            self.source_filter,
            "全部来源",
            sorted({r.source for r in self._all_rules if r.source}),
        )

    @staticmethod
    def _reset_combo(combo: QComboBox, all_label: str, values: list[str]) -> None:
        current = combo.currentData()
        combo.blockSignals(True)
        combo.clear()
        combo.addItem(all_label, None)
        for value in values:
            combo.addItem(value, value)
        index = combo.findData(current) if current is not None else 0
        combo.setCurrentIndex(index if index >= 0 else 0)
        combo.blockSignals(False)

    def _current_filters(self):
        return (
            self.search_edit.text().strip().lower(),
            self.kind_filter.currentData(),
            self.origin_filter.currentData(),
            self.category_filter.currentData(),
            self.source_filter.currentData(),
            self.state_filter.currentData(),
        )

    def _apply_filters(self, *args) -> None:
        keyword, kind, origin, category, source, state = self._current_filters()
        visible: list[RuleInfo] = []
        for rule in self._all_rules:
            if keyword and keyword not in (rule.rule_id or "").lower() and keyword not in (
                rule.name or ""
            ).lower():
                continue
            if kind is not None and getattr(rule, "kind", "yara") != kind:
                continue
            if origin is not None and getattr(rule, "origin", "") != origin:
                continue
            if category is not None and rule.category != category:
                continue
            if source is not None and rule.source != source:
                continue
            if state is not None and bool(rule.enabled) != bool(state):
                continue
            visible.append(rule)
        self._visible_rules = visible
        self._populate_table(visible)
        self.count_label.setText(f"显示 {len(visible)} / 共 {len(self._all_rules)} 条")

    def _populate_table(self, rules: list[RuleInfo]) -> None:
        self._populating = True
        self.rules_table.blockSignals(True)
        self.rules_table.clearSelection()
        self.rules_table.clearContents()
        self.rules_table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            cell = QWidget()
            cell_layout = QHBoxLayout(cell)
            cell_layout.setContentsMargins(0, 0, 0, 0)
            cell_layout.setSpacing(0)
            cell_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
            toggle = QPushButton("✓")
            toggle.setCheckable(True)
            toggle.setChecked(bool(rule.enabled))
            toggle.setFixedSize(22, 22)
            toggle.setProperty("checkToggle", "true")
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            toggle.setToolTip("点击启用 / 停用规则；修改后请留意规则包版本变化")
            toggle.clicked.connect(
                lambda checked, rid=rule.rule_id: self.toggle_rule(rid, checked)
            )
            cell_layout.addWidget(toggle)
            self.rules_table.setCellWidget(row, 0, cell)

            error_count = len(rule.compile_errors)
            error_text = "无" if error_count == 0 else f"{error_count} 个错误"
            values = [
                rule.rule_id or "—",
                rule.name or "—",
                _KIND_LABELS.get(getattr(rule, "kind", "yara"), getattr(rule, "kind", "yara") or "—"),
                rule.category or "—",
                rule.source or "—",
                rule.package_version or "—",
                error_text,
            ]
            tooltips = [
                rule.rule_id or "",
                rule.name or "",
                f"类型：{_KIND_LABELS.get(getattr(rule, 'kind', 'yara'), getattr(rule, 'kind', 'yara'))}",
                rule.category or "",
                f"{rule.source or ''}（来源类别：{_ORIGIN_LABELS.get(getattr(rule, 'origin', ''), getattr(rule, 'origin', '') or '—')}）",
                rule.package_version or "",
                "\n".join(rule.compile_errors),
            ]
            for offset, (text, tip) in enumerate(zip(values, tooltips), start=1):
                item = QTableWidgetItem(text)
                item.setToolTip(tip)
                if offset == 7 and error_count:
                    item.setForeground(QBrush(QColor("#b91c1c")))
                self.rules_table.setItem(row, offset, item)
        self.rules_table.blockSignals(False)
        self._populating = False
        self.detail_stack.setCurrentWidget(self.detail_placeholder)

    # --------------------------------------------------------------- 启停和详情
    def toggle_button_for_row(self, row: int) -> QPushButton | None:
        """返回某行“启用”列的切换按钮（测试与辅助使用）。"""
        cell = self.rules_table.cellWidget(row, 0)
        if cell is None:
            return None
        return cell.findChild(QPushButton)

    def toggle_rule(self, rule_id: str, enabled: bool) -> bool:
        """调用 B 的 set_rule_enabled；失败时重新加载还原勾选状态。"""
        rule = next((r for r in self._all_rules if r.rule_id == rule_id), None)
        affected: tuple[str, ...] = (rule_id,)
        if rule is not None and getattr(rule, "kind", "yara") != "sigma":
            preview_fn = getattr(self.rule_service, "affected_rule_ids", None)
            if callable(preview_fn):
                try:
                    preview = tuple(preview_fn([rule_id]))
                    if preview:
                        affected = preview
                except Exception as exc:
                    self.feedback_banner.show_message(
                        f"读取联动规则失败：{exc}", "error"
                    )
                    self.reload()
                    return False
                if len(affected) > 1 and not self._confirm_affected(affected, enabled):
                    self.feedback_banner.show_message("已取消本次联动启停。", "info")
                    self.reload()
                    return False
        # [默认约定 D-05] 调用成功后重新 get_package_info 即得到最新规则包版本。
        try:
            self.rule_service.set_rule_enabled(rule_id, enabled)
        except Exception as exc:
            self.feedback_banner.show_message(f"切换规则 {rule_id} 失败：{exc}", "error")
            self.reload()
            return False
        action = "启用" if enabled else "停用"
        extra = f"（联动 {len(affected)} 条规则）" if len(affected) > 1 else ""
        self.feedback_banner.show_message(
            f"已{action}规则 {rule_id}{extra}，规则包版本已刷新，下次扫描生效。", "success"
        )
        self.reload()
        return True

    def _confirm_affected(self, affected: tuple[str, ...], enabled: bool) -> bool:
        """B 文档要求联动启停前先展示联动名单；默认用确认对话框。"""
        action = "启用" if enabled else "停用"
        other = "\n".join(f" · {rid}" for rid in affected)
        answer = QMessageBox.question(
            self,
            "确认联动启停",
            f"本次{action}会同时影响同一规则文件中的以下 {len(affected)} 条规则：\n\n"
            f"{other}\n\n是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes

    def validate_rules(self):
        """调用 B.validate_rules() 校验所有已收录规则（含停用项），并刷新列表。"""
        fn = getattr(self.rule_service, "validate_rules", None)
        if not callable(fn):
            self.feedback_banner.show_message("当前规则服务不支持 validate_rules。", "warning")
            return None
        try:
            errors = list(fn())
        except Exception as exc:
            self.feedback_banner.show_message(f"规则校验失败：{exc}", "error")
            return None
        self.reload()
        if errors:
            lines = [f"规则校验完成：发现 {len(errors)} 个编译错误"]
            for error in errors[:20]:
                lines.append(f"{error.rule_id or '（未定位到规则）'} — {error.message}")
            if len(errors) > 20:
                lines.append(f"… 另有 {len(errors) - 20} 个错误，详见各规则详情")
            self.feedback_banner.show_message("\n".join(lines), "error")
        else:
            self.feedback_banner.show_message(
                "规则校验通过：所有已收录规则（包括停用项）均通过。", "success"
            )
        return errors

    def _on_selection_changed(self) -> None:
        selected = self.rules_table.selectionModel().selectedRows()
        if not selected:
            self.detail_stack.setCurrentWidget(self.detail_placeholder)
            return
        row = selected[0].row()
        if not (0 <= row < len(self._visible_rules)):
            return
        rule = self._visible_rules[row]
        kind = getattr(rule, "kind", "yara")
        origin = getattr(rule, "origin", "")
        group_ids = tuple(getattr(rule, "group_ids", ()) or ())
        values = {
            "rule_id": rule.rule_id or "—",
            "name": rule.name or "—",
            "kind": _KIND_LABELS.get(kind, kind or "—"),
            "category": rule.category or "—",
            "source": rule.source or "—",
            "origin": _ORIGIN_LABELS.get(origin, origin or "—"),
            "enabled": "已启用" if rule.enabled else "未启用",
            "package_version": rule.package_version or "—",
            "reason": getattr(rule, "reason", None) or "—",
            "group_ids": ", ".join(group_ids) if group_ids else "—",
            "compile_errors": "\n".join(rule.compile_errors) if rule.compile_errors else "无",
        }
        for key, value in values.items():
            self.detail_labels[key].setText(value)
        self.detail_stack.setCurrentWidget(self.detail_page)

    # --------------------------------------------------------------- 导入
    def _choose_import_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "选择规则文件",
            "",
            "YARA / Sigma 规则 (*.yar *.yara *.yml *.yaml);;所有文件 (*)",
        )
        if path:
            self.import_rule_file(path)

    def import_rule_file(self, path: str) -> RuleImportResult | None:
        # 对齐 B 文档：path 是单个规则文件绝对路径，支持 .yar/.yara/.yml/.yaml。
        self.feedback_banner.clear()
        try:
            result = self.rule_service.import_rules(path)
        except Exception as exc:
            self.import_banner.show_message(f"导入规则失败：{exc}", "error")
            return None
        self.last_import_result = result
        added = list(result.added_rule_ids)
        duplicates = list(result.duplicate_rule_ids)
        errors = list(result.compile_errors)
        lines = [
            f"导入结果：新增 {len(added)} 条 · 重复 {len(duplicates)} 条 · 编译错误 {len(errors)} 个"
        ]
        if added:
            lines.append("新增规则：" + "、".join(added))
        if duplicates:
            lines.append("重复 ID（未重复导入）：" + "、".join(duplicates))
        for error in errors:
            lines.append(f"编译错误：{error.rule_id or '（未定位到规则）'} — {error.message}")
        if not (added or duplicates or errors):
            lines.append("未发现可导入的规则。")
        if errors:
            tone = "error"
        elif duplicates:
            tone = "warning"
        else:
            tone = "success"
        self.import_banner.show_message("\n".join(lines), tone)
        self.reload()
        return result
