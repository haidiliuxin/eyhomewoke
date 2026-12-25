"""历史与统计页面测试（对齐 D：单个 run 的 evaluate + export_report 目录导出）。"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QTableWidget

from ui.contracts import ExportReport, ScanStatus
from ui.history_page import HistoryStatsPage
from ui.mocks import MockDataService
from tests.fakes import make_batch


def make_page(qtbot, data=None):
    data = data or MockDataService(seed=True)
    page = HistoryStatsPage(data)
    qtbot.addWidget(page)
    page.on_activated()
    return page, data


def select_only(page, row: int) -> None:
    page.batches_table.clearSelection()
    page.batches_table.selectRow(row)


def test_initial_load_stats_and_chart(qtbot):
    page, data = make_page(qtbot)
    first = data.list_runs().items[0]
    assert page.batches_table.rowCount() == 20
    assert page.batch_summary_label.text() == "共 23 个批次"
    assert page.page_label.text() == "第 1 / 2 页"
    assert page.prev_button.isEnabled() is False
    assert page.next_button.isEnabled() is True
    assert page.selected_batch_ids() == [first.batch_id]
    assert page.scope_label.text() == f"已选批次：{first.batch_id}"
    assert page.accuracy_tile.value_label.text() == "86.0%"
    assert page.fpr_tile.value_label.text() == "4.0%"
    assert page.fnr_tile.value_label.text() == "9.0%"
    assert page.coverage_tile.value_label.text() == "92.0%"
    assert page.elapsed_tile.value_label.text() == "28.7 秒"

    assert page._last_evaluation is not None
    assert page._last_evaluation.groups  # D evaluate 的分组指标
    chart_data = page._last_chart_data
    assert chart_data is not None
    assert chart_data.title == "分组准确率对比（%）"
    assert chart_data.categories == ("课程样本", "公开样本", "正常文件")
    assert [s.name for s in chart_data.series] == ["全部规则", "公开规则推算"]
    assert chart_data.series[0].values[0] == 86.0  # C 仅做 % 显示换算
    assert page.chart_stack.currentWidget() is page.chart_view
    assert page.chart_view.chart() is not None
    series = page.chart_view.chart().series()
    assert len(series) == 1
    assert len(series[0].barSets()) == 2

    assert page.view_results_button.isEnabled()
    assert page.export_report_button.isEnabled()
    assert page.batches_table.selectionMode() == QTableWidget.SelectionMode.SingleSelection


def test_none_statistics_show_dash(qtbot):
    page, data = make_page(qtbot)
    second = data.list_runs().items[1]
    select_only(page, 1)
    assert page.selected_batch_ids() == [second.batch_id]
    assert page.accuracy_tile.value_label.text() == "82.0%"
    assert page.fpr_tile.value_label.text() == "—"  # D 的 None 显示为 —
    assert page.fnr_tile.value_label.text() == "11.0%"
    assert page.coverage_tile.value_label.text() == "88.0%"

    # 没有任何标签的批次：指标为空，但批次耗时仍来自 evaluate.stats.total_ms
    third = data.list_runs().items[2]
    select_only(page, 2)
    assert page.selected_batch_ids() == [third.batch_id]
    for tile in (
        page.accuracy_tile,
        page.fpr_tile,
        page.fnr_tile,
        page.coverage_tile,
    ):
        assert tile.value_label.text() == "—"
    assert page.elapsed_tile.value_label.text() == "12.4 秒"
    # 无分组指标 → 图表空态
    assert page.chart_stack.currentWidget() is page.chart_empty_label
    assert "暂无分组指标" in page.chart_empty_label.text()


def test_single_selection_actions(qtbot):
    page, data = make_page(qtbot)
    items = data.list_runs().items
    select_only(page, 1)
    assert page.selected_batch_ids() == [items[1].batch_id]
    assert page.scope_label.text() == f"已选批次：{items[1].batch_id}"
    # 再选另一个（单选，不累积）
    select_only(page, 2)
    assert page.selected_batch_ids() == [items[2].batch_id]
    assert page.view_results_button.isEnabled()
    assert page.export_report_button.isEnabled()


def test_running_batch_cannot_export(qtbot, tmp_path):
    data = MockDataService(seed=False)
    running = make_batch("B-RUN-001", status=ScanStatus.RUNNING, total=0, hit=0, miss=0)
    data.add_scan(running, [])
    page = HistoryStatsPage(data)
    qtbot.addWidget(page)
    page.on_activated()
    assert page.selected_batch_ids() == ["B-RUN-001"]
    assert not page.export_report_button.isEnabled()
    assert "尚未结束" in page.export_report_button.toolTip()
    result = page.export_report_to_dir("B-RUN-001", str(tmp_path))
    assert result is None
    assert not page.feedback_banner.isHidden()
    assert "尚未结束" in page.feedback_banner.text
    assert not (tmp_path / "report-B-RUN-001").exists()


def test_batches_pagination(qtbot):
    page, data = make_page(qtbot)
    page.next_button.click()
    assert page._page == 2
    assert page.batches_table.rowCount() == 3
    assert page.page_label.text() == "第 2 / 2 页"
    assert not page.next_button.isEnabled()
    assert page.prev_button.isEnabled()
    page2_items = data.list_runs(page=2, page_size=20).items
    assert page.selected_batch_ids() == [page2_items[0].batch_id]
    # 这些种子批次没有标签统计 → 指标为 —
    assert page.accuracy_tile.value_label.text() == "—"
    assert page.elapsed_tile.value_label.text() != "—"

    page.prev_button.click()
    assert page._page == 1
    assert page.batches_table.rowCount() == 20
    assert page.selected_batch_ids() == [data.list_runs().items[0].batch_id]

    page.page_size_combo.setCurrentIndex(page.page_size_combo.findData(50))
    assert page.batches_table.rowCount() == 23
    assert page.page_label.text() == "第 1 / 1 页"
    assert not page.next_button.isEnabled()


def test_export_report_with_directory_dialog(qtbot, tmp_path, monkeypatch):
    page, data = make_page(qtbot)
    first = data.list_runs().items[0]
    monkeypatch.setattr(
        QFileDialog,
        "getExistingDirectory",
        staticmethod(lambda *args, **kwargs: str(tmp_path)),
    )
    page.export_report_button.click()
    assert not page.feedback_banner.isHidden()
    assert page.feedback_banner.text.startswith("报告已导出（4 个文件）")
    assert "逐文件明细" in page.feedback_banner.text
    assert "对比图" in page.feedback_banner.text
    reports = list(tmp_path.glob("report-*"))
    assert len(reports) == 1
    report_dir = reports[0]
    assert (report_dir / "files.csv").exists()
    assert (report_dir / "summary.csv").exists()
    assert (report_dir / "groups.csv").exists()
    assert (report_dir / "chart.svg").exists()
    assert (report_dir / "files.csv").read_bytes().startswith(b"\xef\xbb\xbf")
    assert (report_dir / "chart.svg").read_text(encoding="utf-8").lstrip().startswith("<svg")
    assert first.batch_id in (report_dir / "summary.csv").read_text(encoding="utf-8-sig")


def test_export_cancel_and_direct_call(qtbot, tmp_path, monkeypatch):
    page, data = make_page(qtbot)
    called = []
    monkeypatch.setattr(
        QFileDialog,
        "getExistingDirectory",
        staticmethod(lambda *args, **kwargs: (called.append(1) or "")),
    )
    page.export_report_button.click()
    assert called
    assert page.feedback_banner.text == "" or page.feedback_banner.isHidden()
    assert not list(tmp_path.glob("report-*"))

    first_id = data.list_runs().items[0].batch_id
    result = page.export_report_to_dir(first_id, str(tmp_path))
    assert isinstance(result, ExportReport)
    assert all(p and Path(p).is_absolute() for p in result.paths())
    assert all(Path(p).exists() for p in result.paths())
    assert result.files.endswith("files.csv")
    assert result.chart.endswith("chart.svg")
    assert len(list(tmp_path.glob("report-*"))) == 1


def test_view_results_signal_and_double_click(qtbot):
    page, data = make_page(qtbot)
    first = data.list_runs().items[0]
    emitted: list[str] = []
    page.view_results_requested.connect(emitted.append)
    page.view_results_button.click()
    assert emitted == [first.batch_id]
    page.batches_table.cellDoubleClicked.emit(1, 0)
    assert emitted[-1] == data.list_runs().items[1].batch_id


def test_refresh_loads_new_batch(qtbot):
    page, data = make_page(qtbot)
    new_batch = make_batch("B-NEW-001", total=1, hit=1, miss=0)
    data.add_scan(new_batch, [])
    page.refresh_button.click()
    assert page.batches_table.item(0, 0).text() == "B-NEW-001"
    # 刷新保留原先选中的批次（行位置因新批次插入而下移）
    assert page.selected_batch_ids() == [data.list_runs().items[1].batch_id]
    assert page.batch_summary_label.text() == "共 24 个批次"
    # 选中新批次：没有标签统计 → 指标为 —，图表空态
    select_only(page, 0)
    assert page.selected_batch_ids() == ["B-NEW-001"]
    assert page.accuracy_tile.value_label.text() == "—"
    assert page.chart_stack.currentWidget() is page.chart_empty_label
