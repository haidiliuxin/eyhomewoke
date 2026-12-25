"""结果页面测试：批次加载、表格/详情、筛选、分页、实时结果与 D 切换。"""
from __future__ import annotations

from PySide6.QtCore import Qt

from ui.contracts import (
    BatchRecord,
    FileResult,
    ResultQuery,
    ScanFinished,
    ScanStatus,
    Verdict,
)
from ui.mocks import MockDataService, MockRuleService
from ui.results_page import ResultsPage
from tests.fakes import make_batch, make_result


def make_page(qtbot, data=None, rules=None):
    data = data or MockDataService(seed=True)
    rules = rules or MockRuleService()
    page = ResultsPage(data, rules)
    qtbot.addWidget(page)
    page.on_activated()
    return page, data, rules


def all_table_text(page) -> list[str]:
    result = []
    for row in range(page.results_table.rowCount()):
        for col in range(page.results_table.columnCount()):
            item = page.results_table.item(row, col)
            if item is not None:
                result.append(item.text())
    return result


def find_row(page, column: int, text: str) -> int:
    for row in range(page.results_table.rowCount()):
        item = page.results_table.item(row, column)
        if item is not None and item.text() == text:
            return row
    return -1


def test_initial_load_and_pagination(qtbot):
    page, data, rules = make_page(qtbot)
    first = data.list_runs().items[0]
    assert page.mode == "db"
    assert page.selected_batch_id == first.batch_id
    assert page.total == first.total == 52
    assert page.results_table.rowCount() == 20
    assert page.page_label.text() == "第 1 / 3 页"
    assert not page.prev_button.isEnabled()
    assert page.next_button.isEnabled()
    assert page.summary_label.text() == "共 52 条"
    assert page.batch_combo.currentData() == first.batch_id

    page.next_button.click()
    assert page.last_query.page == 2
    assert page.page_label.text() == "第 2 / 3 页"
    assert page.results_table.rowCount() == 20
    assert page.prev_button.isEnabled()

    page.next_button.click()
    assert page.last_query.page == 3
    assert page.results_table.rowCount() == 12  # 52 - 40
    assert page.page_label.text() == "第 3 / 3 页"
    assert not page.next_button.isEnabled()

    page.prev_button.click()
    assert page.last_query.page == 2

    # 每页条数切换后回到第 1 页
    page.page_size_combo.setCurrentIndex(page.page_size_combo.findData(50))
    assert page._page_size == 50
    assert page.last_query.page == 1
    assert page.results_table.rowCount() == 50
    assert page.page_label.text() == "第 1 / 2 页"


def test_table_values_details_and_no_safe_label(qtbot):
    page, data, rules = make_page(qtbot)
    first = data.list_runs().items[0]
    texts = all_table_text(page)
    assert never_contains(texts, "安全")

    # 第一行是命中（Mock 数据交错生成）
    page.results_table.selectRow(0)
    assert page.detail_stack.currentWidget() is page.detail_page
    assert page.detail_labels["batch_id"].text() == first.batch_id
    assert page.detail_labels["status"].text() == "完成"
    assert page.detail_labels["verdict"].text() == "命中"
    assert page.detail_labels["rules"].text() != "—"
    assert len(page.detail_labels["sha256"].text()) == 64
    assert page.detail_labels["path"].text().startswith("C:\\课程样本\\")

    # 失败行：判定应为 —，显示失败原因
    fail_row = find_row(page, 2, "失败")
    assert fail_row >= 0
    page.results_table.selectRow(fail_row)
    assert page.detail_labels["verdict"].text() == "—"
    assert page.detail_labels["error"].text() != "—"
    assert page.results_table.item(fail_row, 3).text() == "—"

    # 未命中行：显示“未命中”，不是“安全”，也不显示命中规则
    page.verdict_combo.setCurrentIndex(page.verdict_combo.findData(Verdict.MISS))
    page.apply_button.click()
    # 本批次未命中数量以 D 返回为准
    expected = data.query_results(ResultQuery(batch_id=first.batch_id, verdict=Verdict.MISS)).total
    assert page.total == expected
    assert page.results_table.item(0, 3).text() == "未命中"
    assert page.results_table.item(0, 4).text() == "—"
    assert never_contains(all_table_text(page), "安全")


def test_filters_reset_and_empty_state(qtbot):
    page, data, rules = make_page(qtbot)
    first = data.list_runs().items[0]

    page.verdict_combo.setCurrentIndex(page.verdict_combo.findData(Verdict.HIT))
    page.apply_button.click()
    expected_hit = data.query_results(ResultQuery(batch_id=first.batch_id, verdict=Verdict.HIT)).total
    assert page.total == expected_hit == 11
    assert page.last_query.verdict == Verdict.HIT
    assert page.last_query.batch_id == first.batch_id
    assert page.results_table.rowCount() == 11
    assert all(
        page.results_table.item(row, 3).text() == "命中" for row in range(page.results_table.rowCount())
    )

    # 命中 + 失败状态 → 无结果，出现空态
    page.status_combo.setCurrentIndex(page.status_combo.findData(ScanStatus.FAILED))
    page.apply_button.click()
    assert page.total == 0
    assert page.table_stack.currentWidget() is page.empty_label
    assert "没有符合筛选条件" in page.empty_label.text()

    page.reset_button.click()
    assert page.total == first.total
    assert page.last_query.verdict is None
    assert page.last_query.status is None
    assert page.table_stack.currentWidget() is page.results_table

    # 规则筛选：某个规则命中的文件数应与 D 一致
    rule_id = "course_lab11_msgina"
    rule_index = page.rule_combo.findData(rule_id)
    assert rule_index >= 0
    page.rule_combo.setCurrentIndex(rule_index)
    page.apply_button.click()
    expected_rule = data.query_results(
        ResultQuery(batch_id=first.batch_id, rule_id=rule_id)
    ).total
    assert expected_rule > 0
    assert page.total == expected_rule
    assert all(
        rule_id in (page.results_table.item(row, 4).text() or "")
        for row in range(page.results_table.rowCount())
    )


def test_rule_filter_candidates_populated(qtbot):
    page, data, rules = make_page(qtbot)
    expected_count = len(rules.list_rules()) + 1
    assert page.rule_combo.count() == expected_count
    assert page.rule_combo.itemText(0) == "全部规则"


def test_live_results_then_switch_to_database(qtbot, tmp_path):
    data = MockDataService(seed=False)
    rules = MockRuleService()
    page = ResultsPage(data, rules)
    qtbot.addWidget(page)
    page.on_activated()
    assert page.mode == "empty"
    assert page.selected_batch_id is None
    assert not page.batch_combo.isEnabled()
    assert "暂无扫描结果" in page.empty_label.text()

    page.begin_live_scan("B-LIVE-001")
    assert page.mode == "live"
    assert page.live_batch_id == "B-LIVE-001"
    assert page.selected_batch_id == "B-LIVE-001"
    assert page.batch_combo.currentData() == "B-LIVE-001"
    assert "扫描中" in page.batch_combo.currentText()
    assert not page.verdict_combo.isEnabled()
    assert not page.apply_button.isEnabled()
    assert not page.next_button.isEnabled()
    assert not page.page_size_combo.isEnabled()
    assert page.table_stack.currentWidget() is page.empty_label
    assert "等待" in page.empty_label.text()

    r1 = make_result("B-LIVE-001", "F0001", verdict=Verdict.HIT, rule_ids=("rule_a",))
    r2 = make_result("B-LIVE-001", "F0002", verdict=Verdict.MISS, rule_ids=())
    page.on_file_result(r1)
    page.on_file_result(r2)
    assert page.mode == "live"
    assert page.results_table.rowCount() == 2
    assert page.table_stack.currentWidget() is page.results_table
    assert page.summary_label.text() == "实时结果 2 条"
    assert page.results_table.item(0, 3).text() == "命中"
    assert page.results_table.item(1, 3).text() == "未命中"

    # 不属于当前批次的迟到结果被忽略
    page.on_file_result(make_result("OTHER", "F0009"))
    assert page.results_table.rowCount() == 2

    # 模拟 A 写入 D 后发结束通知
    batch = make_batch("B-LIVE-001", total=2, hit=1, miss=1)
    data.add_scan(batch, [r1, r2])
    page.on_scan_finished(ScanFinished("B-LIVE-001", ScanStatus.COMPLETED))
    assert page.live_batch_id is None
    assert page.mode == "db"
    assert page.total == 2
    assert page.results_table.rowCount() == 2
    assert page.verdict_combo.isEnabled()
    assert page.apply_button.isEnabled()
    assert page.page_size_combo.isEnabled()
    assert "扫描中" not in page.batch_combo.currentText()


def test_live_finish_without_d_results_shows_empty_and_refresh(qtbot):
    data = MockDataService(seed=False)
    rules = MockRuleService()
    page = ResultsPage(data, rules)
    qtbot.addWidget(page)
    page.begin_live_scan("B-LIVE-EMPTY")
    page.on_file_result(make_result("B-LIVE-EMPTY", "F0001"))
    page.on_scan_finished(ScanFinished("B-LIVE-EMPTY", ScanStatus.COMPLETED))
    assert page.mode == "db"
    assert page.total == 0
    assert page.table_stack.currentWidget() is page.empty_label
    assert "暂无结果" in page.empty_label.text()
    # 刷新不崩溃
    page.refresh_button.click()
    assert page.total == 0


def test_live_buffer_kept_when_viewing_other_batch(qtbot):
    page, data, rules = make_page(qtbot)
    first = data.list_runs().items[0]
    page.begin_live_scan("B-LIVE-002")
    page.on_file_result(make_result("B-LIVE-002", "F0001"))
    # 切回一个历史批次查看 D 数据
    index = page.batch_combo.findData(first.batch_id)
    assert index >= 0
    page.batch_combo.setCurrentIndex(index)
    assert page.mode == "db"
    assert page.total == first.total
    # 新实时结果仍在缓冲，未显示在历史批次里
    page.on_file_result(make_result("B-LIVE-002", "F0002"))
    assert page.total == first.total
    # 切回实时批次能看到全部缓冲
    live_index = page.batch_combo.findData("B-LIVE-002")
    page.batch_combo.setCurrentIndex(live_index)
    assert page.mode == "live"
    assert page.results_table.rowCount() == 2


def test_show_batch_adds_option_even_if_not_in_recent_page(qtbot):
    data = MockDataService(seed=True)
    rules = MockRuleService()
    page = ResultsPage(data, rules)
    qtbot.addWidget(page)
    # 取一个很老的批次号（最近 50 条里当然有，但故意设置一个任意批次不在里面再加进去）
    page.on_activated()
    page.show_batch("B-OLD-999")
    assert page.selected_batch_id == "B-OLD-999"
    assert page.batch_combo.currentData() == "B-OLD-999"
    assert page.mode == "db"
    assert page.total == 0


def never_contains(items, needle):
    return all(needle not in (item or "") for item in items)
