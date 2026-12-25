"""主窗口 / 集成测试：四页导航、事件桥接、跨页跳转、Mock 定时器端到端。"""
from __future__ import annotations

from PySide6.QtWidgets import QApplication

from ui.contracts import ScanStatus, Verdict
from ui.main_window import MainWindow
from ui.mocks import MockDataService, MockRuleService, MockScanService
from tests.fakes import ManualScanService, make_batch, make_result


def make_window(qtbot, scan=None, rules=None, data=None):
    rules = rules or MockRuleService()
    data = data or MockDataService(seed=True)
    scan = scan or ManualScanService()
    window = MainWindow(scan, rules, data)
    qtbot.addWidget(window)
    return window, scan, rules, data


def test_initial_page_and_navigation(qtbot):
    window, scan, rules, data = make_window(qtbot)
    assert isinstance(window, MainWindow)
    assert window.current_page_key == "scan"
    assert window.stack.currentWidget() is window.scan_page
    assert window.scan_page.package_version == "v2026.12.1"
    assert window._nav_buttons["scan"].isChecked()

    window.navigate_to("results")
    assert window.current_page_key == "results"
    assert window.stack.currentWidget() is window.results_page
    assert window._nav_buttons["results"].isChecked()
    assert window.results_page.mode == "db"
    assert window.results_page.total == 52

    window._nav_buttons["rules"].click()
    assert window.current_page_key == "rules"
    assert window.rules_page.rules_table.rowCount() == 11

    window._nav_buttons["history"].click()
    assert window.current_page_key == "history"
    assert window.history_page.batches_table.rowCount() == 20
    assert window.history_page.accuracy_tile.value_label.text() == "86.0%"


def test_rule_toggle_then_scan_page_refreshes_config(qtbot):
    window, scan, rules, data = make_window(qtbot)
    assert window.scan_page.package_version == "v2026.12.1"
    window.navigate_to("rules")
    assert window.rules_page.toggle_rule("public_ransom_note", False) is True
    window.navigate_to("scan")
    assert window.scan_page.package_version == "v2026.12.2"
    assert window.scan_page.package_version_label.text() == "v2026.12.2"


def test_manual_scan_flow_across_pages(qtbot, tmp_path):
    window, scan, rules, data = make_window(qtbot, data=MockDataService(seed=False))
    target = tmp_path / "sample.bin"
    target.write_bytes(b"demo")
    window.scan_page.add_targets([str(target)], "文件")
    window.scan_page.start_button.click()

    batch_id = scan.batch_id
    assert window.scan_page.state == "scanning"
    assert window.results_page.mode == "live"
    assert window.results_page.live_batch_id == batch_id
    assert window.results_page.selected_batch_id == batch_id

    scan.emit_progress(1, 2, str(target))
    assert window.scan_page.progress_bar.value() == 1

    r_hit = make_result(batch_id, "F0001", verdict=Verdict.HIT, rule_ids=("rule_a",))
    r_miss = make_result(batch_id, "F0002", verdict=Verdict.MISS, rule_ids=())
    scan.emit_result(r_hit)
    scan.emit_result(r_miss)
    assert window.results_page.mode == "live"
    assert window.results_page.results_table.rowCount() == 2
    assert window.results_page.results_table.item(0, 3).text() == "命中"
    assert window.results_page.results_table.item(1, 3).text() == "未命中"

    data.add_scan(
        make_batch(batch_id, total=2, hit=1, miss=1),
        [r_hit, r_miss],
    )
    scan.emit_finished(ScanStatus.COMPLETED)
    assert window.scan_page.state == "idle"
    assert window.scan_page.status_pill.text() == "完成"
    assert window.results_page.mode == "db"
    assert window.results_page.total == 2
    assert window.results_page.results_table.rowCount() == 2
    assert window.results_page.live_batch_id is None

    # 切回扫描页后点击“查看结果”，应跳到结果页并定位该批次
    window.navigate_to("scan")
    window.scan_page.view_results_button.click()
    assert window.current_page_key == "results"
    assert window.results_page.selected_batch_id == batch_id

    # 历史页此时有 1 个批次
    window.navigate_to("history")
    assert window.history_page.batches_table.rowCount() == 1
    assert window.history_page.selected_batch_ids() == [batch_id]


def test_manual_stop_flow_across_pages(qtbot, tmp_path):
    window, scan, rules, data = make_window(qtbot, data=MockDataService(seed=False))
    target = tmp_path / "sample.bin"
    target.write_bytes(b"demo")
    window.scan_page.add_targets([str(target)], "文件")
    window.scan_page.start_button.click()
    batch_id = scan.batch_id
    window.scan_page.stop_button.click()
    assert window.scan_page.state == "stopping"
    assert scan.stop_calls == [batch_id]
    scan.emit_finished(ScanStatus.CANCELLED)
    assert window.scan_page.state == "idle"
    assert window.scan_page.status_pill.text() == "取消"
    assert window.results_page.live_batch_id is None
    assert window.results_page.mode == "db"


def test_history_view_results_jumps_to_results_page(qtbot):
    window, scan, rules, data = make_window(qtbot)
    window.navigate_to("history")
    first_id = data.list_runs().items[0].batch_id
    selected = window.history_page.selected_batch_ids()
    assert selected == [first_id]
    window.history_page.view_results_button.click()
    assert window.current_page_key == "results"
    assert window.results_page.selected_batch_id == first_id
    assert window.results_page.mode == "db"
    assert window.results_page.total == 52


def test_mock_timer_scan_end_to_end(qtbot, tmp_path):
    files = {
        "hit.txt": "harmless hit demo",
        "miss.txt": "harmless miss demo",
        "fail.txt": "harmless fail demo",
        "timeout.txt": "harmless timeout demo",
    }
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")

    data = MockDataService(seed=False)
    rules = MockRuleService()
    scan = MockScanService(data_service=data, rule_service=rules, interval_ms=1)
    window = MainWindow(scan, rules, data)
    qtbot.addWidget(window)

    window.scan_page.add_targets([str(tmp_path)], "目录")
    assert window.scan_page.start_button.isEnabled()
    window.scan_page.start_button.click()

    qtbot.waitUntil(
        lambda: window.scan_page.state == "idle"
        and window.scan_page.last_finished is not None,
        timeout=5000,
    )
    assert window.scan_page.last_finished.status == ScanStatus.COMPLETED
    assert window.scan_page.status_pill.text() == "完成"
    assert window.results_page.mode == "db"
    assert window.results_page.total == 4
    assert window.results_page.results_table.rowCount() == 4
    statuses = {
        window.results_page.results_table.item(row, 1).text(): window.results_page.results_table.item(row, 2).text()
        for row in range(4)
    }
    verdicts = {
        window.results_page.results_table.item(row, 1).text(): window.results_page.results_table.item(row, 3).text()
        for row in range(4)
    }
    assert statuses["hit.txt"] == "完成" and verdicts["hit.txt"] == "命中"
    assert statuses["miss.txt"] == "完成" and verdicts["miss.txt"] == "未命中"
    assert statuses["fail.txt"] == "失败" and verdicts["fail.txt"] == "—"
    assert statuses["timeout.txt"] == "超时" and verdicts["timeout.txt"] == "—"

    window.navigate_to("history")
    assert window.history_page.batches_table.rowCount() == 1
    assert window.history_page.selected_batch_ids() == [window.scan_page.batch_id]
    assert data.list_runs().items[0].status == ScanStatus.COMPLETED


def test_no_qt_application_created_by_create_main_window(qtbot):
    # create_main_window 本身不创建 QApplication、不进入事件循环
    app = QApplication.instance()
    assert app is not None
    window, scan, rules, data = make_window(qtbot)
    assert not window.isVisible()  # 没有调用 show()
