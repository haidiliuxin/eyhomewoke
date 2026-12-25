"""扫描页面测试：目标管理、规则配置、开始/停止、进度、结束与异常。"""
from __future__ import annotations

from PySide6.QtCore import Qt

from ui.contracts import RulePackageInfo, ScanStatus
from ui.mocks import MockRuleService
from ui.scan_bridge import ScanEventBridge
from ui.scan_page import ScanPage
from tests.fakes import ManualScanService


class _EmptyRules:
    def list_rules(self):
        return []

    def get_package_info(self):
        return RulePackageInfo(version="v-empty", rule_ids=())


def make_page(qtbot, rules=None, scan=None):
    scan = scan or ManualScanService()
    rules = rules or MockRuleService()
    bridge = ScanEventBridge()
    page = ScanPage(scan, rules, bridge)
    qtbot.addWidget(page)
    bridge.progress_received.connect(page.on_progress)
    bridge.finished_received.connect(page.on_finished)
    page.on_activated()
    return page, scan, rules, bridge


def test_initial_state_and_rule_config(qtbot):
    page, scan, rules, bridge = make_page(qtbot)
    assert page.state == "idle"
    assert page.batch_id is None
    assert not page.start_button.isEnabled()
    assert not page.stop_button.isEnabled()
    assert page.package_version == rules.get_package_info().version
    assert page.package_version_label.text() == "v2026.12.1"
    assert "7 条" in page.enabled_rules_label.text()
    assert page.status_pill.text() == "空闲"


def test_add_remove_clear_targets(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot)
    f1 = tmp_path / "one.txt"
    f2 = tmp_path / "two.txt"
    f1.write_text("a", encoding="utf-8")
    f2.write_text("b", encoding="utf-8")
    folder = tmp_path / "sub"
    folder.mkdir()

    # 对齐 A 的 Scanner.run(target)：扫描目标单选，添加新目标会替换旧目标
    assert page.add_targets([str(f1), str(f2)], "文件") == 1
    assert page.targets == [str(f1)]
    assert page.targets_table.rowCount() == 1
    assert "已添加 1 个目标" in page.targets_summary_label.text()
    assert page.start_button.isEnabled()

    # 目录（递归）类型显示；替换为目录；相同路径不重复刷新
    assert page.add_targets([str(folder)]) == 1
    assert page.targets == [str(folder)]
    assert page.targets_table.rowCount() == 1
    assert page.targets_table.item(0, 0).text() == "目录"
    assert page.add_targets([str(folder)], "目录") == 0

    # 选中唯一一行后移除
    page.targets_table.selectRow(0)
    assert page.remove_target_button.isEnabled()
    page.remove_target_button.click()
    assert page.targets == []
    assert page.targets_table.rowCount() == 0

    page.add_targets([str(f1)], "文件")
    page.clear_targets_button.click()
    assert page.targets == []
    assert page.targets_table.rowCount() == 0
    assert not page.start_button.isEnabled()
    assert page.targets_summary_label.text() == "尚未添加目标"


def test_start_progress_finish_flow(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot)
    target = tmp_path / "sample.bin"
    target.write_bytes(b"demo")
    page.add_targets([str(target)], "文件")
    started: list[str] = []
    page.scan_started.connect(started.append)

    page.start_button.click()
    assert len(scan.requests) == 1
    request = scan.requests[0]
    assert request.targets == (str(target),)
    assert request.rule_config.package_version == "v2026.12.1"
    assert request.rule_config.enabled_rule_ids is None
    assert page.state == "scanning"
    assert page.batch_id == scan.batch_id
    assert started == [scan.batch_id]
    assert not page.start_button.isEnabled()
    assert page.stop_button.isEnabled()
    assert page.status_pill.text() == "扫描中"
    assert page.batch_label.text() == f"批次号：{scan.batch_id}"
    # 等待第一条进度时是忙碌动画
    assert page.progress_bar.minimum() == 0 and page.progress_bar.maximum() == 0

    scan.emit_progress(3, 10, r"C:\data\当前文件.bin")
    assert page.progress_bar.maximum() == 10
    assert page.progress_bar.value() == 3
    assert "3 / 10" in page.progress_detail_label.text()
    assert "30%" in page.progress_detail_label.text()
    assert "当前文件.bin" in page.current_file_label.fullText()

    # 进度只增不倒退
    scan.emit_progress(2, 10, None)
    assert page.progress_bar.value() == 3
    assert page.current_file_label.fullText() == "当前文件：—"

    # 迟到的非当前批次事件被忽略
    from ui.contracts import ScanProgress

    scan.listener.on_progress(ScanProgress("OTHER-BATCH", 9, 10))
    assert page.progress_bar.value() == 3

    scan.emit_finished(ScanStatus.COMPLETED)
    assert page.state == "idle"
    assert page.status_pill.text() == "完成"
    assert page.last_finished.status == ScanStatus.COMPLETED
    assert page.progress_bar.value() == 10
    assert page.start_button.isEnabled()
    assert not page.stop_button.isEnabled()
    assert page.view_results_button.isEnabled()

    # 结束后的迟到进度被忽略
    scan.emit_progress(99, 100, r"C:\late.bin")
    assert page.progress_bar.value() == 10
    assert page.progress_detail_label.text().find("99") == -1


def test_finished_with_error_and_zero_total(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot)
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    page.add_targets([str(target)], "文件")
    page.start_button.click()
    scan.emit_progress(0, 0, None)
    assert page.progress_bar.maximum() == 0  # busy
    assert "总数未知" in page.progress_detail_label.text()
    scan.emit_finished(ScanStatus.FAILED, "引擎初始化失败")
    assert page.state == "idle"
    assert page.status_pill.text() == "失败"
    assert not page.message_banner.isHidden()
    assert "引擎初始化失败" in page.message_banner.text
    assert page.progress_bar.maximum() == 1


def test_stop_flow_and_stop_failure(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot)
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    page.add_targets([str(target)], "文件")
    page.start_button.click()
    batch = page.batch_id

    page.stop_button.click()
    assert scan.stop_calls == [batch]
    assert page.state == "stopping"
    assert page.status_pill.text() == "正在停止"
    assert not page.stop_button.isEnabled()
    assert not page.start_button.isEnabled()

    scan.emit_finished(ScanStatus.CANCELLED)
    assert page.state == "idle"
    assert page.status_pill.text() == "取消"
    assert page.last_finished.status == ScanStatus.CANCELLED
    assert not page.message_banner.isHidden()
    assert "取消" in page.message_banner.text
    assert page.start_button.isEnabled()

    # stop_scan 抛异常：恢复到扫描中
    page.start_button.click()
    scan.stop_error = RuntimeError("stop boom")
    page.stop_button.click()
    assert page.state == "scanning"
    assert page.stop_button.isEnabled()
    assert not page.message_banner.isHidden()
    assert "stop boom" in page.message_banner.text
    scan.stop_error = None
    scan.emit_finished(ScanStatus.COMPLETED)


def test_start_failure_keeps_idle(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot)
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    page.add_targets([str(target)], "文件")
    scan.start_error = ValueError("扫描目标不存在")
    page.start_button.click()
    assert page.state == "idle"
    assert page.status_pill.text() == "启动失败"
    assert not page.message_banner.isHidden()
    assert "扫描目标不存在" in page.message_banner.text
    assert page.start_button.isEnabled()
    assert page.batch_id is None


def test_no_enabled_rules_blocks_start(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot, rules=_EmptyRules())
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    page.add_targets([str(target)], "文件")
    assert page.package_version == "v-empty"
    assert page.enabled_rules_label.text().startswith("0 条")
    assert not page.start_button.isEnabled()
    assert "无法开始扫描" in page.rule_hint_label.text()


def test_rule_config_failure_disables_start(qtbot, tmp_path):
    class BrokenRules:
        def get_package_info(self):
            raise RuntimeError("规则服务离线")

        def list_rules(self):
            raise RuntimeError("规则服务离线")

    page, scan, rules, bridge = make_page(qtbot, rules=BrokenRules())
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    page.add_targets([str(target)], "文件")
    assert page.package_version_label.text() == "读取失败"
    assert not page.start_button.isEnabled()
    assert "规则服务离线" in page.rule_hint_label.text()


def test_view_results_emits_batch_id(qtbot, tmp_path):
    page, scan, rules, bridge = make_page(qtbot)
    target = tmp_path / "a.bin"
    target.write_bytes(b"x")
    page.add_targets([str(target)], "文件")
    page.start_button.click()
    received: list[str] = []
    page.view_results_requested.connect(received.append)
    assert page.view_results_button.isEnabled()
    page.view_results_button.click()
    assert received == [page.batch_id]
