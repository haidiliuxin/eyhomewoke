"""生成《用户手册》截图。

用法（在 大作业 目录下）：
    .venv\\Scripts\\python.exe tools\\capture_manual.py

脚本使用 Mock 服务走一遍真实的界面操作流程（添加目录 → 扫描 → 查看结果 → 规则 →
历史统计 → 导出），把截图保存到 docs/screenshots/。不会扫描真实恶意样本。
"""
from __future__ import annotations

import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PySide6.QtGui import QFont  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from ui.contracts import Verdict  # noqa: E402
from ui.main_window import MainWindow  # noqa: E402
from ui.mocks import MockDataService, MockRuleService, MockScanService  # noqa: E402

OUT = ROOT / "docs" / "screenshots"


def pump(app: QApplication, seconds: float = 0.15) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)


def grab(app: QApplication, window: MainWindow, name: str) -> None:
    pump(app, 0.18)
    image = window.grab()
    path = OUT / name
    ok = image.save(str(path))
    print(f"{'saved' if ok else 'FAILED'} {name} {image.width()}x{image.height()}")


def find_row(table, column: int, text: str) -> int:
    for row in range(table.rowCount()):
        item = table.item(row, column)
        if item is not None and item.text() == text:
            return row
    return -1


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.png"):
        old.unlink()

    app = QApplication(sys.argv[:1] or ["capture-manual"])
    app.setStyle("Fusion")
    app.setFont(QFont("Microsoft YaHei UI", 10))

    rules = MockRuleService()
    data = MockDataService(seed=True)
    scan = MockScanService(data_service=data, rule_service=rules, interval_ms=250)

    window = MainWindow(scan, rules, data)
    window.show()
    pump(app, 0.5)
    window.navigate_to("scan")
    pump(app, 0.2)
    grab(app, window, "01_scan_home.png")

    # 添加无害演示目录并开始扫描
    window.scan_page.add_targets([str(ROOT / "demo_files")], "目录")
    pump(app, 0.15)
    window.scan_page.start_button.click()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
        if window.scan_page.state == "scanning" and window.scan_page._processed >= 2:
            break
    grab(app, window, "02_scan_running.png")

    # 等模拟扫描结束
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
        if window.scan_page.state == "idle" and window.scan_page.last_finished is not None:
            break
    pump(app, 0.1)
    grab(app, window, "03_scan_finished.png")

    # 跳到结果页，选择一条命中记录查看详情
    window.scan_page.view_results_button.click()
    pump(app, 0.2)
    results_page = window.results_page
    hit_row = find_row(results_page.results_table, 3, "命中")
    if hit_row >= 0:
        results_page.results_table.selectRow(hit_row)
        pump(app, 0.1)
    grab(app, window, "04_results_detail.png")

    # 应用“命中”筛选
    index = results_page.verdict_combo.findData(Verdict.HIT)
    results_page.verdict_combo.setCurrentIndex(index)
    results_page.apply_button.click()
    pump(app, 0.15)
    grab(app, window, "05_results_filter.png")

    # 规则管理：选中编译错误示例规则查看详情
    window.navigate_to("rules")
    pump(app, 0.2)
    rules_page = window.rules_page
    broken_row = find_row(rules_page.rules_table, 1, "course_draft_broken_rule")
    if broken_row >= 0:
        rules_page.rules_table.selectRow(broken_row)
        pump(app, 0.1)
    grab(app, window, "06_rules_list.png")

    # 导入示例规则（成功）和语法错误示例（错误提示）
    rules_page.import_rule_file(str(ROOT / "examples" / "demo_rule_sample.yar"))
    pump(app, 0.15)
    grab(app, window, "07_rules_import_success.png")
    rules_page.import_rule_file(str(ROOT / "examples" / "demo_rule_broken.yar"))
    pump(app, 0.15)
    grab(app, window, "08_rules_import_error.png")

    # 历史与统计：数据服务 seed 的最新批次排在第 1 行（刚扫描的新批次在第 0 行）
    window.navigate_to("history")
    pump(app, 0.25)
    history = window.history_page
    history.batches_table.clearSelection()
    history.batches_table.selectRow(1)
    pump(app, 0.2)
    grab(app, window, "09_history_stats.png")

    # 第二个种子批次缺少正常样本 → 误报率显示为 “—”（D 文档的 None 口径）
    history.batches_table.clearSelection()
    history.batches_table.selectRow(2)
    pump(app, 0.2)
    grab(app, window, "10_history_missing_metric.png")

    # 选中第一个种子批次，导出完整报告（4 个文件）并显示提示
    history.batches_table.clearSelection()
    history.batches_table.selectRow(1)
    pump(app, 0.15)
    export_dir = ROOT / ".capture_export"
    shutil.rmtree(export_dir, ignore_errors=True)
    history.export_report_to_dir(history.selected_batch_id(), str(export_dir))
    pump(app, 0.15)
    grab(app, window, "11_history_export.png")
    shutil.rmtree(export_dir, ignore_errors=True)

    window.close()
    app.quit()
    print("done:", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
