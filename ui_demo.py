"""C｜桌面界面演示入口（仅使用 Mock 服务，不是最终软件入口）。

运行：
    .venv\\Scripts\\python.exe ui_demo.py

最终由 A 的 main.py 构造 A/B/D 的真实服务并调用 ``ui.app.run_ui``。
"""
from __future__ import annotations

import sys


def build_demo_services():
    """构造彼此联通的三个 Mock 服务（扫描结束的结果会写入 Mock 数据服务）。"""
    from ui.mocks import MockDataService, MockRuleService, MockScanService

    rules = MockRuleService()
    data = MockDataService(seed=True)
    scan = MockScanService(data_service=data, rule_service=rules, interval_ms=60)
    return scan, rules, data


def main() -> int:
    from ui.app import run_ui

    scan_service, rule_service, data_service = build_demo_services()
    return run_ui(scan_service, rule_service, data_service)


if __name__ == "__main__":
    raise SystemExit(main())
