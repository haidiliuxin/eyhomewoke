"""C 对 A 的 UI 入口：create_main_window / run_ui。"""
from __future__ import annotations

import sys

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from .main_window import MainWindow


def create_main_window(scan_service, rule_service, data_service, parent=None) -> MainWindow:
    """A 的 main.py 用：构造主窗口并注入 A/B/D 的服务实现（不 show、不进事件循环）。"""
    return MainWindow(scan_service, rule_service, data_service, parent)


def run_ui(scan_service, rule_service, data_service) -> int:
    """构造 QApplication（复用已有的）、显示主窗口并进入事件循环，返回退出码。"""
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1] or ["malware-detection-ui"])
    app.setApplicationName("恶意代码检测系统")
    app.setOrganizationName("CourseProject")
    try:
        app.setStyle("Fusion")
    except Exception:
        pass
    app.setFont(QFont("Microsoft YaHei UI", 10))

    window = create_main_window(scan_service, rule_service, data_service)
    if "--dashboard" in sys.argv:
        window.navigate_to("dashboard")
    window.show()
    return int(app.exec())
