"""检查 C｜桌面界面开发环境是否就绪。"""
from __future__ import annotations

import os
import sys


def main() -> int:
    print(f"Python : {sys.version.split()[0]}")
    if sys.version_info[:2] != (3, 14):
        print("提示：本项目虚拟环境按 Python 3.14 配置，当前解释器版本不同。")

    try:
        import PySide6
        from PySide6 import QtCore, QtWidgets
        from PySide6.QtCharts import QChart, QChartView  # noqa: F401
    except ImportError as exc:
        print(f"[FAIL] 依赖缺失：{exc}")
        return 1

    print(f"PySide6: {PySide6.__version__}（Qt {QtCore.qVersion()}）")

    # 无显示器 / 自动化环境下也能验证窗口创建
    if "--window" not in sys.argv:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    window = QtWidgets.QMainWindow()
    window.setWindowTitle("PySide6 环境检查")
    window.setCentralWidget(QtWidgets.QLabel("PySide6 环境就绪"))
    window.resize(420, 240)
    window.show()
    QtCore.QTimer.singleShot(200, app.quit)
    app.exec()
    print("QMainWindow / QtCharts 可用，环境就绪。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
