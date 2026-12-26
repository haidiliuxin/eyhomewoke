"""主窗口：侧边导航 + 六个页面 + A 的扫描事件桥接。"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .dashboard import Dashboard
from .monitor_page import MonitorPage
from .history_page import HistoryStatsPage
from .results_page import ResultsPage
from .rules_page import RulesPage
from .scan_bridge import ScanEventBridge
from .scan_page import ScanPage
from .style import APP_STYLESHEET


class MainWindow(QMainWindow):
    """C 的主窗口。由 ``create_main_window`` 创建，A 的 main.py 负责注入服务。"""

    PAGE_TITLES = {
        "dashboard": "实验看板",
        "scan": "扫描任务",
        "results": "结果查询",
        "monitor": "行为监控",
        "rules": "规则管理",
        "history": "历史与统计",
    }

    def __init__(
        self,
        scan_service,
        rule_service,
        data_service,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.scan_service = scan_service
        self.rule_service = rule_service
        self.data_service = data_service
        self._current_key = "scan"

        self.setWindowTitle("恶意代码检测系统")
        self.setMinimumSize(1180, 780)
        # [默认约定 D-15] 初始窗口不超过当前屏幕可用区域。
        screen = QApplication.primaryScreen()
        if screen is not None:
            available = screen.availableGeometry()
            self.resize(
                min(1440, max(1180, available.width() - 32)),
                min(920, max(780, available.height() - 44)),
            )
        else:
            self.resize(1440, 920)
        self.setStyleSheet(APP_STYLESHEET)

        # [默认约定 D-01] A 实现 ScanService，通过回调 listener 通知；桥接 QObject 负责 Qt 信号。
        self.bridge = ScanEventBridge(self)

        self.scan_page = ScanPage(scan_service, rule_service, self.bridge)
        self.results_page = ResultsPage(data_service, rule_service)
        self.rules_page = RulesPage(rule_service)
        self.history_page = HistoryStatsPage(data_service)
        self.monitor_page = MonitorPage()
        self.dashboard = Dashboard(self.navigate_to)
        self._pages = {
            "dashboard": self.dashboard,
            "scan": self.scan_page,
            "monitor": self.monitor_page,
            "results": self.results_page,
            "rules": self.rules_page,
            "history": self.history_page,
        }
        self._nav_buttons: dict[str, QPushButton] = {}

        self._build_ui()
        self._connect_signals()

        # 初始进入扫描页并读取 B 的规则配置
        self.navigate_to("scan")

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        central = QWidget()
        central.setObjectName("appRoot")
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ---- 侧边栏 ----
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(212)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(18, 22, 18, 18)
        side.setSpacing(6)

        brand = QHBoxLayout()
        brand.setSpacing(10)
        mark = QLabel("检")
        mark.setObjectName("brandMark")
        mark.setFixedSize(40, 40)
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        title = QLabel("恶意代码检测系统")
        title.setObjectName("brandTitle")
        subtitle = QLabel("静态分析 · 桌面工作台")
        subtitle.setObjectName("brandSubtitle")
        brand_text.addWidget(title)
        brand_text.addWidget(subtitle)
        brand.addWidget(mark)
        brand.addLayout(brand_text, 1)
        side.addLayout(brand)
        side.addSpacing(24)

        section = QLabel("工作台")
        section.setObjectName("sidebarSection")
        side.addWidget(section)
        side.addSpacing(4)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        for key, text in self.PAGE_TITLES.items():
            button = QPushButton(text)
            button.setCheckable(True)
            button.setProperty("nav", "true")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda checked=False, k=key: self.navigate_to(k))
            self._nav_group.addButton(button)
            self._nav_buttons[key] = button
            side.addWidget(button)

        side.addStretch(1)
        divider = QFrame()
        divider.setObjectName("sidebarDivider")
        side.addWidget(divider)
        footer1 = QLabel("C｜桌面界面")
        footer1.setObjectName("sidebarFooter")
        footer2 = QLabel("本机扫描与行为监控")
        footer2.setObjectName("sidebarFooter")
        side.addWidget(footer1)
        side.addWidget(footer2)
        root.addWidget(sidebar)

        # ---- 内容区 ----
        content = QWidget()
        content.setObjectName("contentArea")
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)
        self.stack = QStackedWidget()
        for page in self._pages.values():
            self.stack.addWidget(page)
        content_layout.addWidget(self.stack)
        root.addWidget(content, 1)

    def _connect_signals(self) -> None:
        # A 的通知先进入 bridge 信号，再由 Qt 送主线程页面槽
        self.bridge.progress_received.connect(self.scan_page.on_progress)
        self.bridge.result_received.connect(self.results_page.on_file_result)
        self.bridge.finished_received.connect(self.scan_page.on_finished)
        self.bridge.finished_received.connect(self.results_page.on_scan_finished)

        self.scan_page.scan_started.connect(self._on_scan_started)
        self.scan_page.view_results_requested.connect(self.show_results_for_batch)
        self.scan_page.open_rules_requested.connect(lambda: self.navigate_to("rules"))
        self.history_page.view_results_requested.connect(self.show_results_for_batch)

    # ------------------------------------------------------------- 导航/集成
    def _switch_page(self, key: str) -> None:
        if key not in self._pages:
            raise KeyError(key)
        self._nav_buttons[key].setChecked(True)
        self.stack.setCurrentWidget(self._pages[key])
        self._current_key = key

    def navigate_to(self, key: str) -> None:
        """切到某页并触发该页刷新（扫描页会刷新规则配置）。"""
        self._switch_page(key)
        self._pages[key].on_activated()

    def show_results_for_batch(self, batch_id: str) -> None:
        """扫描页/历史页跳转：切到结果页并定位该批次。"""
        self._switch_page("results")
        self.results_page.show_batch(batch_id)

    def _on_scan_started(self, batch_id: str) -> None:
        # 让结果页进入“实时”模式，缓冲 A 的逐文件结果
        self.results_page.begin_live_scan(batch_id)

    @property
    def current_page_key(self) -> str:
        return self._current_key

    @property
    def pages(self) -> dict[str, QWidget]:
        return dict(self._pages)

    def closeEvent(self, event):
        if self.dashboard.job is not None and self.dashboard.job.isRunning():
            self.dashboard.notice.setText("请等待日志关联完成后退出。")
            event.ignore()
            return
        worker = self.monitor_page.worker
        if worker is not None and worker.isRunning():
            self.monitor_page.halt()
            if not worker.wait(1500):
                event.ignore()
                worker.finished.connect(self.close)
                return
        super().closeEvent(event)
