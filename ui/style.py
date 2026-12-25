"""全局样式（浅色工作台 + 深色侧边栏）。"""
from __future__ import annotations

from PySide6.QtWidgets import QWidget

# 图表系列配色（与界面主色一致）
CHART_COLORS = ("#2563eb", "#14b8a6", "#f59e0b", "#ef4444", "#8b5cf6", "#64748b")

APP_STYLESHEET = r"""
* {
    font-family: "Microsoft YaHei UI", "Microsoft YaHei", "Segoe UI", sans-serif;
    font-size: 13px;
    color: #1e293b;
}
QMainWindow, #appRoot { background: #f3f6fb; }
QWidget#contentArea { background: #f3f6fb; }
QLabel { background: transparent; }

/* ---------- 侧边栏 ---------- */
#sidebar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 #0d233b, stop:0.55 #12304f, stop:1 #163b5f);
    border: none;
}
#brandMark {
    background: #2563eb; color: #ffffff;
    border-radius: 10px; font-size: 20px; font-weight: 700;
}
#brandTitle { color: #f8fafc; font-size: 18px; font-weight: 700; }
#brandSubtitle { color: #8fa9c7; font-size: 11px; }
#sidebarSection { color: #7f9ab8; font-size: 11px; font-weight: 600; }
QPushButton[nav="true"] {
    background: transparent; border: none; border-radius: 8px;
    color: #c4d3e5; text-align: left; padding: 11px 14px; font-size: 14px;
}
QPushButton[nav="true"]:hover { background: rgba(255, 255, 255, 24); color: #ffffff; }
QPushButton[nav="true"]:checked { background: #2563eb; color: #ffffff; font-weight: 600; }
#sidebarFooter { color: #7891ad; font-size: 11px; }
#sidebarDivider { background: rgba(255, 255, 255, 26); max-height: 1px; min-height: 1px; border: none; }

/* ---------- 页面标题与卡片 ---------- */
#pageTitle { font-size: 24px; font-weight: 700; color: #0f172a; }
#pageSubtitle { font-size: 13px; color: #64748b; }
#card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; }
#cardTitle { font-size: 15px; font-weight: 700; color: #0f172a; }
#cardHint { font-size: 12px; color: #64748b; }
#mutedText { font-size: 12px; color: #64748b; }
#hintText { font-size: 12px; color: #94a3b8; }
#emptyState { font-size: 13px; color: #94a3b8; }
#warningText { font-size: 12px; color: #b45309; }
#detailLabel { font-size: 12px; color: #64748b; }
#detailValue { font-size: 13px; color: #1e293b; }
#statTile { background: #f8fafc; border: 1px solid #e6edf5; border-radius: 10px; }
#metricTitle { font-size: 12px; color: #64748b; }
#metricValue { font-size: 22px; font-weight: 700; color: #0f172a; }
#metricValue[tone="muted"] { color: #94a3b8; font-size: 16px; font-weight: 500; }
#metricHint { font-size: 11px; color: #94a3b8; }

/* ---------- 按钮 ---------- */
QPushButton {
    background: #ffffff; border: 1px solid #cbd5e1; border-radius: 7px;
    padding: 7px 14px; color: #334155; font-size: 13px;
}
QPushButton:hover { background: #f8fafc; border-color: #94a3b8; }
QPushButton:pressed { background: #eef2f7; }
QPushButton:disabled { color: #94a3b8; background: #f1f5f9; border-color: #e2e8f0; }
QPushButton[variant="primary"] { background: #2563eb; border: 1px solid #2563eb; color: #ffffff; font-weight: 600; }
QPushButton[variant="primary"]:hover { background: #1d4ed8; border-color: #1d4ed8; }
QPushButton[variant="primary"]:disabled { background: #93c5fd; border-color: #93c5fd; color: #eff6ff; }
QPushButton[variant="danger"] { color: #b91c1c; border-color: #fecaca; background: #ffffff; font-weight: 600; }
QPushButton[variant="danger"]:hover { background: #fef2f2; border-color: #f87171; }
QPushButton[variant="danger"]:disabled { color: #fca5a5; border-color: #fee2e2; background: #fef2f2; }
QPushButton[variant="ghost"] { border: none; background: transparent; color: #2563eb; padding: 6px 8px; }
QPushButton[variant="ghost"]:hover { background: #eff6ff; }
QPushButton[variant="ghost"]:disabled { color: #93c5fd; background: transparent; }
QPushButton[compact="true"] { padding: 5px 10px; font-size: 12px; }
QPushButton[checkToggle="true"] {
    min-width: 20px; max-width: 20px; min-height: 20px; max-height: 20px;
    padding: 0px; border-radius: 4px; border: 1px solid #cbd5e1;
    background: #ffffff; color: #ffffff; font-weight: 700; font-size: 13px;
}
QPushButton[checkToggle="true"]:hover { border-color: #2563eb; }
QPushButton[checkToggle="true"]:checked {
    background: #2563eb; border-color: #2563eb; color: #ffffff;
}

/* ---------- 输入框 ---------- */
QLineEdit, QComboBox {
    background: #ffffff; border: 1px solid #cbd5e1; border-radius: 7px;
    padding: 6px 10px; min-height: 20px; color: #1e293b;
    selection-background-color: #bfdbfe; selection-color: #0f172a;
}
QLineEdit:focus, QComboBox:focus { border-color: #2563eb; }
QLineEdit:disabled, QComboBox:disabled { background: #f1f5f9; color: #94a3b8; border-color: #e2e8f0; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView {
    background: #ffffff; border: 1px solid #cbd5e1; outline: 0;
    selection-background-color: #e0edff; selection-color: #0f172a;
}

/* ---------- 表格 ---------- */
QTableWidget {
    background: #ffffff; alternate-background-color: #f8fafc; border: none;
    gridline-color: #eef2f7; selection-background-color: #dbeafe; selection-color: #0f172a;
    outline: 0; font-size: 13px;
}
QTableWidget::item { padding: 4px 5px; border: none; }
QTableWidget::item:selected { background: #dbeafe; color: #0f172a; }
QHeaderView::section {
    background: #f1f5f9; color: #475569; padding: 7px 6px; border: none;
    border-bottom: 1px solid #e2e8f0; font-weight: 600; font-size: 12px;
}
QTableCornerButton::section { background: #f1f5f9; border: none; }
QAbstractScrollArea { border: none; }

/* ---------- 进度条与状态 ---------- */
QProgressBar {
    border: none; border-radius: 4px; background: #e2e8f0;
    min-height: 8px; max-height: 8px; text-align: center; color: transparent;
}
QProgressBar::chunk { background: #2563eb; border-radius: 4px; }
#statusPill {
    border-radius: 11px; padding: 3px 12px; font-size: 12px; font-weight: 600;
    background: #e2e8f0; color: #475569;
}
#statusPill[tone="info"] { background: #dbeafe; color: #1d4ed8; }
#statusPill[tone="success"] { background: #dcfce7; color: #15803d; }
#statusPill[tone="warning"] { background: #fef3c7; color: #b45309; }
#statusPill[tone="danger"] { background: #fee2e2; color: #b91c1c; }
#statusPill[tone="muted"] { background: #e2e8f0; color: #475569; }
#liveBadge {
    border-radius: 9px; padding: 2px 9px; font-size: 11px; font-weight: 600;
    background: #dbeafe; color: #1d4ed8;
}
#liveBadge[tone="off"] { background: #e2e8f0; color: #64748b; }

/* ---------- 提示条 ---------- */
#inlineMessage { border-radius: 8px; }
#inlineMessage[tone="info"] { background: #eff6ff; border: 1px solid #bfdbfe; }
#inlineMessage[tone="success"] { background: #ecfdf5; border: 1px solid #a7f3d0; }
#inlineMessage[tone="warning"] { background: #fffbeb; border: 1px solid #fde68a; }
#inlineMessage[tone="error"] { background: #fef2f2; border: 1px solid #fecaca; }
#inlineMessage QLabel { font-size: 12px; color: #334155; }
#inlineMessage[tone="error"] QLabel { color: #991b1b; }
#inlineMessage[tone="warning"] QLabel { color: #92400e; }
#inlineMessage[tone="success"] QLabel { color: #065f46; }

/* ---------- 滚动条 ---------- */
QScrollBar:vertical { background: transparent; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #cbd5e1; min-height: 24px; border-radius: 5px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 0; }
QScrollBar::handle:horizontal { background: #cbd5e1; min-width: 24px; border-radius: 5px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollArea { background: transparent; border: none; }
QToolTip { background: #0f172a; color: #f8fafc; border: none; padding: 5px 7px; }
"""


def repolish(widget: QWidget) -> None:
    """动态修改 Qt 属性后刷新样式。"""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()
