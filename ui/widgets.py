"""界面通用的小组件。"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from .style import repolish


class Card(QFrame):
    """白底圆角卡片，内部垂直布局放在 ``self.body``。"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(18, 16, 18, 16)
        self.body.setSpacing(10)


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("pageTitle")
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("pageSubtitle")
        self.subtitle_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        layout.addWidget(self.subtitle_label)


class StatTile(QFrame):
    """指标小卡片：标题 + 数值 + 可选说明。"""

    def __init__(
        self,
        title: str,
        value: str = "—",
        hint: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("statTile")
        self.setMinimumHeight(66)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 9, 14, 9)
        layout.setSpacing(1)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("metricTitle")
        self.value_label = QLabel(value)
        self.value_label.setObjectName("metricValue")
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        self.hint_label = QLabel(hint)
        self.hint_label.setObjectName("metricHint")
        self.hint_label.setVisible(bool(hint))
        layout.addWidget(self.hint_label)

    def set_value(self, text: str, muted: bool = False) -> None:
        self.value_label.setText(text)
        self.value_label.setProperty("tone", "muted" if muted else "normal")
        repolish(self.value_label)

    def set_hint(self, text: str) -> None:
        self.hint_label.setText(text)
        self.hint_label.setVisible(bool(text))


class InlineMessage(QFrame):
    """页面内提示条（info / success / warning / error）。默认隐藏。"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("inlineMessage")
        self.setProperty("tone", "info")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 7, 12, 7)
        layout.setSpacing(8)
        self.label = QLabel("")
        self.label.setWordWrap(True)
        self.label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.label, 1)
        self.setVisible(False)

    @property
    def text(self) -> str:
        return self.label.text()

    def show_message(self, text: str, tone: str = "info") -> None:
        self.label.setText(text)
        self.setProperty("tone", tone)
        repolish(self)
        self.setVisible(True)

    def clear(self) -> None:
        self.label.clear()
        self.setVisible(False)


class ElidedLabel(QLabel):
    """单行省略显示的标签，完整内容放在 tooltip。"""

    def __init__(
        self,
        text: str = "",
        mode: Qt.TextElideMode = Qt.TextElideMode.ElideMiddle,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__("", parent)
        self._full_text = ""
        self._mode = mode
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setFullText(text)

    def setFullText(self, text: str) -> None:
        self._full_text = str(text or "")
        self.setToolTip(self._full_text)
        self._refresh()

    def fullText(self) -> str:
        return self._full_text

    def _refresh(self) -> None:
        width = max(20, self.width())
        elided = self.fontMetrics().elidedText(self._full_text, self._mode, width)
        super().setText(elided)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._refresh()


def make_button(
    text: str,
    *,
    variant: str | None = None,
    compact: bool = False,
    tooltip: str = "",
    parent: QWidget | None = None,
) -> QPushButton:
    """创建统一风格的按钮。variant: primary / danger / ghost / None。"""
    button = QPushButton(text, parent)
    if variant:
        button.setProperty("variant", variant)
    if compact:
        button.setProperty("compact", "true")
    if tooltip:
        button.setToolTip(tooltip)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    return button


def make_card_title(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("cardTitle")
    return label
