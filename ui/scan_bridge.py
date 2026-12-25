"""A 的同步/异步回调到 Qt 主线程信号的桥接。

[默认约定 D-01] A 通过 ScanListener 回调通知 C（可能来自工作线程）。
C 在构造 main window 时创建一个 ``ScanEventBridge``，把它作为 listener 传给
``start_scan``；所有回调只做一件事：emit Qt 信号，由 Qt 的队列连接送回主线程，
页面永远不在回调线程里直接改控件。
"""
from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from .contracts import FileResult, ScanFinished, ScanProgress


class ScanEventBridge(QObject):
    progress_received = Signal(object)
    result_received = Signal(object)
    finished_received = Signal(object)

    # -- ScanListener 实现（不依赖 PySide6 的 Protocol 继承） -------------
    def on_progress(self, progress: ScanProgress) -> None:
        self.progress_received.emit(progress)

    def on_file_result(self, result: FileResult) -> None:
        self.result_received.emit(result)

    def on_finished(self, finished: ScanFinished) -> None:
        self.finished_received.emit(finished)
