"""测试用的可控扫描服务（不依赖定时器，由测试手动驱动回调）。"""
from __future__ import annotations

from ui.contracts import (
    BatchRecord,
    FileResult,
    ScanFinished,
    ScanProgress,
    ScanRequest,
    ScanStatus,
    Verdict,
)


class ManualScanService:
    """记录调用并保存 listener，测试可直接触发 on_progress / on_file_result / on_finished。"""

    def __init__(self) -> None:
        self.requests: list[ScanRequest] = []
        self.listeners = []
        self.stop_calls: list[str] = []
        self.batch_counter = 0
        self.batch_id = ""
        self.start_error: Exception | None = None
        self.stop_error: Exception | None = None

    def start_scan(self, request: ScanRequest, listener) -> str:
        if self.start_error is not None:
            raise self.start_error
        self.requests.append(request)
        self.listeners.append(listener)
        self.batch_counter += 1
        self.batch_id = f"B-MANUAL-{self.batch_counter:03d}"
        return self.batch_id

    def stop_scan(self, batch_id: str) -> None:
        self.stop_calls.append(batch_id)
        if self.stop_error is not None:
            raise self.stop_error

    # 测试便利：手动回调
    @property
    def listener(self):
        return self.listeners[-1]

    def emit_progress(self, processed: int, total: int, current_path: str | None = None) -> None:
        self.listener.on_progress(
            ScanProgress(
                batch_id=self.batch_id,
                processed=processed,
                total=total,
                current_path=current_path,
            )
        )

    def emit_result(self, result: FileResult) -> None:
        self.listener.on_file_result(result)

    def emit_finished(self, status: ScanStatus = ScanStatus.COMPLETED, error: str | None = None) -> None:
        self.listener.on_finished(ScanFinished(self.batch_id, status, error))


def make_result(
    batch_id: str,
    file_id: str = "F0001",
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    verdict: Verdict | None = Verdict.HIT,
    rule_ids: tuple[str, ...] = ("rule_a",),
    error: str | None = None,
) -> FileResult:
    if status != ScanStatus.COMPLETED:
        verdict = None
        if not rule_ids:
            rule_ids = ()
    return FileResult(
        batch_id=batch_id,
        file_id=file_id,
        sha256="0" * 64,
        path=rf"C:\test\{file_id}.bin",
        status=status,
        verdict=verdict,
        rule_ids=rule_ids if status == ScanStatus.COMPLETED else (),
        elapsed_ms=12,
        error=error,
    )


def make_batch(
    batch_id: str,
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    total: int = 2,
    hit: int = 1,
    miss: int = 1,
    failed: int = 0,
    timeout: int = 0,
    cancelled: int = 0,
    elapsed_ms: int = 1234,
) -> BatchRecord:
    return BatchRecord(
        batch_id=batch_id,
        created_at="2026-12-25T10:00:00",
        status=status,
        rule_package_version="v2026.12.1",
        total=total,
        hit=hit,
        miss=miss,
        failed=failed,
        timeout=timeout,
        cancelled=cancelled,
        elapsed_ms=elapsed_ms,
    )
