"""C｜桌面界面的接口契约。

本模块是 C（界面）与 A（扫描引擎）、B（规则管理）、D（数据/统计/导出）
之间的唯一契约来源：Protocol + 枚举 + 不可变数据类。

协商默认项在代码中以 ``[默认约定 D-xx]`` 标注，完整说明见
``大作业/默认约定-C.md``。改动字段前请先同步给其他三方。
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from math import ceil
from typing import Any, Generic, Protocol, TypeVar, runtime_checkable

__all__ = [
    "ScanStatus",
    "FILE_STATUSES",
    "Verdict",
    "ScanProgress",
    "FileResult",
    "ScanFinished",
    "RuleConfig",
    "ScanRequest",
    "RuleInfo",
    "RulePackageInfo",
    "CompileError",
    "RuleImportResult",
    "BatchRecord",
    "ResultQuery",
    "Statistics",
    "GroupMetrics",
    "Evaluation",
    "ExportReport",
    "ChartSeries",
    "ChartData",
    "Page",
    "ScanListener",
    "ScanService",
    "RuleService",
    "DataService",
]


# ---------------------------------------------------------------------------
# 枚举
# ---------------------------------------------------------------------------
class ScanStatus(str, Enum):
    """界面显示用的状态（手册：完成/失败/超时/取消）。

    适配层负责把 D 的原始状态码映射到本枚举：
    - 文件 results.status：ok → COMPLETED，error → FAILED，timeout → TIMEOUT，cancelled → CANCELLED
    - 批次 runs.status：completed → COMPLETED，cancelled → CANCELLED，failed → FAILED，running → RUNNING
    """

    COMPLETED = "完成"
    FAILED = "失败"
    TIMEOUT = "超时"
    CANCELLED = "取消"
    RUNNING = "运行中"


# 结果页可筛选的文件状态；RUNNING 只用于批次状态，不能用于逐文件结果。
FILE_STATUSES = (
    ScanStatus.COMPLETED,
    ScanStatus.FAILED,
    ScanStatus.TIMEOUT,
    ScanStatus.CANCELLED,
)


class Verdict(str, Enum):
    """文件判定；只有 status == COMPLETED 时才允许填写。"""

    HIT = "命中"
    MISS = "未命中"


# ---------------------------------------------------------------------------
# A｜扫描引擎相关的数据模型
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ScanProgress:
    """进度快照。processed 包含完成、失败、超时、取消的全部已处理文件。"""

    batch_id: str
    processed: int
    total: int = 0
    current_path: str | None = None


@dataclass(frozen=True)
class FileResult:
    """逐文件扫描结果（手册字段：批次号、文件编号、SHA-256、状态、判定、规则 ID 列表、耗时、错误原因）。"""

    batch_id: str
    file_id: str
    sha256: str
    path: str
    status: ScanStatus
    verdict: Verdict | None = None
    rule_ids: tuple[str, ...] = ()
    elapsed_ms: int = 0
    error: str | None = None
    evidence: str | None = None
    ml_state: str | None = None
    ml_kind: str | None = None
    ml_score: float | None = None
    ml_threshold: float | None = None

    def __post_init__(self) -> None:
        # 状态约束：只有完成时才允许带判定（契约文档 2.2）。
        if self.status != ScanStatus.COMPLETED and self.verdict is not None:
            raise ValueError("非完成状态的 verdict 必须为 None")
        if self.status == ScanStatus.COMPLETED and self.verdict is None:
            raise ValueError("完成状态必须给出 verdict（命中或未命中）")


@dataclass(frozen=True)
class ScanFinished:
    """批次最终状态通知。"""

    batch_id: str
    status: ScanStatus
    error: str | None = None


@dataclass(frozen=True)
class RuleConfig:
    """规则配置：C 在扫描页组装，交给 A 的 start_scan。"""

    package_version: str
    enabled_rule_ids: tuple[str, ...] | None = None


@dataclass(frozen=True)
class ScanRequest:
    """扫描请求：扫描目标 + 规则配置（手册接口表 C → A）。"""

    targets: tuple[str, ...]
    rule_config: RuleConfig
    use_model: bool | None = None


# ---------------------------------------------------------------------------
# B｜规则管理相关的数据模型
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CompileError:
    rule_id: str | None
    message: str


@dataclass(frozen=True)
class RuleInfo:
    """规则条目，字段对齐 B 模块的 RuleInfo（额外字段都有默认值，便于 Mock）。"""

    rule_id: str
    name: str | None
    category: str
    source: str
    enabled: bool
    package_version: str | None = None
    compile_errors: tuple[str, ...] = ()
    kind: str = "yara"             # yara / sigma
    origin: str = ""               # public / custom / sigma / local
    reason: str | None = None      # 停用原因
    group_ids: tuple[str, ...] = ()  # 同文件联动范围（含自己）


@dataclass(frozen=True)
class RulePackageInfo:
    version: str
    rule_ids: tuple[str, ...] = ()
    profile: str = ""
    path: Any = None


@dataclass(frozen=True)
class RuleImportResult:
    added_rule_ids: tuple[str, ...] = ()
    duplicate_rule_ids: tuple[str, ...] = ()
    compile_errors: tuple[CompileError, ...] = ()


# ---------------------------------------------------------------------------
# D｜历史、统计、导出相关的数据模型
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BatchRecord:
    batch_id: str
    created_at: str
    status: ScanStatus
    rule_package_version: str | None = None
    total: int = 0
    hit: int = 0
    miss: int = 0
    failed: int = 0
    timeout: int = 0
    cancelled: int = 0
    elapsed_ms: int | None = None


@dataclass(frozen=True)
class ResultQuery:
    """结果筛选与分页条件；None 表示不限制该条件，多项之间按“与”组合。"""

    batch_id: str | None = None
    verdict: Verdict | None = None
    rule_id: str | None = None
    status: ScanStatus | None = None
    page: int = 1
    page_size: int = 20

    def __post_init__(self) -> None:
        if self.page < 1:
            raise ValueError("page 必须从 1 开始")
        if self.page_size < 1:
            raise ValueError("page_size 必须大于 0")


@dataclass(frozen=True)
class Statistics:
    """D 的 evaluate 指标中界面要用的几个值；比率为 0.0–1.0 小数，None 显示为“—”。"""

    accuracy: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None
    coverage: float | None = None
    elapsed_ms: float | None = None


@dataclass(frozen=True)
class ChartSeries:
    name: str
    values: tuple[float | None, ...] = ()


@dataclass(frozen=True)
class ChartData:
    title: str
    categories: tuple[str, ...] = ()
    series: tuple[ChartSeries, ...] = ()


@dataclass(frozen=True)
class GroupMetrics:
    """D 的 evaluate().groups 中一组的分组准确率（用于界面图表）。"""

    group_name: str
    accuracy: float | None = None
    public_accuracy: float | None = None


@dataclass(frozen=True)
class Evaluation:
    """C 的 DataService 对 D 的 evaluate(db, run_id) 返回值的界面模型。

    适配层把 D 的 {run, stats, all, public, groups} 结构归一化为下面几个字段。
    """

    run_id: str
    statistics: Statistics
    groups: tuple[GroupMetrics, ...] = ()


@dataclass(frozen=True)
class ExportReport:
    """D 的 export_report(db, run_id, output_dir) 返回的四个绝对路径。"""

    files: str
    summary: str
    groups: str
    chart: str

    def paths(self) -> tuple[str, str, str, str]:
        return (self.files, self.summary, self.groups, self.chart)


T = TypeVar("T")


@dataclass(frozen=True)
class Page(Generic[T]):
    items: Sequence[T]
    page: int
    page_size: int
    total: int

    @property
    def total_pages(self) -> int:
        if self.total <= 0:
            return 0
        return ceil(self.total / self.page_size)


# ---------------------------------------------------------------------------
# 服务协议
# ---------------------------------------------------------------------------
@runtime_checkable
class ScanListener(Protocol):
    """C 实现的回调；A 在扫描过程中调用。

    [默认约定 D-01] 采用回调 listener（不是 Qt 信号 / 轮询）。
    A 可从工作线程调用；C 的 ScanEventBridge 负责转成 Qt 信号回主线程。
    """

    def on_progress(self, progress: ScanProgress) -> None: ...

    def on_file_result(self, result: FileResult) -> None: ...

    def on_finished(self, finished: ScanFinished) -> None: ...


@runtime_checkable
class ScanService(Protocol):
    """A 实现：扫描引擎服务。"""

    def start_scan(self, request: ScanRequest, listener: ScanListener) -> str:
        """启动扫描，立即返回 batch_id；扫描在后台执行。"""
        ...

    def stop_scan(self, batch_id: str) -> None:
        """请求停止；最终状态由 listener.on_finished 通知。"""
        ...


@runtime_checkable
class RuleService(Protocol):
    """B 的 RuleService（C 用到的方法；签名与 B 模块文档一致）。"""

    def list_rules(self) -> list[RuleInfo]: ...

    def get_package_info(self) -> RulePackageInfo: ...

    def import_rules(self, path: str) -> RuleImportResult: ...

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None: ...

    def verify_rule_pack(self, expected_version: str | None = None) -> RulePackageInfo:
        """B：校验并返回规则包信息；无包/不匹配/损坏时抛 RuleError（ValueError 子类）。"""
        ...

    def validate_rules(self) -> list[CompileError]: ...

    def affected_rule_ids(self, rule_ids: Sequence[str]) -> tuple[str, ...]: ...


@runtime_checkable
class DataService(Protocol):
    """D 的查询/统计/导出能力的 C 侧适配接口（方法名与 D 文档对齐）。

    ``DatabaseDataService``（ui/real_backend.py）用 Database.list_runs / query_results、
    evaluation.evaluate、reporting.export_report 实现这些方法。
    """

    def list_runs(self, page: int = 1, page_size: int = 20) -> Page[BatchRecord]: ...

    def query_results(self, query: ResultQuery) -> Page[FileResult]: ...

    def evaluate(self, run_id: str) -> Evaluation: ...

    def export_report(self, run_id: str, output_dir: str) -> ExportReport: ...
