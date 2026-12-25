"""C 界面与 A/B/D 真实模块之间的适配层。

依据三份实际接口文档（A模块README.md、B模块接口文档.md、C模块接口README.md）编写：

* ``DatabaseDataService``：包装 D 的 ``Database.list_runs / query_results``、
  ``evaluation.evaluate``、``reporting.export_report``，把 D 的字典结构归一化为
  ``ui.contracts`` 的界面模型（状态/判定码转换、evaluate 指标映射、导出路径）。
* ``EngineScanService``：实现 C 界面使用的 ``ScanService`` 协议，内部用 B 的
  ``load_verified_pack``、A 的 ``engine.Scanner``、D 的 ``database.run_and_store``
  在工作线程里执行扫描/落库，并把 A 的回调字典转换为 C 的 ``FileResult``。

说明：
- 这两个类只在真实模块存在时才导入它们（方法内部 lazy import），因此没有
  engine/rule_manager/database 时，Mock 演示和测试仍可运行。
- 真实模块的精确返回结构以接口文档为准；本文件里的映射逻辑与少数文档未细化的
  字段名假设都在 [ABD接口对齐-C.md](ABD接口对齐-C.md) 中标记。
"""
from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .contracts import (
    BatchRecord,
    Evaluation,
    ExportReport,
    FileResult,
    GroupMetrics,
    Page,
    ResultQuery,
    RuleConfig,
    RulePackageInfo,
    ScanFinished,
    ScanListener,
    ScanProgress,
    ScanRequest,
    ScanStatus,
    Statistics,
    Verdict,
)

# ---------------------------------------------------------------------------
# D 原始状态码 ↔ 界面枚举
# ---------------------------------------------------------------------------
_RUN_STATUS = {
    "running": ScanStatus.RUNNING,
    "completed": ScanStatus.COMPLETED,
    "cancelled": ScanStatus.CANCELLED,
    "failed": ScanStatus.FAILED,
}
_FILE_STATUS = {
    "ok": ScanStatus.COMPLETED,
    "error": ScanStatus.FAILED,
    "timeout": ScanStatus.TIMEOUT,
    "cancelled": ScanStatus.CANCELLED,
}
_VERDICT = {"hit": Verdict.HIT, "no_hit": Verdict.MISS}
_RAW_RUN_STATUS = {v: k for k, v in _RUN_STATUS.items()}
_RAW_FILE_STATUS = {v: k for k, v in _FILE_STATUS.items()}
_RAW_VERDICT = {v: k for k, v in _VERDICT.items()}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """同时兼容 D/A 的 dict 返回和对象属性。"""
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _first(obj: Any, *keys: str, default: Any = None) -> Any:
    for key in keys:
        if isinstance(obj, Mapping):
            if key in obj and obj[key] is not None:
                return obj[key]
        else:
            value = getattr(obj, key, None)
            if value is not None:
                return value
    return default


def _number(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def map_run_status(value: Any) -> ScanStatus:
    if isinstance(value, ScanStatus):
        return value
    text = str(value or "").strip().lower()
    if text in _RUN_STATUS:
        return _RUN_STATUS[text]
    # 也接受界面枚举的中文值（Mock / 手工数据）
    for status in ScanStatus:
        if text == status.value:
            return status
    raise ValueError(f"未知的批次状态：{value!r}")


def map_file_status(value: Any) -> ScanStatus:
    if isinstance(value, ScanStatus):
        return value
    text = str(value or "").strip().lower()
    if text in _FILE_STATUS:
        return _FILE_STATUS[text]
    for status in ScanStatus:
        if text == status.value:
            return status
    raise ValueError(f"未知的文件状态：{value!r}")


def map_verdict(value: Any) -> Verdict | None:
    if value is None or value == "":
        return None
    if isinstance(value, Verdict):
        return value
    text = str(value).strip().lower()
    if text in _VERDICT:
        return _VERDICT[text]
    for verdict in Verdict:
        if text == verdict.value:
            return verdict
    raise ValueError(f"未知的判定：{value!r}")


def _extract_rule_ids(row: Any) -> tuple[str, ...]:
    """兼容 D/A 行里 rule_ids / hits / rule_hits 的几种形态。"""
    value = _first(row, "rule_ids", "rule_hits", "hits", "rules")
    if not value:
        return ()
    ids: list[str] = []
    for item in value:
        if isinstance(item, str):
            rid = item
        elif isinstance(item, Mapping):
            rid = _first(item, "rule_id", "engine_id", "id", "name")
        else:
            rid = _first(item, "rule_id", "engine_id", "id", "name")
        if rid:
            ids.append(str(rid))
    return tuple(dict.fromkeys(ids))


def file_result_from_row(row: Any) -> FileResult:
    """A 回调字典 / D query_results 行 → C 的 FileResult。"""
    run_id = str(_first(row, "run_id", "batch_id", default="") or "")
    sample_id = str(_first(row, "sample_id", "file_id", default="") or "")
    name = str(_first(row, "name", "path", default="") or "")
    sha256 = str(_first(row, "sha256", default="") or "")
    status = map_file_status(_first(row, "status", default=""))
    raw_verdict = _first(row, "verdict", default=None)
    verdict = map_verdict(raw_verdict)
    if status != ScanStatus.COMPLETED:
        verdict = None
    elif verdict is None:
        raise ValueError("状态为 ok 的记录必须带 hit/no_hit 判定")
    error = _first(row, "error_code", "error", default=None)
    elapsed = _number(_first(row, "elapsed_ms", default=0)) or 0.0
    return FileResult(
        batch_id=run_id,
        file_id=sample_id,
        sha256=sha256,
        path=name,
        status=status,
        verdict=verdict,
        rule_ids=_extract_rule_ids(row),
        evidence=_get(row, "evidence"), ml_state=_get(row, "ml_state"),
        ml_kind=_get(row, "ml_kind"), ml_score=_number(_get(row, "ml_score")),
        ml_threshold=_number(_get(row, "ml_threshold")),
        elapsed_ms=int(elapsed),
        error=str(error) if error not in (None, "") else None,
    )


def _split_metrics(container: Any, prefix: str, fallback: Any) -> dict[str, Any]:
    """从 D 的嵌套结构或 *_前缀的扁平结构取指标。"""
    names = (
        "accuracy",
        "fpr",
        "fnr",
        "recall",
        "coverage",
        "total_ms",
        "n",
        "tp",
        "fp",
        "tn",
        "fn",
        "hit",
        "no_hit",
        "files",
    )
    result: dict[str, Any] = {}
    if container is not None:
        for name in names:
            value = _get(container, name, None)
            if value is not None:
                result[name] = value
    if fallback is not None:
        for name in names:
            if name not in result:
                value = _get(fallback, f"{prefix}_{name}", None)
                if value is not None:
                    result[name] = value
    return result


def evaluation_from_raw(raw: Any, run_id: str) -> Evaluation:
    """D 的 evaluate(db, run_id) 返回值 → C 的 Evaluation（界面用）。"""
    if isinstance(raw, Evaluation):
        return raw
    if raw is None:
        raise ValueError("evaluate 返回为空")
    stats = _get(raw, "stats", None) or {}
    all_metrics = _split_metrics(_get(raw, "all", None), "all", raw)
    accuracy = _number(all_metrics.get("accuracy"))
    fpr = _number(all_metrics.get("fpr"))
    fnr = _number(all_metrics.get("fnr"))
    coverage = _number(_get(stats, "coverage", None))
    if coverage is None:
        coverage = _number(all_metrics.get("coverage"))
    elapsed = _number(_get(stats, "total_ms", None))
    if elapsed is None:
        elapsed = _number(all_metrics.get("total_ms"))
    statistics = Statistics(
        accuracy=accuracy,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        coverage=coverage,
        elapsed_ms=elapsed,
    )

    groups_raw = _get(raw, "groups", None) or ()
    groups: list[GroupMetrics] = []
    if isinstance(groups_raw, Mapping):
        groups_raw = [
            dict(value, group_name=key) if isinstance(value, Mapping) else value
            for key, value in groups_raw.items()
        ]
    for group in groups_raw:
        group_all = _split_metrics(_get(group, "all", None), "all", group)
        group_public = _split_metrics(_get(group, "public", None), "public", group)
        groups.append(
            GroupMetrics(
                group_name=str(_first(group, "group_name", "name", default="未分组")),
                accuracy=_number(group_all.get("accuracy")),
                public_accuracy=_number(group_public.get("accuracy")),
            )
        )
    return Evaluation(run_id=run_id, statistics=statistics, groups=tuple(groups))


def batch_record_from_raw(row: Any, stats: Any = None) -> BatchRecord:
    """D 的 list_runs 行（+ evaluate.stats）→ C 的 BatchRecord。"""
    stats = stats or {}
    total = _number(_get(stats, "files", None))
    hit = _number(_get(stats, "hit", None))
    miss = _number(_get(stats, "no_hit", None))
    failed = _number(_get(stats, "error", None))
    timeout = _number(_get(stats, "timeout", None))
    cancelled = _number(_get(stats, "cancelled", None))
    elapsed = _number(_get(stats, "total_ms", None))
    return BatchRecord(
        batch_id=str(_first(row, "run_id", "batch_id", default="") or ""),
        created_at=str(_first(row, "started_at", "created_at", default="") or ""),
        status=map_run_status(_first(row, "status", default="")),
        rule_package_version=_first(row, "rules_version", "rule_package_version", default=None),
        total=int(total or 0),
        hit=int(hit or 0),
        miss=int(miss or 0),
        failed=int(failed or 0),
        timeout=int(timeout or 0),
        cancelled=int(cancelled or 0),
        elapsed_ms=int(elapsed) if elapsed is not None else None,
    )


def export_report_from_raw(raw: Any) -> ExportReport:
    """D 的 export_report 返回值 → ExportReport（文档说返回四个绝对路径）。"""
    if isinstance(raw, ExportReport):
        return raw
    if isinstance(raw, Mapping):
        getter = lambda key: raw.get(key)  # noqa: E731
        values = [getter("files"), getter("summary"), getter("groups"), getter("chart")]
        if all(value is not None for value in values):
            return ExportReport(*(str(value) for value in values))
    values = None
    if isinstance(raw, (list, tuple)) and len(raw) == 4:
        values = raw
    elif hasattr(raw, "files") and hasattr(raw, "chart"):
        values = [raw.files, raw.summary, raw.groups, raw.chart]
    if values is None:
        raise ValueError(f"无法解析 export_report 的返回值：{raw!r}")
    return ExportReport(*(str(value) for value in values))


# ---------------------------------------------------------------------------
# D：Database + evaluation + reporting 的适配
# ---------------------------------------------------------------------------
class DatabaseDataService:
    """实现 ui.contracts.DataService；每次调用都新建 Database 连接（D 文档要求按线程各建连接）。"""

    def __init__(
        self,
        db_path: str | Path,
        *,
        database_cls=None,
        evaluate_fn=None,
        export_report_fn=None,
        import_labels_fn=None,
    ) -> None:
        self.db_path = str(db_path)
        self._database_cls = database_cls
        self._evaluate_fn = evaluate_fn
        self._export_report_fn = export_report_fn
        self._import_labels_fn = import_labels_fn

    def _db_cls(self):
        if self._database_cls is None:
            from database import Database  # type: ignore[import-not-found]

            self._database_cls = Database
        return self._database_cls

    def _evaluate(self, db, run_id: str):
        if self._evaluate_fn is None:
            from evaluation import evaluate  # type: ignore[import-not-found]

            self._evaluate_fn = evaluate
        return self._evaluate_fn(db, run_id)

    def _export(self, db, run_id: str, output_dir: str):
        if self._export_report_fn is None:
            from reporting import export_report  # type: ignore[import-not-found]

            self._export_report_fn = export_report
        return self._export_report_fn(db, run_id, output_dir)

    def list_runs(self, page: int = 1, page_size: int = 20) -> Page[BatchRecord]:
        with self._db_cls()(self.db_path) as db:
            raw = db.list_runs(page=page, page_size=page_size)
            items_raw = list(_get(raw, "items", None) or [])
            total = int(_get(raw, "total", len(items_raw)) or 0)
            records: list[BatchRecord] = []
            for item in items_raw:
                run_id = str(_first(item, "run_id", "batch_id", default="") or "")
                stats = {}
                if run_id:
                    try:
                        stats = _get(self._evaluate(db, run_id), "stats", None) or {}
                    except Exception:
                        stats = {}
                records.append(batch_record_from_raw(item, stats))
            return Page(items=tuple(records), page=page, page_size=page_size, total=total)

    def query_results(self, query: ResultQuery) -> Page[FileResult]:
        kwargs: dict[str, Any] = {"page": query.page, "page_size": query.page_size}
        if query.batch_id is not None:
            kwargs["run_id"] = query.batch_id
        if query.verdict is not None:
            kwargs["verdict"] = _RAW_VERDICT[query.verdict]
        if query.status is not None:
            raw_status = _RAW_FILE_STATUS.get(query.status)
            if raw_status is None:
                # RUNNING 不属于文件状态；返回空页比向 D 传非法值安全
                return Page(items=(), page=query.page, page_size=query.page_size, total=0)
            kwargs["status"] = raw_status
        if query.rule_id:
            kwargs["rule_id"] = query.rule_id
        with self._db_cls()(self.db_path) as db:
            raw = db.query_results(**kwargs)
        items_raw = list(_get(raw, "items", None) or [])
        total = int(_get(raw, "total", len(items_raw)) or 0)
        items = tuple(file_result_from_row(item) for item in items_raw)
        return Page(items=items, page=query.page, page_size=query.page_size, total=total)

    def evaluate(self, run_id: str) -> Evaluation:
        with self._db_cls()(self.db_path) as db:
            raw = self._evaluate(db, run_id)
        return evaluation_from_raw(raw, run_id)

    def export_report(self, run_id: str, output_dir: str) -> ExportReport:
        with self._db_cls()(self.db_path) as db:
            raw = self._export(db, run_id, output_dir)
        return export_report_from_raw(raw)

    def import_labels(self, label_csv: str):
        """可选：对应 D 的 import_labels(db, label_csv)（C 界面不一定用）。"""
        if self._import_labels_fn is None:
            from evaluation import import_labels  # type: ignore[import-not-found]

            self._import_labels_fn = import_labels
        with self._db_cls()(self.db_path) as db:
            return self._import_labels_fn(db, label_csv)


# ---------------------------------------------------------------------------
# A：Scanner + D.run_and_store 的适配（实现 C 的 ScanService 协议）
# ---------------------------------------------------------------------------
def _rule_sources_from_manifest(pack) -> dict[str, str] | None:
    """按 B 文档示例，用 VerifiedPack.manifest 构造 D 需要的 rule_sources。

    D 的 rule_sources 只接受 public/custom；其他 origin（local 等）归为 custom。
    """
    manifest = getattr(pack, "manifest", None)
    if manifest is None:
        return None
    try:
        doc = json.loads(manifest.decode("utf-8") if isinstance(manifest, (bytes, bytearray)) else manifest)
    except Exception:
        return None
    mapping: dict[str, str] = {}
    for file_entry in doc.get("files", []) or []:
        origin = (
            file_entry.get("origin")
            or file_entry.get("source_type")
            or file_entry.get("category")
            or ""
        )
        source_value = "public" if str(origin).lower() == "public" else "custom"
        for rule_entry in file_entry.get("rules", []) or []:
            engine_id = rule_entry.get("engine_id") or rule_entry.get("id")
            if engine_id:
                mapping[str(engine_id)] = source_value
    return mapping or None


class EngineScanService:
    """用实际 A/D/B 接口实现 C 的 ScanService。

    每次 start_scan：B.load_verified_pack(expected_version) → A.Scanner(pack.rules)
    → 后台线程 `run_and_store(db, job, target, ...)` → C listener 回调。

    文档说明：
    - A 的 run(target, on_result, on_progress) 每次接收单个 target（文件或目录）；
      当前 C 界面允许多个目标时这里会抛 ValueError。若 A 以后支持多目标，可在
      ``start_scan`` 里把 target 拼接/循环；目前建议界面只添加一个目标。
    - on_progress 的参数按 A 文档是“已处理数和文件名”，没有总数；C 用 total=0
      （结果：进度条显示忙碌动画与已处理数）。
    """

    def __init__(
        self,
        db_path: str | Path,
        rule_service,
        *,
        code_version: str = "0.2.0",
        scanner_cls=None,
        database_cls=None,
        run_and_store_fn=None,
    ) -> None:
        self.db_path = str(db_path)
        self.rule_service = rule_service
        self.code_version = code_version
        self._scanner_cls = scanner_cls
        self._database_cls = database_cls
        self._run_and_store = run_and_store_fn
        self._jobs: dict[str, Any] = {}
        self._lock = threading.Lock()

    @property
    def model_path(self):
        return os.getenv("EY_PE_MODEL") or str(
            Path(__file__).resolve().parents[1] / "models" / "hybrid-pdf-pilot.json"
        )

    @property
    def model_default(self):
        return bool(os.getenv("EY_PE_MODEL"))

    def _get_scanner_cls(self):
        if self._scanner_cls is None:
            from engine import Scanner  # type: ignore[import-not-found]

            self._scanner_cls = Scanner
        return self._scanner_cls

    def _get_database_cls(self):
        if self._database_cls is None:
            from database import Database  # type: ignore[import-not-found]

            self._database_cls = Database
        return self._database_cls

    def _get_run_and_store(self):
        if self._run_and_store is None:
            from database import run_and_store  # type: ignore[import-not-found]

            self._run_and_store = run_and_store
        return self._run_and_store

    def start_scan(self, request: ScanRequest, listener: ScanListener) -> str:
        if len(request.targets) != 1:
            raise ValueError(
                "A 的 Scanner.run 一次接收一个目标（文件或目录），请只保留一个扫描目标"
            )
        target = request.targets[0]
        expected = request.rule_config.package_version or None

        # B 文档：点击扫描前必须独立加载已验证包（不用列表/缓存的结果作为依据）。
        pack = self.rule_service.load_verified_pack(expected_version=expected)
        info = getattr(pack, "info", None) or self.rule_service.verify_rule_pack(expected)
        if not getattr(pack, "rules", None):
            raise ValueError("规则包编译结果为空")
        rules_version = str(getattr(info, "version", "") or expected or "")
        scanner = self._get_scanner_cls()(pack.rules)
        use_model = getattr(request, "use_model", None)
        if use_model is True or (use_model is None and self.model_default):
            from engine.pe_model import Model
            scanner.model = Model(self.model_path)
        run_id = str(getattr(scanner, "run_id"))
        rule_sources = _rule_sources_from_manifest(pack)

        with self._lock:
            self._jobs[run_id] = scanner

        thread = threading.Thread(
            target=self._worker,
            args=(scanner, target, run_id, rules_version, rule_sources, listener, pack),
            daemon=True,
            name=f"scan-{run_id}",
        )
        thread.start()
        return run_id

    def stop_scan(self, batch_id: str) -> None:
        with self._lock:
            job = self._jobs.get(batch_id)
        if job is None:
            raise ValueError(f"批次不存在或已结束：{batch_id}")
        job.cancel()

    def _worker(self, scanner, target, run_id, rules_version, rule_sources, listener, pack) -> None:
        def on_result(row):
            # A/B 文档：pack.annotate_result(row) 可保留原字段并增加 package_version、rule_hits。
            annotated = row
            annotate = getattr(pack, "annotate_result", None)
            if callable(annotate):
                try:
                    yara_ids = [rid for rid in row.get("rule_ids", ()) if rid != row.get("ml_id")]
                    annotated = annotate(dict(row, rule_ids=yara_ids))
                    if row.get("ml_id"):
                        annotated = dict(annotated, rule_ids=row["rule_ids"])
                except Exception:
                    annotated = row
            try:
                result = file_result_from_row(annotated)
            except Exception:
                # 映射异常不应把已完成落库的一批结果变成崩溃；记录为错误提示（不伪造判定）
                raise
            listener.on_file_result(result)

        def on_progress(*args, **kwargs):
            processed = kwargs.get("processed")
            name = kwargs.get("name") or kwargs.get("filename")
            total = kwargs.get("total")
            if args:
                processed = args[0] if processed is None else processed
            if len(args) > 1:
                name = args[1] if name is None else name
            if len(args) > 2 and total is None:
                total = args[2]
            try:
                processed_int = int(processed or 0)
            except (TypeError, ValueError):
                processed_int = 0
            try:
                total_int = int(total or 0)
            except (TypeError, ValueError):
                total_int = 0
            listener.on_progress(
                ScanProgress(
                    batch_id=run_id,
                    processed=processed_int,
                    total=total_int,
                    current_path=str(name) if name is not None else None,
                )
            )

        finished_status = ScanStatus.COMPLETED
        error_text: str | None = None
        try:
            with self._get_database_cls()(self.db_path) as db:
                summary = self._get_run_and_store()(
                    db,
                    scanner,
                    target,
                    code_version=self.code_version + ("+" + scanner.model.id if getattr(scanner, "model", None) else ""),
                    rules_version=rules_version,
                    rule_sources=rule_sources,
                    on_result=on_result,
                    on_progress=on_progress,
                )
            cancelled = False
            if isinstance(summary, Mapping):
                cancelled = bool(summary.get("cancelled"))
            else:
                cancelled = bool(getattr(summary, "cancelled", False))
            finished_status = ScanStatus.CANCELLED if cancelled else ScanStatus.COMPLETED
        except Exception as exc:  # 回调/存储异常：批次标为失败并继续把异常告诉界面调用方
            finished_status = ScanStatus.FAILED
            error_text = str(exc)
        finally:
            with self._lock:
                self._jobs.pop(run_id, None)
        listener.on_finished(ScanFinished(run_id, finished_status, error_text))


def build_real_services(db_path: str | Path, *, code_version: str = "0.2.0"):
    """真实模块都在仓库根目录时的便捷工厂：

        scan_service, rule_service, data_service = build_real_services("history.sqlite")
        raise SystemExit(run_ui(scan_service, rule_service, data_service))

    需要 engine / rule_manager / database / evaluation / reporting 可导入。
    """
    from rule_manager import RuleService  # type: ignore[import-not-found]

    rule_service = RuleService()
    data_service = DatabaseDataService(db_path)
    scan_service = EngineScanService(db_path, rule_service, code_version=code_version)
    return scan_service, rule_service, data_service


__all__ = [
    "DatabaseDataService",
    "EngineScanService",
    "build_real_services",
    "file_result_from_row",
    "evaluation_from_raw",
    "batch_record_from_raw",
    "export_report_from_raw",
    "map_run_status",
    "map_file_status",
    "map_verdict",
]
