"""开发 / 演示用的 Mock 服务。

仅用于 C 在 A/B/D 尚未合入时的并行开发与界面演示，**不是检测实现**：

* ``MockRuleService``：内存里的示例规则，支持导入与启停；
* ``MockDataService``：带示例批次/结果的内存数据，支持分页、统计、图表和导出；
* ``MockScanService``：用 QTimer 模拟异步扫描，按文件名生成演示结果。

统一测试前必须替换成 A/B/D 的真实实现（见 ``ui/app.py`` 的 ``run_ui`` 注入方式）。
"""
from __future__ import annotations

import csv
import hashlib
import re
import time
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Sequence

from PySide6.QtCore import QObject, QTimer

from .contracts import (
    BatchRecord,
    CompileError,
    Evaluation,
    ExportReport,
    FileResult,
    GroupMetrics,
    Page,
    ResultQuery,
    RuleImportResult,
    RuleInfo,
    RulePackageInfo,
    ScanFinished,
    ScanProgress,
    ScanRequest,
    ScanStatus,
    Statistics,
    Verdict,
)

# ---------------------------------------------------------------------------
# Mock 规则服务
# ---------------------------------------------------------------------------
_RULE_POOL = (
    "course_lab11_msgina",
    "course_lab07_hook",
    "public_process_injection",
    "public_ransom_note",
    "public_cryptominer_stratum",
)

_RULE_SEEDS: tuple[dict, ...] = (
    dict(
        rule_id="course_lab07_hook",
        name="Lab07-03 键盘钩子特征",
        category="课程样本",
        source="课程自编（Lab07）",
        enabled=True,
    ),
    dict(
        rule_id="course_lab11_msgina",
        name="Lab11-01 Winlogon 桌面替换特征",
        category="课程样本",
        source="课程自编（Lab11）",
        enabled=True,
    ),
    dict(
        rule_id="course_lab11_injector",
        name="Lab11-03 进程注入器特征",
        category="课程样本",
        source="课程自编（Lab11）",
        enabled=True,
    ),
    dict(
        rule_id="public_pe_suspicious_imports",
        name="可疑导入表组合",
        category="PE 特征",
        source="公开规则库（演示）",
        enabled=True,
    ),
    dict(
        rule_id="public_ransom_note",
        name="勒索信特征字符串",
        category="勒索行为",
        source="公开规则库（演示）",
        enabled=True,
    ),
    dict(
        rule_id="public_process_injection",
        name="进程注入行为特征",
        category="进程行为",
        source="公开规则库（演示）",
        enabled=True,
    ),
    dict(
        rule_id="public_persistence_runkey",
        name="Run 键持久化特征",
        category="持久化",
        source="公开规则库（演示）",
        enabled=False,
    ),
    dict(
        rule_id="public_cryptominer_stratum",
        name="矿池协议特征串",
        category="挖矿",
        source="公开规则库（演示）",
        enabled=True,
    ),
    dict(
        rule_id="course_lab03_dll_export",
        name="Lab03 DLL 导出特征",
        category="课程样本",
        source="课程自编（Lab03）",
        enabled=False,
    ),
    dict(
        rule_id="course_draft_broken_rule",
        name="草稿规则（编译错误示例）",
        category="草稿",
        source="课程自编（演示）",
        enabled=False,
        compile_errors=(
            "第 18 行：语法错误，缺少右引号",
            "第 24 行：未定义的字符串标识符 $a",
        ),
    ),
    dict(
        rule_id="sigma_suspicious_powershell",
        name="可疑 PowerShell 下载执行",
        category="日志场景",
        source="Sigma 规则（演示）",
        enabled=False,
        kind="sigma",
        origin="sigma",
    ),
)

_RULE_GROUPS = {
    "course_lab11_msgina": ("course_lab11_msgina", "course_lab11_injector"),
    "course_lab11_injector": ("course_lab11_msgina", "course_lab11_injector"),
}


class MockRuleService:
    """内存中的示例规则管理服务。"""

    def __init__(self) -> None:
        self._revision = 1
        self._version = "v2026.12.1"
        self._rules: list[RuleInfo] = [
            RuleInfo(
                rule_id=seed["rule_id"],
                name=seed.get("name"),
                category=seed.get("category", "未分类"),
                source=seed.get("source", "演示规则"),
                enabled=bool(seed.get("enabled", False)),
                package_version=self._version if seed.get("kind", "yara") != "sigma" else None,
                compile_errors=tuple(seed.get("compile_errors", ())),
                kind=seed.get("kind", "yara"),
                origin=seed.get(
                    "origin",
                    "public"
                    if str(seed.get("source", "")).startswith("公开")
                    else "custom"
                    if str(seed.get("source", "")).startswith("课程")
                    else "local",
                ),
                group_ids=tuple(
                    _RULE_GROUPS.get(seed["rule_id"], (seed["rule_id"],))
                ),
            )
            for seed in _RULE_SEEDS
        ]

    # -- 内部 -------------------------------------------------------------
    def _bump_version(self) -> None:
        self._revision += 1
        self._version = f"v2026.12.{self._revision}"
        self._rules = [
            replace(r, package_version=self._version if r.kind != "sigma" else None)
            for r in self._rules
        ]

    # -- RuleService ------------------------------------------------------
    def list_rules(self) -> list[RuleInfo]:
        return list(self._rules)

    def get_package_info(self) -> RulePackageInfo:
        # [默认约定 D-05] 启停后 get_package_info 直接反映最新版本与启用规则。
        ids = tuple(
            r.rule_id
            for r in self._rules
            if r.kind == "yara" and r.enabled and not r.compile_errors
        )
        return RulePackageInfo(version=self._version, rule_ids=ids, profile="public_and_custom")

    def verify_rule_pack(self, expected_version: str | None = None) -> RulePackageInfo:
        """模拟 B 的整包校验：版本不匹配、无包或空包时抛 ValueError（对应 RuleError）。"""
        if expected_version is not None and expected_version != self._version:
            raise ValueError(f"规则包版本不匹配：{expected_version} != {self._version}")
        info = self.get_package_info()
        if not info.rule_ids:
            raise ValueError("没有已发布且可用的 YARA 规则包")
        return info

    def validate_rules(self) -> list[CompileError]:
        errors: list[CompileError] = []
        for rule in self._rules:
            for message in rule.compile_errors:
                errors.append(CompileError(rule.rule_id, message))
        return errors

    def affected_rule_ids(self, rule_ids: Sequence[str]) -> tuple[str, ...]:
        result: list[str] = []
        for rid in rule_ids:
            rule = next((r for r in self._rules if r.rule_id == rid), None)
            if rule is None:
                raise ValueError(f"未知规则 ID：{rid}")
            if rule.kind == "sigma":
                raise ValueError("Sigma 规则不支持同文件联动预览")
            for member in rule.group_ids or (rule.rule_id,):
                if member not in result:
                    result.append(member)
        return tuple(result)

    def get_statistics(self) -> dict[str, int]:
        yara = [r for r in self._rules if r.kind == "yara"]
        sigma = [r for r in self._rules if r.kind == "sigma"]
        return {
            "yara": len(yara),
            "sigma": len(sigma),
            "enabled": sum(1 for r in self._rules if r.enabled),
            "disabled": sum(1 for r in self._rules if not r.enabled),
            "published": len(self.get_package_info().rule_ids),
            "errors": sum(1 for r in self._rules if r.compile_errors),
            "public": sum(1 for r in yara if r.origin == "public"),
            "custom": sum(1 for r in yara if r.origin == "custom"),
            "local": sum(1 for r in yara if r.origin == "local"),
        }

    def import_rules(self, path: str) -> RuleImportResult:
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"规则文件不存在：{path}")
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if file_path.suffix.lower() in (".yml", ".yaml"):
            return self._import_sigma(file_path, text)
        ids = re.findall(r"^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b", text, flags=re.MULTILINE)
        if not ids:
            return RuleImportResult(
                compile_errors=(CompileError(None, "未找到 rule 定义（Mock 导入解析）"),)
            )
        if "SYNTAX_ERROR" in text or "语法错误" in text:
            return RuleImportResult(
                compile_errors=tuple(
                    CompileError(rid, "规则语法错误（Mock 演示）") for rid in ids
                )
            )
        existing = {r.rule_id for r in self._rules}
        duplicates: list[str] = []
        added: list[str] = []
        for rid in dict.fromkeys(ids):
            if rid in existing:
                duplicates.append(rid)
                continue
            added.append(rid)
            self._rules.append(
                RuleInfo(
                    rule_id=rid,
                    name=rid,
                    category="未分类",
                    source=f"导入 · {file_path.name}",
                    enabled=False,
                    package_version=self._version if not added else self._version,
                    kind="yara",
                    origin="local",
                    group_ids=tuple(dict.fromkeys(ids)),
                )
            )
            existing.add(rid)
        if added:
            self._bump_version()
        return RuleImportResult(
            added_rule_ids=tuple(added), duplicate_rule_ids=tuple(duplicates)
        )

    def _import_sigma(self, file_path: Path, text: str) -> RuleImportResult:
        """Mock 的 Sigma 导入：从 title/id 取一个稳定名字，默认停用。"""
        title_match = re.search(r"^\s*title:\s*(.+?)\s*$", text, flags=re.MULTILINE)
        id_match = re.search(r"^\s*id:\s*(.+?)\s*$", text, flags=re.MULTILINE)
        title = title_match.group(1).strip().strip("'\"") if title_match else file_path.stem
        raw_id = id_match.group(1).strip().strip("'\"") if id_match else title
        slug = re.sub(r"[^A-Za-z0-9_]+", "_", raw_id).strip("_").lower() or "rule"
        rid = f"sigma_{slug}"
        if any(r.rule_id == rid for r in self._rules):
            return RuleImportResult(duplicate_rule_ids=(rid,))
        self._rules.append(
            RuleInfo(
                rule_id=rid,
                name=title,
                category="日志场景",
                source=f"导入 · {file_path.name}",
                enabled=False,
                package_version=None,
                kind="sigma",
                origin="sigma",
                group_ids=(rid,),
            )
        )
        return RuleImportResult(added_rule_ids=(rid,))

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        """模拟 B：同一 YARA 文件的多条规则作为一组一起启停。"""
        target = next((r for r in self._rules if r.rule_id == rule_id), None)
        if target is None:
            raise KeyError(f"规则不存在：{rule_id}")
        if target.kind == "sigma":
            members = [target.rule_id]
        else:
            members = list(target.group_ids or (target.rule_id,))
        if enabled and any(
            r.compile_errors for r in self._rules if r.rule_id in members
        ):
            raise ValueError("存在编译错误的规则不能启用")
        changed = False
        new_rules: list[RuleInfo] = []
        for rule in self._rules:
            if rule.rule_id in members and rule.enabled != bool(enabled):
                rule = replace(rule, enabled=bool(enabled))
                changed = True
            new_rules.append(rule)
        if not changed:
            return
        self._rules = new_rules
        self._bump_version()


# ---------------------------------------------------------------------------
# Mock 数据服务
# ---------------------------------------------------------------------------
_FAILURE_MESSAGES = (
    "读取失败：拒绝访问 (0x80070005)",
    "解析失败：PE 头不完整",
    "读取失败：文件被其他进程占用",
    "解析失败：节表越界",
)
_TIMEOUT_MESSAGE = "超过单文件扫描时限 30 秒"
_CANCELLED_MESSAGE = "用户停止扫描"


def _interleave_types(
    hit: int, miss: int, failed: int, timeout: int, cancelled: int
) -> list[str]:
    remaining = {
        "hit": hit,
        "miss": miss,
        "failed": failed,
        "timeout": timeout,
        "cancelled": cancelled,
    }
    order = ("hit", "miss", "failed", "timeout", "cancelled")
    keys: list[str] = []
    i = 0
    while sum(remaining.values()) > 0:
        key = order[i % len(order)]
        if remaining[key] > 0:
            keys.append(key)
            remaining[key] -= 1
        i += 1
    return keys


def _seed_results(batch_id: str, spec: dict) -> list[FileResult]:
    rows: list[FileResult] = []
    keys = _interleave_types(
        spec["hit"], spec["miss"], spec["failed"], spec["timeout"], spec["cancelled"]
    )
    for index, kind in enumerate(keys, start=1):
        sha = hashlib.sha256(f"{batch_id}|{index}".encode()).hexdigest()
        path = f"C:\\课程样本\\{batch_id}\\sample_{index:04d}.bin"
        file_id = f"F{index:04d}"
        elapsed = 25 + (index * 17) % 160
        if kind == "hit":
            first = _RULE_POOL[(index - 1) % len(_RULE_POOL)]
            if index % 3 == 0:
                rule_ids = (first, _RULE_POOL[(index + 1) % len(_RULE_POOL)])
            else:
                rule_ids = (first,)
            rows.append(
                FileResult(
                    batch_id=batch_id,
                    file_id=file_id,
                    sha256=sha,
                    path=path,
                    status=ScanStatus.COMPLETED,
                    verdict=Verdict.HIT,
                    rule_ids=rule_ids,
                    elapsed_ms=elapsed,
                )
            )
        elif kind == "miss":
            rows.append(
                FileResult(
                    batch_id=batch_id,
                    file_id=file_id,
                    sha256=sha,
                    path=path,
                    status=ScanStatus.COMPLETED,
                    verdict=Verdict.MISS,
                    rule_ids=(),
                    elapsed_ms=elapsed,
                )
            )
        elif kind == "failed":
            rows.append(
                FileResult(
                    batch_id=batch_id,
                    file_id=file_id,
                    sha256=sha,
                    path=path,
                    status=ScanStatus.FAILED,
                    verdict=None,
                    rule_ids=(),
                    elapsed_ms=12 + (index * 3) % 40,
                    error=_FAILURE_MESSAGES[index % len(_FAILURE_MESSAGES)],
                )
            )
        elif kind == "timeout":
            rows.append(
                FileResult(
                    batch_id=batch_id,
                    file_id=file_id,
                    sha256=sha,
                    path=path,
                    status=ScanStatus.TIMEOUT,
                    verdict=None,
                    rule_ids=(),
                    elapsed_ms=30000,
                    error=_TIMEOUT_MESSAGE,
                )
            )
        else:
            rows.append(
                FileResult(
                    batch_id=batch_id,
                    file_id=file_id,
                    sha256=sha,
                    path=path,
                    status=ScanStatus.CANCELLED,
                    verdict=None,
                    rule_ids=(),
                    elapsed_ms=0,
                    error=_CANCELLED_MESSAGE,
                )
            )
    return rows


def _seed_groups(stats: Statistics | None) -> tuple[GroupMetrics, ...]:
    """为带标签统计的示例批次生成分组准确率（Mock 数据，非真实指标）。"""
    if stats is None or stats.accuracy is None:
        return ()
    acc = float(stats.accuracy)
    pub_available = stats.false_positive_rate is not None
    rows = (
        ("课程样本", acc, acc - 0.05 if pub_available else None),
        ("公开样本", acc - 0.02, acc - 0.08 if pub_available else None),
        ("正常文件", acc + 0.02, acc - 0.01 if pub_available else None),
    )
    return tuple(
        GroupMetrics(
            group_name=name,
            accuracy=max(0.0, min(1.0, all_acc)),
            public_accuracy=None
            if pub is None
            else max(0.0, min(1.0, pub)),
        )
        for name, all_acc, pub in rows
    )


class MockDataService:
    """内存中的示例数据服务。``seed=False`` 时为空，可用于测试再手工 add_scan。"""

    def __init__(self, seed: bool = True) -> None:
        self._batches: list[BatchRecord] = []
        self._results: dict[str, list[FileResult]] = {}
        self._stats: dict[str, Statistics] = {}
        self._groups: dict[str, tuple[GroupMetrics, ...]] = {}
        if seed:
            self._seed()

    # -- 测试/演示辅助（不是 DataService 契约的一部分） -------------------
    def add_scan(self, batch: BatchRecord, results: Sequence[FileResult]) -> None:
        self._batches.insert(0, batch)
        self._results[batch.batch_id] = list(results)

    def _seed(self) -> None:
        featured = (
            dict(
                status=ScanStatus.COMPLETED,
                hit=11,
                miss=35,
                failed=4,
                timeout=2,
                cancelled=0,
                version="v2026.12.4",
                elapsed_ms=28740,
                stats=Statistics(0.86, 0.04, 0.09, 0.92, 28740.0),
            ),
            dict(
                status=ScanStatus.COMPLETED,
                hit=7,
                miss=37,
                failed=3,
                timeout=1,
                cancelled=0,
                version="v2026.12.3",
                elapsed_ms=21360,
                stats=Statistics(0.82, None, 0.11, 0.88, 21360.0),
            ),
            dict(
                status=ScanStatus.CANCELLED,
                hit=5,
                miss=24,
                failed=1,
                timeout=0,
                cancelled=6,
                version="v2026.12.4",
                elapsed_ms=12450,
                stats=None,
            ),
            dict(
                status=ScanStatus.COMPLETED,
                hit=6,
                miss=30,
                failed=2,
                timeout=2,
                cancelled=0,
                version="v2026.12.1",
                elapsed_ms=19200,
                stats=None,
            ),
            dict(
                status=ScanStatus.FAILED,
                hit=1,
                miss=3,
                failed=8,
                timeout=0,
                cancelled=0,
                version="v2026.12.1",
                elapsed_ms=4900,
                stats=None,
            ),
        )
        extra: list[dict] = []
        for j in range(18):
            total = 6 + (j % 5)
            hit = j % 3
            failed = 1 if j % 2 == 0 else 0
            timeout = 1 if j % 4 == 1 else 0
            cancelled = 0
            miss = total - hit - failed - timeout - cancelled
            extra.append(
                dict(
                    status=ScanStatus.TIMEOUT if j == 17 else ScanStatus.COMPLETED,
                    hit=hit,
                    miss=miss,
                    failed=failed,
                    timeout=timeout,
                    cancelled=cancelled,
                    version=("v2026.11.2", "v2026.12.1", "v2026.12.3")[j % 3],
                    elapsed_ms=5000 + (j * 1379) % 18000,
                    stats=None,
                )
            )

        base = datetime.now().replace(second=0, microsecond=0) - timedelta(days=1, hours=2)
        for index, spec in enumerate(featured + tuple(extra)):
            created = base - timedelta(days=index, hours=(index * 5) % 19, minutes=(index * 11) % 60)
            batch_id = f"B{created:%Y%m%d}-{index + 1:02d}"
            total = spec["hit"] + spec["miss"] + spec["failed"] + spec["timeout"] + spec["cancelled"]
            record = BatchRecord(
                batch_id=batch_id,
                created_at=created.isoformat(timespec="seconds"),
                status=spec["status"],
                rule_package_version=spec["version"],
                total=total,
                hit=spec["hit"],
                miss=spec["miss"],
                failed=spec["failed"],
                timeout=spec["timeout"],
                cancelled=spec["cancelled"],
                elapsed_ms=spec["elapsed_ms"],
            )
            self._batches.append(record)
            self._results[batch_id] = _seed_results(batch_id, spec)
            if spec["stats"] is not None:
                self._stats[batch_id] = spec["stats"]
                self._groups[batch_id] = _seed_groups(spec["stats"])

    # -- DataService（方法名与 D 文档一致） ------------------------------
    def list_runs(self, page: int = 1, page_size: int = 20) -> Page[BatchRecord]:
        if page < 1 or page_size < 1:
            raise ValueError("page 与 page_size 必须大于 0")
        start = (page - 1) * page_size
        items = tuple(self._batches[start : start + page_size])
        return Page(items=items, page=page, page_size=page_size, total=len(self._batches))

    def query_results(self, query: ResultQuery) -> Page[FileResult]:
        if query.batch_id is None:
            items = [r for b in self._batches for r in self._results.get(b.batch_id, [])]
        else:
            items = list(self._results.get(query.batch_id, []))
        if query.status is not None:
            items = [r for r in items if r.status == query.status]
        if query.verdict is not None:
            items = [r for r in items if r.verdict == query.verdict]
        if query.rule_id is not None:
            items = [r for r in items if query.rule_id in r.rule_ids]
        start = (query.page - 1) * query.page_size
        page_items = tuple(items[start : start + query.page_size])
        return Page(
            items=page_items,
            page=query.page,
            page_size=query.page_size,
            total=len(items),
        )

    def evaluate(self, run_id: str) -> Evaluation:
        by_id = {b.batch_id: b for b in self._batches}
        if run_id not in by_id:
            raise KeyError(f"批次不存在：{run_id}")
        stat = self._stats.get(run_id)
        if stat is None:
            elapsed = by_id[run_id].elapsed_ms
            stat = Statistics(elapsed_ms=float(elapsed) if elapsed is not None else None)
        return Evaluation(
            run_id=run_id,
            statistics=stat,
            groups=self._groups.get(run_id, ()),
        )

    def export_report(self, run_id: str, output_dir: str) -> ExportReport:
        batch = next((b for b in self._batches if b.batch_id == run_id), None)
        if batch is None:
            raise KeyError(f"批次不存在：{run_id}")
        if batch.status == ScanStatus.RUNNING:
            raise ValueError("批次尚未结束，不能导出报告")

        base = Path(output_dir)
        base.mkdir(parents=True, exist_ok=True)
        subdir = base / f"report-{run_id}"
        suffix = 2
        while subdir.exists():
            subdir = base / f"report-{run_id}-{suffix}"
            suffix += 1
        subdir.mkdir(parents=True)

        files_path = subdir / "files.csv"
        summary_path = subdir / "summary.csv"
        groups_path = subdir / "groups.csv"
        chart_path = subdir / "chart.svg"

        evaluation = self.evaluate(run_id)
        stats = evaluation.statistics

        with files_path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                ["文件编号", "SHA-256", "名称", "状态", "判定", "命中规则", "耗时(ms)", "错误原因"]
            )
            for result in self._results.get(run_id, []):
                writer.writerow(
                    [
                        result.file_id,
                        result.sha256,
                        result.path,
                        result.status.value,
                        result.verdict.value if result.verdict is not None else "",
                        ";".join(result.rule_ids),
                        result.elapsed_ms,
                        result.error or "",
                    ]
                )

        def cell(value):
            return "" if value is None else value

        with summary_path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "批次号", "开始时间", "状态", "规则包版本", "文件总数",
                    "命中", "未命中", "失败", "超时", "取消", "耗时(ms)",
                    "准确率", "误报率", "漏报率", "覆盖率",
                ]
            )
            writer.writerow(
                [
                    batch.batch_id, batch.created_at, batch.status.value,
                    batch.rule_package_version or "", batch.total,
                    batch.hit, batch.miss, batch.failed, batch.timeout, batch.cancelled,
                    cell(batch.elapsed_ms), cell(stats.accuracy), cell(stats.false_positive_rate),
                    cell(stats.false_negative_rate), cell(stats.coverage),
                ]
            )

        with groups_path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["分组", "全部规则准确率", "公开规则推算准确率"])
            for group in evaluation.groups:
                writer.writerow(
                    [
                        group.group_name,
                        cell(group.accuracy),
                        cell(group.public_accuracy),
                    ]
                )

        self._write_svg_chart(evaluation.groups, chart_path)
        return ExportReport(
            files=str(files_path.resolve()),
            summary=str(summary_path.resolve()),
            groups=str(groups_path.resolve()),
            chart=str(chart_path.resolve()),
        )

    @staticmethod
    def _write_svg_chart(groups, path: Path) -> None:
        """Mock 的报告对比图：纯文本 SVG（真实 D 的 export_report 也会生成 SVG）。"""
        from html import escape

        width, height = 960, 520
        parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}">',
            '<rect width="100%" height="100%" fill="#ffffff"/>',
            '<text x="40" y="44" font-size="22" font-weight="700" fill="#0f172a">'
            "分组准确率对比（Mock 演示）</text>",
        ]
        if not groups:
            parts.append(
                '<text x="40" y="120" font-size="15" fill="#64748b">暂无分组指标</text>'
            )
            parts.append("</svg>")
            path.write_text("\n".join(parts), encoding="utf-8")
            return

        colors = ("#2563eb", "#14b8a6")
        labels = ("全部规则", "公开规则推算")
        # 图例
        for i, label in enumerate(labels):
            x = 40 + i * 160
            parts.append(f'<rect x="{x}" y="64" width="14" height="14" rx="2" fill="{colors[i]}"/>')
            parts.append(
                f'<text x="{x + 20}" y="77" font-size="13" fill="#475569">{label}</text>'
            )

        left, right, top, bottom = 80, width - 40, 120, height - 84
        plot_w, plot_h = right - left, bottom - top
        for step in range(6):
            y = bottom - plot_h * step / 5
            parts.append(
                f'<line x1="{left}" y1="{y:.1f}" x2="{right}" y2="{y:.1f}" '
                'stroke="#e2e8f0" stroke-width="1"/>'
            )
            parts.append(
                f'<text x="{left - 10}" y="{y + 4:.1f}" text-anchor="end" font-size="12" '
                f'fill="#64748b">{step * 20}</text>'
            )
        group_w = plot_w / max(1, len(groups))
        bar_w = min(52, group_w * 0.32)
        for index, group in enumerate(groups):
            center = left + index * group_w + group_w / 2
            for series_index, value in enumerate((group.accuracy, group.public_accuracy)):
                if value is None:
                    continue
                bar_h = max(0.0, min(1.0, float(value))) * plot_h
                x = center - bar_w + series_index * bar_w
                parts.append(
                    f'<rect x="{x:.1f}" y="{bottom - bar_h:.1f}" width="{bar_w - 4:.1f}" '
                    f'height="{bar_h:.1f}" fill="{colors[series_index]}"/>'
                )
            parts.append(
                f'<text x="{center:.1f}" y="{bottom + 24}" text-anchor="middle" font-size="13" '
                f'fill="#475569">{escape(str(group.group_name))}</text>'
            )
        parts.append("</svg>")
        path.write_text("\n".join(parts), encoding="utf-8")


# ---------------------------------------------------------------------------
# Mock 扫描服务
# ---------------------------------------------------------------------------
class MockScanService(QObject):
    """QTimer 驱动的模拟扫描器，用于打通 C 的界面流程。"""

    def __init__(
        self,
        data_service: MockDataService | None = None,
        rule_service: MockRuleService | None = None,
        interval_ms: int = 60,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.data_service = data_service
        self.rule_service = rule_service
        self.interval_ms = max(1, int(interval_ms))
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)

        self._active = False
        self._listener = None
        self._request: ScanRequest | None = None
        self._batch_id = ""
        self._files: list[Path] = []
        self._index = 0
        self._results: list[FileResult] = []
        self._rule_ids: tuple[str, ...] = ()
        self._created_at = ""
        self._started_at = 0.0

    @property
    def active(self) -> bool:
        return self._active

    # -- ScanService ------------------------------------------------------
    def start_scan(self, request: ScanRequest, listener) -> str:
        if self._active:
            raise RuntimeError("已有扫描在进行中")
        if not request.targets:
            raise ValueError("扫描目标不能为空")

        files: list[Path] = []
        seen: set[str] = set()
        for target in request.targets:
            path = Path(target)
            if not path.exists():
                raise ValueError(f"扫描目标不存在：{target}")
            candidates = (
                sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
            )
            for candidate in candidates:
                key = str(candidate.resolve()).lower()
                if key not in seen:
                    seen.add(key)
                    files.append(candidate)

        if self.rule_service is not None:
            package = self.rule_service.get_package_info()
            rule_ids = tuple(package.rule_ids)
        else:
            rule_ids = _RULE_POOL
        if not rule_ids:
            raise ValueError("当前没有启用的规则，无法开始扫描")

        now = datetime.now()
        existing = set()
        if self.data_service is not None:
            existing = {b.batch_id for b in self.data_service._batches}
        base_id = f"B{now:%Y%m%d-%H%M%S}"
        batch_id = base_id
        suffix = 1
        while batch_id in existing:
            suffix += 1
            batch_id = f"{base_id}-{suffix}"

        self._active = True
        self._listener = listener
        self._request = request
        self._batch_id = batch_id
        self._files = files
        self._index = 0
        self._results = []
        self._rule_ids = rule_ids
        self._created_at = now.isoformat(timespec="seconds")
        self._started_at = time.monotonic()

        total = len(files)
        if total > 0:
            self._timer.setInterval(max(1, min(self.interval_ms, int(6000 / total))))
            self._timer.start()
            QTimer.singleShot(0, self._emit_initial_progress)
        else:
            QTimer.singleShot(0, self._finish_completed)
        return batch_id

    def stop_scan(self, batch_id: str) -> None:
        if not self._active or batch_id != self._batch_id:
            raise ValueError(f"批次不存在或已结束：{batch_id}")
        self._timer.stop()
        listener = self._listener
        while self._index < len(self._files):
            index = self._index
            path = self._files[index]
            result = FileResult(
                batch_id=self._batch_id,
                file_id=f"F{index + 1:04d}",
                sha256="",
                path=str(path),
                status=ScanStatus.CANCELLED,
                verdict=None,
                rule_ids=(),
                elapsed_ms=0,
                error="用户停止扫描（Mock）",
            )
            self._results.append(result)
            self._index += 1
            if listener is not None:
                listener.on_file_result(result)
        if listener is not None:
            listener.on_progress(
                ScanProgress(
                    batch_id=self._batch_id,
                    processed=self._index,
                    total=len(self._files),
                    current_path=None,
                )
            )
        self._finalize(ScanStatus.CANCELLED)

    # -- 内部 -------------------------------------------------------------
    def _emit_initial_progress(self) -> None:
        if not self._active or self._index != 0 or self._listener is None:
            return
        self._listener.on_progress(
            ScanProgress(
                batch_id=self._batch_id,
                processed=0,
                total=len(self._files),
                current_path=str(self._files[0]) if self._files else None,
            )
        )

    def _tick(self) -> None:
        if not self._active or self._listener is None:
            return
        total = len(self._files)
        if self._index >= total:
            self._finish_completed()
            return
        path = self._files[self._index]
        result = self._make_result(self._index, path)
        self._index += 1
        self._results.append(result)
        self._listener.on_file_result(result)
        self._listener.on_progress(
            ScanProgress(
                batch_id=self._batch_id,
                processed=self._index,
                total=total,
                current_path=str(self._files[self._index]) if self._index < total else None,
            )
        )
        if self._index >= total:
            self._timer.stop()
            self._finish_completed()

    def _make_result(self, index: int, path: Path) -> FileResult:
        name = path.name.lower()
        sha256 = ""
        status = ScanStatus.COMPLETED
        verdict: Verdict | None = Verdict.MISS
        rule_ids: tuple[str, ...] = ()
        error: str | None = None
        elapsed_ms = 25 + (index * 17) % 160

        try:
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    digest.update(chunk)
            sha256 = digest.hexdigest()
        except OSError as exc:
            status = ScanStatus.FAILED
            verdict = None
            error = f"读取失败：{getattr(exc, 'strerror', None) or exc}"
            elapsed_ms = 5
        else:
            if any(key in name for key in ("timeout", "超时")):
                status = ScanStatus.TIMEOUT
                verdict = None
                error = "超过单文件扫描时限 30 秒（Mock 演示）"
                elapsed_ms = 30000
            elif any(key in name for key in ("fail", "失败")):
                status = ScanStatus.FAILED
                verdict = None
                error = "读取失败：拒绝访问（Mock 演示）"
                elapsed_ms = 12
            elif any(key in name for key in ("cancel", "取消")):
                status = ScanStatus.CANCELLED
                verdict = None
                error = "用户停止扫描（Mock 演示）"
                elapsed_ms = 0
            elif any(
                key in name
                for key in ("hit", "命中", "malware", "eicar", "ransom", "inject", "演示样本")
            ):
                verdict = Verdict.HIT
                count = 1 + (index % min(2, len(self._rule_ids)))
                rule_ids = tuple(
                    self._rule_ids[(index + offset) % len(self._rule_ids)]
                    for offset in range(count)
                )
            else:
                verdict = Verdict.MISS

        return FileResult(
            batch_id=self._batch_id,
            file_id=f"F{index + 1:04d}",
            sha256=sha256,
            path=str(path),
            status=status,
            verdict=verdict,
            rule_ids=rule_ids,
            elapsed_ms=elapsed_ms,
            error=error,
        )

    def _finish_completed(self) -> None:
        if not self._active:
            return
        self._timer.stop()
        self._finalize(ScanStatus.COMPLETED)

    def _finalize(self, status: ScanStatus) -> None:
        listener = self._listener
        request = self._request
        results = list(self._results)
        elapsed = max(1, int((time.monotonic() - self._started_at) * 1000))
        record = BatchRecord(
            batch_id=self._batch_id,
            created_at=self._created_at,
            status=status,
            rule_package_version=request.rule_config.package_version if request is not None else None,
            total=len(results),
            hit=sum(1 for r in results if r.status == ScanStatus.COMPLETED and r.verdict == Verdict.HIT),
            miss=sum(1 for r in results if r.status == ScanStatus.COMPLETED and r.verdict == Verdict.MISS),
            failed=sum(1 for r in results if r.status == ScanStatus.FAILED),
            timeout=sum(1 for r in results if r.status == ScanStatus.TIMEOUT),
            cancelled=sum(1 for r in results if r.status == ScanStatus.CANCELLED),
            elapsed_ms=elapsed,
        )
        if self.data_service is not None:
            self.data_service.add_scan(record, results)

        self._active = False
        self._listener = None
        self._request = None
        if listener is not None:
            listener.on_finished(ScanFinished(batch_id=self._batch_id, status=status))
