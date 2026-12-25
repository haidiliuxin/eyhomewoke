"""真实 A/B/D 接口文档的映射与适配层测试（用符合文档形状的假模块，不依赖真实模块）。"""
from __future__ import annotations

import threading

from ui.contracts import (
    ExportReport,
    FileResult,
    ResultQuery,
    RuleConfig,
    ScanFinished,
    ScanProgress,
    ScanRequest,
    ScanStatus,
    Statistics,
    Verdict,
)
from ui.real_backend import (
    DatabaseDataService,
    EngineScanService,
    batch_record_from_raw,
    evaluation_from_raw,
    export_report_from_raw,
    file_result_from_row,
    map_file_status,
    map_run_status,
)


def test_file_result_mapping_ok_hit_and_no_hit():
    row = {
        "run_id": "RUN-1",
        "sample_id": "S-1",
        "name": "C:/demo/file.bin",
        "sha256": "a" * 64,
        "status": "ok",
        "verdict": "hit",
        "rule_ids": ["r0:RuleA", "r1:RuleB"],
        "error_code": None,
        "elapsed_ms": 12,
    }
    result = file_result_from_row(row)
    assert isinstance(result, FileResult)
    assert result.batch_id == "RUN-1"
    assert result.file_id == "S-1"
    assert result.path == "C:/demo/file.bin"
    assert result.status == ScanStatus.COMPLETED
    assert result.verdict == Verdict.HIT
    assert result.rule_ids == ("r0:RuleA", "r1:RuleB")
    assert result.error is None
    assert result.elapsed_ms == 12

    miss = dict(row, verdict="no_hit", rule_ids=[])
    result2 = file_result_from_row(miss)
    assert result2.verdict == Verdict.MISS
    assert result2.rule_ids == ()


def test_file_result_mapping_error_timeout_cancelled_and_rule_hits():
    base = {
        "run_id": "R",
        "sample_id": "S",
        "name": "x",
        "sha256": "",
        "status": "error",
        "verdict": None,
        "rule_ids": [],
        "error_code": "EACCES",
        "elapsed_ms": 0,
    }
    failed = file_result_from_row(base)
    assert failed.status == ScanStatus.FAILED
    assert failed.verdict is None
    assert failed.error == "EACCES"
    assert map_file_status("timeout") == ScanStatus.TIMEOUT
    assert map_file_status("cancelled") == ScanStatus.CANCELLED
    assert map_file_status("ok") == ScanStatus.COMPLETED

    annotated = {
        "run_id": "R",
        "sample_id": "S",
        "name": "x",
        "sha256": "b" * 64,
        "status": "ok",
        "verdict": "hit",
        "rule_hits": [
            {"engine_id": "r0:A", "rule_id": "course_a", "author": "t"},
            {"engine_id": "r1:B", "rule_id": "public_b", "author": "t"},
        ],
        "elapsed_ms": 5,
    }
    got = file_result_from_row(annotated)
    assert got.rule_ids == ("course_a", "public_b")
    assert got.verdict == Verdict.HIT


def test_run_status_mapping():
    assert map_run_status("running") == ScanStatus.RUNNING
    assert map_run_status("completed") == ScanStatus.COMPLETED
    assert map_run_status("cancelled") == ScanStatus.CANCELLED
    assert map_run_status("failed") == ScanStatus.FAILED


def test_evaluation_mapping_nested():
    raw = {
        "run": {"run_id": "R"},
        "stats": {"coverage": 0.75, "total_ms": 1234.0, "files": 10},
        "all": {"accuracy": 0.9, "fpr": None, "fnr": 0.1, "recall": 0.9},
        "public": {"accuracy": 0.8},
        "groups": [
            {"group_name": "课程样本", "all": {"accuracy": 0.9}, "public": {"accuracy": 0.8}},
            {"group_name": "公开样本", "all": {"accuracy": 0.7}, "public": None},
        ],
    }
    evaluation = evaluation_from_raw(raw, "R")
    assert isinstance(evaluation.statistics, Statistics)
    assert evaluation.statistics.accuracy == 0.9
    assert evaluation.statistics.false_positive_rate is None
    assert evaluation.statistics.false_negative_rate == 0.1
    assert evaluation.statistics.coverage == 0.75
    assert evaluation.statistics.elapsed_ms == 1234.0
    assert len(evaluation.groups) == 2
    assert evaluation.groups[0].group_name == "课程样本"
    assert evaluation.groups[0].accuracy == 0.9
    assert evaluation.groups[0].public_accuracy == 0.8
    assert evaluation.groups[1].public_accuracy is None


def test_evaluation_mapping_flat_prefix_fallback():
    raw = {
        "stats": {"coverage": 0.5, "total_ms": 10},
        "all_accuracy": 0.7,
        "all_fpr": 0.05,
        "all_fnr": 0.2,
        "groups": [
            {"group_name": "g", "all_accuracy": 0.8, "public_accuracy": 0.75}
        ],
    }
    evaluation = evaluation_from_raw(raw, "R2")
    assert evaluation.statistics.accuracy == 0.7
    assert evaluation.statistics.false_positive_rate == 0.05
    assert evaluation.statistics.false_negative_rate == 0.2
    assert evaluation.groups[0].accuracy == 0.8
    assert evaluation.groups[0].public_accuracy == 0.75


def test_batch_record_from_raw_uses_evaluate_stats():
    row = {
        "run_id": "RUN-X",
        "started_at": "2026-12-25T10:00:00",
        "status": "completed",
        "rules_version": "v1",
        "processed": 9,
    }
    stats = {
        "files": 9,
        "hit": 3,
        "no_hit": 4,
        "error": 1,
        "timeout": 1,
        "cancelled": 0,
        "total_ms": 123.0,
    }
    record = batch_record_from_raw(row, stats)
    assert record.batch_id == "RUN-X"
    assert record.created_at == "2026-12-25T10:00:00"
    assert record.status == ScanStatus.COMPLETED
    assert record.rule_package_version == "v1"
    assert (record.total, record.hit, record.miss, record.failed, record.timeout, record.cancelled) == (
        9, 3, 4, 1, 1, 0
    )
    assert record.elapsed_ms == 123


def test_export_report_from_raw_shapes():
    paths = ("/a/files.csv", "/a/summary.csv", "/a/groups.csv", "/a/chart.svg")
    for raw in (list(paths), tuple(paths), {"files": paths[0], "summary": paths[1], "groups": paths[2], "chart": paths[3]}):
        report = export_report_from_raw(raw)
        assert isinstance(report, ExportReport)
        assert report.paths() == paths


class _FakeDatabase:
    instances = []

    def __init__(self, path):
        self.path = path
        self.calls = []
        self.__class__.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def list_runs(self, page=1, page_size=20):
        self.calls.append(("list_runs", page, page_size))
        return {
            "total": 2,
            "items": [
                {"run_id": "R1", "started_at": "2026-12-25T10:00:00", "status": "completed", "rules_version": "v1"},
            ],
        }

    def query_results(self, **kwargs):
        self.calls.append(("query_results", kwargs))
        return {
            "total": 1,
            "items": [
                {
                    "run_id": kwargs.get("run_id"),
                    "sample_id": "S1",
                    "name": "a.bin",
                    "sha256": "c" * 64,
                    "status": "ok",
                    "verdict": "hit",
                    "rule_ids": ["r0:A"],
                    "error_code": None,
                    "elapsed_ms": 4,
                }
            ],
        }


def _fake_evaluate(db, run_id):
    return {
        "stats": {"coverage": 0.5, "total_ms": 20.0},
        "all": {"accuracy": 0.9, "fpr": 0.1, "fnr": 0.2},
        "groups": [{"group_name": "g", "all": {"accuracy": 0.9}, "public": {"accuracy": 0.8}}],
    }


def _fake_export(db, run_id, output_dir):
    return (f"{output_dir}/report/files.csv", f"{output_dir}/report/summary.csv",
            f"{output_dir}/report/groups.csv", f"{output_dir}/report/chart.svg")


def test_database_data_service_adapter_with_fake_database():
    _FakeDatabase.instances.clear()
    data = DatabaseDataService(
        "fake.sqlite",
        database_cls=_FakeDatabase,
        evaluate_fn=_fake_evaluate,
        export_report_fn=_fake_export,
    )
    page = data.list_runs(page=1, page_size=20)
    assert page.total == 2
    assert len(page.items) == 1
    record = page.items[0]
    assert record.batch_id == "R1"
    assert record.status == ScanStatus.COMPLETED
    assert record.total == 0  # _fake_evaluate 没有文件数 counts → 0
    assert record.rule_package_version == "v1"

    result_page = data.query_results(
        ResultQuery(batch_id="R1", verdict=Verdict.HIT, status=ScanStatus.COMPLETED, rule_id="r0:A", page=2, page_size=10)
    )
    assert result_page.total == 1
    assert result_page.items[0].verdict == Verdict.HIT
    assert result_page.items[0].file_id == "S1"
    kwargs = _FakeDatabase.instances[-1].calls[-1][1]
    assert kwargs["run_id"] == "R1"
    assert kwargs["verdict"] == "hit"
    assert kwargs["status"] == "ok"
    assert kwargs["rule_id"] == "r0:A"
    assert kwargs["page"] == 2 and kwargs["page_size"] == 10

    evaluation = data.evaluate("R1")
    assert evaluation.statistics.accuracy == 0.9
    assert evaluation.groups[0].group_name == "g"

    report = data.export_report("R1", "out")
    assert report.chart.endswith("chart.svg")
    assert report.files.endswith("files.csv")


class _FakeScanner:
    def __init__(self, rules):
        self.rules = rules
        self.run_id = "RUN-ENGINE-1"
        self.cancelled = False

    def cancel(self):
        self.cancelled = True


class _FakePack:
    def __init__(self):
        self.info = type("Info", (), {"version": "vpack-1"})()
        self.rules = ["compiled-rules"]
        self.manifest = b'{"files":[{"origin":"public","rules":[{"engine_id":"r0:A"}]}]}'


class _FakeRuleServiceForEngine:
    def load_verified_pack(self, expected_version=None):
        assert expected_version == "vpack-1"
        return _FakePack()

    def verify_rule_pack(self, expected_version=None):
        return _FakePack().info


class _Listener:
    def __init__(self):
        self.progress = []
        self.results = []
        self.finished = []
        self.event = threading.Event()

    def on_progress(self, progress: ScanProgress) -> None:
        self.progress.append(progress)

    def on_file_result(self, result: FileResult) -> None:
        self.results.append(result)

    def on_finished(self, finished: ScanFinished) -> None:
        self.finished.append(finished)
        self.event.set()


def test_engine_scan_service_adapter_with_fake_engine_and_storage(tmp_path):
    calls = {}

    def fake_run_and_store(db, job, target, **kwargs):
        calls["db_path"] = db.path
        calls["target"] = target
        calls["rules_version"] = kwargs["rules_version"]
        calls["rule_sources"] = kwargs["rule_sources"]
        kwargs["on_progress"](1, "a.bin")
        kwargs["on_result"](
            {
                "run_id": job.run_id,
                "sample_id": "S1",
                "name": "a.bin",
                "sha256": "d" * 64,
                "status": "ok",
                "verdict": "hit",
                "rule_ids": ["r0:A"],
                "error_code": None,
                "elapsed_ms": 3,
            }
        )
        return {"run_id": job.run_id, "processed": 1, "cancelled": False}

    service = EngineScanService(
        str(tmp_path / "history.sqlite"),
        _FakeRuleServiceForEngine(),
        code_version="code-1",
        scanner_cls=_FakeScanner,
        database_cls=_FakeDatabase,
        run_and_store_fn=fake_run_and_store,
    )
    listener = _Listener()
    request = ScanRequest(targets=(str(tmp_path / "input"),), rule_config=RuleConfig("vpack-1"))
    run_id = service.start_scan(request, listener)
    assert run_id == "RUN-ENGINE-1"
    assert listener.event.wait(5), "扫描线程未结束"
    assert listener.finished[0].status == ScanStatus.COMPLETED, listener.finished[0].error
    assert listener.finished[0].error is None
    assert listener.results[0].verdict == Verdict.HIT
    assert listener.results[0].batch_id == "RUN-ENGINE-1"
    assert listener.progress[0].processed == 1
    assert listener.progress[0].total == 0  # A 文档的进度回调没有总数
    assert listener.progress[0].current_path == "a.bin"
    assert calls["rules_version"] == "vpack-1"
    assert calls["rule_sources"] == {"r0:A": "public"}
    assert calls["target"] == str(tmp_path / "input")


def test_engine_scan_service_rejects_multiple_targets():
    service = EngineScanService("x.sqlite", _FakeRuleServiceForEngine())
    request = ScanRequest(targets=("a", "b"), rule_config=RuleConfig("vpack-1"))
    try:
        service.start_scan(request, _Listener())
    except ValueError as exc:
        assert "一个目标" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("多个目标应被拒绝")
