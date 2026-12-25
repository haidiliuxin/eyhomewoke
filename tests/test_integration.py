from threading import Event
from unittest.mock import Mock

from rule_manager import RuleService
from ui.app import create_main_window
from ui.contracts import RuleConfig, ScanRequest, ScanStatus
from ui.real_backend import DatabaseDataService, EngineScanService


def test_integrated_scan(qtbot, tmp_path):
    rules = RuleService(state_dir=tmp_path / "state")
    info = rules.build_rule_pack("public_and_custom")
    db = tmp_path / "test.sqlite"
    scan = EngineScanService(db, rules)
    data = DatabaseDataService(db)
    window = create_main_window(scan, rules, data)
    qtbot.addWidget(window)
    window.show()
    window.scan_page.model_check.setChecked(True)
    target = tmp_path / "hello.txt"
    target.write_text("function greet() { return 1; }", encoding="utf8")
    done = Event()
    listener = Mock()
    listener.on_finished.side_effect = lambda result: done.set()
    request = ScanRequest((str(target),), RuleConfig(info.version), use_model=True)
    batch = scan.start_scan(request, listener)
    assert done.wait(15)
    result = listener.on_finished.call_args.args[0]
    assert result.status == ScanStatus.COMPLETED, result.error
    listener.on_file_result.assert_called_once()
    item = listener.on_file_result.call_args.args[0]
    assert item.ml_kind == "script" and 0 <= item.ml_score <= 1
    assert data.list_runs().total == 1
    data.evaluate(batch)
    data.export_report(batch, str(tmp_path / "report"))
    assert list((tmp_path / "report").rglob("*.csv"))
